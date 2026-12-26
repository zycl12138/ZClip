//! CLI 数据目录跨进程排他文件锁模块。
//!
//! 特点：
//! - 零外部依赖：Unix 使用原生 `flock(2)`，Windows 使用原生 `LockFileEx` / `UnlockFileEx`；
//! - 锁文件位于 `data_dir/.zclip-cli.lock`（Unix 下权限 `0600`），RAII 离开作用域时自动释放；
//! - 用于在 CLI 写操作期间串行化并发 CLI 实例，避免多进程无保护竞争同一加密目录。

use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::Path;

/// 数据目录内的跨进程排他锁文件名。
pub const CLI_LOCK_FILE_NAME: &str = ".zclip-cli.lock";

/// 跨进程排他文件锁守卫（Drop 时自动解锁并关闭文件句柄）。
pub struct DataDirLock {
    file: File,
}

impl DataDirLock {
    /// 阻塞获取 `data_dir/.zclip-cli.lock` 的跨进程排他文件锁。
    pub fn acquire(data_dir: &Path) -> io::Result<Self> {
        let file = open_lock_file(data_dir)?;
        lock_file_exclusive(&file, false)?;
        Ok(Self { file })
    }

    /// 非阻塞尝试获取 `data_dir/.zclip-cli.lock` 的跨进程排他文件锁；若已被其他持有者占用返回 `Ok(None)`。
    pub fn try_acquire(data_dir: &Path) -> io::Result<Option<Self>> {
        let file = open_lock_file(data_dir)?;
        match lock_file_exclusive(&file, true) {
            Ok(()) => Ok(Some(Self { file })),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(err) => Err(err),
        }
    }
}

impl Drop for DataDirLock {
    /// 释放操作系统级文件锁并关闭文件句柄。
    fn drop(&mut self) {
        let _ = unlock_file(&self.file);
    }
}

/// 打开或创建数据目录下的锁文件并在 Unix 平台设置 `0600` 私有权限。
fn open_lock_file(data_dir: &Path) -> io::Result<File> {
    if !data_dir.exists() {
        fs::create_dir_all(data_dir)?;
    }
    let lock_path = data_dir.join(CLI_LOCK_FILE_NAME);
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let file = opts.open(&lock_path)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600));
    }

    Ok(file)
}

#[cfg(unix)]
mod imp {
    use std::fs::File;
    use std::io;
    use std::os::unix::io::AsRawFd;

    /// Unix `flock` 排他锁标志位。
    const LOCK_EX: i32 = 2;
    /// Unix `flock` 非阻塞标志位。
    const LOCK_NB: i32 = 4;
    /// Unix `flock` 解锁标志位。
    const LOCK_UN: i32 = 8;

    extern "C" {
        fn flock(fd: i32, operation: i32) -> i32;
    }

    /// 在 Unix 平台获取排他 `flock`（阻塞模式下自动重试 `EINTR`）。
    pub(super) fn lock_file_exclusive(file: &File, non_blocking: bool) -> io::Result<()> {
        let flags = if non_blocking {
            LOCK_EX | LOCK_NB
        } else {
            LOCK_EX
        };
        let fd = file.as_raw_fd();
        loop {
            // SAFETY: fd 来自有效打开的 File 句柄，flags 为标准 flock 位掩码。
            let rc = unsafe { flock(fd, flags) };
            if rc == 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted && !non_blocking {
                continue;
            }
            return Err(err);
        }
    }

    /// 在 Unix 平台释放 `flock`。
    pub(super) fn unlock_file(file: &File) -> io::Result<()> {
        let fd = file.as_raw_fd();
        // SAFETY: fd 来自有效打开的 File 句柄。
        let rc = unsafe { flock(fd, LOCK_UN) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;
    use std::fs::File;
    use std::io;
    use std::os::windows::io::AsRawHandle;

    /// Windows `LockFileEx` 排他锁标志。
    const LOCKFILE_EXCLUSIVE_LOCK: u32 = 0x0000_0002;
    /// Windows `LockFileEx` 非阻塞标志。
    const LOCKFILE_FAIL_IMMEDIATELY: u32 = 0x0000_0001;
    /// Windows `ERROR_LOCK_VIOLATION` 错误码。
    const ERROR_LOCK_VIOLATION: i32 = 33;

    /// Windows `OVERLAPPED` 结构体布局（固定零初始化锁定偏移 0）。
    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        h_event: *mut c_void,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LockFileEx(
            h_file: *mut c_void,
            dw_flags: u32,
            dw_reserved: u32,
            n_number_of_bytes_to_lock_low: u32,
            n_number_of_bytes_to_lock_high: u32,
            lp_overlapped: *mut Overlapped,
        ) -> i32;

        fn UnlockFileEx(
            h_file: *mut c_void,
            dw_reserved: u32,
            n_number_of_bytes_to_lock_low: u32,
            n_number_of_bytes_to_lock_high: u32,
            lp_overlapped: *mut Overlapped,
        ) -> i32;
    }

    /// 在 Windows 平台使用 `LockFileEx` 锁定整个锁文件字节区间。
    pub(super) fn lock_file_exclusive(file: &File, non_blocking: bool) -> io::Result<()> {
        let mut overlapped = Overlapped {
            internal: 0,
            internal_high: 0,
            offset: 0,
            offset_high: 0,
            h_event: std::ptr::null_mut(),
        };
        let flags = if non_blocking {
            LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY
        } else {
            LOCKFILE_EXCLUSIVE_LOCK
        };
        // SAFETY: 文件句柄有效且 overlapped 在整个同步系统调用期间保持有效地址。
        let ok = unsafe {
            LockFileEx(
                file.as_raw_handle(),
                flags,
                0,
                1,
                0,
                &mut overlapped as *mut Overlapped,
            )
        };
        if ok != 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if non_blocking && err.raw_os_error() == Some(ERROR_LOCK_VIOLATION) {
            return Err(io::Error::new(io::ErrorKind::WouldBlock, err));
        }
        Err(err)
    }

    /// 在 Windows 平台使用 `UnlockFileEx` 释放排他文件锁。
    pub(super) fn unlock_file(file: &File) -> io::Result<()> {
        let mut overlapped = Overlapped {
            internal: 0,
            internal_high: 0,
            offset: 0,
            offset_high: 0,
            h_event: std::ptr::null_mut(),
        };
        // SAFETY: 文件句柄有效且 overlapped 在调用期间有效。
        let ok = unsafe {
            UnlockFileEx(
                file.as_raw_handle(),
                0,
                1,
                0,
                &mut overlapped as *mut Overlapped,
            )
        };
        if ok != 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

#[cfg(not(any(unix, windows)))]
mod imp {
    use std::fs::File;
    use std::io;

    /// 非 Unix/Windows 平台的降级空实现。
    pub(super) fn lock_file_exclusive(_file: &File, _non_blocking: bool) -> io::Result<()> {
        Ok(())
    }

    /// 非 Unix/Windows 平台的降级空解锁实现。
    pub(super) fn unlock_file(_file: &File) -> io::Result<()> {
        Ok(())
    }
}

use imp::{lock_file_exclusive, unlock_file};

#[cfg(test)]
mod tests {
    use super::*;
    use zclip_crypto::random_bytes;

    /// 验证同目录排他锁能阻止并发非阻塞重入，并在 Drop 后立刻可重新获取。
    #[test]
    fn exclusive_lock_blocks_second_try_and_releases_on_drop() {
        let dir = std::env::temp_dir().join(format!(
            "zclip_cli_lock_test_{}",
            hex::encode(random_bytes::<6>())
        ));
        fs::create_dir_all(&dir).unwrap();

        let guard = DataDirLock::acquire(&dir).expect("首次获取排他锁应成功");
        let second = DataDirLock::try_acquire(&dir).expect("非阻塞探测不应返回系统错误");
        assert!(second.is_none(), "持有排他锁期间第二次非阻塞获取必须失败");

        drop(guard);

        let third = DataDirLock::try_acquire(&dir).expect("释放后再次获取不应出错");
        assert!(third.is_some(), "锁释放后应能重新获取");
        drop(third);

        let _ = fs::remove_dir_all(&dir);
    }
}
