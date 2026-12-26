//! 跨平台操作系统原生剪贴板探针与文件读写封装。
//!
//! 职责边界：
//! - macOS：通过 `objc2-app-kit` / `objc2-foundation` 安全调用 `NSPasteboard` 与 `NSWorkspace`，
//!   每次调用均在独立 `autoreleasepool` 中执行，避免后台轮询线程发生 Objective-C 自动释放池内存泄漏；
//!   对 `generalPasteboard` / `sharedWorkspace` 做空值与异常兜底，兼容无 GUI 会话；
//!   文件读取显式启用 `NSPasteboardURLReadingFileURLsOnlyKey` 并通过 `filePathURL()` 解析 Finder 引用 URL；
//!   支持原生读取 `public.png` 字节回退；
//! - Windows：通过 `windows-sys` 调用 Win32 `DataExchange`、`Shell`、`Threading` 与 `Memory` API，
//!   `ClipboardGuard::open()` 具备短退避重试，隐藏项探测遵循 fail-closed 原则，
//!   支持动态缓冲与 UWP `ApplicationFrameHost.exe` 子窗口真实进程识别，`CF_HDROP` 写入自动剥离 `\\?\` 前缀，
//!   严格使用 RAII 守卫确保 `CloseClipboard`、`CloseHandle`、`GlobalUnlock` 与失败路径的 `GlobalFree` 绝不泄漏；
//! - 其他平台（如 Linux）：提供安全无副作用的兜底实现。
//!
//! 安全约束：本模块所有日志均严格脱敏，绝不输出剪贴板正文、完整敏感路径或像素数据。

use std::collections::HashSet;
use std::path::PathBuf;

use crate::backend::{ClipboardError, ClipboardResult};

/// 单次原生剪贴板文件枚举的安全遍历上限（高于协议单次 64 文件上限以留出过滤余量，防范百万文件拖死主流程）。
pub const MAX_NATIVE_CLIPBOARD_FILES: usize = 256;

/// 读取操作系统原生剪贴板单调变化序号，用于轮询快路径零开销判重。
///
/// - macOS：返回 `NSPasteboard::generalPasteboard().changeCount()`；
/// - Windows：返回 `GetClipboardSequenceNumber()`（返回 `0` 表示无访问权限，降级为 `None`）；
/// - 其他平台：返回 `None`，由调用方回退到完整快照摘要判重。
pub fn native_clipboard_sequence() -> Option<u64> {
    platform::native_clipboard_sequence()
}

/// 检测当前系统剪贴板是否带有密码管理器等写入的隐藏/瞬态敏感标记。
///
/// - macOS：检查 `NSPasteboard` 类型列表是否包含常见隐藏/瞬态/1Password 标记；
/// - Windows：检查 `ExcludeClipboardContentFromMonitorProcessing`、`Clipboard Viewer Ignore`、
///   值为 `0` 的 `CanIncludeInClipboardHistory` 与 `CanUploadToCloudClipboard`；
///   若后两种格式存在但打开剪贴板或读取 DWORD 失败，严格按 fail-closed 返回 `true`；
/// - 其他平台：安全返回 `false`。
pub fn is_native_clipboard_concealed() -> bool {
    platform::is_native_clipboard_concealed()
}

/// 获取当前系统前台活跃应用的脱敏标识（用于排除应用黑名单匹配）。
///
/// - macOS：返回 `"应用名 (bundleIdentifier)"`（若缺省其中一项则返回可用项）；
/// - Windows：返回前台窗口所属进程的可执行文件名（UWP 自动穿透 `ApplicationFrameHost.exe` 识别真实进程）；
/// - 其他平台：返回 `None`。
pub fn frontmost_app_identifier() -> Option<String> {
    platform::frontmost_app_identifier()
}

/// 读取当前系统剪贴板中的本地文件列表，仅保留真实存在的普通文件并去重。
///
/// - macOS：读取 `NSPasteboard` 中的文件 URL（自动解析 Finder File Reference URL）与兼容 `NSFilenamesPboardType` 列表；
/// - Windows：通过带重试短锁 `OpenClipboard` + `CF_HDROP` + `DragQueryFileW` 逐条读取 UTF-16 路径（受 [`MAX_NATIVE_CLIPBOARD_FILES`] 上限保护）；
/// - 其他平台：返回空列表。
pub fn read_native_clipboard_files() -> Vec<PathBuf> {
    filter_existing_regular_files(platform::read_native_clipboard_files())
}

/// 读取系统剪贴板中的原生 PNG 原始字节（用于回退覆盖仅写入 `public.png` 格式的应用）。
///
/// - macOS：直接读取 `NSPasteboardTypePNG` / `public.png` 原始字节（超 32 MiB 上限直接丢弃）；
/// - Windows 及其他平台：返回 `None`。
pub fn read_native_clipboard_png_bytes() -> Option<Vec<u8>> {
    platform::read_native_clipboard_png_bytes()
}

/// 将本地文件路径列表写入系统剪贴板（供用户在目标端直接粘贴文件）。
///
/// - macOS：构造 `NSURL::fileURLWithPath` 数组并调用 `clearContents` + `writeObjects`；
/// - Windows：自动剥离 `\\?\UNC\` / `\\?\` 扩展前缀后构造 `DROPFILES` + 双 `\0` 结尾 UTF-16 缓冲区并写入 `CF_HDROP`；
/// - 其他平台：返回 [`ClipboardError::Unavailable`]。
pub fn write_native_clipboard_files(paths: &[PathBuf]) -> ClipboardResult<()> {
    if paths.is_empty() {
        return Err(ClipboardError::InvalidPayload(
            "待写入系统剪贴板的文件路径列表为空".to_string(),
        ));
    }
    let normalized = normalize_paths_for_write(paths)?;
    platform::write_native_clipboard_files(&normalized)
}

/// 过滤并去重文件路径列表，仅保留真实存在的普通文件（排除目录、断链与重复条目）。
fn filter_existing_regular_files(raw_paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut seen = HashSet::with_capacity(raw_paths.len());
    let mut out = Vec::with_capacity(raw_paths.len());
    for path in raw_paths {
        if path.as_os_str().is_empty() {
            continue;
        }
        // 仅保留真实存在的普通文件，避免误同步目录或不存在的悬空路径。
        if path.is_file() && seen.insert(path.clone()) {
            out.push(path);
        }
    }
    out
}

/// 校验并规范化待写入系统剪贴板的文件路径列表（确保绝对路径且不含 NUL 字符）。
fn normalize_paths_for_write(paths: &[PathBuf]) -> ClipboardResult<Vec<PathBuf>> {
    let cwd = std::env::current_dir().ok();
    let mut normalized = Vec::with_capacity(paths.len());
    for path in paths {
        if path.as_os_str().is_empty() {
            return Err(ClipboardError::InvalidPayload(
                "待写入的文件路径包含空项".to_string(),
            ));
        }
        let abs = if path.is_absolute() {
            path.clone()
        } else if let Some(ref base) = cwd {
            base.join(path)
        } else {
            path.clone()
        };
        if abs.to_string_lossy().contains('\0') {
            return Err(ClipboardError::InvalidPayload(
                "待写入的文件路径包含非法 NUL 字符".to_string(),
            ));
        }
        normalized.push(abs);
    }
    Ok(normalized)
}

/// 判定 Windows 剪贴板 DWORD 隐私标记（如 `CanIncludeInClipboardHistory` / `CanUploadToCloudClipboard`）
/// 是否应视为隐藏内容。
///
/// 严格执行 fail-closed：只要格式存在于剪贴板，若 DWORD 值为 `0` 或无法读取（`None`），
/// 均判定为隐藏敏感内容拒绝采集，绝不放行明文密码。
#[allow(dead_code)]
pub(crate) fn evaluate_windows_dword_flag_concealed(
    format_present: bool,
    dword_value: Option<u32>,
) -> bool {
    if !format_present {
        return false;
    }
    matches!(dword_value, None | Some(0))
}

/// 剥离 Windows 扩展路径 UTF-16 序列中的 `\\?\UNC\`（转为 `\\`）与 `\\?\` 前缀，
/// 避免 Explorer 或第三方程序无法识别带扩展前缀的 `CF_HDROP` 路径。
#[allow(dead_code)]
pub(crate) fn strip_windows_extended_prefix_wide(units: &[u16]) -> Vec<u16> {
    // 1. 优先匹配 `\\?\UNC\`（不区分 ASCII 大小写），替换为标准 UNC 前缀 `\\`。
    if units.len() >= 8
        && units[0] == b'\\' as u16
        && units[1] == b'\\' as u16
        && units[2] == b'?' as u16
        && units[3] == b'\\' as u16
        && units[4].to_ascii_lowercase_u16() == b'u' as u16
        && units[5].to_ascii_lowercase_u16() == b'n' as u16
        && units[6].to_ascii_lowercase_u16() == b'c' as u16
        && units[7] == b'\\' as u16
    {
        let mut out = Vec::with_capacity(units.len() - 6);
        out.push(b'\\' as u16);
        out.push(b'\\' as u16);
        out.extend_from_slice(&units[8..]);
        return out;
    }

    // 2. 匹配常规扩展路径前缀 `\\?\`，直接剥离前 4 个码元。
    if units.len() >= 4
        && units[0] == b'\\' as u16
        && units[1] == b'\\' as u16
        && units[2] == b'?' as u16
        && units[3] == b'\\' as u16
    {
        return units[4..].to_vec();
    }

    units.to_vec()
}

/// UTF-16 单码元 ASCII 小写转换辅助 trait（仅用于匹配 `UNC` 前缀）。
trait AsciiLowerU16 {
    /// 将 ASCII 大写字母码元转为小写，其他码元原样返回。
    fn to_ascii_lowercase_u16(self) -> u16;
}

impl AsciiLowerU16 for u16 {
    #[inline]
    fn to_ascii_lowercase_u16(self) -> u16 {
        if (b'A' as u16..=b'Z' as u16).contains(&self) {
            self + 32
        } else {
            self
        }
    }
}

#[cfg(target_os = "macos")]
mod platform {
    //! macOS 原生 `NSPasteboard` 与 `NSWorkspace` 适配实现。

    use std::path::PathBuf;

    use objc2::msg_send;
    use objc2::rc::{autoreleasepool, Retained};
    use objc2::runtime::{AnyObject, ProtocolObject};
    use objc2::ClassType;
    use objc2_app_kit::{
        NSPasteboard, NSPasteboardReadingOptionKey, NSPasteboardTypeFileURL, NSPasteboardTypePNG,
        NSPasteboardURLReadingFileURLsOnlyKey, NSPasteboardWriting, NSWorkspace,
    };
    use objc2_foundation::{NSArray, NSDictionary, NSNumber, NSString, NSURL};

    use super::MAX_NATIVE_CLIPBOARD_FILES;
    use crate::backend::{ClipboardError, ClipboardResult, MAX_CLIPBOARD_PNG_BYTES};

    /// macOS 密码管理器及隐私工具常用的剪贴板隐藏/瞬态类型标记。
    const MACOS_CONCEALED_PASTEBOARD_TYPES: &[&str] = &[
        "org.nspasteboard.ConcealedType",
        "org.nspasteboard.TransientType",
        "org.nspasteboard.AutoGeneratedType",
        "com.agilebits.onepassword",
        "de.petermaurer.TransientPasteboardType",
    ];

    /// 历史兼容的 macOS 文件路径数组剪贴板类型名。
    const NS_FILENAMES_PBOARD_TYPE: &str = "NSFilenamesPboardType";

    /// 标准 macOS 文件 URL 剪贴板类型名。
    const PUBLIC_FILE_URL_TYPE: &str = "public.file-url";

    /// 标准 macOS PNG 剪贴板类型名。
    const PUBLIC_PNG_TYPE: &str = "public.png";

    /// 安全获取 `NSPasteboard::generalPasteboard()`，避免无 GUI 会话返回 `nil` 或异常时导致进程崩溃。
    fn try_general_pasteboard() -> Option<Retained<NSPasteboard>> {
        std::panic::catch_unwind(|| {
            // SAFETY: `[NSPasteboard generalPasteboard]` 为标准类方法，显式按 `Option<Retained<_>>`
            // 接收返回值，防止在无 WindowServer 会话下返回 `nil` 时触发 `objc2` 非空断言 panic。
            unsafe {
                let cls = NSPasteboard::class();
                let pb: Option<Retained<NSPasteboard>> = msg_send![cls, generalPasteboard];
                pb
            }
        })
        .ok()
        .flatten()
    }

    /// 安全获取 `NSWorkspace::sharedWorkspace()`，避免无 GUI 或后台线程调用异常崩溃。
    fn try_shared_workspace() -> Option<Retained<NSWorkspace>> {
        std::panic::catch_unwind(|| {
            // SAFETY: `[NSWorkspace sharedWorkspace]` 为标准类方法，显式按 `Option<Retained<_>>` 接收。
            unsafe {
                let cls = NSWorkspace::class();
                let ws: Option<Retained<NSWorkspace>> = msg_send![cls, sharedWorkspace];
                ws
            }
        })
        .ok()
        .flatten()
    }

    /// 将单个 `NSURL` 解析为本地 POSIX 文件路径，优先调用 `filePathURL()` 兼容 Finder File Reference URL。
    fn resolve_nsurl_to_path(url: &NSURL) -> Option<PathBuf> {
        if !url.isFileURL() {
            return None;
        }
        // 现代 Finder 常写入 `file:///.file/id=6571367.xxx` 引用 URL，必须先经 `filePathURL()` 还原真实路径。
        let resolved = url.filePathURL();
        let effective = resolved.as_deref().unwrap_or(url);
        let path_ns = effective.path()?;
        let raw = path_ns.to_string();
        if raw.is_empty() {
            None
        } else {
            Some(PathBuf::from(raw))
        }
    }

    /// 读取 macOS `NSPasteboard::generalPasteboard().changeCount()`。
    pub(super) fn native_clipboard_sequence() -> Option<u64> {
        autoreleasepool(|_| {
            let pasteboard = try_general_pasteboard()?;
            let count = pasteboard.changeCount();
            u64::try_from(count).ok()
        })
    }

    /// 检查 macOS 系统剪贴板类型列表中是否包含隐藏或瞬态敏感标记。
    pub(super) fn is_native_clipboard_concealed() -> bool {
        autoreleasepool(|_| {
            let Some(pasteboard) = try_general_pasteboard() else {
                return false;
            };
            let Some(types) = pasteboard.types() else {
                return false;
            };
            for pb_type in types.iter() {
                let type_name = pb_type.to_string();
                if MACOS_CONCEALED_PASTEBOARD_TYPES.contains(&type_name.as_str()) {
                    return true;
                }
            }
            false
        })
    }

    /// 读取 macOS 前台应用的名称与 Bundle ID（如 `"1Password (com.1password.1password)"`）。
    ///
    /// 在独立 `autoreleasepool` 与 `catch_unwind` 中执行，仅由上层在剪贴板序号变化时按需查询一次。
    pub(super) fn frontmost_app_identifier() -> Option<String> {
        autoreleasepool(|_| {
            std::panic::catch_unwind(|| {
                let workspace = try_shared_workspace()?;
                let app = workspace.frontmostApplication()?;
                let name = app
                    .localizedName()
                    .map(|s| s.to_string())
                    .filter(|s| !s.trim().is_empty());
                let bundle = app
                    .bundleIdentifier()
                    .map(|s| s.to_string())
                    .filter(|s| !s.trim().is_empty());

                match (name, bundle) {
                    (Some(n), Some(b)) => Some(format!("{n} ({b})")),
                    (Some(n), None) => Some(n),
                    (None, Some(b)) => Some(b),
                    (None, None) => None,
                }
            })
            .ok()
            .flatten()
        })
    }

    /// 从 macOS `NSPasteboard` 读取文件 URL 列表（支持 Finder File Reference URL、多文件与旧版 `NSFilenamesPboardType`）。
    pub(super) fn read_native_clipboard_files() -> Vec<PathBuf> {
        autoreleasepool(|_| {
            let Some(pasteboard) = try_general_pasteboard() else {
                return Vec::new();
            };
            let Some(types) = pasteboard.types() else {
                return Vec::new();
            };

            // 先检查是否存在文件相关剪贴板类型，普通文本或图片直接短路返回零开销。
            let mut has_file_url = false;
            let mut has_filenames_plist = false;
            let file_url_type_name = unsafe { NSPasteboardTypeFileURL }.to_string();
            for pb_type in types.iter() {
                let name = pb_type.to_string();
                if name == PUBLIC_FILE_URL_TYPE || name == file_url_type_name {
                    has_file_url = true;
                } else if name == NS_FILENAMES_PBOARD_TYPE {
                    has_filenames_plist = true;
                }
            }
            if !has_file_url && !has_filenames_plist {
                return Vec::new();
            }

            let mut paths = Vec::new();

            // 1. 优先使用现代多对象读取 API，并传入 `NSPasteboardURLReadingFileURLsOnlyKey = true` 仅提取本地文件 URL。
            if has_file_url {
                let classes = NSArray::from_slice(&[NSURL::class()]);
                let file_only_val = NSNumber::numberWithBool(true);
                let file_only_obj: &AnyObject = file_only_val.as_ref();
                let options: Retained<NSDictionary<NSPasteboardReadingOptionKey, AnyObject>> =
                    NSDictionary::from_slices(
                        &[unsafe { NSPasteboardURLReadingFileURLsOnlyKey }],
                        &[file_only_obj],
                    );

                // SAFETY: `classes` 仅包含合法 Objective-C 类 `NSURL`，`options` 键为 `NSPasteboardURLReadingFileURLsOnlyKey`，值为 `NSNumber(true)`。
                if let Some(objects) =
                    unsafe { pasteboard.readObjectsForClasses_options(&classes, Some(&options)) }
                {
                    for obj in objects.iter() {
                        if paths.len() >= MAX_NATIVE_CLIPBOARD_FILES {
                            break;
                        }
                        if let Some(url) = obj.downcast_ref::<NSURL>() {
                            if let Some(path) = resolve_nsurl_to_path(url) {
                                paths.push(path);
                            }
                        }
                    }
                }
            }

            // 2. 兼容读取旧版 `NSFilenamesPboardType` 属性列表中的文件路径数组。
            if paths.is_empty() && has_filenames_plist {
                let plist_type = NSString::from_str(NS_FILENAMES_PBOARD_TYPE);
                if let Some(plist) = pasteboard.propertyListForType(&plist_type) {
                    extract_string_array_paths(&plist, &mut paths);
                }
            }

            // 3. 兜底读取单个 `NSPasteboardTypeFileURL` / `public.file-url` 字符串（同样兼容引用 URL）。
            if paths.is_empty() && has_file_url {
                let file_url_str = pasteboard
                    .stringForType(unsafe { NSPasteboardTypeFileURL })
                    .or_else(|| {
                        let fallback_type = NSString::from_str(PUBLIC_FILE_URL_TYPE);
                        pasteboard.stringForType(&fallback_type)
                    });
                if let Some(raw_url) = file_url_str {
                    if let Some(ns_url) = NSURL::URLWithString(&raw_url) {
                        if let Some(path) = resolve_nsurl_to_path(&ns_url) {
                            paths.push(path);
                        }
                    }
                    if paths.is_empty() {
                        if let Ok(parsed) = url::Url::parse(&raw_url.to_string()) {
                            if let Ok(file_path) = parsed.to_file_path() {
                                paths.push(file_path);
                            }
                        }
                    }
                }
            }

            paths
        })
    }

    /// 直接读取 macOS 剪贴板中的原生 `NSPasteboardTypePNG` / `public.png` 原始字节。
    pub(super) fn read_native_clipboard_png_bytes() -> Option<Vec<u8>> {
        autoreleasepool(|_| {
            let pasteboard = try_general_pasteboard()?;
            let data = pasteboard
                .dataForType(unsafe { NSPasteboardTypePNG })
                .or_else(|| {
                    let fallback_type = NSString::from_str(PUBLIC_PNG_TYPE);
                    pasteboard.dataForType(&fallback_type)
                })?;
            // 复制前先校验体积上限，防范恶意超大剪贴板数据造成瞬时内存暴涨。
            if data.is_empty() || data.len() > MAX_CLIPBOARD_PNG_BYTES {
                return None;
            }
            Some(data.to_vec())
        })
    }

    /// 从 Objective-C `NSArray` 属性列表对象中安全提取全部 `NSString` 文件路径（受遍历上限保护）。
    fn extract_string_array_paths(plist: &AnyObject, out: &mut Vec<PathBuf>) {
        let Some(array) = plist.downcast_ref::<NSArray>() else {
            return;
        };
        for item in array.iter() {
            if out.len() >= MAX_NATIVE_CLIPBOARD_FILES {
                break;
            }
            if let Some(s) = item.downcast_ref::<NSString>() {
                let raw = s.to_string();
                if !raw.is_empty() {
                    out.push(PathBuf::from(raw));
                }
            }
        }
    }

    /// 将本地文件路径列表作为 `NSURL` 对象数组写入 macOS 系统剪贴板。
    pub(super) fn write_native_clipboard_files(paths: &[PathBuf]) -> ClipboardResult<()> {
        autoreleasepool(|_| {
            let pasteboard = try_general_pasteboard().ok_or_else(|| {
                ClipboardError::Unavailable("macOS 系统剪贴板在当前会话不可用".to_string())
            })?;

            let mut retained_urls: Vec<Retained<NSURL>> = Vec::with_capacity(paths.len());
            for path in paths {
                let path_str = path.to_str().ok_or_else(|| {
                    ClipboardError::InvalidPayload("macOS 文件路径包含非 UTF-8 字节".to_string())
                })?;
                let ns_path = NSString::from_str(path_str);
                retained_urls.push(NSURL::fileURLWithPath(&ns_path));
            }

            let writable_refs: Vec<&ProtocolObject<dyn NSPasteboardWriting>> = retained_urls
                .iter()
                .map(|url| ProtocolObject::from_ref(&**url))
                .collect();
            let objects = NSArray::from_slice(&writable_refs);

            pasteboard.clearContents();
            if !pasteboard.writeObjects(&objects) {
                return Err(ClipboardError::WriteFailed(
                    "macOS NSPasteboard 写入文件对象失败".to_string(),
                ));
            }
            Ok(())
        })
    }
}

#[cfg(target_os = "windows")]
mod platform {
    //! Windows 原生 Win32 剪贴板、前台进程查询（含 UWP 穿透）与 `CF_HDROP` 文件读写实现。

    use std::ffi::OsString;
    use std::mem::size_of;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::path::PathBuf;
    use std::ptr::{self, null_mut};
    use std::sync::OnceLock;
    use std::time::Duration;

    use tracing::debug;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, GlobalFree, BOOL, ERROR_INSUFFICIENT_BUFFER, HANDLE, HGLOBAL,
        HWND, LPARAM, POINT,
    };
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, GetClipboardData, GetClipboardSequenceNumber,
        IsClipboardFormatAvailable, OpenClipboard, RegisterClipboardFormatW, SetClipboardData,
    };
    use windows_sys::Win32::System::Memory::{
        GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock, GMEM_MOVEABLE, GMEM_ZEROINIT,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    use windows_sys::Win32::UI::Shell::{DragQueryFileW, DROPFILES, HDROP};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumChildWindows, GetClassNameW, GetForegroundWindow, GetWindowThreadProcessId,
    };

    use super::{
        evaluate_windows_dword_flag_concealed, strip_windows_extended_prefix_wide,
        MAX_NATIVE_CLIPBOARD_FILES,
    };
    use crate::backend::{ClipboardError, ClipboardResult};

    /// Win32 标准文件拖放剪贴板格式常量（`CF_HDROP = 15`）。
    const CF_HDROP: u32 = 15;

    /// `OpenClipboard` 短退避最大重试次数（缓解密码管理器或系统剪贴板历史短暂占锁）。
    const OPEN_CLIPBOARD_MAX_ATTEMPTS: usize = 8;

    /// `OpenClipboard` 每次重试之间的等待间隔（毫秒）。
    const OPEN_CLIPBOARD_RETRY_DELAY_MS: u64 = 5;

    /// 查询进程完整路径的初始缓冲区容量（UTF-16 码元）。
    const PROCESS_PATH_INITIAL_CAP: usize = 512;

    /// 查询进程完整路径的最大动态扩容上限（UTF-16 码元）。
    const PROCESS_PATH_MAX_CAP: usize = 4096;

    /// UWP 窗口外层宿主进程名（命中时需穿透查找真实应用子窗口）。
    const UWP_FRAME_HOST_EXE: &str = "ApplicationFrameHost.exe";

    /// UWP 实际承载应用内容的子窗口类名。
    const UWP_CORE_WINDOW_CLASS: &str = "Windows.UI.Core.CoreWindow";

    /// Windows 剪贴板短锁 RAII 守卫：离开作用域自动调用 `CloseClipboard()`。
    struct ClipboardGuard;

    impl ClipboardGuard {
        /// 打开全局剪贴板（无关联窗口句柄），遭遇短暂占锁时短退避重试，仍失败返回 `None`。
        fn open() -> Option<Self> {
            for attempt in 0..OPEN_CLIPBOARD_MAX_ATTEMPTS {
                // SAFETY: 传入空窗口句柄打开剪贴板属于标准 Win32 用法，成功后由 Drop 配对关闭。
                if unsafe { OpenClipboard(null_mut()) } != 0 {
                    return Some(Self);
                }
                if attempt + 1 < OPEN_CLIPBOARD_MAX_ATTEMPTS {
                    std::thread::sleep(Duration::from_millis(OPEN_CLIPBOARD_RETRY_DELAY_MS));
                }
            }
            None
        }
    }

    impl Drop for ClipboardGuard {
        fn drop(&mut self) {
            // SAFETY: 仅在 `OpenClipboard` 成功后构造本守卫，析构时必然成对关闭。
            unsafe {
                CloseClipboard();
            }
        }
    }

    /// Win32 进程句柄 RAII 守卫：离开作用域自动调用 `CloseHandle()`，防止句柄泄漏。
    struct ProcessHandleGuard(HANDLE);

    impl Drop for ProcessHandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: 句柄来自 `OpenProcess` 成功返回值，析构时精确关闭一次。
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    /// Win32 全局堆内存 RAII 守卫：未移交给系统剪贴板时析构自动 `GlobalFree()`。
    struct GlobalMemGuard {
        handle: HGLOBAL,
        owned: bool,
    }

    impl GlobalMemGuard {
        /// 接管一个由 `GlobalAlloc` 分配的全局内存句柄。
        fn new(handle: HGLOBAL) -> Self {
            Self {
                handle,
                owned: true,
            }
        }

        /// 在 `SetClipboardData` 成功后放弃所有权（后续由系统负责释放）。
        fn disarm(&mut self) {
            self.owned = false;
        }
    }

    impl Drop for GlobalMemGuard {
        fn drop(&mut self) {
            if self.owned && !self.handle.is_null() {
                // SAFETY: 仅在所有权未移交系统前释放由本进程分配的 `HGLOBAL`。
                unsafe {
                    GlobalFree(self.handle);
                }
            }
        }
    }

    /// 传给 `EnumChildWindows` 回调的 UWP 子窗口进程查找上下文。
    struct UwpChildSearchCtx {
        /// 外层 `ApplicationFrameHost.exe` 所属进程 ID。
        host_pid: u32,
        /// 查找到的真实 UWP 子窗口所属进程 ID。
        real_pid: Option<u32>,
    }

    /// `EnumChildWindows` 回调函数：查找类名为 `Windows.UI.Core.CoreWindow` 且进程不同于宿主的子窗口。
    unsafe extern "system" fn enum_uwp_child_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
        if lparam == 0 {
            return 0;
        }
        // SAFETY: `lparam` 指向同步调用栈上的 `UwpChildSearchCtx`，生命周期覆盖整个 `EnumChildWindows`。
        let ctx = unsafe { &mut *(lparam as *mut UwpChildSearchCtx) };
        let mut class_buf = [0u16; 64];
        let class_len =
            unsafe { GetClassNameW(hwnd, class_buf.as_mut_ptr(), class_buf.len() as i32) };
        if class_len <= 0 {
            return 1;
        }
        let class_name = String::from_utf16_lossy(&class_buf[..class_len as usize]);
        if class_name != UWP_CORE_WINDOW_CLASS {
            return 1;
        }
        let mut child_pid: u32 = 0;
        unsafe {
            GetWindowThreadProcessId(hwnd, &mut child_pid);
        }
        if child_pid != 0 && child_pid != ctx.host_pid {
            ctx.real_pid = Some(child_pid);
            return 0;
        }
        1
    }

    /// 将静态 ASCII 格式名称编码为 NUL 结尾 UTF-16 并注册/查询 Win32 剪贴板格式编号。
    fn register_clipboard_format(name: &str) -> u32 {
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: `wide` 为以 NUL 结尾的合法 UTF-16 缓冲区。
        unsafe { RegisterClipboardFormatW(wide.as_ptr()) }
    }

    /// 获取并缓存 `ExcludeClipboardContentFromMonitorProcessing` 格式编号。
    fn fmt_exclude_monitor() -> u32 {
        static FMT: OnceLock<u32> = OnceLock::new();
        *FMT.get_or_init(|| {
            register_clipboard_format("ExcludeClipboardContentFromMonitorProcessing")
        })
    }

    /// 获取并缓存 `CanIncludeInClipboardHistory` 格式编号。
    fn fmt_can_include_history() -> u32 {
        static FMT: OnceLock<u32> = OnceLock::new();
        *FMT.get_or_init(|| register_clipboard_format("CanIncludeInClipboardHistory"))
    }

    /// 获取并缓存 `CanUploadToCloudClipboard` 格式编号。
    fn fmt_can_upload_cloud() -> u32 {
        static FMT: OnceLock<u32> = OnceLock::new();
        *FMT.get_or_init(|| register_clipboard_format("CanUploadToCloudClipboard"))
    }

    /// 获取并缓存 `Clipboard Viewer Ignore` 格式编号。
    fn fmt_viewer_ignore() -> u32 {
        static FMT: OnceLock<u32> = OnceLock::new();
        *FMT.get_or_init(|| register_clipboard_format("Clipboard Viewer Ignore"))
    }

    /// 在剪贴板已打开状态下读取指定格式的 4 字节 DWORD 值；任何异常均返回 `None`。
    fn read_clipboard_dword(format: u32) -> Option<u32> {
        // SAFETY: 调用方已持有 `ClipboardGuard`，`GetClipboardData` 句柄在关闭前有效。
        let handle = unsafe { GetClipboardData(format) };
        if handle.is_null() {
            return None;
        }
        let size = unsafe { GlobalSize(handle) };
        if size < size_of::<u32>() {
            return None;
        }
        let locked = unsafe { GlobalLock(handle) };
        if locked.is_null() {
            return None;
        }
        let value = unsafe { ptr::read_unaligned(locked.cast::<u32>()) };
        unsafe {
            GlobalUnlock(handle);
        }
        Some(value)
    }

    /// 查询指定 PID 对应进程的可执行文件名（按需从 512 字符动态扩容至 4096 字符）。
    fn query_process_exe_name(pid: u32) -> Option<String> {
        if pid == 0 {
            return None;
        }
        // SAFETY: 仅申请受限信息查询权限，并立即交由 `ProcessHandleGuard` 托管关闭。
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return None;
        }
        let guard = ProcessHandleGuard(handle);

        let mut capacity = PROCESS_PATH_INITIAL_CAP;
        loop {
            let mut buf = vec![0u16; capacity];
            let mut len = buf.len() as u32;
            // SAFETY: 缓冲区长度已由 `len` 准确传入，`QueryFullProcessImageNameW` 写入长度不超过 `buf.len()`。
            let ok = unsafe { QueryFullProcessImageNameW(guard.0, 0, buf.as_mut_ptr(), &mut len) };
            if ok != 0 {
                if len == 0 {
                    return None;
                }
                let full_path = String::from_utf16_lossy(&buf[..len as usize]);
                let exe_name = full_path
                    .rsplit(['\\', '/'])
                    .next()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())?;
                return Some(exe_name.to_string());
            }
            // 仅在缓冲不足且未达上限时翻倍扩容重试，避免截断超长路径。
            let err = unsafe { GetLastError() };
            if err == ERROR_INSUFFICIENT_BUFFER && capacity < PROCESS_PATH_MAX_CAP {
                capacity = (capacity * 2).min(PROCESS_PATH_MAX_CAP);
                continue;
            }
            return None;
        }
    }

    /// 读取 Windows 原生 `GetClipboardSequenceNumber()` 变化序号。
    pub(super) fn native_clipboard_sequence() -> Option<u64> {
        // SAFETY: Win32 线程安全只读序号查询，无内存所有权转移。
        let seq = unsafe { GetClipboardSequenceNumber() };
        if seq == 0 {
            None
        } else {
            Some(u64::from(seq))
        }
    }

    /// 检查 Windows 剪贴板敏感/排除标记格式（对 DWORD 标记执行严格 fail-closed）。
    pub(super) fn is_native_clipboard_concealed() -> bool {
        // 1. 存在 `ExcludeClipboardContentFromMonitorProcessing` 或 `Clipboard Viewer Ignore` 即视为隐藏。
        let exclude_fmt = fmt_exclude_monitor();
        if exclude_fmt != 0 && unsafe { IsClipboardFormatAvailable(exclude_fmt) } != 0 {
            return true;
        }
        let ignore_fmt = fmt_viewer_ignore();
        if ignore_fmt != 0 && unsafe { IsClipboardFormatAvailable(ignore_fmt) } != 0 {
            return true;
        }

        // 2. 检查 `CanIncludeInClipboardHistory` 与 `CanUploadToCloudClipboard` 是否存在。
        let history_fmt = fmt_can_include_history();
        let has_history_fmt =
            history_fmt != 0 && unsafe { IsClipboardFormatAvailable(history_fmt) } != 0;
        let cloud_fmt = fmt_can_upload_cloud();
        let has_cloud_fmt = cloud_fmt != 0 && unsafe { IsClipboardFormatAvailable(cloud_fmt) } != 0;

        if !has_history_fmt && !has_cloud_fmt {
            return false;
        }

        // 安全红线 fail-closed：检测到上述格式存在时，若重试打开剪贴板仍失败，必须按隐藏内容阻断采集。
        let Some(_guard) = ClipboardGuard::open() else {
            debug!("检测到 Windows 隐私控制格式但打开剪贴板失败，按 fail-closed 视为隐藏内容");
            return true;
        };

        if has_history_fmt
            && evaluate_windows_dword_flag_concealed(true, read_clipboard_dword(history_fmt))
        {
            return true;
        }
        if has_cloud_fmt
            && evaluate_windows_dword_flag_concealed(true, read_clipboard_dword(cloud_fmt))
        {
            return true;
        }
        false
    }

    /// 读取 Windows 前台窗口所属进程的可执行文件名（UWP 自动穿透 `ApplicationFrameHost.exe` 识别真实进程）。
    pub(super) fn frontmost_app_identifier() -> Option<String> {
        // SAFETY: 查询前台窗口与对应进程 ID 为只读 Win32 调用。
        let hwnd = unsafe { GetForegroundWindow() };
        if hwnd.is_null() {
            return None;
        }
        let mut pid: u32 = 0;
        unsafe {
            GetWindowThreadProcessId(hwnd, &mut pid);
        }
        let exe_name = query_process_exe_name(pid)?;

        // 若前台窗口为 UWP 宿主框架，枚举其 `Windows.UI.Core.CoreWindow` 子窗口以识别真实应用进程名。
        if exe_name.eq_ignore_ascii_case(UWP_FRAME_HOST_EXE) {
            let mut ctx = UwpChildSearchCtx {
                host_pid: pid,
                real_pid: None,
            };
            // SAFETY: 同步枚举子窗口，`ctx` 栈指针在回调执行期间始终有效。
            unsafe {
                EnumChildWindows(
                    hwnd,
                    Some(enum_uwp_child_proc),
                    ptr::addr_of_mut!(ctx) as LPARAM,
                );
            }
            if let Some(real_pid) = ctx.real_pid {
                if let Some(real_exe) = query_process_exe_name(real_pid) {
                    return Some(real_exe);
                }
            }
        }

        Some(exe_name)
    }

    /// 通过短锁 `CF_HDROP` 读取 Windows 系统剪贴板中的本地文件列表（受单次最大枚举上限保护）。
    pub(super) fn read_native_clipboard_files() -> Vec<PathBuf> {
        // 未携带 `CF_HDROP` 时无需抢占剪贴板锁，直接短路返回。
        if unsafe { IsClipboardFormatAvailable(CF_HDROP) } == 0 {
            return Vec::new();
        }
        let Some(_guard) = ClipboardGuard::open() else {
            return Vec::new();
        };

        // SAFETY: 剪贴板已由 `_guard` 持有，返回的句柄在关闭剪贴板前有效。
        let handle = unsafe { GetClipboardData(CF_HDROP) };
        if handle.is_null() {
            return Vec::new();
        }
        let hdrop = handle as HDROP;
        let count = unsafe { DragQueryFileW(hdrop, u32::MAX, null_mut(), 0) };
        if count == 0 {
            return Vec::new();
        }

        let capped_count = (count as usize).min(MAX_NATIVE_CLIPBOARD_FILES);
        if (count as usize) > MAX_NATIVE_CLIPBOARD_FILES {
            debug!(
                total_count = count,
                capped_count, "Windows CF_HDROP 文件数量超出单次遍历上限，已截断处理"
            );
        }

        let mut paths = Vec::with_capacity(capped_count);
        for index in 0..capped_count {
            let char_len = unsafe { DragQueryFileW(hdrop, index as u32, null_mut(), 0) };
            if char_len == 0 {
                continue;
            }
            let mut buf = vec![0u16; (char_len as usize).saturating_add(1)];
            let copied =
                unsafe { DragQueryFileW(hdrop, index as u32, buf.as_mut_ptr(), buf.len() as u32) };
            if copied > 0 {
                let os = OsString::from_wide(&buf[..copied as usize]);
                paths.push(PathBuf::from(os));
            }
        }
        paths
    }

    /// Windows 端图片通过 `arboard` 原生读取，此处返回 `None`。
    pub(super) fn read_native_clipboard_png_bytes() -> Option<Vec<u8>> {
        None
    }

    /// 构造 `DROPFILES` + 双 `\0` 结尾 UTF-16 缓冲区并写入 Windows `CF_HDROP` 剪贴板。
    ///
    /// 写入前自动剥离 `\\?\UNC\`（转为 `\\`）与 `\\?\` 扩展路径前缀，保障 Explorer 等程序正常粘贴。
    pub(super) fn write_native_clipboard_files(paths: &[PathBuf]) -> ClipboardResult<()> {
        let mut utf16_units: Vec<u16> = Vec::new();
        for path in paths {
            let raw_wide: Vec<u16> = path.as_os_str().encode_wide().collect();
            let cleaned_wide = strip_windows_extended_prefix_wide(&raw_wide);
            utf16_units.extend_from_slice(&cleaned_wide);
            utf16_units.push(0);
        }
        // `DROPFILES` 要求路径列表以双 NUL（额外追加一个 `\0`）结尾。
        utf16_units.push(0);

        let header_size = size_of::<DROPFILES>();
        let payload_bytes = utf16_units
            .len()
            .checked_mul(size_of::<u16>())
            .ok_or_else(|| ClipboardError::WriteFailed("文件路径缓冲区长度溢出".to_string()))?;
        let total_bytes = header_size
            .checked_add(payload_bytes)
            .ok_or_else(|| ClipboardError::WriteFailed("CF_HDROP 总字节长度溢出".to_string()))?;

        // SAFETY: 分配可移动清零全局内存，并立即由 `GlobalMemGuard` 托管，失败自动释放。
        let hglobal = unsafe { GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, total_bytes) };
        if hglobal.is_null() {
            return Err(ClipboardError::WriteFailed(
                "Windows 分配 CF_HDROP 全局内存失败".to_string(),
            ));
        }
        let mut mem_guard = GlobalMemGuard::new(hglobal);

        let locked = unsafe { GlobalLock(hglobal) };
        if locked.is_null() {
            return Err(ClipboardError::WriteFailed(
                "Windows 锁定 CF_HDROP 全局内存失败".to_string(),
            ));
        }

        let header = DROPFILES {
            pFiles: header_size as u32,
            pt: POINT { x: 0, y: 0 },
            fNC: 0,
            fWide: 1,
        };
        // SAFETY: 已分配 `header_size + payload_bytes` 字节，先后写入 `DROPFILES` 头与 UTF-16 路径串，
        // 并在移交剪贴板前成对解锁。
        unsafe {
            ptr::copy_nonoverlapping(
                ptr::addr_of!(header).cast::<u8>(),
                locked.cast::<u8>(),
                header_size,
            );
            ptr::copy_nonoverlapping(
                utf16_units.as_ptr().cast::<u8>(),
                locked.cast::<u8>().add(header_size),
                payload_bytes,
            );
            GlobalUnlock(hglobal);
        }

        let Some(_clip_guard) = ClipboardGuard::open() else {
            return Err(ClipboardError::WriteFailed(
                "Windows 打开系统剪贴板失败".to_string(),
            ));
        };
        if unsafe { EmptyClipboard() } == 0 {
            return Err(ClipboardError::WriteFailed(
                "Windows 清空系统剪贴板失败".to_string(),
            ));
        }
        let set_result = unsafe { SetClipboardData(CF_HDROP, hglobal) };
        if set_result.is_null() {
            return Err(ClipboardError::WriteFailed(
                "Windows 写入 CF_HDROP 文件剪贴板失败".to_string(),
            ));
        }
        // `SetClipboardData` 成功后由操作系统接管 `hglobal`，禁止再次 `GlobalFree`。
        mem_guard.disarm();
        Ok(())
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
mod platform {
    //! 非 macOS/Windows 平台的安全兜底实现。

    use std::path::PathBuf;

    use crate::backend::{ClipboardError, ClipboardResult};

    /// 非 macOS/Windows 平台暂不支持原生变化序号，返回 `None` 触发摘要判重兜底。
    pub(super) fn native_clipboard_sequence() -> Option<u64> {
        None
    }

    /// 非 macOS/Windows 平台兜底返回 `false`。
    pub(super) fn is_native_clipboard_concealed() -> bool {
        false
    }

    /// 非 macOS/Windows 平台兜底返回 `None`。
    pub(super) fn frontmost_app_identifier() -> Option<String> {
        None
    }

    /// 非 macOS/Windows 平台兜底返回空文件列表。
    pub(super) fn read_native_clipboard_files() -> Vec<PathBuf> {
        Vec::new()
    }

    /// 非 macOS/Windows 平台兜底返回 `None`。
    pub(super) fn read_native_clipboard_png_bytes() -> Option<Vec<u8>> {
        None
    }

    /// 非 macOS/Windows 平台暂不支持原生文件剪贴板写入。
    pub(super) fn write_native_clipboard_files(_paths: &[PathBuf]) -> ClipboardResult<()> {
        Err(ClipboardError::Unavailable(
            "当前平台暂不支持原生文件剪贴板写入".to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 辅助：将 UTF-8 字符串按 Windows UTF-16 逻辑剥离扩展前缀后还原为字符串。
    fn strip_prefix_str(input: &str) -> String {
        let wide: Vec<u16> = input.encode_utf16().collect();
        let cleaned = strip_windows_extended_prefix_wide(&wide);
        String::from_utf16_lossy(&cleaned)
    }

    #[test]
    fn windows_dword_concealed_policy_is_fail_closed() {
        // 格式不存在时不应判定为隐藏。
        assert!(!evaluate_windows_dword_flag_concealed(false, None));
        assert!(!evaluate_windows_dword_flag_concealed(false, Some(0)));
        assert!(!evaluate_windows_dword_flag_concealed(false, Some(1)));

        // 格式存在且明确允许（非零，如 1）时放行。
        assert!(!evaluate_windows_dword_flag_concealed(true, Some(1)));
        assert!(!evaluate_windows_dword_flag_concealed(true, Some(2)));

        // 格式存在且值为 0 时必须拦截。
        assert!(evaluate_windows_dword_flag_concealed(true, Some(0)));

        // 安全红线 fail-closed：格式存在但无法打开剪贴板或无法读取 DWORD 时必须视为隐藏拦截。
        assert!(evaluate_windows_dword_flag_concealed(true, None));
    }

    #[test]
    fn windows_extended_path_prefixes_are_stripped_for_cf_hdrop() {
        assert_eq!(
            strip_prefix_str(r"\\?\C:\Users\alice\report.pdf"),
            r"C:\Users\alice\report.pdf"
        );
        assert_eq!(
            strip_prefix_str(r"\\?\UNC\fileserver\share\demo.zip"),
            r"\\fileserver\share\demo.zip"
        );
        assert_eq!(
            strip_prefix_str(r"\\?\unc\NAS\Public\中文文件.txt"),
            r"\\NAS\Public\中文文件.txt"
        );
        assert_eq!(
            strip_prefix_str(r"D:\normal\path\photo.png"),
            r"D:\normal\path\photo.png"
        );
        assert_eq!(
            strip_prefix_str(r"\\already-unc\share\a.bin"),
            r"\\already-unc\share\a.bin"
        );
    }
}
