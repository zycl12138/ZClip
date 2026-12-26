//! 跨平台开机静默自启动管理模块（macOS LaunchAgent / Windows 注册表 Run / Linux XDG Autostart）。
//!
//! 设计要点：
//! - 零重型插件依赖，直接调用系统原生机制；
//! - 开机自启动统一附带 `--hidden`（及 macOS 环境变量 `ZCLIP_START_HIDDEN=1`），
//!   确保开机后以纯 Rust 系统托盘静默常驻，不弹主窗口、零闲置 WebView 内存占用。

use std::path::Path;
#[cfg(not(target_os = "windows"))]
use std::path::PathBuf;

/// macOS LaunchAgent 标识名。
#[cfg(any(target_os = "macos", test))]
const MACOS_LAUNCH_AGENT_LABEL: &str = "com.zclip.desktop";

/// Windows 注册表开机启动项名称。
#[cfg(target_os = "windows")]
const WINDOWS_RUN_VALUE_NAME: &str = "ZClip";

/// 查询当前系统开机自启动是否已启用，并校验配置指向的可执行文件仍然存在。
pub fn is_auto_start_enabled() -> bool {
    #[cfg(target_os = "macos")]
    {
        macos_plist_path()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|content| extract_macos_plist_exe(&content))
            .is_some_and(|exe| Path::new(&exe).is_file())
    }
    #[cfg(target_os = "windows")]
    {
        windows_is_enabled()
    }
    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    {
        linux_desktop_entry_path()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|content| extract_linux_desktop_exe(&content))
            .is_some_and(|exe| Path::new(&exe).is_file())
    }
}

/// 启用或关闭当前操作系统的登录静默自启动。
pub fn set_auto_start_enabled(enabled: bool) -> Result<(), String> {
    let exe_path =
        std::env::current_exe().map_err(|e| format!("无法获取当前可执行文件路径: {e}"))?;
    set_auto_start_for_exe(enabled, &exe_path)
}

/// 使用指定可执行文件路径设置开机自启动状态（便于平台实现复用）。
fn set_auto_start_for_exe(enabled: bool, exe_path: &Path) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        let plist_path =
            macos_plist_path().ok_or_else(|| "无法定位 macOS LaunchAgents 目录".to_string())?;
        if enabled {
            if let Some(parent) = plist_path.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("创建 LaunchAgents 目录失败: {e}"))?;
            }
            let xml = render_macos_launch_agent_plist(exe_path);
            std::fs::write(&plist_path, xml)
                .map_err(|e| format!("写入 macOS 开机自启配置失败: {e}"))?;
        } else if plist_path.exists() {
            std::fs::remove_file(&plist_path)
                .map_err(|e| format!("移除 macOS 开机自启配置失败: {e}"))?;
        }
        Ok(())
    }

    #[cfg(target_os = "windows")]
    {
        windows_set_enabled(enabled, exe_path)
    }

    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    {
        let entry_path =
            linux_desktop_entry_path().ok_or_else(|| "无法定位 XDG autostart 目录".to_string())?;
        if enabled {
            if let Some(parent) = entry_path.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("创建 autostart 目录失败: {e}"))?;
            }
            let content = render_linux_desktop_entry(exe_path);
            std::fs::write(&entry_path, content)
                .map_err(|e| format!("写入 Linux 开机自启文件失败: {e}"))?;
        } else if entry_path.exists() {
            std::fs::remove_file(&entry_path)
                .map_err(|e| format!("删除 Linux 开机自启文件失败: {e}"))?;
        }
        Ok(())
    }
}

/// 返回 macOS LaunchAgent plist 文件路径。
#[cfg(target_os = "macos")]
fn macos_plist_path() -> Option<PathBuf> {
    dirs::home_dir().map(|home| {
        home.join("Library")
            .join("LaunchAgents")
            .join(format!("{MACOS_LAUNCH_AGENT_LABEL}.plist"))
    })
}

/// 返回 Linux XDG autostart `.desktop` 文件路径。
#[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
fn linux_desktop_entry_path() -> Option<PathBuf> {
    dirs::config_dir().map(|cfg| cfg.join("autostart").join("zclip.desktop"))
}

/// 渲染 macOS LaunchAgent XML 文本（静默后台启动）。
#[cfg(any(target_os = "macos", test))]
pub(crate) fn render_macos_launch_agent_plist(exe_path: &Path) -> String {
    let escaped = xml_escape(&exe_path.to_string_lossy());
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{MACOS_LAUNCH_AGENT_LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{escaped}</string>
    <string>--hidden</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>ZCLIP_START_HIDDEN</key>
    <string>1</string>
  </dict>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <false/>
</dict>
</plist>
"#
    )
}

/// 渲染 Linux XDG `.desktop` 开机自启文件。
#[cfg(any(all(not(target_os = "macos"), not(target_os = "windows")), test))]
pub(crate) fn render_linux_desktop_entry(exe_path: &Path) -> String {
    let escaped = exe_path.to_string_lossy().replace('"', "\\\"");
    format!(
        "[Desktop Entry]\nType=Application\nName=ZClip\nComment=ZClip E2EE Clipboard\nExec=\"{escaped}\" --hidden\nTerminal=false\nX-GNOME-Autostart-enabled=true\n"
    )
}

/// 构造 Windows `HKCU\...\Run` 注册表启动命令行字符串。
#[cfg(any(target_os = "windows", test))]
pub(crate) fn format_windows_run_command(exe_path: &Path) -> String {
    let raw = exe_path.to_string_lossy();
    let trimmed = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    format!("\"{trimmed}\" --hidden")
}

/// XML 特殊字符转义。
#[cfg(any(target_os = "macos", test))]
fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// XML 特殊字符反转义。
#[cfg(any(target_os = "macos", test))]
fn xml_unescape(input: &str) -> String {
    input
        .replace("&apos;", "'")
        .replace("&quot;", "\"")
        .replace("&gt;", ">")
        .replace("&lt;", "<")
        .replace("&amp;", "&")
}

/// 从 macOS LaunchAgent plist 文本中提取 `ProgramArguments` 首项可执行文件路径。
#[cfg(any(target_os = "macos", test))]
pub(crate) fn extract_macos_plist_exe(plist_content: &str) -> Option<String> {
    let key_idx = plist_content.find("<key>ProgramArguments</key>")?;
    let after_key = &plist_content[key_idx..];
    let array_idx = after_key.find("<array>")?;
    let after_array = &after_key[array_idx..];
    let str_start = after_array.find("<string>")? + "<string>".len();
    let rest = &after_array[str_start..];
    let str_end = rest.find("</string>")?;
    let raw = rest[..str_end].trim();
    if raw.is_empty() {
        return None;
    }
    Some(xml_unescape(raw))
}

/// 从 Linux XDG `.desktop` 文件中提取 `Exec=` 指向的可执行文件路径。
#[cfg(any(all(not(target_os = "macos"), not(target_os = "windows")), test))]
pub(crate) fn extract_linux_desktop_exe(desktop_content: &str) -> Option<String> {
    for line in desktop_content.lines() {
        let trimmed = line.trim();
        if let Some(exec_val) = trimmed.strip_prefix("Exec=") {
            let val = exec_val.trim();
            if let Some(rest) = val.strip_prefix('"') {
                // 处理带双引号的可执行路径（兼容转义双引号）。
                let mut out = String::new();
                let mut chars = rest.chars();
                while let Some(c) = chars.next() {
                    if c == '\\' {
                        if let Some(next) = chars.next() {
                            out.push(next);
                        }
                    } else if c == '"' {
                        break;
                    } else {
                        out.push(c);
                    }
                }
                if !out.is_empty() {
                    return Some(out);
                }
            } else if let Some(first) = val.split_whitespace().next() {
                if !first.is_empty() {
                    return Some(first.to_string());
                }
            }
        }
    }
    None
}

/// 从 Windows `Run` 注册表命令行值中解析可执行文件路径。
#[cfg(any(target_os = "windows", test))]
pub(crate) fn extract_windows_run_exe(run_cmd: &str) -> Option<String> {
    let trimmed = run_cmd.trim().trim_end_matches('\0').trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('"') {
        let end_quote = rest.find('"')?;
        let exe = rest[..end_quote].trim();
        if exe.is_empty() {
            return None;
        }
        Some(exe.to_string())
    } else {
        trimmed
            .split_whitespace()
            .next()
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    }
}

/// 查询 Windows 当前用户 `Run` 注册表是否包含 ZClip 启动项且指向的可执行文件仍然存在。
#[cfg(target_os = "windows")]
fn windows_is_enabled() -> bool {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ, REG_SZ,
    };

    let subkey = to_wide_nul(r"Software\Microsoft\Windows\CurrentVersion\Run");
    let value_name = to_wide_nul(WINDOWS_RUN_VALUE_NAME);
    let mut hkey: HKEY = std::ptr::null_mut();
    let open_rc =
        unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) };
    if open_rc != ERROR_SUCCESS {
        return false;
    }

    let mut value_type: u32 = 0;
    let mut data_len: u32 = 0;
    let size_rc = unsafe {
        RegQueryValueExW(
            hkey,
            value_name.as_ptr(),
            std::ptr::null_mut(),
            &mut value_type,
            std::ptr::null_mut(),
            &mut data_len,
        )
    };
    if size_rc != ERROR_SUCCESS || data_len == 0 || value_type != REG_SZ {
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        return false;
    }

    let u16_len = (data_len as usize).div_ceil(std::mem::size_of::<u16>());
    let mut buf = vec![0u16; u16_len];
    let mut read_len = data_len;
    let read_rc = unsafe {
        RegQueryValueExW(
            hkey,
            value_name.as_ptr(),
            std::ptr::null_mut(),
            &mut value_type,
            buf.as_mut_ptr().cast::<u8>(),
            &mut read_len,
        )
    };
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    if read_rc != ERROR_SUCCESS || read_len == 0 {
        return false;
    }

    let valid_u16 = (read_len as usize) / std::mem::size_of::<u16>();
    let cmd = String::from_utf16_lossy(&buf[..valid_u16.min(buf.len())]);
    extract_windows_run_exe(&cmd).is_some_and(|exe| Path::new(&exe).is_file())
}

/// 写入或删除 Windows 当前用户 `Run` 注册表启动项（不弹窗、不启动外部进程）。
#[cfg(target_os = "windows")]
fn windows_set_enabled(enabled: bool, exe_path: &Path) -> Result<(), String> {
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyW, RegDeleteValueW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
        REG_SZ,
    };

    let subkey = to_wide_nul(r"Software\Microsoft\Windows\CurrentVersion\Run");
    let value_name = to_wide_nul(WINDOWS_RUN_VALUE_NAME);
    let mut hkey: HKEY = std::ptr::null_mut();
    let rc = unsafe { RegCreateKeyW(HKEY_CURRENT_USER, subkey.as_ptr(), &mut hkey) };
    if rc != ERROR_SUCCESS {
        return Err(format!("打开 Windows 开机自启注册表失败（错误码 {rc}）"));
    }

    let op_res = if enabled {
        let cmd = to_wide_nul(&format_windows_run_command(exe_path));
        let byte_len = (cmd.len() * std::mem::size_of::<u16>()) as u32;
        let set_rc = unsafe {
            RegSetValueExW(
                hkey,
                value_name.as_ptr(),
                0,
                REG_SZ,
                cmd.as_ptr().cast::<u8>(),
                byte_len,
            )
        };
        if set_rc == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(format!(
                "写入 Windows 开机自启注册表失败（错误码 {set_rc}）"
            ))
        }
    } else {
        let del_rc = unsafe { RegDeleteValueW(hkey, value_name.as_ptr()) };
        if del_rc == ERROR_SUCCESS || del_rc == ERROR_FILE_NOT_FOUND {
            Ok(())
        } else {
            Err(format!(
                "删除 Windows 开机自启注册表失败（错误码 {del_rc}）"
            ))
        }
    };

    unsafe {
        let _ = RegCloseKey(hkey);
    }
    op_res
}

/// 将 UTF-8 字符串编码为以 `\0` 结尾的 UTF-16 宽字符切片。
#[cfg(target_os = "windows")]
fn to_wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_and_extracts_silent_hidden_autostart_configs() {
        let mac_path = "/Applications/ZClip & Co.app/Contents/MacOS/zclip-desktop";
        let plist = render_macos_launch_agent_plist(Path::new(mac_path));
        assert!(plist.contains("ZClip &amp; Co.app"));
        assert!(plist.contains("--hidden"));
        assert!(plist.contains("ZCLIP_START_HIDDEN"));
        assert_eq!(extract_macos_plist_exe(&plist).as_deref(), Some(mac_path));

        let linux_path = "/usr/local/bin/zclip-desktop";
        let desktop = render_linux_desktop_entry(Path::new(linux_path));
        assert!(desktop.contains("Exec=\"/usr/local/bin/zclip-desktop\" --hidden"));
        assert_eq!(
            extract_linux_desktop_exe(&desktop).as_deref(),
            Some(linux_path)
        );

        let win_cmd = format_windows_run_command(Path::new(r"\\?\C:\Tools\zclip-desktop.exe"));
        assert_eq!(win_cmd, "\"C:\\Tools\\zclip-desktop.exe\" --hidden");
        assert_eq!(
            extract_windows_run_exe(&win_cmd).as_deref(),
            Some(r"C:\Tools\zclip-desktop.exe")
        );
        assert_eq!(extract_windows_run_exe(""), None);
    }
}
