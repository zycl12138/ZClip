//! 轻量级系统脱敏通知模块。
//!
//! 安全红线：
//! - 系统通知弹窗绝不允许出现剪贴板明文正文、链接细节、私钥或连接密码；
//! - 仅推送经过严格清洗的脱敏事件提示（例如“收到来自 Mac 的 2 个文件”或“新设备已加入同步组”）；
//! - 全部发送逻辑在后台异步触发且非阻塞，通知失败静默降级绝不影响主业务。

use tracing::debug;

/// 清洗并截断通知文案，移除换行与潜在脚本注入字符。
pub fn sanitize_notification_text(raw: &str, max_chars: usize) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| match c {
            '\r' | '\n' | '\t' => ' ',
            '"' | '\'' | '\\' | '`' | '$' => ' ',
            c if c.is_control() => ' ',
            other => other,
        })
        .collect();
    cleaned
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(max_chars)
        .collect()
}

/// 异步触发一条脱敏系统通知（受设置项 `enabled` 开关保护）。
pub fn send_redacted_notification(enabled: bool, title: &str, body: &str) {
    if !enabled {
        return;
    }
    let safe_title = sanitize_notification_text(title, 48);
    let safe_body = sanitize_notification_text(body, 120);
    if safe_title.is_empty() || safe_body.is_empty() {
        return;
    }

    // 放到独立短生命周期线程执行，避免阻塞 Tokio 或 Tauri 主线程。
    let _ = std::thread::Builder::new()
        .name("zclip-notify".to_string())
        .spawn(move || {
            dispatch_platform_notification(&safe_title, &safe_body);
        });
}

/// 按目标操作系统调用原生轻量通知接口。
fn dispatch_platform_notification(title: &str, body: &str) {
    #[cfg(target_os = "macos")]
    {
        let script = format!("display notification \"{body}\" with title \"{title}\"");
        let res = std::process::Command::new("/usr/bin/osascript")
            .arg("-e")
            .arg(script)
            .output();
        if let Err(err) = res {
            debug!(error = %err, "发送 macOS 系统通知失败（已静默忽略）");
        }
    }

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let ps = format!(
            "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] > $null; \
             $t = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02); \
             $n = $t.GetElementsByTagName('text'); \
             $n.Item(0).AppendChild($t.CreateTextNode('{title}')) > $null; \
             $n.Item(1).AppendChild($t.CreateTextNode('{body}')) > $null; \
             $toast = [Windows.UI.Notifications.ToastNotification]::new($t); \
             [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('ZClip').Show($toast)"
        );
        let res = std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-Command",
                &ps,
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        if let Err(err) = res {
            debug!(error = %err, "发送 Windows 系统通知失败（已静默忽略）");
        }
    }

    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    {
        let res = std::process::Command::new("notify-send")
            .arg(title)
            .arg(body)
            .output();
        if let Err(err) = res {
            debug!(error = %err, "发送 Linux 系统通知失败（已静默忽略）");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_strips_control_quotes_and_truncates() {
        let out = sanitize_notification_text("收到\n来自 \"Mac\" 的 `1` 个文件\\$test", 64);
        assert!(!out.contains('\n'));
        assert!(!out.contains('"'));
        assert!(!out.contains('`'));
        assert!(!out.contains('\\'));
        assert!(!out.contains('$'));
        assert!(out.contains("收到"));
    }
}
