//! 轻量级系统脱敏通知模块。
//!
//! 安全红线：
//! - 系统通知弹窗绝不允许出现剪贴板明文正文、链接细节、私钥或连接密码；
//! - 仅推送经过严格清洗的脱敏事件提示（例如“收到来自 Mac 的 2 个文件”或“新设备已加入同步组”）；
//! - 全部发送逻辑在后台异步触发且非阻塞，通知失败静默降级绝不影响主业务。

use std::sync::mpsc::{self, SyncSender};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use tracing::debug;

/// 通知后台有界队列容量，防止批量接收文件时无限堆积或创建线程。
const NOTIFY_QUEUE_CAPACITY: usize = 8;

/// 连续两次系统通知的最小节流间隔，避免短时间刷屏。
const NOTIFY_MIN_INTERVAL: Duration = Duration::from_millis(1200);

/// 延迟初始化的单后台通知工作线程通道句柄。
static NOTIFY_SENDER: OnceLock<SyncSender<(String, String)>> = OnceLock::new();

/// 获取或启动唯一的后台脱敏通知分发通道（永不无限 `thread::spawn`）。
fn notification_sender() -> &'static SyncSender<(String, String)> {
    NOTIFY_SENDER.get_or_init(|| {
        let (tx, rx) = mpsc::sync_channel::<(String, String)>(NOTIFY_QUEUE_CAPACITY);
        let _ = std::thread::Builder::new()
            .name("zclip-notify-worker".to_string())
            .spawn(move || {
                let mut last_sent: Option<Instant> = None;
                while let Ok((mut title, mut body)) = rx.recv() {
                    // 若队列中已有更新的积压通知，合并折叠为最新一条，避免批量收文件连续弹窗。
                    while let Ok(newer) = rx.try_recv() {
                        title = newer.0;
                        body = newer.1;
                    }
                    if let Some(prev) = last_sent {
                        let elapsed = prev.elapsed();
                        if elapsed < NOTIFY_MIN_INTERVAL {
                            std::thread::sleep(NOTIFY_MIN_INTERVAL - elapsed);
                        }
                    }
                    dispatch_platform_notification(&title, &body);
                    last_sent = Some(Instant::now());
                }
            });
        tx
    })
}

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

/// 异步触发一条脱敏系统通知（受设置项 `enabled` 开关与有界单工作线程节流保护）。
pub fn send_redacted_notification(enabled: bool, title: &str, body: &str) {
    if !enabled {
        return;
    }
    let safe_title = sanitize_notification_text(title, 48);
    let safe_body = sanitize_notification_text(body, 120);
    if safe_title.is_empty() || safe_body.is_empty() {
        return;
    }

    // 非阻塞投递到有界单通道；队列满时安全丢弃，绝不阻塞主线程或无限创建线程。
    let _ = notification_sender().try_send((safe_title, safe_body));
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
        // 使用 `--` 分隔符防止 `-` 开头的通知标题被 notify-send 误解析为命令行选项。
        let res = std::process::Command::new("notify-send")
            .arg("--")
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
