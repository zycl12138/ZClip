//! 剪贴板快照分类与标准化模块。
//!
//! 规则：
//! - 隐藏项（`is_concealed == true`）或空内容直接返回 `None`；
//! - 图片优先转为 PNG 字节，严格校验宽高与 32 MiB 体积上限；
//! - 文本通过 [`url::Url::parse`] 判定是否为带有效主机名的 `http`/`https` 链接
//!   （如 `https://` 空主机、非 HTTP(S) 协议或包含空白的多行文本均按普通文本处理）；
//! - 启动阶段采集（`is_startup == true`）强制 `realtime_eligible = false`，
//!   绝不触发对端自动写入系统剪贴板。

use tracing::warn;
use url::Url;
use zclip_protocol::delivery::ClipboardPayload;

use crate::backend::{encode_rgba_to_png, ClipboardSnapshot, MAX_CLIPBOARD_PNG_BYTES};

/// 将原始剪贴板快照分类并标准化为协议层 [`ClipboardPayload`]。
///
/// 当快照为密码管理器隐藏项、空内容或超出安全限制的畸形图片时返回 `None`。
pub fn classify_and_normalize(
    snapshot: ClipboardSnapshot,
    is_startup: bool,
) -> Option<ClipboardPayload> {
    if snapshot.is_concealed {
        return None;
    }

    let realtime_eligible = !is_startup;

    // 1. 图片优先编码为标准 PNG 并校验尺寸与 32 MiB 上限。
    if let Some(raw_image) = snapshot.image_rgba {
        match encode_rgba_to_png(&raw_image) {
            Ok(png_bytes)
                if !png_bytes.is_empty() && png_bytes.len() <= MAX_CLIPBOARD_PNG_BYTES =>
            {
                return Some(ClipboardPayload::image_png(
                    png_bytes,
                    raw_image.width,
                    raw_image.height,
                    realtime_eligible,
                ));
            }
            Ok(_) => {
                warn!("编码后的 PNG 字节为空或超出上限，已抑制该剪贴板图片");
                return None;
            }
            Err(err) => {
                warn!(error = %err, "剪贴板图片校验或 PNG 编码失败，已抑制");
                return None;
            }
        }
    }

    // 2. 处理文本与 HTTP/HTTPS 链接。
    let text = snapshot.text?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }

    if is_valid_http_link(trimmed) {
        Some(ClipboardPayload::link(trimmed, realtime_eligible))
    } else {
        Some(ClipboardPayload::text(text, realtime_eligible))
    }
}

/// 判定已去除首尾空白的字符串是否为带有效主机名的 `http` 或 `https` 链接。
///
/// 与既有 macOS/Dart 平台语义严格对齐：
/// - 仅接受 `http` 与 `https` 协议；
/// - 必须包含非空主机名（如 `https://`、`http:///path` 必须判定为 `false`）；
/// - 内部不能含空白字符或换行，避免将多行段落误判为单个链接。
pub fn is_valid_http_link(trimmed: &str) -> bool {
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        return false;
    }
    // 严格要求以 `http://` 或 `https://` 开头且紧随其后不能是空主机分隔符（防范 WHATWG 把 `https:///path` 误判为 host=`path`）。
    let after_scheme = if let Some(rest) = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
    {
        rest
    } else if let Some(rest) = trimmed
        .get(..8)
        .filter(|p| p.eq_ignore_ascii_case("https://"))
        .map(|_| &trimmed[8..])
        .or_else(|| {
            trimmed
                .get(..7)
                .filter(|p| p.eq_ignore_ascii_case("http://"))
                .map(|_| &trimmed[7..])
        })
    {
        rest
    } else {
        return false;
    };
    if after_scheme.is_empty()
        || after_scheme.starts_with('/')
        || after_scheme.starts_with('?')
        || after_scheme.starts_with('#')
    {
        return false;
    }

    let Ok(parsed) = Url::parse(trimmed) else {
        return false;
    };
    let is_http_scheme = matches!(parsed.scheme(), "http" | "https");
    let has_non_empty_host = parsed.host_str().is_some_and(|host| !host.is_empty());
    is_http_scheme && has_non_empty_host
}
