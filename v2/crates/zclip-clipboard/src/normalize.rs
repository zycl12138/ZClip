//! 剪贴板快照分类、多格式图片标准化与来源应用黑名单匹配模块。
//!
//! 规则：
//! - 隐藏项（`is_concealed == true`）或空内容直接返回 `None`；
//! - 图片优先转为 PNG 字节，严格校验宽高与 32 MiB 体积上限；
//! - 支持将 PNG / JPEG / WebP / GIF / BMP 原始字节解码校验并标准化为 PNG；
//! - 文本通过 [`url::Url::parse`] 判定是否为带有效主机名的 `http`/`https` 链接
//!   （如 `https://` 空主机、非 HTTP(S) 协议或包含空白的多行文本均按普通文本处理）；
//! - 内建常见密码管理器默认排除列表，支持不区分大小写的来源应用子串匹配；
//! - 启动阶段采集（`is_startup == true`）强制 `realtime_eligible = false`，
//!   绝不触发对端自动写入系统剪贴板。

use std::io::Cursor;

use image::{ImageFormat, ImageReader, Limits};
use tracing::warn;
use url::Url;
use zclip_protocol::delivery::ClipboardPayload;

use crate::backend::{
    encode_rgba_to_png, validate_dimensions, ClipboardError, ClipboardResult, ClipboardSnapshot,
    RawRgbaImage, MAX_CLIPBOARD_PNG_BYTES, MAX_IMAGE_DIMENSION, MAX_IMAGE_PIXELS,
};

/// 内建默认排除同步的密码管理器与隐私应用关键字列表（不区分大小写子串匹配）。
pub const DEFAULT_EXCLUDED_APPS: &[&str] = &[
    "1password",
    "bitwarden",
    "keepass",
    "keychain",
    "lastpass",
    "enpass",
    "dashlane",
    "proton pass",
];

/// 返回内建默认排除应用黑名单的可变副本（用于初始化监听器配置）。
pub fn default_excluded_apps() -> Vec<String> {
    DEFAULT_EXCLUDED_APPS
        .iter()
        .map(|item| (*item).to_string())
        .collect()
}

/// 判断剪贴板来源应用是否命中排除黑名单（不区分大小写子串匹配）。
///
/// 当 `source_app` 为 `None` 或空白时返回 `false`；黑名单中的空串条目会被自动忽略。
pub fn is_app_excluded(source_app: Option<&str>, excluded: &[String]) -> bool {
    let Some(app) = source_app.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let app_lower = app.to_lowercase();
    excluded.iter().any(|pattern| {
        let trimmed = pattern.trim();
        !trimmed.is_empty() && app_lower.contains(&trimmed.to_lowercase())
    })
}

/// 将任意受支持的原始图片字节（PNG / JPEG / WebP / GIF / BMP）校验尺寸并标准化为 PNG。
///
/// 解码前先检查输入体积上限、图片格式与文件头宽高，并施加严格解码内存预算，
/// 防范畸形头或压缩炸弹触发 OOM；返回 `(标准 PNG 字节, 宽度, 高度)`。
pub fn encode_image_bytes_to_png(raw: &[u8]) -> ClipboardResult<(Vec<u8>, u32, u32)> {
    if raw.is_empty() {
        return Err(ClipboardError::ImageCodec("图片字节数据为空".to_string()));
    }
    if raw.len() > MAX_CLIPBOARD_PNG_BYTES {
        return Err(ClipboardError::PayloadTooLarge {
            actual: raw.len(),
            max: MAX_CLIPBOARD_PNG_BYTES,
        });
    }

    // 1. 通过魔数自动识别图片格式，仅放行已启用的 PNG / JPEG / WebP / GIF / BMP。
    let guessed = ImageReader::new(Cursor::new(raw))
        .with_guessed_format()
        .map_err(|e| ClipboardError::ImageCodec(format!("识别图片格式失败: {e}")))?;
    let format = guessed
        .format()
        .ok_or_else(|| ClipboardError::ImageCodec("无法识别图片格式".to_string()))?;
    if !matches!(
        format,
        ImageFormat::Png
            | ImageFormat::Jpeg
            | ImageFormat::WebP
            | ImageFormat::Gif
            | ImageFormat::Bmp
    ) {
        return Err(ClipboardError::ImageCodec(format!(
            "不支持的图片格式: {format:?}"
        )));
    }

    // 2. 先仅读取文件头尺寸并严格校验宽高与总像素上限，拦截畸形超大尺寸图像。
    let (header_w, header_h) = guessed
        .into_dimensions()
        .map_err(|e| ClipboardError::ImageCodec(format!("解析图片尺寸失败: {e}")))?;
    let header_pixels = (header_w as u64).saturating_mul(header_h as u64);
    let expected_rgba_len = usize::try_from(header_pixels.saturating_mul(4)).unwrap_or(usize::MAX);
    validate_dimensions(header_w, header_h, expected_rgba_len)?;

    // 3. 施加解码器硬内存与尺寸限额后执行完整解码，并统一重编码为标准 PNG。
    let mut decoder = ImageReader::with_format(Cursor::new(raw), format);
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_IMAGE_DIMENSION);
    limits.max_image_height = Some(MAX_IMAGE_DIMENSION);
    limits.max_alloc = Some(
        MAX_IMAGE_PIXELS
            .saturating_mul(4)
            .saturating_add(16 * 1024 * 1024),
    );
    decoder.limits(limits);

    let dyn_img = decoder
        .decode()
        .map_err(|e| ClipboardError::ImageCodec(format!("解码图片失败: {e}")))?;
    let rgba = dyn_img.to_rgba8();
    let (width, height) = rgba.dimensions();
    let raw_image = RawRgbaImage {
        width,
        height,
        bytes: rgba.into_raw(),
    };
    let png_bytes = encode_rgba_to_png(&raw_image)?;
    Ok((png_bytes, width, height))
}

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
