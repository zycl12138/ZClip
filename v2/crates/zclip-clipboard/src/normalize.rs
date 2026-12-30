//! 剪贴板快照分类、多格式图片标准化与来源应用黑名单匹配模块。
//!
//! 规则：
//! - 隐藏项（`is_concealed == true`）或空内容直接返回 `None`；
//! - 图片优先转为 PNG 字节，严格校验宽高、64 MiB 解码内存预算与 32 MiB 体积上限；
//! - 支持将 PNG / JPEG / WebP / GIF / BMP 原始字节解码校验并标准化为 PNG，使用 `.into_rgba8()` 消除二次深拷贝；
//! - 文本通过 [`url::Url::parse`] 判定是否为带有效主机名的 `http`/`https` 链接
//!   （如 `https://` 空主机、非 HTTP(S) 协议或包含空白的多行文本均按普通文本处理）；
//! - 内建常见密码管理器默认排除列表，规范化去除空格/连字符/下划线及 `.exe` 后缀后做词边界与段匹配；
//! - 启动阶段采集（`is_startup == true`）强制 `realtime_eligible = false`，
//!   绝不触发对端自动写入系统剪贴板。

use std::io::Cursor;

use image::{ImageFormat, ImageReader};
use tracing::warn;
use url::Url;
use zclip_protocol::delivery::ClipboardPayload;

use crate::backend::{
    encode_rgba_to_png, image_decode_limits, validate_dimensions, ClipboardError, ClipboardResult,
    ClipboardSnapshot, RawRgbaImage, MAX_CLIPBOARD_PNG_BYTES,
};

/// 触发全小写变体前缀匹配（如 `"keepass"` 匹配 `"keepassxc.exe"`）的最小规范化模式长度，
/// 防止较短词（如 `"pass"`、`"code"`）误杀 `"passport.exe"` 等普通工具。
const MIN_PREFIX_MATCH_PATTERN_LEN: usize = 6;

/// 内建默认排除同步的密码管理器与隐私应用关键字列表。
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

/// 判断剪贴板来源应用是否命中排除黑名单（规范化词边界与段匹配）。
///
/// 匹配规则：
/// - 忽略大小写，自动剥离 `.exe` 后缀并折叠空格、连字符 `-` 与下划线 `_`；
/// - 将 `source_app` 按括号/路径拆分为独立段（如 `"1Password"` 与 `"com.1password.1password"`），
///   在完整段、点分段、驼峰/分隔符连续词序列边界上精确匹配；
/// - 长度不少于 6 字符的规范化模式额外允许段/词前缀匹配（覆盖 `"keepass"` -> `"keepassxc.exe"`、
///   `"keychain"` -> `"com.apple.keychainaccess"` 等全小写紧凑命名），同时避免 `"pass"` 误杀 `"compass.exe"`、`"bypass.exe"`；
/// - 当 `source_app` 为 `None` 或空白时返回 `false`；黑名单中的空串条目会被自动忽略。
pub fn is_app_excluded(source_app: Option<&str>, excluded: &[String]) -> bool {
    let Some(app) = source_app.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };

    // 预拆分来源应用的顶层段（如 `"Proton Pass (me.proton.pass)"` -> `["Proton Pass", "me.proton.pass"]`）。
    let segments: Vec<&str> = app
        .split(['(', ')', '/', '\\'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if segments.is_empty() {
        return false;
    }

    excluded.iter().any(|pattern| {
        let norm_pattern = normalize_app_identifier(pattern);
        !norm_pattern.is_empty()
            && segments
                .iter()
                .any(|segment| segment_matches_pattern(segment, &norm_pattern))
    })
}

/// 规范化应用名或黑名单条目：去除首尾空白、转小写、剥离末尾 `.exe` 后缀并移除空格、`-` 与 `_`。
fn normalize_app_identifier(raw: &str) -> String {
    let stripped = strip_exe_suffix(raw.trim());
    stripped
        .chars()
        .filter(|ch| !ch.is_whitespace() && *ch != '-' && *ch != '_')
        .flat_map(char::to_lowercase)
        .collect()
}

/// 剥离字符串末尾不区分大小写的 `.exe` 后缀。
fn strip_exe_suffix(input: &str) -> &str {
    if input.len() >= 4 && input[input.len() - 4..].eq_ignore_ascii_case(".exe") {
        &input[..input.len() - 4]
    } else {
        input
    }
}

/// 判断单个来源应用分段是否匹配已规范化的黑名单模式。
fn segment_matches_pattern(segment: &str, norm_pattern: &str) -> bool {
    let clean_segment = strip_exe_suffix(segment.trim());
    if clean_segment.is_empty() {
        return false;
    }

    // 1. 完整段折叠后精确匹配（例如 `"ProtonPass.exe"` / `"proton-pass"` / `"com.1password.1password"`）。
    let collapsed = normalize_app_identifier(clean_segment);
    if collapsed == norm_pattern {
        return true;
    }
    if norm_pattern.len() >= MIN_PREFIX_MATCH_PATTERN_LEN && collapsed.starts_with(norm_pattern) {
        return true;
    }

    // 2. 按点号拆分为 Bundle ID 子段逐段校验（例如 `"com.apple.keychainaccess"`）。
    for dot_part in clean_segment.split('.').filter(|s| !s.is_empty()) {
        let dot_collapsed = normalize_app_identifier(dot_part);
        if dot_collapsed == norm_pattern {
            return true;
        }
        if norm_pattern.len() >= MIN_PREFIX_MATCH_PATTERN_LEN
            && dot_collapsed.starts_with(norm_pattern)
        {
            return true;
        }
    }

    // 3. 按分隔符、驼峰及字母/数字边界切词，检查任意连续词序列拼接后是否精确命中
    //    （覆盖 `"Proton Pass Desktop"`、`"KeePassXC"`、`"mysecretvault-app"`、`"1Password7"`）。
    let words = split_identifier_words(clean_segment);
    if words.is_empty() {
        return false;
    }
    let mut joined = String::new();
    for start in 0..words.len() {
        joined.clear();
        for word in &words[start..] {
            joined.push_str(word);
            if joined == norm_pattern {
                return true;
            }
            if joined.len() >= norm_pattern.len() {
                break;
            }
        }
    }
    false
}

/// 将应用名段按分隔符（空白/`-`/`_`/`.`）、驼峰大小写切换与字母/数字切换切分为小写词序列。
fn split_identifier_words(input: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut prev_char: Option<char> = None;

    for ch in input.chars() {
        if ch.is_whitespace() || ch == '-' || ch == '_' || ch == '.' {
            if !current.is_empty() {
                words.push(std::mem::take(&mut current));
            }
            prev_char = None;
            continue;
        }

        let is_boundary = match prev_char {
            Some(prev) => {
                // 小写/数字 -> 大写（如 `Kee` | `Pass`、`Proton` | `Pass`、`Pass` | `XC`）
                ((prev.is_lowercase() || prev.is_ascii_digit()) && ch.is_uppercase())
                    // 字母 -> 数字（如 `Password` | `7`）或数字 -> 字母（如 `1` | `password`）
                    || (prev.is_alphabetic() && ch.is_ascii_digit())
                    || (prev.is_ascii_digit() && ch.is_alphabetic())
            }
            None => false,
        };

        if is_boundary && !current.is_empty() {
            words.push(std::mem::take(&mut current));
        }

        for lower in ch.to_lowercase() {
            current.push(lower);
        }
        prev_char = Some(ch);
    }

    if !current.is_empty() {
        words.push(current);
    }
    words
}

/// 将任意受支持的原始图片字节（PNG / JPEG / WebP / GIF / BMP）校验尺寸并标准化为 PNG。
///
/// 解码前先检查输入体积上限、图片格式与文件头宽高，并施加统一解码内存与尺寸限额（最大宽高 16384、最大分配 64 MiB），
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

    // 3. 施加统一解码器硬内存与尺寸限额后执行完整解码，并使用 `into_rgba8()` 消除二次像素深拷贝。
    let mut decoder = ImageReader::with_format(Cursor::new(raw), format);
    decoder.limits(image_decode_limits());

    let dyn_img = decoder
        .decode()
        .map_err(|e| ClipboardError::ImageCodec(format!("解码图片失败: {e}")))?;
    let rgba = dyn_img.into_rgba8();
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

/// 判断字符是否为需要从纯文本粘贴中剥离的不可见零宽或格式控制字符。
#[inline]
fn is_invisible_zero_width_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}' // 软连字符（Soft Hyphen）
            | '\u{200B}' // 零宽空格（Zero Width Space）
            | '\u{200C}' // 零宽非连接符（Zero Width Non-Joiner）
            | '\u{200D}' // 零宽连接符（Zero Width Joiner）
            | '\u{200E}' // 从左到右标记（LTR Mark）
            | '\u{200F}' // 从右到左标记（RTL Mark）
            | '\u{2060}' // 词连接符（Word Joiner）
            | '\u{FEFF}' // 零宽无断空格 / BOM
    )
}

/// 将富文本或网页复制来源的文本清洗为干净的纯文本粘贴内容。
///
/// 清洗规则：
/// - 统一换行符：将 `\r\n`、独立 `\r` 及 Unicode 行/段分隔符（`\u{2028}`、`\u{2029}`）统一为 `\n`；
/// - 剥离常见不可见零宽字符（如 BOM `\u{FEFF}`、零宽空格 `\u{200B}`、零宽连接符等）；
/// - 去除首尾多余的空行（含仅由空白字符组成的行），同时完整保留正文各行的缩进与正文内部的空行结构。
pub fn strip_for_plain_text_paste(text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }

    let mut normalized = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\r' => {
                // 将 CRLF 折叠为单个 LF，独立 CR 同样转换为 LF。
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                normalized.push('\n');
            }
            '\u{2028}' | '\u{2029}' => normalized.push('\n'),
            c if is_invisible_zero_width_char(c) => {}
            c => normalized.push(c),
        }
    }

    let lines: Vec<&str> = normalized.split('\n').collect();
    let Some(first_non_blank) = lines.iter().position(|line| !line.trim().is_empty()) else {
        return String::new();
    };
    let last_non_blank = lines
        .iter()
        .rposition(|line| !line.trim().is_empty())
        .unwrap_or(first_non_blank);

    lines[first_non_blank..=last_non_blank].join("\n")
}
