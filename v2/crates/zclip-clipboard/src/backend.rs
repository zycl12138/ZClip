//! 跨平台剪贴板读写后端抽象、RGBA/PNG 编解码与系统剪贴板实现。
//!
//! 安全与性能约束：
//! - 严禁将剪贴板明文、完整敏感文件路径或像素字节写入日志或 `Debug` 输出；
//! - 单元测试通过 [`MockClipboardBackend`] 完全隔离，绝不读写本机真实剪贴板；
//! - 优先通过平台原生变化序号快路径判重，剪贴板未变化时直接跳过读取以降低空转 CPU/内存占用；
//! - PNG 编解码严格校验尺寸与体积上限（32 MiB），防范畸形图片导致内存暴涨。

use std::borrow::Cow;
use std::fmt;
use std::io::Cursor;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use image::codecs::png::{PngDecoder, PngEncoder};
use image::{ColorType, ImageDecoder, ImageEncoder};
use thiserror::Error;
use tracing::{debug, warn};
use zclip_crypto::{random_bytes, sha256};
use zclip_protocol::delivery::{ClipboardPayload, ContentKind};
use zclip_protocol::types::MAX_CIPHERTEXT_BYTES;

use crate::native;

/// 允许编码或解码的剪贴板 PNG 字节硬上限（32 MiB）。
pub const MAX_CLIPBOARD_PNG_BYTES: usize = MAX_CIPHERTEXT_BYTES;

/// 单边像素尺寸上限（防范超大畸形图像导致 OOM）。
pub const MAX_IMAGE_DIMENSION: u32 = 32_768;

/// 总像素数上限（1 亿像素，RGBA8 约 400 MiB 展开上限前即拦截）。
pub const MAX_IMAGE_PIXELS: u64 = 100_000_000;

/// 剪贴板后端读写与图片编解码错误类型（所有错误信息均脱敏，不含剪贴板正文）。
#[derive(Debug, Error)]
pub enum ClipboardError {
    /// 平台剪贴板服务暂不可用或初始化失败。
    #[error("系统剪贴板不可用: {0}")]
    Unavailable(String),

    /// 读取系统剪贴板内容失败。
    #[error("读取系统剪贴板失败: {0}")]
    ReadFailed(String),

    /// 写入系统剪贴板内容失败。
    #[error("写入系统剪贴板失败: {0}")]
    WriteFailed(String),

    /// RGBA 与 PNG 图像编解码失败。
    #[error("图片编解码失败: {0}")]
    ImageCodec(String),

    /// 图片尺寸或像素字节数不合法。
    #[error("图片尺寸或像素长度非法: {width}x{height}（实际字节数 {byte_len}）")]
    InvalidImageDimensions {
        /// 图片宽度（像素）。
        width: u32,
        /// 图片高度（像素）。
        height: u32,
        /// 实际提供的像素字节数。
        byte_len: usize,
    },

    /// 剪贴板载荷或 PNG 体积超过安全上限。
    #[error("剪贴板载荷超出体积上限: 实际 {actual} 字节，上限 {max} 字节")]
    PayloadTooLarge {
        /// 实际体积（字节）。
        actual: usize,
        /// 允许上限（字节）。
        max: usize,
    },

    /// 载荷内容不完整，无法写回系统剪贴板。
    #[error("待写回的剪贴板载荷缺少有效内容: {0}")]
    InvalidPayload(String),
}

/// 剪贴板适配层统一结果类型。
pub type ClipboardResult<T> = Result<T, ClipboardError>;

/// 原始 RGBA8 像素图像数据结构。
///
/// `Debug` 输出仅打印尺寸与字节长度，严禁输出原始像素数据。
#[derive(Clone, PartialEq, Eq)]
pub struct RawRgbaImage {
    /// 图像宽度（像素）。
    pub width: u32,
    /// 图像高度（像素）。
    pub height: u32,
    /// 行主序 RGBA8 像素字节，长度必须等于 `width * height * 4`。
    pub bytes: Vec<u8>,
}

impl fmt::Debug for RawRgbaImage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawRgbaImage")
            .field("width", &self.width)
            .field("height", &self.height)
            .field("byte_len", &self.bytes.len())
            .finish()
    }
}

impl RawRgbaImage {
    /// 校验当前 RGBA 图像尺寸是否在安全预算内且字节数严格匹配。
    pub fn validate(&self) -> ClipboardResult<()> {
        validate_dimensions(self.width, self.height, self.bytes.len())
    }
}

/// 某一时刻从系统剪贴板读取到的原始快照。
///
/// `Debug` 输出严格脱敏，仅记录元信息、`file_count` 与 `source_app`，
/// 严禁输出明文内容、完整文件路径或像素数据。
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ClipboardSnapshot {
    /// 单调递增的剪贴板变化编号（用于操作代次判重）。
    pub change_count: u64,
    /// 读取到的文本内容（如有）。
    pub text: Option<String>,
    /// 读取到的原始 RGBA 图片（如有）。
    pub image_rgba: Option<RawRgbaImage>,
    /// 读取到的本地普通文件路径列表（如有）。
    pub file_paths: Vec<PathBuf>,
    /// 复制时前台来源应用标识（如 `"1Password (com.1password.1password)"` 或 `"1password.exe"`）。
    pub source_app: Option<String>,
    /// 是否被密码管理器等标记为隐藏/敏感项。
    pub is_concealed: bool,
}

impl fmt::Debug for ClipboardSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClipboardSnapshot")
            .field("change_count", &self.change_count)
            .field("has_text", &self.text.is_some())
            .field("text_len", &self.text.as_ref().map_or(0, String::len))
            .field("image_rgba", &self.image_rgba)
            .field("file_count", &self.file_paths.len())
            .field("source_app", &self.source_app)
            .field("is_concealed", &self.is_concealed)
            .finish()
    }
}

/// 跨平台剪贴板读写后端契约。
///
/// 生产环境由 [`SystemClipboard`] 实现，单测与仿真环境由 [`MockClipboardBackend`] 实现。
pub trait ClipboardBackend: Send + Sync {
    /// 读取轻量原生剪贴板变化序号快路径（未变化时监听器可直接跳过 `read_snapshot`）。
    ///
    /// 默认返回 `None`，表示后端不支持快路径序号查询，需回退调用 `read_snapshot`。
    fn fast_change_count(&self) -> Option<u64> {
        None
    }

    /// 读取当前系统剪贴板快照。
    fn read_snapshot(&self) -> ClipboardResult<ClipboardSnapshot>;

    /// 将纯文本或链接正文写入系统剪贴板。
    fn write_text(&self, text: &str) -> ClipboardResult<()>;

    /// 将原始 RGBA8 图片写入系统剪贴板。
    fn write_image_rgba(&self, image: &RawRgbaImage) -> ClipboardResult<()>;

    /// 将本地文件路径列表写入系统剪贴板（默认返回不可用，由支持文件的后端覆盖）。
    fn write_files(&self, _paths: &[PathBuf]) -> ClipboardResult<()> {
        Err(ClipboardError::Unavailable(
            "当前剪贴板后端不支持写入文件列表".to_string(),
        ))
    }

    /// 返回当前操作系统的启动代次标识（用于跨重启操作代次去重）。
    fn boot_id(&self) -> String;

    /// 将标准化后的 [`ClipboardPayload`] 写回系统剪贴板（图片自动从 PNG 解码为 RGBA8）。
    fn write_payload(&self, payload: &ClipboardPayload) -> ClipboardResult<()> {
        match payload.kind {
            ContentKind::Text | ContentKind::Link => {
                let text = payload.text.as_deref().ok_or_else(|| {
                    ClipboardError::InvalidPayload("文本/链接缺少正文".to_string())
                })?;
                self.write_text(text)
            }
            ContentKind::ImagePng => {
                let png_bytes = payload.image_png.as_deref().ok_or_else(|| {
                    ClipboardError::InvalidPayload("图片载荷缺少 PNG 字节".to_string())
                })?;
                let rgba = decode_png_to_rgba(png_bytes)?;
                self.write_image_rgba(&rgba)
            }
            ContentKind::File => Err(ClipboardError::InvalidPayload(
                "文件类型需通过本地还原文件路径写入系统剪贴板".to_string(),
            )),
        }
    }
}

/// 校验图片宽高及 RGBA8 字节长度是否合法，防止整数溢出或畸形大图 OOM。
pub fn validate_dimensions(width: u32, height: u32, byte_len: usize) -> ClipboardResult<()> {
    if width == 0 || height == 0 || width > MAX_IMAGE_DIMENSION || height > MAX_IMAGE_DIMENSION {
        return Err(ClipboardError::InvalidImageDimensions {
            width,
            height,
            byte_len,
        });
    }
    let pixels = (width as u64).saturating_mul(height as u64);
    if pixels > MAX_IMAGE_PIXELS {
        return Err(ClipboardError::InvalidImageDimensions {
            width,
            height,
            byte_len,
        });
    }
    let expected_bytes = usize::try_from(pixels.saturating_mul(4)).map_err(|_| {
        ClipboardError::InvalidImageDimensions {
            width,
            height,
            byte_len,
        }
    })?;
    if byte_len != expected_bytes {
        return Err(ClipboardError::InvalidImageDimensions {
            width,
            height,
            byte_len,
        });
    }
    Ok(())
}

/// 将原始 RGBA8 图像编码为 PNG 字节，并校验输出大小不超过 32 MiB 硬上限。
pub fn encode_rgba_to_png(image: &RawRgbaImage) -> ClipboardResult<Vec<u8>> {
    image.validate()?;
    let mut png_bytes = Vec::new();
    let encoder = PngEncoder::new(&mut png_bytes);
    encoder
        .write_image(
            &image.bytes,
            image.width,
            image.height,
            ColorType::Rgba8.into(),
        )
        .map_err(|e| ClipboardError::ImageCodec(format!("RGBA 编码 PNG 失败: {e}")))?;

    if png_bytes.len() > MAX_CLIPBOARD_PNG_BYTES {
        return Err(ClipboardError::PayloadTooLarge {
            actual: png_bytes.len(),
            max: MAX_CLIPBOARD_PNG_BYTES,
        });
    }
    Ok(png_bytes)
}

/// 将 PNG 字节解码为原始 RGBA8 图像（解码前先校验体积与宽高上限）。
pub fn decode_png_to_rgba(png_bytes: &[u8]) -> ClipboardResult<RawRgbaImage> {
    if png_bytes.is_empty() {
        return Err(ClipboardError::ImageCodec("PNG 数据为空".to_string()));
    }
    if png_bytes.len() > MAX_CLIPBOARD_PNG_BYTES {
        return Err(ClipboardError::PayloadTooLarge {
            actual: png_bytes.len(),
            max: MAX_CLIPBOARD_PNG_BYTES,
        });
    }

    // 先仅解析 PNG 文件头校验宽高，防止压缩炸弹在完整解码前撑爆内存。
    let decoder = PngDecoder::new(Cursor::new(png_bytes))
        .map_err(|e| ClipboardError::ImageCodec(format!("解析 PNG 文件头失败: {e}")))?;
    let (width, height) = decoder.dimensions();
    let pixels = (width as u64).saturating_mul(height as u64);
    let expected_rgba_len = usize::try_from(pixels.saturating_mul(4)).unwrap_or(usize::MAX);
    validate_dimensions(width, height, expected_rgba_len)?;

    let dyn_img = image::load_from_memory_with_format(png_bytes, image::ImageFormat::Png)
        .map_err(|e| ClipboardError::ImageCodec(format!("解码 PNG 失败: {e}")))?;
    let rgba = dyn_img.to_rgba8();
    let (actual_w, actual_h) = rgba.dimensions();
    let bytes = rgba.into_raw();
    validate_dimensions(actual_w, actual_h, bytes.len())?;

    Ok(RawRgbaImage {
        width: actual_w,
        height: actual_h,
        bytes,
    })
}

/// 系统剪贴板内部可变状态（由短锁保护，保证线程安全与单调 `change_count` 推进）。
struct SystemClipboardState {
    /// 延迟初始化的 `arboard::Clipboard` 实例。
    clipboard: Option<arboard::Clipboard>,
    /// 单调递增的变化计数（优先使用平台原生序号，无原生序号平台依靠内容摘要推进）。
    change_count: u64,
    /// 最近一次观测到的内容摘要（不含明文）。
    last_content_digest: Option<[u8; 32]>,
}

/// 基于原生探针与 `arboard` 的跨平台桌面系统剪贴板实现。
///
/// 在 macOS/Windows 上通过原生变化序号快路径避免空转读取，并支持隐藏项探测、
/// 来源应用识别与本地文件列表读写；在无原生序号平台回退内容 SHA-256 摘要判重。
pub struct SystemClipboard {
    state: Mutex<SystemClipboardState>,
    boot_id: String,
}

impl fmt::Debug for SystemClipboard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SystemClipboard")
            .field("boot_id", &self.boot_id)
            .finish()
    }
}

impl SystemClipboard {
    /// 创建默认跨平台系统剪贴板适配器（自动探测本机 `boot_id`）。
    pub fn new() -> Self {
        Self::with_boot_id(detect_system_boot_id())
    }

    /// 使用指定的操作系统 `boot_id` 创建系统剪贴板适配器。
    pub fn with_boot_id(boot_id: impl Into<String>) -> Self {
        Self {
            state: Mutex::new(SystemClipboardState {
                clipboard: None,
                change_count: 0,
                last_content_digest: None,
            }),
            boot_id: boot_id.into(),
        }
    }

    /// 确保底层 `arboard::Clipboard` 已初始化。
    fn ensure_clipboard(
        slot: &mut Option<arboard::Clipboard>,
    ) -> ClipboardResult<&mut arboard::Clipboard> {
        if slot.is_none() {
            let cb = arboard::Clipboard::new()
                .map_err(|e| ClipboardError::Unavailable(e.to_string()))?;
            *slot = Some(cb);
        }
        Ok(slot.as_mut().expect("已确保初始化"))
    }
}

impl Default for SystemClipboard {
    fn default() -> Self {
        Self::new()
    }
}

impl ClipboardBackend for SystemClipboard {
    fn fast_change_count(&self) -> Option<u64> {
        native::native_clipboard_sequence()
    }

    fn read_snapshot(&self) -> ClipboardResult<ClipboardSnapshot> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| ClipboardError::Unavailable("剪贴板状态锁已中毒".to_string()))?;

        // 1. 先探测原生变化序号、隐藏标记与前台来源应用。
        let native_seq = native::native_clipboard_sequence();
        let is_concealed = native::is_native_clipboard_concealed();
        let source_app = native::frontmost_app_identifier();

        // 若系统已明确标记隐藏/敏感项，则短路不读取正文与文件，最大限度减少明文驻留。
        if is_concealed {
            let change_count = match native_seq {
                Some(seq) => {
                    guard.change_count = seq;
                    seq
                }
                None => {
                    guard.change_count = guard.change_count.saturating_add(1);
                    guard.change_count
                }
            };
            guard.last_content_digest = None;
            debug!(
                change_count,
                source_app = source_app.as_deref().unwrap_or("unknown"),
                "检测到隐藏标记，已短路跳过系统剪贴板正文读取"
            );
            return Ok(ClipboardSnapshot {
                change_count,
                text: None,
                image_rgba: None,
                file_paths: Vec::new(),
                source_app,
                is_concealed: true,
            });
        }

        // 2. 优先尝试读取原生文件剪贴板列表（文件复制场景跳过图标位图与文件名文本读取）。
        let file_paths = native::read_native_clipboard_files();
        let (image_rgba, text) = if !file_paths.is_empty() {
            (None, None)
        } else {
            let cb = Self::ensure_clipboard(&mut guard.clipboard)?;

            // 优先尝试读取图片；若不存在图片再读取文本，与归一化优先级对齐。
            let img = match cb.get_image() {
                Ok(img) => {
                    let width = u32::try_from(img.width).unwrap_or(0);
                    let height = u32::try_from(img.height).unwrap_or(0);
                    let bytes = img.bytes.into_owned();
                    if validate_dimensions(width, height, bytes.len()).is_ok() {
                        Some(RawRgbaImage {
                            width,
                            height,
                            bytes,
                        })
                    } else {
                        warn!(width, height, "忽略尺寸越界的系统剪贴板图片");
                        None
                    }
                }
                Err(arboard::Error::ContentNotAvailable) => None,
                Err(e) => {
                    debug!(error = %e, "读取系统剪贴板图片返回非致命错误，尝试回退读取文本");
                    None
                }
            };

            let txt = if img.is_none() {
                match cb.get_text() {
                    Ok(t) => Some(t),
                    Err(arboard::Error::ContentNotAvailable) => None,
                    Err(e) => {
                        return Err(ClipboardError::ReadFailed(e.to_string()));
                    }
                }
            } else {
                None
            };
            (img, txt)
        };

        // 3. 优先对齐原生变化序号（保证与 fast_change_count 同源），无原生序号平台回退内容摘要推进。
        let digest = compute_snapshot_digest(text.as_deref(), image_rgba.as_ref(), &file_paths);
        let change_count = match native_seq {
            Some(seq) => {
                guard.change_count = seq;
                guard.last_content_digest = digest;
                seq
            }
            None => {
                if digest != guard.last_content_digest {
                    guard.change_count = guard.change_count.saturating_add(1);
                    guard.last_content_digest = digest;
                }
                guard.change_count
            }
        };

        debug!(
            change_count,
            has_text = text.is_some(),
            has_image = image_rgba.is_some(),
            file_count = file_paths.len(),
            source_app = source_app.as_deref().unwrap_or("unknown"),
            "完成一次系统剪贴板快照读取"
        );

        Ok(ClipboardSnapshot {
            change_count,
            text,
            image_rgba,
            file_paths,
            source_app,
            is_concealed: false,
        })
    }

    fn write_text(&self, text: &str) -> ClipboardResult<()> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| ClipboardError::Unavailable("剪贴板状态锁已中毒".to_string()))?;
        let cb = Self::ensure_clipboard(&mut guard.clipboard)?;
        cb.set_text(text.to_owned())
            .map_err(|e| ClipboardError::WriteFailed(e.to_string()))?;

        let digest = compute_snapshot_digest(Some(text), None, &[]);
        if let Some(seq) = native::native_clipboard_sequence() {
            guard.change_count = seq;
            guard.last_content_digest = digest;
        } else if digest != guard.last_content_digest {
            guard.change_count = guard.change_count.saturating_add(1);
            guard.last_content_digest = digest;
        }
        debug!(
            change_count = guard.change_count,
            text_len = text.len(),
            "已向系统剪贴板写入文本"
        );
        Ok(())
    }

    fn write_image_rgba(&self, image: &RawRgbaImage) -> ClipboardResult<()> {
        image.validate()?;
        let mut guard = self
            .state
            .lock()
            .map_err(|_| ClipboardError::Unavailable("剪贴板状态锁已中毒".to_string()))?;
        let cb = Self::ensure_clipboard(&mut guard.clipboard)?;
        let img_data = arboard::ImageData {
            width: image.width as usize,
            height: image.height as usize,
            bytes: Cow::Borrowed(&image.bytes),
        };
        cb.set_image(img_data)
            .map_err(|e| ClipboardError::WriteFailed(e.to_string()))?;

        let digest = compute_snapshot_digest(None, Some(image), &[]);
        if let Some(seq) = native::native_clipboard_sequence() {
            guard.change_count = seq;
            guard.last_content_digest = digest;
        } else if digest != guard.last_content_digest {
            guard.change_count = guard.change_count.saturating_add(1);
            guard.last_content_digest = digest;
        }
        debug!(
            change_count = guard.change_count,
            width = image.width,
            height = image.height,
            "已向系统剪贴板写入 RGBA 图片"
        );
        Ok(())
    }

    fn write_files(&self, paths: &[PathBuf]) -> ClipboardResult<()> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| ClipboardError::Unavailable("剪贴板状态锁已中毒".to_string()))?;
        native::write_native_clipboard_files(paths)?;

        let digest = compute_snapshot_digest(None, None, paths);
        if let Some(seq) = native::native_clipboard_sequence() {
            guard.change_count = seq;
            guard.last_content_digest = digest;
        } else if digest != guard.last_content_digest {
            guard.change_count = guard.change_count.saturating_add(1);
            guard.last_content_digest = digest;
        }
        debug!(
            change_count = guard.change_count,
            file_count = paths.len(),
            "已向系统剪贴板写入文件列表"
        );
        Ok(())
    }

    fn boot_id(&self) -> String {
        self.boot_id.clone()
    }
}

/// 计算剪贴板快照内容的域分离 SHA-256 摘要（仅用于无原生序号平台变更检测）。
fn compute_snapshot_digest(
    text: Option<&str>,
    image: Option<&RawRgbaImage>,
    file_paths: &[PathBuf],
) -> Option<[u8; 32]> {
    if !file_paths.is_empty() {
        let mut buf = Vec::new();
        buf.push(b'F');
        for path in file_paths {
            let s = path.to_string_lossy();
            let bytes = s.as_bytes();
            buf.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
            buf.extend_from_slice(bytes);
        }
        return Some(sha256(&buf));
    }
    if let Some(img) = image {
        let mut buf = Vec::with_capacity(9 + img.bytes.len());
        buf.push(b'I');
        buf.extend_from_slice(&img.width.to_be_bytes());
        buf.extend_from_slice(&img.height.to_be_bytes());
        buf.extend_from_slice(&img.bytes);
        return Some(sha256(&buf));
    }
    if let Some(t) = text {
        let mut buf = Vec::with_capacity(1 + t.len());
        buf.push(b'T');
        buf.extend_from_slice(t.as_bytes());
        return Some(sha256(&buf));
    }
    None
}

/// 探测当前系统的启动代次标识（Linux 优先读取 `/proc/sys/kernel/random/boot_id`，其他平台回退为实例随机标识）。
fn detect_system_boot_id() -> String {
    #[cfg(target_os = "linux")]
    {
        if let Ok(raw) = std::fs::read_to_string("/proc/sys/kernel/random/boot_id") {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    let rand_id = random_bytes::<16>();
    let mut out = String::with_capacity(37);
    out.push_str("boot-");
    for byte in rand_id {
        use std::fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// 供单元测试与集成测试使用的纯内存模拟剪贴板后端（绝不接触真实系统剪贴板）。
#[derive(Clone)]
pub struct MockClipboardBackend {
    inner: Arc<Mutex<MockClipboardState>>,
    read_calls: Arc<AtomicU64>,
    fast_check_calls: Arc<AtomicU64>,
    boot_id: String,
}

struct MockClipboardState {
    snapshot: ClipboardSnapshot,
    written_texts: Vec<String>,
    written_images: Vec<RawRgbaImage>,
    written_files: Vec<Vec<PathBuf>>,
    fast_sequence_enabled: bool,
    fail_next_read: Option<String>,
}

impl fmt::Debug for MockClipboardBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockClipboardBackend")
            .field("boot_id", &self.boot_id)
            .field("read_calls", &self.read_count())
            .field("fast_check_calls", &self.fast_check_count())
            .finish()
    }
}

impl MockClipboardBackend {
    /// 创建一个空初始状态的模拟剪贴板后端（默认开启原生序号快路径）。
    pub fn new(boot_id: impl Into<String>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(MockClipboardState {
                snapshot: ClipboardSnapshot::default(),
                written_texts: Vec::new(),
                written_images: Vec::new(),
                written_files: Vec::new(),
                fast_sequence_enabled: true,
                fail_next_read: None,
            })),
            read_calls: Arc::new(AtomicU64::new(0)),
            fast_check_calls: Arc::new(AtomicU64::new(0)),
            boot_id: boot_id.into(),
        }
    }

    /// 设置是否启用 `fast_change_count` 快路径模拟（设为 `false` 可测试无原生序号平台回退路径）。
    pub fn set_fast_sequence_enabled(&self, enabled: bool) {
        let mut guard = self.inner.lock().expect("mock 剪贴板写锁异常");
        guard.fast_sequence_enabled = enabled;
    }

    /// 设置下一次读取将返回的完整快照。
    pub fn set_snapshot(&self, snapshot: ClipboardSnapshot) {
        let mut guard = self.inner.lock().expect("mock 剪贴板写锁异常");
        guard.snapshot = snapshot;
    }

    /// 模拟用户复制一段文本（自动递增 `change_count`）。
    pub fn simulate_copy_text(&self, text: impl Into<String>) -> u64 {
        self.simulate_copy_text_internal(text.into(), None)
    }

    /// 模拟用户在指定来源应用中复制一段文本（自动递增 `change_count`）。
    pub fn simulate_copy_text_from_app(
        &self,
        text: impl Into<String>,
        source_app: impl Into<String>,
    ) -> u64 {
        self.simulate_copy_text_internal(text.into(), Some(source_app.into()))
    }

    /// 内部统一更新文本快照状态。
    fn simulate_copy_text_internal(&self, text: String, source_app: Option<String>) -> u64 {
        let mut guard = self.inner.lock().expect("mock 剪贴板写锁异常");
        guard.snapshot.change_count = guard.snapshot.change_count.saturating_add(1);
        guard.snapshot.text = Some(text);
        guard.snapshot.image_rgba = None;
        guard.snapshot.file_paths.clear();
        guard.snapshot.source_app = source_app;
        guard.snapshot.is_concealed = false;
        guard.snapshot.change_count
    }

    /// 模拟用户复制一张 RGBA 图片（自动递增 `change_count`）。
    pub fn simulate_copy_image(&self, image: RawRgbaImage) -> u64 {
        let mut guard = self.inner.lock().expect("mock 剪贴板写锁异常");
        guard.snapshot.change_count = guard.snapshot.change_count.saturating_add(1);
        guard.snapshot.text = None;
        guard.snapshot.image_rgba = Some(image);
        guard.snapshot.file_paths.clear();
        guard.snapshot.source_app = None;
        guard.snapshot.is_concealed = false;
        guard.snapshot.change_count
    }

    /// 模拟用户复制一组本地文件（自动递增 `change_count`）。
    pub fn simulate_copy_files(&self, paths: Vec<PathBuf>) -> u64 {
        self.simulate_copy_files_internal(paths, None)
    }

    /// 模拟用户在指定来源应用中复制一组本地文件（自动递增 `change_count`）。
    pub fn simulate_copy_files_from_app(
        &self,
        paths: Vec<PathBuf>,
        source_app: impl Into<String>,
    ) -> u64 {
        self.simulate_copy_files_internal(paths, Some(source_app.into()))
    }

    /// 内部统一更新文件列表快照状态。
    fn simulate_copy_files_internal(&self, paths: Vec<PathBuf>, source_app: Option<String>) -> u64 {
        let mut guard = self.inner.lock().expect("mock 剪贴板写锁异常");
        guard.snapshot.change_count = guard.snapshot.change_count.saturating_add(1);
        guard.snapshot.text = None;
        guard.snapshot.image_rgba = None;
        guard.snapshot.file_paths = paths;
        guard.snapshot.source_app = source_app;
        guard.snapshot.is_concealed = false;
        guard.snapshot.change_count
    }

    /// 模拟密码管理器复制隐藏敏感项（自动递增 `change_count`）。
    pub fn simulate_copy_concealed(&self, text: impl Into<String>) -> u64 {
        let mut guard = self.inner.lock().expect("mock 剪贴板写锁异常");
        guard.snapshot.change_count = guard.snapshot.change_count.saturating_add(1);
        guard.snapshot.text = Some(text.into());
        guard.snapshot.image_rgba = None;
        guard.snapshot.file_paths.clear();
        guard.snapshot.source_app = None;
        guard.snapshot.is_concealed = true;
        guard.snapshot.change_count
    }

    /// 注入一次读取失败错误，用于测试监听器容错恢复。
    pub fn fail_next_read_once(&self, reason: impl Into<String>) {
        let mut guard = self.inner.lock().expect("mock 剪贴板写锁异常");
        guard.fail_next_read = Some(reason.into());
    }

    /// 返回累计调用 `read_snapshot` 的次数（用于验证暂停与快路径期间零读取）。
    pub fn read_count(&self) -> u64 {
        self.read_calls.load(Ordering::Acquire)
    }

    /// 清零 `read_snapshot` 调用计数器。
    pub fn reset_read_count(&self) {
        self.read_calls.store(0, Ordering::Release);
    }

    /// 返回累计调用 `fast_change_count` 的次数（用于验证快路径生效）。
    pub fn fast_check_count(&self) -> u64 {
        self.fast_check_calls.load(Ordering::Acquire)
    }

    /// 清零 `fast_change_count` 调用计数器。
    pub fn reset_fast_check_count(&self) {
        self.fast_check_calls.store(0, Ordering::Release);
    }

    /// 获取通过 `write_text` 写入过的历史文本副本。
    pub fn written_texts(&self) -> Vec<String> {
        self.inner
            .lock()
            .expect("mock 剪贴板读锁异常")
            .written_texts
            .clone()
    }

    /// 获取通过 `write_image_rgba` 写入过的历史图片副本。
    pub fn written_images(&self) -> Vec<RawRgbaImage> {
        self.inner
            .lock()
            .expect("mock 剪贴板读锁异常")
            .written_images
            .clone()
    }

    /// 获取通过 `write_files` 写入过的历史文件路径列表副本。
    pub fn written_files(&self) -> Vec<Vec<PathBuf>> {
        self.inner
            .lock()
            .expect("mock 剪贴板读锁异常")
            .written_files
            .clone()
    }
}

impl ClipboardBackend for MockClipboardBackend {
    fn fast_change_count(&self) -> Option<u64> {
        self.fast_check_calls.fetch_add(1, Ordering::AcqRel);
        let guard = self.inner.lock().expect("mock 剪贴板读锁异常");
        if guard.fast_sequence_enabled {
            Some(guard.snapshot.change_count)
        } else {
            None
        }
    }

    fn read_snapshot(&self) -> ClipboardResult<ClipboardSnapshot> {
        self.read_calls.fetch_add(1, Ordering::AcqRel);
        let mut guard = self.inner.lock().expect("mock 剪贴板写锁异常");
        if let Some(reason) = guard.fail_next_read.take() {
            return Err(ClipboardError::ReadFailed(reason));
        }
        Ok(guard.snapshot.clone())
    }

    fn write_text(&self, text: &str) -> ClipboardResult<()> {
        let mut guard = self.inner.lock().expect("mock 剪贴板写锁异常");
        guard.written_texts.push(text.to_string());
        guard.snapshot.change_count = guard.snapshot.change_count.saturating_add(1);
        guard.snapshot.text = Some(text.to_string());
        guard.snapshot.image_rgba = None;
        guard.snapshot.file_paths.clear();
        guard.snapshot.source_app = None;
        guard.snapshot.is_concealed = false;
        Ok(())
    }

    fn write_image_rgba(&self, image: &RawRgbaImage) -> ClipboardResult<()> {
        image.validate()?;
        let mut guard = self.inner.lock().expect("mock 剪贴板写锁异常");
        guard.written_images.push(image.clone());
        guard.snapshot.change_count = guard.snapshot.change_count.saturating_add(1);
        guard.snapshot.text = None;
        guard.snapshot.image_rgba = Some(image.clone());
        guard.snapshot.file_paths.clear();
        guard.snapshot.source_app = None;
        guard.snapshot.is_concealed = false;
        Ok(())
    }

    fn write_files(&self, paths: &[PathBuf]) -> ClipboardResult<()> {
        if paths.is_empty() {
            return Err(ClipboardError::InvalidPayload(
                "待写入的文件路径列表为空".to_string(),
            ));
        }
        let mut guard = self.inner.lock().expect("mock 剪贴板写锁异常");
        guard.written_files.push(paths.to_vec());
        guard.snapshot.change_count = guard.snapshot.change_count.saturating_add(1);
        guard.snapshot.text = None;
        guard.snapshot.image_rgba = None;
        guard.snapshot.file_paths = paths.to_vec();
        guard.snapshot.source_app = None;
        guard.snapshot.is_concealed = false;
        Ok(())
    }

    fn boot_id(&self) -> String {
        self.boot_id.clone()
    }
}
