//! 跨平台剪贴板读写后端抽象、RGBA/PNG 编解码与系统剪贴板实现。
//!
//! 安全与性能约束：
//! - 严禁将剪贴板明文、完整敏感文件路径或像素字节写入日志或 `Debug` 输出；
//! - 单元测试通过 [`MockClipboardBackend`] 完全隔离，绝不读写本机真实剪贴板；
//! - 优先通过平台原生变化序号快路径判重，剪贴板未变化时直接跳过读取以降低空转 CPU/内存占用；
//! - 维护有界自写序号队列（容量 16、TTL 5 秒），与监听器协作彻底阻断文本/图片/文件写回回环；
//! - 读取快照前后复核原生序号杜绝 TOCTOU 隐私拼接；
//! - PNG 编解码严格校验尺寸、64 MiB 解码分配上限与 32 MiB 体积上限，防范畸形图片导致内存暴涨。

use std::borrow::Cow;
use std::collections::VecDeque;
use std::fmt;
use std::io::Cursor;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use image::codecs::png::{PngDecoder, PngEncoder};
use image::{ColorType, ImageDecoder, ImageEncoder, ImageFormat, ImageReader, Limits};
use thiserror::Error;
use tracing::{debug, warn};
use zclip_crypto::random_bytes;
use zclip_protocol::delivery::{ClipboardPayload, ContentKind};
use zclip_protocol::types::MAX_CIPHERTEXT_BYTES;

use crate::native;
use crate::normalize;

/// 允许编码或解码的剪贴板 PNG 字节硬上限（32 MiB）。
pub const MAX_CLIPBOARD_PNG_BYTES: usize = MAX_CIPHERTEXT_BYTES;

/// 单边像素尺寸上限（防范超大畸形图像导致 OOM）。
pub const MAX_IMAGE_DIMENSION: u32 = 32_768;

/// 图像解码器单边最大宽高硬上限（16384 像素）。
pub const MAX_DECODE_IMAGE_DIMENSION: u32 = 16_384;

/// 图像解码器单次解码内存分配硬上限（64 MiB）。
pub const MAX_IMAGE_DECODE_ALLOC_BYTES: u64 = 64 * 1024 * 1024;

/// 总像素数上限（1 亿像素，RGBA8 约 400 MiB 展开上限前即拦截）。
pub const MAX_IMAGE_PIXELS: u64 = 100_000_000;

/// 自写序号有界队列容量。
const SELF_WRITE_QUEUE_CAPACITY: usize = 16;

/// 自写序号有效生存时间（5 秒）。
const SELF_WRITE_TTL: Duration = Duration::from_secs(5);

/// 单次写操作在操作系统侧可能引起的连续序号增量上限（如 Windows `EmptyClipboard` + `SetClipboardData` 触发 +2）。
const MAX_SELF_WRITE_SEQ_SPAN: u64 = 4;

/// 读取快照遇到 TOCTOU 并发变更时的最大尝试次数（首读 + 重试 1 次）。
const MAX_TOCTOU_READ_ATTEMPTS: usize = 2;

/// 剪贴板后端读写与图片编解码错误类型（所有错误信息均脱敏，不含剪贴板正文）。
#[derive(Debug, Error)]
pub enum ClipboardError {
    /// 平台剪贴板服务暂不可用或初始化失败。
    #[error("系统剪贴板不可用: {0}")]
    Unavailable(String),

    /// 系统剪贴板正被其他进程占用或读取期间发生并发变更，需在下个周期重试。
    #[error("系统剪贴板正被占用或读取期间发生变化")]
    Occupied,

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

    /// 检查指定剪贴板变化序号是否属于本进程最近主动写回（命中时监听器应跳过采集以彻底防回环）。
    fn is_self_write_sequence(&self, _change_count: u64) -> bool {
        false
    }

    /// 记录本进程主动写回系统剪贴板后产生的新变化序号。
    fn record_self_write_sequence(&self, _change_count: u64) {}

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

/// 构造统一的图像解码安全限额（最大宽高 16384 像素，单次解码内存分配上限 64 MiB）。
pub(crate) fn image_decode_limits() -> Limits {
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_DECODE_IMAGE_DIMENSION);
    limits.max_image_height = Some(MAX_DECODE_IMAGE_DIMENSION);
    limits.max_alloc = Some(MAX_IMAGE_DECODE_ALLOC_BYTES);
    limits
}

/// 在 macOS 上将底层 `arboard` / Objective-C 调用包裹在独立 `autoreleasepool` 中，
/// 消除常驻后台线程 Objective-C 对象永久泄漏；其他平台零开销直通执行。
#[inline]
fn with_platform_autoreleasepool<R>(f: impl FnOnce() -> R) -> R {
    #[cfg(target_os = "macos")]
    {
        objc2::rc::autoreleasepool(|_| f())
    }
    #[cfg(not(target_os = "macos"))]
    {
        f()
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

/// 将 PNG 字节解码为原始 RGBA8 图像（解码前先校验体积与宽高上限，并施加 64 MiB/16384 像素限额）。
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

    // 1. 先仅解析 PNG 文件头校验宽高，防止压缩炸弹在完整解码前撑爆内存。
    let header_decoder = PngDecoder::new(Cursor::new(png_bytes))
        .map_err(|e| ClipboardError::ImageCodec(format!("解析 PNG 文件头失败: {e}")))?;
    let (width, height) = header_decoder.dimensions();
    let pixels = (width as u64).saturating_mul(height as u64);
    let expected_rgba_len = usize::try_from(pixels.saturating_mul(4)).unwrap_or(usize::MAX);
    validate_dimensions(width, height, expected_rgba_len)?;

    // 2. 使用统一 `image::Limits` 解码，并用 `into_rgba8()` 避免对 RGBA8 图像的二次像素深拷贝。
    let mut reader = ImageReader::with_format(Cursor::new(png_bytes), ImageFormat::Png);
    reader.limits(image_decode_limits());
    let dyn_img = reader
        .decode()
        .map_err(|e| ClipboardError::ImageCodec(format!("解码 PNG 失败: {e}")))?;
    let rgba = dyn_img.into_rgba8();
    let (actual_w, actual_h) = rgba.dimensions();
    let bytes = rgba.into_raw();
    validate_dimensions(actual_w, actual_h, bytes.len())?;

    Ok(RawRgbaImage {
        width: actual_w,
        height: actual_h,
        bytes,
    })
}

/// 将原生剪贴板 PNG 回退字节经 `encode_image_bytes_to_png` 归一化校验后解码为 [`RawRgbaImage`]。
fn normalize_native_png_fallback(raw_png: &[u8]) -> Option<RawRgbaImage> {
    match normalize::encode_image_bytes_to_png(raw_png) {
        Ok((normalized_png, _, _)) => match decode_png_to_rgba(&normalized_png) {
            Ok(rgba) => Some(rgba),
            Err(err) => {
                warn!(error = %err, "原生 PNG 回退字节解码 RGBA 失败，已忽略");
                None
            }
        },
        Err(err) => {
            warn!(error = %err, "原生 PNG 回退字节归一化校验失败，已忽略");
            None
        }
    }
}

/// 有界自写序号队列（容量 16、TTL 5 秒），用于在写入与监听之间共享防回环状态。
struct SelfWriteTracker {
    entries: VecDeque<(u64, Instant)>,
}

impl SelfWriteTracker {
    /// 创建一个空的自写序号跟踪器。
    fn new() -> Self {
        Self {
            entries: VecDeque::with_capacity(SELF_WRITE_QUEUE_CAPACITY),
        }
    }

    /// 清理所有已超过 TTL 的过期条目。
    fn prune_expired(&mut self, now: Instant) {
        while let Some(&(_, ts)) = self.entries.front() {
            if now.saturating_duration_since(ts) > SELF_WRITE_TTL {
                self.entries.pop_front();
            } else {
                break;
            }
        }
    }

    /// 以当前时刻记录单个自写序号。
    fn record(&mut self, seq: u64) {
        self.record_at(seq, Instant::now());
    }

    /// 以指定时间戳记录单个自写序号（超出容量时淘汰最旧条目，重复序号刷新至队尾）。
    fn record_at(&mut self, seq: u64, now: Instant) {
        self.prune_expired(now);
        if let Some(pos) = self.entries.iter().position(|&(s, _)| s == seq) {
            self.entries.remove(pos);
        }
        while self.entries.len() >= SELF_WRITE_QUEUE_CAPACITY {
            self.entries.pop_front();
        }
        self.entries.push_back((seq, now));
    }

    /// 记录一次系统写回操作产生的序号区间（覆盖 Windows `EmptyClipboard` + `SetClipboardData` 多次递增）。
    fn record_range(&mut self, before_seq: Option<u64>, after_seq: u64) {
        let now = Instant::now();
        if let Some(before) = before_seq {
            let span = after_seq.saturating_sub(before);
            if span > 0 && span <= MAX_SELF_WRITE_SEQ_SPAN {
                for seq in (before + 1)..=after_seq {
                    self.record_at(seq, now);
                }
                return;
            }
        }
        self.record_at(after_seq, now);
    }

    /// 检查给定序号是否在未过期的自写队列中。
    fn contains(&mut self, seq: u64) -> bool {
        self.contains_at(seq, Instant::now())
    }

    /// 在指定时刻检查给定序号是否命中未过期的自写记录。
    fn contains_at(&mut self, seq: u64, now: Instant) -> bool {
        self.prune_expired(now);
        self.entries.iter().any(|&(s, _)| s == seq)
    }
}

/// 系统剪贴板内部可变状态（由短锁保护，保证线程安全、自写序号无竞态与单调 `change_count` 推进）。
struct SystemClipboardState {
    /// 延迟初始化的 `arboard::Clipboard` 实例。
    clipboard: Option<arboard::Clipboard>,
    /// 单调递增的变化计数（优先使用平台原生序号，无原生序号平台依靠内容摘要推进）。
    change_count: u64,
    /// 最近一次观测到的内容摘要（仅在无原生序号平台使用，不含明文）。
    last_content_digest: Option<[u8; 32]>,
    /// 最近由本进程写回产生的自写序号有界队列（与写锁同锁保护，消除写后竞态）。
    self_writes: SelfWriteTracker,
    /// 按原生序号缓存的前台来源应用标识，避免对同一序号重复调用 `NSWorkspace` / 进程查询。
    last_source_app_cache: Option<(u64, Option<String>)>,
}

/// 基于原生探针与 `arboard` 的跨平台桌面系统剪贴板实现。
///
/// 在 macOS/Windows 上通过原生变化序号快路径避免空转读取，并支持隐藏项探测、
/// 来源应用识别、原生 PNG 回退与本地文件列表读写；在无原生序号平台回退流式 SHA-256 摘要判重。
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
                self_writes: SelfWriteTracker::new(),
                last_source_app_cache: None,
            }),
            boot_id: boot_id.into(),
        }
    }

    /// 确保底层 `arboard::Clipboard` 已初始化（macOS 包裹在独立 `autoreleasepool` 中防泄漏）。
    fn ensure_clipboard(
        slot: &mut Option<arboard::Clipboard>,
    ) -> ClipboardResult<&mut arboard::Clipboard> {
        if slot.is_none() {
            let cb = with_platform_autoreleasepool(arboard::Clipboard::new)
                .map_err(|e| ClipboardError::Unavailable(e.to_string()))?;
            *slot = Some(cb);
        }
        Ok(slot.as_mut().expect("已确保初始化"))
    }

    /// 按需查询并按原生序号缓存前台来源应用，最大限度减少 macOS `NSWorkspace` 与 Win32 进程查询频次。
    fn resolve_source_app(
        cache: &mut Option<(u64, Option<String>)>,
        native_seq: Option<u64>,
    ) -> Option<String> {
        if let Some(seq) = native_seq {
            if let Some((cached_seq, cached_app)) = cache.as_ref() {
                if *cached_seq == seq {
                    return cached_app.clone();
                }
            }
            let queried = native::frontmost_app_identifier();
            *cache = Some((seq, queried.clone()));
            queried
        } else {
            native::frontmost_app_identifier()
        }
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

    fn is_self_write_sequence(&self, change_count: u64) -> bool {
        let Ok(mut guard) = self.state.lock() else {
            return false;
        };
        guard.self_writes.contains(change_count)
    }

    fn record_self_write_sequence(&self, change_count: u64) {
        if let Ok(mut guard) = self.state.lock() {
            guard.self_writes.record(change_count);
        }
    }

    fn read_snapshot(&self) -> ClipboardResult<ClipboardSnapshot> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| ClipboardError::Unavailable("剪贴板状态锁已中毒".to_string()))?;

        for attempt in 0..MAX_TOCTOU_READ_ATTEMPTS {
            // 1. 先探测原生变化序号与隐藏标记。
            let seq_before = native::native_clipboard_sequence();
            let is_concealed = native::is_native_clipboard_concealed();

            // 若系统已明确标记隐藏/敏感项，则短路不读取正文与文件，最大限度减少明文驻留。
            if is_concealed {
                if let Some(before) = seq_before {
                    let seq_after = native::native_clipboard_sequence();
                    if seq_after != Some(before) {
                        if attempt + 1 < MAX_TOCTOU_READ_ATTEMPTS {
                            debug!(
                                before,
                                after = seq_after,
                                "隐藏项检测期间剪贴板序号发生变化，重试读取"
                            );
                            continue;
                        }
                        return Err(ClipboardError::Occupied);
                    }
                }

                let change_count = match seq_before {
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
                debug!(change_count, "检测到隐藏标记，已短路跳过系统剪贴板正文读取");
                return Ok(ClipboardSnapshot {
                    change_count,
                    text: None,
                    image_rgba: None,
                    file_paths: Vec::new(),
                    source_app: None,
                    is_concealed: true,
                });
            }

            // 2. 优先尝试读取原生文件剪贴板列表（文件复制场景跳过图标位图与文件名文本读取）。
            let file_paths = native::read_native_clipboard_files();
            let (image_rgba, text) = if !file_paths.is_empty() {
                (None, None)
            } else {
                let cb = Self::ensure_clipboard(&mut guard.clipboard)?;

                // 优先尝试读取图片；若剪贴板正被占用必须返回 Occupied 留待下周期重试，严禁吞错推进序号。
                let mut img = match with_platform_autoreleasepool(|| cb.get_image()) {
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
                    Err(arboard::Error::ClipboardOccupied) => {
                        debug!("读取系统剪贴板图片时遇到 ClipboardOccupied，延后至下周期重试");
                        return Err(ClipboardError::Occupied);
                    }
                    Err(arboard::Error::ContentNotAvailable) => None,
                    Err(e) => {
                        debug!(error = %e, "读取系统剪贴板图片返回非致命错误，尝试原生 PNG 回退或读取文本");
                        None
                    }
                };

                // macOS 等平台当 arboard::get_image() 无内容时，回退读取原生 `public.png` 字节并归一化。
                if img.is_none() {
                    if let Some(raw_png) = native::read_native_clipboard_png_bytes() {
                        img = normalize_native_png_fallback(&raw_png);
                    }
                }

                let txt = if img.is_none() {
                    match with_platform_autoreleasepool(|| cb.get_text()) {
                        Ok(t) => Some(t),
                        Err(arboard::Error::ContentNotAvailable) => None,
                        Err(arboard::Error::ClipboardOccupied) => {
                            debug!("读取系统剪贴板文本时遇到 ClipboardOccupied，延后至下周期重试");
                            return Err(ClipboardError::Occupied);
                        }
                        Err(e) => {
                            return Err(ClipboardError::ReadFailed(e.to_string()));
                        }
                    }
                } else {
                    None
                };
                (img, txt)
            };

            // 3. TOCTOU 复核：读取完成后再次核对原生序号；若期间发生变化则丢弃脏快照，防止隐私拼接。
            if let Some(before) = seq_before {
                let seq_after = native::native_clipboard_sequence();
                if seq_after != Some(before) {
                    if attempt + 1 < MAX_TOCTOU_READ_ATTEMPTS {
                        debug!(
                            before,
                            after = seq_after,
                            "读取系统剪贴板期间序号发生变化，已丢弃脏快照并重试一次"
                        );
                        continue;
                    }
                    debug!(
                        before,
                        after = seq_after,
                        "读取系统剪贴板期间序号持续变化，返回 Occupied 等待下周期重试"
                    );
                    return Err(ClipboardError::Occupied);
                }
            }

            // 4. 仅在序号确认稳定后查询（并按序号缓存）前台来源应用。
            let source_app = Self::resolve_source_app(&mut guard.last_source_app_cache, seq_before);

            // 5. 原生序号可用时直接对齐序号并跳过内容摘要计算；无原生序号平台使用流式 SHA-256 判重。
            let change_count = match seq_before {
                Some(seq) => {
                    guard.change_count = seq;
                    guard.last_content_digest = None;
                    seq
                }
                None => {
                    let digest =
                        compute_snapshot_digest(text.as_deref(), image_rgba.as_ref(), &file_paths);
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

            return Ok(ClipboardSnapshot {
                change_count,
                text,
                image_rgba,
                file_paths,
                source_app,
                is_concealed: false,
            });
        }

        Err(ClipboardError::Occupied)
    }

    fn write_text(&self, text: &str) -> ClipboardResult<()> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| ClipboardError::Unavailable("剪贴板状态锁已中毒".to_string()))?;
        let before_seq = native::native_clipboard_sequence();
        let cb = Self::ensure_clipboard(&mut guard.clipboard)?;
        with_platform_autoreleasepool(|| cb.set_text(text.to_owned()))
            .map_err(|e| ClipboardError::WriteFailed(e.to_string()))?;

        // 保持持锁读取写入后的最新原生序号并写入自写队列，避免与监听器 `is_self_write_sequence` 竞态。
        if let Some(seq) = native::native_clipboard_sequence() {
            guard.change_count = seq;
            guard.last_content_digest = None;
            guard.self_writes.record_range(before_seq, seq);
        } else {
            let digest = compute_snapshot_digest(Some(text), None, &[]);
            if digest != guard.last_content_digest {
                guard.change_count = guard.change_count.saturating_add(1);
                guard.last_content_digest = digest;
            }
            let seq = guard.change_count;
            guard.self_writes.record(seq);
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
        let before_seq = native::native_clipboard_sequence();
        let cb = Self::ensure_clipboard(&mut guard.clipboard)?;
        let img_data = arboard::ImageData {
            width: image.width as usize,
            height: image.height as usize,
            bytes: Cow::Borrowed(&image.bytes),
        };
        with_platform_autoreleasepool(|| cb.set_image(img_data))
            .map_err(|e| ClipboardError::WriteFailed(e.to_string()))?;

        if let Some(seq) = native::native_clipboard_sequence() {
            guard.change_count = seq;
            guard.last_content_digest = None;
            guard.self_writes.record_range(before_seq, seq);
        } else {
            let digest = compute_snapshot_digest(None, Some(image), &[]);
            if digest != guard.last_content_digest {
                guard.change_count = guard.change_count.saturating_add(1);
                guard.last_content_digest = digest;
            }
            let seq = guard.change_count;
            guard.self_writes.record(seq);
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
        let before_seq = native::native_clipboard_sequence();
        native::write_native_clipboard_files(paths)?;

        if let Some(seq) = native::native_clipboard_sequence() {
            guard.change_count = seq;
            guard.last_content_digest = None;
            guard.self_writes.record_range(before_seq, seq);
        } else {
            let digest = compute_snapshot_digest(None, None, paths);
            if digest != guard.last_content_digest {
                guard.change_count = guard.change_count.saturating_add(1);
                guard.last_content_digest = digest;
            }
            let seq = guard.change_count;
            guard.self_writes.record(seq);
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

/// 零堆分配流式 SHA-256 增量摘要器（FIPS 180-4），用于在无原生序号平台避免拷贝整块 RGBA 大图缓冲。
struct StreamingSha256 {
    state: [u32; 8],
    block: [u8; 64],
    block_len: usize,
    total_bytes: u64,
}

impl StreamingSha256 {
    /// SHA-256 初始哈希向量（FIPS 180-4）。
    const INITIAL_STATE: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    /// SHA-256 64 轮常量表（FIPS 180-4）。
    const ROUND_CONSTANTS: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    /// 创建新的流式 SHA-256 摘要器。
    fn new() -> Self {
        Self {
            state: Self::INITIAL_STATE,
            block: [0u8; 64],
            block_len: 0,
            total_bytes: 0,
        }
    }

    /// 增量喂入字节切片（零拷贝、零堆分配）。
    fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u64);

        if self.block_len > 0 {
            let take = (64 - self.block_len).min(data.len());
            self.block[self.block_len..self.block_len + take].copy_from_slice(&data[..take]);
            self.block_len += take;
            data = &data[take..];
            if self.block_len == 64 {
                let block = self.block;
                self.compress(&block);
                self.block_len = 0;
            }
        }

        while data.len() >= 64 {
            let mut chunk = [0u8; 64];
            chunk.copy_from_slice(&data[..64]);
            self.compress(&chunk);
            data = &data[64..];
        }

        if !data.is_empty() {
            self.block[..data.len()].copy_from_slice(data);
            self.block_len = data.len();
        }
    }

    /// 完成填充并输出 32 字节 SHA-256 摘要。
    fn finalize(mut self) -> [u8; 32] {
        let total_bits = self.total_bytes.wrapping_mul(8);
        self.block[self.block_len] = 0x80;
        self.block_len += 1;

        if self.block_len > 56 {
            self.block[self.block_len..64].fill(0);
            let block = self.block;
            self.compress(&block);
            self.block_len = 0;
        }
        self.block[self.block_len..56].fill(0);
        self.block[56..64].copy_from_slice(&total_bits.to_be_bytes());
        let block = self.block;
        self.compress(&block);

        let mut out = [0u8; 32];
        for (idx, word) in self.state.iter().enumerate() {
            out[idx * 4..idx * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    /// 对单个 64 字节消息分组执行 SHA-256 压缩函数。
    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (slot, chunk) in w[..16].iter_mut().zip(block.chunks_exact(4)) {
            *slot = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for (&k, &word) in Self::ROUND_CONSTANTS.iter().zip(w.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(k)
                .wrapping_add(word);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}

/// 计算剪贴板快照内容的域分离流式 SHA-256 摘要（仅用于无原生序号平台变更检测，零整块 RGBA 拷贝）。
fn compute_snapshot_digest(
    text: Option<&str>,
    image: Option<&RawRgbaImage>,
    file_paths: &[PathBuf],
) -> Option<[u8; 32]> {
    if !file_paths.is_empty() {
        let mut hasher = StreamingSha256::new();
        hasher.update(b"F");
        for path in file_paths {
            let s = path.to_string_lossy();
            let bytes = s.as_bytes();
            hasher.update(&(bytes.len() as u64).to_be_bytes());
            hasher.update(bytes);
        }
        return Some(hasher.finalize());
    }
    if let Some(img) = image {
        let mut hasher = StreamingSha256::new();
        hasher.update(b"I");
        hasher.update(&img.width.to_be_bytes());
        hasher.update(&img.height.to_be_bytes());
        hasher.update(&img.bytes);
        return Some(hasher.finalize());
    }
    if let Some(t) = text {
        let mut hasher = StreamingSha256::new();
        hasher.update(b"T");
        hasher.update(t.as_bytes());
        return Some(hasher.finalize());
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

/// 模拟下一次 `read_snapshot` 注入的失败类型。
enum MockReadFailure {
    /// 返回普通 `ClipboardError::ReadFailed`。
    ReadFailed(String),
    /// 返回 `ClipboardError::Occupied`。
    Occupied,
}

struct MockClipboardState {
    snapshot: ClipboardSnapshot,
    written_texts: Vec<String>,
    written_images: Vec<RawRgbaImage>,
    written_files: Vec<Vec<PathBuf>>,
    self_writes: SelfWriteTracker,
    fast_sequence_enabled: bool,
    fail_next_read: Option<MockReadFailure>,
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
                self_writes: SelfWriteTracker::new(),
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
        guard.fail_next_read = Some(MockReadFailure::ReadFailed(reason.into()));
    }

    /// 注入一次 `ClipboardError::Occupied` 错误，用于测试监听器占用重试与不误推进序号。
    pub fn fail_next_read_occupied(&self) {
        let mut guard = self.inner.lock().expect("mock 剪贴板写锁异常");
        guard.fail_next_read = Some(MockReadFailure::Occupied);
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

    fn is_self_write_sequence(&self, change_count: u64) -> bool {
        let mut guard = self.inner.lock().expect("mock 剪贴板写锁异常");
        guard.self_writes.contains(change_count)
    }

    fn record_self_write_sequence(&self, change_count: u64) {
        let mut guard = self.inner.lock().expect("mock 剪贴板写锁异常");
        guard.self_writes.record(change_count);
    }

    fn read_snapshot(&self) -> ClipboardResult<ClipboardSnapshot> {
        self.read_calls.fetch_add(1, Ordering::AcqRel);
        let mut guard = self.inner.lock().expect("mock 剪贴板写锁异常");
        if let Some(failure) = guard.fail_next_read.take() {
            return match failure {
                MockReadFailure::ReadFailed(reason) => Err(ClipboardError::ReadFailed(reason)),
                MockReadFailure::Occupied => Err(ClipboardError::Occupied),
            };
        }
        Ok(guard.snapshot.clone())
    }

    fn write_text(&self, text: &str) -> ClipboardResult<()> {
        let mut guard = self.inner.lock().expect("mock 剪贴板写锁异常");
        guard.written_texts.push(text.to_string());
        guard.snapshot.change_count = guard.snapshot.change_count.saturating_add(1);
        let seq = guard.snapshot.change_count;
        guard.snapshot.text = Some(text.to_string());
        guard.snapshot.image_rgba = None;
        guard.snapshot.file_paths.clear();
        guard.snapshot.source_app = None;
        guard.snapshot.is_concealed = false;
        guard.self_writes.record(seq);
        Ok(())
    }

    fn write_image_rgba(&self, image: &RawRgbaImage) -> ClipboardResult<()> {
        image.validate()?;
        let mut guard = self.inner.lock().expect("mock 剪贴板写锁异常");
        guard.written_images.push(image.clone());
        guard.snapshot.change_count = guard.snapshot.change_count.saturating_add(1);
        let seq = guard.snapshot.change_count;
        guard.snapshot.text = None;
        guard.snapshot.image_rgba = Some(image.clone());
        guard.snapshot.file_paths.clear();
        guard.snapshot.source_app = None;
        guard.snapshot.is_concealed = false;
        guard.self_writes.record(seq);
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
        let seq = guard.snapshot.change_count;
        guard.snapshot.text = None;
        guard.snapshot.image_rgba = None;
        guard.snapshot.file_paths = paths.to_vec();
        guard.snapshot.source_app = None;
        guard.snapshot.is_concealed = false;
        guard.self_writes.record(seq);
        Ok(())
    }

    fn boot_id(&self) -> String {
        self.boot_id.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zclip_crypto::sha256;

    #[test]
    fn streaming_sha256_matches_reference_implementation() {
        let lengths = [0usize, 1, 3, 55, 56, 57, 63, 64, 65, 127, 128, 129, 4099];
        for len in lengths {
            let data: Vec<u8> = (0..len).map(|i| ((i * 31 + 7) % 256) as u8).collect();
            let expected = sha256(&data);

            // 单次喂入
            let mut once = StreamingSha256::new();
            once.update(&data);
            assert_eq!(once.finalize(), expected, "单次流式摘要应一致 len={len}");

            // 碎片分段喂入
            let mut chunked = StreamingSha256::new();
            for chunk in data.chunks(13) {
                chunked.update(chunk);
            }
            assert_eq!(chunked.finalize(), expected, "分段流式摘要应一致 len={len}");
        }

        // 验证图片快照摘要与域分离拼接结果逐字节一致。
        let img = RawRgbaImage {
            width: 4,
            height: 3,
            bytes: vec![0x5Au8; 4 * 3 * 4],
        };
        let mut ref_buf = Vec::new();
        ref_buf.push(b'I');
        ref_buf.extend_from_slice(&img.width.to_be_bytes());
        ref_buf.extend_from_slice(&img.height.to_be_bytes());
        ref_buf.extend_from_slice(&img.bytes);
        assert_eq!(
            compute_snapshot_digest(None, Some(&img), &[]),
            Some(sha256(&ref_buf))
        );
    }

    #[test]
    fn self_write_tracker_enforces_capacity_and_ttl() {
        let mut tracker = SelfWriteTracker::new();
        let base = Instant::now();

        // 连续写入超过容量 16 时淘汰最旧条目。
        for seq in 1..=20u64 {
            tracker.record_at(seq, base);
        }
        assert!(!tracker.contains_at(1, base));
        assert!(!tracker.contains_at(4, base));
        assert!(tracker.contains_at(5, base));
        assert!(tracker.contains_at(20, base));

        // 超过 5 秒 TTL 自动过期。
        let expired = base + SELF_WRITE_TTL + Duration::from_millis(1);
        assert!(!tracker.contains_at(20, expired));

        // 区间记录覆盖如 Windows EmptyClipboard + SetClipboardData 的 +2 跨度。
        let mut range_tracker = SelfWriteTracker::new();
        range_tracker.record_range(Some(10), 12);
        assert!(!range_tracker.contains(10));
        assert!(range_tracker.contains(11));
        assert!(range_tracker.contains(12));
    }

    #[test]
    fn native_png_fallback_normalizes_valid_png_and_rejects_corrupt_bytes() {
        let raw = RawRgbaImage {
            width: 3,
            height: 2,
            bytes: vec![200u8; 3 * 2 * 4],
        };
        let png = encode_rgba_to_png(&raw).expect("应成功编码测试 PNG");
        let restored = normalize_native_png_fallback(&png).expect("合法 PNG 应能回退还原 RGBA");
        assert_eq!(restored, raw);

        assert!(normalize_native_png_fallback(b"corrupt-png-bytes").is_none());
    }
}
