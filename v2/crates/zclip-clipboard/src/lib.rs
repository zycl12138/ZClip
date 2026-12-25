//! ZClip v2 跨平台桌面剪贴板监听、内容标准化、隐藏项抑制与写回适配层。
//!
//! 模块划分：
//! - [`backend`]：剪贴板快照结构、[`ClipboardBackend`] 抽象、RGBA ↔ PNG 编解码、
//!   [`SystemClipboard`] 与纯内存 [`MockClipboardBackend`]；
//! - [`normalize`]：剪贴板内容分类与标准化（文本 / 合法 HTTP(S) 链接 / PNG 图片 / 隐藏项抑制）；
//! - [`watcher`]：低功耗自适应退避监听器 [`ClipboardWatcher`]（支持原子暂停零读取与优雅停止）。

pub mod backend;
pub mod normalize;
pub mod watcher;

pub use backend::{
    decode_png_to_rgba, encode_rgba_to_png, validate_dimensions, ClipboardBackend, ClipboardError,
    ClipboardResult, ClipboardSnapshot, MockClipboardBackend, RawRgbaImage, SystemClipboard,
    MAX_CLIPBOARD_PNG_BYTES, MAX_IMAGE_DIMENSION, MAX_IMAGE_PIXELS,
};
pub use normalize::{classify_and_normalize, is_valid_http_link};
pub use watcher::{
    ClipboardWatchEvent, ClipboardWatcher, WatcherConfig, DEFAULT_ACTIVE_INTERVAL_MS,
    DEFAULT_EVENT_CHANNEL_CAPACITY, DEFAULT_IDLE_STEP_MS, DEFAULT_IDLE_TICKS_BEFORE_BACKOFF,
    DEFAULT_MAX_IDLE_INTERVAL_MS,
};
