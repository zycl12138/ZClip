//! ZClip v2 跨平台桌面剪贴板监听、原生探针、内容标准化、隐藏项抑制与写回适配层。
//!
//! 模块划分：
//! - [`native`]：macOS / Windows 系统原生序号快路径、隐藏项探测、前台应用识别与文件剪贴板读写；
//! - [`backend`]：剪贴板快照结构、[`ClipboardBackend`] 抽象、RGBA ↔ PNG 编解码、
//!   [`SystemClipboard`] 与纯内存 [`MockClipboardBackend`]；
//! - [`normalize`]：剪贴板内容分类、多格式图片转 PNG、默认排除应用列表与黑名单匹配；
//! - [`watcher`]：低功耗自适应退避监听器 [`ClipboardWatcher`]（支持快路径判重、热更新黑名单、原子暂停零读取与优雅停止）。

pub mod backend;
pub mod native;
pub mod normalize;
pub mod watcher;

pub use backend::{
    decode_png_to_rgba, encode_rgba_to_png, validate_dimensions, ClipboardBackend, ClipboardError,
    ClipboardResult, ClipboardSnapshot, MockClipboardBackend, RawRgbaImage, SystemClipboard,
    MAX_CLIPBOARD_PNG_BYTES, MAX_IMAGE_DIMENSION, MAX_IMAGE_PIXELS,
};
pub use native::{
    frontmost_app_identifier, is_native_clipboard_concealed, native_clipboard_sequence,
    read_native_clipboard_files, write_native_clipboard_files,
};
pub use normalize::{
    classify_and_normalize, default_excluded_apps, encode_image_bytes_to_png, is_app_excluded,
    is_valid_http_link, DEFAULT_EXCLUDED_APPS,
};
pub use watcher::{
    ClipboardWatchEvent, ClipboardWatcher, WatcherConfig, WatcherEvent, DEFAULT_ACTIVE_INTERVAL_MS,
    DEFAULT_EVENT_CHANNEL_CAPACITY, DEFAULT_IDLE_STEP_MS, DEFAULT_IDLE_TICKS_BEFORE_BACKOFF,
    DEFAULT_MAX_IDLE_INTERVAL_MS,
};
