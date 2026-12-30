//! ZClip v2 跨平台桌面剪贴板监听、原生探针、内容标准化、隐藏项抑制、一键直贴、离线 OCR 与写回适配层。
//!
//! 模块划分：
//! - [`autopaste`]：跨平台前台目标捕获/恢复、辅助功能权限静默查询与系统级一键直贴（Auto-Paste）；
//! - [`native`]：macOS / Windows 系统原生序号快路径、隐藏项 fail-closed 探测、前台应用与 UWP 真实进程识别、原生 PNG 读取与文件剪贴板读写；
//! - [`backend`]：剪贴板快照结构、[`ClipboardBackend`] 抽象、共享自写序号防回环队列、RGBA ↔ PNG 编解码、
//!   [`SystemClipboard`] 与纯内存 [`MockClipboardBackend`]；
//! - [`normalize`]：剪贴板内容分类、多格式图片转 PNG、纯文本粘贴清洗、默认排除应用列表与规范化黑名单匹配；
//! - [`ocr`]：零体积系统原生离线图片文字与二维码/条码识别（macOS `Vision.framework` / Windows `Windows.Media.Ocr`）；
//! - [`watcher`]：基于 `spawn_blocking` 的低功耗自适应退避监听器 [`ClipboardWatcher`]（支持自写防回环、热更新黑名单、原子暂停零读取、即时唤醒恢复与优雅停止）。

pub mod autopaste;
pub mod backend;
pub mod native;
pub mod normalize;
pub mod ocr;
pub mod watcher;

pub use autopaste::*;
pub use backend::{
    decode_png_to_rgba, encode_rgba_to_png, validate_dimensions, ClipboardBackend, ClipboardError,
    ClipboardResult, ClipboardSnapshot, MockClipboardBackend, RawRgbaImage, SystemClipboard,
    MAX_CLIPBOARD_PNG_BYTES, MAX_DECODE_IMAGE_DIMENSION, MAX_IMAGE_DECODE_ALLOC_BYTES,
    MAX_IMAGE_DIMENSION, MAX_IMAGE_PIXELS,
};
pub use native::{
    frontmost_app_identifier, is_native_clipboard_concealed, native_clipboard_sequence,
    read_native_clipboard_files, read_native_clipboard_png_bytes, write_native_clipboard_files,
    MAX_NATIVE_CLIPBOARD_FILES,
};
pub use normalize::{
    classify_and_normalize, default_excluded_apps, encode_image_bytes_to_png, is_app_excluded,
    is_valid_http_link, strip_for_plain_text_paste, DEFAULT_EXCLUDED_APPS,
};
pub use ocr::*;
pub use watcher::{
    ClipboardWatchEvent, ClipboardWatcher, WatcherConfig, WatcherEvent, DEFAULT_ACTIVE_INTERVAL_MS,
    DEFAULT_EVENT_CHANNEL_CAPACITY, DEFAULT_IDLE_STEP_MS, DEFAULT_IDLE_TICKS_BEFORE_BACKOFF,
    DEFAULT_MAX_IDLE_INTERVAL_MS,
};
