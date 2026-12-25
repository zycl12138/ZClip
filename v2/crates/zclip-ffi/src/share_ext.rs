//! 超轻量移动端分享扩展入口（[`ShareExtensionBridge`]）。
//!
//! 设计目标：
//! - 专为 iOS Share Extension（严格内存预算）与 Android Share Intent 场景打造；
//! - 不启动任何后台轮询、不创建异步运行时、不建立网络连接、不加载 UI 状态；
//! - 单次调用流程：打开 App Group / 共享私有目录内的既有密钥与加密 SQLite ->
//!   构造主动发送事件并端到端加密原子落盘 `history + event_blobs + outbox` ->
//!   立即释放全部句柄与密钥内存（触发 `ZeroizeOnDrop`）；
//! - 主应用下次启动或被唤醒后，打开同一共享容器即可发现并接续投递遗留 `outbox` 任务。

use std::path::Path;

use serde::{Deserialize, Serialize};
use zclip_protocol::delivery::ClipboardPayload;

use crate::mobile_core::{
    build_image_png_payload, build_link_payload, build_text_payload, dispatch_mobile_outbound,
    open_mobile_engine, validate_display_name, MobilePlatform,
};
use crate::FfiResult;

/// 分享扩展单次加密入队回执。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareEnqueueReceipt {
    /// 生成的剪贴板事件唯一标识（十六进制）。
    pub event_id_hex: String,
    /// 本次在 `outbox` 中生成的待发目标设备数量（单机模式下为 0）。
    pub queued_targets: usize,
}

/// 超轻量无状态分享扩展桥接入口。
pub struct ShareExtensionBridge;

impl ShareExtensionBridge {
    /// 在分享扩展中加密入队一段纯文本并立即释放全部资源。
    pub fn enqueue_shared_text(
        shared_container_dir: &Path,
        platform: MobilePlatform,
        display_name: &str,
        text: String,
    ) -> FfiResult<ShareEnqueueReceipt> {
        let payload = build_text_payload(text)?;
        Self::enqueue_payload(shared_container_dir, platform, display_name, payload)
    }

    /// 在分享扩展中加密入队一条链接并立即释放全部资源。
    pub fn enqueue_shared_link(
        shared_container_dir: &Path,
        platform: MobilePlatform,
        display_name: &str,
        url: String,
    ) -> FfiResult<ShareEnqueueReceipt> {
        let payload = build_link_payload(url)?;
        Self::enqueue_payload(shared_container_dir, platform, display_name, payload)
    }

    /// 在分享扩展中加密入队一张 PNG 图片并立即释放全部资源。
    pub fn enqueue_shared_image_png(
        shared_container_dir: &Path,
        platform: MobilePlatform,
        display_name: &str,
        png_bytes: Vec<u8>,
        width: u32,
        height: u32,
    ) -> FfiResult<ShareEnqueueReceipt> {
        let payload = build_image_png_payload(png_bytes, width, height)?;
        Self::enqueue_payload(shared_container_dir, platform, display_name, payload)
    }

    /// 执行极简短生命周期入队并在返回前显式释放数据库句柄与私钥内存。
    fn enqueue_payload(
        shared_container_dir: &Path,
        platform: MobilePlatform,
        display_name: &str,
        payload: ClipboardPayload,
    ) -> FfiResult<ShareEnqueueReceipt> {
        let validated_name = validate_display_name(display_name.to_string())?;

        // 打开共享容器内的既有密钥与加密 SQLite，按需加密写入后立即销毁引擎实例。
        let engine = open_mobile_engine(shared_container_dir, platform, validated_name)?;
        let (event_id, queued_targets) = dispatch_mobile_outbound(&engine, payload)?;
        // 显式释放 SyncEngine、SqliteStore 连接以及内存中已实现 ZeroizeOnDrop 的密钥材料。
        drop(engine);

        Ok(ShareEnqueueReceipt {
            event_id_hex: event_id.to_hex(),
            queued_targets,
        })
    }
}
