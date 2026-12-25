//! 客户端与服务端、设备间共用的精简传输线格式消息（`zclip/v2`）。
//!
//! 局域网直连、P2P 直连（预留）与远程密文中转共享完全一致的业务消息结构，
//! 通道切换不改变事件身份、密文体和目标签名回执。

use serde::{Deserialize, Serialize};

use crate::delivery::{DeliveryDescriptor, SignedCancel, SignedReceipt};
use crate::membership::MembershipRecord;
use crate::types::{Digest32, EventId, GroupId, MembershipId};

/// 设备间（局域网、P2P 直连或中转）交换的统一业务帧枚举。
///
/// 注意：密文正文大载荷可单独流式传输或随帧附带，但严禁出现任何明文剪贴板正文。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WireMessage {
    /// 增量交换成员变更记录（全员平等同步组状态）。
    MembershipSync {
        /// 所属同步组。
        group_id: GroupId,
        /// 不可变签名成员记录列表。
        records: Vec<MembershipRecord>,
    },
    /// 端到端加密事件投递（描述符 + 密文体）。
    Delivery {
        /// 源端签名投递描述符。
        descriptor: DeliveryDescriptor,
        /// 应用层端到端密文体。
        #[serde(with = "serde_bytes")]
        ciphertext_body: Vec<u8>,
    },
    /// 目标端签名接收确认回执。
    Receipt(SignedReceipt),
    /// 精确任务取消指令（撤销或拒收）。
    Cancel(SignedCancel),
    /// 流式拉取文件事件的单个端到端加密分块（局域网 TLS 1.3 或 QUIC P2P 直连使用）。
    FileChunkRequest {
        /// 所属剪贴板文件事件标识。
        event_id: EventId,
        /// 清单内的文件索引（从 0 开始）。
        file_index: u32,
        /// 文件内的分块索引（从 0 开始）。
        chunk_index: u32,
        /// 期望校验的密文分块 SHA-256 摘要。
        ciphertext_digest: Digest32,
    },
    /// 返回端到端加密的文件分块密文体（接收端须核验摘要后再以分块 AAD 解密）。
    FileChunkResponse {
        /// 所属剪贴板文件事件标识。
        event_id: EventId,
        /// 清单内的文件索引。
        file_index: u32,
        /// 文件内的分块索引。
        chunk_index: u32,
        /// 密文分块 SHA-256 摘要。
        ciphertext_digest: Digest32,
        /// `nonce24 || AEAD(chunk_plaintext)` 密文分块字节。
        #[serde(with = "serde_bytes")]
        ciphertext_body: Vec<u8>,
    },
    /// 拉取文件分块失败时的轻量脱敏错误响应。
    FileChunkError {
        /// 所属剪贴板文件事件标识。
        event_id: EventId,
        /// 机器可读错误码（如 `chunk_not_found`、`access_denied`）。
        code: String,
        /// 脱敏错误说明。
        message: String,
    },
    /// 轻量错误通告（不含明文与密钥）。
    Error {
        /// 固定机器可读错误码。
        code: String,
        /// 是否允许按原幂等键重试（安全校验失败恒为 `false`）。
        retryable: bool,
        /// 关联事件（可选）。
        event_id: Option<EventId>,
        /// 关联目标（可选）。
        target_membership_id: Option<MembershipId>,
    },
}
