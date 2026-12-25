//! 客户端与自建远程中转服务端共用的精简协议契约（`zclip/v2`）。
//!
//! 本模块由 `zclip-net`（客户端）与 `zclip-server`（服务端）直接共享，
//! 确保 HTTP 路径、请求头、认证挑战、在线 WebSocket 帧与离线暂存/补收 DTO 在编译期完全对齐。
//! 服务端绝不持有客户端私钥或内容解密密钥，所有剪贴板正文与图片在任何路径上均保持端到端密文。

use serde::{Deserialize, Serialize};
use zclip_crypto::identity::DevicePublicIdentity;

use crate::delivery::{DeliveryDescriptor, SignedCancel, SignedReceipt};
use crate::membership::MembershipRecord;
use crate::types::{DeviceId, Digest32, EventId, GroupId, MembershipId, OperationId, Signature64};

/// 远程服务端健康检查路径。
pub const PATH_HEALTHZ: &str = "/healthz";
/// 认证第一步（校验实例连接密码并签发挑战随机数）。
pub const PATH_AUTH_BEGIN: &str = "/v1/auth/begin";
/// 认证第二步（提交 Ed25519 挑战签名换取会话令牌）。
pub const PATH_AUTH_FINISH: &str = "/v1/auth/finish";
/// 创建跨网配对有限引导会话。
pub const PATH_PAIRING_CREATE: &str = "/v1/pairing/session";
/// 在引导会话中交换配对材料（仅转发，服务端不批准成员）。
pub const PATH_PAIRING_EXCHANGE: &str = "/v1/pairing/exchange";
/// 登记离线密文暂存描述符并获取上传凭证。
pub const PATH_EVENTS_STAGE: &str = "/v1/events/stage";
/// 上传或下载密文 Blob 的路径前缀（完整路径 `/v1/blobs/{digest_hex}`）。
pub const PATH_BLOBS_PREFIX: &str = "/v1/blobs";
/// 按精确 `target_membership_id` 分页拉取离线补收事件。
pub const PATH_BACKFILL_LIST: &str = "/v1/backfill";
/// 提交目标签名保存回执。
pub const PATH_RECEIPTS: &str = "/v1/receipts";
/// 提交精确任务取消指令。
pub const PATH_CANCEL: &str = "/v1/cancel";
/// 在线密文中转与实时推送 WebSocket 路径。
pub const PATH_WS: &str = "/v1/ws";

/// 携带会话令牌的 HTTP 请求头名称（十六进制 16 字节会话 ID）。
pub const HEADER_SESSION_TOKEN: &str = "x-zclip-session";
/// 携带一次性 Blob 上传令牌的 HTTP 请求头名称。
pub const HEADER_UPLOAD_TOKEN: &str = "x-zclip-upload-token";
/// 携带精准目标入组 ID 的 HTTP 请求头名称（下载 Blob 权限核验用）。
pub const HEADER_TARGET_MEMBERSHIP: &str = "x-zclip-target-membership";
/// 携带事件标识的 HTTP 请求头名称（下载 Blob 权限核验用）。
pub const HEADER_EVENT_ID: &str = "x-zclip-event-id";
/// CBOR 媒体类型。
pub const CONTENT_TYPE_CBOR: &str = "application/cbor";

/// 服务端统一错误响应包（不含正文或密钥）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayErrorEnvelope {
    /// 固定机器可读错误码（如 `auth_failed`、`quota_full`、`access_denied`）。
    pub code: String,
    /// 是否允许沿原幂等键重试（安全校验失败恒为 `false`）。
    pub retryable: bool,
    /// 脱敏说明信息。
    pub message: String,
}

/// 认证第一步请求：提供设备公开身份与自建实例连接密码。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthBeginRequest {
    /// 协议版本（必须为 `zclip/v2`）。
    pub protocol: String,
    /// 设备公开身份（`device_id` 必须与 `signing_public_key` 派生一致）。
    pub identity: DevicePublicIdentity,
    /// 客户端随机数（16 字节）。
    #[serde(with = "serde_bytes")]
    pub client_nonce: [u8; 16],
    /// 部署者配置的实例连接密码（仅接入实例，不授予任何同步组权限）。
    pub instance_password: String,
}

/// 认证第一步响应：服务端签发的短期挑战。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthBeginResponse {
    /// 挑战唯一标识（16 字节）。
    #[serde(with = "serde_bytes")]
    pub challenge_id: [u8; 16],
    /// 服务端随机挑战数（32 字节）。
    #[serde(with = "serde_bytes")]
    pub server_nonce: [u8; 32],
    /// 挑战签发时间（Unix 毫秒）。
    pub issued_at_ms: u64,
    /// 挑战过期时间（Unix 毫秒）。
    pub expires_at_ms: u64,
}

/// 认证挑战待签名规范载荷（客户端以 `kind="auth-challenge", role="device"` 签名）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthChallengeTranscript {
    /// 协议版本。
    pub protocol: String,
    /// 挑战标识。
    #[serde(with = "serde_bytes")]
    pub challenge_id: [u8; 16],
    /// 服务端随机挑战数。
    #[serde(with = "serde_bytes")]
    pub server_nonce: [u8; 32],
    /// 客户端随机数。
    #[serde(with = "serde_bytes")]
    pub client_nonce: [u8; 16],
    /// 设备标识。
    pub device_id: DeviceId,
    /// 签发时间。
    pub issued_at_ms: u64,
    /// 过期时间。
    pub expires_at_ms: u64,
}

/// 认证第二步请求：提交 Ed25519 挑战签名。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthFinishRequest {
    /// 挑战标识。
    #[serde(with = "serde_bytes")]
    pub challenge_id: [u8; 16],
    /// 设备标识。
    pub device_id: DeviceId,
    /// 对 [`AuthChallengeTranscript`] 的 Ed25519 签名。
    pub signature: Signature64,
}

/// 认证第二步响应：签发短期实例访问会话令牌。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthFinishResponse {
    /// 实例会话令牌（16 字节随机值）。
    #[serde(with = "serde_bytes")]
    pub session_token: [u8; 16],
    /// 会话过期时间（Unix 毫秒）。
    pub expires_at_ms: u64,
}

/// 创建跨网配对引导会话请求（仅用于定位交换，不授予组权限）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingCreateRequest {
    /// 邀请方所属同步组标识。
    pub group_id: GroupId,
    /// 邀请方入组标识。
    pub inviter_membership_id: MembershipId,
    /// 有效期（毫秒，最长 10 分钟）。
    pub ttl_ms: u64,
}

/// 创建跨网配对引导会话响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingCreateResponse {
    /// 引导会话标识（16 字节）。
    #[serde(with = "serde_bytes")]
    pub pairing_id: [u8; 16],
    /// 引导访问口令（16 字节）。
    #[serde(with = "serde_bytes")]
    pub pairing_secret: [u8; 16],
    /// 6 位展示配对短码（方便手动核对）。
    pub short_code: String,
    /// 过期时间（Unix 毫秒）。
    pub expires_at_ms: u64,
}

/// 引导会话内交换配对材料请求（发送或拉取）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingExchangeRequest {
    /// 引导会话标识。
    #[serde(with = "serde_bytes")]
    pub pairing_id: [u8; 16],
    /// 引导访问口令。
    #[serde(with = "serde_bytes")]
    pub pairing_secret: [u8; 16],
    /// 要向对端投递的配对载荷（`None` 表示仅拉取对端消息）。
    #[serde(default, with = "serde_bytes")]
    pub outbound_payload: Option<Vec<u8>>,
    /// 已读取的序号游标（仅返回大于该序号的消息）。
    pub after_seq: u64,
}

/// 引导会话内的一条转发消息。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingRelayItem {
    /// 会话内单调序号。
    pub seq: u64,
    /// 发送方设备标识。
    pub sender_device_id: DeviceId,
    /// 不透明配对材料字节（≤ 32 KiB）。
    #[serde(with = "serde_bytes")]
    pub payload: Vec<u8>,
}

/// 引导会话交换响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingExchangeResponse {
    /// 拉取到的新消息列表。
    pub items: Vec<PairingRelayItem>,
}

/// 离线密文暂存登记请求。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageEventRequest {
    /// 来源签名投递描述符。
    pub descriptor: DeliveryDescriptor,
    /// 需要服务端暂存的精确目标子集（必须全部属于 `descriptor.targets`）。
    pub stage_targets: Vec<MembershipId>,
}

/// 离线密文暂存登记响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageEventResponse {
    /// 一次性密文 Blob 上传令牌（十六进制）。
    pub upload_token: String,
    /// 若该密文摘要已存在则无需重复上传。
    pub blob_already_present: bool,
    /// 服务端实际暂存过期时间（Unix 毫秒，不超过事件本身 `expires_at_ms`）。
    pub staging_expires_at_ms: u64,
}

/// 离线补收分页查询请求。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackfillQueryRequest {
    /// 精确目标入组标识（仅返回分配给本 `membership_id` 的任务，绝不越权返回旧 ID 任务）。
    pub target_membership_id: MembershipId,
    /// 游标（上页最后一条的 `server_seq`）。
    pub after_seq: u64,
    /// 单页最大条数（≤ 100）。
    pub limit: usize,
}

/// 离线补收单条待拉取事件项。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackfillEventItem {
    /// 服务端单调投递序列号（用于稳定游标分页）。
    pub server_seq: u64,
    /// 源端签名投递描述符（内含本目标的 `wrapped_key` 与密文摘要）。
    pub descriptor: DeliveryDescriptor,
    /// 暂存截止时间。
    pub staging_expires_at_ms: u64,
}

/// 离线补收分页查询响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackfillQueryResponse {
    /// 本页待补收项列表。
    pub items: Vec<BackfillEventItem>,
    /// 是否仍有更多页待拉取。
    pub has_more: bool,
}

/// 提交目标回执响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptAckResponse {
    /// 回执标识。
    pub op_id: OperationId,
    /// 服务端是否已接收并尝试在线转发。
    pub accepted: bool,
}

/// 提交取消指令响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CancelAckResponse {
    /// 取消指令标识。
    pub op_id: OperationId,
    /// 实际被终止的暂存任务条数。
    pub canceled_staged_tasks: usize,
}

/// WebSocket 双向实时中转消息帧（二进制规范 CBOR 编码）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "frame", rename_all = "snake_case")]
pub enum RelayWsFrame {
    /// 客户端绑定当前活跃组与入组身份，以便接收发往本 `membership_id` 的实时密文。
    BindRoute {
        /// 当前活跃同步组标识。
        group_id: GroupId,
        /// 当前入组标识。
        membership_id: MembershipId,
    },
    /// 服务端确认路由绑定生效。
    RouteBound {
        /// 已绑定的入组标识。
        membership_id: MembershipId,
    },
    /// 端到端加密事件实时在线中转（C→S 指定精确 `target_membership_id`，S→C 原样转发密文）。
    DeliverEnvelope {
        /// 精确目标入组标识。
        target_membership_id: MembershipId,
        /// 源端签名投递描述符。
        descriptor: DeliveryDescriptor,
        /// 端到端加密密文体。
        #[serde(with = "serde_bytes")]
        ciphertext_body: Vec<u8>,
    },
    /// 服务端告知来源端：目标当前不在线，请改走 `/v1/events/stage` 短期暂存（绝不冒充送达）。
    TargetOffline {
        /// 事件标识。
        event_id: EventId,
        /// 离线目标入组标识。
        target_membership_id: MembershipId,
    },
    /// 目标端签名保存/写入回执（双向转发）。
    Receipt {
        /// 回执接收方（事件来源的 `source_membership_id`）。
        to_membership_id: MembershipId,
        /// 目标端签名的完整回执。
        receipt: SignedReceipt,
    },
    /// 不可变签名成员变更记录转发（客户端自行验签合并，服务端不裁决）。
    MembershipBroadcast {
        /// 所属同步组。
        group_id: GroupId,
        /// 目标入组标识列表。
        targets: Vec<MembershipId>,
        /// 不可变签名成员记录列表。
        records: Vec<MembershipRecord>,
    },
    /// 精确任务取消转发。
    CancelForward {
        /// 取消通知的目标成员。
        to_membership_id: MembershipId,
        /// 签名取消指令。
        cancel: SignedCancel,
    },
    /// 心跳保活探测。
    Ping {
        /// 毫秒时间戳。
        ts_ms: u64,
    },
    /// 心跳响应。
    Pong {
        /// 原样回传时间戳。
        ts_ms: u64,
    },
    /// 轻量错误通知（不含明文或凭据）。
    Error(RelayErrorEnvelope),
}

/// 构造密文 Blob 完整路径 `/v1/blobs/{digest_hex}`。
pub fn blob_path(digest: &Digest32) -> String {
    format!("{PATH_BLOBS_PREFIX}/{}", digest.to_hex())
}
