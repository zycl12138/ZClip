//! 客户端与自建远程中转服务端共用的精简协议契约（`zclip/v2`）。
//!
//! 本模块由 `zclip-net`（客户端）与 `zclip-server`（服务端）直接共享，
//! 确保 HTTP 路径、请求头、认证挑战、在线 WebSocket 帧与离线暂存/补收 DTO 在编译期完全对齐。
//! 服务端绝不持有客户端私钥或内容解密密钥，所有剪贴板正文与图片在任何路径上均保持端到端密文。

use serde::{Deserialize, Serialize};
use zclip_crypto::identity::{derive_device_id, DeviceKeyMaterial, DevicePublicIdentity};
use zclip_crypto::sha256;
use zclip_crypto::signing::{sign_canonical, verify_canonical};

use crate::delivery::{DeliveryDescriptor, SignedCancel, SignedReceipt};
use crate::membership::MembershipRecord;
use crate::types::{
    DeviceId, Digest32, EventId, GroupId, MembershipId, OperationId, Signature64,
    MAX_CONTROL_TTL_MS,
};
use crate::{ProtocolError, ProtocolResult};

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
/// 登记跨网分块文件密文暂存并获取批量上传凭证（受服务端 `max_relay_file_bytes` 配额保护）。
pub const PATH_FILES_STAGE: &str = "/v1/files/stage";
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

/// 携带会话令牌的 HTTP 请求头名称（十六进制 16 字节公开会话 ID）。
pub const HEADER_SESSION_TOKEN: &str = "x-zclip-session";
/// 携带请求 PoP 时间戳的 HTTP 请求头名称（十进制 Unix 毫秒）。
pub const HEADER_POP_TIMESTAMP: &str = "x-zclip-ts";
/// 携带请求 PoP（Proof-of-Possession）HMAC-SHA256 签名的 HTTP 请求头名称（64 字符十六进制）。
pub const HEADER_POP_MAC: &str = "x-zclip-mac";
/// 跳板机反代到家里服务端时注入的可选反代鉴权头（与可信反代 `/32` IP 双因子校验）。
pub const HEADER_PROXY_AUTH: &str = "x-zclip-proxy-auth";
/// 携带一次性 Blob 上传令牌的 HTTP 请求头名称。
pub const HEADER_UPLOAD_TOKEN: &str = "x-zclip-upload-token";
/// 携带精准目标入组 ID 的 HTTP 请求头名称（下载 Blob 权限核验用）。
pub const HEADER_TARGET_MEMBERSHIP: &str = "x-zclip-target-membership";
/// 携带事件标识的 HTTP 请求头名称（下载 Blob 权限核验用）。
pub const HEADER_EVENT_ID: &str = "x-zclip-event-id";
/// CBOR 媒体类型。
pub const CONTENT_TYPE_CBOR: &str = "application/cbor";
/// 请求 PoP 时间戳允许的最大时钟偏差窗口（±120 秒，单位毫秒）。
pub const POP_CLOCK_SKEW_WINDOW_MS: u64 = 120_000;
/// 服务端签发的一次性/限时设备注册码固定前缀。
pub const ENROLLMENT_TOKEN_PREFIX: &str = "zc_enroll_";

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

/// 认证第一步请求：提供设备公开身份与临时 X25519 公钥（零明文凭据上线路）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthBeginRequest {
    /// 协议版本（必须为 `zclip/v2`）。
    pub protocol: String,
    /// 设备公开身份（`device_id` 必须与 `signing_public_key` 派生一致）。
    pub identity: DevicePublicIdentity,
    /// 客户端随机数（16 字节）。
    #[serde(with = "serde_bytes")]
    pub client_nonce: [u8; 16],
    /// 本轮握手客户端临时 X25519 公钥（32 字节，用于派生永不出网的会话认证密钥）。
    #[serde(with = "serde_bytes")]
    pub client_eph_pub: [u8; 32],
}

/// 服务端在认证第一步签署的规范握手上下文（域分离 `kind="auth-challenge", role="server"`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerAuthChallengeTranscript {
    /// 协议版本。
    pub protocol: String,
    /// 挑战标识。
    #[serde(with = "serde_bytes")]
    pub challenge_id: [u8; 16],
    /// 客户端随机数。
    #[serde(with = "serde_bytes")]
    pub client_nonce: [u8; 16],
    /// 服务端随机挑战数。
    #[serde(with = "serde_bytes")]
    pub server_nonce: [u8; 32],
    /// 客户端临时 X25519 公钥。
    #[serde(with = "serde_bytes")]
    pub client_eph_pub: [u8; 32],
    /// 服务端临时 X25519 公钥。
    #[serde(with = "serde_bytes")]
    pub server_eph_pub: [u8; 32],
    /// 请求方设备标识。
    pub device_id: DeviceId,
    /// 服务端长期 Ed25519 身份公钥。
    #[serde(with = "serde_bytes")]
    pub server_identity_pub: [u8; 32],
    /// 签发时间。
    pub issued_at_ms: u64,
    /// 过期时间。
    pub expires_at_ms: u64,
}

/// 认证第一步响应：服务端签发的短期挑战、临时 X25519 公钥与长期身份公钥签名。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthBeginResponse {
    /// 挑战唯一标识（16 字节）。
    #[serde(with = "serde_bytes")]
    pub challenge_id: [u8; 16],
    /// 服务端随机挑战数（32 字节）。
    #[serde(with = "serde_bytes")]
    pub server_nonce: [u8; 32],
    /// 本轮握手服务端临时 X25519 公钥（32 字节）。
    #[serde(with = "serde_bytes")]
    pub server_eph_pub: [u8; 32],
    /// 服务端长期 Ed25519 身份公钥（供客户端 TOFU/指纹钉扎核验）。
    #[serde(with = "serde_bytes")]
    pub server_identity_pub: [u8; 32],
    /// 挑战签发时间（Unix 毫秒）。
    pub issued_at_ms: u64,
    /// 挑战过期时间（Unix 毫秒）。
    pub expires_at_ms: u64,
    /// 服务端对 [`ServerAuthChallengeTranscript`] 的 Ed25519 签名。
    pub server_signature: Signature64,
}

/// 认证挑战待签名规范载荷（客户端以 `kind="auth-challenge", role="device"` 签名，强绑定双方临时密钥与服务端公钥）。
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
    /// 客户端临时 X25519 公钥。
    #[serde(with = "serde_bytes")]
    pub client_eph_pub: [u8; 32],
    /// 服务端临时 X25519 公钥。
    #[serde(with = "serde_bytes")]
    pub server_eph_pub: [u8; 32],
    /// 设备标识。
    pub device_id: DeviceId,
    /// 服务端长期 Ed25519 身份公钥（防跳板机中间人转发）。
    #[serde(with = "serde_bytes")]
    pub server_identity_pub: [u8; 32],
    /// 签发时间。
    pub issued_at_ms: u64,
    /// 过期时间。
    pub expires_at_ms: u64,
}

/// 认证第二步携带的零明文准入凭据类型。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AuthCredentialKind {
    /// 已入白名单设备的免密登录（纯靠 Ed25519 设备签名 + X25519 协商）。
    #[default]
    None,
    /// 一次性注册码或实例密码的 HMAC-SHA256 零明文证明（服务端按当前鉴权模式校验）。
    SecretProof,
    /// 由已授权老设备跨网配对签发的临时单设备准入票据证明（绑定 `pairing_id`）。
    PairingGrant {
        /// 跨网配对引导会话 ID。
        #[serde(with = "serde_bytes")]
        pairing_id: [u8; 16],
    },
}

/// 认证第二步请求：提交强信道绑定 Ed25519 挑战签名与可选零明文准入证明。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthFinishRequest {
    /// 挑战标识。
    #[serde(with = "serde_bytes")]
    pub challenge_id: [u8; 16],
    /// 设备标识。
    pub device_id: DeviceId,
    /// 对 [`AuthChallengeTranscript`] 的 Ed25519 签名。
    pub signature: Signature64,
    /// 零明文准入凭据类型。
    #[serde(default)]
    pub credential_kind: AuthCredentialKind,
    /// 对应的 32 字节 HMAC-SHA256 零明文证明（当 `credential_kind != None` 时必填）。
    #[serde(default, with = "serde_bytes")]
    pub credential_proof: Option<Vec<u8>>,
    /// 可选设备展示名称（仅在新设备首次写入白名单时记录备注，不参与信任判定）。
    #[serde(default)]
    pub device_label: Option<String>,
}

/// 鉴权通过后服务端下发的能力与运行模式元数据（不再经公开 `/healthz` 暴露）。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ServerCapabilities {
    /// 服务端单次文件分块中转总大小上限（字节）。
    pub max_relay_file_bytes: u64,
    /// 服务端宣告的公网可用 UDP STUN 地址（若关闭或公网不适用则为 `None`）。
    #[serde(default)]
    pub udp_stun_addr: Option<String>,
    /// 服务端当前启用的准入模式（`"allowlist"` / `"hybrid"` / `"password"`）。
    pub auth_mode: String,
    /// 当前设备是否已被纳入服务端持久白名单（后续重连可无密码免密认证）。
    pub device_enrolled: bool,
}

/// 认证第二步响应：签发公开会话标识及服务端能力（秘密 `session_mac_key` 由双方内存独立派生，绝不出网）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthFinishResponse {
    /// 实例会话公开标识（16 字节随机值，不含秘密 MAC 密钥）。
    #[serde(with = "serde_bytes")]
    pub session_token: [u8; 16],
    /// 会话过期时间（Unix 毫秒）。
    pub expires_at_ms: u64,
    /// 鉴权后下发的服务端能力与准入状态。
    #[serde(default)]
    pub server_capabilities: ServerCapabilities,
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
    /// 可选成员归属证明（首次 HTTP 补收认领尚未绑定过路由的 `target_membership_id` 时用于密码学防抢注）。
    #[serde(default)]
    pub membership_proof: Option<MembershipRecord>,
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

/// 跨网分块文件暂存登记中的单个加密分块描述。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageFileChunkSpec {
    /// 加密分块 SHA-256 摘要。
    pub digest: Digest32,
    /// 加密分块字节长度（包含 24B nonce 与 16B AEAD tag）。
    pub length: u32,
}

/// 跨网分块文件暂存登记请求（仅向服务端申报密文摘要与授权目标，不含文件名或内容密钥）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageFileRequest {
    /// 关联的剪贴板文件事件标识。
    pub event_id: EventId,
    /// 所属同步组标识。
    pub origin_group_id: GroupId,
    /// 来源设备标识（必须与当前认证会话一致）。
    pub source_device_id: DeviceId,
    /// 被授权下载这批加密分块的精确目标入组标识列表。
    pub targets: Vec<MembershipId>,
    /// 事件绝对过期时间戳（Unix 毫秒）。
    pub expires_at_ms: u64,
    /// 本次事件关联的全部加密分块摘要与长度列表。
    pub chunks: Vec<StageFileChunkSpec>,
    /// 来源设备对本暂存请求的 Ed25519 签名（域分离 `kind="stage-file", role="source"`）。
    pub source_signature: Signature64,
}

#[derive(Serialize)]
struct UnsignedStageFileRequest<'a> {
    event_id: EventId,
    origin_group_id: GroupId,
    source_device_id: DeviceId,
    targets: &'a [MembershipId],
    expires_at_ms: u64,
    chunk_count: u64,
    chunks_digest: Digest32,
}

impl StageFileRequest {
    /// 构造并由来源设备私钥签署跨网文件分块暂存请求（域分离 `kind="stage-file", role="source"`）。
    pub fn sign(
        event_id: EventId,
        origin_group_id: GroupId,
        source_keys: &DeviceKeyMaterial,
        targets: Vec<MembershipId>,
        expires_at_ms: u64,
        chunks: Vec<StageFileChunkSpec>,
    ) -> ProtocolResult<Self> {
        let source_device_id = DeviceId(source_keys.device_id());
        let chunks_digest = compute_stage_file_chunks_digest(&chunks);
        let unsigned = UnsignedStageFileRequest {
            event_id,
            origin_group_id,
            source_device_id,
            targets: &targets,
            expires_at_ms,
            chunk_count: chunks.len() as u64,
            chunks_digest,
        };
        let sig = sign_canonical(
            &source_keys.signing_key(),
            "stage-file",
            "source",
            &unsigned,
        )?;
        Ok(Self {
            event_id,
            origin_group_id,
            source_device_id,
            targets,
            expires_at_ms,
            chunks,
            source_signature: Signature64(sig),
        })
    }

    /// 校验跨网文件分块暂存请求的来源设备身份绑定与 Ed25519 签名。
    pub fn verify(&self, signing_public_key: &[u8; 32]) -> ProtocolResult<()> {
        let expected_device_id = DeviceId(derive_device_id(signing_public_key));
        if self.source_device_id != expected_device_id {
            return Err(ProtocolError::BindingMismatch(
                "文件暂存请求的 source_device_id 与签名公钥不匹配".to_string(),
            ));
        }
        let chunks_digest = compute_stage_file_chunks_digest(&self.chunks);
        let unsigned = UnsignedStageFileRequest {
            event_id: self.event_id,
            origin_group_id: self.origin_group_id,
            source_device_id: self.source_device_id,
            targets: &self.targets,
            expires_at_ms: self.expires_at_ms,
            chunk_count: self.chunks.len() as u64,
            chunks_digest,
        };
        verify_canonical(
            signing_public_key,
            "stage-file",
            "source",
            &unsigned,
            &self.source_signature.0,
        )?;
        Ok(())
    }
}

/// 对暂存文件分块列表计算确定性 SHA-256 承诺摘要（支持超大文件分块数而不受 64 KiB 控制 CBOR 上限限制）。
fn compute_stage_file_chunks_digest(chunks: &[StageFileChunkSpec]) -> Digest32 {
    let mut buf = Vec::with_capacity(28 + 8 + chunks.len() * 36);
    buf.extend_from_slice(b"zclip/v2/stage-file-chunks:\0");
    buf.extend_from_slice(&(chunks.len() as u64).to_be_bytes());
    for c in chunks {
        buf.extend_from_slice(c.digest.as_bytes());
        buf.extend_from_slice(&c.length.to_be_bytes());
    }
    Digest32(sha256(&buf))
}

/// 单个加密文件分块的上传凭证。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageFileUploadTicket {
    /// 加密分块摘要。
    pub digest: Digest32,
    /// 一次性上传令牌（若 `already_present == true` 可为空串）。
    pub upload_token: String,
    /// 服务端是否已存在同摘要加密分块（存在时跳过重复上传）。
    pub already_present: bool,
}

/// 跨网分块文件暂存登记响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageFileResponse {
    /// 与请求分块一一对应的上传凭证列表。
    pub tickets: Vec<StageFileUploadTicket>,
    /// 服务端实际暂存截止时间戳（Unix 毫秒）。
    pub staging_expires_at_ms: u64,
}

/// NAT 映射行为分类（由 STUN / 服务端 UDP 地址反射探测得出）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NatKind {
    /// 具备公网直达地址或无 NAT 映射变化。
    Open,
    /// 端点无关映射（Cone NAT），极易完成 UDP P2P 打洞。
    FullCone,
    /// 地址/端口受限圆锥 NAT，可通过同时发包完成 UDP 打洞。
    RestrictedCone,
    /// 对称 NAT（不同目标分配不同外网端口），通常自动回退到密文中转。
    Symmetric,
    /// 尚未完成探测或当前处于纯离线/单机模式。
    #[default]
    Unknown,
}

/// P2P UDP 候选地址类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum P2pCandidateKind {
    /// 本机局域网网卡地址。
    Host,
    /// 经 STUN 或中转服务端 UDP 反射得到的公网映射地址。
    ServerReflexive,
    /// 打洞探测过程中由对端观测到的真实来包地址。
    PeerReflexive,
}

/// P2P 打洞候选 UDP 端点。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pCandidate {
    /// `ip:port` 格式 UDP 端点地址。
    pub addr: String,
    /// 候选地址类别。
    pub kind: P2pCandidateKind,
    /// 候选优先级（数值越大越优先尝试）。
    pub priority: u32,
}

/// P2P 打洞协商信令类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum P2pSignalKind {
    /// 发起方提出打洞邀约并携带己方 UDP 候选地址与 NAT 类型。
    Offer,
    /// 响应方回传己方 UDP 候选地址与 NAT 类型，准备同时打洞。
    Answer,
    /// 双方确认已进入打洞窗口，同步开始双向 UDP 穿透探测。
    PunchReady,
}

/// 端到端 Ed25519 签名的 P2P 打洞信令载荷（防止中转服务器伪造或篡改候选地址）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pSignalPayload {
    /// 单次打洞会话随机标识（16 字节）。
    #[serde(with = "serde_bytes")]
    pub session_id: [u8; 16],
    /// 信令阶段类型。
    pub kind: P2pSignalKind,
    /// 发送方设备身份标识。
    pub sender_device_id: DeviceId,
    /// 发送方当前入组标识。
    pub sender_membership_id: MembershipId,
    /// 目标接收方入组标识。
    pub target_membership_id: MembershipId,
    /// 发送方观测到的 NAT 类型。
    pub nat_kind: NatKind,
    /// 发送方提供的 UDP 候选地址列表（最多 16 个）。
    pub candidates: Vec<P2pCandidate>,
    /// 本次打洞双方用于 `ZCP1` 探针校验的 16 字节随机令牌。
    #[serde(with = "serde_bytes")]
    pub punch_nonce: [u8; 16],
    /// 信令签发时间戳（Unix 毫秒）。
    pub issued_at_ms: u64,
    /// 信令有效期截止时间戳（Unix 毫秒，不超过 300 秒）。
    pub expires_at_ms: u64,
    /// 发送方 Ed25519 签名（`kind="p2p-signal", role="peer"`）。
    pub signature: Signature64,
}

#[derive(Serialize)]
struct UnsignedP2pSignal<'a> {
    #[serde(with = "serde_bytes")]
    session_id: &'a [u8; 16],
    kind: P2pSignalKind,
    sender_device_id: DeviceId,
    sender_membership_id: MembershipId,
    target_membership_id: MembershipId,
    nat_kind: NatKind,
    candidates: &'a [P2pCandidate],
    #[serde(with = "serde_bytes")]
    punch_nonce: &'a [u8; 16],
    issued_at_ms: u64,
    expires_at_ms: u64,
}

impl P2pSignalPayload {
    /// 单条打洞信令允许携带的最大候选地址数。
    pub const MAX_CANDIDATES: usize = 16;

    /// 使用发送方 Ed25519 私钥签发一条防篡改 P2P 打洞信令。
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        session_id: [u8; 16],
        kind: P2pSignalKind,
        sender_keys: &DeviceKeyMaterial,
        sender_membership_id: MembershipId,
        target_membership_id: MembershipId,
        nat_kind: NatKind,
        candidates: Vec<P2pCandidate>,
        punch_nonce: [u8; 16],
        now_ms: u64,
    ) -> ProtocolResult<Self> {
        if candidates.len() > Self::MAX_CANDIDATES {
            return Err(ProtocolError::BudgetExceeded(
                "P2P 候选地址数量超出上限".to_string(),
            ));
        }
        let sender_device_id = DeviceId(sender_keys.device_id());
        let expires_at_ms = now_ms.saturating_add(MAX_CONTROL_TTL_MS);
        let unsigned = UnsignedP2pSignal {
            session_id: &session_id,
            kind,
            sender_device_id,
            sender_membership_id,
            target_membership_id,
            nat_kind,
            candidates: &candidates,
            punch_nonce: &punch_nonce,
            issued_at_ms: now_ms,
            expires_at_ms,
        };
        let sig = sign_canonical(&sender_keys.signing_key(), "p2p-signal", "peer", &unsigned)?;
        Ok(Self {
            session_id,
            kind,
            sender_device_id,
            sender_membership_id,
            target_membership_id,
            nat_kind,
            candidates,
            punch_nonce,
            issued_at_ms: now_ms,
            expires_at_ms,
            signature: Signature64(sig),
        })
    }

    /// 校验 P2P 打洞信令的时效、候选上限与发送方 Ed25519 签名。
    pub fn verify(
        &self,
        expected_sender_signing_key: &[u8; 32],
        now_ms: u64,
    ) -> ProtocolResult<()> {
        if self.candidates.len() > Self::MAX_CANDIDATES {
            return Err(ProtocolError::BudgetExceeded(
                "P2P 候选地址数量超出上限".to_string(),
            ));
        }
        if self.expires_at_ms < self.issued_at_ms
            || self.expires_at_ms - self.issued_at_ms > MAX_CONTROL_TTL_MS
        {
            return Err(ProtocolError::BudgetExceeded(
                "P2P 信令有效期超出 300s 限制".to_string(),
            ));
        }
        if now_ms > self.expires_at_ms {
            return Err(ProtocolError::Expired("P2P 打洞信令已过期".to_string()));
        }
        let expected_device_id = DeviceId(zclip_crypto::identity::derive_device_id(
            expected_sender_signing_key,
        ));
        if self.sender_device_id != expected_device_id {
            return Err(ProtocolError::BindingMismatch(
                "P2P 信令发送方设备标识与公钥不匹配".to_string(),
            ));
        }
        let unsigned = UnsignedP2pSignal {
            session_id: &self.session_id,
            kind: self.kind,
            sender_device_id: self.sender_device_id,
            sender_membership_id: self.sender_membership_id,
            target_membership_id: self.target_membership_id,
            nat_kind: self.nat_kind,
            candidates: &self.candidates,
            punch_nonce: &self.punch_nonce,
            issued_at_ms: self.issued_at_ms,
            expires_at_ms: self.expires_at_ms,
        };
        verify_canonical(
            expected_sender_signing_key,
            "p2p-signal",
            "peer",
            &unsigned,
            &self.signature.0,
        )?;
        Ok(())
    }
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
        /// 可选成员归属证明（`Genesis` 或 `Add`，首次认领 `membership_id` 时防止他人抢注）。
        #[serde(default)]
        membership_proof: Option<MembershipRecord>,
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
    /// P2P UDP 打洞协商信令转发（由客户端端到端签名，服务端仅做在线路由转发）。
    P2pSignal {
        /// 目标接收方入组标识。
        target_membership_id: MembershipId,
        /// 来源发送方入组标识。
        from_membership_id: MembershipId,
        /// 签名后的打洞信令载荷。
        signal: P2pSignalPayload,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p2p_signal_sign_verify_and_tamper_rejection() {
        let alice = DeviceKeyMaterial::generate();
        let bob = DeviceKeyMaterial::generate();
        let sender_mid = MembershipId::random();
        let target_mid = MembershipId::random();
        let mut sig = P2pSignalPayload::sign(
            [0x11; 16],
            P2pSignalKind::Offer,
            &alice,
            sender_mid,
            target_mid,
            NatKind::FullCone,
            vec![P2pCandidate {
                addr: "203.0.113.5:51234".to_string(),
                kind: P2pCandidateKind::ServerReflexive,
                priority: 100,
            }],
            [0x22; 16],
            10_000,
        )
        .unwrap();

        sig.verify(&alice.public_identity().signing_public_key, 15_000)
            .expect("合法签名应验证通过");
        // 错误公钥必须拒绝。
        assert!(sig
            .verify(&bob.public_identity().signing_public_key, 15_000)
            .is_err());
        // 篡改候选地址必须验签失败（防止中转服务器伪造候选）。
        sig.candidates[0].addr = "198.51.100.99:9999".to_string();
        assert!(sig
            .verify(&alice.public_identity().signing_public_key, 15_000)
            .is_err());
    }

    #[test]
    fn stage_file_request_sign_verify_and_tamper_rejection() {
        let alice = DeviceKeyMaterial::generate();
        let bob = DeviceKeyMaterial::generate();
        let req = StageFileRequest::sign(
            EventId::random(),
            GroupId::random(),
            &alice,
            vec![MembershipId::random()],
            99_000,
            vec![StageFileChunkSpec {
                digest: Digest32([0x5A; 32]),
                length: 4096,
            }],
        )
        .unwrap();

        req.verify(&alice.public_identity().signing_public_key)
            .expect("合法源端签名应通过验证");
        // 错误公钥必须拒绝。
        assert!(req
            .verify(&bob.public_identity().signing_public_key)
            .is_err());

        // 篡改目标列表必须验签失败。
        let mut tampered_targets = req.clone();
        tampered_targets.targets.push(MembershipId::random());
        assert!(tampered_targets
            .verify(&alice.public_identity().signing_public_key)
            .is_err());

        // 篡改分块摘要或长度必须验签失败。
        let mut tampered_chunk = req.clone();
        tampered_chunk.chunks[0].length += 1;
        assert!(tampered_chunk
            .verify(&alice.public_identity().signing_public_key)
            .is_err());

        let mut tampered_exp = req;
        tampered_exp.expires_at_ms += 1_000;
        assert!(tampered_exp
            .verify(&alice.public_identity().signing_public_key)
            .is_err());
    }

    #[test]
    fn membership_subject_ownership_proof_validates_genesis_and_add_and_blocks_forgery() {
        let alice = DeviceKeyMaterial::generate();
        let bob = DeviceKeyMaterial::generate();

        let genesis = MembershipRecord::create_genesis(&alice, "Alice", 10_000).unwrap();
        let (gid, alice_mid) = match &genesis {
            MembershipRecord::Genesis(g) => (g.group_id, g.membership_id),
            _ => unreachable!(),
        };
        genesis
            .verify_subject_ownership(
                gid,
                alice_mid,
                DeviceId(alice.device_id()),
                &alice.public_identity().signing_public_key,
            )
            .expect("合法 Genesis 归属证明应通过");
        // 他人不能拿 Alice 的 Genesis 冒充归属。
        assert!(genesis
            .verify_subject_ownership(
                gid,
                alice_mid,
                DeviceId(bob.device_id()),
                &bob.public_identity().signing_public_key,
            )
            .is_err());

        let add = MembershipRecord::create_add(
            gid,
            alice_mid,
            &alice,
            &bob,
            "Bob",
            vec![genesis.unsigned_digest().unwrap()],
            11_000,
        )
        .unwrap();
        let bob_mid = match &add {
            MembershipRecord::Add(a) => a.membership_id,
            _ => unreachable!(),
        };
        add.verify_subject_ownership(
            gid,
            bob_mid,
            DeviceId(bob.device_id()),
            &bob.public_identity().signing_public_key,
        )
        .expect("合法 Add 归属证明应通过");
        // 错误组 ID 或错误 membership_id 必须拒绝。
        assert!(add
            .verify_subject_ownership(
                GroupId::random(),
                bob_mid,
                DeviceId(bob.device_id()),
                &bob.public_identity().signing_public_key,
            )
            .is_err());
    }
}
