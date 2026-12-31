//! 服务端运行时共享状态模块。
//!
//! 统一管理服务端长期 Ed25519 身份密钥、1-RTT X25519 短期认证挑战、活跃会话（带零化 `session_mac_key`
//! 与 LRU 容量保护）、一次性 Blob 上传凭证、跨网配对有限引导会话（含 5 次输错即焚与单设备准入绑定）、
//! WebSocket 在线路由表与并发配额守卫、`membership_id` 密码学归属证明校验、跨进程实时吊销缓存、
//! 双维度 4096 有界限流与渐进封禁、全局流式上传并发信号量以及优雅停机广播通道。

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::sync::{mpsc, watch, Semaphore};
use zclip_crypto::auth::{
    constant_time_eq_bytes, verify_pairing_grant_proof, RelayAuthKeys, ServerIdentityKey,
};
use zclip_crypto::identity::DevicePublicIdentity;
use zclip_crypto::{random_bytes, CryptoError, Zeroizing};
use zclip_protocol::membership::MembershipRecord;
use zclip_protocol::relay::{PairingRelayItem, RelayErrorEnvelope, RelayWsFrame};
use zclip_protocol::types::{DeviceId, Digest32, GroupId, MembershipId};

use crate::config::{ConfigError, ServerConfig};
use crate::storage::{RelayStorage, StorageError};

/// 认证挑战有效期（60 秒，单位毫秒）。
pub const CHALLENGE_TTL_MS: u64 = 60 * 1000;
/// 认证会话令牌有效期（24 小时，单位毫秒）。
pub const SESSION_TTL_MS: u64 = 24 * 60 * 60 * 1000;
/// 一次性 Blob 上传令牌有效期（10 分钟，单位毫秒）。
pub const UPLOAD_TOKEN_TTL_MS: u64 = 10 * 60 * 1000;
/// 跨网配对引导会话最大有效期（10 分钟，单位毫秒）。
pub const MAX_PAIRING_TTL_MS: u64 = 10 * 60 * 1000;
/// 跨网配对单条材料最大长度（32 KiB）。
pub const MAX_PAIRING_PAYLOAD_BYTES: usize = 32 * 1024;
/// 单个配对会话最多缓存的转发消息条数（防内存膨胀）。
pub const MAX_PAIRING_ITEMS_PER_SESSION: usize = 64;
/// 单个配对会话允许的最大连续口令输错次数（达到后立即销毁会话防爆破）。
pub const MAX_PAIRING_SECRET_ATTEMPTS: u8 = 5;

/// 全局待完成认证挑战缓存硬上限。
pub const MAX_PENDING_CHALLENGES: usize = 2048;
/// 全局活跃会话表硬上限（超限时先清过期，再按最久未使用淘汰）。
pub const MAX_ACTIVE_SESSIONS: usize = 4096;
/// 全局活跃配对会话缓存硬上限。
pub const MAX_ACTIVE_PAIRINGS: usize = 256;
/// 全局一次性上传令牌表硬上限（超限时先清过期，仍满则拒绝）。
pub const MAX_UPLOAD_TOKENS: usize = 8192;
/// 全局在线 WebSocket 路由表硬上限。
pub const MAX_ONLINE_ROUTES: usize = 4096;
/// 入组身份归属内存缓存硬上限（持久化真值存于 SQLite）。
const MAX_MEMBERSHIP_OWNER_CACHE: usize = 8192;

/// 单个 WebSocket 连接出站队列最大帧数（防慢连接堆积）。
pub const WS_OUTBOUND_QUEUE_CAP: usize = 16;
/// 单个 WebSocket 连接出站队列最大入队字节数（64 MiB，防止单条慢连接占满内存）。
pub const WS_OUTBOUND_MAX_BYTES: usize = 64 * 1024 * 1024;

/// 认证失败速率限制滑动窗口时长（60 秒，单位毫秒）。
pub const AUTH_RATE_LIMIT_WINDOW_MS: u64 = 60 * 1000;
/// 1 分钟内触发 429 软限流的认证失败次数阈值。
pub const AUTH_RATE_LIMIT_THRESHOLD: usize = 5;
/// 1 分钟内触发 5 分钟封禁的认证失败次数阈值。
pub const AUTH_BAN_MEDIUM_THRESHOLD: usize = 15;
/// 1 分钟内触发 60 分钟长封禁的认证失败次数阈值。
pub const AUTH_BAN_LONG_THRESHOLD: usize = 30;
/// 中等渐进封禁时长（5 分钟，单位毫秒）。
pub const AUTH_BAN_MEDIUM_DURATION_MS: u64 = 5 * 60 * 1000;
/// 高危渐进封禁时长（60 分钟，单位毫秒）。
pub const AUTH_BAN_LONG_DURATION_MS: u64 = 60 * 60 * 1000;
/// 认证与业务限流来源桶硬上限（4096，防海量伪造来源打爆内存）。
const MAX_RATE_LIMIT_BUCKETS: usize = 4096;

/// 业务接口单 IP 令牌桶容量（放大至 600 以兼容 50 MiB 分块文件突发上传）。
const API_IP_BUCKET_CAP_MILLI: u64 = 600 * 1000;
/// 业务接口单 IP 令牌每秒补充速率（10 req/s）。
const API_IP_REFILL_PER_MS: u64 = 10;
/// 业务接口单设备令牌桶容量（500）。
const API_DEVICE_BUCKET_CAP_MILLI: u64 = 500 * 1000;
/// 业务接口单设备令牌每秒补充速率（10 req/s）。
const API_DEVICE_REFILL_PER_MS: u64 = 10;

/// 跨进程 CLI 吊销状态缓存最大刷新周期（1 秒，确保 ≤ 2 秒内感知 `admin revoke`）。
pub const REVOCATION_SYNC_INTERVAL_MS: u64 = 1_000;

/// 服务端初始化错误。
#[derive(Debug, thiserror::Error)]
pub enum ServerInitError {
    /// 配置校验失败。
    #[error(transparent)]
    Config(#[from] ConfigError),
    /// 存储层初始化失败。
    #[error(transparent)]
    Storage(#[from] StorageError),
    /// 服务端长期 Ed25519 身份密钥加载或创建失败。
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

/// 入组身份设备归属校验错误。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MembershipOwnerError {
    /// 该 `membership_id` 已归属其他设备或绑定到不同同步组，拒绝劫持。
    HijackDenied,
    /// 首次认领尚未登记的 `membership_id` 时缺少有效 `MembershipRecord` 归属证明或验签未通过。
    ProofRequiredOrInvalid,
    /// 持久化存储访问失败。
    StorageFailure,
}

/// 在线路由绑定失败原因。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindRouteError {
    /// 该 `membership_id` 已归属其他设备或绑定到不同同步组，拒绝劫持。
    HijackDenied,
    /// 首次认领缺少有效成员归属证明或验签失败。
    ProofRequiredOrInvalid,
    /// 全局在线路由数已达硬上限。
    RouteLimitExceeded,
    /// 持久化归属表访问失败。
    StorageFailure,
}

/// 跨网配对自动准入票据核验错误。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingGrantError {
    /// 配对引导会话不存在或已过期。
    NotFound,
    /// 零明文配对票据证明校验未通过（累计 5 次将销毁会话）。
    InvalidProof,
    /// 该配对会话的自动准入名额已被其他设备领用。
    AlreadyClaimed,
}

/// 待验证的 1-RTT X25519 短期认证挑战记录。
#[derive(Debug, Clone)]
pub struct PendingChallenge {
    /// 认证第一步绑定的设备公开身份。
    pub identity: DevicePublicIdentity,
    /// 客户端随机数。
    pub client_nonce: [u8; 16],
    /// 服务端随机挑战数。
    pub server_nonce: [u8; 32],
    /// 客户端临时 X25519 公钥。
    pub client_eph_pub: [u8; 32],
    /// 服务端临时 X25519 公钥。
    pub server_eph_pub: [u8; 32],
    /// 服务端长期 Ed25519 身份公钥。
    pub server_identity_pub: [u8; 32],
    /// 协商派生的短期认证证明密钥与会话 PoP 密钥（`Debug` 自动脱敏，释放时自动擦除）。
    pub auth_keys: RelayAuthKeys,
    /// 签发时间戳（Unix 毫秒）。
    pub issued_at_ms: u64,
    /// 过期时间戳（Unix 毫秒）。
    pub expires_at_ms: u64,
}

/// 已通过双向 Ed25519 + X25519 + 零明文准入认证的设备会话。
#[derive(Clone)]
pub struct AuthSession {
    /// 设备标识。
    pub device_id: DeviceId,
    /// 设备公开身份（含 Ed25519 签名公钥）。
    pub identity: DevicePublicIdentity,
    /// 仅驻留内存的会话 PoP HMAC 密钥（离开作用域自动清零，绝不出网或写日志）。
    pub session_mac_key: Zeroizing<[u8; 32]>,
    /// 会话过期时间（Unix 毫秒）。
    pub expires_at_ms: u64,
}

impl fmt::Debug for AuthSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthSession")
            .field("device_id", &self.device_id)
            .field("identity", &self.identity)
            .field("session_mac_key", &"[REDACTED]")
            .field("expires_at_ms", &self.expires_at_ms)
            .finish()
    }
}

/// 带最近访问时间追踪的内部会话存储项（支持 LRU 淘汰）。
struct SessionEntry {
    session: AuthSession,
    last_used_at_ms: AtomicU64,
}

/// 一次性密文 Blob 上传令牌绑定信息。
#[derive(Debug, Clone)]
pub struct UploadTokenEntry {
    /// 预期密文摘要。
    pub digest: Digest32,
    /// 预期密文字节长度。
    pub expected_length: u64,
    /// 关联同步组标识。
    pub group_id: GroupId,
    /// 发起暂存登记的设备标识。
    pub uploader_device_id: DeviceId,
    /// 令牌过期时间（Unix 毫秒）。
    pub expires_at_ms: u64,
}

/// 新建跨网配对会话的返回元数据。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreatedPairing {
    /// 引导会话标识（16 字节）。
    pub pairing_id: [u8; 16],
    /// 引导访问口令（16 字节）。
    pub pairing_secret: [u8; 16],
    /// 6 位展示配对短码。
    pub short_code: String,
    /// 过期时间戳（Unix 毫秒）。
    pub expires_at_ms: u64,
}

/// 跨网配对有限引导会话（仅定位转发不透明字节，绝不审批成员）。
#[derive(Debug, Clone)]
pub struct PairingSession {
    /// 关联同步组标识。
    pub group_id: GroupId,
    /// 邀请方入组标识。
    pub inviter_membership_id: MembershipId,
    /// 引导访问口令（16 字节）。
    pub pairing_secret: [u8; 16],
    /// 6 位展示短码。
    pub short_code: String,
    /// 过期时间（Unix 毫秒）。
    pub expires_at_ms: u64,
    /// 下一条转发消息序号。
    pub next_seq: u64,
    /// 连续口令/票据验证失败次数（满 5 次立即销毁该会话防爆破）。
    pub failed_secret_attempts: u8,
    /// 已通过本配对会话获得单次白名单准入的设备标识（同一会话最多允许 1 台新设备）。
    pub grant_used_by_device_id: Option<DeviceId>,
    /// 待双方拉取的不透明配对材料队列。
    pub items: Vec<PairingRelayItem>,
}

/// WebSocket 出站消息载荷类型。
#[derive(Debug)]
pub enum WsOutboundPayload {
    /// 二进制 CBOR 业务帧。
    Frame(Box<RelayWsFrame>),
    /// RFC 6455 服务端 Ping 心跳探测。
    Ping,
    /// RFC 6455 服务端优雅停机或吊销踢出关闭帧。
    Close,
}

/// WebSocket 写协程消费的出站队列项（Drop 时自动归还已预留字节配额，杜绝计数泄漏）。
#[derive(Debug)]
pub struct QueuedWsItem {
    /// 待发送载荷。
    pub payload: WsOutboundPayload,
    /// 入队时预留的估算字节数。
    reserved_bytes: usize,
    /// 连接级在途总字节计数器。
    queued_bytes: Arc<AtomicUsize>,
}

impl Drop for QueuedWsItem {
    fn drop(&mut self) {
        if self.reserved_bytes > 0 {
            self.queued_bytes
                .fetch_sub(self.reserved_bytes, Ordering::AcqRel);
        }
    }
}

/// 带帧数与总字节双上限保护的单条 WebSocket 连接出站发送器。
#[derive(Debug, Clone)]
pub struct WsOutboundSender {
    tx: mpsc::Sender<QueuedWsItem>,
    queued_bytes: Arc<AtomicUsize>,
    max_bytes: usize,
}

impl WsOutboundSender {
    /// 创建默认配置（帧数上限 16、字节上限 64 MiB）的出站通道。
    pub fn channel() -> (Self, mpsc::Receiver<QueuedWsItem>) {
        Self::channel_with_limits(WS_OUTBOUND_QUEUE_CAP, WS_OUTBOUND_MAX_BYTES)
    }

    /// 创建自定义帧数与字节上限的出站通道（便于单元测试验证边界行为）。
    pub fn channel_with_limits(
        queue_cap: usize,
        max_bytes: usize,
    ) -> (Self, mpsc::Receiver<QueuedWsItem>) {
        let (tx, rx) = mpsc::channel(queue_cap.max(1));
        (
            Self {
                tx,
                queued_bytes: Arc::new(AtomicUsize::new(0)),
                max_bytes,
            },
            rx,
        )
    }

    /// 非阻塞入队业务帧；超过帧数上限或 64 MiB 字节上限时直接拒绝并返回 `false`。
    pub fn try_send_frame(&self, frame: RelayWsFrame) -> bool {
        let est = estimate_ws_frame_bytes(&frame);
        let reserved = self
            .queued_bytes
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                let next = cur.checked_add(est)?;
                if next > self.max_bytes {
                    None
                } else {
                    Some(next)
                }
            });
        if reserved.is_err() {
            return false;
        }
        let item = QueuedWsItem {
            payload: WsOutboundPayload::Frame(Box::new(frame)),
            reserved_bytes: est,
            queued_bytes: Arc::clone(&self.queued_bytes),
        };
        self.tx.try_send(item).is_ok()
    }

    /// 非阻塞入队服务端 Ping 心跳探测帧。
    pub fn try_send_ping(&self) -> bool {
        self.tx
            .try_send(QueuedWsItem {
                payload: WsOutboundPayload::Ping,
                reserved_bytes: 0,
                queued_bytes: Arc::clone(&self.queued_bytes),
            })
            .is_ok()
    }

    /// 非阻塞入队优雅关闭帧。
    pub fn try_send_close(&self) -> bool {
        self.tx
            .try_send(QueuedWsItem {
                payload: WsOutboundPayload::Close,
                reserved_bytes: 0,
                queued_bytes: Arc::clone(&self.queued_bytes),
            })
            .is_ok()
    }

    /// 返回当前队列中尚未发送完成的估算字节数（供监控与测试断言）。
    pub fn queued_bytes(&self) -> usize {
        self.queued_bytes.load(Ordering::Acquire)
    }

    /// 判断对应写协程接收端是否已关闭。
    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }
}

/// 在线 WebSocket 路由表条目。
#[derive(Debug, Clone)]
pub struct OnlineRoute {
    /// 连接自增唯一标识（用于断连精准清理，防止误删重连后的新连接）。
    pub conn_id: u64,
    /// 该连接对应的设备标识。
    pub device_id: DeviceId,
    /// 指向该连接写任务的带字节上限发送器。
    pub sender: WsOutboundSender,
}

/// 单条 WebSocket 连接的并发配额 RAII 守卫（离开作用域自动归还 IP 与设备并发计数，杜绝泄漏）。
pub struct WsConnPermit {
    state: Arc<ServerState>,
    ip: String,
    device_id: DeviceId,
}

impl Drop for WsConnPermit {
    fn drop(&mut self) {
        self.state.release_ws_permit(&self.ip, self.device_id);
    }
}

/// WebSocket 并发连接计数器（按源 IP 与按设备双维度追踪）。
#[derive(Debug, Default)]
struct WsConcurrencyTracker {
    per_ip: HashMap<String, usize>,
    per_device: HashMap<DeviceId, usize>,
}

/// 跨进程已吊销设备集合的轻量内存缓存。
#[derive(Debug, Default)]
struct RevokedDevicesCache {
    revoked: HashSet<DeviceId>,
    last_refreshed_ms: u64,
}

/// 认证来源滑动窗口失败与渐进封禁记录。
#[derive(Debug, Default)]
struct AuthRateBucket {
    /// 1 分钟滑动窗口内失败认证的时间戳队列（Unix 毫秒）。
    failed_at_ms: VecDeque<u64>,
    /// 渐进封禁截止时间（Unix 毫秒，0 表示当前未被封禁）。
    banned_until_ms: u64,
    /// 最近活跃时间（用于满桶淘汰）。
    last_seen_ms: u64,
}

/// 轻量业务接口令牌桶（仅占 16 字节，O(1) 判定、零堆分配）。
#[derive(Debug, Clone, Copy)]
struct ApiTokenBucket {
    /// 当前剩余令牌数（放大 1000 倍以整数精确计算）。
    tokens_milli: u64,
    /// 上次补充令牌时间戳（Unix 毫秒）。
    last_refill_ms: u64,
}

/// 内存态过期清理统计。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EphemeralCleanupStats {
    /// 清理的过期认证挑战数。
    pub expired_challenges: usize,
    /// 清理的过期会话数。
    pub expired_sessions: usize,
    /// 清理的过期配对会话数。
    pub expired_pairings: usize,
    /// 清理的过期上传令牌数。
    pub expired_upload_tokens: usize,
}

/// ZClip 中转服务端全局共享状态。
pub struct ServerState {
    /// 服务端运行配置。
    pub config: ServerConfig,
    /// SQLite 元数据与密文存储层。
    pub storage: RelayStorage,
    /// 服务端长期 Ed25519 身份密钥（持久化于 `<data_dir>/server_identity.key`）。
    server_identity: Arc<ServerIdentityKey>,
    /// 短期认证挑战表（`challenge_id -> PendingChallenge`）。
    challenges: RwLock<HashMap<[u8; 16], PendingChallenge>>,
    /// 活跃会话表（`session_token -> SessionEntry`，带 LRU 上限）。
    sessions: RwLock<HashMap<[u8; 16], SessionEntry>>,
    /// 跨网配对引导会话表（`pairing_id -> PairingSession`）。
    pairings: RwLock<HashMap<[u8; 16], PairingSession>>,
    /// 一次性密文上传令牌表（`token_hex -> UploadTokenEntry`）。
    upload_tokens: RwLock<HashMap<String, UploadTokenEntry>>,
    /// 在线 WebSocket 路由表（`membership_id -> OnlineRoute`）。
    online_routes: RwLock<HashMap<MembershipId, OnlineRoute>>,
    /// 全部活跃 WebSocket 连接表（`conn_id -> (device_id, sender)`，用于吊销即时踢人）。
    active_ws_conns: RwLock<HashMap<u64, (DeviceId, WsOutboundSender)>>,
    /// WebSocket 并发配额追踪器（按源 IP 与按设备双维度上限）。
    ws_concurrency: Mutex<WsConcurrencyTracker>,
    /// 全局流式 Blob 上传并发许可信号量。
    blob_upload_semaphore: Arc<Semaphore>,
    /// 入组身份归属内存缓存（`membership_id -> (group_id, owner_device_id)`）。
    membership_owners: RwLock<HashMap<MembershipId, (GroupId, DeviceId)>>,
    /// 已吊销设备缓存（兼容跨进程 `admin revoke`）。
    revoked_devices: RwLock<RevokedDevicesCache>,
    /// 认证维度滑动窗口限流与渐进封禁表（按真实源 IP，上限 4096 桶）。
    auth_rate_limits: RwLock<HashMap<String, AuthRateBucket>>,
    /// 业务维度单 IP 令牌桶表（上限 4096 桶）。
    api_ip_rate_limits: RwLock<HashMap<String, ApiTokenBucket>>,
    /// 业务维度单设备令牌桶表（上限 4096 桶）。
    api_device_rate_limits: RwLock<HashMap<DeviceId, ApiTokenBucket>>,
    /// 内置 UDP STUN / 地址反射服务实际生效的监听地址（未启用或降级关闭时为 `None`）。
    udp_stun_addr: RwLock<Option<String>>,
    /// 全局优雅停机广播发送端（触发 `true` 后所有 WS 与后台任务立即收敛退出）。
    shutdown_tx: watch::Sender<bool>,
    /// WebSocket 连接单调编号发生器。
    next_conn_id: AtomicU64,
}

impl ServerState {
    /// 校验配置并初始化完整服务端共享状态（自动创建内部停机广播通道）。
    pub fn new(config: ServerConfig) -> Result<Self, ServerInitError> {
        let (shutdown_tx, _) = watch::channel(false);
        Self::new_with_shutdown(config, shutdown_tx)
    }

    /// 校验配置并使用外部传入的停机广播发送端初始化服务端共享状态。
    pub fn new_with_shutdown(
        config: ServerConfig,
        shutdown_tx: watch::Sender<bool>,
    ) -> Result<Self, ServerInitError> {
        config.validate()?;
        let storage = RelayStorage::open(&config)?;
        let server_identity = match &config.data_dir {
            Some(dir) => Arc::new(ServerIdentityKey::load_or_create(
                &dir.join("server_identity.key"),
            )?),
            None => Arc::new(ServerIdentityKey::generate()),
        };
        let initial_revoked: HashSet<DeviceId> =
            storage.list_revoked_device_ids()?.into_iter().collect();
        let initial_udp_stun_addr = config.udp_stun_bind_addr.clone();
        let upload_permits = config.max_concurrent_blob_uploads.max(1);
        Ok(Self {
            config,
            storage,
            server_identity,
            challenges: RwLock::new(HashMap::new()),
            sessions: RwLock::new(HashMap::new()),
            pairings: RwLock::new(HashMap::new()),
            upload_tokens: RwLock::new(HashMap::new()),
            online_routes: RwLock::new(HashMap::new()),
            active_ws_conns: RwLock::new(HashMap::new()),
            ws_concurrency: Mutex::new(WsConcurrencyTracker::default()),
            blob_upload_semaphore: Arc::new(Semaphore::new(upload_permits)),
            membership_owners: RwLock::new(HashMap::new()),
            revoked_devices: RwLock::new(RevokedDevicesCache {
                revoked: initial_revoked,
                last_refreshed_ms: current_time_ms(),
            }),
            auth_rate_limits: RwLock::new(HashMap::new()),
            api_ip_rate_limits: RwLock::new(HashMap::new()),
            api_device_rate_limits: RwLock::new(HashMap::new()),
            udp_stun_addr: RwLock::new(initial_udp_stun_addr),
            shutdown_tx,
            next_conn_id: AtomicU64::new(1),
        })
    }

    /// 返回服务端长期 Ed25519 身份密钥引用（用于握手签名与公钥指纹展示）。
    pub fn server_identity(&self) -> &ServerIdentityKey {
        &self.server_identity
    }

    /// 返回全局流式 Blob 上传并发控制信号量。
    pub fn blob_upload_semaphore(&self) -> &Arc<Semaphore> {
        &self.blob_upload_semaphore
    }

    /// 订阅全局优雅停机信号（供 WebSocket 连接与后台任务监听）。
    pub fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.shutdown_tx.subscribe()
    }

    /// 广播全局停机信号，通知所有活跃 WebSocket 与后台清理协程立即收尾退出。
    pub fn trigger_shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    /// 判断服务端是否已进入停机流程。
    pub fn is_shutting_down(&self) -> bool {
        *self.shutdown_tx.borrow()
    }

    /// 更新当前内置 UDP STUN / 地址反射实际监听地址。
    pub fn set_udp_stun_addr(&self, addr: Option<String>) {
        *write_unpoisoned(&self.udp_stun_addr) = addr;
    }

    /// 读取对外宣告的 UDP STUN / 地址反射地址（启用时优先返回 `public_stun_addr`，否则返回本地实际监听地址）。
    pub fn udp_stun_addr(&self) -> Option<String> {
        let local = read_unpoisoned(&self.udp_stun_addr).clone()?;
        Some(self.config.public_stun_addr.clone().unwrap_or(local))
    }

    /// 分配单调递增的 WebSocket 连接标识。
    pub fn alloc_conn_id(&self) -> u64 {
        self.next_conn_id.fetch_add(1, Ordering::Relaxed)
    }

    /// 检查并占用一条 WebSocket 并发配额（按 IP 与按设备双上限），返回离开作用域自动释放的 RAII 守卫。
    pub fn try_acquire_ws_permit(
        self: &Arc<Self>,
        ip: String,
        device_id: DeviceId,
    ) -> Result<WsConnPermit, &'static str> {
        let mut tracker = self
            .ws_concurrency
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let ip_count = tracker.per_ip.get(&ip).copied().unwrap_or(0);
        if ip_count >= self.config.max_ws_per_ip {
            return Err("当前来源 IP 活跃 WebSocket 连接数已达上限");
        }
        let dev_count = tracker.per_device.get(&device_id).copied().unwrap_or(0);
        if dev_count >= self.config.max_ws_per_device {
            return Err("当前设备活跃 WebSocket 连接数已达上限");
        }
        *tracker.per_ip.entry(ip.clone()).or_insert(0) += 1;
        *tracker.per_device.entry(device_id).or_insert(0) += 1;
        Ok(WsConnPermit {
            state: Arc::clone(self),
            ip,
            device_id,
        })
    }

    /// 归还单条 WebSocket 并发配额并清理归零条目，杜绝内存泄漏。
    fn release_ws_permit(&self, ip: &str, device_id: DeviceId) {
        let mut tracker = self
            .ws_concurrency
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(cnt) = tracker.per_ip.get_mut(ip) {
            if *cnt <= 1 {
                tracker.per_ip.remove(ip);
            } else {
                *cnt -= 1;
            }
        }
        if let Some(cnt) = tracker.per_device.get_mut(&device_id) {
            if *cnt <= 1 {
                tracker.per_device.remove(&device_id);
            } else {
                *cnt -= 1;
            }
        }
    }

    /// 登记活跃 WebSocket 连接，便于设备被吊销时即时发送 `device_revoked` 并断开连接。
    pub fn register_ws_connection(
        &self,
        conn_id: u64,
        device_id: DeviceId,
        sender: WsOutboundSender,
    ) {
        write_unpoisoned(&self.active_ws_conns).insert(conn_id, (device_id, sender));
    }

    /// 断开时注销活跃 WebSocket 连接登记。
    pub fn unregister_ws_connection(&self, conn_id: u64) {
        write_unpoisoned(&self.active_ws_conns).remove(&conn_id);
    }

    /// 判断设备是否已被吊销；缓存过期（≥ 1 秒）时自动从 SQLite 同步跨进程 `admin revoke` 状态并踢掉已吊销设备。
    pub fn is_device_revoked(&self, device_id: DeviceId, now_ms: u64) -> bool {
        let needs_refresh = {
            let cache = read_unpoisoned(&self.revoked_devices);
            if now_ms.saturating_sub(cache.last_refreshed_ms) < REVOCATION_SYNC_INTERVAL_MS {
                return cache.revoked.contains(&device_id);
            }
            true
        };
        if needs_refresh {
            self.refresh_revoked_devices_from_storage(now_ms);
        }
        read_unpoisoned(&self.revoked_devices)
            .revoked
            .contains(&device_id)
    }

    /// 判断当前吊销缓存是否已到达刷新窗口（供 WS 异步循环仅在必要时投递 `spawn_blocking`）。
    pub fn needs_revocation_refresh(&self, now_ms: u64) -> bool {
        let cache = read_unpoisoned(&self.revoked_devices);
        now_ms.saturating_sub(cache.last_refreshed_ms) >= REVOCATION_SYNC_INTERVAL_MS
    }

    /// 从 SQLite 重新同步全部已吊销设备列表，并立即踢掉所有已吊销设备的在线会话、上传令牌与 WS 连接。
    pub fn refresh_revoked_devices_from_storage(&self, now_ms: u64) {
        let Ok(ids) = self.storage.list_revoked_device_ids() else {
            return;
        };
        let next_set: HashSet<DeviceId> = ids.into_iter().collect();
        let to_evict: Vec<DeviceId> = {
            let mut cache = write_unpoisoned(&self.revoked_devices);
            cache.revoked = next_set;
            cache.last_refreshed_ms = now_ms;
            cache.revoked.iter().copied().collect()
        };
        for dev_id in to_evict {
            self.evict_revoked_device(dev_id);
        }
    }

    /// 进程内立即吊销设备并踢除其全部活跃会话、上传凭证与在线 WS 连接。
    pub fn revoke_device_and_evict(
        &self,
        device_id: DeviceId,
        now_ms: u64,
    ) -> Result<bool, StorageError> {
        let existed = self.storage.revoke_device(device_id, now_ms)?;
        {
            let mut cache = write_unpoisoned(&self.revoked_devices);
            cache.revoked.insert(device_id);
            cache.last_refreshed_ms = now_ms;
        }
        self.evict_revoked_device(device_id);
        Ok(existed)
    }

    /// 立即驱逐指定被吊销设备的全部会话、上传令牌、在线路由与活跃 WebSocket 连接。
    pub fn evict_revoked_device(&self, device_id: DeviceId) {
        {
            let mut sessions = write_unpoisoned(&self.sessions);
            sessions.retain(|_, entry| entry.session.device_id != device_id);
        }
        {
            let mut tokens = write_unpoisoned(&self.upload_tokens);
            tokens.retain(|_, entry| entry.uploader_device_id != device_id);
        }
        {
            let mut routes = write_unpoisoned(&self.online_routes);
            routes.retain(|_, route| route.device_id != device_id);
        }
        let kicked_senders: Vec<WsOutboundSender> = {
            let mut conns = write_unpoisoned(&self.active_ws_conns);
            let mut out = Vec::new();
            conns.retain(|_, (dev, sender)| {
                if *dev == device_id {
                    out.push(sender.clone());
                    false
                } else {
                    true
                }
            });
            out
        };
        for sender in kicked_senders {
            let _ = sender.try_send_frame(RelayWsFrame::Error(RelayErrorEnvelope {
                code: "device_revoked".to_string(),
                retryable: false,
                message: "当前设备已被服务端管理员吊销，连接已强制断开".to_string(),
            }));
            let _ = sender.try_send_close();
        }
    }

    /// 检查指定真实源 IP 是否处于渐进封禁期或 1 分钟认证失败限流期；命中时返回剩余毫秒数。
    pub fn check_ip_banned_or_rate_limited(&self, ip: &str, now_ms: u64) -> Option<u64> {
        let mut map = write_unpoisoned(&self.auth_rate_limits);
        let bucket = map.get_mut(ip)?;
        if bucket.banned_until_ms > now_ms {
            return Some(bucket.banned_until_ms.saturating_sub(now_ms));
        }
        let cutoff = now_ms.saturating_sub(AUTH_RATE_LIMIT_WINDOW_MS);
        while bucket.failed_at_ms.front().is_some_and(|&ts| ts <= cutoff) {
            bucket.failed_at_ms.pop_front();
        }
        if bucket.failed_at_ms.len() >= AUTH_RATE_LIMIT_THRESHOLD {
            let oldest = bucket.failed_at_ms.front().copied().unwrap_or(now_ms);
            let retry_after = oldest
                .saturating_add(AUTH_RATE_LIMIT_WINDOW_MS)
                .saturating_sub(now_ms)
                .max(1);
            return Some(retry_after);
        }
        None
    }

    /// 记录指定真实源 IP 的一次认证失败，按 1 分钟窗口累进触发 429（≥5）、5 分钟封禁（≥15）与 60 分钟封禁（≥30）。
    pub fn record_auth_failure(&self, ip: &str, now_ms: u64) {
        let mut map = write_unpoisoned(&self.auth_rate_limits);
        let cutoff = now_ms.saturating_sub(AUTH_RATE_LIMIT_WINDOW_MS);
        if !map.contains_key(ip) && map.len() >= MAX_RATE_LIMIT_BUCKETS {
            map.retain(|_, b| b.last_seen_ms > cutoff || b.banned_until_ms > now_ms);
            if map.len() >= MAX_RATE_LIMIT_BUCKETS {
                if let Some(oldest_key) = map
                    .iter()
                    .min_by_key(|(_, b)| b.last_seen_ms)
                    .map(|(k, _)| k.clone())
                {
                    map.remove(&oldest_key);
                }
            }
        }
        let bucket = map.entry(ip.to_string()).or_default();
        while bucket.failed_at_ms.front().is_some_and(|&ts| ts <= cutoff) {
            bucket.failed_at_ms.pop_front();
        }
        if bucket.failed_at_ms.len() < AUTH_BAN_LONG_THRESHOLD + 4 {
            bucket.failed_at_ms.push_back(now_ms);
        }
        bucket.last_seen_ms = now_ms;

        let failures = bucket.failed_at_ms.len();
        if failures >= AUTH_BAN_LONG_THRESHOLD {
            bucket.banned_until_ms = bucket
                .banned_until_ms
                .max(now_ms.saturating_add(AUTH_BAN_LONG_DURATION_MS));
        } else if failures >= AUTH_BAN_MEDIUM_THRESHOLD {
            bucket.banned_until_ms = bucket
                .banned_until_ms
                .max(now_ms.saturating_add(AUTH_BAN_MEDIUM_DURATION_MS));
        }
    }

    /// 认证成功后清空该 IP 的窗口失败计数（绝不提前解除高危长封禁，直至自然到期）。
    pub fn record_auth_success(&self, ip: &str) {
        let mut map = write_unpoisoned(&self.auth_rate_limits);
        if let Some(bucket) = map.get_mut(ip) {
            bucket.failed_at_ms.clear();
            if bucket.banned_until_ms == 0 {
                map.remove(ip);
            }
        }
    }

    /// 业务接口双维度（真实源 IP + 设备标识）令牌桶限流校验；常规同步宽裕，恶意刷接口立即返回 `false`。
    pub fn check_api_rate_limit(&self, ip: &str, device_id: Option<DeviceId>, now_ms: u64) -> bool {
        let ip_ok = consume_api_token_bucket(
            &self.api_ip_rate_limits,
            ip.to_string(),
            API_IP_BUCKET_CAP_MILLI,
            API_IP_REFILL_PER_MS,
            now_ms,
        );
        if !ip_ok {
            return false;
        }
        if let Some(dev_id) = device_id {
            return consume_api_token_bucket(
                &self.api_device_rate_limits,
                dev_id,
                API_DEVICE_BUCKET_CAP_MILLI,
                API_DEVICE_REFILL_PER_MS,
                now_ms,
            );
        }
        true
    }

    /// 存入一条待完成认证挑战（容量达到上限时先清理过期条目，仍满则拒绝）。
    pub fn insert_challenge(
        &self,
        challenge_id: [u8; 16],
        entry: PendingChallenge,
        now_ms: u64,
    ) -> Result<(), &'static str> {
        let mut map = write_unpoisoned(&self.challenges);
        if map.len() >= MAX_PENDING_CHALLENGES {
            map.retain(|_, v| v.expires_at_ms > now_ms);
        }
        if map.len() >= MAX_PENDING_CHALLENGES {
            return Err("服务端当前待认证请求过多，请稍后重试");
        }
        map.insert(challenge_id, entry);
        Ok(())
    }

    /// 一次性取出并移除指定认证挑战，防止同一挑战被重复提交。
    pub fn take_challenge(&self, challenge_id: &[u8; 16]) -> Option<PendingChallenge> {
        write_unpoisoned(&self.challenges).remove(challenge_id)
    }

    /// 注册新的认证会话令牌（超限时先清理过期会话，仍满则按最久未使用淘汰）。
    pub fn insert_session(&self, token: [u8; 16], session: AuthSession, now_ms: u64) {
        self.insert_session_with_cap(token, session, now_ms, MAX_ACTIVE_SESSIONS);
    }

    /// 按指定容量上限注册会话（供单元测试快速验证 LRU 淘汰行为）。
    fn insert_session_with_cap(
        &self,
        token: [u8; 16],
        session: AuthSession,
        now_ms: u64,
        max_sessions: usize,
    ) {
        let mut map = write_unpoisoned(&self.sessions);
        if !map.contains_key(&token) && map.len() >= max_sessions {
            map.retain(|_, entry| entry.session.expires_at_ms > now_ms);
        }
        if !map.contains_key(&token) && map.len() >= max_sessions {
            if let Some(lru_key) = map
                .iter()
                .min_by_key(|(_, entry)| entry.last_used_at_ms.load(Ordering::Relaxed))
                .map(|(k, _)| *k)
            {
                map.remove(&lru_key);
            }
        }
        map.insert(
            token,
            SessionEntry {
                session,
                last_used_at_ms: AtomicU64::new(now_ms),
            },
        );
    }

    /// 根据会话令牌查找未过期的设备会话，并刷新最近使用时间以支持 LRU 淘汰。
    pub fn get_valid_session(&self, token: &[u8; 16], now_ms: u64) -> Option<AuthSession> {
        let guard = read_unpoisoned(&self.sessions);
        let entry = guard.get(token)?;
        if now_ms > entry.session.expires_at_ms {
            return None;
        }
        entry.last_used_at_ms.store(now_ms, Ordering::Relaxed);
        Some(entry.session.clone())
    }

    /// 创建有限跨网配对引导会话。
    pub fn create_pairing_session(
        &self,
        group_id: GroupId,
        inviter_membership_id: MembershipId,
        ttl_ms: u64,
        now_ms: u64,
    ) -> Result<CreatedPairing, &'static str> {
        let mut map = write_unpoisoned(&self.pairings);
        if map.len() >= MAX_ACTIVE_PAIRINGS {
            map.retain(|_, v| v.expires_at_ms > now_ms);
        }
        if map.len() >= MAX_ACTIVE_PAIRINGS {
            return Err("当前活跃配对会话过多，请稍后重试");
        }

        let pairing_id = random_bytes::<16>();
        let pairing_secret = random_bytes::<16>();
        let code_num = u32::from_be_bytes(random_bytes::<4>()) % 1_000_000;
        let short_code = format!("{code_num:06}");
        let expires_at_ms = now_ms.saturating_add(ttl_ms);

        map.insert(
            pairing_id,
            PairingSession {
                group_id,
                inviter_membership_id,
                pairing_secret,
                short_code: short_code.clone(),
                expires_at_ms,
                next_seq: 1,
                failed_secret_attempts: 0,
                grant_used_by_device_id: None,
                items: Vec::new(),
            },
        );
        Ok(CreatedPairing {
            pairing_id,
            pairing_secret,
            short_code,
            expires_at_ms,
        })
    }

    /// 在配对引导会话中校验口令（满 5 次输错立即销毁防爆破）、可选投递材料并拉取增量消息。
    pub fn exchange_pairing(
        &self,
        pairing_id: &[u8; 16],
        pairing_secret: &[u8; 16],
        sender_device_id: DeviceId,
        outbound_payload: Option<Vec<u8>>,
        after_seq: u64,
        now_ms: u64,
    ) -> Result<Vec<PairingRelayItem>, PairingExchangeError> {
        let mut map = write_unpoisoned(&self.pairings);
        let Some(session) = map.get_mut(pairing_id) else {
            return Err(PairingExchangeError::NotFound);
        };
        if now_ms > session.expires_at_ms {
            map.remove(pairing_id);
            return Err(PairingExchangeError::NotFound);
        }
        if !constant_time_eq_bytes(&session.pairing_secret, pairing_secret) {
            session.failed_secret_attempts = session.failed_secret_attempts.saturating_add(1);
            if session.failed_secret_attempts >= MAX_PAIRING_SECRET_ATTEMPTS {
                map.remove(pairing_id);
            }
            return Err(PairingExchangeError::InvalidSecret);
        }

        if let Some(payload) = outbound_payload {
            if session.items.len() >= MAX_PAIRING_ITEMS_PER_SESSION {
                return Err(PairingExchangeError::QueueFull);
            }
            let seq = session.next_seq;
            session.next_seq = session.next_seq.saturating_add(1);
            session.items.push(PairingRelayItem {
                seq,
                sender_device_id,
                payload,
            });
        }

        let items = session
            .items
            .iter()
            .filter(|item| item.seq > after_seq)
            .cloned()
            .collect();
        Ok(items)
    }

    /// 校验并单次领用跨网配对自动准入票据（绑定 `pairing_id`，同一会话最多准入 1 台新设备，口令错 5 次即焚）。
    pub fn verify_and_claim_pairing_grant(
        &self,
        pairing_id: [u8; 16],
        auth_proof_key: &[u8; 32],
        proof: &[u8; 32],
        device_id: DeviceId,
        now_ms: u64,
    ) -> Result<(), PairingGrantError> {
        let mut map = write_unpoisoned(&self.pairings);
        let Some(session) = map.get_mut(&pairing_id) else {
            return Err(PairingGrantError::NotFound);
        };
        if now_ms > session.expires_at_ms {
            map.remove(&pairing_id);
            return Err(PairingGrantError::NotFound);
        }
        if !verify_pairing_grant_proof(auth_proof_key, &pairing_id, &session.pairing_secret, proof)
        {
            session.failed_secret_attempts = session.failed_secret_attempts.saturating_add(1);
            if session.failed_secret_attempts >= MAX_PAIRING_SECRET_ATTEMPTS {
                map.remove(&pairing_id);
            }
            return Err(PairingGrantError::InvalidProof);
        }
        match session.grant_used_by_device_id {
            None => {
                session.grant_used_by_device_id = Some(device_id);
                Ok(())
            }
            Some(existing) if existing == device_id => Ok(()),
            Some(_) => Err(PairingGrantError::AlreadyClaimed),
        }
    }

    /// 签发一次性密文 Blob 上传令牌（超限时先清理过期令牌，仍满则拒绝）。
    pub fn issue_upload_token(
        &self,
        digest: Digest32,
        expected_length: u64,
        group_id: GroupId,
        uploader_device_id: DeviceId,
        now_ms: u64,
    ) -> Result<String, &'static str> {
        self.issue_upload_token_with_cap(
            digest,
            expected_length,
            group_id,
            uploader_device_id,
            now_ms,
            MAX_UPLOAD_TOKENS,
        )
    }

    /// 按指定容量上限签发上传令牌（供单元测试验证上限拒绝与过期回收）。
    fn issue_upload_token_with_cap(
        &self,
        digest: Digest32,
        expected_length: u64,
        group_id: GroupId,
        uploader_device_id: DeviceId,
        now_ms: u64,
        max_tokens: usize,
    ) -> Result<String, &'static str> {
        let mut map = write_unpoisoned(&self.upload_tokens);
        if map.len() >= max_tokens {
            map.retain(|_, v| v.expires_at_ms > now_ms);
        }
        if map.len() >= max_tokens {
            return Err("当前待完成密文上传令牌过多，请稍后重试");
        }
        let token = hex::encode(random_bytes::<16>());
        let entry = UploadTokenEntry {
            digest,
            expected_length,
            group_id,
            uploader_device_id,
            expires_at_ms: now_ms.saturating_add(UPLOAD_TOKEN_TTL_MS),
        };
        map.insert(token.clone(), entry);
        Ok(token)
    }

    /// 一次性消费上传令牌。
    pub fn take_upload_token(&self, token: &str) -> Option<UploadTokenEntry> {
        write_unpoisoned(&self.upload_tokens).remove(token)
    }

    /// 强制带密码学归属证明地认领或校验 `(group_id, membership_id) -> owner_device_id`。
    ///
    /// - 若 `membership_id` 已登记：仅校验 `(owner_device_id == device_id && owner_group_id == group_id)`；
    /// - 若尚未登记：必须提供 `Some(MembershipRecord)` 并通过 `verify_subject_ownership` 验签后方可落库认领。
    pub fn claim_membership_with_proof(
        &self,
        group_id: GroupId,
        membership_id: MembershipId,
        device_id: DeviceId,
        signing_public_key: &[u8; 32],
        proof: Option<&MembershipRecord>,
        now_ms: u64,
    ) -> Result<(), MembershipOwnerError> {
        if let Some(&(cached_group, cached_owner)) =
            read_unpoisoned(&self.membership_owners).get(&membership_id)
        {
            return if cached_group == group_id && cached_owner == device_id {
                Ok(())
            } else {
                Err(MembershipOwnerError::HijackDenied)
            };
        }

        if let Some((stored_group, stored_owner)) = self
            .storage
            .find_membership_owner(membership_id)
            .map_err(|_| MembershipOwnerError::StorageFailure)?
        {
            self.cache_membership_owner(membership_id, stored_group, stored_owner);
            return if stored_group == group_id && stored_owner == device_id {
                Ok(())
            } else {
                Err(MembershipOwnerError::HijackDenied)
            };
        }

        let Some(record) = proof else {
            return Err(MembershipOwnerError::ProofRequiredOrInvalid);
        };
        record
            .verify_subject_ownership(group_id, membership_id, device_id, signing_public_key)
            .map_err(|_| MembershipOwnerError::ProofRequiredOrInvalid)?;

        let (actual_group, actual_owner) = self
            .storage
            .claim_or_verify_membership_owner(group_id, membership_id, device_id, now_ms)
            .map_err(|_| MembershipOwnerError::StorageFailure)?;

        self.cache_membership_owner(membership_id, actual_group, actual_owner);
        if actual_group == group_id && actual_owner == device_id {
            Ok(())
        } else {
            Err(MembershipOwnerError::HijackDenied)
        }
    }

    /// 供 `POST /v1/backfill` 使用：已登记入组身份直接核对归属，首次认领强制校验 `MembershipRecord` 归属证明与组白名单。
    pub fn claim_or_verify_membership_for_backfill(
        &self,
        membership_id: MembershipId,
        device_id: DeviceId,
        signing_public_key: &[u8; 32],
        proof: Option<&MembershipRecord>,
        now_ms: u64,
    ) -> Result<GroupId, MembershipOwnerError> {
        if let Some(&(cached_group, cached_owner)) =
            read_unpoisoned(&self.membership_owners).get(&membership_id)
        {
            return if cached_owner == device_id {
                Ok(cached_group)
            } else {
                Err(MembershipOwnerError::HijackDenied)
            };
        }

        if let Some((stored_group, stored_owner)) = self
            .storage
            .find_membership_owner(membership_id)
            .map_err(|_| MembershipOwnerError::StorageFailure)?
        {
            self.cache_membership_owner(membership_id, stored_group, stored_owner);
            return if stored_owner == device_id {
                Ok(stored_group)
            } else {
                Err(MembershipOwnerError::HijackDenied)
            };
        }

        let Some(record) = proof else {
            return Err(MembershipOwnerError::ProofRequiredOrInvalid);
        };
        let group_id = record.group_id();
        self.claim_membership_with_proof(
            group_id,
            membership_id,
            device_id,
            signing_public_key,
            Some(record),
            now_ms,
        )?;
        Ok(group_id)
    }

    /// 登记或校验 `(group_id, membership_id) -> owner_device_id` 归属绑定（用于已验签描述符来源归属防冒用）。
    pub fn claim_or_verify_membership_owner(
        &self,
        group_id: GroupId,
        membership_id: MembershipId,
        device_id: DeviceId,
        now_ms: u64,
    ) -> Result<(), MembershipOwnerError> {
        if let Some(&(cached_group, cached_owner)) =
            read_unpoisoned(&self.membership_owners).get(&membership_id)
        {
            return if cached_group == group_id && cached_owner == device_id {
                Ok(())
            } else {
                Err(MembershipOwnerError::HijackDenied)
            };
        }

        let (actual_group, actual_owner) = self
            .storage
            .claim_or_verify_membership_owner(group_id, membership_id, device_id, now_ms)
            .map_err(|_| MembershipOwnerError::StorageFailure)?;

        self.cache_membership_owner(membership_id, actual_group, actual_owner);

        if actual_group == group_id && actual_owner == device_id {
            Ok(())
        } else {
            Err(MembershipOwnerError::HijackDenied)
        }
    }

    /// 若指定 `membership_id` 已存在设备归属记录，则强制要求归属设备与当前会话一致（可选同时校验组一致）。
    pub fn verify_membership_owner_if_bound(
        &self,
        membership_id: MembershipId,
        expected_group_id: Option<GroupId>,
        device_id: DeviceId,
    ) -> Result<(), MembershipOwnerError> {
        if let Some(&(cached_group, cached_owner)) =
            read_unpoisoned(&self.membership_owners).get(&membership_id)
        {
            let group_ok = expected_group_id.map_or(true, |g| g == cached_group);
            return if cached_owner == device_id && group_ok {
                Ok(())
            } else {
                Err(MembershipOwnerError::HijackDenied)
            };
        }

        let stored = self
            .storage
            .find_membership_owner(membership_id)
            .map_err(|_| MembershipOwnerError::StorageFailure)?;
        let Some((stored_group, stored_owner)) = stored else {
            return Ok(());
        };

        self.cache_membership_owner(membership_id, stored_group, stored_owner);

        let group_ok = expected_group_id.map_or(true, |g| g == stored_group);
        if stored_owner == device_id && group_ok {
            Ok(())
        } else {
            Err(MembershipOwnerError::HijackDenied)
        }
    }

    /// 向有界内存缓存写入单条入组身份归属记录。
    fn cache_membership_owner(
        &self,
        membership_id: MembershipId,
        group_id: GroupId,
        owner_device_id: DeviceId,
    ) {
        let mut cache = write_unpoisoned(&self.membership_owners);
        if !cache.contains_key(&membership_id) && cache.len() >= MAX_MEMBERSHIP_OWNER_CACHE {
            let to_remove: Vec<MembershipId> = cache
                .keys()
                .take(MAX_MEMBERSHIP_OWNER_CACHE / 2)
                .copied()
                .collect();
            for key in to_remove {
                cache.remove(&key);
            }
        }
        cache.insert(membership_id, (group_id, owner_device_id));
    }

    /// 校验设备归属（首次认领须带有效 `MembershipRecord` 证明）与路由容量上限后绑定在线 WebSocket 路由。
    #[allow(clippy::too_many_arguments)]
    pub fn bind_online_route(
        &self,
        group_id: GroupId,
        membership_id: MembershipId,
        conn_id: u64,
        device_id: DeviceId,
        signing_public_key: &[u8; 32],
        proof: Option<&MembershipRecord>,
        sender: WsOutboundSender,
        now_ms: u64,
    ) -> Result<(), BindRouteError> {
        self.claim_membership_with_proof(
            group_id,
            membership_id,
            device_id,
            signing_public_key,
            proof,
            now_ms,
        )
        .map_err(|err| match err {
            MembershipOwnerError::HijackDenied => BindRouteError::HijackDenied,
            MembershipOwnerError::ProofRequiredOrInvalid => BindRouteError::ProofRequiredOrInvalid,
            MembershipOwnerError::StorageFailure => BindRouteError::StorageFailure,
        })?;

        let mut map = write_unpoisoned(&self.online_routes);
        if !map.contains_key(&membership_id) && map.len() >= MAX_ONLINE_ROUTES {
            return Err(BindRouteError::RouteLimitExceeded);
        }
        map.insert(
            membership_id,
            OnlineRoute {
                conn_id,
                device_id,
                sender,
            },
        );
        Ok(())
    }

    /// 断连时精准移除归属于当前连接 ID 的在线路由，防止误删重连新会话与内存泄漏。
    pub fn unbind_online_routes(&self, conn_id: u64, memberships: &[MembershipId]) {
        if memberships.is_empty() {
            return;
        }
        let mut map = write_unpoisoned(&self.online_routes);
        for m in memberships {
            if map.get(m).is_some_and(|route| route.conn_id == conn_id) {
                map.remove(m);
            }
        }
    }

    /// 尝试将帧实时推送给在线目标入组身份；若目标不在线或通道已满返回 `false`。
    pub fn try_send_online(&self, target: &MembershipId, frame: RelayWsFrame) -> bool {
        let sender = {
            let guard = read_unpoisoned(&self.online_routes);
            guard.get(target).map(|route| route.sender.clone())
        };
        match sender {
            Some(tx) => tx.try_send_frame(frame),
            None => false,
        }
    }

    /// 当前在线路由数量（供诊断与测试核验断连无泄漏）。
    pub fn online_route_count(&self) -> usize {
        read_unpoisoned(&self.online_routes).len()
    }

    /// 清理所有内存态过期对象（挑战、会话、配对会话、上传令牌与限流桶）。
    pub fn cleanup_ephemeral(&self, now_ms: u64) -> EphemeralCleanupStats {
        let expired_challenges = {
            let mut map = write_unpoisoned(&self.challenges);
            let before = map.len();
            map.retain(|_, v| v.expires_at_ms > now_ms);
            before.saturating_sub(map.len())
        };
        let expired_sessions = {
            let mut map = write_unpoisoned(&self.sessions);
            let before = map.len();
            map.retain(|_, v| v.session.expires_at_ms > now_ms);
            before.saturating_sub(map.len())
        };
        let expired_pairings = {
            let mut map = write_unpoisoned(&self.pairings);
            let before = map.len();
            map.retain(|_, v| v.expires_at_ms > now_ms);
            before.saturating_sub(map.len())
        };
        let expired_upload_tokens = {
            let mut map = write_unpoisoned(&self.upload_tokens);
            let before = map.len();
            map.retain(|_, v| v.expires_at_ms > now_ms);
            before.saturating_sub(map.len())
        };
        {
            let cutoff = now_ms.saturating_sub(AUTH_RATE_LIMIT_WINDOW_MS);
            let mut map = write_unpoisoned(&self.auth_rate_limits);
            map.retain(|_, b| b.last_seen_ms > cutoff || b.banned_until_ms > now_ms);
        }
        {
            let idle_cutoff = now_ms.saturating_sub(5 * 60 * 1000);
            write_unpoisoned(&self.api_ip_rate_limits)
                .retain(|_, b| b.last_refill_ms > idle_cutoff);
            write_unpoisoned(&self.api_device_rate_limits)
                .retain(|_, b| b.last_refill_ms > idle_cutoff);
        }

        EphemeralCleanupStats {
            expired_challenges,
            expired_sessions,
            expired_pairings,
            expired_upload_tokens,
        }
    }
}

/// 配对材料交换失败原因。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingExchangeError {
    /// 配对会话不存在或已过期。
    NotFound,
    /// 引导访问口令不匹配。
    InvalidSecret,
    /// 该配对会话消息数已达上限。
    QueueFull,
}

/// 获取当前系统 Unix 毫秒时间戳。
pub fn current_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 常量时间字节切片比对，复用 `zclip_crypto::auth::constant_time_eq_bytes`。
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    constant_time_eq_bytes(a, b)
}

/// 消耗有界令牌桶中的 1 个请求令牌（1000 毫令牌）；满 4096 桶时按最久未活跃淘汰。
fn consume_api_token_bucket<K: Eq + std::hash::Hash + Clone>(
    lock: &RwLock<HashMap<K, ApiTokenBucket>>,
    key: K,
    cap_milli: u64,
    refill_per_ms: u64,
    now_ms: u64,
) -> bool {
    let mut map = write_unpoisoned(lock);
    if !map.contains_key(&key) && map.len() >= MAX_RATE_LIMIT_BUCKETS {
        let idle_cutoff = now_ms.saturating_sub(2 * 60 * 1000);
        map.retain(|_, b| b.last_refill_ms > idle_cutoff);
        if map.len() >= MAX_RATE_LIMIT_BUCKETS {
            if let Some(oldest) = map
                .iter()
                .min_by_key(|(_, b)| b.last_refill_ms)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest);
            }
        }
    }
    let bucket = map.entry(key).or_insert(ApiTokenBucket {
        tokens_milli: cap_milli,
        last_refill_ms: now_ms,
    });
    let elapsed = now_ms.saturating_sub(bucket.last_refill_ms);
    if elapsed > 0 {
        let add = elapsed.saturating_mul(refill_per_ms);
        bucket.tokens_milli = bucket.tokens_milli.saturating_add(add).min(cap_milli);
        bucket.last_refill_ms = now_ms;
    }
    if bucket.tokens_milli >= 1000 {
        bucket.tokens_milli -= 1000;
        true
    } else {
        false
    }
}

/// 估算单条 `RelayWsFrame` 在内存出站队列中的字节占用。
fn estimate_ws_frame_bytes(frame: &RelayWsFrame) -> usize {
    match frame {
        RelayWsFrame::DeliverEnvelope {
            ciphertext_body, ..
        } => ciphertext_body.len().saturating_add(1024),
        RelayWsFrame::MembershipBroadcast {
            targets, records, ..
        } => targets
            .len()
            .saturating_mul(32)
            .saturating_add(records.len().saturating_mul(512))
            .saturating_add(256),
        RelayWsFrame::P2pSignal { signal, .. } => signal
            .candidates
            .len()
            .saturating_mul(64)
            .saturating_add(512),
        _ => 512,
    }
}

/// 安全获取读锁（锁中毒时自动恢复内部数据，避免级联崩溃）。
fn read_unpoisoned<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(|e| e.into_inner())
}

/// 安全获取写锁（锁中毒时自动恢复内部数据，避免级联崩溃）。
fn write_unpoisoned<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use zclip_crypto::auth::compute_pairing_grant_proof;
    use zclip_crypto::identity::DeviceKeyMaterial;

    use super::*;

    #[test]
    fn session_lru_eviction_and_upload_token_hard_cap() {
        let state = ServerState::new(ServerConfig::for_test("pwd")).unwrap();
        let keys = DeviceKeyMaterial::generate();
        let pub_id = keys.public_identity();
        let dev_id = DeviceId(pub_id.device_id);

        let mk_session = |exp: u64| AuthSession {
            device_id: dev_id,
            identity: pub_id,
            session_mac_key: Zeroizing::new([0xAA; 32]),
            expires_at_ms: exp,
        };

        // 验证 AuthSession Debug 脱敏。
        let dbg_text = format!("{:?}", mk_session(10_000));
        assert!(dbg_text.contains("[REDACTED]"));

        // 容量设为 2：插入 t1(t=100)、t2(t=200)，访问 t1(t=300) 后再插 t3(t=400)，应淘汰最久未用的 t2。
        state.insert_session_with_cap([1u8; 16], mk_session(10_000), 100, 2);
        state.insert_session_with_cap([2u8; 16], mk_session(10_000), 200, 2);
        assert!(state.get_valid_session(&[1u8; 16], 300).is_some());
        state.insert_session_with_cap([3u8; 16], mk_session(10_000), 400, 2);

        assert!(state.get_valid_session(&[1u8; 16], 450).is_some());
        assert!(state.get_valid_session(&[2u8; 16], 450).is_none());
        assert!(state.get_valid_session(&[3u8; 16], 450).is_some());

        // 上传令牌容量上限测试：上限 2，第 3 个拒绝；过期后可再次签发。
        let gid = GroupId::random();
        let d = Digest32([0xAB; 32]);
        assert!(state
            .issue_upload_token_with_cap(d, 64, gid, dev_id, 1_000, 2)
            .is_ok());
        assert!(state
            .issue_upload_token_with_cap(d, 64, gid, dev_id, 1_000, 2)
            .is_ok());
        assert!(state
            .issue_upload_token_with_cap(d, 64, gid, dev_id, 1_000, 2)
            .is_err());
        assert!(state
            .issue_upload_token_with_cap(d, 64, gid, dev_id, 1_000 + UPLOAD_TOKEN_TTL_MS + 1, 2)
            .is_ok());
    }

    #[test]
    fn progressive_auth_ban_and_success_reset_behavior() {
        let state = ServerState::new(ServerConfig::for_test("pwd")).unwrap();
        let ip = "198.51.100.10";

        // 连续 4 次失败仍放行，第 5 次后触发 429 软限流（剩余 ≤ 60s）。
        for i in 0..4 {
            state.record_auth_failure(ip, 10_000 + i);
            assert!(state.check_ip_banned_or_rate_limited(ip, 10_005).is_none());
        }
        state.record_auth_failure(ip, 10_005);
        let rem_soft = state.check_ip_banned_or_rate_limited(ip, 10_006).unwrap();
        assert!(rem_soft > 0 && rem_soft <= AUTH_RATE_LIMIT_WINDOW_MS);

        // 累计达 15 次触发 5 分钟封禁。
        for i in 5..15 {
            state.record_auth_failure(ip, 10_000 + i as u64);
        }
        let rem_med = state.check_ip_banned_or_rate_limited(ip, 10_020).unwrap();
        assert!(rem_med >= AUTH_BAN_MEDIUM_DURATION_MS - 1_000);

        // 认证成功清理失败计数，但不解除高危封禁。
        state.record_auth_success(ip);
        assert!(state.check_ip_banned_or_rate_limited(ip, 10_025).is_some());

        // 累计达 30 次触发 60 分钟长封禁。
        let ip2 = "198.51.100.11";
        for i in 0..30 {
            state.record_auth_failure(ip2, 20_000 + i as u64);
        }
        let rem_long = state.check_ip_banned_or_rate_limited(ip2, 20_050).unwrap();
        assert!(rem_long >= AUTH_BAN_LONG_DURATION_MS - 1_000);
    }

    #[test]
    fn pairing_burns_after_5_failures_and_limits_grant_to_one_device() {
        let state = ServerState::new(ServerConfig::for_test_allowlist()).unwrap();
        let created = state
            .create_pairing_session(GroupId::random(), MembershipId::random(), 60_000, 1_000)
            .unwrap();
        let mut bad_secret = created.pairing_secret;
        bad_secret[0] ^= 0xff;
        let dev1 = DeviceId([1u8; 32]);
        let dev2 = DeviceId([2u8; 32]);

        // 前 4 次输错返回 InvalidSecret，第 5 次输错销毁会话，第 6 次连正确口令也 NotFound。
        for _ in 0..5 {
            let err = state
                .exchange_pairing(&created.pairing_id, &bad_secret, dev1, None, 0, 2_000)
                .unwrap_err();
            assert_eq!(err, PairingExchangeError::InvalidSecret);
        }
        let gone = state
            .exchange_pairing(
                &created.pairing_id,
                &created.pairing_secret,
                dev1,
                None,
                0,
                2_001,
            )
            .unwrap_err();
        assert_eq!(gone, PairingExchangeError::NotFound);

        // 单设备准入绑定：同一 pairing_id 最多允许 1 台新设备（或其自身重试）。
        let created2 = state
            .create_pairing_session(GroupId::random(), MembershipId::random(), 60_000, 3_000)
            .unwrap();
        let auth_key = [0x55u8; 32];
        let proof =
            compute_pairing_grant_proof(&auth_key, &created2.pairing_id, &created2.pairing_secret);
        assert!(state
            .verify_and_claim_pairing_grant(created2.pairing_id, &auth_key, &proof, dev1, 3_100)
            .is_ok());
        assert!(state
            .verify_and_claim_pairing_grant(created2.pairing_id, &auth_key, &proof, dev1, 3_200)
            .is_ok());
        assert_eq!(
            state
                .verify_and_claim_pairing_grant(created2.pairing_id, &auth_key, &proof, dev2, 3_300)
                .unwrap_err(),
            PairingGrantError::AlreadyClaimed
        );
    }

    #[test]
    fn ws_permit_raii_and_outbound_sender_no_leaks() {
        let mut cfg = ServerConfig::for_test_allowlist();
        cfg.max_ws_per_ip = 2;
        cfg.max_ws_per_device = 1;
        let state = Arc::new(ServerState::new(cfg).unwrap());
        let dev1 = DeviceId([0x11; 32]);
        let dev2 = DeviceId([0x22; 32]);
        let dev3 = DeviceId([0x33; 32]);

        let p1 = state
            .try_acquire_ws_permit("10.0.0.1".into(), dev1)
            .unwrap();
        // 同设备超出 max_ws_per_device=1 被拒。
        assert!(state
            .try_acquire_ws_permit("10.0.0.1".into(), dev1)
            .is_err());
        let p2 = state
            .try_acquire_ws_permit("10.0.0.1".into(), dev2)
            .unwrap();
        // 同 IP 超出 max_ws_per_ip=2 被拒。
        assert!(state
            .try_acquire_ws_permit("10.0.0.1".into(), dev3)
            .is_err());
        drop(p1);
        // 释放后可重新获取。
        let _p3 = state
            .try_acquire_ws_permit("10.0.0.1".into(), dev1)
            .unwrap();
        drop(p2);

        let (tx, mut rx) = WsOutboundSender::channel_with_limits(16, 1500);
        assert!(tx.try_send_frame(RelayWsFrame::Ping { ts_ms: 1 }));
        assert!(tx.try_send_frame(RelayWsFrame::Ping { ts_ms: 2 }));
        assert!(!tx.try_send_frame(RelayWsFrame::Ping { ts_ms: 3 }));
        assert_eq!(tx.queued_bytes(), 1024);

        let popped = rx.try_recv().unwrap();
        drop(popped);
        assert_eq!(tx.queued_bytes(), 512);
        assert!(tx.try_send_frame(RelayWsFrame::Ping { ts_ms: 4 }));
        assert_eq!(tx.queued_bytes(), 1024);

        drop(rx);
        assert_eq!(tx.queued_bytes(), 0);
    }
}
