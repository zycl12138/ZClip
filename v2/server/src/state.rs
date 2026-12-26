//! 服务端运行时共享状态模块。
//!
//! 统一管理短期认证挑战、活跃会话令牌（带 LRU 容量保护）、一次性 Blob 上传凭证、
//! 跨网配对有限引导会话、WebSocket 在线路由表、`membership_id` 设备归属缓存、
//! 认证速率限制、全局停机广播通道以及持久化存储句柄。
//! 所有内存状态表均带有效期与硬容量上限，且所有锁访问均采用防中毒恢复，避免内存泄漏与全服雪崩。

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::sync::{mpsc, watch};
use zclip_crypto::identity::DevicePublicIdentity;
use zclip_crypto::random_bytes;
use zclip_protocol::relay::{PairingRelayItem, RelayWsFrame};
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
/// 单一来源每分钟允许的最大认证失败次数（超限返回 429）。
pub const MAX_AUTH_FAILURES_PER_MINUTE: usize = 20;
/// 认证速率限制来源桶硬上限（防海量伪造来源打爆内存）。
const MAX_AUTH_RATE_BUCKETS: usize = 4096;

/// 服务端初始化错误。
#[derive(Debug, thiserror::Error)]
pub enum ServerInitError {
    /// 配置校验失败。
    #[error(transparent)]
    Config(#[from] ConfigError),
    /// 存储层初始化失败。
    #[error(transparent)]
    Storage(#[from] StorageError),
}

/// 入组身份设备归属校验错误。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MembershipOwnerError {
    /// 该 `membership_id` 已归属其他设备或绑定到不同同步组，拒绝劫持。
    HijackDenied,
    /// 持久化存储访问失败。
    StorageFailure,
}

/// 在线路由绑定失败原因。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindRouteError {
    /// 该 `membership_id` 已归属其他设备或绑定到不同同步组，拒绝劫持。
    HijackDenied,
    /// 全局在线路由数已达硬上限。
    RouteLimitExceeded,
    /// 持久化归属表访问失败。
    StorageFailure,
}

/// 待验证的短期认证挑战记录。
#[derive(Debug, Clone)]
pub struct PendingChallenge {
    /// 认证第一步绑定的设备公开身份。
    pub identity: DevicePublicIdentity,
    /// 客户端随机数。
    pub client_nonce: [u8; 16],
    /// 服务端随机挑战数。
    pub server_nonce: [u8; 32],
    /// 签发时间戳（Unix 毫秒）。
    pub issued_at_ms: u64,
    /// 过期时间戳（Unix 毫秒）。
    pub expires_at_ms: u64,
}

/// 已通过密码与签名双重认证的设备会话。
#[derive(Debug, Clone)]
pub struct AuthSession {
    /// 设备标识。
    pub device_id: DeviceId,
    /// 设备公开身份（含 Ed25519 签名公钥）。
    pub identity: DevicePublicIdentity,
    /// 会话过期时间（Unix 毫秒）。
    pub expires_at_ms: u64,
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
    /// RFC 6455 服务端优雅停机关闭帧。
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
        // 若 try_send 失败，item 立即被 Drop 自动归还 reserved_bytes。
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

/// 认证来源滑动窗口失败记录（防御实例密码暴力破解）。
#[derive(Debug, Default)]
struct AuthRateBucket {
    /// 窗口内失败认证的时间戳队列（Unix 毫秒）。
    failed_at_ms: VecDeque<u64>,
    /// 最近活跃时间（用于满桶淘汰）。
    last_seen_ms: u64,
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
    /// 入组身份归属内存缓存（`membership_id -> (group_id, owner_device_id)`）。
    membership_owners: RwLock<HashMap<MembershipId, (GroupId, DeviceId)>>,
    /// 认证失败滑动窗口速率限制表（`source_key -> AuthRateBucket`）。
    auth_rate_limits: RwLock<HashMap<String, AuthRateBucket>>,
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
        let initial_udp_stun_addr = config.udp_stun_bind_addr.clone();
        Ok(Self {
            config,
            storage,
            challenges: RwLock::new(HashMap::new()),
            sessions: RwLock::new(HashMap::new()),
            pairings: RwLock::new(HashMap::new()),
            upload_tokens: RwLock::new(HashMap::new()),
            online_routes: RwLock::new(HashMap::new()),
            membership_owners: RwLock::new(HashMap::new()),
            auth_rate_limits: RwLock::new(HashMap::new()),
            udp_stun_addr: RwLock::new(initial_udp_stun_addr),
            shutdown_tx,
            next_conn_id: AtomicU64::new(1),
        })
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

    /// 更新当前内置 UDP STUN / 地址反射实际监听地址（供服务启动或降级关闭时同步 `/healthz` 状态）。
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

    /// 检查指定来源在滑动窗口内是否触发认证失败限流。
    pub fn check_auth_rate_limit(&self, source_key: &str, now_ms: u64) -> Result<(), &'static str> {
        let mut map = write_unpoisoned(&self.auth_rate_limits);
        let cutoff = now_ms.saturating_sub(AUTH_RATE_LIMIT_WINDOW_MS);
        if let Some(bucket) = map.get_mut(source_key) {
            while bucket.failed_at_ms.front().is_some_and(|&ts| ts <= cutoff) {
                bucket.failed_at_ms.pop_front();
            }
            if bucket.failed_at_ms.len() >= MAX_AUTH_FAILURES_PER_MINUTE {
                return Err("认证失败次数过多，请稍后重试");
            }
        }
        Ok(())
    }

    /// 记录指定来源的一次认证失败，用于防密码暴力破解退避与限流。
    pub fn record_auth_failure(&self, source_key: &str, now_ms: u64) {
        let mut map = write_unpoisoned(&self.auth_rate_limits);
        let cutoff = now_ms.saturating_sub(AUTH_RATE_LIMIT_WINDOW_MS);
        if !map.contains_key(source_key) && map.len() >= MAX_AUTH_RATE_BUCKETS {
            map.retain(|_, b| b.last_seen_ms > cutoff);
            if map.len() >= MAX_AUTH_RATE_BUCKETS {
                if let Some(oldest_key) = map
                    .iter()
                    .min_by_key(|(_, b)| b.last_seen_ms)
                    .map(|(k, _)| k.clone())
                {
                    map.remove(&oldest_key);
                }
            }
        }
        let bucket = map.entry(source_key.to_string()).or_default();
        while bucket.failed_at_ms.front().is_some_and(|&ts| ts <= cutoff) {
            bucket.failed_at_ms.pop_front();
        }
        bucket.failed_at_ms.push_back(now_ms);
        bucket.last_seen_ms = now_ms;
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

    /// 根据会话令牌查找未过期的设备会话，并顺手刷新最近使用时间以支持 LRU 淘汰。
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

    /// 在配对引导会话中校验口令、可选投递材料并拉取增量消息。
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
        if !constant_time_eq(&session.pairing_secret, pairing_secret) {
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

    /// 登记或校验 `(group_id, membership_id) -> owner_device_id` 归属绑定。
    ///
    /// 首次合法认证会话认领该 `membership_id` 时写入持久化表与缓存；
    /// 后续仅允许原 `owner_device_id` 且同 `group_id` 续绑或接管，其他设备一律拒绝。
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
            // 缓存满时按批回收一半旧条目，真值仍完整保留在 SQLite 中。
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

    /// 校验设备归属与路由容量上限后绑定在线 WebSocket 路由。
    pub fn bind_online_route(
        &self,
        group_id: GroupId,
        membership_id: MembershipId,
        conn_id: u64,
        device_id: DeviceId,
        sender: WsOutboundSender,
        now_ms: u64,
    ) -> Result<(), BindRouteError> {
        self.claim_or_verify_membership_owner(group_id, membership_id, device_id, now_ms)
            .map_err(|err| match err {
                MembershipOwnerError::HijackDenied => BindRouteError::HijackDenied,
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

    /// 当前在线路由数量（用于 `/healthz` 监控指标）。
    pub fn online_route_count(&self) -> usize {
        read_unpoisoned(&self.online_routes).len()
    }

    /// 清理所有内存态过期对象（挑战、会话、配对会话、上传令牌与认证限流窗口）。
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
            map.retain(|_, b| b.last_seen_ms > cutoff);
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

/// 常量时间字节切片比对，用于实例密码与配对口令校验，避免时序侧信道。
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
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
            expires_at_ms: exp,
        };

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
    fn auth_rate_limiter_blocks_after_threshold_and_recovers_after_window() {
        let state = ServerState::new(ServerConfig::for_test("pwd")).unwrap();
        let src = "198.51.100.10";
        for i in 0..MAX_AUTH_FAILURES_PER_MINUTE {
            assert!(state.check_auth_rate_limit(src, 10_000 + i as u64).is_ok());
            state.record_auth_failure(src, 10_000 + i as u64);
        }
        // 第 21 次在窗口内必须被限流，其他来源不受影响。
        assert!(state.check_auth_rate_limit(src, 20_000).is_err());
        assert!(state.check_auth_rate_limit("198.51.100.11", 20_000).is_ok());

        // 超过 60 秒滑动窗口后自动恢复。
        assert!(state
            .check_auth_rate_limit(src, 10_000 + AUTH_RATE_LIMIT_WINDOW_MS + 100)
            .is_ok());
    }

    #[test]
    fn ws_outbound_sender_enforces_frame_and_byte_limits_without_leaks() {
        let (tx, mut rx) = WsOutboundSender::channel_with_limits(16, 1500);
        // 单帧估算 512B，1500B 上限最多容纳 2 帧（1024B），第 3 帧超出上限被拒绝。
        assert!(tx.try_send_frame(RelayWsFrame::Ping { ts_ms: 1 }));
        assert!(tx.try_send_frame(RelayWsFrame::Ping { ts_ms: 2 }));
        assert!(!tx.try_send_frame(RelayWsFrame::Ping { ts_ms: 3 }));
        assert_eq!(tx.queued_bytes(), 1024);

        // 消费并释放一帧后自动归还配额，可继续入队。
        let popped = rx.try_recv().unwrap();
        drop(popped);
        assert_eq!(tx.queued_bytes(), 512);
        assert!(tx.try_send_frame(RelayWsFrame::Ping { ts_ms: 4 }));
        assert_eq!(tx.queued_bytes(), 1024);

        // 释放整个接收端后残留项也会被 Drop，计数归零。
        drop(rx);
        assert_eq!(tx.queued_bytes(), 0);
    }
}
