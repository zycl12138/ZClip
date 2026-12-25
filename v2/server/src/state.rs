//! 服务端运行时共享状态模块。
//!
//! 统一管理短期认证挑战、活跃会话令牌、一次性 Blob 上传凭证、
//! 跨网配对有限引导会话、WebSocket 在线路由表以及持久化存储句柄。
//! 所有内存状态表均带有效期与容量保护，定期回收避免内存泄漏。

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::sync::mpsc;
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
/// 全局待完成认证挑战缓存软上限（超限时先清理过期项）。
const MAX_PENDING_CHALLENGES: usize = 2048;
/// 全局活跃配对会话缓存上限。
const MAX_ACTIVE_PAIRINGS: usize = 256;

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

/// 在线 WebSocket 路由表条目。
#[derive(Debug, Clone)]
pub struct OnlineRoute {
    /// 连接自增唯一标识（用于断连精准清理，防止误删重连后的新连接）。
    pub conn_id: u64,
    /// 该连接对应的设备标识。
    pub device_id: DeviceId,
    /// 指向该连接写任务的有界发送通道。
    pub sender: mpsc::Sender<RelayWsFrame>,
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
    /// 活跃会话表（`session_token -> AuthSession`）。
    sessions: RwLock<HashMap<[u8; 16], AuthSession>>,
    /// 跨网配对引导会话表（`pairing_id -> PairingSession`）。
    pairings: RwLock<HashMap<[u8; 16], PairingSession>>,
    /// 一次性密文上传令牌表（`token_hex -> UploadTokenEntry`）。
    upload_tokens: RwLock<HashMap<String, UploadTokenEntry>>,
    /// 在线 WebSocket 路由表（`membership_id -> OnlineRoute`）。
    online_routes: RwLock<HashMap<MembershipId, OnlineRoute>>,
    /// 内置 UDP STUN / 地址反射服务实际生效的监听地址（未启用或降级关闭时为 `None`）。
    udp_stun_addr: RwLock<Option<String>>,
    /// WebSocket 连接单调编号发生器。
    next_conn_id: AtomicU64,
}

impl ServerState {
    /// 校验配置并初始化完整服务端共享状态。
    pub fn new(config: ServerConfig) -> Result<Self, ServerInitError> {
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
            udp_stun_addr: RwLock::new(initial_udp_stun_addr),
            next_conn_id: AtomicU64::new(1),
        })
    }

    /// 更新当前内置 UDP STUN / 地址反射实际监听地址（供服务启动或降级关闭时同步 `/healthz` 状态）。
    pub fn set_udp_stun_addr(&self, addr: Option<String>) {
        *self.udp_stun_addr.write().expect("UDP STUN 地址锁被污染") = addr;
    }

    /// 读取当前生效的内置 UDP STUN / 地址反射监听地址。
    pub fn udp_stun_addr(&self) -> Option<String> {
        self.udp_stun_addr
            .read()
            .expect("UDP STUN 地址锁被污染")
            .clone()
    }

    /// 分配单调递增的 WebSocket 连接标识。
    pub fn alloc_conn_id(&self) -> u64 {
        self.next_conn_id.fetch_add(1, Ordering::Relaxed)
    }

    /// 存入一条待完成认证挑战（容量接近上限时顺手清理过期条目）。
    pub fn insert_challenge(
        &self,
        challenge_id: [u8; 16],
        entry: PendingChallenge,
        now_ms: u64,
    ) -> Result<(), &'static str> {
        let mut map = self.challenges.write().expect("挑战表锁被污染");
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
        self.challenges
            .write()
            .expect("挑战表锁被污染")
            .remove(challenge_id)
    }

    /// 注册新的认证会话令牌。
    pub fn insert_session(&self, token: [u8; 16], session: AuthSession) {
        self.sessions
            .write()
            .expect("会话表锁被污染")
            .insert(token, session);
    }

    /// 根据会话令牌查找未过期的设备会话。
    pub fn get_valid_session(&self, token: &[u8; 16], now_ms: u64) -> Option<AuthSession> {
        let guard = self.sessions.read().expect("会话表锁被污染");
        let session = guard.get(token)?;
        if now_ms > session.expires_at_ms {
            return None;
        }
        Some(session.clone())
    }

    /// 创建有限跨网配对引导会话。
    pub fn create_pairing_session(
        &self,
        group_id: GroupId,
        inviter_membership_id: MembershipId,
        ttl_ms: u64,
        now_ms: u64,
    ) -> Result<CreatedPairing, &'static str> {
        let mut map = self.pairings.write().expect("配对会话表锁被污染");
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
        let mut map = self.pairings.write().expect("配对会话表锁被污染");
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

    /// 签发一次性密文 Blob 上传令牌。
    pub fn issue_upload_token(
        &self,
        digest: Digest32,
        expected_length: u64,
        group_id: GroupId,
        uploader_device_id: DeviceId,
        now_ms: u64,
    ) -> String {
        let token = hex::encode(random_bytes::<16>());
        let entry = UploadTokenEntry {
            digest,
            expected_length,
            group_id,
            uploader_device_id,
            expires_at_ms: now_ms.saturating_add(UPLOAD_TOKEN_TTL_MS),
        };
        self.upload_tokens
            .write()
            .expect("上传令牌表锁被污染")
            .insert(token.clone(), entry);
        token
    }

    /// 一次性消费上传令牌。
    pub fn take_upload_token(&self, token: &str) -> Option<UploadTokenEntry> {
        self.upload_tokens
            .write()
            .expect("上传令牌表锁被污染")
            .remove(token)
    }

    /// 绑定在线 WebSocket 路由。
    pub fn bind_online_route(
        &self,
        membership_id: MembershipId,
        conn_id: u64,
        device_id: DeviceId,
        sender: mpsc::Sender<RelayWsFrame>,
    ) {
        self.online_routes
            .write()
            .expect("在线路由表锁被污染")
            .insert(
                membership_id,
                OnlineRoute {
                    conn_id,
                    device_id,
                    sender,
                },
            );
    }

    /// 断连时精准移除归属于当前连接 ID 的在线路由，防止误删重连新会话与内存泄漏。
    pub fn unbind_online_routes(&self, conn_id: u64, memberships: &[MembershipId]) {
        if memberships.is_empty() {
            return;
        }
        let mut map = self.online_routes.write().expect("在线路由表锁被污染");
        for m in memberships {
            if map.get(m).is_some_and(|route| route.conn_id == conn_id) {
                map.remove(m);
            }
        }
    }

    /// 尝试将帧实时推送给在线目标入组身份；若目标不在线或通道不可用返回 `false`。
    pub fn try_send_online(&self, target: &MembershipId, frame: RelayWsFrame) -> bool {
        let sender = {
            let guard = self.online_routes.read().expect("在线路由表锁被污染");
            guard.get(target).map(|route| route.sender.clone())
        };
        match sender {
            Some(tx) => tx.try_send(frame).is_ok(),
            None => false,
        }
    }

    /// 当前在线路由数量（用于 `/healthz` 监控指标）。
    pub fn online_route_count(&self) -> usize {
        self.online_routes.read().expect("在线路由表锁被污染").len()
    }

    /// 清理所有内存态过期对象（挑战、会话、配对会话与上传令牌）。
    pub fn cleanup_ephemeral(&self, now_ms: u64) -> EphemeralCleanupStats {
        let expired_challenges = {
            let mut map = self.challenges.write().expect("挑战表锁被污染");
            let before = map.len();
            map.retain(|_, v| v.expires_at_ms > now_ms);
            before.saturating_sub(map.len())
        };
        let expired_sessions = {
            let mut map = self.sessions.write().expect("会话表锁被污染");
            let before = map.len();
            map.retain(|_, v| v.expires_at_ms > now_ms);
            before.saturating_sub(map.len())
        };
        let expired_pairings = {
            let mut map = self.pairings.write().expect("配对会话表锁被污染");
            let before = map.len();
            map.retain(|_, v| v.expires_at_ms > now_ms);
            before.saturating_sub(map.len())
        };
        let expired_upload_tokens = {
            let mut map = self.upload_tokens.write().expect("上传令牌表锁被污染");
            let before = map.len();
            map.retain(|_, v| v.expires_at_ms > now_ms);
            before.saturating_sub(map.len())
        };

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
