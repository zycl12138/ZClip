//! ZClip v2 命令行客户端核心应用逻辑模块（[`CliApp`]）。
//!
//! 设计原则：
//! - 零全局状态污染：所有配置（`data_dir`、可选中转配置、默认设备名）通过 [`CliConfig`] 显式注入；
//! - 与桌面端共享同一应用层端到端加密数据目录（`identity.key`、`zclip.sqlite`、`blobs/`、`settings.cbor`）；
//! - 跨进程写操作使用 OS 原生排他文件锁（`data_dir/.zclip-cli.lock`）串行化，防止多 CLI 实例并发竞争；
//! - 严格脱敏：错误、调试输出与结构化日志严禁泄露私钥、中转密码或未请求的剪贴板正文；
//! - 流式低内存：文件收发统一复用 [`EncryptedFileVault`] 256 KiB 流式分块加密与还原，不整文件加载入内存。

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::{oneshot, Notify};
use tracing::{debug, warn};
use zclip_core::{CoreError, DeliveryRoute, PeerDispatchError, SyncEngine, SystemClock, Transport};
use zclip_crypto::auth::{format_server_pubkey_short_fingerprint, parse_server_pubkey_hex};
use zclip_crypto::identity::DeviceKeyMaterial;
use zclip_crypto::CryptoError;
use zclip_net::{
    file_chunk_handler_from_vault, invitee_run_relay_pairing, inviter_run_relay_pairing,
    open_relay_pairing_invite, HybridTransport, LanDiscovery, LanHandlers, LanInviteCode, LanNode,
    LanTransport, NetError, P2pHandlers, P2pNode, P2pSignalHandler, P2pSignalSender, P2pTransport,
    RelayClient, RelayClientConfig, RelayInboundHandlers, RelayInviteCode, RelayTransport,
    DEFAULT_P2P_PUNCH_TIMEOUT, DEFAULT_PAIRING_INVITE_TTL_MS, DEFAULT_RELAY_PAIRING_POLL_INTERVAL,
    DEFAULT_RELAY_TIMEOUT_MS, DEFAULT_STUN_PROBE_TIMEOUT, RELAY_INVITE_PREFIX,
};
use zclip_protocol::delivery::{
    format_file_manifest_label, format_human_bytes, ClipboardPayload, ContentKind,
    FileTransferManifest,
};
use zclip_protocol::membership::{MemberInfo, MembershipRecord};
use zclip_protocol::relay::StageFileChunkSpec;
use zclip_protocol::types::{
    DeviceId, EventId, GroupId, MembershipId, PlatformKind, DEFAULT_RELAY_MAX_FILE_BYTES,
    MAX_DIRECT_FILE_BYTES,
};
use zclip_storage::{
    EncryptedFileVault, HistoryEntry, HistoryQuery, HistorySummary, SqliteStore, Store, StoreError,
};

use crate::lock::DataDirLock;
use crate::settings_reader::{default_stun_servers, load_desktop_network_settings};

/// 环境变量名：覆盖默认数据目录路径。
pub const DATA_DIR_ENV_KEY: &str = "ZCLIP_DATA_DIR";

/// 环境变量名：远程密文中转服务器基础地址。
pub const RELAY_URL_ENV_KEY: &str = "ZCLIP_RELAY_URL";

/// 环境变量名：远程密文中转实例连接密码或一次性注册码（严禁写入日志或错误文本）。
pub const RELAY_PASSWORD_ENV_KEY: &str = "ZCLIP_RELAY_PASSWORD";

/// 环境变量名：远程密文中转服务端钉扎 Ed25519 公钥（64 位十六进制字符串）。
pub const RELAY_PUBKEY_ENV_KEY: &str = "ZCLIP_RELAY_PUBKEY";

/// 默认配对邀请等待超时时长（秒）。
pub const DEFAULT_PAIR_TIMEOUT_SECS: u64 = 300;

/// 默认 `sync --watch` 轮询同步间隔（秒）。
pub const DEFAULT_SYNC_INTERVAL_SECS: u64 = 5;

/// 单次同步刷新最大扫描出站任务数量。
const MAX_FLUSH_BATCH_SIZE: usize = 64;

/// 单页离线补收最大拉取条数。
const BACKFILL_PAGE_LIMIT: usize = 50;

/// 离线补收最多翻页轮次（防异常服务端导致无限循环）。
const MAX_BACKFILL_PAGES: usize = 20;

/// 短期广播后等待中转 WS 写协程刷出帧的缓冲时长（毫秒）。
const WS_BROADCAST_FLUSH_MS: u64 = 150;

/// 远程密文中转连接配置（`Debug` 严格隐藏实例密码，并仅展示服务端公钥短指纹）。
#[derive(Clone, PartialEq, Eq)]
pub struct RelayConfig {
    /// 远程中转服务端基础地址（如 `https://relay.example.com`）。
    pub url: String,
    /// 自建实例连接密码或一次性注册码（允许为空字符串，用于已入白名单设备免密连接）。
    pub password: String,
    /// 可选的服务端 Ed25519 长期身份钉扎公钥（设置后握手必须严格匹配，否则硬阻断）。
    pub server_pubkey: Option<[u8; 32]>,
}

impl fmt::Debug for RelayConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let server_fp = self
            .server_pubkey
            .as_ref()
            .map(format_server_pubkey_short_fingerprint);
        f.debug_struct("RelayConfig")
            .field("url", &self.url)
            .field("password", &"[REDACTED]")
            .field("server_fingerprint", &server_fp)
            .finish()
    }
}

/// CLI 应用初始化配置（全部显式注入，避免全局状态污染）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliConfig {
    /// 与桌面端共享的数据目录（含 `identity.key`、`zclip.sqlite`、`blobs/`、`settings.cbor`）。
    pub data_dir: PathBuf,
    /// 可选的远程密文中转连接配置（为 `None` 时自动尝试只读解密桌面端 `settings.cbor`）。
    pub relay: Option<RelayConfig>,
    /// 首次初始化单机创世组时使用的默认设备展示名（已有元数据则沿用既有名称）。
    pub device_name: Option<String>,
}

impl CliConfig {
    /// 使用指定数据目录构造无显式中转配置（若目录存在桌面端加密 `settings.cbor` 将自动复用）。
    pub fn with_data_dir(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
            relay: None,
            device_name: None,
        }
    }
}

/// CLI 核心统一错误类型（严禁包含私钥、中转密码或剪贴板明文）。
#[derive(Debug)]
pub enum CliError {
    /// 文件系统或路径读写错误。
    Io(String),
    /// 密码学运算或身份密钥加载失败。
    Crypto(CryptoError),
    /// 本地加密存储或密文文件仓错误。
    Storage(StoreError),
    /// 同步引擎核心业务或安全阻断错误。
    Core(CoreError),
    /// 网络传输、局域网配对或远程中转错误。
    Net(NetError),
    /// 参数校验失败或前置条件不满足。
    InvalidArgument(String),
    /// 未找到指定事件或成员标识。
    NotFound(String),
    /// 十六进制前缀匹配到多条记录，需提供更长前缀。
    AmbiguousPrefix(String),
    /// 配对或其他阻塞等待超时。
    Timeout(String),
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "本地文件操作失败: {msg}"),
            Self::Crypto(err) => write!(f, "设备身份密钥错误: {err}"),
            Self::Storage(err) => write!(f, "本地加密存储错误: {err}"),
            Self::Core(err) => write!(f, "同步引擎错误: {err}"),
            Self::Net(err) => write!(f, "网络同步错误: {err}"),
            Self::InvalidArgument(msg) => write!(f, "参数错误: {msg}"),
            Self::NotFound(msg) => write!(f, "未找到目标记录: {msg}"),
            Self::AmbiguousPrefix(msg) => write!(f, "前缀不唯一: {msg}"),
            Self::Timeout(msg) => write!(f, "操作超时: {msg}"),
        }
    }
}

impl std::error::Error for CliError {}

impl From<CryptoError> for CliError {
    fn from(value: CryptoError) -> Self {
        Self::Crypto(value)
    }
}

impl From<StoreError> for CliError {
    fn from(value: StoreError) -> Self {
        Self::Storage(value)
    }
}

impl From<CoreError> for CliError {
    fn from(value: CoreError) -> Self {
        Self::Core(value)
    }
}

impl From<NetError> for CliError {
    fn from(value: NetError) -> Self {
        Self::Net(value)
    }
}

/// CLI 核心统一结果类型。
pub type CliResult<T> = Result<T, CliError>;

/// `zclip status` 输出的运行态总览结构。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusReport {
    /// 本机设备展示名称。
    pub device_name: String,
    /// 本机脱敏设备短码（例如 `A1B2-C3D4`）。
    pub device_short_id: String,
    /// 当前活跃同步组脱敏短码。
    pub group_short_id: String,
    /// 当前组内有效活跃成员数（含本机）。
    pub active_member_count: usize,
    /// 当前组内待审批隔离成员数。
    pub quarantined_member_count: usize,
    /// 本地加密历史总条数。
    pub history_count: usize,
    /// 加密文件缓存仓（`blobs/`）磁盘占用字节数。
    pub file_vault_bytes: u64,
    /// 是否处于暂停同步状态。
    pub paused: bool,
    /// 是否已配置远程密文中转（仅布尔值，绝不输出密码）。
    pub relay_configured: bool,
    /// 已钉扎的远程中转服务端公钥短指纹（未钉扎时为 `None`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_server_fingerprint: Option<String>,
}

/// `zclip send-text` 执行结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendTextReport {
    /// 新建事件完整 32 位十六进制 ID。
    pub event_id: String,
    /// 自动识别后的内容类型（`text` 或 `link`）。
    pub kind: ContentKind,
    /// 为当前活跃对端生成的出站投递任务数量。
    pub outbound_tasks: usize,
    /// 可选即时派发结果汇总。
    pub dispatch: Option<SyncReport>,
}

/// `zclip send-file` 执行结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendFileReport {
    /// 新建文件事件完整 32 位十六进制 ID。
    pub event_id: String,
    /// 共享文件条目数量。
    pub file_count: usize,
    /// 共享文件原始总字节数。
    pub total_size_bytes: u64,
    /// 流式加密生成的密文分块总数。
    pub chunk_count: usize,
    /// 人类可读文件摘要（例如 `report.pdf (2.40 MB)`）。
    pub summary: String,
    /// 已加密的各文件展示名称列表。
    pub files: Vec<String>,
    /// 为当前活跃对端生成的出站投递任务数量。
    pub outbound_tasks: usize,
    /// 可选即时派发结果汇总。
    pub dispatch: Option<SyncReport>,
}

/// `zclip history` 查询筛选参数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryListOptions {
    /// 返回最大条数（默认 20，限制在 1..=200）。
    pub limit: usize,
    /// 按内容类型筛选（为空表示全部类型）。
    pub kind: Option<ContentKind>,
    /// 是否仅显示已收藏置顶记录。
    pub pinned_only: bool,
    /// 不区分大小写关键字过滤。
    pub search: Option<String>,
}

impl Default for HistoryListOptions {
    fn default() -> Self {
        Self {
            limit: 20,
            kind: None,
            pinned_only: false,
            search: None,
        }
    }
}

/// `zclip history` 输出的单条轻量历史摘要。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryItemView {
    /// 完整 32 位十六进制事件 ID。
    pub event_id: String,
    /// 便于终端查看的 12 位短事件 ID 前缀。
    pub short_id: String,
    /// 创建时间戳（Unix 毫秒）。
    pub created_at_ms: u64,
    /// 内容类型。
    pub kind: ContentKind,
    /// 是否已收藏置顶。
    pub pinned: bool,
    /// 截断后的展示摘要。
    pub preview_summary: String,
    /// 来源设备脱敏短码。
    pub source_device_short_id: String,
    /// 是否为本机产生。
    pub is_local: bool,
    /// 文件条目数（非文件为 0）。
    pub file_count: usize,
    /// 文件总字节数（非文件为 0）。
    pub total_file_bytes: u64,
    /// 主文件名（可选）。
    pub primary_file_name: Option<String>,
    /// 图片宽度（可选）。
    pub image_width: Option<u32>,
    /// 图片高度（可选）。
    pub image_height: Option<u32>,
}

/// `zclip get` 取用结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GetItemOutcome {
    /// 文本或链接内容（CLI 入口直接将正文输出到 stdout）。
    Text {
        /// 对应事件 ID。
        event_id: EventId,
        /// 内容类型（`Text` 或 `Link`）。
        kind: ContentKind,
        /// 完整正文。
        text: String,
    },
    /// PNG 图片已导出到目标目录。
    ImageExported {
        /// 对应事件 ID。
        event_id: EventId,
        /// 导出的 PNG 文件路径。
        path: PathBuf,
        /// 图片宽度（像素）。
        width: u32,
        /// 图片高度（像素）。
        height: u32,
        /// PNG 文件字节数。
        bytes: usize,
    },
    /// 文件清单已流式校验并解密还原到目标目录。
    FilesRestored {
        /// 对应事件 ID。
        event_id: EventId,
        /// 还原落盘的本地文件路径列表。
        paths: Vec<PathBuf>,
        /// 还原文件总字节数。
        total_size_bytes: u64,
    },
}

/// `zclip clear` 执行结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClearReport {
    /// 实际删除的历史记录条数。
    pub cleared_count: usize,
    /// 是否保留了已收藏条目。
    pub kept_pinned: bool,
}

/// `zclip prune` 执行结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PruneReport {
    /// 清理释放的历史记录条数。
    pub pruned_count: usize,
    /// 从密文仓回收的孤立密文分块文件数量。
    pub reclaimed_chunks: usize,
    /// 回收后的密文仓磁盘占用字节数。
    pub file_vault_bytes: u64,
}

/// 当前同步组活跃成员展示项。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveMemberView {
    /// 精确 32 位十六进制入组标识。
    pub membership_id: String,
    /// 脱敏设备短码。
    pub device_short_id: String,
    /// 展示名称。
    pub display_name: String,
    /// 是否为本机自身。
    pub is_self: bool,
}

/// 待存续成员补充审批的隔离成员展示项。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantinedMemberView {
    /// 待审批入组标识。
    pub membership_id: String,
    /// 脱敏设备短码。
    pub device_short_id: String,
    /// 展示名称。
    pub display_name: String,
    /// 原邀请人入组标识。
    pub inviter_membership_id: String,
    /// 邀请创建时间戳（Unix 毫秒）。
    pub created_at_ms: u64,
}

/// `zclip members` 成员列表总览。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MembersReport {
    /// 当前同步组脱敏短码。
    pub group_short_id: String,
    /// 本机入组标识。
    pub self_membership_id: String,
    /// 当前活跃有效成员列表（本机排在首位）。
    pub active_members: Vec<ActiveMemberView>,
    /// 待审批隔离成员列表。
    pub quarantined_members: Vec<QuarantinedMemberView>,
}

/// `approve` / `remove` 成员操作结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MembershipActionReport {
    /// 目标入组标识。
    pub target_membership_id: String,
    /// 联动终止的活跃出站任务数量。
    pub revoked_outbox_tasks: usize,
    /// 操作后的活跃成员总数。
    pub active_member_count: usize,
    /// 操作后的隔离成员总数。
    pub quarantined_member_count: usize,
    /// 主动广播成员变更成功通知的对端数量。
    #[serde(default)]
    pub broadcast_notified: usize,
}

/// `exit-group` 退组重置结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitGroupReport {
    /// 退出前的旧同步组脱敏短码。
    pub old_group_short_id: String,
    /// 重置后的全新单机创世组脱敏短码。
    pub new_group_short_id: String,
    /// 新单机组中的本机入组标识。
    pub new_self_membership_id: String,
    /// 联动终止的旧组活跃出站任务数量。
    pub revoked_outbox_tasks: usize,
    /// 向旧组其他对端广播退组记录成功通知的数量。
    #[serde(default)]
    pub broadcast_notified: usize,
}

/// 配对邀请就绪信息（支持 `zclip-lan://...` 与 `zclip-relay://...`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairInviteInfo {
    /// 完整 `zclip-lan://...` 或 `zclip-relay://...` 一次性邀请码。
    pub invite_code: String,
    /// 6 位十进制核对码。
    pub short_code: String,
    /// 本机监听的候选地址列表（跨网模式为中转基础地址）。
    pub addrs: Vec<String>,
    /// 邀请过期时间戳（Unix 毫秒）。
    pub expires_at_ms: u64,
}

/// `pair-invite` 成功完成配对后的结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairInviteCompleted {
    /// 新加入对端的入组标识。
    pub peer_membership_id: String,
    /// 新加入对端的脱敏设备短码。
    pub peer_device_short_id: String,
    /// 新加入对端的展示名称。
    pub peer_display_name: String,
    /// 当前同步组脱敏短码。
    pub group_short_id: String,
    /// 配对完成后当前组内活跃成员总数。
    pub active_member_count: usize,
}

/// `pair-join` 成功加入同步组后的结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairJoinCompleted {
    /// 加入后的同步组脱敏短码。
    pub group_short_id: String,
    /// 本机获得的新入组标识。
    pub assigned_membership_id: String,
    /// 邀请方入组标识。
    pub inviter_membership_id: String,
    /// 加入后的组内活跃成员总数。
    pub active_member_count: usize,
    /// 切换组时终止的旧组活跃出站任务数量。
    pub revoked_old_group_tasks: usize,
}

/// 单轮或多轮 `sync` 执行结果汇总。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncReport {
    /// 本轮扫描处理的出站任务总数。
    pub attempted: usize,
    /// 目标端已验签确认送达的任务数。
    pub delivered: usize,
    /// 远程中转已暂存（等待离线对端拉取）的任务数。
    pub staged_on_server: usize,
    /// 可重试网络失败的任务数。
    pub retryable_failed: usize,
    /// 触发安全阻断的任务数。
    pub security_blocked: usize,
    /// 过期终结的任务数。
    pub expired: usize,
    /// 已撤销终结的任务数。
    pub revoked: usize,
    /// 从远程中转离线补收的新增历史条数。
    pub backfilled: usize,
}

impl SyncReport {
    /// 累加另一轮同步汇总统计。
    pub fn accumulate(&mut self, other: &Self) {
        self.attempted = self.attempted.saturating_add(other.attempted);
        self.delivered = self.delivered.saturating_add(other.delivered);
        self.staged_on_server = self.staged_on_server.saturating_add(other.staged_on_server);
        self.retryable_failed = self.retryable_failed.saturating_add(other.retryable_failed);
        self.security_blocked = self.security_blocked.saturating_add(other.security_blocked);
        self.expired = self.expired.saturating_add(other.expired);
        self.revoked = self.revoked.saturating_add(other.revoked);
        self.backfilled = self.backfilled.saturating_add(other.backfilled);
    }
}

/// 解析默认数据目录：优先读取 `ZCLIP_DATA_DIR`，否则使用 `dirs::data_local_dir()/ZClip/v2`。
pub fn resolve_default_data_dir() -> PathBuf {
    if let Some(custom) = std::env::var_os(DATA_DIR_ENV_KEY) {
        if !custom.is_empty() {
            return PathBuf::from(custom);
        }
    }
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("ZClip")
        .join("v2")
}

/// 解析并校验 64 位十六进制服务端 Ed25519 公钥，非法时返回清晰中文参数错误。
pub fn parse_relay_pubkey_arg(raw: &str, source: &str) -> CliResult<[u8; 32]> {
    parse_server_pubkey_hex(raw).map_err(|_| {
        CliError::InvalidArgument(format!(
            "{source} 必须为合法的 64 位十六进制 Ed25519 服务端公钥"
        ))
    })
}

/// 从环境变量 `ZCLIP_RELAY_URL`、`ZCLIP_RELAY_PASSWORD` 与 `ZCLIP_RELAY_PUBKEY` 读取可选远程中转配置。
///
/// 允许仅设置 `ZCLIP_RELAY_URL` 而不设置 `ZCLIP_RELAY_PASSWORD`（支持 `allowlist` 模式下已入白名单设备免密连接）；
/// 若设置了 `ZCLIP_RELAY_PUBKEY` 则强制校验其为合法 64 位十六进制 Ed25519 公钥。
pub fn load_relay_from_env() -> CliResult<Option<RelayConfig>> {
    let url = std::env::var(RELAY_URL_ENV_KEY)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let password = std::env::var(RELAY_PASSWORD_ENV_KEY)
        .ok()
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let server_pubkey = load_relay_pubkey_from_env()?;
    Ok(url.map(|u| RelayConfig {
        url: u,
        password,
        server_pubkey,
    }))
}

/// 单独读取并校验 `ZCLIP_RELAY_PUBKEY` 环境变量（未设置或为空串返回 `Ok(None)`）。
pub fn load_relay_pubkey_from_env() -> CliResult<Option<[u8; 32]>> {
    match std::env::var(RELAY_PUBKEY_ENV_KEY) {
        Ok(raw) if !raw.trim().is_empty() => {
            Ok(Some(parse_relay_pubkey_arg(&raw, RELAY_PUBKEY_ENV_KEY)?))
        }
        _ => Ok(None),
    }
}

/// 返回当前操作系统对应的协议平台标识。
pub fn current_platform() -> PlatformKind {
    #[cfg(target_os = "macos")]
    {
        PlatformKind::Macos
    }
    #[cfg(target_os = "windows")]
    {
        PlatformKind::Windows
    }
    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    {
        PlatformKind::Linux
    }
}

/// 推算首次初始化单机创世组时的默认设备名（无外部依赖）。
pub fn default_device_name() -> String {
    for key in ["HOSTNAME", "COMPUTERNAME"] {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return trimmed.chars().take(64).collect();
            }
        }
    }
    "ZClip CLI".to_string()
}

/// 将完整十六进制标识脱敏格式化为可读短码（如 `A1B2-C3D4`，与桌面端展示口径完全一致）。
pub fn format_short_hex(full_hex: &str) -> String {
    let upper: String = full_hex.chars().take(8).collect::<String>().to_uppercase();
    if upper.len() == 8 {
        format!("{}-{}", &upper[..4], &upper[4..])
    } else {
        upper
    }
}

/// 格式化字节数为人类可读字符串（复用协议层标准单位）。
pub fn format_bytes(bytes: u64) -> String {
    format_human_bytes(bytes)
}

/// 判断文本是否应自动识别为 HTTP/HTTPS 链接。
pub fn is_http_link(raw: &str) -> bool {
    let trimmed = raw.trim();
    (trimmed.starts_with("http://") || trimmed.starts_with("https://"))
        && !trimmed.chars().any(char::is_whitespace)
}

/// ZClip v2 命令行客户端核心应用实例。
pub struct CliApp {
    data_dir: PathBuf,
    engine: Arc<SyncEngine<SqliteStore, SystemClock>>,
    vault: Arc<EncryptedFileVault>,
    relay: Option<RelayConfig>,
    p2p_enabled: bool,
    stun_servers: Vec<String>,
}

impl CliApp {
    /// 按给定配置打开或初始化共享加密数据目录（自动加载/生成 `identity.key`、`zclip.sqlite`、`blobs/`，
    /// 并在未显式传入中转配置时只读解密桌面端 `settings.cbor`）。
    pub fn open(config: CliConfig) -> CliResult<Self> {
        ensure_private_dir(&config.data_dir)?;

        // 1. 加载或生成设备长期身份密钥（0600 私有文件，不访问系统钥匙串）。
        let identity_path = config.data_dir.join("identity.key");
        let keys = DeviceKeyMaterial::load_or_create(&identity_path)?;

        // 2. 只读尝试加载桌面端加密 settings.cbor（中转配置优先级：显式参数/环境变量 > settings.cbor）。
        let desktop_net =
            load_desktop_network_settings(&config.data_dir, keys.storage_master_key());
        let relay = config
            .relay
            .or_else(|| desktop_net.as_ref().and_then(|s| s.relay.clone()));
        let p2p_enabled = desktop_net.as_ref().map(|s| s.p2p_enabled).unwrap_or(true);
        let stun_servers = desktop_net
            .as_ref()
            .map(|s| s.stun_servers.clone())
            .filter(|list| !list.is_empty())
            .unwrap_or_else(default_stun_servers);

        // 3. 打开应用层端到端加密 SQLite 存储并初始化共享同步核心引擎。
        let db_path = config.data_dir.join("zclip.sqlite");
        let store = Arc::new(SqliteStore::open(&db_path, keys.storage_master_key())?);
        let clock = Arc::new(SystemClock::new());
        let initial_name = config.device_name.unwrap_or_else(default_device_name);
        let engine = Arc::new(SyncEngine::init(
            keys,
            store,
            clock,
            current_platform(),
            initial_name,
        )?);

        // 4. 打开流式加密文件分块仓（与桌面端共享 blobs/ 目录）。
        let vault = Arc::new(EncryptedFileVault::open(config.data_dir.join("blobs"))?);

        Ok(Self {
            data_dir: config.data_dir,
            engine,
            vault,
            relay,
            p2p_enabled,
            stun_servers,
        })
    }

    /// 返回当前数据目录路径。
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// 返回底层同步引擎共享句柄（便于测试构造特定状态或校验内部不变量）。
    pub fn engine(&self) -> &Arc<SyncEngine<SqliteStore, SystemClock>> {
        &self.engine
    }

    /// 返回加密文件分块仓引用。
    pub fn vault(&self) -> &EncryptedFileVault {
        &self.vault
    }

    /// 返回当前生效的远程中转配置引用（供测试与诊断核对是否复用桌面端配置）。
    pub fn relay_config(&self) -> Option<&RelayConfig> {
        self.relay.as_ref()
    }

    /// 按需将命令行或环境变量中的密码/钉扎公钥覆盖到已加载的桌面端中转配置上。
    pub fn apply_relay_overrides(
        &mut self,
        password_override: Option<String>,
        server_pubkey_override: Option<[u8; 32]>,
    ) {
        if let Some(relay) = self.relay.as_mut() {
            if let Some(pw) = password_override
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
            {
                relay.password = pw;
            }
            if let Some(pk) = server_pubkey_override {
                relay.server_pubkey = Some(pk);
            }
        }
    }

    /// 统一构造远程密文中转客户端配置（填入服务端钉扎公钥与本机设备备注名，`pairing_grant` 置为 `None`）。
    fn build_relay_client_config(&self, relay_cfg: &RelayConfig) -> RelayClientConfig {
        let device_label = self
            .engine
            .current_meta()
            .ok()
            .map(|m| m.display_name)
            .filter(|s| !s.is_empty());
        RelayClientConfig {
            base_url: relay_cfg.url.clone(),
            instance_password: relay_cfg.password.clone(),
            request_timeout_ms: DEFAULT_RELAY_TIMEOUT_MS,
            expected_server_pubkey: relay_cfg.server_pubkey,
            device_label,
            pairing_grant: None,
        }
    }

    /// 返回当前是否启用 QUIC P2P 直连打洞。
    pub fn p2p_enabled(&self) -> bool {
        self.p2p_enabled
    }

    /// 返回当前生效的备用 STUN 服务器列表。
    pub fn stun_servers(&self) -> &[String] {
        &self.stun_servers
    }

    /// 获取数据目录跨进程排他写锁（串行化并发 CLI 写实例）。
    fn acquire_write_lock(&self) -> CliResult<DataDirLock> {
        DataDirLock::acquire(&self.data_dir)
            .map_err(|e| CliError::Io(format!("获取数据目录跨进程排他锁失败: {e}")))
    }

    /// 查询当前设备、同步组、历史规模、加密文件缓存占用与暂停状态总览。
    pub fn status(&self) -> CliResult<StatusReport> {
        let meta = self.engine.current_meta()?;
        let state = self.engine.active_group_state()?;
        let history_count = count_history_pages(self.engine.store().as_ref())?;
        let file_vault_bytes = self.vault.disk_usage_bytes()?;

        Ok(StatusReport {
            device_name: meta.display_name,
            device_short_id: format_short_hex(&self.engine.device_id().to_hex()),
            group_short_id: format_short_hex(&meta.current_group_id.to_hex()),
            active_member_count: state.active_members.len(),
            quarantined_member_count: state.quarantined_adds.len(),
            history_count,
            file_vault_bytes,
            paused: meta.paused,
            relay_configured: self.relay.is_some(),
            relay_server_fingerprint: self
                .relay
                .as_ref()
                .and_then(|r| r.server_pubkey.as_ref())
                .map(format_server_pubkey_short_fingerprint),
        })
    }

    /// 发送纯文本或自动识别的 `http(s)://` 链接，加密入库并创建出站任务；可选立即派发。
    pub async fn send_text(&self, raw_text: String, dispatch: bool) -> CliResult<SendTextReport> {
        if raw_text.trim().is_empty() {
            return Err(CliError::InvalidArgument(
                "发送的文本内容不能为空".to_string(),
            ));
        }

        let payload = if is_http_link(&raw_text) {
            ClipboardPayload::link(raw_text.trim().to_string(), true)
        } else {
            ClipboardPayload::text(raw_text, true)
        };
        let kind = payload.kind;
        let event_id = EventId::random();

        // 在本地写锁保护下原子落盘，随后立即释放锁再执行网络派发，避免持锁跨 await。
        let outbound_tasks = {
            let _lock = self.acquire_write_lock()?;
            self.engine.publish_local_payload(event_id, payload)?
        };

        // 存在活跃对端且配置了中转或显式请求即时派发时，始终开启局域网 mDNS 并尝试快速投递。
        let dispatch_report = if outbound_tasks > 0 && (dispatch || self.relay.is_some()) {
            match self.try_quick_dispatch().await {
                Ok(report) => Some(report),
                Err(err) => {
                    warn!(error = %err, "即时派发未完成，出站任务已持久化待后续 sync 重试");
                    None
                }
            }
        } else {
            None
        };

        Ok(SendTextReport {
            event_id: event_id.to_hex(),
            kind,
            outbound_tasks,
            dispatch: dispatch_report,
        })
    }

    /// 流式分块加密一个或多个本地文件（256 KiB 分块、≤ 500 MiB 上限），加密入库、按需上传中转分块并派发元数据信封。
    pub async fn send_files(&self, paths: &[PathBuf], dispatch: bool) -> CliResult<SendFileReport> {
        if paths.is_empty() {
            return Err(CliError::InvalidArgument(
                "至少需要提供一个待发送的文件路径".to_string(),
            ));
        }

        let event_id = EventId::random();
        let (
            manifest_for_relay,
            summary,
            file_count,
            total_size_bytes,
            chunk_count,
            files,
            outbound_tasks,
            expires_at_ms,
        ) = {
            let _lock = self.acquire_write_lock()?;
            // 预先检查暂停态，避免先加密落盘大量分块后又因暂停被引擎拒绝而遗留孤立文件块。
            if self.engine.is_paused()? {
                return Err(CliError::Core(CoreError::InvalidState(
                    "同步处于暂停状态，禁止发送内容".to_string(),
                )));
            }

            let sealed = self
                .vault
                .seal_files(event_id, paths, MAX_DIRECT_FILE_BYTES)?;
            let summary = format_file_manifest_label(&sealed.manifest);
            let file_count = sealed.manifest.files.len();
            let total_size_bytes = sealed.manifest.total_size_bytes;
            let chunk_count = sealed.manifest.total_chunks();
            let files: Vec<String> = sealed
                .manifest
                .files
                .iter()
                .map(|f| f.relative_name.clone())
                .collect();
            let manifest_clone = sealed.manifest.clone();

            // 文件传输永久设置 realtime_eligible = false，绝不自动覆盖远端剪贴板。
            let payload = ClipboardPayload::files(sealed.manifest, sealed.thumbnail_png, false);
            let outbound_tasks = match self.engine.publish_local_payload(event_id, payload) {
                Ok(n) => n,
                Err(err) => {
                    if let Ok(keep) = self.engine.list_referenced_file_digests() {
                        let _ = self.vault.gc_unreferenced_with_grace(&keep, 0);
                    }
                    return Err(err.into());
                }
            };
            let expires_at_ms = self
                .engine
                .get_history_entry(&event_id)?
                .map(|e| e.expires_at_ms)
                .unwrap_or(0);
            (
                manifest_clone,
                summary,
                file_count,
                total_size_bytes,
                chunk_count,
                files,
                outbound_tasks,
                expires_at_ms,
            )
        };

        // 若配置了远程中转且加密分块总字节不超过 50 MiB，先签名登记并上传全部分块，再派发元数据信封。
        if outbound_tasks > 0 && self.relay.is_some() {
            if let Err(err) = self
                .stage_and_upload_file_chunks_to_relay(event_id, &manifest_for_relay, expires_at_ms)
                .await
            {
                warn!(error = %err, "向中转预上传加密文件分块未成功，将继续尝试直连与元数据派发");
            }
        }

        let dispatch_report = if outbound_tasks > 0 && (dispatch || self.relay.is_some()) {
            match self.try_quick_dispatch().await {
                Ok(report) => Some(report),
                Err(err) => {
                    warn!(error = %err, "文件事件即时派发未完成，出站任务已持久化待后续 sync 重试");
                    None
                }
            }
        } else {
            None
        };

        Ok(SendFileReport {
            event_id: event_id.to_hex(),
            file_count,
            total_size_bytes,
            chunk_count,
            summary,
            files,
            outbound_tasks,
            dispatch: dispatch_report,
        })
    }

    /// 按类型、收藏态与关键字分页列出加密历史轻量摘要。
    pub fn list_history(&self, opts: HistoryListOptions) -> CliResult<Vec<HistoryItemView>> {
        let query = HistoryQuery {
            kind: opts.kind,
            keyword: opts.search,
            pinned_only: opts.pinned_only,
            cursor: None,
            limit: opts.limit.clamp(1, 200),
        };
        let page = self.engine.query_history(&query)?;
        Ok(page.items.into_iter().map(summary_to_view).collect())
    }

    /// 按完整 32 位十六进制 ID 或唯一前缀取用历史条目；文件本地缺失分块时自动按 `LAN -> P2P -> Relay` 拉取校验后再还原。
    pub async fn get_item(&self, id_or_prefix: &str, out_dir: &Path) -> CliResult<GetItemOutcome> {
        self.get_item_with_peer_addr(id_or_prefix, out_dir, None)
            .await
    }

    /// 取用历史条目并允许显式指定源设备直连地址（便于无 mDNS 环境与回环集成测试）。
    pub async fn get_item_with_peer_addr(
        &self,
        id_or_prefix: &str,
        out_dir: &Path,
        direct_peer_addr: Option<SocketAddr>,
    ) -> CliResult<GetItemOutcome> {
        let event_id = self.resolve_event_id(id_or_prefix)?;
        let entry = self
            .engine
            .get_history_entry(&event_id)?
            .ok_or_else(|| CliError::NotFound(format!("事件 {} 不存在", event_id.to_hex())))?;

        if entry.kind == ContentKind::File {
            let manifest = entry.payload.file_manifest.as_ref().ok_or_else(|| {
                CliError::Storage(StoreError::Corrupted(
                    "历史文件条目缺少加密文件清单".to_string(),
                ))
            })?;
            if !self.vault.has_all_chunks(manifest) {
                self.download_missing_file_chunks(
                    entry.event_id,
                    entry.source_membership_id,
                    manifest,
                    direct_peer_addr,
                )
                .await?;
            }
        }

        self.materialize_history_entry(entry, out_dir)
    }

    /// 设置或取消单条历史记录的收藏置顶状态（支持完整 ID 或唯一前缀）。
    pub fn set_pinned(&self, id_or_prefix: &str, pinned: bool) -> CliResult<EventId> {
        let _lock = self.acquire_write_lock()?;
        let event_id = self.resolve_event_id(id_or_prefix)?;
        let updated = self.engine.set_history_pinned(&event_id, pinned)?;
        if !updated {
            return Err(CliError::NotFound(format!(
                "事件 {} 不存在",
                event_id.to_hex()
            )));
        }
        Ok(event_id)
    }

    /// 删除单条本地历史记录并同步回收孤立密文分块与过期 `event_blobs`。
    pub fn delete_item(&self, id_or_prefix: &str) -> CliResult<EventId> {
        let _lock = self.acquire_write_lock()?;
        let event_id = self.resolve_event_id(id_or_prefix)?;
        let deleted = self.engine.delete_history(&event_id)?;
        if !deleted {
            return Err(CliError::NotFound(format!(
                "事件 {} 不存在",
                event_id.to_hex()
            )));
        }
        let referenced = self.engine.list_referenced_file_digests()?;
        let _ = self.vault.gc_unreferenced_with_grace(&referenced, 0);
        let _ = self.engine.gc_storage(0);
        Ok(event_id)
    }

    /// 清空本地历史（默认保留收藏项，`clear_all == true` 时连同收藏一并清空），并立即回收孤立分块与无引用 `event_blobs`。
    pub fn clear_history(&self, clear_all: bool) -> CliResult<ClearReport> {
        let _lock = self.acquire_write_lock()?;
        let keep_pinned = !clear_all;
        let cleared_count = self.engine.clear_history_with_options(keep_pinned)?;
        let referenced = self.engine.list_referenced_file_digests()?;
        let _ = self.vault.gc_unreferenced_with_grace(&referenced, 0);
        let _ = self.engine.gc_storage(0);
        Ok(ClearReport {
            cleared_count,
            kept_pinned: keep_pinned,
        })
    }

    /// 清理超限或过期未收藏历史，并自动执行密文仓孤立分块与 `event_blobs` 垃圾回收。
    pub fn prune_history(
        &self,
        max_items: Option<usize>,
        max_days: Option<u64>,
    ) -> CliResult<PruneReport> {
        let _lock = self.acquire_write_lock()?;
        let max_age_ms = max_days.map(|days| days.saturating_mul(24 * 60 * 60 * 1000));
        let pruned_ids = self.engine.prune_history(max_items, max_age_ms)?;
        let _ = self.engine.gc_storage(0);
        let keep_digests = self.engine.list_referenced_file_digests()?;
        let reclaimed_chunks = self.vault.gc_unreferenced_with_grace(&keep_digests, 0)?;
        let file_vault_bytes = self.vault.disk_usage_bytes()?;

        Ok(PruneReport {
            pruned_count: pruned_ids.len(),
            reclaimed_chunks,
            file_vault_bytes,
        })
    }

    /// 列出当前同步组全部活跃成员与待审批隔离成员。
    pub fn list_members(&self) -> CliResult<MembersReport> {
        let meta = self.engine.current_meta()?;
        let state = self.engine.active_group_state()?;
        let self_mid = meta.self_membership_id;

        let mut active_members: Vec<ActiveMemberView> = state
            .active_members
            .values()
            .map(|member| ActiveMemberView {
                membership_id: member.membership_id.to_hex(),
                device_short_id: format_short_hex(&member.device_id().to_hex()),
                display_name: member.display_name.clone(),
                is_self: member.membership_id == self_mid,
            })
            .collect();
        // 本机固定排在首位，其余设备按名称与入组标识稳定排序。
        active_members.sort_by(|a, b| {
            b.is_self
                .cmp(&a.is_self)
                .then_with(|| a.display_name.cmp(&b.display_name))
                .then_with(|| a.membership_id.cmp(&b.membership_id))
        });

        let mut quarantined_members: Vec<QuarantinedMemberView> = state
            .quarantined_adds
            .values()
            .map(|q| QuarantinedMemberView {
                membership_id: q.record.membership_id.to_hex(),
                device_short_id: format_short_hex(&DeviceId(q.record.subject.device_id).to_hex()),
                display_name: q.record.display_name.clone(),
                inviter_membership_id: q.record.inviter_membership_id.to_hex(),
                created_at_ms: q.record.created_at_ms,
            })
            .collect();
        quarantined_members.sort_by_key(|a| a.created_at_ms);

        Ok(MembersReport {
            group_short_id: format_short_hex(&meta.current_group_id.to_hex()),
            self_membership_id: self_mid.to_hex(),
            active_members,
            quarantined_members,
        })
    }

    /// 审批通过处于隔离态的待确认成员，并将签名审批记录主动广播给组内对端（支持完整入组标识或唯一前缀）。
    pub async fn approve_member(
        &self,
        membership_id_or_prefix: &str,
    ) -> CliResult<MembershipActionReport> {
        self.approve_member_with_peer_addrs(membership_id_or_prefix, &[])
            .await
    }

    /// 审批通过隔离成员并允许注入已知局域网对端地址以完成成员记录广播（便于无 mDNS 回环验证）。
    pub async fn approve_member_with_peer_addrs(
        &self,
        membership_id_or_prefix: &str,
        peer_addrs: &[(MembershipId, SocketAddr)],
    ) -> CliResult<MembershipActionReport> {
        let (
            group_id,
            self_mid,
            self_proof,
            target,
            record,
            outcome,
            active_count,
            quarantined_count,
            auth_peers,
            targets,
        ) = {
            let _lock = self.acquire_write_lock()?;
            let group_id = self.engine.current_group_id()?;
            let self_mid = self.engine.self_membership_id()?;
            let self_proof = self.engine.self_membership_record().ok();
            let pre_state = self.engine.active_group_state()?;
            let candidates: Vec<MembershipId> =
                pre_state.quarantined_adds.keys().copied().collect();
            let target = resolve_membership_id(membership_id_or_prefix, &candidates)?;
            let mut peer_map: Vec<MemberInfo> = pre_state
                .peer_members(&self_mid)
                .into_iter()
                .cloned()
                .collect();

            let (record, outcome) = self.engine.approve_quarantined_member(target)?;
            let after = self.engine.active_group_state()?;
            for m in after.peer_members(&self_mid) {
                if !peer_map.iter().any(|p| p.membership_id == m.membership_id) {
                    peer_map.push(m.clone());
                }
            }
            let targets: Vec<MembershipId> = peer_map.iter().map(|m| m.membership_id).collect();
            (
                group_id,
                self_mid,
                self_proof,
                target,
                record,
                outcome,
                after.active_members.len(),
                after.quarantined_adds.len(),
                peer_map,
                targets,
            )
        };

        let broadcast_notified = self
            .broadcast_membership_records(
                group_id,
                self_mid,
                self_proof,
                auth_peers,
                targets,
                vec![record],
                peer_addrs,
            )
            .await;

        Ok(MembershipActionReport {
            target_membership_id: target.to_hex(),
            revoked_outbox_tasks: outcome.revoked_outbox_tasks,
            active_member_count: active_count,
            quarantined_member_count: quarantined_count,
            broadcast_notified,
        })
    }

    /// 从当前同步组移除指定成员、终止其活跃出站任务，并将签名移除记录广播给操作前捕获的目标成员列表。
    pub async fn remove_member(
        &self,
        membership_id_or_prefix: &str,
    ) -> CliResult<MembershipActionReport> {
        self.remove_member_with_peer_addrs(membership_id_or_prefix, &[])
            .await
    }

    /// 移除指定成员并允许注入已知局域网对端地址用于主动广播移除记录。
    pub async fn remove_member_with_peer_addrs(
        &self,
        membership_id_or_prefix: &str,
        peer_addrs: &[(MembershipId, SocketAddr)],
    ) -> CliResult<MembershipActionReport> {
        let (
            group_id,
            self_mid,
            self_proof,
            target,
            record,
            outcome,
            active_count,
            quarantined_count,
            pre_peers,
            targets,
        ) = {
            let _lock = self.acquire_write_lock()?;
            // 必须在修改引擎状态前抓取目标成员列表，确保被移除成员与其他成员均能收到签名移除记录。
            let group_id = self.engine.current_group_id()?;
            let self_mid = self.engine.self_membership_id()?;
            let self_proof = self.engine.self_membership_record().ok();
            let pre_state = self.engine.active_group_state()?;
            let pre_peers: Vec<MemberInfo> = pre_state
                .peer_members(&self_mid)
                .into_iter()
                .cloned()
                .collect();
            let targets: Vec<MembershipId> = pre_peers.iter().map(|m| m.membership_id).collect();

            let mut candidates: BTreeSet<MembershipId> = BTreeSet::new();
            candidates.extend(pre_state.active_members.keys().copied());
            candidates.extend(pre_state.quarantined_adds.keys().copied());
            let candidate_vec: Vec<MembershipId> = candidates.into_iter().collect();
            let target = resolve_membership_id(membership_id_or_prefix, &candidate_vec)?;

            let (record, outcome) = self.engine.remove_member(target)?;
            let after = self.engine.active_group_state()?;
            (
                group_id,
                self_mid,
                self_proof,
                target,
                record,
                outcome,
                after.active_members.len(),
                after.quarantined_adds.len(),
                pre_peers,
                targets,
            )
        };

        let broadcast_notified = self
            .broadcast_membership_records(
                group_id,
                self_mid,
                self_proof,
                pre_peers,
                targets,
                vec![record],
                peer_addrs,
            )
            .await;

        Ok(MembershipActionReport {
            target_membership_id: target.to_hex(),
            revoked_outbox_tasks: outcome.revoked_outbox_tasks,
            active_member_count: active_count,
            quarantined_member_count: quarantined_count,
            broadcast_notified,
        })
    }

    /// 主动退出当前同步组、将签名退组记录广播给原组成员，并重置为全新单机创世组（100% 保留本地历史记录）。
    pub async fn exit_group(&self) -> CliResult<ExitGroupReport> {
        self.exit_group_with_peer_addrs(&[]).await
    }

    /// 主动退出当前同步组并允许注入原组成员直连地址用于广播退组记录。
    pub async fn exit_group_with_peer_addrs(
        &self,
        peer_addrs: &[(MembershipId, SocketAddr)],
    ) -> CliResult<ExitGroupReport> {
        let (old_group_id, old_self_mid, old_self_proof, old_peers, targets, record, outcome) = {
            let _lock = self.acquire_write_lock()?;
            // 必须在退组重置前抓取旧组 ID、旧本机入组标识、旧成员归属证明与旧组全部对端成员。
            let old_group_id = self.engine.current_group_id()?;
            let old_self_mid = self.engine.self_membership_id()?;
            let old_self_proof = self.engine.self_membership_record().ok();
            let pre_state = self.engine.active_group_state()?;
            let old_peers: Vec<MemberInfo> = pre_state
                .peer_members(&old_self_mid)
                .into_iter()
                .cloned()
                .collect();
            let targets: Vec<MembershipId> = old_peers.iter().map(|m| m.membership_id).collect();
            let (record, outcome) = self.engine.exit_group()?;
            (
                old_group_id,
                old_self_mid,
                old_self_proof,
                old_peers,
                targets,
                record,
                outcome,
            )
        };

        let broadcast_notified = self
            .broadcast_membership_records(
                old_group_id,
                old_self_mid,
                old_self_proof,
                old_peers,
                targets,
                vec![record],
                peer_addrs,
            )
            .await;

        Ok(ExitGroupReport {
            old_group_short_id: format_short_hex(&old_group_id.to_hex()),
            new_group_short_id: format_short_hex(&outcome.current_group_id.to_hex()),
            new_self_membership_id: outcome.self_membership_id.to_hex(),
            revoked_outbox_tasks: outcome.revoked_outbox_tasks,
            broadcast_notified,
        })
    }

    /// 暂停或恢复同步，返回更新后的暂停态。
    pub fn set_paused(&self, paused: bool) -> CliResult<bool> {
        let _lock = self.acquire_write_lock()?;
        let meta = self.engine.set_paused(paused, None)?;
        Ok(meta.paused)
    }

    /// 启动局域网 TLS 1.3 监听并生成一次性 `zclip-lan://...` 邀请码与 6 位核对码，
    /// 阻塞等待对端配对完成、超时或外部取消信号。
    pub async fn pair_invite<F, S>(
        &self,
        timeout_secs: u64,
        bind_addr: SocketAddr,
        on_ready: F,
        cancel_signal: S,
    ) -> CliResult<PairInviteCompleted>
    where
        F: FnOnce(&PairInviteInfo),
        S: Future<Output = ()>,
    {
        if timeout_secs == 0 {
            return Err(CliError::InvalidArgument(
                "--timeout-secs 必须大于 0".to_string(),
            ));
        }

        let keys = self.load_identity_keys()?;
        let meta = self.engine.current_meta()?;
        let state = self.engine.active_group_state()?;
        let handlers = build_lan_handlers(Arc::clone(&self.engine), Arc::clone(&self.vault), None);

        let lan_node =
            Arc::new(LanNode::bind(bind_addr, keys, meta.self_membership_id, handlers).await?);
        sync_authorized_peers_to_nodes(&self.engine, &lan_node, None);

        let (done_tx, done_rx) = oneshot::channel::<PairInviteCompleted>();
        let done_tx_slot = Arc::new(Mutex::new(Some(done_tx)));
        let engine_cb = Arc::clone(&self.engine);
        let lock_dir = self.data_dir.clone();

        // 邀请码自身有效期受协议上限限制，同时外层严格按调用方 timeout_secs 超时等待。
        let ttl_ms = timeout_secs
            .saturating_mul(1000)
            .clamp(10_000, DEFAULT_PAIRING_INVITE_TTL_MS * 3);

        let invite = lan_node.open_pairing_invite(
            meta.current_group_id,
            meta.display_name,
            state.next_deps(),
            None,
            ttl_ms,
            Arc::new(move |add_record, member_info, _peer_addr| {
                let _lock =
                    DataDirLock::acquire(&lock_dir).map_err(|e| format!("获取排他锁失败: {e}"))?;
                engine_cb
                    .merge_membership_records(std::slice::from_ref(&add_record))
                    .map_err(|e| e.to_string())?;
                let full_records = engine_cb
                    .export_group_records()
                    .map_err(|e| e.to_string())?;
                let after_state = engine_cb.active_group_state().map_err(|e| e.to_string())?;
                let group_id = engine_cb.current_group_id().map_err(|e| e.to_string())?;

                let completed = PairInviteCompleted {
                    peer_membership_id: member_info.membership_id.to_hex(),
                    peer_device_short_id: format_short_hex(&member_info.device_id().to_hex()),
                    peer_display_name: member_info.display_name,
                    group_short_id: format_short_hex(&group_id.to_hex()),
                    active_member_count: after_state.active_members.len(),
                };
                if let Ok(mut slot) = done_tx_slot.lock() {
                    if let Some(tx) = slot.take() {
                        let _ = tx.send(completed);
                    }
                }
                Ok(full_records)
            }),
        )?;

        let invite_info = PairInviteInfo {
            invite_code: invite.encode_string()?,
            short_code: invite.short_code,
            addrs: invite.addrs,
            expires_at_ms: invite.expires_at_ms,
        };
        on_ready(&invite_info);

        let wait_result = tokio::select! {
            res = tokio::time::timeout(Duration::from_secs(timeout_secs), done_rx) => {
                match res {
                    Ok(Ok(completed)) => Ok(completed),
                    Ok(Err(_)) => Err(CliError::Timeout("配对等待通道意外关闭".to_string())),
                    Err(_) => Err(CliError::Timeout(format!(
                        "等待对端配对超过 {timeout_secs} 秒，已取消邀请"
                    ))),
                }
            }
            _ = cancel_signal => {
                Err(CliError::Timeout("收到中断信号，已取消局域网配对邀请".to_string()))
            }
        };

        lan_node.cancel_pairing_invite();
        lan_node.shutdown().await;
        wait_result
    }

    /// 通过自建远程密文中转生成一次性端到端加密 `zclip-relay://...` 跨网配对邀请并等待对端完成入组。
    pub async fn pair_invite_relay<F, S>(
        &self,
        timeout_secs: u64,
        on_ready: F,
        cancel_signal: S,
    ) -> CliResult<PairInviteCompleted>
    where
        F: FnOnce(&PairInviteInfo),
        S: Future<Output = ()>,
    {
        if timeout_secs == 0 {
            return Err(CliError::InvalidArgument(
                "--timeout-secs 必须大于 0".to_string(),
            ));
        }

        let relay_cfg = self.relay.as_ref().ok_or_else(|| {
            CliError::InvalidArgument(
                "跨网配对需要先配置远程中转（传 --relay-url、设置 ZCLIP_RELAY_URL 或在桌面端保存 settings.cbor）"
                    .to_string(),
            )
        })?;
        let keys = self.load_identity_keys()?;
        let meta = self.engine.current_meta()?;
        let state = self.engine.active_group_state()?;
        let client =
            RelayClient::new(self.build_relay_client_config(relay_cfg), Arc::clone(&keys))?;

        let ttl_ms = timeout_secs
            .saturating_mul(1000)
            .clamp(10_000, 10 * 60 * 1000);
        let invite = open_relay_pairing_invite(
            &client,
            meta.current_group_id,
            meta.self_membership_id,
            &keys,
            ttl_ms,
        )
        .await?;

        let invite_info = PairInviteInfo {
            invite_code: invite.encode_string()?,
            short_code: invite.short_code.clone(),
            addrs: vec![invite.relay_url.clone()],
            expires_at_ms: invite.expires_at_ms,
        };
        on_ready(&invite_info);

        let engine_cb = Arc::clone(&self.engine);
        let lock_dir = self.data_dir.clone();
        let on_accepted = Arc::new(move |add_record: MembershipRecord, _member: MemberInfo| {
            let _lock =
                DataDirLock::acquire(&lock_dir).map_err(|e| format!("获取排他锁失败: {e}"))?;
            engine_cb
                .merge_membership_records(std::slice::from_ref(&add_record))
                .map_err(|e| e.to_string())?;
            engine_cb.export_group_records().map_err(|e| e.to_string())
        });

        let pairing_fut = inviter_run_relay_pairing(
            &client,
            &invite,
            meta.current_group_id,
            meta.self_membership_id,
            &keys,
            meta.display_name,
            state.next_deps(),
            on_accepted,
            DEFAULT_RELAY_PAIRING_POLL_INTERVAL,
            Duration::from_secs(timeout_secs),
        );

        let outcome = tokio::select! {
            res = pairing_fut => res?,
            _ = cancel_signal => {
                return Err(CliError::Timeout("收到中断信号，已取消跨网配对邀请".to_string()));
            }
        };

        let after_state = self.engine.active_group_state()?;
        let group_id = self.engine.current_group_id()?;
        Ok(PairInviteCompleted {
            peer_membership_id: outcome.added_member.membership_id.to_hex(),
            peer_device_short_id: format_short_hex(&outcome.added_member.device_id().to_hex()),
            peer_display_name: outcome.added_member.display_name,
            group_short_id: format_short_hex(&group_id.to_hex()),
            active_member_count: after_state.active_members.len(),
        })
    }

    /// 自动识别 `zclip-lan://...` 或 `zclip-relay://...` 邀请码并完成双签配对切入目标同步组。
    pub async fn pair_join(
        &self,
        raw_invite_code: &str,
        bind_addr: SocketAddr,
    ) -> CliResult<PairJoinCompleted> {
        self.pair_join_with_relay_password(raw_invite_code, bind_addr, None)
            .await
    }

    /// 自动识别局域网与跨网邀请码完成双签配对（支持跨网配对可选传入中转连接密码）。
    pub async fn pair_join_with_relay_password(
        &self,
        raw_invite_code: &str,
        bind_addr: SocketAddr,
        relay_password_override: Option<&str>,
    ) -> CliResult<PairJoinCompleted> {
        let trimmed = raw_invite_code.trim();
        if trimmed.starts_with(RELAY_INVITE_PREFIX) {
            return self.pair_join_relay(trimmed, relay_password_override).await;
        }

        let invite = LanInviteCode::decode_string(trimmed)?;
        let keys = self.load_identity_keys()?;
        let meta = self.engine.current_meta()?;
        let handlers = build_lan_handlers(Arc::clone(&self.engine), Arc::clone(&self.vault), None);

        let lan_node =
            Arc::new(LanNode::bind(bind_addr, keys, meta.self_membership_id, handlers).await?);

        let completed_res = lan_node
            .pair_with_lan_invite(&invite, &meta.display_name)
            .await;
        lan_node.shutdown().await;
        let completed = completed_res?;

        let (joined, active_count) = {
            let _lock = self.acquire_write_lock()?;
            let joined = self.engine.join_group_with_records(
                &completed.group_records,
                completed.assigned_membership_id,
            )?;
            let after_state = self.engine.active_group_state()?;
            (joined, after_state.active_members.len())
        };

        Ok(PairJoinCompleted {
            group_short_id: format_short_hex(&joined.current_group_id.to_hex()),
            assigned_membership_id: joined.self_membership_id.to_hex(),
            inviter_membership_id: completed.inviter_membership_id.to_hex(),
            active_member_count: active_count,
            revoked_old_group_tasks: joined.revoked_old_group_tasks,
        })
    }

    /// 解析 `zclip-relay://...` 邀请码并经远程密文中转完成端到端加密双签入组。
    ///
    /// 支持无密码 `PairingGrant` 自动准入，并自动继承邀请码中携带的服务端 Ed25519 钉扎公钥。
    async fn pair_join_relay(
        &self,
        raw_invite_code: &str,
        relay_password_override: Option<&str>,
    ) -> CliResult<PairJoinCompleted> {
        let invite = RelayInviteCode::decode_string(raw_invite_code)?;
        let password_opt = relay_password_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| {
                self.relay
                    .as_ref()
                    .map(|r| r.password.trim().to_string())
                    .filter(|s| !s.is_empty())
            });

        let keys = self.load_identity_keys()?;
        let meta = self.engine.current_meta()?;
        // 无密码时直接复用 PairingGrant 与服务端公钥；有密码时同时保留 expected_server_pubkey 与 pairing_grant。
        let mut client_cfg = invite
            .to_invitee_relay_config(Some(meta.display_name.clone()), DEFAULT_RELAY_TIMEOUT_MS);
        if let Some(password) = password_opt {
            client_cfg.instance_password = password;
        }
        if client_cfg.expected_server_pubkey.is_none() {
            client_cfg.expected_server_pubkey = self.relay.as_ref().and_then(|r| r.server_pubkey);
        }
        let client = RelayClient::new(client_cfg, Arc::clone(&keys))?;

        let completed = invitee_run_relay_pairing(
            &client,
            &invite,
            &keys,
            &meta.display_name,
            DEFAULT_RELAY_PAIRING_POLL_INTERVAL,
            Duration::from_secs(DEFAULT_PAIR_TIMEOUT_SECS),
        )
        .await?;

        let (joined, active_count) = {
            let _lock = self.acquire_write_lock()?;
            let joined = self.engine.join_group_with_records(
                &completed.group_records,
                completed.assigned_membership_id,
            )?;
            let after_state = self.engine.active_group_state()?;
            (joined, after_state.active_members.len())
        };

        Ok(PairJoinCompleted {
            group_short_id: format_short_hex(&joined.current_group_id.to_hex()),
            assigned_membership_id: joined.self_membership_id.to_hex(),
            inviter_membership_id: completed.inviter_membership_id.to_hex(),
            active_member_count: active_count,
            revoked_old_group_tasks: joined.revoked_old_group_tasks,
        })
    }

    /// 执行一次局域网 + P2P + 可选远程中转的出站刷新与离线补收，完成后优雅释放全部连接。
    pub async fn sync_once(&self) -> CliResult<SyncReport> {
        let mut session = self.start_sync_session(true, false).await?;
        // 若存在局域网对端且 mDNS 已启动，短暂等待发现广播回传以提升单次同步命中率。
        if session.has_peers && session.discovery.is_some() {
            tokio::time::sleep(Duration::from_millis(400)).await;
        }
        let report = session.run_cycle().await?;
        session.handle_membership_changed().await;
        session.shutdown().await;
        Ok(report)
    }

    /// 启动无头持续同步守护（LAN TLS 1.3 + QUIC P2P + Relay WS 断线自动重连补收 + 退组/被踢自动重绑），
    /// 直到收到外部关闭信号（例如 `Ctrl+C`）后优雅退出。
    pub async fn sync_watch<S>(
        &self,
        interval_secs: u64,
        shutdown_signal: S,
    ) -> CliResult<SyncReport>
    where
        S: Future<Output = ()>,
    {
        let interval = Duration::from_secs(interval_secs.max(1));
        let mut session = self.start_sync_session(true, true).await?;
        let mut total = SyncReport::default();

        // 启动后先执行首轮补收与刷新。
        match session.run_cycle().await {
            Ok(round) => total.accumulate(&round),
            Err(err) => warn!(error = %err, "首轮同步执行出现错误，守护进程将继续重试"),
        }

        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // 消耗首次立即触发的 tick，避免紧接着首轮重复执行。
        ticker.tick().await;

        let membership_notify = Arc::clone(&session.membership_changed);
        let reconnect_notify = Arc::clone(&session.relay_reconnected);
        let mut tick_count: u64 = 0;

        tokio::pin!(shutdown_signal);
        loop {
            tokio::select! {
                biased;
                _ = &mut shutdown_signal => {
                    debug!("无头同步守护收到退出信号，开始优雅停止");
                    break;
                }
                _ = membership_notify.notified() => {
                    session.handle_membership_changed().await;
                }
                _ = reconnect_notify.notified() => {
                    // 中转 WS 断线重连成功后立即执行分页离线补收并刷新出站队列。
                    match session.run_backfill_only().await {
                        Ok(backfilled) => {
                            total.backfilled = total.backfilled.saturating_add(backfilled);
                        }
                        Err(err) => {
                            warn!(error = %err, "重连后离线补收触发安全阻断");
                            total.security_blocked = total.security_blocked.saturating_add(1);
                        }
                    }
                    if let Ok(flushed) = session.flush_only().await {
                        total.accumulate(&flushed);
                    }
                }
                _ = ticker.tick() => {
                    tick_count = tick_count.saturating_add(1);
                    session.handle_membership_changed().await;
                    match session.run_cycle().await {
                        Ok(round) => total.accumulate(&round),
                        Err(err) => warn!(error = %err, "定时同步轮次出现错误，将在下周期重试"),
                    }
                    // 周期性对尚未直连的对端发起非阻塞 QUIC P2P 打洞尝试。
                    if tick_count % 3 == 1 {
                        session.maybe_punch_relay_peers();
                    }
                }
            }
        }

        session.shutdown().await;
        Ok(total)
    }

    /// 在 `send-text` / `send-file` 后执行一次轻量即时派发（始终开启局域网 mDNS，不因配置中转而跳过内网直连）。
    async fn try_quick_dispatch(&self) -> CliResult<SyncReport> {
        let session = self.start_sync_session(true, false).await?;
        if session.has_peers && session.discovery.is_some() {
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        let report = session.flush_only().await?;
        session.shutdown().await;
        Ok(report)
    }

    /// 若配置了中转且加密分块总字节 ≤ 50 MiB，签名登记并流式上传全部分块到中转。
    async fn stage_and_upload_file_chunks_to_relay(
        &self,
        event_id: EventId,
        manifest: &FileTransferManifest,
        expires_at_ms: u64,
    ) -> CliResult<()> {
        let Some(relay_cfg) = self.relay.as_ref() else {
            return Ok(());
        };
        let total_encrypted_bytes: u64 = manifest
            .files
            .iter()
            .flat_map(|f| f.chunks.iter())
            .map(|c| u64::from(c.ciphertext_len))
            .sum();
        if total_encrypted_bytes > DEFAULT_RELAY_MAX_FILE_BYTES {
            debug!(
                event_id = %event_id,
                encrypted_bytes = total_encrypted_bytes,
                "文件加密分块总字节超过 50 MiB 中转上限，跳过中转预上传，仅走直连"
            );
            return Ok(());
        }

        let group_id = self.engine.current_group_id()?;
        let self_mid = self.engine.self_membership_id()?;
        let state = self.engine.active_group_state()?;
        let targets: Vec<MembershipId> = state
            .peer_members(&self_mid)
            .into_iter()
            .map(|m| m.membership_id)
            .collect();
        if targets.is_empty() {
            return Ok(());
        }

        let chunks: Vec<StageFileChunkSpec> = manifest
            .files
            .iter()
            .flat_map(|f| {
                f.chunks.iter().map(|c| StageFileChunkSpec {
                    digest: c.ciphertext_digest,
                    length: c.ciphertext_len,
                })
            })
            .collect();
        if chunks.is_empty() {
            return Ok(());
        }

        let keys = self.load_identity_keys()?;
        let client = RelayClient::new(self.build_relay_client_config(relay_cfg), keys)?;

        let resp = client
            .stage_signed_file_chunks(event_id, group_id, targets, expires_at_ms, chunks)
            .await?;

        for ticket in &resp.tickets {
            if ticket.already_present {
                continue;
            }
            let vault = Arc::clone(&self.vault);
            let digest = ticket.digest;
            let chunk_bytes = tokio::task::spawn_blocking(move || vault.read_chunk(&digest))
                .await
                .map_err(|e| CliError::Io(format!("读取密文分块线程异常: {e}")))??;
            client
                .upload_file_chunk_if_needed(ticket, &chunk_bytes)
                .await?;
        }

        Ok(())
    }

    /// 当本地密文仓缺失文件分块时，按「局域网直连 -> P2P 直连 -> 远程中转」逐块拉取校验并落盘。
    async fn download_missing_file_chunks(
        &self,
        event_id: EventId,
        source_mid: MembershipId,
        manifest: &FileTransferManifest,
        direct_peer_addr: Option<SocketAddr>,
    ) -> CliResult<()> {
        let missing = self.vault.missing_chunks(manifest);
        if missing.is_empty() {
            return Ok(());
        }

        let self_mid = self.engine.self_membership_id()?;
        let session = self
            .start_sync_session(direct_peer_addr.is_none(), false)
            .await?;

        if let Some(addr) = direct_peer_addr {
            session.lan_node.update_peer_addr(source_mid, addr);
        } else if session.has_peers && session.discovery.is_some() {
            tokio::time::sleep(Duration::from_millis(400)).await;
            if let Some(disc) = session.discovery.as_ref() {
                refresh_peer_addresses_from_mdns(&self.engine, &session.lan_node, disc);
            }
        }

        let mut fetch_err: Option<CliError> = None;
        for (file_idx, chunk) in missing {
            let mut fetched: Option<Vec<u8>> = None;

            // 1. 优先尝试局域网 TLS 1.3 直连拉取加密分块。
            if let Ok(bytes) = session
                .lan_node
                .fetch_file_chunk(
                    source_mid,
                    event_id,
                    file_idx,
                    chunk.index,
                    chunk.ciphertext_digest,
                )
                .await
            {
                fetched = Some(bytes);
            }

            // 2. 局域网未达则尝试 QUIC P2P 直连拉取。
            if fetched.is_none() {
                if let Some(p2p) = session.p2p_node.as_ref() {
                    if let Ok(bytes) = p2p
                        .fetch_file_chunk(
                            source_mid,
                            event_id,
                            file_idx,
                            chunk.index,
                            chunk.ciphertext_digest,
                        )
                        .await
                    {
                        fetched = Some(bytes);
                    }
                }
            }

            // 3. 直连通道均未达时回退远程密文中转按入组身份权限拉取。
            if fetched.is_none() {
                if let Some(relay) = session.relay_transport.as_ref() {
                    if let Ok(bytes) = relay
                        .client()
                        .download_file_chunk(self_mid, event_id, chunk.ciphertext_digest)
                        .await
                    {
                        fetched = Some(bytes);
                    }
                }
            }

            let Some(ciphertext) = fetched else {
                fetch_err = Some(CliError::Net(NetError::NetworkRetryable(
                    "无法从发送方（局域网/P2P）或远程中转拉取缺失的加密文件分块，请确认源设备在线或中转配置正确"
                        .to_string(),
                )));
                break;
            };

            let vault = Arc::clone(&self.vault);
            let digest = chunk.ciphertext_digest;
            let lock_dir = self.data_dir.clone();
            let write_res = tokio::task::spawn_blocking(move || -> CliResult<()> {
                let _lock = DataDirLock::acquire(&lock_dir)
                    .map_err(|e| CliError::Io(format!("获取数据目录排他锁失败: {e}")))?;
                vault.write_chunk(&digest, &ciphertext)?;
                Ok(())
            })
            .await
            .map_err(|e| CliError::Io(format!("写入密文分块线程异常: {e}")))?;

            if let Err(err) = write_res {
                fetch_err = Some(err);
                break;
            }
        }

        session.shutdown().await;
        if let Some(err) = fetch_err {
            return Err(err);
        }
        Ok(())
    }

    /// 通过当前可用通道（LAN / P2P / Relay）主动广播签名成员变更记录，返回成功通知的对端数。
    #[allow(clippy::too_many_arguments)]
    async fn broadcast_membership_records(
        &self,
        group_id: GroupId,
        self_mid: MembershipId,
        self_proof: Option<MembershipRecord>,
        authorized_peers: Vec<MemberInfo>,
        targets: Vec<MembershipId>,
        records: Vec<MembershipRecord>,
        explicit_peer_addrs: &[(MembershipId, SocketAddr)],
    ) -> usize {
        if targets.is_empty() || records.is_empty() {
            return 0;
        }
        let Ok(keys) = self.load_identity_keys() else {
            return 0;
        };
        let handle = tokio::runtime::Handle::current();

        let lan_handlers =
            build_lan_handlers(Arc::clone(&self.engine), Arc::clone(&self.vault), None);
        let Ok(lan_node) = LanNode::bind(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            Arc::clone(&keys),
            self_mid,
            lan_handlers,
        )
        .await
        else {
            return 0;
        };
        let lan_node = Arc::new(lan_node);
        for peer in &authorized_peers {
            lan_node.upsert_authorized_peer(peer.clone(), None);
        }
        for (mid, addr) in explicit_peer_addrs {
            lan_node.update_peer_addr(*mid, *addr);
        }

        let discovery = if explicit_peer_addrs.is_empty() {
            match LanDiscovery::new() {
                Ok(disc) => {
                    let _ = disc.start_browsing();
                    Some(disc)
                }
                Err(_) => None,
            }
        } else {
            None
        };

        let relay_transport = if let Some(relay_cfg) = self.relay.as_ref() {
            match RelayClient::new(self.build_relay_client_config(relay_cfg), Arc::clone(&keys)) {
                Ok(client) => {
                    let transport = Arc::new(
                        RelayTransport::new(Arc::new(client), handle.clone())
                            .with_membership_proof(self_proof.clone()),
                    );
                    let handlers = build_relay_handlers(Arc::clone(&self.engine), None, None);
                    if transport
                        .connect_ws_with_proof(group_id, self_mid, self_proof, handlers)
                        .await
                        .is_ok()
                    {
                        Some(transport)
                    } else {
                        None
                    }
                }
                Err(_) => None,
            }
        } else {
            None
        };

        if let Some(disc) = discovery.as_ref() {
            tokio::time::sleep(Duration::from_millis(250)).await;
            let discovered = disc.discovered_peers();
            for peer in &authorized_peers {
                let fp = LanDiscovery::device_short_fingerprint(&peer.device_id());
                if let Some(found) = discovered.iter().find(|d| d.device_fingerprint == fp) {
                    if let Some(addr) = found.addresses.first() {
                        lan_node.update_peer_addr(peer.membership_id, *addr);
                    }
                }
            }
        }

        let lan_transport: Arc<dyn Transport> =
            Arc::new(LanTransport::new(Arc::clone(&lan_node), handle.clone()));
        let relay_dyn = relay_transport
            .as_ref()
            .map(|r| Arc::clone(r) as Arc<dyn Transport>);
        let hybrid = Arc::new(HybridTransport::new(Some(lan_transport), None, relay_dyn));

        let hybrid_clone = Arc::clone(&hybrid);
        let delivered = tokio::task::spawn_blocking(move || {
            hybrid_clone.broadcast_membership(group_id, &targets, &records)
        })
        .await
        .unwrap_or(0);

        // 若通过中转 WS 入队了广播帧，短暂停留确保写协程将帧刷出至网络再关闭连接。
        if relay_transport.is_some() && delivered > 0 {
            tokio::time::sleep(Duration::from_millis(WS_BROADCAST_FLUSH_MS)).await;
        }
        if let Some(relay) = relay_transport {
            relay.disconnect_ws();
        }
        if let Some(disc) = discovery {
            disc.shutdown();
        }
        lan_node.shutdown().await;
        delivered
    }

    /// 启动局域网 TLS 1.3 + mDNS + 可选 QUIC P2P + 可选中转的同步会话上下文。
    async fn start_sync_session(
        &self,
        enable_mdns: bool,
        enable_p2p: bool,
    ) -> CliResult<SyncSession> {
        let keys = self.load_identity_keys()?;
        let meta = self.engine.current_meta()?;
        let state = self.engine.active_group_state()?;
        let has_peers = !state.peer_members(&meta.self_membership_id).is_empty();
        let handle = tokio::runtime::Handle::current();

        let membership_changed = Arc::new(Notify::new());
        let relay_reconnected = Arc::new(Notify::new());

        // 1. 启动局域网 TLS 1.3 节点（挂载流式密文分块处理器）并同步当前有效成员白名单。
        let lan_handlers = build_lan_handlers(
            Arc::clone(&self.engine),
            Arc::clone(&self.vault),
            Some(Arc::clone(&membership_changed)),
        );
        let lan_node = Arc::new(
            LanNode::bind(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                Arc::clone(&keys),
                meta.self_membership_id,
                lan_handlers,
            )
            .await?,
        );

        // 2. 按需绑定单端口复用 QUIC P2P UDP 节点（同样挂载加密文件分块拉取处理器）。
        let p2p_node = if enable_p2p && self.p2p_enabled {
            let p2p_handlers: P2pHandlers = build_lan_handlers(
                Arc::clone(&self.engine),
                Arc::clone(&self.vault),
                Some(Arc::clone(&membership_changed)),
            )
            .into();
            match P2pNode::bind(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                Arc::clone(&keys),
                meta.self_membership_id,
                p2p_handlers,
            )
            .await
            {
                Ok(node) => Some(Arc::new(node)),
                Err(err) => {
                    warn!(error = %err, "绑定 QUIC P2P UDP 节点失败，将降级为局域网与中转通道");
                    None
                }
            }
        } else {
            None
        };

        sync_authorized_peers_to_nodes(&self.engine, &lan_node, p2p_node.as_deref());

        // 3. 按需启动 mDNS 广播与发现（无头容器或受限环境失败时优雅降级，不中断中转同步）。
        let discovery = if enable_mdns {
            match LanDiscovery::new() {
                Ok(disc) => {
                    let dev_id = DeviceId(keys.device_id());
                    if let Err(err) = disc.advertise(&dev_id, lan_node.local_addr().port()) {
                        warn!(error = %err, "注册局域网 mDNS 广播失败，继续运行");
                    }
                    if let Err(err) = disc.start_browsing() {
                        warn!(error = %err, "启动局域网 mDNS 浏览失败，继续运行");
                    }
                    Some(disc)
                }
                Err(err) => {
                    warn!(error = %err, "初始化局域网 mDNS 失败，继续运行");
                    None
                }
            }
        } else {
            None
        };

        let lan_transport: Arc<dyn Transport> =
            Arc::new(LanTransport::new(Arc::clone(&lan_node), handle.clone()));
        let p2p_transport: Option<Arc<dyn Transport>> = p2p_node.as_ref().map(|node| {
            Arc::new(P2pTransport::new(Arc::clone(node), handle.clone())) as Arc<dyn Transport>
        });

        // 4. 若配置了远程中转，构建 RelayClient + RelayTransport，挂载成员归属证明、P2P 信令转发与断线重连补收回调。
        let relay_transport = if let Some(relay_cfg) = self.relay.as_ref() {
            match RelayClient::new(self.build_relay_client_config(relay_cfg), Arc::clone(&keys)) {
                Ok(client) => {
                    let client = Arc::new(client);
                    let self_proof = self.engine.self_membership_record().ok();
                    let transport = Arc::new(
                        RelayTransport::new(client, handle.clone())
                            .with_membership_proof(self_proof.clone()),
                    );
                    let recon_notify = Arc::clone(&relay_reconnected);
                    transport.set_on_reconnected(Some(Arc::new(move || {
                        recon_notify.notify_one();
                    })));
                    let handlers = build_relay_handlers(
                        Arc::clone(&self.engine),
                        p2p_node.clone(),
                        Some(Arc::clone(&membership_changed)),
                    );
                    if let Err(err) = transport
                        .connect_ws_with_proof(
                            meta.current_group_id,
                            meta.self_membership_id,
                            self_proof,
                            handlers,
                        )
                        .await
                    {
                        if is_fatal_relay_security_error(&err) {
                            if let Some(p2p) = p2p_node {
                                p2p.shutdown().await;
                            }
                            if let Some(disc) = discovery {
                                disc.shutdown();
                            }
                            lan_node.shutdown().await;
                            return Err(CliError::Net(err));
                        }
                        warn!(error = %err, "连接远程中转 WebSocket 失败，出站将回退离线暂存");
                    }
                    Some(transport)
                }
                Err(err) => {
                    warn!(error = %err, "初始化远程中转客户端失败，仅使用直连通道");
                    None
                }
            }
        } else {
            None
        };

        // 5. 为 P2P 节点挂载经中转 WS 转发签名 P2pSignal 的发送回调，并触发非阻塞 STUN NAT 探测。
        if let Some(p2p) = p2p_node.as_ref() {
            let signal_sender = relay_transport.as_ref().map(|relay| {
                let relay_clone = Arc::clone(relay);
                Arc::new(move |target_mid, from_mid, signal| {
                    relay_clone.send_p2p_signal(target_mid, from_mid, signal)
                }) as P2pSignalSender
            });
            p2p.set_signal_sender(signal_sender);

            let relay_url = self.relay.as_ref().map(|r| r.url.clone());
            let stun_list = self.stun_servers.clone();
            let p2p_probe = Arc::clone(p2p);
            tokio::spawn(async move {
                let addrs = resolve_stun_targets(relay_url.as_deref(), &stun_list).await;
                if !addrs.is_empty() {
                    let res = p2p_probe
                        .probe_nat(&addrs, DEFAULT_STUN_PROBE_TIMEOUT)
                        .await;
                    debug!(
                        nat_kind = ?res.nat_kind,
                        external = ?res.external_addr,
                        "CLI 完成后台 NAT 类型与公网映射探测"
                    );
                }
            });
        }

        let relay_dyn = relay_transport
            .as_ref()
            .map(|r| Arc::clone(r) as Arc<dyn Transport>);
        let hybrid = Arc::new(HybridTransport::new(
            Some(lan_transport),
            p2p_transport,
            relay_dyn,
        ));

        Ok(SyncSession {
            data_dir: self.data_dir.clone(),
            engine: Arc::clone(&self.engine),
            lan_node,
            p2p_node,
            discovery,
            relay_transport,
            hybrid,
            has_peers,
            membership_changed,
            relay_reconnected,
            bound_group_id: meta.current_group_id,
            bound_self_mid: meta.self_membership_id,
        })
    }

    /// 重新从私有身份文件加载密钥材料句柄（供网络节点持有 `Arc<DeviceKeyMaterial>`）。
    fn load_identity_keys(&self) -> CliResult<Arc<DeviceKeyMaterial>> {
        let path = self.data_dir.join("identity.key");
        Ok(Arc::new(DeviceKeyMaterial::load_or_create(&path)?))
    }

    /// 将完整 32 位十六进制 ID 或唯一前缀解析为精确 [`EventId`]。
    pub fn resolve_event_id(&self, raw: &str) -> CliResult<EventId> {
        let normalized = normalize_hex_prefix(raw, 32, "事件 ID")?;
        if normalized.len() == 32 {
            let event_id = EventId::from_hex(&normalized)
                .ok_or_else(|| CliError::InvalidArgument("事件 ID 格式无效".to_string()))?;
            return Ok(event_id);
        }

        // 前缀查询按轻量摘要分页扫描，绝不加载图片大载荷。
        let mut cursor = None;
        let mut matches = Vec::new();
        loop {
            let page = self.engine.query_history(&HistoryQuery {
                kind: None,
                keyword: None,
                pinned_only: false,
                cursor,
                limit: 200,
            })?;
            for item in page.items {
                if item.event_id.to_hex().starts_with(&normalized) {
                    matches.push(item.event_id);
                    if matches.len() > 1 {
                        return Err(CliError::AmbiguousPrefix(format!(
                            "事件前缀 '{normalized}' 匹配到多条记录，请提供更长前缀"
                        )));
                    }
                }
            }
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }

        match matches.pop() {
            Some(id) => Ok(id),
            None => Err(CliError::NotFound(format!(
                "未找到匹配前缀 '{normalized}' 的历史记录"
            ))),
        }
    }

    /// 根据历史记录类型将正文返回或将图片/文件导出落盘到 `out_dir`。
    fn materialize_history_entry(
        &self,
        entry: HistoryEntry,
        out_dir: &Path,
    ) -> CliResult<GetItemOutcome> {
        match entry.kind {
            ContentKind::Text | ContentKind::Link => {
                let text = entry.payload.text.unwrap_or_default();
                Ok(GetItemOutcome::Text {
                    event_id: entry.event_id,
                    kind: entry.kind,
                    text,
                })
            }
            ContentKind::ImagePng => {
                let png = entry.payload.image_png.ok_or_else(|| {
                    CliError::Storage(StoreError::Corrupted(
                        "历史图片条目缺少 PNG 数据".to_string(),
                    ))
                })?;
                if !out_dir.exists() {
                    fs::create_dir_all(out_dir)
                        .map_err(|e| CliError::Io(format!("创建导出目录失败: {e}")))?;
                }
                let short_id: String = entry.event_id.to_hex().chars().take(12).collect();
                let out_path = allocate_unique_file_path(out_dir, &format!("zclip_{short_id}.png"));
                fs::write(&out_path, &png)
                    .map_err(|e| CliError::Io(format!("导出 PNG 图片失败: {e}")))?;
                Ok(GetItemOutcome::ImageExported {
                    event_id: entry.event_id,
                    path: out_path,
                    width: entry.payload.image_width.unwrap_or(0),
                    height: entry.payload.image_height.unwrap_or(0),
                    bytes: png.len(),
                })
            }
            ContentKind::File => {
                let manifest = entry.payload.file_manifest.ok_or_else(|| {
                    CliError::Storage(StoreError::Corrupted(
                        "历史文件条目缺少加密文件清单".to_string(),
                    ))
                })?;
                let total_size_bytes = manifest.total_size_bytes;
                let paths = self.vault.materialize_files(&manifest, out_dir)?;
                Ok(GetItemOutcome::FilesRestored {
                    event_id: entry.event_id,
                    paths,
                    total_size_bytes,
                })
            }
        }
    }
}

/// 活跃同步网络会话句柄（封装局域网节点、QUIC P2P、mDNS、中转与三层择路器，确保退出零泄漏）。
struct SyncSession {
    data_dir: PathBuf,
    engine: Arc<SyncEngine<SqliteStore, SystemClock>>,
    lan_node: Arc<LanNode>,
    p2p_node: Option<Arc<P2pNode>>,
    discovery: Option<LanDiscovery>,
    relay_transport: Option<Arc<RelayTransport>>,
    hybrid: Arc<HybridTransport>,
    has_peers: bool,
    membership_changed: Arc<Notify>,
    relay_reconnected: Arc<Notify>,
    bound_group_id: GroupId,
    bound_self_mid: MembershipId,
}

impl SyncSession {
    /// 执行一轮完整同步：更新授权与 mDNS 地址、远程分页离线补收、刷新出站队列。
    async fn run_cycle(&self) -> CliResult<SyncReport> {
        sync_authorized_peers_to_nodes(&self.engine, &self.lan_node, self.p2p_node.as_deref());
        if let Some(disc) = self.discovery.as_ref() {
            refresh_peer_addresses_from_mdns(&self.engine, &self.lan_node, disc);
        }

        let mut report = SyncReport {
            backfilled: self.run_backfill_only().await?,
            ..Default::default()
        };

        let flush_part = self.flush_only().await?;
        report.accumulate(&flush_part);
        Ok(report)
    }

    /// 仅执行分页远程离线补收并提交目标签名回执（附带成员归属证明），返回本次新增落盘条数。
    async fn run_backfill_only(&self) -> CliResult<usize> {
        let Some(relay) = self.relay_transport.as_ref() else {
            return Ok(0);
        };
        let Ok(self_mid) = self.engine.self_membership_id() else {
            return Ok(0);
        };
        let self_proof = self.engine.self_membership_record().ok();

        let mut backfilled = 0usize;
        let mut after_seq = 0u64;
        for _ in 0..MAX_BACKFILL_PAGES {
            match relay
                .client()
                .fetch_backfill_with_proof(
                    self_mid,
                    after_seq,
                    BACKFILL_PAGE_LIMIT,
                    self_proof.clone(),
                )
                .await
            {
                Ok((envelopes, has_more)) => {
                    if envelopes.is_empty() {
                        break;
                    }
                    for (seq, env) in envelopes {
                        after_seq = after_seq.max(seq);
                        let engine = Arc::clone(&self.engine);
                        let lock_dir = self.data_dir.clone();
                        let recv_res = tokio::task::spawn_blocking(move || {
                            let _lock = DataDirLock::acquire(&lock_dir);
                            engine.receive_envelope(&env, true)
                        })
                        .await;
                        match recv_res {
                            Ok(Ok(decision)) => {
                                let _ = relay.client().submit_receipt(&decision.receipt).await;
                                if !decision.is_duplicate {
                                    backfilled = backfilled.saturating_add(1);
                                }
                            }
                            Ok(Err(err)) => {
                                warn!(error = %err, "拒绝非法或未授权的离线补收事件");
                            }
                            Err(err) => {
                                warn!(error = %err, "离线补收落盘任务异常");
                            }
                        }
                    }
                    if !has_more {
                        break;
                    }
                }
                Err(err) => {
                    if is_fatal_relay_security_error(&err) {
                        return Err(CliError::Net(err));
                    }
                    warn!(error = %err, "拉取远程离线补收失败，将在下轮重试");
                    break;
                }
            }
        }
        Ok(backfilled)
    }

    /// 仅刷新当前出站队列（供 `send-text` / `send-file` 快速即时派发复用）。
    async fn flush_only(&self) -> CliResult<SyncReport> {
        sync_authorized_peers_to_nodes(&self.engine, &self.lan_node, self.p2p_node.as_deref());
        if let Some(disc) = self.discovery.as_ref() {
            refresh_peer_addresses_from_mdns(&self.engine, &self.lan_node, disc);
        }
        let engine = Arc::clone(&self.engine);
        let hybrid = Arc::clone(&self.hybrid);
        let lock_dir = self.data_dir.clone();
        let flush = tokio::task::spawn_blocking(move || {
            let _lock = DataDirLock::acquire(&lock_dir);
            engine.flush_outbox(hybrid.as_ref(), MAX_FLUSH_BATCH_SIZE)
        })
        .await
        .map_err(|e| CliError::Io(format!("同步任务线程异常: {e}")))??;

        Ok(SyncReport {
            attempted: flush.attempted,
            delivered: flush.delivered,
            staged_on_server: flush.staged_on_server,
            retryable_failed: flush.retryable_failed,
            security_blocked: flush.security_blocked,
            expired: flush.expired,
            revoked: flush.revoked,
            backfilled: 0,
        })
    }

    /// 响应成员变更（退组、被踢、新成员审批）：刷新授权对端，并在身份/组切变时自动重绑中转 WS 路由。
    async fn handle_membership_changed(&mut self) {
        sync_authorized_peers_to_nodes(&self.engine, &self.lan_node, self.p2p_node.as_deref());

        let (Ok(cur_group), Ok(cur_mid)) = (
            self.engine.current_group_id(),
            self.engine.self_membership_id(),
        ) else {
            return;
        };

        if cur_group == self.bound_group_id && cur_mid == self.bound_self_mid {
            return;
        }

        self.bound_group_id = cur_group;
        self.bound_self_mid = cur_mid;

        if let Some(relay) = self.relay_transport.as_ref() {
            let self_proof = self.engine.self_membership_record().ok();
            let rebind_ok = if relay.is_ws_connected() {
                relay
                    .rebind_membership_with_proof(cur_group, cur_mid, self_proof.clone())
                    .await
                    .is_ok()
            } else {
                false
            };
            if !rebind_ok {
                relay.disconnect_ws();
                let handlers = build_relay_handlers(
                    Arc::clone(&self.engine),
                    self.p2p_node.clone(),
                    Some(Arc::clone(&self.membership_changed)),
                );
                if let Err(err) = relay
                    .connect_ws_with_proof(cur_group, cur_mid, self_proof, handlers)
                    .await
                {
                    warn!(error = %err, "成员身份变更后重绑中转 WebSocket 路由失败，将在后续周期重试");
                }
            }
        }
    }

    /// 对当前处于中转路由且尚未打通 P2P 的对端发起非阻塞 QUIC UDP 打洞尝试。
    fn maybe_punch_relay_peers(&self) {
        let Some(p2p) = self.p2p_node.as_ref() else {
            return;
        };
        if !self
            .relay_transport
            .as_ref()
            .is_some_and(|r| r.is_ws_connected())
        {
            return;
        }
        let (Ok(self_mid), Ok(state)) = (
            self.engine.self_membership_id(),
            self.engine.active_group_state(),
        ) else {
            return;
        };
        let connected = p2p.diagnostics().connected_peers;
        let route_states = self.hybrid.all_route_states();

        for peer in state.peer_members(&self_mid) {
            let mid = peer.membership_id;
            let is_lan = route_states
                .get(&mid)
                .is_some_and(|s| s.route == DeliveryRoute::LanDirect);
            if is_lan || connected.contains(&mid) {
                continue;
            }
            let p2p_clone = Arc::clone(p2p);
            tokio::spawn(async move {
                let _ = p2p_clone
                    .initiate_hole_punch(mid, DEFAULT_P2P_PUNCH_TIMEOUT)
                    .await;
            });
        }
    }

    /// 按顺序优雅断开中转 WS、关闭 mDNS 与停机 P2P / 局域网节点。
    async fn shutdown(self) {
        if let Some(relay) = self.relay_transport {
            relay.set_on_reconnected(None);
            relay.disconnect_ws();
        }
        if let Some(p2p) = self.p2p_node {
            p2p.set_signal_sender(None);
            p2p.shutdown().await;
        }
        if let Some(disc) = self.discovery {
            disc.shutdown();
        }
        self.lan_node.shutdown().await;
    }
}

/// 判断远程中转错误是否属于必须立即硬阻断的安全异常（服务端身份不匹配、设备吊销、时钟偏差或密码学阻断）。
///
/// 对 WS 升级不可用（如仅支持 HTTP 暂存/补收的节点返回 404/405）保留回退 HTTP 暂存与补收能力。
/// 判断中转错误是否属于应当立即向用户报错阻断的致命安全或认证错误（网络不可达仍允许回退局域网）。
fn is_fatal_relay_security_error(err: &NetError) -> bool {
    matches!(
        err,
        NetError::ServerIdentityMismatch { .. }
            | NetError::DeviceRevoked(_)
            | NetError::ClockSkew(_)
            | NetError::AuthFailed(_)
            | NetError::SecurityBlocked(_)
            | NetError::Crypto(_)
            | NetError::Protocol(_)
    )
}

/// 构造局域网与 QUIC P2P 共用的入站处理器（含流式加密文件分块处理器与成员变更唤醒通知）。
fn build_lan_handlers(
    engine: Arc<SyncEngine<SqliteStore, SystemClock>>,
    vault: Arc<EncryptedFileVault>,
    membership_changed: Option<Arc<Notify>>,
) -> LanHandlers {
    let eng_env = Arc::clone(&engine);
    let on_envelope = Arc::new(
        move |env: &zclip_protocol::delivery::EncryptedEnvelope, is_backfill: bool| {
            let decision = eng_env
                .receive_envelope(env, is_backfill)
                .map_err(|e| PeerDispatchError::SecurityBlocked(e.to_string()))?;
            Ok(decision.receipt)
        },
    );

    let eng_mem = engine;
    let on_membership = Arc::new(
        move |_gid, records: &[zclip_protocol::membership::MembershipRecord]| {
            if eng_mem.merge_membership_records(records).is_ok() {
                if let Some(notify) = membership_changed.as_ref() {
                    notify.notify_one();
                }
                true
            } else {
                false
            }
        },
    );

    LanHandlers {
        on_envelope,
        on_membership: Some(on_membership),
        on_cancel: None,
        on_file_chunk_request: Some(file_chunk_handler_from_vault(vault)),
    }
}

/// 构造远程中转 WS 入站处理器（含成员变更唤醒与签名 `P2pSignal` 转发）。
fn build_relay_handlers(
    engine: Arc<SyncEngine<SqliteStore, SystemClock>>,
    p2p_node: Option<Arc<P2pNode>>,
    membership_changed: Option<Arc<Notify>>,
) -> RelayInboundHandlers {
    let eng_env = Arc::clone(&engine);
    let on_envelope = Arc::new(
        move |env: &zclip_protocol::delivery::EncryptedEnvelope, is_backfill: bool| {
            let decision = eng_env
                .receive_envelope(env, is_backfill)
                .map_err(|e| PeerDispatchError::SecurityBlocked(e.to_string()))?;
            Ok(decision.receipt)
        },
    );

    let eng_mem = engine;
    let on_membership = Arc::new(
        move |_gid, records: &[zclip_protocol::membership::MembershipRecord]| {
            if eng_mem.merge_membership_records(records).is_ok() {
                if let Some(notify) = membership_changed.as_ref() {
                    notify.notify_one();
                }
                true
            } else {
                false
            }
        },
    );

    let on_p2p_signal: Option<P2pSignalHandler> = p2p_node.map(|p2p| {
        Arc::new(move |from_mid, signal| {
            let p2p_clone = Arc::clone(&p2p);
            tokio::spawn(async move {
                if let Err(err) = p2p_clone.handle_incoming_signal(from_mid, signal).await {
                    debug!(from = %from_mid, error = %err, "处理入站 P2P 打洞信令未通过");
                }
            });
        }) as P2pSignalHandler
    });

    RelayInboundHandlers {
        on_envelope,
        on_membership: Some(on_membership),
        on_cancel: None,
        on_p2p_signal,
    }
}

/// 将引擎当前有效成员列表同步至局域网与 QUIC P2P 白名单节点。
fn sync_authorized_peers_to_nodes(
    engine: &SyncEngine<SqliteStore, SystemClock>,
    lan_node: &LanNode,
    p2p_node: Option<&P2pNode>,
) {
    let Ok(self_mid) = engine.self_membership_id() else {
        return;
    };
    let Ok(state) = engine.active_group_state() else {
        return;
    };
    lan_node.set_self_membership_id(self_mid);
    let peers: Vec<MemberInfo> = state.peer_members(&self_mid).into_iter().cloned().collect();
    for peer in &peers {
        lan_node.upsert_authorized_peer(peer.clone(), None);
    }
    for removed in &state.removed_memberships {
        lan_node.remove_authorized_peer(removed);
    }
    if let Some(p2p) = p2p_node {
        p2p.set_self_membership_id(self_mid);
        p2p.set_authorized_peers(peers);
    }
}

/// 根据 mDNS 发现到的候选局域网地址更新已授权成员的连接地址（仅匹配已获批公钥短指纹）。
fn refresh_peer_addresses_from_mdns(
    engine: &SyncEngine<SqliteStore, SystemClock>,
    lan_node: &LanNode,
    discovery: &LanDiscovery,
) {
    let Ok(self_mid) = engine.self_membership_id() else {
        return;
    };
    let Ok(state) = engine.active_group_state() else {
        return;
    };
    let discovered = discovery.discovered_peers();
    if discovered.is_empty() {
        return;
    }

    for peer in state.peer_members(&self_mid) {
        let expected_fp = LanDiscovery::device_short_fingerprint(&peer.device_id());
        if let Some(found) = discovered
            .iter()
            .find(|d| d.device_fingerprint == expected_fp)
        {
            if let Some(addr) = found.addresses.first() {
                lan_node.update_peer_addr(peer.membership_id, *addr);
            }
        }
    }
}

/// 解析中转地址与备用 STUN 服务器主机名为 IPv4 UDP 探测目标（无需额外 `url` crate）。
async fn resolve_stun_targets(
    relay_url: Option<&str>,
    fallback_stuns: &[String],
) -> Vec<SocketAddr> {
    let mut host_ports: Vec<String> = Vec::new();
    if let Some(url_str) = relay_url {
        if let Some(hp) = extract_host_port_from_url(url_str) {
            host_ports.push(hp);
        }
    }
    for s in fallback_stuns {
        let trimmed = s.trim();
        if !trimmed.is_empty() && !host_ports.iter().any(|x| x == trimmed) {
            host_ports.push(trimmed.to_string());
        }
    }

    tokio::task::spawn_blocking(move || {
        let mut resolved = Vec::new();
        for hp in host_ports {
            if let Ok(addrs) = hp.to_socket_addrs() {
                if let Some(addr) = addrs.into_iter().find(|a| a.is_ipv4()) {
                    if !resolved.contains(&addr) {
                        resolved.push(addr);
                    }
                }
            }
        }
        resolved
    })
    .await
    .unwrap_or_default()
}

/// 从 `http(s)://` 或 `ws(s)://` URL 提取 `host:port`（用于中转同机 UDP 反射探测）。
fn extract_host_port_from_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let (default_port, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (443u16, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (80u16, r)
    } else if let Some(r) = trimmed.strip_prefix("wss://") {
        (443u16, r)
    } else if let Some(r) = trimmed.strip_prefix("ws://") {
        (80u16, r)
    } else {
        return None;
    };
    let authority = rest.split(['/', '?', '#']).next()?.trim();
    if authority.is_empty() {
        return None;
    }
    if authority.contains(':') {
        Some(authority.to_string())
    } else {
        Some(format!("{authority}:{default_port}"))
    }
}

/// 分页统计本地加密历史总条数（只读轻量摘要，不加载图片大字节）。
fn count_history_pages<S: Store>(store: &S) -> CliResult<usize> {
    let mut total = 0usize;
    let mut cursor = None;
    loop {
        let page = store.query_history(&HistoryQuery {
            kind: None,
            keyword: None,
            pinned_only: false,
            cursor,
            limit: 200,
        })?;
        total = total.saturating_add(page.items.len());
        match page.next_cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    Ok(total)
}

/// 将存储层轻量摘要映射为 CLI 输出视图。
fn summary_to_view(item: HistorySummary) -> HistoryItemView {
    let event_id = item.event_id.to_hex();
    let short_id: String = event_id.chars().take(12).collect();
    HistoryItemView {
        event_id,
        short_id,
        created_at_ms: item.created_at_ms,
        kind: item.kind,
        pinned: item.pinned,
        preview_summary: item.preview_summary,
        source_device_short_id: format_short_hex(&item.source_device_id.to_hex()),
        is_local: item.is_local,
        file_count: item.file_count,
        total_file_bytes: item.total_file_bytes,
        primary_file_name: item.primary_file_name,
        image_width: item.image_width,
        image_height: item.image_height,
    }
}

/// 将十六进制 ID 或前缀规范化为小写并校验字符与长度合法性。
fn normalize_hex_prefix(raw: &str, max_len: usize, label: &str) -> CliResult<String> {
    let normalized = raw.trim().to_ascii_lowercase();
    if normalized.is_empty()
        || normalized.len() > max_len
        || !normalized.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(CliError::InvalidArgument(format!(
            "{label} 必须为 1..={max_len} 位十六进制字符串"
        )));
    }
    Ok(normalized)
}

/// 在候选成员集合中按完整 32 位十六进制 ID 或唯一前缀解析 [`MembershipId`]。
fn resolve_membership_id(raw: &str, candidates: &[MembershipId]) -> CliResult<MembershipId> {
    let normalized = normalize_hex_prefix(raw, 32, "成员 membership_id")?;
    if normalized.len() == 32 {
        return MembershipId::from_hex(&normalized)
            .ok_or_else(|| CliError::InvalidArgument("成员 membership_id 格式无效".to_string()));
    }

    let mut matched = Vec::new();
    for mid in candidates {
        if mid.to_hex().starts_with(&normalized) {
            matched.push(*mid);
            if matched.len() > 1 {
                return Err(CliError::AmbiguousPrefix(format!(
                    "成员前缀 '{normalized}' 匹配到多个成员，请提供更长前缀"
                )));
            }
        }
    }

    match matched.pop() {
        Some(mid) => Ok(mid),
        None => Err(CliError::NotFound(format!(
            "未找到匹配前缀 '{normalized}' 的成员"
        ))),
    }
}

/// 在目标目录内分配不覆盖已有文件的唯一路径。
fn allocate_unique_file_path(dir: &Path, file_name: &str) -> PathBuf {
    let initial = dir.join(file_name);
    if !initial.exists() {
        return initial;
    }
    let path_obj = Path::new(file_name);
    let stem = path_obj
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(file_name);
    let ext = path_obj.extension().and_then(|e| e.to_str());
    for i in 1..=9999u32 {
        let candidate = match ext {
            Some(ext) => dir.join(format!("{stem} ({i}).{ext}")),
            None => dir.join(format!("{stem} ({i})")),
        };
        if !candidate.exists() {
            return candidate;
        }
    }
    dir.join(format!("{}_{file_name}", EventId::random().to_hex()))
}

/// 确保数据目录存在并在 Unix 平台设置为 `0700` 仅当前用户可访问权限。
fn ensure_private_dir(dir: &Path) -> CliResult<()> {
    if !dir.exists() {
        fs::create_dir_all(dir).map_err(|e| CliError::Io(format!("创建数据目录失败: {e}")))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| CliError::Io(format!("设置数据目录 0700 权限失败: {e}")))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 验证链接自动识别仅匹配无空白的 `http://` 与 `https://` 文本。
    #[test]
    fn detect_http_links_accurately() {
        assert!(is_http_link("https://zclip.example.com/a/b?x=1"));
        assert!(is_http_link("  http://127.0.0.1:8080/health\n"));
        assert!(!is_http_link("https://example.com 带说明文本"));
        assert!(!is_http_link("ftp://example.com/file"));
        assert!(!is_http_link("普通剪贴板文本"));
    }

    /// 验证短码脱敏格式与桌面端 `XXXX-XXXX` 保持一致。
    #[test]
    fn format_short_hex_matches_desktop_style() {
        assert_eq!(format_short_hex("a1b2c3d4deadbeef"), "A1B2-C3D4");
        assert_eq!(format_short_hex("12ab"), "12AB");
    }

    /// 验证 URL 提取 `host:port` 支持显式端口与协议默认端口。
    #[test]
    fn extract_host_port_handles_explicit_and_default_ports() {
        assert_eq!(
            extract_host_port_from_url("https://relay.example.com:8787/v1"),
            Some("relay.example.com:8787".to_string())
        );
        assert_eq!(
            extract_host_port_from_url("https://relay.example.com"),
            Some("relay.example.com:443".to_string())
        );
        assert_eq!(
            extract_host_port_from_url("http://127.0.0.1:9000"),
            Some("127.0.0.1:9000".to_string())
        );
        assert_eq!(extract_host_port_from_url("ftp://bad.host"), None);
    }

    /// 验证十六进制前缀校验与成员前缀解析的缺失/歧义错误处理。
    #[test]
    fn membership_prefix_resolution_handles_unique_missing_and_ambiguous() {
        let a = MembershipId::from_hex("aa110000000000000000000000000001").unwrap();
        let b = MembershipId::from_hex("aa220000000000000000000000000002").unwrap();
        let list = [a, b];

        assert_eq!(resolve_membership_id("aa11", &list).unwrap(), a);
        assert_eq!(resolve_membership_id(&b.to_hex(), &list).unwrap(), b);
        assert!(matches!(
            resolve_membership_id("aa", &list),
            Err(CliError::AmbiguousPrefix(_))
        ));
        assert!(matches!(
            resolve_membership_id("ff00", &list),
            Err(CliError::NotFound(_))
        ));
        assert!(matches!(
            resolve_membership_id("zzzz", &list),
            Err(CliError::InvalidArgument(_))
        ));
    }
}
