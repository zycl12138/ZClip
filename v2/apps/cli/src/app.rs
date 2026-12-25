//! ZClip v2 命令行客户端核心应用逻辑模块（[`CliApp`]）。
//!
//! 设计原则：
//! - 零全局状态污染：所有配置（`data_dir`、可选中转配置、默认设备名）通过 [`CliConfig`] 显式注入；
//! - 与桌面端共享同一应用层端到端加密数据目录（`identity.key`、`zclip.sqlite`、`blobs/`）；
//! - 严格脱敏：错误、调试输出与结构化日志严禁泄露私钥、中转密码或未请求的剪贴板正文；
//! - 流式低内存：文件收发统一复用 [`EncryptedFileVault`] 256 KiB 流式分块加密与还原，不整文件加载入内存。

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;
use tracing::{debug, warn};
use zclip_core::{CoreError, PeerDispatchError, SyncEngine, SystemClock, Transport};
use zclip_crypto::identity::DeviceKeyMaterial;
use zclip_crypto::CryptoError;
use zclip_net::{
    HybridTransport, LanDiscovery, LanHandlers, LanInviteCode, LanNode, LanTransport, NetError,
    RelayClient, RelayClientConfig, RelayInboundHandlers, RelayTransport,
    DEFAULT_PAIRING_INVITE_TTL_MS, DEFAULT_RELAY_TIMEOUT_MS,
};
use zclip_protocol::delivery::{
    format_file_manifest_label, format_human_bytes, ClipboardPayload, ContentKind,
};
use zclip_protocol::types::{DeviceId, EventId, MembershipId, PlatformKind, MAX_DIRECT_FILE_BYTES};
use zclip_storage::{
    EncryptedFileVault, HistoryEntry, HistoryQuery, HistorySummary, SqliteStore, Store, StoreError,
};

/// 环境变量名：覆盖默认数据目录路径。
pub const DATA_DIR_ENV_KEY: &str = "ZCLIP_DATA_DIR";

/// 环境变量名：远程密文中转服务器基础地址。
pub const RELAY_URL_ENV_KEY: &str = "ZCLIP_RELAY_URL";

/// 环境变量名：远程密文中转实例连接密码（严禁写入日志或错误文本）。
pub const RELAY_PASSWORD_ENV_KEY: &str = "ZCLIP_RELAY_PASSWORD";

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

/// 远程密文中转连接配置（`Debug` 严格隐藏实例密码）。
#[derive(Clone, PartialEq, Eq)]
pub struct RelayConfig {
    /// 远程中转服务端基础地址（如 `https://relay.example.com`）。
    pub url: String,
    /// 自建实例连接密码（仅用于实例鉴权，严禁输出到日志）。
    pub password: String,
}

impl fmt::Debug for RelayConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayConfig")
            .field("url", &self.url)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

/// CLI 应用初始化配置（全部显式注入，避免全局状态污染）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliConfig {
    /// 与桌面端共享的数据目录（含 `identity.key`、`zclip.sqlite`、`blobs/`）。
    pub data_dir: PathBuf,
    /// 可选的远程密文中转连接配置。
    pub relay: Option<RelayConfig>,
    /// 首次初始化单机创世组时使用的默认设备展示名（已有元数据则沿用既有名称）。
    pub device_name: Option<String>,
}

impl CliConfig {
    /// 使用指定数据目录构造无中转配置（适合单元测试与本地单机场景）。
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
}

/// 局域网配对邀请就绪信息（供 CLI 立即打印给用户复制或核对）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairInviteInfo {
    /// 完整 `zclip-lan://...` 一次性邀请码。
    pub invite_code: String,
    /// 6 位十进制核对码。
    pub short_code: String,
    /// 本机监听的候选地址列表。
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

/// 从环境变量 `ZCLIP_RELAY_URL` 与 `ZCLIP_RELAY_PASSWORD` 读取可选远程中转配置。
pub fn load_relay_from_env() -> Option<RelayConfig> {
    let url = std::env::var(RELAY_URL_ENV_KEY)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())?;
    let password = std::env::var(RELAY_PASSWORD_ENV_KEY)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())?;
    Some(RelayConfig { url, password })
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
    vault: EncryptedFileVault,
    relay: Option<RelayConfig>,
}

impl CliApp {
    /// 按给定配置打开或初始化共享加密数据目录（自动加载/生成 `identity.key`、`zclip.sqlite`、`blobs/`）。
    pub fn open(config: CliConfig) -> CliResult<Self> {
        ensure_private_dir(&config.data_dir)?;

        // 1. 加载或生成设备长期身份密钥（0600 私有文件，不访问系统钥匙串）。
        let identity_path = config.data_dir.join("identity.key");
        let keys = DeviceKeyMaterial::load_or_create(&identity_path)?;

        // 2. 打开应用层端到端加密 SQLite 存储并初始化共享同步核心引擎。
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

        // 3. 打开流式加密文件分块仓（与桌面端共享 blobs/ 目录）。
        let vault = EncryptedFileVault::open(config.data_dir.join("blobs"))?;

        Ok(Self {
            data_dir: config.data_dir,
            engine,
            vault,
            relay: config.relay,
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
        let outbound_tasks = self.engine.publish_local_payload(event_id, payload)?;

        // 存在活跃对端且配置了中转或显式请求即时派发时，尝试执行一轮快速投递（网络失败不回滚已落盘任务）。
        let dispatch_report = if outbound_tasks > 0 && (dispatch || self.relay.is_some()) {
            match self.try_quick_dispatch(dispatch).await {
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

    /// 流式分块加密一个或多个本地文件（256 KiB 分块、≤ 500 MiB 上限），加密入库并创建出站任务。
    pub async fn send_files(&self, paths: &[PathBuf], dispatch: bool) -> CliResult<SendFileReport> {
        if paths.is_empty() {
            return Err(CliError::InvalidArgument(
                "至少需要提供一个待发送的文件路径".to_string(),
            ));
        }
        // 预先检查暂停态，避免先加密落盘大量分块后又因暂停被引擎拒绝而遗留孤立文件块。
        if self.engine.is_paused()? {
            return Err(CliError::Core(CoreError::InvalidState(
                "同步处于暂停状态，禁止发送内容".to_string(),
            )));
        }

        let event_id = EventId::random();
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

        // 文件传输永久设置 realtime_eligible = false，绝不自动覆盖远端剪贴板。
        let payload = ClipboardPayload::files(sealed.manifest, sealed.thumbnail_png, false);
        let outbound_tasks = match self.engine.publish_local_payload(event_id, payload) {
            Ok(n) => n,
            Err(err) => {
                // 若入库失败，主动回收本次尚未被引用的分块，防止磁盘残留。
                if let Ok(keep) = self.engine.list_referenced_file_digests() {
                    let _ = self.vault.gc_unreferenced(&keep);
                }
                return Err(err.into());
            }
        };

        let dispatch_report = if outbound_tasks > 0 && (dispatch || self.relay.is_some()) {
            match self.try_quick_dispatch(dispatch).await {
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

    /// 按完整 32 位十六进制 ID 或唯一前缀取用历史条目（文本返回正文，图片/文件导出到 `out_dir`）。
    pub fn get_item(&self, id_or_prefix: &str, out_dir: &Path) -> CliResult<GetItemOutcome> {
        let event_id = self.resolve_event_id(id_or_prefix)?;
        let entry = self
            .engine
            .get_history_entry(&event_id)?
            .ok_or_else(|| CliError::NotFound(format!("事件 {} 不存在", event_id.to_hex())))?;
        self.materialize_history_entry(entry, out_dir)
    }

    /// 设置或取消单条历史记录的收藏置顶状态（支持完整 ID 或唯一前缀）。
    pub fn set_pinned(&self, id_or_prefix: &str, pinned: bool) -> CliResult<EventId> {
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

    /// 删除单条本地历史记录（支持完整 ID 或唯一前缀）。
    pub fn delete_item(&self, id_or_prefix: &str) -> CliResult<EventId> {
        let event_id = self.resolve_event_id(id_or_prefix)?;
        let deleted = self.engine.delete_history(&event_id)?;
        if !deleted {
            return Err(CliError::NotFound(format!(
                "事件 {} 不存在",
                event_id.to_hex()
            )));
        }
        Ok(event_id)
    }

    /// 清空本地历史（默认保留收藏项，`clear_all == true` 时连同收藏一并清空）。
    pub fn clear_history(&self, clear_all: bool) -> CliResult<ClearReport> {
        let keep_pinned = !clear_all;
        let cleared_count = self.engine.clear_history_with_options(keep_pinned)?;
        Ok(ClearReport {
            cleared_count,
            kept_pinned: keep_pinned,
        })
    }

    /// 清理超限或过期未收藏历史，并自动执行密文仓孤立分块垃圾回收。
    pub fn prune_history(
        &self,
        max_items: Option<usize>,
        max_days: Option<u64>,
    ) -> CliResult<PruneReport> {
        let max_age_ms = max_days.map(|days| days.saturating_mul(24 * 60 * 60 * 1000));
        let pruned_ids = self.engine.prune_history(max_items, max_age_ms)?;
        let keep_digests = self.engine.list_referenced_file_digests()?;
        let reclaimed_chunks = self.vault.gc_unreferenced(&keep_digests)?;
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

    /// 审批通过处于隔离态的待确认成员（支持完整入组标识或唯一前缀）。
    pub fn approve_member(
        &self,
        membership_id_or_prefix: &str,
    ) -> CliResult<MembershipActionReport> {
        let state = self.engine.active_group_state()?;
        let candidates: Vec<MembershipId> = state.quarantined_adds.keys().copied().collect();
        let target = resolve_membership_id(membership_id_or_prefix, &candidates)?;
        let (_record, outcome) = self.engine.approve_quarantined_member(target)?;
        let after = self.engine.active_group_state()?;
        Ok(MembershipActionReport {
            target_membership_id: target.to_hex(),
            revoked_outbox_tasks: outcome.revoked_outbox_tasks,
            active_member_count: after.active_members.len(),
            quarantined_member_count: after.quarantined_adds.len(),
        })
    }

    /// 从当前同步组移除指定成员并立即终止其活跃出站任务（支持完整入组标识或唯一前缀）。
    pub fn remove_member(
        &self,
        membership_id_or_prefix: &str,
    ) -> CliResult<MembershipActionReport> {
        let state = self.engine.active_group_state()?;
        let mut candidates: BTreeSet<MembershipId> = BTreeSet::new();
        candidates.extend(state.active_members.keys().copied());
        candidates.extend(state.quarantined_adds.keys().copied());
        let candidate_vec: Vec<MembershipId> = candidates.into_iter().collect();
        let target = resolve_membership_id(membership_id_or_prefix, &candidate_vec)?;
        let (_record, outcome) = self.engine.remove_member(target)?;
        let after = self.engine.active_group_state()?;
        Ok(MembershipActionReport {
            target_membership_id: target.to_hex(),
            revoked_outbox_tasks: outcome.revoked_outbox_tasks,
            active_member_count: after.active_members.len(),
            quarantined_member_count: after.quarantined_adds.len(),
        })
    }

    /// 主动退出当前同步组并重置为全新单机创世组（100% 保留本地历史记录）。
    pub fn exit_group(&self) -> CliResult<ExitGroupReport> {
        let old_group_short_id = format_short_hex(&self.engine.current_group_id()?.to_hex());
        let (_record, outcome) = self.engine.exit_group()?;
        Ok(ExitGroupReport {
            old_group_short_id,
            new_group_short_id: format_short_hex(&outcome.current_group_id.to_hex()),
            new_self_membership_id: outcome.self_membership_id.to_hex(),
            revoked_outbox_tasks: outcome.revoked_outbox_tasks,
        })
    }

    /// 暂停或恢复同步，返回更新后的暂停态。
    pub fn set_paused(&self, paused: bool) -> CliResult<bool> {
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
        let handlers = build_lan_handlers(Arc::clone(&self.engine));

        let lan_node =
            Arc::new(LanNode::bind(bind_addr, keys, meta.self_membership_id, handlers).await?);
        sync_authorized_peers_to_lan(&self.engine, &lan_node);

        let (done_tx, done_rx) = oneshot::channel::<PairInviteCompleted>();
        let done_tx_slot = Arc::new(Mutex::new(Some(done_tx)));
        let engine_cb = Arc::clone(&self.engine);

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

    /// 解析 `zclip-lan://...` 邀请码并经局域网 TLS 1.3 双签配对切入目标同步组。
    pub async fn pair_join(
        &self,
        raw_invite_code: &str,
        bind_addr: SocketAddr,
    ) -> CliResult<PairJoinCompleted> {
        let invite = LanInviteCode::decode_string(raw_invite_code)?;
        let keys = self.load_identity_keys()?;
        let meta = self.engine.current_meta()?;
        let handlers = build_lan_handlers(Arc::clone(&self.engine));

        let lan_node =
            Arc::new(LanNode::bind(bind_addr, keys, meta.self_membership_id, handlers).await?);

        let completed_res = lan_node
            .pair_with_lan_invite(&invite, &meta.display_name)
            .await;
        lan_node.shutdown().await;
        let completed = completed_res?;

        let joined = self
            .engine
            .join_group_with_records(&completed.group_records, completed.assigned_membership_id)?;
        let after_state = self.engine.active_group_state()?;

        Ok(PairJoinCompleted {
            group_short_id: format_short_hex(&joined.current_group_id.to_hex()),
            assigned_membership_id: joined.self_membership_id.to_hex(),
            inviter_membership_id: completed.inviter_membership_id.to_hex(),
            active_member_count: after_state.active_members.len(),
            revoked_old_group_tasks: joined.revoked_old_group_tasks,
        })
    }

    /// 执行一次局域网 + 可选远程中转的出站刷新与离线补收，完成后优雅释放全部连接。
    pub async fn sync_once(&self) -> CliResult<SyncReport> {
        let session = self.start_sync_session(true).await?;
        // 若存在局域网对端且 mDNS 已启动，短暂等待发现广播回传以提升单次同步命中率。
        if session.has_peers && session.discovery.is_some() {
            tokio::time::sleep(Duration::from_millis(400)).await;
        }
        let report = session.run_cycle().await?;
        session.shutdown().await;
        Ok(report)
    }

    /// 启动无头持续同步守护，直到收到外部关闭信号（例如 `Ctrl+C`）后优雅退出。
    pub async fn sync_watch<S>(
        &self,
        interval_secs: u64,
        shutdown_signal: S,
    ) -> CliResult<SyncReport>
    where
        S: Future<Output = ()>,
    {
        let interval = Duration::from_secs(interval_secs.max(1));
        let session = self.start_sync_session(true).await?;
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

        tokio::pin!(shutdown_signal);
        loop {
            tokio::select! {
                biased;
                _ = &mut shutdown_signal => {
                    debug!("无头同步守护收到退出信号，开始优雅停止");
                    break;
                }
                _ = ticker.tick() => {
                    match session.run_cycle().await {
                        Ok(round) => total.accumulate(&round),
                        Err(err) => warn!(error = %err, "定时同步轮次出现错误，将在下周期重试"),
                    }
                }
            }
        }

        session.shutdown().await;
        Ok(total)
    }

    /// 在 `send-text` / `send-file` 后执行一次轻量即时派发（有中转或显式请求局域网派发时调用）。
    async fn try_quick_dispatch(&self, enable_mdns: bool) -> CliResult<SyncReport> {
        let session = self.start_sync_session(enable_mdns).await?;
        if enable_mdns && session.has_peers && session.discovery.is_some() {
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        let report = session.flush_only().await?;
        session.shutdown().await;
        Ok(report)
    }

    /// 启动局域网 TLS 1.3 + mDNS + 可选中转的同步会话上下文。
    async fn start_sync_session(&self, enable_mdns: bool) -> CliResult<SyncSession> {
        let keys = self.load_identity_keys()?;
        let meta = self.engine.current_meta()?;
        let state = self.engine.active_group_state()?;
        let has_peers = !state.peer_members(&meta.self_membership_id).is_empty();
        let handle = tokio::runtime::Handle::current();

        // 1. 启动局域网 TLS 1.3 节点并同步当前有效成员白名单。
        let lan_handlers = build_lan_handlers(Arc::clone(&self.engine));
        let lan_node = Arc::new(
            LanNode::bind(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                Arc::clone(&keys),
                meta.self_membership_id,
                lan_handlers,
            )
            .await?,
        );
        sync_authorized_peers_to_lan(&self.engine, &lan_node);

        // 2. 按需启动 mDNS 广播与发现（无头容器或受限环境失败时优雅降级，不中断中转同步）。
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

        // 3. 若配置了远程中转，构建 RelayClient + RelayTransport 并尝试连接在线 WebSocket。
        let relay_transport = if let Some(relay_cfg) = self.relay.as_ref() {
            match RelayClient::new(
                RelayClientConfig {
                    base_url: relay_cfg.url.clone(),
                    instance_password: relay_cfg.password.clone(),
                    request_timeout_ms: DEFAULT_RELAY_TIMEOUT_MS,
                },
                Arc::clone(&keys),
            ) {
                Ok(client) => {
                    let client = Arc::new(client);
                    let transport = Arc::new(RelayTransport::new(client, handle.clone()));
                    let handlers = build_relay_handlers(Arc::clone(&self.engine));
                    if let Err(err) = transport
                        .connect_ws(meta.current_group_id, meta.self_membership_id, handlers)
                        .await
                    {
                        warn!(error = %err, "连接远程中转 WebSocket 失败，出站将回退离线暂存");
                    }
                    Some(transport)
                }
                Err(err) => {
                    warn!(error = %err, "初始化远程中转客户端失败，仅使用局域网通道");
                    None
                }
            }
        } else {
            None
        };

        let relay_dyn = relay_transport
            .as_ref()
            .map(|r| Arc::clone(r) as Arc<dyn Transport>);
        let hybrid = Arc::new(HybridTransport::new(Some(lan_transport), None, relay_dyn));

        Ok(SyncSession {
            engine: Arc::clone(&self.engine),
            lan_node,
            discovery,
            relay_transport,
            hybrid,
            has_peers,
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

/// 活跃同步网络会话句柄（封装局域网节点、mDNS、中转与自动择路器，确保退出零泄漏）。
struct SyncSession {
    engine: Arc<SyncEngine<SqliteStore, SystemClock>>,
    lan_node: Arc<LanNode>,
    discovery: Option<LanDiscovery>,
    relay_transport: Option<Arc<RelayTransport>>,
    hybrid: Arc<HybridTransport>,
    has_peers: bool,
}

impl SyncSession {
    /// 执行一轮完整同步：更新授权与 mDNS 地址、远程离线补收、刷新出站队列。
    async fn run_cycle(&self) -> CliResult<SyncReport> {
        sync_authorized_peers_to_lan(&self.engine, &self.lan_node);
        if let Some(disc) = self.discovery.as_ref() {
            refresh_peer_addresses_from_mdns(&self.engine, &self.lan_node, disc);
        }

        let mut report = SyncReport::default();

        // 1. 若配置了远程中转，先分页拉取离线补收事件并提交目标签名回执。
        if let Some(relay) = self.relay_transport.as_ref() {
            let self_mid = self.engine.self_membership_id()?;
            let mut after_seq = 0u64;
            for _ in 0..MAX_BACKFILL_PAGES {
                match relay
                    .client()
                    .fetch_backfill(self_mid, after_seq, BACKFILL_PAGE_LIMIT)
                    .await
                {
                    Ok((envelopes, has_more)) => {
                        if envelopes.is_empty() {
                            break;
                        }
                        for (seq, env) in envelopes {
                            after_seq = after_seq.max(seq);
                            match self.engine.receive_envelope(&env, true) {
                                Ok(decision) => {
                                    let _ = relay.client().submit_receipt(&decision.receipt).await;
                                    if !decision.is_duplicate {
                                        report.backfilled = report.backfilled.saturating_add(1);
                                    }
                                }
                                Err(err) => {
                                    warn!(error = %err, "拒绝非法或未授权的离线补收事件");
                                }
                            }
                        }
                        if !has_more {
                            break;
                        }
                    }
                    Err(err) => {
                        warn!(error = %err, "拉取远程离线补收失败，将在下轮重试");
                        break;
                    }
                }
            }
        }

        // 2. 在阻塞线程池执行出站队列刷新，避免阻塞 Tokio 异步驱动器。
        let flush_part = self.flush_only().await?;
        report.accumulate(&flush_part);
        Ok(report)
    }

    /// 仅刷新当前出站队列（供 `send-text` / `send-file` 快速即时派发复用）。
    async fn flush_only(&self) -> CliResult<SyncReport> {
        sync_authorized_peers_to_lan(&self.engine, &self.lan_node);
        if let Some(disc) = self.discovery.as_ref() {
            refresh_peer_addresses_from_mdns(&self.engine, &self.lan_node, disc);
        }
        let engine = Arc::clone(&self.engine);
        let hybrid = Arc::clone(&self.hybrid);
        let flush = tokio::task::spawn_blocking(move || {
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

    /// 按顺序优雅断开中转 WS、关闭 mDNS 与停机局域网 TLS 节点。
    async fn shutdown(self) {
        if let Some(relay) = self.relay_transport {
            relay.disconnect_ws();
        }
        if let Some(disc) = self.discovery {
            disc.shutdown();
        }
        self.lan_node.shutdown().await;
    }
}

/// 构造局域网入站处理器（CLI 模式下仅安全验证落盘并返回目标签名回执，不操作图形剪贴板）。
fn build_lan_handlers(engine: Arc<SyncEngine<SqliteStore, SystemClock>>) -> LanHandlers {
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
            eng_mem.merge_membership_records(records).is_ok()
        },
    );

    LanHandlers {
        on_envelope,
        on_membership: Some(on_membership),
        on_cancel: None,
        on_file_chunk_request: None,
    }
}

/// 构造远程中转 WS 入站处理器。
fn build_relay_handlers(engine: Arc<SyncEngine<SqliteStore, SystemClock>>) -> RelayInboundHandlers {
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
            eng_mem.merge_membership_records(records).is_ok()
        },
    );

    RelayInboundHandlers {
        on_envelope,
        on_membership: Some(on_membership),
        on_cancel: None,
        on_p2p_signal: None,
    }
}

/// 将引擎当前有效成员列表同步至局域网白名单节点。
fn sync_authorized_peers_to_lan(engine: &SyncEngine<SqliteStore, SystemClock>, lan_node: &LanNode) {
    let Ok(self_mid) = engine.self_membership_id() else {
        return;
    };
    let Ok(state) = engine.active_group_state() else {
        return;
    };
    lan_node.set_self_membership_id(self_mid);
    for peer in state.peer_members(&self_mid) {
        lan_node.upsert_authorized_peer(peer.clone(), None);
    }
    for removed in &state.removed_memberships {
        lan_node.remove_authorized_peer(removed);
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
