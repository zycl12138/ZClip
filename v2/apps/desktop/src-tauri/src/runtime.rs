//! 桌面端核心运行时模块（[`DesktopRuntime`]）。
//!
//! 职责边界：
//! - 统一管理数据目录（默认 `dirs::data_local_dir()/ZClip/v2`，支持 `ZCLIP_DATA_DIR` 覆盖）；
//! - 自动完成本机身份加载（不弹系统钥匙串）、加密 SQLite 初始化、共享同步引擎启动与有界串行复制队列初始化；
//! - 预留干净的外部剪贴板与网络注入回调钩子（[`ExternalHooks`]），便于后续主窗口零侵入接入
//!   `zclip-clipboard` 与 `zclip-net`；
//! - 为 Tauri IPC 命令层提供清晰、脱敏、可单元测试的业务接口。

use std::borrow::Cow;
use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::{info, warn};
use zclip_clipboard::{has_auto_paste_permission, strip_for_plain_text_paste};
use zclip_core::{
    CaptureOutcome, CopyFailure, CopyOutcome, CopyQueueError, CopyRequest, CoreError,
    InboundDecision, LocalCaptureInput, LocalCaptureOptions, PasteStack, SerialCopyQueue,
    SmartCaptureOutcome, SyncEngine, SystemClock, DEFAULT_COPY_QUEUE_CAPACITY,
};
use zclip_crypto::identity::DeviceKeyMaterial;
use zclip_crypto::CryptoError;
use zclip_protocol::delivery::{
    ClipboardPayload, ContentKind, EncryptedEnvelope, FileTransferManifest,
};
use zclip_protocol::membership::MembershipRecord;
use zclip_protocol::relay::ENROLLMENT_TOKEN_PREFIX;
use zclip_protocol::types::{
    Digest32, EventId, GroupId, MembershipId, PlatformKind, MAX_DIRECT_FILE_BYTES,
};
use zclip_storage::{
    ClipboardCheckpoint, EncryptedFileVault, HistoryCursor, HistoryQuery, HistorySummary,
    SqliteStore, Store, StoreError, DEFAULT_GC_GRACE_SECS,
};

use crate::settings::{
    DesktopSettings, DesktopSettingsView, SettingsError, SettingsStore, UpdateSettingsRequest,
};
use crate::sleep::{QuickHideAction, QuickHideReason, WindowLifecycleState, WindowStateSummary};

/// 环境变量名：用于测试或高级用户覆盖桌面端数据目录。
pub const DATA_DIR_ENV_KEY: &str = "ZCLIP_DATA_DIR";

/// 手动添加演示/测试剪贴板事件使用的虚拟启动代次标识。
const MANUAL_DEMO_BOOT_ID: &str = "desktop-manual-demo";

/// 存储层终态 `outbox` / `event_blobs` / 过期 `replay_guard` 垃圾回收宽限保留期（24 小时）。
const STORAGE_GC_RETENTION_MS: u64 = 24 * 60 * 60 * 1000;

/// 写入系统文件剪贴板后的自写路径防回环有效期（5 秒）。
const SELF_WRITE_FILES_TTL: Duration = Duration::from_secs(5);

/// 自写文件路径防回环有界环形队列容量。
const MAX_SELF_WRITE_FILES_ENTRIES: usize = 16;

/// 外部系统剪贴板写入回调签名（预留给 `zclip-clipboard` 注入）。
pub type ClipboardWriterHook =
    Arc<dyn Fn(&CopyRequest, &ClipboardPayload) -> Result<(), String> + Send + Sync>;

/// 外部剪贴板监听器暂停/恢复通知钩子（预留给 `zclip-clipboard` 注入）。
pub type CaptureStateHook = Arc<dyn Fn(bool) + Send + Sync>;

/// 外部网络通道状态查询钩子（预留给 `zclip-net` 注入）。
pub type NetworkStatusHook = Arc<dyn Fn() -> SyncChannelStatus + Send + Sync>;

/// 外部成员记录广播钩子（接收旧/当前组 ID、变更前抓取的精确目标名单与签名成员记录）。
pub type MembershipBroadcastHook =
    Arc<dyn Fn(GroupId, Vec<MembershipId>, Vec<MembershipRecord>) + Send + Sync>;

/// 外部中转服务器配置变更钩子（预留给 `zclip-net` 热更新中转连接，不传明文日志）。
pub type RelayConfigHook = Arc<dyn Fn(Option<&str>, bool) + Send + Sync>;

/// 外部文件列表写入系统剪贴板回调签名。
pub type ClipboardFilesWriterHook = Arc<dyn Fn(&[PathBuf]) -> Result<(), String> + Send + Sync>;

/// 外部排除应用黑名单热更新通知钩子。
pub type ExcludedAppsHook = Arc<dyn Fn(Vec<String>) + Send + Sync>;

/// 查询各对端成员当前活跃路由标签的钩子（返回 `"lan"` / `"p2p"` / `"relay"` / `"offline"`）。
pub type MemberRoutesHook = Arc<dyn Fn() -> BTreeMap<MembershipId, String> + Send + Sync>;

/// P2P 与 STUN 配置变更通知钩子。
pub type P2pConfigHook = Arc<dyn Fn(bool, Vec<String>) + Send + Sync>;

/// 外部平台能力注入钩子集合（默认全部安全空实现，便于单机启动与单元测试）。
#[derive(Clone, Default)]
pub struct ExternalHooks {
    /// 写入系统剪贴板回调（未注入时以安全空操作返回成功，方便单机验证串行队列）。
    pub clipboard_writer: Option<ClipboardWriterHook>,
    /// 将本地验证通过的文件路径写入系统文件剪贴板回调。
    pub clipboard_files_writer: Option<ClipboardFilesWriterHook>,
    /// 同步暂停态变更时通知原生剪贴板监听器。
    pub on_capture_paused_changed: Option<CaptureStateHook>,
    /// 排除应用黑名单更新时热通知剪贴板监听器。
    pub on_excluded_apps_changed: Option<ExcludedAppsHook>,
    /// 查询当前实际网络传输通道状态。
    pub query_channel_status: Option<NetworkStatusHook>,
    /// 查询各对端成员当前实际路由状态。
    pub query_member_routes: Option<MemberRoutesHook>,
    /// 成员变更记录广播回调。
    pub on_membership_broadcast: Option<MembershipBroadcastHook>,
    /// 远程中转地址/密码配置更新通知。
    pub on_relay_config_changed: Option<RelayConfigHook>,
    /// P2P 开关与 STUN 配置更新通知。
    pub on_p2p_config_changed: Option<P2pConfigHook>,
}

/// 当前同步通道展示状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncChannelStatus {
    /// 单机模式（未配对其他设备或无可用网络）。
    LocalOnly,
    /// 局域网直连可用。
    LanDirect,
    /// 跨网 QUIC P2P UDP 打洞直连可用。
    P2pDirect,
    /// 通过远程自建密文中转通道传输。
    Relay,
}

/// 桌面运行时统一错误类型（严禁包含剪贴板正文或密钥明文）。
#[derive(Debug, Error)]
pub enum RuntimeError {
    /// 数据目录创建或权限配置失败。
    #[error("数据目录初始化失败: {0}")]
    Io(String),

    /// 本机密钥加载或密码运算失败。
    #[error("设备身份密钥错误: {0}")]
    Crypto(#[from] CryptoError),

    /// 加密存储读写失败。
    #[error("本地存储错误: {0}")]
    Storage(#[from] StoreError),

    /// 核心同步引擎执行失败。
    #[error("同步引擎错误: {0}")]
    Core(#[from] CoreError),

    /// 桌面偏好配置读写或校验失败。
    #[error("桌面设置错误: {0}")]
    Settings(#[from] SettingsError),

    /// 串行复制队列入队或执行失败。
    #[error("复制队列错误: {0}")]
    CopyQueue(#[from] CopyQueueError),

    /// 请求参数格式非法。
    #[error("参数错误: {0}")]
    InvalidArgument(String),

    /// 内部并发锁异常。
    #[error("运行时内部状态锁异常")]
    LockPoisoned,
}

/// 桌面运行时统一结果类型。
pub type RuntimeResult<T> = Result<T, RuntimeError>;

/// 前端历史分页查询请求。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryQueryRequest {
    /// 内容类型过滤（`text` / `link` / `image_png` / `file`），为空表示全部。
    pub kind: Option<ContentKind>,
    /// 不区分大小写关键字过滤。
    pub keyword: Option<String>,
    /// 是否仅显示已收藏/置顶条目。
    #[serde(default)]
    pub pinned_only: bool,
    /// 上页返回的续扫游标。
    pub cursor: Option<HistoryCursorDto>,
    /// 每页最大条数（默认 30，上限 100）。
    pub limit: Option<usize>,
}

/// 面向前端的历史游标 DTO。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryCursorDto {
    /// 上页最后一条记录的创建时间戳（Unix 毫秒）。
    pub created_at_ms: u64,
    /// 上页最后一条记录的事件十六进制标识。
    pub event_id: String,
}

/// 面向前端的历史轻量摘要条目 DTO。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HistorySummaryDto {
    /// 事件十六进制标识。
    pub event_id: String,
    /// 创建时间戳（Unix 毫秒）。
    pub created_at_ms: u64,
    /// 内容类型。
    pub kind: ContentKind,
    /// 截断后的展示摘要。
    pub preview_summary: String,
    /// 来源设备脱敏短码。
    pub source_device_short_id: String,
    /// 是否为本机采集。
    pub is_local: bool,
    /// 是否为启动采集。
    pub is_startup: bool,
    /// 是否为离线补收。
    pub is_backfill: bool,
    /// 是否已收藏置顶。
    pub pinned: bool,
    /// 用户自定义加密短备注/别名（最长 120 字符，可选）。
    pub note: Option<String>,
    /// 阅后即焚自动销毁时间戳（Unix 毫秒，常规记录为 `None`）。
    pub ephemeral_expires_at_ms: Option<u64>,
    /// 图片宽度（可选）。
    pub image_width: Option<u32>,
    /// 图片高度（可选）。
    pub image_height: Option<u32>,
    /// 文件条目数（非文件类型为 0）。
    pub file_count: usize,
    /// 文件总大小（字节，非文件类型为 0）。
    pub total_file_bytes: u64,
    /// 首个文件名（非文件类型为 `None`）。
    pub primary_file_name: Option<String>,
    /// 文件分块是否全部就绪在本地密文仓（非文件类型恒为 `true`）。
    pub files_ready_locally: bool,
}

/// 面向前端的单个共享文件详情 DTO。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileItemDetailDto {
    /// 净化后的安全展示文件名。
    pub relative_name: String,
    /// 推断的 MIME 类型。
    pub mime_type: String,
    /// 文件大小（字节）。
    pub size_bytes: u64,
    /// 分块总数。
    pub chunk_count: usize,
}

/// 面向前端的历史分页返回 DTO。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryPageDto {
    /// 本页摘要列表。
    pub items: Vec<HistorySummaryDto>,
    /// 若仍有下一页则返回游标。
    pub next_cursor: Option<HistoryCursorDto>,
}

/// 面向前端的单条完整历史详情 DTO（图片仅按需在此转为 `data:image/png;base64,...`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryDetailDto {
    /// 事件十六进制标识。
    pub event_id: String,
    /// 创建时间戳（Unix 毫秒）。
    pub created_at_ms: u64,
    /// 内容类型。
    pub kind: ContentKind,
    /// 完整文本或链接内容（图片时为尺寸说明，文件时为汇总标签）。
    pub text: Option<String>,
    /// PNG 图片或照片缩略图按需编码后的 data URL，仅用于单条预览，绝不常驻列表缓存。
    pub image_data_url: Option<String>,
    /// 图片宽度。
    pub image_width: Option<u32>,
    /// 图片高度。
    pub image_height: Option<u32>,
    /// 来源设备脱敏短码。
    pub source_device_short_id: String,
    /// 是否为本机采集。
    pub is_local: bool,
    /// 是否为启动采集。
    pub is_startup: bool,
    /// 是否为离线补收。
    pub is_backfill: bool,
    /// 是否已收藏置顶。
    pub pinned: bool,
    /// 用户自定义加密短备注/别名（最长 120 字符，可选）。
    pub note: Option<String>,
    /// 阅后即焚自动销毁时间戳（Unix 毫秒，常规记录为 `None`）。
    pub ephemeral_expires_at_ms: Option<u64>,
    /// 共享文件条目列表（非文件类型为空数组）。
    pub files: Vec<FileItemDetailDto>,
    /// 文件总大小（字节）。
    pub total_file_bytes: u64,
    /// 文件全部分块是否已在本地密文仓就绪。
    pub files_ready_locally: bool,
}

/// 单次串行复制执行结果 DTO。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CopyItemResultDto {
    /// 队列请求单调编号。
    pub request_id: u64,
    /// 对应的事件十六进制标识。
    pub event_id: String,
    /// 发起请求时的窗口展示代次。
    pub window_generation: u64,
    /// 是否成功写入系统剪贴板。
    pub ok: bool,
    /// 失败时的脱敏可读提示。
    pub error: Option<String>,
}

/// 单次复制并可选一键直贴的执行结果 DTO。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CopyAndPasteResultDto {
    /// 队列请求单调编号。
    pub request_id: u64,
    /// 对应的事件十六进制标识。
    pub event_id: String,
    /// 发起请求时的窗口展示代次。
    pub window_generation: u64,
    /// 是否成功写入系统剪贴板。
    pub ok: bool,
    /// 是否已向原前台应用发送系统粘贴快捷键。
    pub pasted: bool,
    /// 是否因缺少系统辅助功能权限而降级为仅复制到剪贴板。
    pub permission_required: bool,
    /// 失败时的脱敏可读提示。
    pub error: Option<String>,
}

/// 离线图片文字与二维码/条码识别结果 DTO（严禁写入日志）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ImageOcrResultDto {
    /// 识别到的纯文本内容（无文字时为空串）。
    pub text: String,
    /// 识别到的二维码或条码载荷列表。
    pub qr_codes: Vec<String>,
    /// 实际使用的系统原生引擎标识。
    pub engine: String,
}

/// 顺序粘贴队列中的轻量条目 DTO。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PasteStackEntryDto {
    /// 对应的历史事件十六进制标识。
    pub event_id: String,
    /// 截断后的展示预览摘要。
    pub preview: String,
}

/// 顺序粘贴队列状态快照 DTO。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PasteStackSnapshotDto {
    /// 顺序粘贴队列是否处于开启态。
    pub enabled: bool,
    /// 按 FIFO 顺序排列的待粘贴条目列表。
    pub items: Vec<PasteStackEntryDto>,
}

/// 顺序粘贴队列弹出并复制的执行结果 DTO。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PasteStackPopResultDto {
    /// 本次弹出的队首条目（队列为空或未开启时为 `None`）。
    pub entry: Option<PasteStackEntryDto>,
    /// 弹出后队列中剩余的待粘贴条数。
    pub remaining: usize,
    /// 若成功弹出条目，附带对应的复制/直贴执行结果。
    pub copy_result: Option<CopyAndPasteResultDto>,
}

/// 同步组成员展示项 DTO。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupMemberDto {
    /// 精确入组标识十六进制串。
    pub membership_id: String,
    /// 脱敏设备短码。
    pub device_short_id: String,
    /// 设备展示名称。
    pub display_name: String,
    /// 是否为本机自身。
    pub is_self: bool,
    /// 当前活跃传输通道标签（`self` / `lan` / `p2p` / `relay` / `offline`）。
    pub active_route: String,
}

/// 待存续成员补充认可的并发冲突隔离成员 DTO。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuarantinedMemberDto {
    /// 被隔离成员的入组标识。
    pub membership_id: String,
    /// 脱敏设备短码。
    pub device_short_id: String,
    /// 展示名称。
    pub display_name: String,
    /// 原邀请方入组短码。
    pub inviter_short_id: String,
}

/// 面向前端的设备组与中转配置总览 DTO。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceGroupInfoDto {
    /// 本机展示名称。
    pub device_name: String,
    /// 本机脱敏设备短码。
    pub device_short_id: String,
    /// 本机当前入组标识。
    pub self_membership_id: String,
    /// 当前同步组脱敏短码。
    pub group_short_id: String,
    /// 当前同步通道状态徽章。
    pub channel_status: SyncChannelStatus,
    /// 当前同步组内全部有效平等成员（含本机）。
    pub members: Vec<GroupMemberDto>,
    /// 并发冲突中待存续成员补充认可的隔离成员数量。
    pub quarantined_count: usize,
    /// 并发冲突中待审批的隔离成员明细列表。
    pub quarantined_members: Vec<QuarantinedMemberDto>,
    /// 远程中转服务器地址（若已配置）。
    pub relay_server_url: Option<String>,
    /// 是否已配置远程中转连接密码。
    pub has_relay_password: bool,
}

/// 本地加密存储与文件缓存占用统计 DTO。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CacheUsageDto {
    /// 加密 SQLite 主库及 WAL 文件占用（字节）。
    pub sqlite_bytes: u64,
    /// 加密文件分块仓占用（字节）。
    pub vault_bytes: u64,
    /// 总磁盘占用（字节）。
    pub total_bytes: u64,
    /// 当前历史记录条数。
    pub history_count: usize,
}

/// 手动或自动清理历史与孤立加密分块的结果 DTO。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PruneResultDto {
    /// 清理的历史条数（收藏项受保护）。
    pub removed_history: usize,
    /// 回收的孤立加密分块文件数。
    pub removed_chunks: usize,
    /// 清理后文件密文仓占用（字节）。
    pub vault_bytes_after: u64,
}

/// 面向前端的运行态总览 DTO。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeSummaryDto {
    /// 本机展示名称。
    pub device_name: String,
    /// 本机脱敏设备短码。
    pub device_short_id: String,
    /// 当前同步是否处于暂停态。
    pub paused: bool,
    /// 定时隐身到期时间戳（Unix 毫秒，非定时暂停时为 `None`）。
    pub pause_until_ms: Option<u64>,
    /// 顺序粘贴队列是否处于开启态。
    pub paste_stack_enabled: bool,
    /// 顺序粘贴队列当前待粘贴条数。
    pub paste_stack_count: usize,
    /// 当前是否具备系统级一键直贴权限（静默无弹窗读取）。
    pub auto_paste_permission_granted: bool,
    /// 当前本地历史总条数。
    pub history_count: usize,
    /// 当前已配对对端设备数（不含本机自身）。
    pub paired_device_count: usize,
    /// 当前同步通道状态。
    pub channel_status: SyncChannelStatus,
    /// 当前主窗与快捷浮窗生命周期状态摘要。
    pub window_state: WindowStateSummary,
}

/// 手动添加测试/演示剪贴板事件请求。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DemoClipboardRequest {
    /// 内容类型（未指定时自动根据 `http://`/`https://` 识别链接或文本）。
    pub kind: Option<ContentKind>,
    /// 文本或链接内容（图片模式下可选忽略，自动生成轻量演示 PNG）。
    pub text: Option<String>,
}

/// 解析桌面端数据目录：优先使用 `ZCLIP_DATA_DIR`，默认 `dirs::data_local_dir()/ZClip/v2`。
pub fn resolve_data_dir() -> PathBuf {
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

/// 返回当前桌面操作系统对应的协议平台枚举。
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

/// 自写文件路径防回环有界环形队列共享类型别名。
type SelfWrittenFilesTracker = Arc<Mutex<VecDeque<(Vec<PathBuf>, Instant)>>>;

/// 串行复制队列的纯文本清洗标记队列类型别名（仅存 `(EventId, window_generation, plain_text)` 轻量元数据）。
type PlainTextCopyFlagsQueue = Arc<Mutex<VecDeque<(EventId, u64, bool)>>>;

/// 阅后即焚条目轻量内存跟踪记录（仅保存到期时间戳与脱敏文本哈希，绝不驻留验证码明文）。
#[derive(Debug, Clone, Copy)]
struct EphemeralTrackerEntry {
    expires_at_ms: u64,
    trimmed_text_sha256: Option<Digest32>,
}

/// 重复折叠置顶默认时间窗口（24 小时）。
const DEFAULT_DEDUP_WINDOW_MS: u64 = 24 * 60 * 60 * 1_000;

/// ZClip v2 桌面端共享核心运行时。
pub struct DesktopRuntime {
    data_dir: PathBuf,
    file_vault: Arc<EncryptedFileVault>,
    received_files_dir: PathBuf,
    engine: Arc<SyncEngine<SqliteStore, SystemClock>>,
    copy_queue: SerialCopyQueue,
    plain_text_copy_flags: PlainTextCopyFlagsQueue,
    settings_store: SettingsStore,
    settings: RwLock<DesktopSettings>,
    lifecycle: Mutex<WindowLifecycleState>,
    paste_stack: Mutex<PasteStack>,
    hooks: Arc<RwLock<ExternalHooks>>,
    self_written_files: SelfWrittenFilesTracker,
    has_timed_pause: AtomicBool,
    has_pending_ephemeral: AtomicBool,
    ephemeral_tracker: Mutex<BTreeMap<EventId, EphemeralTrackerEntry>>,
    history_count: AtomicUsize,
    demo_change_count: AtomicU64,
}

impl DesktopRuntime {
    /// 使用默认数据目录（或 `ZCLIP_DATA_DIR`）初始化桌面端核心运行时。
    pub fn open_default(hooks: ExternalHooks) -> RuntimeResult<Self> {
        Self::open_in_dir(resolve_data_dir(), hooks)
    }

    /// 在指定数据目录下初始化桌面端核心运行时（测试可传入独立临时目录实现隔离）。
    pub fn open_in_dir(data_dir: PathBuf, hooks: ExternalHooks) -> RuntimeResult<Self> {
        ensure_private_dir(&data_dir)?;

        // 1. 从应用专属私有文件加载或自动生成设备身份密钥（不访问系统钥匙串）。
        let identity_path = data_dir.join("identity.key");
        let keys = DeviceKeyMaterial::load_or_create(&identity_path)?;

        // 2. 使用设备主密钥派生子密钥打开加密偏好配置。
        let settings_path = data_dir.join("settings.cbor");
        let settings_store = SettingsStore::new(settings_path, keys.storage_master_key())?;
        let settings = settings_store.load_or_default()?;

        // 3. 打开应用层端到端加密 SQLite 存储、流式加密文件密文仓并启动同步核心引擎。
        let db_path = data_dir.join("zclip.sqlite");
        let file_vault = Arc::new(EncryptedFileVault::open(data_dir.join("blobs"))?);
        let received_files_dir = data_dir.join("received");
        ensure_private_dir(&received_files_dir)?;
        let store = Arc::new(SqliteStore::open(&db_path, keys.storage_master_key())?);
        let clock = Arc::new(SystemClock::new());
        let engine = Arc::new(SyncEngine::init(
            keys,
            Arc::clone(&store),
            clock,
            current_platform(),
            settings.device_name.clone(),
        )?);

        // 4. 启动时先销毁历史遗留的过期阅后即焚条目，并仅执行一次分页扫描初始化历史计数与未过期阅后即焚索引。
        let _ = engine.purge_expired_ephemeral();
        let (initial_history_count, initial_ephemeral_map) =
            scan_history_once_for_startup(&*store)?;
        let has_pending_ephemeral = !initial_ephemeral_map.is_empty();

        let hooks_holder = Arc::new(RwLock::new(hooks));
        let self_written_files: SelfWrittenFilesTracker = Arc::new(Mutex::new(
            VecDeque::with_capacity(MAX_SELF_WRITE_FILES_ENTRIES),
        ));
        let plain_text_copy_flags: PlainTextCopyFlagsQueue = Arc::new(Mutex::new(
            VecDeque::with_capacity(DEFAULT_COPY_QUEUE_CAPACITY),
        ));
        let engine_for_copy = Arc::clone(&engine);
        let hooks_for_copy = Arc::clone(&hooks_holder);
        let vault_for_copy = Arc::clone(&file_vault);
        let recv_dir_for_copy = received_files_dir.clone();
        let self_files_for_copy = Arc::clone(&self_written_files);
        let plain_flags_for_copy = Arc::clone(&plain_text_copy_flags);

        // 5. 启动有界 FIFO 串行复制队列：支持纯文本清洗粘贴并在写入系统剪贴板前登记清洗后的自身写入指纹防回环。
        let copy_writer = Arc::new(move |req: &CopyRequest, payload: &ClipboardPayload| {
            let plain_text = take_plain_text_copy_flag(
                &plain_flags_for_copy,
                req.event_id,
                req.window_generation,
            );
            let effective_payload: Cow<'_, ClipboardPayload> =
                if plain_text && matches!(payload.kind, ContentKind::Text | ContentKind::Link) {
                    let cleaned = payload
                        .text
                        .as_deref()
                        .map(strip_for_plain_text_paste)
                        .unwrap_or_default();
                    let mut cloned = payload.clone();
                    cloned.text = Some(cleaned);
                    Cow::Owned(cloned)
                } else {
                    Cow::Borrowed(payload)
                };

            engine_for_copy
                .record_self_write(effective_payload.as_ref())
                .map_err(|e| format!("登记自身写入指纹失败: {e}"))?;

            if effective_payload.kind == ContentKind::File {
                let manifest = effective_payload
                    .file_manifest
                    .as_ref()
                    .ok_or_else(|| "文件历史记录缺少传输清单".to_string())?;
                if !vault_for_copy.has_all_chunks(manifest) {
                    return Err("文件尚未下载到本地，请先点击「下载文件」".to_string());
                }
                let sub_dir = received_event_dir(&recv_dir_for_copy, &req.event_id);
                let local_paths =
                    materialize_files_reusing_verified(&vault_for_copy, manifest, &sub_dir)?;
                record_self_written_files(&self_files_for_copy, &local_paths);
                let files_writer = hooks_for_copy
                    .read()
                    .ok()
                    .and_then(|guard| guard.clipboard_files_writer.clone());
                if let Some(writer) = files_writer {
                    writer(&local_paths)?;
                }
                return Ok(());
            }

            let external_writer = hooks_for_copy
                .read()
                .ok()
                .and_then(|guard| guard.clipboard_writer.clone());

            if let Some(writer) = external_writer {
                writer(req, effective_payload.as_ref())?;
            }
            Ok(())
        });
        let copy_queue = SerialCopyQueue::with_default_capacity(store, copy_writer);

        let lifecycle = WindowLifecycleState::new(settings.quick_pinned, settings.sleep_mode());

        info!(
            device_short_id = %format_short_hex(&engine.device_id().to_hex()),
            initial_history_count,
            "ZClip 桌面核心运行时初始化完成"
        );

        Ok(Self {
            data_dir,
            file_vault,
            received_files_dir,
            engine,
            copy_queue,
            plain_text_copy_flags,
            settings_store,
            settings: RwLock::new(settings),
            lifecycle: Mutex::new(lifecycle),
            paste_stack: Mutex::new(PasteStack::with_default_capacity()),
            hooks: hooks_holder,
            self_written_files,
            has_timed_pause: AtomicBool::new(false),
            has_pending_ephemeral: AtomicBool::new(has_pending_ephemeral),
            ephemeral_tracker: Mutex::new(initial_ephemeral_map),
            history_count: AtomicUsize::new(initial_history_count),
            demo_change_count: AtomicU64::new(1),
        })
    }

    /// 返回当前数据目录路径。
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// 返回流式端到端加密本地文件密文仓句柄。
    pub fn file_vault(&self) -> &Arc<EncryptedFileVault> {
        &self.file_vault
    }

    /// 返回接收文件默认还原目录路径。
    pub fn received_files_dir(&self) -> &Path {
        &self.received_files_dir
    }

    /// 返回底层同步引擎共享句柄（预留给后续网络/剪贴板集成层调用）。
    pub fn engine(&self) -> &Arc<SyncEngine<SqliteStore, SystemClock>> {
        &self.engine
    }

    /// 在运行期更新外部剪贴板或网络回调钩子（便于后续模块按阶段装配）。
    pub fn set_external_hooks(&self, hooks: ExternalHooks) -> RuntimeResult<()> {
        let mut guard = self.hooks.write().map_err(|_| RuntimeError::LockPoisoned)?;
        *guard = hooks;
        Ok(())
    }

    /// 接入外部原生剪贴板采集事件（保持兼容默认策略）。
    pub fn ingest_external_capture(
        &self,
        input: LocalCaptureInput,
    ) -> RuntimeResult<CaptureOutcome> {
        let outcome = self.engine.ingest_local_capture(input)?;
        if matches!(outcome, CaptureOutcome::Captured { .. }) {
            self.history_count.fetch_add(1, Ordering::Relaxed);
        }
        Ok(outcome)
    }

    /// 按当前桌面设置实时驱动的智能本机采集：串联 24 小时重复折叠置顶、敏感凭据守卫、OTP 阅后即焚与顺序粘贴队列入队。
    pub fn capture_external_smart(
        &self,
        input: LocalCaptureInput,
    ) -> RuntimeResult<SmartCaptureOutcome> {
        let settings = self.current_settings()?;
        let options = LocalCaptureOptions {
            dedup_window_ms: settings.dedup_enabled.then_some(DEFAULT_DEDUP_WINDOW_MS),
            secret_guard: settings.secret_guard_policy,
            otp_auto_expire_secs: (settings.otp_auto_expire_secs > 0)
                .then_some(settings.otp_auto_expire_secs),
        };
        let trimmed_text_sha256 = input
            .payload
            .as_ref()
            .filter(|p| matches!(p.kind, ContentKind::Text | ContentKind::Link))
            .and_then(|p| p.text.as_deref())
            .map(|text| Digest32(zclip_crypto::sha256(text.trim().as_bytes())));
        let preview_hint = input
            .payload
            .as_ref()
            .map(|p| p.preview_summary(160))
            .unwrap_or_default();

        let outcome = self.engine.capture_local_smart(input, options)?;
        if self.has_timed_pause.load(Ordering::Acquire)
            && self.engine.pause_until_ms().ok().flatten().is_none()
        {
            self.has_timed_pause.store(false, Ordering::Release);
            self.notify_capture_paused_hook(false);
        }

        if let SmartCaptureOutcome::Captured {
            event_id,
            ephemeral_expires_at_ms,
            ..
        } = &outcome
        {
            self.history_count.fetch_add(1, Ordering::Relaxed);
            if let Some(expires_at_ms) = *ephemeral_expires_at_ms {
                self.track_ephemeral_entry(*event_id, expires_at_ms, trimmed_text_sha256);
            }
            if !preview_hint.is_empty() {
                self.push_paste_stack_if_enabled(*event_id, preview_hint);
            }
        }
        Ok(outcome)
    }

    /// 接入外部网络入站端到端加密信封（预留给 `zclip-net` 直接回调）。
    pub fn receive_external_envelope(
        &self,
        envelope: &EncryptedEnvelope,
        is_backfill: bool,
    ) -> RuntimeResult<InboundDecision> {
        let decision = self.engine.receive_envelope(envelope, is_backfill)?;
        if !decision.is_duplicate {
            self.history_count.fetch_add(1, Ordering::Relaxed);
            if let Ok(Some(entry)) = self.engine.get_history_entry(&decision.event_id) {
                if let Some(expires_at_ms) = entry.ephemeral_expires_at_ms {
                    let hash = entry
                        .payload
                        .text
                        .as_deref()
                        .map(|t| Digest32(zclip_crypto::sha256(t.trim().as_bytes())));
                    self.track_ephemeral_entry(decision.event_id, expires_at_ms, hash);
                }
            }
        }
        Ok(decision)
    }

    /// 分页查询历史轻量摘要列表（支持类型筛选、大小写无关关键字与游标续扫）。
    pub fn query_history(&self, req: HistoryQueryRequest) -> RuntimeResult<HistoryPageDto> {
        let cursor = match req.cursor {
            Some(c) => {
                let event_id = EventId::from_hex(&c.event_id).ok_or_else(|| {
                    RuntimeError::InvalidArgument("历史游标 eventId 格式无效".to_string())
                })?;
                Some(HistoryCursor {
                    created_at_ms: c.created_at_ms,
                    event_id,
                })
            }
            None => None,
        };

        let query = HistoryQuery {
            kind: req.kind,
            keyword: req.keyword,
            pinned_only: req.pinned_only,
            cursor,
            limit: req.limit.unwrap_or(30).clamp(1, 100),
        };

        let page = self.engine.query_history(&query)?;
        let items = page
            .items
            .into_iter()
            .map(|item| {
                // 直接利用 HistorySummary 携带的分块摘要判断本地就绪态，彻底消除循环内 N+1 查库解密。
                let files_ready = if item.kind == ContentKind::File {
                    item.file_chunk_digests
                        .iter()
                        .all(|d| self.file_vault.has_chunk(d))
                } else {
                    true
                };
                summary_to_dto(item, files_ready)
            })
            .collect();
        let next_cursor = page.next_cursor.map(|c| HistoryCursorDto {
            created_at_ms: c.created_at_ms,
            event_id: c.event_id.to_hex(),
        });

        Ok(HistoryPageDto { items, next_cursor })
    }

    /// 按需解密并加载单条完整历史详情（PNG 图片或照片缩略图仅在此转为 base64 data URL 供单条预览）。
    pub fn get_history_detail(
        &self,
        event_id_hex: &str,
    ) -> RuntimeResult<Option<HistoryDetailDto>> {
        let event_id = parse_event_id(event_id_hex)?;
        let Some(entry) = self.engine.get_history_entry(&event_id)? else {
            return Ok(None);
        };

        let image_data_url = entry
            .payload
            .image_png
            .as_deref()
            .filter(|bytes| !bytes.is_empty())
            .map(|bytes| format!("data:image/png;base64,{}", BASE64_STANDARD.encode(bytes)));

        let (files, total_file_bytes, files_ready_locally) = match entry.payload.file_manifest {
            Some(ref manifest) => {
                let ready = self.file_vault.has_all_chunks(manifest);
                let items = manifest
                    .files
                    .iter()
                    .map(|f| FileItemDetailDto {
                        relative_name: f.relative_name.clone(),
                        mime_type: f.mime_type.clone(),
                        size_bytes: f.size_bytes,
                        chunk_count: f.chunks.len(),
                    })
                    .collect();
                (items, manifest.total_size_bytes, ready)
            }
            None => (Vec::new(), 0, true),
        };

        Ok(Some(HistoryDetailDto {
            event_id: entry.event_id.to_hex(),
            created_at_ms: entry.created_at_ms,
            kind: entry.kind,
            text: entry.payload.text,
            image_data_url,
            image_width: entry.payload.image_width,
            image_height: entry.payload.image_height,
            source_device_short_id: format_short_hex(&entry.source_device_id.to_hex()),
            is_local: entry.is_local,
            is_startup: entry.is_startup,
            is_backfill: entry.is_backfill,
            pinned: entry.pinned,
            note: entry.note,
            ephemeral_expires_at_ms: entry.ephemeral_expires_at_ms,
            files,
            total_file_bytes,
            files_ready_locally,
        }))
    }

    /// 流式加密一组本地文件或照片入密文仓并发布为加密同步事件（全程峰值内存 ≤ 4 MiB）。
    pub fn publish_local_files(
        &self,
        paths: Vec<PathBuf>,
    ) -> RuntimeResult<(HistorySummaryDto, usize)> {
        if self.engine.is_paused()? {
            return Err(RuntimeError::InvalidArgument(
                "当前处于暂停同步状态，请先恢复同步再发送文件".to_string(),
            ));
        }
        let event_id = EventId::random();
        let sealed = self
            .file_vault
            .seal_files(event_id, &paths, MAX_DIRECT_FILE_BYTES)?;
        let payload = ClipboardPayload::files(sealed.manifest, sealed.thumbnail_png, false);
        let outbound_count = self.engine.publish_local_payload(event_id, payload)?;
        self.history_count.fetch_add(1, Ordering::Relaxed);
        let entry = self
            .engine
            .get_history_entry(&event_id)?
            .ok_or_else(|| RuntimeError::InvalidArgument("写入文件事件后未找到记录".to_string()))?;
        Ok((summary_to_dto(entry.to_summary(), true), outbound_count))
    }

    /// 采集来自系统剪贴板的文件列表：协同 `(boot_id, change_count)` 检查点去重与自写文件路径守卫防回环。
    ///
    /// 若命中暂停态、重复检查点或近期 ZClip 自身写入的文件列表，返回 `Ok(None)` 并安全推进检查点。
    pub fn publish_captured_files(
        &self,
        boot_id: String,
        change_count: u64,
        paths: Vec<PathBuf>,
    ) -> RuntimeResult<Option<(HistorySummaryDto, usize)>> {
        if paths.is_empty() || self.engine.is_paused()? {
            return Ok(None);
        }
        let checkpoint = ClipboardCheckpoint {
            boot_id: boot_id.clone(),
            change_count,
        };
        if self.engine.current_meta()?.checkpoint.as_ref() == Some(&checkpoint) {
            return Ok(None);
        }

        // 若命中本进程刚写入系统文件剪贴板的自写记录，抑制回环并推进检查点。
        if consume_self_written_files(&self.self_written_files, &paths) {
            let _ = self.engine.ingest_local_capture(LocalCaptureInput {
                boot_id,
                change_count,
                payload: None,
                is_startup: false,
                is_hidden_or_unsupported: true,
            });
            return Ok(None);
        }

        let res = self.publish_local_files(paths);
        // 无论封包成功与否均推进 (boot_id, change_count) 检查点，避免同一次系统复制被重复处理。
        let _ = self.engine.ingest_local_capture(LocalCaptureInput {
            boot_id,
            change_count,
            payload: None,
            is_startup: false,
            is_hidden_or_unsupported: true,
        });
        res.map(Some)
    }

    /// 将本地密文仓中已下载完整的文件历史流式解密还原到指定目录（默认用户下载目录或 `received/`）。
    pub fn materialize_history_files(
        &self,
        event_id_hex: &str,
        dest_dir: Option<PathBuf>,
    ) -> RuntimeResult<Vec<PathBuf>> {
        let event_id = parse_event_id(event_id_hex)?;
        let entry = self
            .engine
            .get_history_entry(&event_id)?
            .ok_or_else(|| RuntimeError::InvalidArgument("历史记录不存在".to_string()))?;
        let manifest = entry.payload.file_manifest.as_ref().ok_or_else(|| {
            RuntimeError::InvalidArgument("该历史记录不是文件传输条目".to_string())
        })?;
        if !self.file_vault.has_all_chunks(manifest) {
            return Err(RuntimeError::InvalidArgument(
                "文件尚未完整下载到本地，请先点击下载".to_string(),
            ));
        }
        let target_dir = dest_dir.unwrap_or_else(|| {
            dirs::download_dir()
                .map(|d| d.join("ZClip"))
                .unwrap_or_else(|| self.received_files_dir.clone())
        });
        Ok(self.file_vault.materialize_files(manifest, &target_dir)?)
    }

    /// 切换单条历史记录的收藏/置顶状态。
    pub fn set_history_pinned(&self, event_id_hex: &str, pinned: bool) -> RuntimeResult<bool> {
        let event_id = parse_event_id(event_id_hex)?;
        Ok(self.engine.set_history_pinned(&event_id, pinned)?)
    }

    /// 更新单条历史记录的加密短备注/别名（空白自动归一为 `None`，超长截断至 120 字符，严禁日志输出明文）。
    pub fn set_history_note(
        &self,
        event_id_hex: &str,
        note: Option<String>,
    ) -> RuntimeResult<bool> {
        let event_id = parse_event_id(event_id_hex)?;
        Ok(self.engine.set_history_note(&event_id, note)?)
    }

    /// 按需解密并读取单条历史记录的原始 PNG 图片字节（供离线 OCR 与二维码识别使用）。
    pub fn load_history_image_png(&self, event_id_hex: &str) -> RuntimeResult<Vec<u8>> {
        let event_id = parse_event_id(event_id_hex)?;
        let entry = self
            .engine
            .get_history_entry(&event_id)?
            .ok_or_else(|| RuntimeError::InvalidArgument("历史记录不存在".to_string()))?;
        let bytes = entry
            .payload
            .image_png
            .filter(|b| !b.is_empty())
            .ok_or_else(|| {
                RuntimeError::InvalidArgument("该历史记录不包含可识别的图片内容".to_string())
            })?;
        Ok(bytes)
    }

    /// 通过有界串行复制队列执行单条历史记录的按需解密与写入。
    pub async fn copy_history_item(
        &self,
        event_id_hex: &str,
        window_generation: u64,
    ) -> RuntimeResult<CopyItemResultDto> {
        self.copy_history_item_with_options(event_id_hex, window_generation, false)
            .await
    }

    /// 通过有界串行复制队列执行单条历史记录的按需解密与写入，支持纯文本清洗粘贴模式。
    pub async fn copy_history_item_with_options(
        &self,
        event_id_hex: &str,
        window_generation: u64,
        plain_text: bool,
    ) -> RuntimeResult<CopyItemResultDto> {
        let event_id = parse_event_id(event_id_hex)?;
        push_plain_text_copy_flag(
            &self.plain_text_copy_flags,
            event_id,
            window_generation,
            plain_text,
        );
        let ticket = match self.copy_queue.enqueue(event_id, window_generation) {
            Ok(t) => t,
            Err(err) => {
                let _ = take_plain_text_copy_flag(
                    &self.plain_text_copy_flags,
                    event_id,
                    window_generation,
                );
                return Err(err.into());
            }
        };
        let outcome: CopyOutcome = ticket.wait().await?;
        // 若存储层在调用 writer 前即失败（如记录已删），及时清理残留的纯文本标记防偏移。
        if matches!(
            outcome.result,
            Err(CopyFailure::EntryNotFound(_) | CopyFailure::StoreFailed(_))
        ) {
            let _ =
                take_plain_text_copy_flag(&self.plain_text_copy_flags, event_id, window_generation);
        }

        Ok(match outcome.result {
            Ok(()) => CopyItemResultDto {
                request_id: outcome.request.request_id,
                event_id: event_id.to_hex(),
                window_generation: outcome.request.window_generation,
                ok: true,
                error: None,
            },
            Err(err) => CopyItemResultDto {
                request_id: outcome.request.request_id,
                event_id: event_id.to_hex(),
                window_generation: outcome.request.window_generation,
                ok: false,
                error: Some(err.to_string()),
            },
        })
    }

    /// 删除单条本地历史记录、清理对应 `received/` 明文还原目录并自动回收孤立加密文件分块（不影响设备组安全状态与防重放记录）。
    pub fn delete_history_item(&self, event_id_hex: &str) -> RuntimeResult<bool> {
        let event_id = parse_event_id(event_id_hex)?;
        let deleted = self.engine.delete_history(&event_id)?;
        if deleted {
            self.untrack_ephemeral_entry(&event_id);
            let _ = self
                .history_count
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |c| {
                    Some(c.saturating_sub(1))
                });
            cleanup_received_for_event(&self.received_files_dir, &event_id);
            if let Ok(keep) = self.engine.list_referenced_file_digests() {
                let _ = self.file_vault.gc_unreferenced(&keep);
            }
        }
        Ok(deleted)
    }

    /// 清空全部本地历史记录，返回清理条数。
    pub fn clear_history(&self) -> RuntimeResult<usize> {
        self.clear_history_with_options(false)
    }

    /// 按选项清空本地历史（`keep_pinned == true` 时保留全部收藏项），同步清理 `received/` 明文副本并回收孤立加密文件分块。
    pub fn clear_history_with_options(&self, keep_pinned: bool) -> RuntimeResult<usize> {
        let cleared = self.engine.clear_history_with_options(keep_pinned)?;
        if let Ok(remaining) = count_history_once(self.engine.store().as_ref()) {
            self.history_count.store(remaining, Ordering::Relaxed);
        } else if !keep_pinned {
            self.history_count.store(0, Ordering::Relaxed);
        }
        if keep_pinned {
            self.cleanup_orphaned_received_dirs();
        } else {
            cleanup_all_received_dirs(&self.received_files_dir);
        }
        if !keep_pinned {
            self.clear_ephemeral_tracker();
        }
        if let Ok(keep) = self.engine.list_referenced_file_digests() {
            let _ = self.file_vault.gc_unreferenced(&keep);
        }
        Ok(cleared)
    }

    /// 按保留策略裁剪历史、执行 `max_cache_mb` 配额淘汰、回收存储元数据、清理 `received/` 孤立明文并带宽限期回收孤立密文分块。
    pub fn prune_history_and_gc(&self) -> RuntimeResult<PruneResultDto> {
        let settings = self.current_settings()?;
        let max_items = (settings.max_history_items > 0).then_some(settings.max_history_items);
        let max_age_ms = (settings.max_history_days > 0)
            .then_some(u64::from(settings.max_history_days) * 24 * 60 * 60 * 1000);

        // 1. 按条数与保留天数裁剪未收藏历史。
        let mut removed_ids = self.engine.prune_history(max_items, max_age_ms)?;

        // 2. 若密文仓占用超出 max_cache_mb 配额，按时间顺序淘汰最老未收藏文件历史。
        let max_cache_bytes = settings.max_cache_mb.saturating_mul(1024 * 1024);
        let current_vault_bytes = self.file_vault.disk_usage_bytes()?;
        if max_cache_bytes > 0 && current_vault_bytes > max_cache_bytes {
            let budget_removed = self
                .engine
                .prune_unpinned_files_for_budget(max_cache_bytes)?;
            removed_ids.extend(budget_removed);
        }

        if !removed_ids.is_empty() {
            for eid in &removed_ids {
                cleanup_received_for_event(&self.received_files_dir, eid);
            }
            if let Ok(remaining) = count_history_once(self.engine.store().as_ref()) {
                self.history_count.store(remaining, Ordering::Relaxed);
            }
        }

        // 3. 清理 `received/` 中不再对应现存历史条目的孤立明文目录。
        self.cleanup_orphaned_received_dirs();

        // 4. 回收已完成/过期的 event_blobs、outbox 与 replay_guard 冗余记录。
        if let Err(err) = self.engine.gc_storage(STORAGE_GC_RETENTION_MS) {
            warn!(error = %err, "垃圾回收过期存储表记录失败");
        }

        // 5. 带宽限期安全回收孤立加密分块，防止与在途下载/封包竞态误删。
        let keep = self.engine.list_referenced_file_digests()?;
        let removed_chunks = self
            .file_vault
            .gc_unreferenced_with_grace(&keep, DEFAULT_GC_GRACE_SECS)?;
        let vault_bytes_after = self
            .file_vault
            .disk_usage_bytes()?
            .saturating_add(dir_disk_usage_bytes(&self.received_files_dir));

        Ok(PruneResultDto {
            removed_history: removed_ids.len(),
            removed_chunks,
            vault_bytes_after,
        })
    }

    /// 统计当前本地 SQLite 加密库、加密文件分块仓与 `received/` 临时还原目录的磁盘占用。
    pub fn disk_usage_summary(&self) -> RuntimeResult<CacheUsageDto> {
        let mut sqlite_bytes = 0u64;
        for fname in ["zclip.sqlite", "zclip.sqlite-wal", "zclip.sqlite-shm"] {
            if let Ok(meta) = fs::metadata(self.data_dir.join(fname)) {
                sqlite_bytes = sqlite_bytes.saturating_add(meta.len());
            }
        }
        let vault_bytes = self
            .file_vault
            .disk_usage_bytes()?
            .saturating_add(dir_disk_usage_bytes(&self.received_files_dir));
        Ok(CacheUsageDto {
            sqlite_bytes,
            vault_bytes,
            total_bytes: sqlite_bytes.saturating_add(vault_bytes),
            history_count: self.history_count.load(Ordering::Relaxed),
        })
    }

    /// 扫描并删除 `received/` 中已无对应历史记录的孤立明文子目录。
    fn cleanup_orphaned_received_dirs(&self) {
        let Ok(entries) = fs::read_dir(&self.received_files_dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                let _ = remove_path_any(&path);
                continue;
            };
            if let Some(eid) = EventId::from_hex(name_str) {
                let exists = self.engine.get_history_entry(&eid).ok().flatten().is_some();
                if !exists {
                    let _ = remove_path_any(&path);
                }
            } else {
                // 历史遗留 12 位短前缀目录或未知临时文件，统一回收避免明文长期滞留。
                let _ = remove_path_any(&path);
            }
        }
    }

    /// 切换同步暂停或恢复状态，并通知外部剪贴板采集钩子。
    pub fn set_paused(&self, paused: bool) -> RuntimeResult<RuntimeSummaryDto> {
        self.engine.set_paused(paused, None)?;
        self.has_timed_pause.store(false, Ordering::Release);
        self.notify_capture_paused_hook(paused);
        self.get_runtime_summary()
    }

    /// 开启定时隐身（`minutes == 0` 立即恢复同步；`minutes > 0` 按 `1..=1440` 分钟裁剪暂停并在到期后自动恢复）。
    pub fn pause_sync_for_minutes(&self, minutes: u32) -> RuntimeResult<RuntimeSummaryDto> {
        if minutes == 0 {
            return self.set_paused(false);
        }
        let clamped_minutes = minutes.clamp(1, 1440);
        let until_ms = current_unix_ms().saturating_add(u64::from(clamped_minutes) * 60_000);
        self.pause_sync_until_ms(until_ms)
    }

    /// 设定精确到期时间戳的定时隐身并同步暂停原生剪贴板监听器。
    pub fn pause_sync_until_ms(&self, until_ms: u64) -> RuntimeResult<RuntimeSummaryDto> {
        self.engine.set_paused_until(until_ms)?;
        self.has_timed_pause.store(true, Ordering::Release);
        self.notify_capture_paused_hook(true);
        self.get_runtime_summary()
    }

    /// 极轻检查定时隐身是否已到期（日常无定时隐身时仅读原子标记，零锁、零数据库唤醒）。
    ///
    /// 到期恢复后自动通知原生剪贴板监听器恢复采集并返回 `Ok(true)`。
    pub fn check_timed_pause_expiry(&self) -> RuntimeResult<bool> {
        if !self.has_timed_pause.load(Ordering::Acquire) {
            return Ok(false);
        }
        let resumed = self.engine.check_timed_pause_expiry()?;
        if resumed {
            self.has_timed_pause.store(false, Ordering::Release);
            self.notify_capture_paused_hook(false);
            return Ok(true);
        }
        if self.engine.pause_until_ms()?.is_none() {
            self.has_timed_pause.store(false, Ordering::Release);
        }
        Ok(false)
    }

    /// 极轻检查是否有阅后即焚条目到期（日常无活跃条目或最早到期未到时绝不唤醒 SQLite）。
    ///
    /// 返回本次被彻底销毁的 `(EventId, 可选的原文修剪后 SHA-256)` 列表（绝不含明文），便于后台按需清空系统剪贴板。
    pub fn purge_expired_ephemeral_if_due(
        &self,
    ) -> RuntimeResult<Vec<(EventId, Option<Digest32>)>> {
        if !self.has_pending_ephemeral.load(Ordering::Acquire) {
            return Ok(Vec::new());
        }
        let now_ms = current_unix_ms();
        let has_due = {
            let guard = self
                .ephemeral_tracker
                .lock()
                .map_err(|_| RuntimeError::LockPoisoned)?;
            if guard.is_empty() {
                self.has_pending_ephemeral.store(false, Ordering::Release);
                return Ok(Vec::new());
            }
            guard.values().any(|entry| entry.expires_at_ms <= now_ms)
        };
        if !has_due {
            return Ok(Vec::new());
        }

        let purged_ids = self.engine.purge_expired_ephemeral()?;
        if purged_ids.is_empty() {
            return Ok(Vec::new());
        }

        let mut purged_with_hashes = Vec::with_capacity(purged_ids.len());
        {
            let mut guard = self
                .ephemeral_tracker
                .lock()
                .map_err(|_| RuntimeError::LockPoisoned)?;
            for eid in &purged_ids {
                let hash = guard.remove(eid).and_then(|e| e.trimmed_text_sha256);
                purged_with_hashes.push((*eid, hash));
            }
            if guard.is_empty() {
                self.has_pending_ephemeral.store(false, Ordering::Release);
            }
        }

        let _ = self
            .history_count
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |c| {
                Some(c.saturating_sub(purged_ids.len()))
            });
        for eid in &purged_ids {
            cleanup_received_for_event(&self.received_files_dir, eid);
        }
        Ok(purged_with_hashes)
    }

    /// 登记空文本自写指纹（供阅后即焚 OTP 过期后安全清空系统剪贴板防回环）。
    pub fn record_empty_clipboard_self_write(&self) {
        let _ = self
            .engine
            .record_self_write(&ClipboardPayload::text(String::new(), false));
    }

    /// 获取顺序粘贴队列（PasteStack）当前状态快照。
    pub fn get_paste_stack_state(&self) -> RuntimeResult<PasteStackSnapshotDto> {
        let guard = self
            .paste_stack
            .lock()
            .map_err(|_| RuntimeError::LockPoisoned)?;
        Ok(paste_stack_snapshot_to_dto(guard.snapshot()))
    }

    /// 开启或关闭顺序粘贴队列（关闭时自动清空队列并回收堆内存）。
    pub fn set_paste_stack_enabled(&self, enabled: bool) -> RuntimeResult<PasteStackSnapshotDto> {
        let mut guard = self
            .paste_stack
            .lock()
            .map_err(|_| RuntimeError::LockPoisoned)?;
        if enabled {
            guard.enable();
        } else {
            guard.disable();
        }
        Ok(paste_stack_snapshot_to_dto(guard.snapshot()))
    }

    /// 若顺序粘贴队列当前处于开启态，则将新采集的历史条目轻量摘要推入队尾。
    pub fn push_paste_stack_if_enabled(&self, event_id: EventId, preview: String) -> bool {
        let Ok(mut guard) = self.paste_stack.lock() else {
            return false;
        };
        guard.push(event_id, preview)
    }

    /// 从顺序粘贴队列弹出队首下一条待粘贴条目；若弹出后剩余 0 条则自动关闭队列模式。
    pub fn pop_paste_stack_next(&self) -> RuntimeResult<(Option<PasteStackEntryDto>, usize)> {
        let mut guard = self
            .paste_stack
            .lock()
            .map_err(|_| RuntimeError::LockPoisoned)?;
        let popped = guard.pop_next().map(|entry| PasteStackEntryDto {
            event_id: entry.event_id.to_hex(),
            preview: entry.preview,
        });
        let remaining = guard.remaining();
        if popped.is_some() && remaining == 0 {
            guard.disable();
        }
        Ok((popped, remaining))
    }

    /// 清空顺序粘贴队列中的全部条目并回收堆内存（保持当前开关状态不变）。
    pub fn paste_stack_clear(&self) -> RuntimeResult<PasteStackSnapshotDto> {
        let mut guard = self
            .paste_stack
            .lock()
            .map_err(|_| RuntimeError::LockPoisoned)?;
        guard.clear();
        Ok(paste_stack_snapshot_to_dto(guard.snapshot()))
    }

    /// 向外部原生剪贴板采集监听器推送暂停/恢复状态。
    fn notify_capture_paused_hook(&self, paused: bool) {
        if let Ok(guard) = self.hooks.read() {
            if let Some(cb) = guard.on_capture_paused_changed.clone() {
                cb(paused);
            }
        }
    }

    /// 在轻量内存表中登记一条待自动销毁的阅后即焚条目（零明文）。
    fn track_ephemeral_entry(
        &self,
        event_id: EventId,
        expires_at_ms: u64,
        trimmed_text_sha256: Option<Digest32>,
    ) {
        if let Ok(mut guard) = self.ephemeral_tracker.lock() {
            guard.insert(
                event_id,
                EphemeralTrackerEntry {
                    expires_at_ms,
                    trimmed_text_sha256,
                },
            );
            self.has_pending_ephemeral.store(true, Ordering::Release);
        }
    }

    /// 从轻量内存表中移除单条阅后即焚跟踪记录。
    fn untrack_ephemeral_entry(&self, event_id: &EventId) {
        if let Ok(mut guard) = self.ephemeral_tracker.lock() {
            guard.remove(event_id);
            if guard.is_empty() {
                self.has_pending_ephemeral.store(false, Ordering::Release);
            }
        }
    }

    /// 清空全部阅后即焚内存跟踪记录。
    fn clear_ephemeral_tracker(&self) {
        if let Ok(mut guard) = self.ephemeral_tracker.lock() {
            guard.clear();
            self.has_pending_ephemeral.store(false, Ordering::Release);
        }
    }

    /// 查询当前是否处于暂停同步状态。
    pub fn is_paused(&self) -> RuntimeResult<bool> {
        Ok(self.engine.is_paused()?)
    }

    /// 手动添加一条测试/演示剪贴板记录，便于未接入原生剪贴板监听器前单机完整体验。
    pub fn add_demo_clipboard_item(
        &self,
        req: DemoClipboardRequest,
    ) -> RuntimeResult<HistorySummaryDto> {
        if self.engine.is_paused()? {
            return Err(RuntimeError::InvalidArgument(
                "当前处于暂停同步状态，请先恢复同步再添加记录".to_string(),
            ));
        }

        let payload = match req.kind {
            Some(ContentKind::ImagePng) => {
                // 生成 1x1 合法 PNG 演示图（67 字节，零外部图像库依赖）。
                ClipboardPayload::image_png(demo_png_bytes(), 1, 1, false)
            }
            Some(ContentKind::Link) => {
                let raw = req
                    .text
                    .unwrap_or_else(|| "https://github.com/tauri-apps/tauri".to_string());
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return Err(RuntimeError::InvalidArgument(
                        "链接内容不能为空".to_string(),
                    ));
                }
                ClipboardPayload::link(trimmed.to_string(), false)
            }
            Some(ContentKind::Text) => {
                let raw = req.text.unwrap_or_else(|| {
                    "ZClip 端到端加密剪贴板示例：点击卡片即可串行复制到系统剪贴板。".to_string()
                });
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return Err(RuntimeError::InvalidArgument(
                        "文本内容不能为空".to_string(),
                    ));
                }
                ClipboardPayload::text(trimmed.to_string(), false)
            }
            Some(ContentKind::File) => {
                return Err(RuntimeError::InvalidArgument(
                    "文件分享请通过选择文件或拖拽上传接口发送".to_string(),
                ));
            }
            None => {
                let raw = req.text.unwrap_or_else(|| "ZClip 单机演示条目".to_string());
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return Err(RuntimeError::InvalidArgument("内容不能为空".to_string()));
                }
                if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
                    ClipboardPayload::link(trimmed.to_string(), false)
                } else {
                    ClipboardPayload::text(trimmed.to_string(), false)
                }
            }
        };

        let change_count = self.demo_change_count.fetch_add(1, Ordering::SeqCst);
        let outcome = self.ingest_external_capture(LocalCaptureInput {
            boot_id: MANUAL_DEMO_BOOT_ID.to_string(),
            change_count,
            payload: Some(payload),
            is_startup: false,
            is_hidden_or_unsupported: false,
        })?;

        match outcome {
            CaptureOutcome::Captured { event_id, .. } => {
                let entry = self.engine.get_history_entry(&event_id)?.ok_or_else(|| {
                    RuntimeError::InvalidArgument("写入后未读取到记录".to_string())
                })?;
                Ok(summary_to_dto(entry.to_summary(), true))
            }
            other => Err(RuntimeError::InvalidArgument(format!(
                "未能入库演示记录: {other:?}"
            ))),
        }
    }

    /// 读取设备组与通道配置总览信息。
    pub fn get_device_group_info(&self) -> RuntimeResult<DeviceGroupInfoDto> {
        let meta = self.engine.current_meta()?;
        let group_state = self.engine.active_group_state()?;
        let settings = self
            .settings
            .read()
            .map_err(|_| RuntimeError::LockPoisoned)?
            .clone();

        let member_routes = self
            .hooks
            .read()
            .ok()
            .and_then(|h| h.query_member_routes.clone())
            .map(|cb| cb())
            .unwrap_or_default();

        let self_mid = meta.self_membership_id;
        let mut members: Vec<GroupMemberDto> = group_state
            .active_members
            .values()
            .map(|member| {
                let is_self = member.membership_id == self_mid;
                let active_route = if is_self {
                    "self".to_string()
                } else {
                    member_routes
                        .get(&member.membership_id)
                        .cloned()
                        .unwrap_or_else(|| "offline".to_string())
                };
                GroupMemberDto {
                    membership_id: member.membership_id.to_hex(),
                    device_short_id: format_short_hex(&member.device_id().to_hex()),
                    display_name: if is_self {
                        settings.device_name.clone()
                    } else {
                        member.display_name.clone()
                    },
                    is_self,
                    active_route,
                }
            })
            .collect();
        // 本机固定排在列表首位，其他设备按名称稳定排序。
        members.sort_by(|a, b| {
            b.is_self
                .cmp(&a.is_self)
                .then_with(|| a.display_name.cmp(&b.display_name))
        });

        let quarantined_members: Vec<QuarantinedMemberDto> = group_state
            .quarantined_adds
            .values()
            .map(|q| QuarantinedMemberDto {
                membership_id: q.record.membership_id.to_hex(),
                device_short_id: format_short_hex(&hex::encode(q.record.subject.device_id)),
                display_name: q.record.display_name.clone(),
                inviter_short_id: format_short_hex(&q.record.inviter_membership_id.to_hex()),
            })
            .collect();

        let channel_status = self.resolve_channel_status(
            group_state.peer_members(&self_mid).len(),
            settings.relay_server_url.is_some(),
        )?;

        Ok(DeviceGroupInfoDto {
            device_name: settings.device_name,
            device_short_id: format_short_hex(&self.engine.device_id().to_hex()),
            self_membership_id: self_mid.to_hex(),
            group_short_id: format_short_hex(&meta.current_group_id.to_hex()),
            channel_status,
            members,
            quarantined_count: quarantined_members.len(),
            quarantined_members,
            relay_server_url: settings.relay_server_url,
            has_relay_password: settings.relay_password.is_some(),
        })
    }

    /// 审批并认可并发冲突中被隔离的新成员邀请，随后向全组广播 `Approval` 签名记录。
    pub fn approve_quarantined_member(
        &self,
        membership_id_hex: &str,
    ) -> RuntimeResult<DeviceGroupInfoDto> {
        let target_mid = MembershipId::from_hex(membership_id_hex).ok_or_else(|| {
            RuntimeError::InvalidArgument("隔离成员 membershipId 格式无效".to_string())
        })?;
        let group_id = self.engine.current_group_id()?;
        let (record, _outcome) = self.engine.approve_quarantined_member(target_mid)?;

        let self_mid = self.engine.self_membership_id()?;
        let state = self.engine.active_group_state()?;
        let mut broadcast_targets: Vec<MembershipId> = state
            .peer_members(&self_mid)
            .into_iter()
            .map(|m| m.membership_id)
            .collect();
        if !broadcast_targets.contains(&target_mid) {
            broadcast_targets.push(target_mid);
        }

        let broadcast = self
            .hooks
            .read()
            .map_err(|_| RuntimeError::LockPoisoned)?
            .on_membership_broadcast
            .clone();
        if let Some(cb) = broadcast {
            cb(group_id, broadcast_targets, vec![record]);
        }

        self.get_device_group_info()
    }

    /// 移除同步组内指定对端成员：先在变更引擎状态前抓取含被移除成员在内的目标名单，再广播签名删除记录。
    pub fn remove_group_member(
        &self,
        membership_id_hex: &str,
    ) -> RuntimeResult<DeviceGroupInfoDto> {
        let target_mid = MembershipId::from_hex(membership_id_hex).ok_or_else(|| {
            RuntimeError::InvalidArgument("成员 membershipId 格式无效".to_string())
        })?;
        let group_id = self.engine.current_group_id()?;
        let self_mid = self.engine.self_membership_id()?;
        let before_state = self.engine.active_group_state()?;
        let mut broadcast_targets: Vec<MembershipId> = before_state
            .peer_members(&self_mid)
            .into_iter()
            .map(|m| m.membership_id)
            .collect();
        if !broadcast_targets.contains(&target_mid) {
            broadcast_targets.push(target_mid);
        }

        let (record, _outcome) = self.engine.remove_member(target_mid)?;

        let broadcast = self
            .hooks
            .read()
            .map_err(|_| RuntimeError::LockPoisoned)?
            .on_membership_broadcast
            .clone();
        if let Some(cb) = broadcast {
            cb(group_id, broadcast_targets, vec![record]);
        }

        self.get_device_group_info()
    }

    /// 主动退出当前同步组并回到全新单机创世组（100% 保留本机历史记录）：先抓取原组对端列表，再退组并通知网络层广播与重建连接。
    pub fn exit_device_group(&self) -> RuntimeResult<DeviceGroupInfoDto> {
        let old_group_id = self.engine.current_group_id()?;
        let self_mid = self.engine.self_membership_id()?;
        let old_state = self.engine.active_group_state()?;
        let broadcast_targets: Vec<MembershipId> = old_state
            .peer_members(&self_mid)
            .into_iter()
            .map(|m| m.membership_id)
            .collect();

        let (record, _outcome) = self.engine.exit_group()?;

        let broadcast = self
            .hooks
            .read()
            .map_err(|_| RuntimeError::LockPoisoned)?
            .on_membership_broadcast
            .clone();
        if let Some(cb) = broadcast {
            cb(old_group_id, broadcast_targets, vec![record]);
        }

        self.get_device_group_info()
    }

    /// 读取当前完整持久化设置快照（仅限 Rust 壳层内部读取快捷键等配置）。
    pub fn current_settings(&self) -> RuntimeResult<DesktopSettings> {
        Ok(self
            .settings
            .read()
            .map_err(|_| RuntimeError::LockPoisoned)?
            .clone())
    }

    /// 读取面向前端的脱敏设置视图。
    pub fn get_settings_view(&self) -> RuntimeResult<DesktopSettingsView> {
        Ok(self.current_settings()?.to_sanitized_view())
    }

    /// 在不产生任何落盘或系统副作用的前提下，合并并预校验设置补丁（供命令层在修改快捷键/自启前预检）。
    pub fn preview_and_validate_settings(
        &self,
        patch: &UpdateSettingsRequest,
    ) -> RuntimeResult<DesktopSettings> {
        let mut next = self.current_settings()?;
        let _ = next.apply_patch(patch);
        next.normalize_and_validate()?;
        Ok(next)
    }

    /// 合并补丁并持久化加密设置，同时同步窗口休眠/固定状态与可选中转钩子。
    ///
    /// 返回 `(脱敏设置视图, 若休眠策略变更影响隐藏态浮窗则返回需执行的动作)`。
    pub fn update_settings(
        &self,
        patch: UpdateSettingsRequest,
    ) -> RuntimeResult<(DesktopSettingsView, QuickHideAction)> {
        self.update_settings_inner(patch, true)
    }

    /// 首次 TOFU 观测到服务端长期 Ed25519 公钥后原子落盘钉扎（不触发中转重连钩子，防止重建死循环）。
    ///
    /// 仅当当前配置中的 `relay_server_url` 仍匹配 `expected_relay_url` 且尚未锁定 `relay_server_pubkey` 时写入，
    /// 实际落盘返回 `Ok(true)`，无需改动返回 `Ok(false)`。
    pub fn persist_tofu_server_pubkey(
        &self,
        expected_relay_url: &str,
        pubkey: [u8; 32],
    ) -> RuntimeResult<bool> {
        let current = self.current_settings()?;
        let same_url =
            current.relay_server_url.as_deref().map(str::trim) == Some(expected_relay_url.trim());
        if !same_url || current.relay_server_pubkey.is_some() {
            return Ok(false);
        }
        let _ = self.update_settings_inner(
            UpdateSettingsRequest {
                relay_server_pubkey: Some(hex::encode(pubkey)),
                ..Default::default()
            },
            false,
        )?;
        Ok(true)
    }

    /// 当设备已入服务端持久白名单且本地保存的凭据为一次性注册码（`zc_enroll_` 开头）时自动清空该注册码。
    ///
    /// 不触发中转重连钩子，确保当前已建立的长连接不被打断；普通实例密码保持不动。
    pub fn clear_consumed_enrollment_token(&self, expected_relay_url: &str) -> RuntimeResult<bool> {
        let current = self.current_settings()?;
        let same_url =
            current.relay_server_url.as_deref().map(str::trim) == Some(expected_relay_url.trim());
        let is_enrollment_token = current
            .relay_password
            .as_deref()
            .is_some_and(|pw| pw.trim().starts_with(ENROLLMENT_TOKEN_PREFIX));
        if !same_url || !is_enrollment_token {
            return Ok(false);
        }
        let _ = self.update_settings_inner(
            UpdateSettingsRequest {
                clear_relay_password: true,
                ..Default::default()
            },
            false,
        )?;
        Ok(true)
    }

    /// 内部统一设置持久化实现，允许调用方控制是否通知中转重连钩子。
    fn update_settings_inner(
        &self,
        patch: UpdateSettingsRequest,
        notify_relay_reload: bool,
    ) -> RuntimeResult<(DesktopSettingsView, QuickHideAction)> {
        let mut next = self.current_settings()?;
        let effects = next.apply_patch(&patch);

        next.normalize_and_validate()?;
        self.settings_store.save(&next)?;

        {
            let mut guard = self
                .settings
                .write()
                .map_err(|_| RuntimeError::LockPoisoned)?;
            *guard = next.clone();
        }

        // 通过引擎内部互斥锁更新本机展示名称，避免直接读改写 meta 竞态。
        if let Ok(meta) = self.engine.current_meta() {
            if meta.display_name != next.device_name {
                if let Err(err) = self.engine.update_display_name(&next.device_name) {
                    warn!(error = %err, "同步更新设备展示名称到核心元数据失败");
                }
            }
        }

        let sleep_action = {
            let mut lc = self
                .lifecycle
                .lock()
                .map_err(|_| RuntimeError::LockPoisoned)?;
            lc.set_pinned(next.quick_pinned);
            lc.set_sleep_mode(next.sleep_mode())
        };

        if effects.excluded_changed {
            let hook = self
                .hooks
                .read()
                .map_err(|_| RuntimeError::LockPoisoned)?
                .on_excluded_apps_changed
                .clone();
            if let Some(cb) = hook {
                cb(next.excluded_apps.clone());
            }
        }

        if effects.p2p_changed {
            let hook = self
                .hooks
                .read()
                .map_err(|_| RuntimeError::LockPoisoned)?
                .on_p2p_config_changed
                .clone();
            if let Some(cb) = hook {
                cb(next.p2p_enabled, next.stun_servers.clone());
            }
        }

        if effects.relay_changed && notify_relay_reload {
            let hook = self
                .hooks
                .read()
                .map_err(|_| RuntimeError::LockPoisoned)?
                .on_relay_config_changed
                .clone();
            if let Some(cb) = hook {
                cb(
                    next.relay_server_url.as_deref(),
                    next.relay_password.is_some(),
                );
            }
        }

        Ok((next.to_sanitized_view(), sleep_action))
    }

    /// 读取运行态总览（包含窗口状态、定时隐身、顺序粘贴队列、直贴权限、历史条数、已配对设备数与同步通道状态）。
    pub fn get_runtime_summary(&self) -> RuntimeResult<RuntimeSummaryDto> {
        let meta = self.engine.current_meta()?;
        let pause_until_ms = self.engine.pause_until_ms()?;
        let group_state = self.engine.active_group_state()?;
        let paired_device_count = group_state.peer_members(&meta.self_membership_id).len();
        let settings = self.current_settings()?;
        let channel_status =
            self.resolve_channel_status(paired_device_count, settings.relay_server_url.is_some())?;
        let window_state = self
            .lifecycle
            .lock()
            .map_err(|_| RuntimeError::LockPoisoned)?
            .snapshot();
        let (paste_stack_enabled, paste_stack_count) = {
            let stack = self
                .paste_stack
                .lock()
                .map_err(|_| RuntimeError::LockPoisoned)?;
            (stack.is_enabled(), stack.remaining())
        };

        Ok(RuntimeSummaryDto {
            device_name: settings.device_name,
            device_short_id: format_short_hex(&self.engine.device_id().to_hex()),
            paused: meta.paused,
            pause_until_ms,
            paste_stack_enabled,
            paste_stack_count,
            auto_paste_permission_granted: has_auto_paste_permission(),
            history_count: self.history_count.load(Ordering::Relaxed),
            paired_device_count,
            channel_status,
            window_state,
        })
    }

    /// 标记主窗口已打开。
    pub fn on_main_opened(&self) -> RuntimeResult<()> {
        self.lifecycle
            .lock()
            .map_err(|_| RuntimeError::LockPoisoned)?
            .on_main_opened();
        Ok(())
    }

    /// 标记主窗口已关闭并销毁 WebView。
    pub fn on_main_destroyed(&self) -> RuntimeResult<()> {
        self.lifecycle
            .lock()
            .map_err(|_| RuntimeError::LockPoisoned)?
            .on_main_destroyed();
        Ok(())
    }

    /// 标记快捷浮窗已唤出显示，返回最新展示代次并取消所有旧休眠令牌。
    pub fn on_quick_shown(&self) -> RuntimeResult<(u64, bool)> {
        let mut lc = self
            .lifecycle
            .lock()
            .map_err(|_| RuntimeError::LockPoisoned)?;
        let gen = lc.on_quick_shown();
        Ok((gen, lc.is_pinned()))
    }

    /// 处理快捷浮窗隐藏请求并返回下一步应执行的动作。
    pub fn on_quick_hide_requested(
        &self,
        reason: QuickHideReason,
    ) -> RuntimeResult<QuickHideAction> {
        Ok(self
            .lifecycle
            .lock()
            .map_err(|_| RuntimeError::LockPoisoned)?
            .on_quick_hide_requested(reason))
    }

    /// 校验休眠倒计时令牌是否仍匹配当前隐藏态浮窗。
    pub fn should_destroy_quick_on_sleep(&self, token: u64) -> RuntimeResult<bool> {
        Ok(self
            .lifecycle
            .lock()
            .map_err(|_| RuntimeError::LockPoisoned)?
            .should_destroy_on_sleep_timeout(token))
    }

    /// 标记快捷浮窗已被销毁。
    pub fn on_quick_destroyed(&self) -> RuntimeResult<()> {
        self.lifecycle
            .lock()
            .map_err(|_| RuntimeError::LockPoisoned)?
            .on_quick_destroyed();
        Ok(())
    }

    /// 读取当前窗口生命周期状态快照。
    pub fn window_state_snapshot(&self) -> RuntimeResult<WindowStateSummary> {
        Ok(self
            .lifecycle
            .lock()
            .map_err(|_| RuntimeError::LockPoisoned)?
            .snapshot())
    }

    /// 切换快捷浮窗固定状态并持久化到加密配置。
    pub fn set_quick_pinned(&self, pinned: bool) -> RuntimeResult<WindowStateSummary> {
        let _ = self.update_settings(UpdateSettingsRequest {
            quick_pinned: Some(pinned),
            ..Default::default()
        })?;
        self.window_state_snapshot()
    }

    /// 优雅关闭后台有界复制队列，并清理 `received/` 明文临时还原副本，避免敏感明文残留或资源泄漏。
    pub async fn shutdown(&self) {
        self.copy_queue.shutdown().await;
        cleanup_all_received_dirs(&self.received_files_dir);
    }

    /// 综合外部网络钩子与配置状态计算同步通道展示徽章。
    fn resolve_channel_status(
        &self,
        paired_device_count: usize,
        has_relay_url: bool,
    ) -> RuntimeResult<SyncChannelStatus> {
        let hook = self
            .hooks
            .read()
            .map_err(|_| RuntimeError::LockPoisoned)?
            .query_channel_status
            .clone();
        if let Some(cb) = hook {
            return Ok(cb());
        }
        if paired_device_count == 0 {
            Ok(SyncChannelStatus::LocalOnly)
        } else if has_relay_url {
            Ok(SyncChannelStatus::Relay)
        } else {
            Ok(SyncChannelStatus::LanDirect)
        }
    }
}

/// 返回某文件事件对应的 `received/<event_id_hex>` 临时明文还原目录。
fn received_event_dir(received_root: &Path, event_id: &EventId) -> PathBuf {
    received_root.join(event_id.to_hex())
}

/// 清理指定文件事件的 `received/` 临时明文目录（同时兼容历史 12 位短前缀目录）。
fn cleanup_received_for_event(received_root: &Path, event_id: &EventId) {
    let full_hex = event_id.to_hex();
    let _ = remove_path_any(&received_root.join(&full_hex));
    if full_hex.len() >= 12 {
        let _ = remove_path_any(&received_root.join(&full_hex[..12]));
    }
}

/// 清空 `received/` 目录下的全部明文临时文件与子目录（保留根目录本身）。
fn cleanup_all_received_dirs(received_root: &Path) {
    let Ok(entries) = fs::read_dir(received_root) else {
        return;
    };
    for entry in entries.flatten() {
        let _ = remove_path_any(&entry.path());
    }
}

/// 安全移除任意文件或目录路径。
fn remove_path_any(path: &Path) -> std::io::Result<()> {
    if !path.exists() {
        return Ok(());
    }
    if path.is_dir() {
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    }
}

/// 递归统计目录内所有常规文件的磁盘总字节数。
fn dir_disk_usage_bytes(dir: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries.flatten() {
        let path = entry.path();
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if meta.is_file() {
                total = total.saturating_add(meta.len());
            } else if meta.is_dir() {
                total = total.saturating_add(dir_disk_usage_bytes(&path));
            }
        }
    }
    total
}

/// 在点击复制同一文件事件时复用已有且通过长度与流式 SHA-256 校验的还原文件，避免无限生成 `file (1).ext`。
fn materialize_files_reusing_verified(
    vault: &EncryptedFileVault,
    manifest: &FileTransferManifest,
    sub_dir: &Path,
) -> Result<Vec<PathBuf>, String> {
    if sub_dir.is_dir() {
        let mut reused = Vec::with_capacity(manifest.files.len());
        let mut all_valid = !manifest.files.is_empty();
        for item in &manifest.files {
            let safe_name = sanitize_cached_file_name(&item.relative_name);
            let candidate = sub_dir.join(&safe_name);
            if !verify_file_matches_sha256(&candidate, item.size_bytes, &item.sha256.0) {
                all_valid = false;
                break;
            }
            reused.push(candidate);
        }
        if all_valid {
            return Ok(reused);
        }
        // 既有目录不完整或校验不通过时清空重建，避免落盘产生 `(1)` 后缀重复副本。
        let _ = fs::remove_dir_all(sub_dir);
    }

    vault
        .materialize_files(manifest, sub_dir)
        .map_err(|e| format!("还原本地文件失败: {e}"))
}

/// 净化清单中的相对文件名（与 `EncryptedFileVault` 一致，防止路径穿越）。
fn sanitize_cached_file_name(raw: &str) -> String {
    let base = Path::new(raw)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let cleaned: String = base
        .chars()
        .map(|c| match c {
            '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => '_',
            c if c.is_control() => '_',
            other => other,
        })
        .collect();
    let trimmed = cleaned.trim().trim_matches('.');
    if trimmed.is_empty() {
        "file".to_string()
    } else {
        trimmed.chars().take(128).collect()
    }
}

/// 流式核验磁盘文件大小与 SHA-256 摘要（复用 64 KiB 栈/堆缓冲，零整文件驻留内存）。
fn verify_file_matches_sha256(path: &Path, expected_size: u64, expected_sha256: &[u8; 32]) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() || meta.len() != expected_size {
        return false;
    }
    let Ok(mut file) = fs::File::open(path) else {
        return false;
    };
    let mut hasher = StreamingSha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(_) => return false,
        }
    }
    &hasher.finalize() == expected_sha256
}

/// 登记一次本进程写入系统文件剪贴板的路径集合（有界队列 + 5 秒 TTL 防回环）。
fn record_self_written_files(tracker: &SelfWrittenFilesTracker, paths: &[PathBuf]) {
    let normalized: Vec<PathBuf> = paths.iter().map(|p| normalize_compare_path(p)).collect();
    if normalized.is_empty() {
        return;
    }
    if let Ok(mut guard) = tracker.lock() {
        let now = Instant::now();
        while let Some((_, ts)) = guard.front() {
            if now.saturating_duration_since(*ts) > SELF_WRITE_FILES_TTL {
                guard.pop_front();
            } else {
                break;
            }
        }
        while guard.len() >= MAX_SELF_WRITE_FILES_ENTRIES {
            guard.pop_front();
        }
        guard.push_back((normalized, now));
    }
}

/// 检查并一次性消费匹配的自写文件路径记录。
fn consume_self_written_files(tracker: &SelfWrittenFilesTracker, incoming: &[PathBuf]) -> bool {
    if incoming.is_empty() {
        return false;
    }
    let incoming_norm: Vec<PathBuf> = incoming.iter().map(|p| normalize_compare_path(p)).collect();
    let Ok(mut guard) = tracker.lock() else {
        return false;
    };
    let now = Instant::now();
    while let Some((_, ts)) = guard.front() {
        if now.saturating_duration_since(*ts) > SELF_WRITE_FILES_TTL {
            guard.pop_front();
        } else {
            break;
        }
    }
    if let Some(idx) = guard.iter().position(|(recorded, _)| {
        recorded.len() == incoming_norm.len() && incoming_norm.iter().all(|p| recorded.contains(p))
    }) {
        guard.remove(idx);
        return true;
    }
    false
}

/// 规范化用于比对的本地文件路径（优先解析软链接真实路径，失败则保留原路径）。
fn normalize_compare_path(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// 零额外依赖流式 SHA-256 增量摘要器（FIPS 180-4），支持大文件 O(1) 内存校验。
struct StreamingSha256 {
    state: [u32; 8],
    block: [u8; 64],
    block_len: usize,
    total_bytes: u64,
}

impl StreamingSha256 {
    const INITIAL_STATE: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    const ROUND_CONSTANTS: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    /// 创建新的流式 SHA-256 摘要器。
    fn new() -> Self {
        Self {
            state: Self::INITIAL_STATE,
            block: [0u8; 64],
            block_len: 0,
            total_bytes: 0,
        }
    }

    /// 增量输入字节切片。
    fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.saturating_add(data.len() as u64);
        if self.block_len > 0 {
            let need = 64 - self.block_len;
            let take = need.min(data.len());
            self.block[self.block_len..self.block_len + take].copy_from_slice(&data[..take]);
            self.block_len += take;
            data = &data[take..];
            if self.block_len == 64 {
                let blk = self.block;
                self.compress(&blk);
                self.block_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut blk = [0u8; 64];
            blk.copy_from_slice(&data[..64]);
            self.compress(&blk);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.block[..data.len()].copy_from_slice(data);
            self.block_len = data.len();
        }
    }

    /// 完成填充并输出 32 字节 SHA-256 摘要。
    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_bytes.wrapping_mul(8);
        self.block[self.block_len] = 0x80;
        self.block_len += 1;
        if self.block_len > 56 {
            self.block[self.block_len..64].fill(0);
            let blk = self.block;
            self.compress(&blk);
            self.block.fill(0);
            self.block_len = 0;
        } else {
            self.block[self.block_len..56].fill(0);
        }
        self.block[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let blk = self.block;
        self.compress(&blk);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    /// 压缩单个 64 字节消息块。
    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, chunk) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for (i, &wi) in w.iter().enumerate() {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(Self::ROUND_CONSTANTS[i])
                .wrapping_add(wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}

/// 将存储层轻量历史摘要映射为面向前端的 DTO。
fn summary_to_dto(item: HistorySummary, files_ready_locally: bool) -> HistorySummaryDto {
    HistorySummaryDto {
        event_id: item.event_id.to_hex(),
        created_at_ms: item.created_at_ms,
        kind: item.kind,
        preview_summary: item.preview_summary,
        source_device_short_id: format_short_hex(&item.source_device_id.to_hex()),
        is_local: item.is_local,
        is_startup: item.is_startup,
        is_backfill: item.is_backfill,
        pinned: item.pinned,
        note: item.note,
        ephemeral_expires_at_ms: item.ephemeral_expires_at_ms,
        image_width: item.image_width,
        image_height: item.image_height,
        file_count: item.file_count,
        total_file_bytes: item.total_file_bytes,
        primary_file_name: item.primary_file_name,
        files_ready_locally,
    }
}

/// 将核心层顺序粘贴队列快照映射为面向前端的 DTO。
fn paste_stack_snapshot_to_dto(snap: zclip_core::PasteStackSnapshot) -> PasteStackSnapshotDto {
    PasteStackSnapshotDto {
        enabled: snap.enabled,
        items: snap
            .items
            .into_iter()
            .map(|entry| PasteStackEntryDto {
                event_id: entry.event_id.to_hex(),
                preview: entry.preview,
            })
            .collect(),
    }
}

/// 向有界纯文本复制标记队列推入单次请求标记。
fn push_plain_text_copy_flag(
    queue: &PlainTextCopyFlagsQueue,
    event_id: EventId,
    window_generation: u64,
    plain_text: bool,
) {
    if let Ok(mut guard) = queue.lock() {
        while guard.len() >= DEFAULT_COPY_QUEUE_CAPACITY * 2 {
            guard.pop_front();
        }
        guard.push_back((event_id, window_generation, plain_text));
    }
}

/// 按 `(event_id, window_generation)` 精确弹出对应的纯文本复制标记（未找到时默认 `false`）。
fn take_plain_text_copy_flag(
    queue: &PlainTextCopyFlagsQueue,
    event_id: EventId,
    window_generation: u64,
) -> bool {
    let Ok(mut guard) = queue.lock() else {
        return false;
    };
    if let Some(pos) = guard
        .iter()
        .position(|(eid, gen, _)| *eid == event_id && *gen == window_generation)
    {
        return guard.remove(pos).map(|(_, _, flag)| flag).unwrap_or(false);
    }
    false
}

/// 获取当前系统 Unix 毫秒时间戳。
fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 解析十六进制事件标识。
fn parse_event_id(hex_str: &str) -> RuntimeResult<EventId> {
    EventId::from_hex(hex_str.trim())
        .ok_or_else(|| RuntimeError::InvalidArgument("事件 eventId 格式无效".to_string()))
}

/// 将完整十六进制标识脱敏格式化为可读短码（如 `A1B2-C3D4`）。
pub fn format_short_hex(full_hex: &str) -> String {
    let upper: String = full_hex.chars().take(8).collect::<String>().to_uppercase();
    if upper.len() == 8 {
        format!("{}-{}", &upper[..4], &upper[4..])
    } else {
        upper
    }
}

/// 启动阶段执行一次全量历史分页扫描：同时统计总条数并收集未过期阅后即焚条目索引。
fn scan_history_once_for_startup<S: Store>(
    store: &S,
) -> RuntimeResult<(usize, BTreeMap<EventId, EphemeralTrackerEntry>)> {
    let mut total = 0usize;
    let mut ephemerals = BTreeMap::new();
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
        for item in &page.items {
            if let Some(exp) = item.ephemeral_expires_at_ms {
                ephemerals.insert(
                    item.event_id,
                    EphemeralTrackerEntry {
                        expires_at_ms: exp,
                        trimmed_text_sha256: None,
                    },
                );
            }
        }
        match page.next_cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    Ok((total, ephemerals))
}

/// 在启动或清理后分页统计既有本地历史条数（日常状态查询直接读原子计数）。
fn count_history_once<S: Store>(store: &S) -> RuntimeResult<usize> {
    let (total, _) = scan_history_once_for_startup(store)?;
    Ok(total)
}

/// 确保数据目录存在且在 Unix 平台上具备 `0700` 权限。
fn ensure_private_dir(dir: &Path) -> RuntimeResult<()> {
    if !dir.exists() {
        fs::create_dir_all(dir).map_err(|e| RuntimeError::Io(format!("创建数据目录失败: {e}")))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| RuntimeError::Io(format!("设置数据目录 0700 权限失败: {e}")))?;
    }
    Ok(())
}

/// 返回合法的 1x1 浅蓝色 PNG 演示字节，供无原生剪贴板接入前测试图片预览与复制。
fn demo_png_bytes() -> Vec<u8> {
    BASE64_STANDARD
        .decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==")
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use zclip_crypto::random_bytes;

    /// 创建测试专用临时目录并在作用域结束时自动清理。
    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "zclip_desktop_rt_{prefix}_{}",
                hex::encode(random_bytes::<6>())
            ));
            Self(path)
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn cold_start_capture_search_paginate_copy_and_delete() {
        let tmp = TempDirGuard::new("lifecycle");
        let copied_texts: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let copied_clone = Arc::clone(&copied_texts);

        let hooks = ExternalHooks {
            clipboard_writer: Some(Arc::new(move |_req, payload| {
                copied_clone
                    .lock()
                    .unwrap()
                    .push(payload.text.clone().unwrap_or_default());
                Ok(())
            })),
            ..Default::default()
        };

        let rt = DesktopRuntime::open_in_dir(tmp.0.clone(), hooks).expect("冷启动初始化应成功");

        // 1. 冷启动单机模式：零配对设备、零历史。
        let summary = rt.get_runtime_summary().expect("读取运行态摘要应成功");
        assert!(!summary.paused);
        assert_eq!(summary.history_count, 0);
        assert_eq!(summary.paired_device_count, 0);
        assert_eq!(summary.channel_status, SyncChannelStatus::LocalOnly);

        // 2. 写入 3 条不同类型剪贴板记录。
        let item1 = rt
            .add_demo_clipboard_item(DemoClipboardRequest {
                kind: Some(ContentKind::Text),
                text: Some("Rust 桌面端性能测试 Alpha".to_string()),
            })
            .expect("添加文本记录应成功");
        let item2 = rt
            .add_demo_clipboard_item(DemoClipboardRequest {
                kind: Some(ContentKind::Link),
                text: Some("https://zclip.local/docs".to_string()),
            })
            .expect("添加链接记录应成功");
        let item3 = rt
            .add_demo_clipboard_item(DemoClipboardRequest {
                kind: Some(ContentKind::ImagePng),
                text: None,
            })
            .expect("添加图片记录应成功");

        assert_eq!(rt.get_runtime_summary().unwrap().history_count, 3);

        // 3. 分页查询（limit = 2）与游标续扫。
        let page1 = rt
            .query_history(HistoryQueryRequest {
                limit: Some(2),
                ..Default::default()
            })
            .expect("第一页查询应成功");
        assert_eq!(page1.items.len(), 2);
        assert!(page1.next_cursor.is_some());

        let page2 = rt
            .query_history(HistoryQueryRequest {
                cursor: page1.next_cursor.clone(),
                limit: Some(2),
                ..Default::default()
            })
            .expect("第二页续扫应成功");
        assert_eq!(page2.items.len(), 1);
        assert!(page2.next_cursor.is_none());

        // 4. 大小写无关关键字搜索下推。
        let search_res = rt
            .query_history(HistoryQueryRequest {
                keyword: Some("alpha".to_string()),
                ..Default::default()
            })
            .expect("关键字检索应成功");
        assert_eq!(search_res.items.len(), 1);
        assert_eq!(search_res.items[0].event_id, item1.event_id);

        // 5. 图片详情按需转 data URL。
        let detail = rt
            .get_history_detail(&item3.event_id)
            .expect("读取图片详情应成功")
            .expect("图片记录应存在");
        assert!(detail
            .image_data_url
            .as_deref()
            .is_some_and(|s| s.starts_with("data:image/png;base64,")));

        // 6. 通过 SerialCopyQueue 串行复制并验证回调收到真实正文。
        let copy_res = rt
            .copy_history_item(&item2.event_id, 7)
            .await
            .expect("串行复制应成功");
        assert!(copy_res.ok);
        assert_eq!(copy_res.window_generation, 7);
        assert_eq!(
            copied_texts.lock().unwrap().as_slice(),
            &["https://zclip.local/docs".to_string()]
        );

        // 7. 删除单条与清空全部历史。
        assert!(rt
            .delete_history_item(&item1.event_id)
            .expect("删除单条应成功"));
        assert_eq!(rt.get_runtime_summary().unwrap().history_count, 2);

        let cleared = rt.clear_history().expect("清空历史应成功");
        assert_eq!(cleared, 2);
        assert_eq!(rt.get_runtime_summary().unwrap().history_count, 0);

        rt.shutdown().await;
    }

    #[tokio::test]
    async fn pause_resume_and_device_group_exit_preserve_history() {
        let tmp = TempDirGuard::new("pause_exit");
        let rt = DesktopRuntime::open_in_dir(tmp.0.clone(), ExternalHooks::default())
            .expect("初始化运行时应成功");

        let _ = rt
            .add_demo_clipboard_item(DemoClipboardRequest {
                kind: Some(ContentKind::Text),
                text: Some("保留的历史条目".to_string()),
            })
            .expect("添加历史应成功");

        // 暂停后禁止采集新记录。
        let paused_summary = rt.set_paused(true).expect("暂停同步应成功");
        assert!(paused_summary.paused);
        assert!(rt
            .add_demo_clipboard_item(DemoClipboardRequest {
                kind: Some(ContentKind::Text),
                text: Some("暂停态不应写入".to_string()),
            })
            .is_err());

        // 恢复后正常读取设备组，退组应生成新单机组并 100% 保留历史。
        let _ = rt.set_paused(false).expect("恢复同步应成功");
        let before = rt.get_device_group_info().expect("读取设备组信息应成功");
        let after = rt.exit_device_group().expect("退出设备组应成功");
        assert_ne!(before.self_membership_id, after.self_membership_id);
        assert_eq!(rt.get_runtime_summary().unwrap().history_count, 1);

        rt.shutdown().await;
    }

    #[tokio::test]
    async fn file_publish_materialize_pin_and_prune_gc() {
        let tmp = TempDirGuard::new("file_pin_prune");
        fs::create_dir_all(&tmp.0).unwrap();
        let src_file = tmp.0.join("sample_doc.txt");
        let content = vec![b'Z'; 300 * 1024];
        fs::write(&src_file, &content).unwrap();

        let copied_files = Arc::new(Mutex::new(Vec::<PathBuf>::new()));
        let copied_files_hook = Arc::clone(&copied_files);
        let hooks = ExternalHooks {
            clipboard_files_writer: Some(Arc::new(move |paths| {
                copied_files_hook
                    .lock()
                    .unwrap()
                    .extend(paths.iter().cloned());
                Ok(())
            })),
            ..ExternalHooks::default()
        };

        let rt = DesktopRuntime::open_in_dir(tmp.0.join("data"), hooks).unwrap();
        let (file_summary, _outbound) = rt.publish_local_files(vec![src_file]).unwrap();
        assert_eq!(file_summary.kind, ContentKind::File);
        assert_eq!(file_summary.file_count, 1);
        assert!(file_summary.files_ready_locally);

        let text_item = rt
            .add_demo_clipboard_item(DemoClipboardRequest {
                kind: Some(ContentKind::Text),
                text: Some("需要收藏置顶的条目".to_string()),
            })
            .unwrap();
        assert!(rt.set_history_pinned(&text_item.event_id, true).unwrap());

        // 仅查收藏项应只命中 text_item。
        let pinned_page = rt
            .query_history(HistoryQueryRequest {
                pinned_only: true,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(pinned_page.items.len(), 1);
        assert_eq!(pinned_page.items[0].event_id, text_item.event_id);

        // 复制文件条目触发还原并通过文件剪贴板回调写出本地路径。
        let copy_res = rt
            .copy_history_item(&file_summary.event_id, 1)
            .await
            .unwrap();
        assert!(copy_res.ok);
        let written = copied_files.lock().unwrap().clone();
        assert_eq!(written.len(), 1);
        assert_eq!(fs::read(&written[0]).unwrap(), content);

        // 磁盘统计应反映密文仓占用；保留收藏清空历史后孤立分块与 received 明文目录均应自动清理归零。
        assert!(rt.disk_usage_summary().unwrap().vault_bytes > 256 * 1024);
        let cleared = rt.clear_history_with_options(true).unwrap();
        assert_eq!(cleared, 1);
        assert_eq!(rt.disk_usage_summary().unwrap().vault_bytes, 0);
        assert_eq!(rt.get_runtime_summary().unwrap().history_count, 1);
        assert!(
            !written[0].exists(),
            "清空非收藏文件历史后 received/ 中对应明文副本必须被同步清理"
        );

        rt.shutdown().await;
    }

    #[tokio::test]
    async fn copy_file_reuses_verified_received_and_suppresses_self_write_loop() {
        let tmp = TempDirGuard::new("file_reuse_loop");
        fs::create_dir_all(&tmp.0).unwrap();
        let src_file = tmp.0.join("report.pdf");
        let content = b"PDF-self-write-dedup-content-2026".repeat(256);
        fs::write(&src_file, &content).unwrap();

        let copied_batches = Arc::new(Mutex::new(Vec::<Vec<PathBuf>>::new()));
        let batches_hook = Arc::clone(&copied_batches);
        let hooks = ExternalHooks {
            clipboard_files_writer: Some(Arc::new(move |paths| {
                batches_hook.lock().unwrap().push(paths.to_vec());
                Ok(())
            })),
            ..ExternalHooks::default()
        };

        let rt = DesktopRuntime::open_in_dir(tmp.0.join("data"), hooks).unwrap();
        let (file_summary, _) = rt.publish_local_files(vec![src_file.clone()]).unwrap();

        // 连续两次点击复制同一文件事件，必须复用同一个已校验还原路径，不产生 report (1).pdf。
        let res1 = rt
            .copy_history_item(&file_summary.event_id, 1)
            .await
            .unwrap();
        let res2 = rt
            .copy_history_item(&file_summary.event_id, 2)
            .await
            .unwrap();
        assert!(res1.ok && res2.ok);
        let batches = copied_batches.lock().unwrap().clone();
        assert_eq!(batches.len(), 2);
        assert_eq!(batches[0], batches[1]);
        assert!(batches[0][0].ends_with("report.pdf"));

        // 模拟剪贴板监听器回采刚刚自写的文件路径，应被自写守卫直接拦截不产生重复历史。
        let loop_res = rt
            .publish_captured_files("boot-a".to_string(), 42, batches[0].clone())
            .unwrap();
        assert!(loop_res.is_none());
        assert_eq!(rt.get_runtime_summary().unwrap().history_count, 1);

        // 同一 (boot_id, change_count) 再次上报应被检查点直接去重忽略。
        let dup_cp = rt
            .publish_captured_files("boot-a".to_string(), 42, vec![src_file])
            .unwrap();
        assert!(dup_cp.is_none());
        assert_eq!(rt.get_runtime_summary().unwrap().history_count, 1);

        // 删除该历史后 received/ 明文文件应一并清除。
        assert!(rt.delete_history_item(&file_summary.event_id).unwrap());
        assert!(!batches[0][0].exists());

        rt.shutdown().await;
    }

    #[tokio::test]
    async fn streaming_sha256_matches_zclip_crypto_and_update_display_name_syncs_meta() {
        let sample = b"ZClip streaming sha256 test payload across multiple blocks!".repeat(50);
        let mut s = StreamingSha256::new();
        for chunk in sample.chunks(17) {
            s.update(chunk);
        }
        assert_eq!(s.finalize(), zclip_crypto::sha256(&sample));

        let tmp = TempDirGuard::new("display_name");
        let rt = DesktopRuntime::open_in_dir(tmp.0.clone(), ExternalHooks::default()).unwrap();
        let (view, _) = rt
            .update_settings(UpdateSettingsRequest {
                device_name: Some("测试工作站 Pro".to_string()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(view.device_name, "测试工作站 Pro");
        assert_eq!(
            rt.engine().current_meta().unwrap().display_name,
            "测试工作站 Pro"
        );
        rt.shutdown().await;
    }

    #[tokio::test]
    async fn exit_device_group_broadcasts_with_pre_exit_targets() {
        let tmp = TempDirGuard::new("exit_targets");
        let recorded = Arc::new(Mutex::new(Vec::<(GroupId, Vec<MembershipId>, usize)>::new()));
        let rec_hook = Arc::clone(&recorded);
        let hooks = ExternalHooks {
            on_membership_broadcast: Some(Arc::new(move |gid, targets, recs| {
                rec_hook.lock().unwrap().push((gid, targets, recs.len()));
            })),
            ..ExternalHooks::default()
        };

        let rt = DesktopRuntime::open_in_dir(tmp.0.clone(), hooks).unwrap();
        let old_gid = rt.engine().current_group_id().unwrap();
        let _ = rt.exit_device_group().unwrap();
        let new_gid = rt.engine().current_group_id().unwrap();
        assert_ne!(old_gid, new_gid);

        {
            let calls = recorded.lock().unwrap();
            assert_eq!(calls.len(), 1);
            assert_eq!(calls[0].0, old_gid);
            assert_eq!(calls[0].2, 1);
        }

        rt.shutdown().await;
    }

    #[tokio::test]
    async fn history_note_and_plain_text_copy_work_end_to_end() {
        let tmp = TempDirGuard::new("note_and_plain_copy");
        let copied_texts: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let copied_clone = Arc::clone(&copied_texts);
        let hooks = ExternalHooks {
            clipboard_writer: Some(Arc::new(move |_req, payload| {
                copied_clone
                    .lock()
                    .unwrap()
                    .push(payload.text.clone().unwrap_or_default());
                Ok(())
            })),
            ..ExternalHooks::default()
        };

        let rt = DesktopRuntime::open_in_dir(tmp.0.clone(), hooks).unwrap();
        let captured = rt
            .capture_external_smart(LocalCaptureInput {
                boot_id: "boot-plain".to_string(),
                change_count: 1,
                payload: Some(ClipboardPayload::text(
                    "\r\n\u{FEFF}  第一行\u{200B}\r\n第二行\r\n   \r\n",
                    true,
                )),
                is_startup: false,
                is_hidden_or_unsupported: false,
            })
            .unwrap();
        let event_id = match captured {
            SmartCaptureOutcome::Captured { event_id, .. } => event_id.to_hex(),
            other => panic!("首次采集应入库，实际: {other:?}"),
        };

        // 设置与读取加密短备注（列表摘要与详情均需返回，且空白应归一为 None）。
        assert!(rt
            .set_history_note(&event_id, Some("  公司 VPN 入口  ".to_string()))
            .unwrap());
        let page = rt.query_history(HistoryQueryRequest::default()).unwrap();
        assert_eq!(page.items[0].note.as_deref(), Some("公司 VPN 入口"));
        let detail = rt.get_history_detail(&event_id).unwrap().unwrap();
        assert_eq!(detail.note.as_deref(), Some("公司 VPN 入口"));

        assert!(rt
            .set_history_note(&event_id, Some("   ".to_string()))
            .unwrap());
        assert_eq!(
            rt.get_history_detail(&event_id).unwrap().unwrap().note,
            None
        );

        // 纯文本模式复制应去除首尾空行与零宽字符、统一换行、保留行首缩进并保持自写防回环。
        let res = rt
            .copy_history_item_with_options(&event_id, 3, true)
            .await
            .unwrap();
        assert!(res.ok);
        assert_eq!(
            copied_texts.lock().unwrap().as_slice(),
            &["  第一行\n第二行".to_string()]
        );

        rt.shutdown().await;
    }

    #[tokio::test]
    async fn smart_capture_dedup_secret_guard_and_otp_ephemeral_purge() {
        let tmp = TempDirGuard::new("smart_capture_guard");
        let rt = DesktopRuntime::open_in_dir(tmp.0.clone(), ExternalHooks::default()).unwrap();

        // 1. 开启重复折叠（默认开启）：同内容二次采集应原地置顶而不新增条目。
        let first = rt
            .capture_external_smart(LocalCaptureInput {
                boot_id: "boot-smart".to_string(),
                change_count: 1,
                payload: Some(ClipboardPayload::text("重复折叠测试文本", true)),
                is_startup: false,
                is_hidden_or_unsupported: false,
            })
            .unwrap();
        let first_id = match first {
            SmartCaptureOutcome::Captured { event_id, .. } => event_id,
            other => panic!("首次采集应入库，实际: {other:?}"),
        };
        let second = rt
            .capture_external_smart(LocalCaptureInput {
                boot_id: "boot-smart".to_string(),
                change_count: 2,
                payload: Some(ClipboardPayload::text("重复折叠测试文本", true)),
                is_startup: false,
                is_hidden_or_unsupported: false,
            })
            .unwrap();
        assert_eq!(
            second,
            SmartCaptureOutcome::DeduplicatedBumped { event_id: first_id }
        );
        assert_eq!(rt.get_runtime_summary().unwrap().history_count, 1);

        // 2. 高危凭据守卫：LocalOnly 仅存本机不同步；Ignore 直接跳过不入库（运行期拼接合成测试样例）。
        let synthetic_ghp = format!("{}{}", "ghp_", "1234567890abcdef1234567890abcdef1234");
        let synthetic_aws = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
        let secret_res = rt
            .capture_external_smart(LocalCaptureInput {
                boot_id: "boot-smart".to_string(),
                change_count: 3,
                payload: Some(ClipboardPayload::text(synthetic_ghp, true)),
                is_startup: false,
                is_hidden_or_unsupported: false,
            })
            .unwrap();
        assert!(matches!(
            secret_res,
            SmartCaptureOutcome::Captured {
                outbound_task_count: 0,
                local_only_secret: true,
                ..
            }
        ));
        assert_eq!(rt.get_runtime_summary().unwrap().history_count, 2);

        rt.update_settings(UpdateSettingsRequest {
            secret_guard_policy: Some(zclip_core::SecretGuardPolicy::Ignore),
            otp_auto_expire_secs: Some(1),
            ..Default::default()
        })
        .unwrap();
        let ignored_res = rt
            .capture_external_smart(LocalCaptureInput {
                boot_id: "boot-smart".to_string(),
                change_count: 4,
                payload: Some(ClipboardPayload::text(synthetic_aws, true)),
                is_startup: false,
                is_hidden_or_unsupported: false,
            })
            .unwrap();
        assert!(matches!(
            ignored_res,
            SmartCaptureOutcome::IgnoredSensitiveSecret { .. }
        ));
        assert_eq!(rt.get_runtime_summary().unwrap().history_count, 2);

        // 3. 一次性验证码（OTP）带 1 秒阅后即焚：到期后自动彻底销毁并返回内容哈希。
        let otp_res = rt
            .capture_external_smart(LocalCaptureInput {
                boot_id: "boot-smart".to_string(),
                change_count: 5,
                payload: Some(ClipboardPayload::text("839201", true)),
                is_startup: false,
                is_hidden_or_unsupported: false,
            })
            .unwrap();
        let otp_id = match otp_res {
            SmartCaptureOutcome::Captured {
                event_id,
                ephemeral_expires_at_ms: Some(_),
                ..
            } => event_id,
            other => panic!("OTP 应带有阅后即焚到期时间，实际: {other:?}"),
        };
        assert_eq!(rt.get_runtime_summary().unwrap().history_count, 3);
        // 未到期前零清理。
        assert!(rt.purge_expired_ephemeral_if_due().unwrap().is_empty());

        tokio::time::sleep(Duration::from_millis(1100)).await;
        let purged = rt.purge_expired_ephemeral_if_due().unwrap();
        assert_eq!(purged.len(), 1);
        assert_eq!(purged[0].0, otp_id);
        assert_eq!(purged[0].1, Some(Digest32(zclip_crypto::sha256(b"839201"))));
        assert!(rt.get_history_detail(&otp_id.to_hex()).unwrap().is_none());
        assert_eq!(rt.get_runtime_summary().unwrap().history_count, 2);

        rt.shutdown().await;
    }

    #[tokio::test]
    async fn timed_pause_expiry_auto_resumes_and_notifies_hook() {
        let tmp = TempDirGuard::new("timed_pause");
        let hook_events = Arc::new(Mutex::new(Vec::<bool>::new()));
        let hook_clone = Arc::clone(&hook_events);
        let hooks = ExternalHooks {
            on_capture_paused_changed: Some(Arc::new(move |paused| {
                hook_clone.lock().unwrap().push(paused);
            })),
            ..ExternalHooks::default()
        };

        let rt = DesktopRuntime::open_in_dir(tmp.0.clone(), hooks).unwrap();
        // 日常无定时隐身时直接快路径返回 false。
        assert!(!rt.check_timed_pause_expiry().unwrap());

        let summary = rt.pause_sync_for_minutes(15).unwrap();
        assert!(summary.paused);
        assert!(summary.pause_until_ms.is_some());
        assert_eq!(hook_events.lock().unwrap().as_slice(), &[true]);

        // 传入 0 分钟应立即恢复并清除 pause_until_ms。
        let resumed_now = rt.pause_sync_for_minutes(0).unwrap();
        assert!(!resumed_now.paused);
        assert!(resumed_now.pause_until_ms.is_none());
        assert_eq!(hook_events.lock().unwrap().as_slice(), &[true, false]);

        // 设定短到期时间，验证到期后自动恢复并通知监听器。
        let shortly = current_unix_ms().saturating_add(40);
        let _ = rt.pause_sync_until_ms(shortly).unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(rt.check_timed_pause_expiry().unwrap());
        let after = rt.get_runtime_summary().unwrap();
        assert!(!after.paused);
        assert!(after.pause_until_ms.is_none());
        assert_eq!(
            hook_events.lock().unwrap().as_slice(),
            &[true, false, true, false]
        );

        rt.shutdown().await;
    }

    #[tokio::test]
    async fn paste_stack_enqueue_pop_auto_disable_and_clear() {
        let tmp = TempDirGuard::new("paste_stack");
        let rt = DesktopRuntime::open_in_dir(tmp.0.clone(), ExternalHooks::default()).unwrap();

        assert!(!rt.get_paste_stack_state().unwrap().enabled);
        let enabled_snap = rt.set_paste_stack_enabled(true).unwrap();
        assert!(enabled_snap.enabled);
        assert!(enabled_snap.items.is_empty());

        // 开启队列态采集两条记录应自动按 FIFO 入队。
        let _ = rt
            .capture_external_smart(LocalCaptureInput {
                boot_id: "boot-ps".to_string(),
                change_count: 1,
                payload: Some(ClipboardPayload::text("队列第一项", true)),
                is_startup: false,
                is_hidden_or_unsupported: false,
            })
            .unwrap();
        let _ = rt
            .capture_external_smart(LocalCaptureInput {
                boot_id: "boot-ps".to_string(),
                change_count: 2,
                payload: Some(ClipboardPayload::text("队列第二项", true)),
                is_startup: false,
                is_hidden_or_unsupported: false,
            })
            .unwrap();

        let summary = rt.get_runtime_summary().unwrap();
        assert!(summary.paste_stack_enabled);
        assert_eq!(summary.paste_stack_count, 2);

        // FIFO 弹出第一项后仍保持开启且剩余 1 项。
        let (first, rem1) = rt.pop_paste_stack_next().unwrap();
        assert_eq!(first.unwrap().preview, "队列第一项");
        assert_eq!(rem1, 1);
        assert!(rt.get_paste_stack_state().unwrap().enabled);

        // 弹出最后一项后剩余 0 项并自动优雅关闭队列模式。
        let (second, rem2) = rt.pop_paste_stack_next().unwrap();
        assert_eq!(second.unwrap().preview, "队列第二项");
        assert_eq!(rem2, 0);
        assert!(!rt.get_paste_stack_state().unwrap().enabled);

        // 再次开启并验证 clear 仅清空条目不关闭模式。
        rt.set_paste_stack_enabled(true).unwrap();
        rt.push_paste_stack_if_enabled(EventId::random(), "待清空条目".to_string());
        let cleared = rt.paste_stack_clear().unwrap();
        assert!(cleared.enabled);
        assert!(cleared.items.is_empty());

        rt.shutdown().await;
    }

    #[tokio::test]
    async fn load_history_image_png_guards_missing_and_non_image_entries() {
        let tmp = TempDirGuard::new("ocr_guard");
        let rt = DesktopRuntime::open_in_dir(tmp.0.clone(), ExternalHooks::default()).unwrap();

        // 不存在的事件或非法 eventId 必须报错保护。
        assert!(rt.load_history_image_png("not-hex").is_err());
        assert!(rt
            .load_history_image_png(&EventId::random().to_hex())
            .is_err());

        // 文本条目调用图片加载必须返回明确错误，不能传入空字节给 OCR。
        let text_item = rt
            .add_demo_clipboard_item(DemoClipboardRequest {
                kind: Some(ContentKind::Text),
                text: Some("纯文本条目不可 OCR".to_string()),
            })
            .unwrap();
        assert!(rt.load_history_image_png(&text_item.event_id).is_err());

        // 图片条目应返回合法 PNG 字节且可安全校验进入离线 OCR 入口。
        let img_item = rt
            .add_demo_clipboard_item(DemoClipboardRequest {
                kind: Some(ContentKind::ImagePng),
                text: None,
            })
            .unwrap();
        let png = rt.load_history_image_png(&img_item.event_id).unwrap();
        assert!(!png.is_empty());
        assert!(zclip_clipboard::recognize_image_offline(&[]).is_err());

        rt.shutdown().await;
    }

    #[tokio::test]
    async fn tofu_persist_and_enrollment_token_cleanup_do_not_trigger_relay_reload() {
        use std::sync::atomic::AtomicUsize;
        use zclip_crypto::auth::ServerIdentityKey;

        let tmp = TempDirGuard::new("tofu_and_enroll");
        let reload_calls = Arc::new(AtomicUsize::new(0));
        let reload_counter = Arc::clone(&reload_calls);
        let hooks = ExternalHooks {
            on_relay_config_changed: Some(Arc::new(move |_url, _has_pw| {
                reload_counter.fetch_add(1, Ordering::SeqCst);
            })),
            ..ExternalHooks::default()
        };

        let rt = DesktopRuntime::open_in_dir(tmp.0.clone(), hooks).unwrap();
        let url = "https://relay.zero-trust.example.com";
        let enroll_token = format!("{ENROLLMENT_TOKEN_PREFIX}one-time-secret");

        // 1. 用户配置中转地址与一次性注册码，正常触发 1 次重连钩子。
        let _ = rt
            .update_settings(UpdateSettingsRequest {
                relay_server_url: Some(url.to_string()),
                relay_password: Some(enroll_token),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(reload_calls.load(Ordering::SeqCst), 1);

        // 2. TOFU 首次观测到服务端公钥：落盘成功且严禁再次触发中转重连钩子。
        let server_key1 = ServerIdentityKey::generate();
        let server_key2 = ServerIdentityKey::generate();
        assert!(rt
            .persist_tofu_server_pubkey(url, server_key1.public_key_bytes())
            .unwrap());
        assert_eq!(reload_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            rt.current_settings()
                .unwrap()
                .relay_server_pubkey
                .as_deref(),
            Some(server_key1.public_key_hex().as_str())
        );

        // 已锁定后不得被二次 TOFU 静默覆盖，且不匹配 URL 亦忽略。
        assert!(!rt
            .persist_tofu_server_pubkey(url, server_key2.public_key_bytes())
            .unwrap());
        assert!(!rt
            .persist_tofu_server_pubkey("https://other.example.com", server_key2.public_key_bytes())
            .unwrap());
        assert_eq!(
            rt.current_settings()
                .unwrap()
                .relay_server_pubkey
                .as_deref(),
            Some(server_key1.public_key_hex().as_str())
        );

        // 3. 入白名单后清理一次性注册码：清空密码且不触发中转重连钩子。
        assert!(rt.clear_consumed_enrollment_token(url).unwrap());
        assert_eq!(reload_calls.load(Ordering::SeqCst), 1);
        assert_eq!(rt.current_settings().unwrap().relay_password, None);

        // 4. 普通实例密码不应被注册码清理逻辑误删。
        let _ = rt
            .update_settings(UpdateSettingsRequest {
                relay_password: Some("regular-instance-password".to_string()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(reload_calls.load(Ordering::SeqCst), 2);
        assert!(!rt.clear_consumed_enrollment_token(url).unwrap());
        assert_eq!(
            rt.current_settings().unwrap().relay_password.as_deref(),
            Some("regular-instance-password")
        );

        rt.shutdown().await;
    }
}
