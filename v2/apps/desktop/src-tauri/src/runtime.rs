//! 桌面端核心运行时模块（[`DesktopRuntime`]）。
//!
//! 职责边界：
//! - 统一管理数据目录（默认 `dirs::data_local_dir()/ZClip/v2`，支持 `ZCLIP_DATA_DIR` 覆盖）；
//! - 自动完成本机身份加载（不弹系统钥匙串）、加密 SQLite 初始化、共享同步引擎启动与有界串行复制队列初始化；
//! - 预留干净的外部剪贴板与网络注入回调钩子（[`ExternalHooks`]），便于后续主窗口零侵入接入
//!   `zclip-clipboard` 与 `zclip-net`；
//! - 为 Tauri IPC 命令层提供清晰、脱敏、可单元测试的业务接口。

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::{info, warn};
use zclip_core::{
    CaptureOutcome, CopyOutcome, CopyQueueError, CopyRequest, CoreError, InboundDecision,
    LocalCaptureInput, SerialCopyQueue, SyncEngine, SystemClock,
};
use zclip_crypto::identity::DeviceKeyMaterial;
use zclip_crypto::CryptoError;
use zclip_protocol::delivery::{ClipboardPayload, ContentKind, EncryptedEnvelope};
use zclip_protocol::membership::MembershipRecord;
use zclip_protocol::types::{EventId, GroupId, MembershipId, PlatformKind, MAX_DIRECT_FILE_BYTES};
use zclip_storage::{
    EncryptedFileVault, HistoryCursor, HistoryQuery, HistorySummary, SqliteStore, Store, StoreError,
};

use crate::settings::{
    DesktopSettings, DesktopSettingsView, SettingsError, SettingsStore, UpdateSettingsRequest,
};
use crate::sleep::{QuickHideAction, QuickHideReason, WindowLifecycleState, WindowStateSummary};

/// 环境变量名：用于测试或高级用户覆盖桌面端数据目录。
pub const DATA_DIR_ENV_KEY: &str = "ZCLIP_DATA_DIR";

/// 手动添加演示/测试剪贴板事件使用的虚拟启动代次标识。
const MANUAL_DEMO_BOOT_ID: &str = "desktop-manual-demo";

/// 外部系统剪贴板写入回调签名（预留给 `zclip-clipboard` 注入）。
pub type ClipboardWriterHook =
    Arc<dyn Fn(&CopyRequest, &ClipboardPayload) -> Result<(), String> + Send + Sync>;

/// 外部剪贴板监听器暂停/恢复通知钩子（预留给 `zclip-clipboard` 注入）。
pub type CaptureStateHook = Arc<dyn Fn(bool) + Send + Sync>;

/// 外部网络通道状态查询钩子（预留给 `zclip-net` 注入）。
pub type NetworkStatusHook = Arc<dyn Fn() -> SyncChannelStatus + Send + Sync>;

/// 外部成员记录广播钩子（预留给 `zclip-net` 在移除成员或退组时推送签名记录）。
pub type MembershipBroadcastHook = Arc<dyn Fn(GroupId, &[MembershipRecord]) + Send + Sync>;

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

/// ZClip v2 桌面端共享核心运行时。
pub struct DesktopRuntime {
    data_dir: PathBuf,
    file_vault: Arc<EncryptedFileVault>,
    received_files_dir: PathBuf,
    engine: Arc<SyncEngine<SqliteStore, SystemClock>>,
    copy_queue: SerialCopyQueue,
    settings_store: SettingsStore,
    settings: RwLock<DesktopSettings>,
    lifecycle: Mutex<WindowLifecycleState>,
    hooks: Arc<RwLock<ExternalHooks>>,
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

        // 4. 启动时仅执行一次分页计数初始化内存历史计数器，避免日常状态轮询反复全表扫描。
        let initial_history_count = count_history_once(&*store)?;

        let hooks_holder = Arc::new(RwLock::new(hooks));
        let engine_for_copy = Arc::clone(&engine);
        let hooks_for_copy = Arc::clone(&hooks_holder);
        let vault_for_copy = Arc::clone(&file_vault);
        let recv_dir_for_copy = received_files_dir.clone();

        // 5. 启动有界 FIFO 串行复制队列：写入系统剪贴板前先登记自身写入指纹防回环。
        let copy_writer = Arc::new(move |req: &CopyRequest, payload: &ClipboardPayload| {
            engine_for_copy
                .record_self_write(payload)
                .map_err(|e| format!("登记自身写入指纹失败: {e}"))?;

            if payload.kind == ContentKind::File {
                let manifest = payload
                    .file_manifest
                    .as_ref()
                    .ok_or_else(|| "文件历史记录缺少传输清单".to_string())?;
                if !vault_for_copy.has_all_chunks(manifest) {
                    return Err("文件尚未下载到本地，请先点击「下载文件」".to_string());
                }
                let sub_dir = recv_dir_for_copy.join(&req.event_id.to_hex()[..12]);
                let local_paths = vault_for_copy
                    .materialize_files(manifest, &sub_dir)
                    .map_err(|e| format!("还原本地文件失败: {e}"))?;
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
                writer(req, payload)?;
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
            settings_store,
            settings: RwLock::new(settings),
            lifecycle: Mutex::new(lifecycle),
            hooks: hooks_holder,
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

    /// 接入外部原生剪贴板采集事件（预留给 `zclip-clipboard` 直接回调）。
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

    /// 接入外部网络入站端到端加密信封（预留给 `zclip-net` 直接回调）。
    pub fn receive_external_envelope(
        &self,
        envelope: &EncryptedEnvelope,
        is_backfill: bool,
    ) -> RuntimeResult<InboundDecision> {
        let decision = self.engine.receive_envelope(envelope, is_backfill)?;
        if !decision.is_duplicate {
            self.history_count.fetch_add(1, Ordering::Relaxed);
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
                let files_ready = if item.kind == ContentKind::File {
                    self.engine
                        .get_history_entry(&item.event_id)
                        .ok()
                        .flatten()
                        .and_then(|e| e.payload.file_manifest)
                        .is_some_and(|m| self.file_vault.has_all_chunks(&m))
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

    /// 通过有界串行复制队列执行单条历史记录的按需解密与写入。
    pub async fn copy_history_item(
        &self,
        event_id_hex: &str,
        window_generation: u64,
    ) -> RuntimeResult<CopyItemResultDto> {
        let event_id = parse_event_id(event_id_hex)?;
        let ticket = self.copy_queue.enqueue(event_id, window_generation)?;
        let outcome: CopyOutcome = ticket.wait().await?;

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

    /// 删除单条本地历史记录并自动回收孤立加密文件分块（不影响设备组安全状态与防重放记录）。
    pub fn delete_history_item(&self, event_id_hex: &str) -> RuntimeResult<bool> {
        let event_id = parse_event_id(event_id_hex)?;
        let deleted = self.engine.delete_history(&event_id)?;
        if deleted {
            let _ = self
                .history_count
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |c| {
                    Some(c.saturating_sub(1))
                });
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

    /// 按选项清空本地历史（`keep_pinned == true` 时保留全部收藏项）并回收孤立加密文件分块。
    pub fn clear_history_with_options(&self, keep_pinned: bool) -> RuntimeResult<usize> {
        let cleared = self.engine.clear_history_with_options(keep_pinned)?;
        if let Ok(remaining) = count_history_once(self.engine.store().as_ref()) {
            self.history_count.store(remaining, Ordering::Relaxed);
        } else if !keep_pinned {
            self.history_count.store(0, Ordering::Relaxed);
        }
        if let Ok(keep) = self.engine.list_referenced_file_digests() {
            let _ = self.file_vault.gc_unreferenced(&keep);
        }
        Ok(cleared)
    }

    /// 按当前保留策略清理过期及超限未收藏历史，并回收孤立加密分块文件。
    pub fn prune_history_and_gc(&self) -> RuntimeResult<PruneResultDto> {
        let settings = self.current_settings()?;
        let max_items = (settings.max_history_items > 0).then_some(settings.max_history_items);
        let max_age_ms = (settings.max_history_days > 0)
            .then_some(u64::from(settings.max_history_days) * 24 * 60 * 60 * 1000);
        let removed_ids = self.engine.prune_history(max_items, max_age_ms)?;
        if !removed_ids.is_empty() {
            if let Ok(remaining) = count_history_once(self.engine.store().as_ref()) {
                self.history_count.store(remaining, Ordering::Relaxed);
            }
        }
        let keep = self.engine.list_referenced_file_digests()?;
        let removed_chunks = self.file_vault.gc_unreferenced(&keep)?;
        let vault_bytes_after = self.file_vault.disk_usage_bytes()?;
        Ok(PruneResultDto {
            removed_history: removed_ids.len(),
            removed_chunks,
            vault_bytes_after,
        })
    }

    /// 统计当前本地 SQLite 加密库与加密文件分块仓的磁盘占用。
    pub fn disk_usage_summary(&self) -> RuntimeResult<CacheUsageDto> {
        let mut sqlite_bytes = 0u64;
        for fname in ["zclip.sqlite", "zclip.sqlite-wal", "zclip.sqlite-shm"] {
            if let Ok(meta) = fs::metadata(self.data_dir.join(fname)) {
                sqlite_bytes = sqlite_bytes.saturating_add(meta.len());
            }
        }
        let vault_bytes = self.file_vault.disk_usage_bytes()?;
        Ok(CacheUsageDto {
            sqlite_bytes,
            vault_bytes,
            total_bytes: sqlite_bytes.saturating_add(vault_bytes),
            history_count: self.history_count.load(Ordering::Relaxed),
        })
    }

    /// 切换同步暂停或恢复状态，并通知外部剪贴板采集钩子。
    pub fn set_paused(&self, paused: bool) -> RuntimeResult<RuntimeSummaryDto> {
        self.engine.set_paused(paused, None)?;
        let hook = self
            .hooks
            .read()
            .map_err(|_| RuntimeError::LockPoisoned)?
            .on_capture_paused_changed
            .clone();
        if let Some(cb) = hook {
            cb(paused);
        }
        self.get_runtime_summary()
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

        let broadcast = self
            .hooks
            .read()
            .map_err(|_| RuntimeError::LockPoisoned)?
            .on_membership_broadcast
            .clone();
        if let Some(cb) = broadcast {
            cb(group_id, std::slice::from_ref(&record));
        }

        self.get_device_group_info()
    }

    /// 移除同步组内指定对端成员，并通过预留网络钩子广播签名删除记录。
    pub fn remove_group_member(
        &self,
        membership_id_hex: &str,
    ) -> RuntimeResult<DeviceGroupInfoDto> {
        let target_mid = MembershipId::from_hex(membership_id_hex).ok_or_else(|| {
            RuntimeError::InvalidArgument("成员 membershipId 格式无效".to_string())
        })?;
        let group_id = self.engine.current_group_id()?;
        let (record, _outcome) = self.engine.remove_member(target_mid)?;

        let broadcast = self
            .hooks
            .read()
            .map_err(|_| RuntimeError::LockPoisoned)?
            .on_membership_broadcast
            .clone();
        if let Some(cb) = broadcast {
            cb(group_id, std::slice::from_ref(&record));
        }

        self.get_device_group_info()
    }

    /// 主动退出当前同步组并回到全新单机创世组（100% 保留本机历史记录）。
    pub fn exit_device_group(&self) -> RuntimeResult<DeviceGroupInfoDto> {
        let old_group_id = self.engine.current_group_id()?;
        let (record, _outcome) = self.engine.exit_group()?;

        let broadcast = self
            .hooks
            .read()
            .map_err(|_| RuntimeError::LockPoisoned)?
            .on_membership_broadcast
            .clone();
        if let Some(cb) = broadcast {
            cb(old_group_id, std::slice::from_ref(&record));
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

    /// 合并补丁并持久化加密设置，同时同步窗口休眠/固定状态与可选中转钩子。
    ///
    /// 返回 `(脱敏设置视图, 若休眠策略变更影响隐藏态浮窗则返回需执行的动作)`。
    pub fn update_settings(
        &self,
        patch: UpdateSettingsRequest,
    ) -> RuntimeResult<(DesktopSettingsView, QuickHideAction)> {
        let mut next = self.current_settings()?;
        let mut relay_changed = false;
        let mut excluded_changed = false;
        let mut p2p_changed = false;

        if let Some(name) = patch.device_name {
            next.device_name = name;
        }
        if let Some(theme) = patch.theme {
            next.theme = theme;
        }
        if let Some(glass) = patch.glass_enabled {
            next.glass_enabled = glass;
        }
        if let Some(shortcut) = patch.quick_shortcut {
            next.quick_shortcut = shortcut;
        }
        if let Some(pinned) = patch.quick_pinned {
            next.quick_pinned = pinned;
        }
        if let Some(mode) = patch.sleep_mode {
            next.apply_sleep_mode(mode);
        }
        if let Some(url) = patch.relay_server_url {
            next.relay_server_url = if url.trim().is_empty() {
                None
            } else {
                Some(url)
            };
            relay_changed = true;
        }
        if patch.clear_relay_password {
            next.relay_password = None;
            relay_changed = true;
        } else if let Some(pw) = patch.relay_password {
            if !pw.trim().is_empty() {
                next.relay_password = Some(pw);
                relay_changed = true;
            }
        }
        if let Some(auto_start) = patch.auto_start {
            next.auto_start = auto_start;
        }
        if let Some(notifications_enabled) = patch.notifications_enabled {
            next.notifications_enabled = notifications_enabled;
        }
        if let Some(excluded_apps) = patch.excluded_apps {
            next.excluded_apps = excluded_apps;
            excluded_changed = true;
        }
        if let Some(max_history_items) = patch.max_history_items {
            next.max_history_items = max_history_items;
        }
        if let Some(max_history_days) = patch.max_history_days {
            next.max_history_days = max_history_days;
        }
        if let Some(max_cache_mb) = patch.max_cache_mb {
            next.max_cache_mb = max_cache_mb;
        }
        if let Some(p2p_enabled) = patch.p2p_enabled {
            next.p2p_enabled = p2p_enabled;
            p2p_changed = true;
        }
        if let Some(stun_servers) = patch.stun_servers {
            next.stun_servers = stun_servers;
            p2p_changed = true;
        }
        if let Some(auto_dl_mb) = patch.auto_download_relay_file_mb {
            next.auto_download_relay_file_mb = auto_dl_mb;
        }

        next.normalize_and_validate()?;
        self.settings_store.save(&next)?;

        {
            let mut guard = self
                .settings
                .write()
                .map_err(|_| RuntimeError::LockPoisoned)?;
            *guard = next.clone();
        }

        // 将本机展示名称同步写入核心引擎运行元数据（不影响检查点与序号）。
        if let Ok(mut meta) = self.engine.current_meta() {
            if meta.display_name != next.device_name {
                meta.display_name = next.device_name.clone();
                if let Err(err) = self.engine.store().save_meta(&meta) {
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

        if excluded_changed {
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

        if p2p_changed {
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

        if relay_changed {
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

    /// 读取运行态总览（包含窗口状态、历史条数、已配对设备数与同步通道状态）。
    pub fn get_runtime_summary(&self) -> RuntimeResult<RuntimeSummaryDto> {
        let meta = self.engine.current_meta()?;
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

        Ok(RuntimeSummaryDto {
            device_name: settings.device_name,
            device_short_id: format_short_hex(&self.engine.device_id().to_hex()),
            paused: meta.paused,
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

    /// 优雅关闭后台有界复制队列，释放后台协程避免资源泄漏。
    pub async fn shutdown(&self) {
        self.copy_queue.shutdown().await;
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
        image_width: item.image_width,
        image_height: item.image_height,
        file_count: item.file_count,
        total_file_bytes: item.total_file_bytes,
        primary_file_name: item.primary_file_name,
        files_ready_locally,
    }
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

/// 在启动阶段分页统计既有本地历史条数（仅执行一次，后续通过原子计数增量维护）。
fn count_history_once<S: Store>(store: &S) -> RuntimeResult<usize> {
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

        // 磁盘统计应反映密文仓占用；保留收藏清空历史后孤立分块应自动 GC 清零。
        assert!(rt.disk_usage_summary().unwrap().vault_bytes > 256 * 1024);
        let cleared = rt.clear_history_with_options(true).unwrap();
        assert_eq!(cleared, 1);
        assert_eq!(rt.disk_usage_summary().unwrap().vault_bytes, 0);
        assert_eq!(rt.get_runtime_summary().unwrap().history_count, 1);

        rt.shutdown().await;
    }
}
