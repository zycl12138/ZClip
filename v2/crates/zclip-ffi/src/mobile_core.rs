//! 移动端主应用核心门面模块（[`MobileCore`]）。
//!
//! 职责边界：
//! - 统一管理共享数据目录内的私有密钥文件（`identity.key`）、应用层加密数据库（`store.sqlite`）、
//!   加密文件分块仓（`blobs/`）与可选中转加密配置（`mobile_relay.cbor`）；
//! - 将平台强制限定为 [`MobilePlatform::Android`] 或 [`MobilePlatform::Ios`]，确保
//!   `supports_auto_write() == false`，移动端永久禁止自动覆写系统剪贴板；
//! - 提供文本 / 链接 / PNG / 流式分块文件收发、按需拉取还原、收藏/删除/清理/裁剪、成员审批与退组、
//!   局域网/跨网双签配对与按需单次同步（`sync_now`，无闲置常驻重线程）。

use std::fmt;
use std::fs;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use zclip_core::{
    Clock, CoreError, InboundDecision, MembershipMergeOutcome, PeerDispatchError, SyncEngine,
    SystemClock, Transport,
};
use zclip_crypto::auth::{format_server_pubkey_short_fingerprint, parse_server_pubkey_hex};
use zclip_crypto::canonical::{from_canonical_cbor, to_canonical_cbor};
use zclip_crypto::e2ee::LocalStorageCipher;
use zclip_crypto::identity::DeviceKeyMaterial;
use zclip_crypto::Zeroizing;
use zclip_net::{
    file_chunk_handler_from_vault, invitee_run_relay_pairing, inviter_run_relay_pairing,
    open_relay_pairing_invite, HybridTransport, LanHandlers, LanInviteCode, LanNode, LanTransport,
    NetError, RelayClient, RelayClientConfig, RelayInboundHandlers, RelayInviteCode,
    RelayTransport, DEFAULT_RELAY_PAIRING_POLL_INTERVAL, DEFAULT_RELAY_TIMEOUT_MS,
    RELAY_INVITE_PREFIX,
};
use zclip_protocol::delivery::{
    format_file_manifest_label, ClipboardPayload, ContentKind, EncryptedEnvelope,
    FileTransferManifest,
};
use zclip_protocol::membership::{MemberInfo, MembershipRecord};
use zclip_protocol::relay::StageFileChunkSpec;
use zclip_protocol::types::{
    DeviceId, EventId, GroupId, MembershipId, PlatformKind, DEFAULT_RELAY_MAX_FILE_BYTES,
    MAX_DIRECT_FILE_BYTES, MAX_EVENT_TTL_MS,
};
use zclip_storage::{
    EncryptedFileVault, HistoryCursor, HistoryEntry, HistoryPage, HistoryQuery, HistorySummary,
    SqliteStore, Store, StoreError,
};

use crate::{FfiError, FfiResult};

/// 共享数据目录内的本机私有密钥文件名。
pub const IDENTITY_KEY_FILE: &str = "identity.key";

/// 共享数据目录内的应用层加密 SQLite 文件名。
pub const STORE_DB_FILE: &str = "store.sqlite";

/// 共享数据目录内的加密文件分块仓子目录名。
pub const FILE_VAULT_DIR: &str = "blobs";

/// 移动端加密中转配置文件名。
pub const MOBILE_RELAY_CONFIG_FILE: &str = "mobile_relay.cbor";

/// 移动端加密中转配置派生用途标识。
const MOBILE_RELAY_PURPOSE: &str = "mobile_relay_settings";

/// 移动端加密中转配置 AAD 绑定上下文。
const MOBILE_RELAY_AAD: &[u8] = b"zclip:mobile:relay:v1";

/// 单次统计待发任务时的有界扫描上限，兼顾准确性与移动端低内存预算。
const MAX_PENDING_OUTBOX_SCAN: usize = 4096;

/// 单次按需同步最大扫描出站任务数量。
const MAX_SYNC_FLUSH_BATCH: usize = 64;

/// 单页离线补收最大条数。
const BACKFILL_PAGE_LIMIT: usize = 50;

/// 离线补收最多翻页轮次。
const MAX_BACKFILL_PAGES: usize = 20;

/// 快捷指令 / 快捷磁贴快速同步单次请求超时（毫秒）。
const QUICK_RELAY_TIMEOUT_MS: u64 = 5_000;

/// 快捷指令 / 快捷磁贴尝试建立 WS 连接的最大等待时间（毫秒）。
const QUICK_WS_CONNECT_TIMEOUT_MS: u64 = 1_500;

/// 快捷指令 / 快捷磁贴单次出站快速刷新最大任务数。
const MAX_QUICK_FLUSH_BATCH: usize = 16;

/// 快捷指令 / 快捷磁贴轻量补收最大翻页轮次。
const MAX_QUICK_BACKFILL_PAGES: usize = 4;

/// 快捷拉取查找最新非文件记录时的每页扫描条数与最大翻页次数。
const QUICK_PULL_SCAN_PAGE_LIMIT: usize = 20;
const MAX_QUICK_PULL_SCAN_PAGES: usize = 5;

/// 默认跨网配对邀请有效期（秒）。
pub const DEFAULT_MOBILE_PAIR_TTL_SECS: u64 = 300;

/// 默认跨网配对等待超时（秒）。
pub const DEFAULT_MOBILE_PAIR_TIMEOUT_SECS: u64 = 300;

/// `Option<[u8; 32]>` 以 64 位小写十六进制字符串持久化到加密 `mobile_relay.cbor` 的编解码模块。
mod opt_hex_pubkey {
    use serde::{Deserialize, Deserializer, Serializer};
    use zclip_crypto::auth::parse_server_pubkey_hex;

    /// 将可选 32 字节公钥编码为可选 64 位小写十六进制字符串。
    pub fn serialize<S>(val: &Option<[u8; 32]>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match val {
            Some(bytes) => serializer.serialize_some(&hex::encode(bytes)),
            None => serializer.serialize_none(),
        }
    }

    /// 将可选 64 位十六进制字符串解码并校验为合法 Ed25519 公钥。
    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<[u8; 32]>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let opt = Option::<String>::deserialize(deserializer)?;
        match opt {
            None => Ok(None),
            Some(raw) if raw.trim().is_empty() => Ok(None),
            Some(raw) => parse_server_pubkey_hex(&raw)
                .map(Some)
                .map_err(serde::de::Error::custom),
        }
    }
}

/// 移动端远程密文中转配置（自定义 `Debug` 严格隐藏密码，仅输出服务端公钥短指纹）。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileRelayConfig {
    /// 远程自建中转服务基础地址（如 `https://relay.example.com`）。
    pub url: String,
    /// 自建中转实例连接密码或一次性注册码（允许为空字符串，支持白名单设备免密认证；严禁写入日志）。
    #[serde(default)]
    pub password: String,
    /// 可选的已钉扎或 TOFU 锁定的服务端 Ed25519 长期身份公钥（以 64 位 hex 加密落盘）。
    #[serde(default, with = "opt_hex_pubkey")]
    pub server_pubkey: Option<[u8; 32]>,
}

impl fmt::Debug for MobileRelayConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let server_fp = self
            .server_pubkey
            .as_ref()
            .map(format_server_pubkey_short_fingerprint);
        f.debug_struct("MobileRelayConfig")
            .field("url", &self.url)
            .field("password", &"[REDACTED]")
            .field("server_fingerprint", &server_fp)
            .finish()
    }
}

/// 移动端平台类别（严格限定为不支持自动覆写系统剪贴板的移动平台）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MobilePlatform {
    /// Android 移动端（前台接收与系统分享入口，手动复制）。
    Android,
    /// iOS 移动端（前台接收与低内存 Share Extension，手动复制）。
    Ios,
}

impl MobilePlatform {
    /// 映射为协议层平台枚举，并保证 `supports_auto_write()` 恒为 `false`。
    pub fn into_platform_kind(self) -> PlatformKind {
        match self {
            Self::Android => PlatformKind::Android,
            Self::Ios => PlatformKind::Ios,
        }
    }

    /// 由 C ABI 平台码解析移动端平台（`1 = Android`，`2 = iOS`）。
    pub fn from_code(code: i32) -> FfiResult<Self> {
        match code {
            1 => Ok(Self::Android),
            2 => Ok(Self::Ios),
            _ => Err(FfiError::InvalidArgument(format!(
                "不支持的移动端平台码: {code}（仅支持 1=Android、2=iOS）"
            ))),
        }
    }

    /// 转换为 C ABI 平台码。
    pub fn as_code(self) -> i32 {
        match self {
            Self::Android => 1,
            Self::Ios => 2,
        }
    }
}

/// 移动端设备与同步状态脱敏摘要（严禁包含私钥、中转密码或剪贴板明文）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileDeviceSummary {
    /// 脱敏后的本机设备标识（仅展示首尾摘要片段）。
    pub device_id_masked: String,
    /// 当前活跃同步组标识（十六进制）。
    pub current_group_id_hex: String,
    /// 本机在当前组中的入组标识（十六进制）。
    pub self_membership_id_hex: String,
    /// 移动端平台类别。
    pub platform: MobilePlatform,
    /// 本机展示名称。
    pub display_name: String,
    /// 当前同步组有效成员总数（含本机自身）。
    pub active_member_count: usize,
    /// 当前同步组待审批隔离成员数。
    #[serde(default)]
    pub quarantined_member_count: usize,
    /// 当前同步是否处于暂停状态。
    pub paused: bool,
    /// 当前尚未送达且未过期的出站待发任务数（含分享扩展遗留任务）。
    pub pending_outbox_count: usize,
    /// 加密文件缓存仓磁盘占用字节数。
    #[serde(default)]
    pub file_vault_bytes: u64,
    /// 是否已配置远程密文中转。
    #[serde(default)]
    pub relay_configured: bool,
    /// 已钉扎或 TOFU 锁定的远程中转服务端公钥短指纹（未锁定时为 `None`）。
    #[serde(default)]
    pub relay_server_fingerprint: Option<String>,
}

/// 移动端历史条目按需解密后的完整详情（仅在用户点击查看或复制时读取）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileHistoryDetail {
    /// 事件唯一标识（十六进制）。
    pub event_id_hex: String,
    /// 事件创建时间戳（Unix 毫秒）。
    pub created_at_ms: u64,
    /// 事件绝对过期时间戳（Unix 毫秒）。
    pub expires_at_ms: u64,
    /// 内容类型。
    pub kind: ContentKind,
    /// 是否已收藏置顶。
    #[serde(default)]
    pub pinned: bool,
    /// 文本或链接正文（图片场景下为简短尺寸说明）。
    pub text: Option<String>,
    /// PNG 图片的 Base64 编码内容（仅图片类型存在，按需编码）。
    pub image_png_base64: Option<String>,
    /// 图片宽度（像素）。
    pub image_width: Option<u32>,
    /// 图片高度（像素）。
    pub image_height: Option<u32>,
    /// 文件条目数（非文件类型为 0）。
    #[serde(default)]
    pub file_count: usize,
    /// 文件总字节数（非文件类型为 0）。
    #[serde(default)]
    pub total_file_bytes: u64,
    /// 文件展示名称列表（非文件类型为空数组）。
    #[serde(default)]
    pub files: Vec<String>,
    /// 文件分块是否已全部在本地密文仓就绪（非文件类型恒为 `true`）。
    #[serde(default)]
    pub files_ready_locally: bool,
    /// 脱敏后的来源设备标识。
    pub source_device_id_masked: String,
    /// 是否由本机产生。
    pub is_local: bool,
    /// 是否为启动采集内容。
    pub is_startup: bool,
    /// 是否为离线补收内容。
    pub is_backfill: bool,
}

impl MobileHistoryDetail {
    /// 由完整解密历史记录构造移动端详情视图。
    pub(crate) fn from_history_entry(entry: HistoryEntry, vault: &EncryptedFileVault) -> Self {
        let image_png_base64 = entry
            .payload
            .image_png
            .as_deref()
            .map(|bytes| BASE64_STANDARD.encode(bytes));
        let (file_count, total_file_bytes, files, files_ready_locally) =
            match entry.payload.file_manifest.as_ref() {
                Some(manifest) => (
                    manifest.files.len(),
                    manifest.total_size_bytes,
                    manifest
                        .files
                        .iter()
                        .map(|f| f.relative_name.clone())
                        .collect(),
                    vault.has_all_chunks(manifest),
                ),
                None => (0, 0, Vec::new(), true),
            };
        Self {
            event_id_hex: entry.event_id.to_hex(),
            created_at_ms: entry.created_at_ms,
            expires_at_ms: entry.expires_at_ms,
            kind: entry.kind,
            pinned: entry.pinned,
            text: entry.payload.text,
            image_png_base64,
            image_width: entry.payload.image_width,
            image_height: entry.payload.image_height,
            file_count,
            total_file_bytes,
            files,
            files_ready_locally,
            source_device_id_masked: mask_device_id(&entry.source_device_id),
            is_local: entry.is_local,
            is_startup: entry.is_startup,
            is_backfill: entry.is_backfill,
        }
    }
}

/// 移动端发送文件执行结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileSendFileReport {
    /// 新建文件事件的 32 位十六进制标识。
    pub event_id_hex: String,
    /// 文件条目数。
    pub file_count: usize,
    /// 文件原始总字节数。
    pub total_size_bytes: u64,
    /// 生成的密文分块总数。
    pub chunk_count: usize,
    /// 人类可读文件摘要。
    pub summary: String,
    /// 文件名列表。
    pub files: Vec<String>,
    /// 生成的待发目标设备数量。
    pub queued_targets: usize,
    /// 是否已将加密分块预上传至远程中转。
    pub uploaded_to_relay: bool,
}

/// 移动端按需还原文件执行结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileMaterializeFileReport {
    /// 对应事件十六进制标识。
    pub event_id_hex: String,
    /// 还原落盘的本地文件绝对路径列表。
    pub paths: Vec<String>,
    /// 还原文件总字节数。
    pub total_size_bytes: u64,
    /// 本次按需从远程中转下载的加密分块数量。
    pub downloaded_chunks: usize,
}

/// 移动端清理历史与垃圾回收汇总。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobilePruneReport {
    /// 清理删除的历史条数。
    pub pruned_count: usize,
    /// 回收的孤立加密文件分块数。
    pub reclaimed_chunks: usize,
    /// `gc_storage` 清理的过期/终态存储行数。
    pub gc_storage_rows: usize,
    /// 清理后的文件密文仓磁盘占用字节数。
    pub file_vault_bytes: u64,
}

/// 移动端同步组活跃成员视图。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileActiveMemberView {
    /// 32 位十六进制入组标识。
    pub membership_id_hex: String,
    /// 脱敏设备标识。
    pub device_id_masked: String,
    /// 设备展示名称。
    pub display_name: String,
    /// 是否为本机。
    pub is_self: bool,
}

/// 移动端待审批隔离成员视图。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileQuarantinedMemberView {
    /// 32 位十六进制入组标识。
    pub membership_id_hex: String,
    /// 脱敏设备标识。
    pub device_id_masked: String,
    /// 设备展示名称。
    pub display_name: String,
    /// 原邀请人入组标识。
    pub inviter_membership_id_hex: String,
    /// 邀请创建时间戳（Unix 毫秒）。
    pub created_at_ms: u64,
}

/// 移动端成员列表总览。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileMembersReport {
    /// 当前同步组标识（十六进制）。
    pub group_id_hex: String,
    /// 本机入组标识（十六进制）。
    pub self_membership_id_hex: String,
    /// 活跃成员列表（本机排在首位）。
    pub active_members: Vec<MobileActiveMemberView>,
    /// 待审批隔离成员列表。
    pub quarantined_members: Vec<MobileQuarantinedMemberView>,
}

/// 移动端成员审批/移除操作结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileMembershipActionReport {
    /// 目标入组标识（十六进制）。
    pub target_membership_id_hex: String,
    /// 联动终止的待发任务数。
    pub revoked_outbox_tasks: usize,
    /// 操作后的活跃成员总数。
    pub active_member_count: usize,
    /// 操作后的隔离成员总数。
    pub quarantined_member_count: usize,
}

/// 移动端生成的跨网配对邀请信息。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileRelayInviteInfo {
    /// 完整 `zclip-relay://...` 一次性端到端加密邀请码。
    pub invite_code: String,
    /// 6 位核对短码。
    pub short_code: String,
    /// 中转服务器基础地址。
    pub relay_url: String,
    /// 邀请过期时间戳（Unix 毫秒）。
    pub expires_at_ms: u64,
}

/// 移动端邀请方完成跨网配对后的结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobilePairInviteCompleted {
    /// 新加入对端的入组标识。
    pub peer_membership_id_hex: String,
    /// 新加入对端的脱敏设备标识。
    pub peer_device_id_masked: String,
    /// 新加入对端的展示名称。
    pub peer_display_name: String,
    /// 当前同步组标识。
    pub group_id_hex: String,
    /// 配对完成后组内活跃成员总数。
    pub active_member_count: usize,
}

/// 移动端扫码/输入配对码入组完成结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobilePairJoinReport {
    /// 加入后的同步组标识。
    pub group_id_hex: String,
    /// 本机获得的新入组标识。
    pub assigned_membership_id_hex: String,
    /// 邀请方入组标识。
    pub inviter_membership_id_hex: String,
    /// 加入后的活跃成员总数。
    pub active_member_count: usize,
    /// 切换组时终止的旧组活跃出站任务数。
    pub revoked_old_group_tasks: usize,
}

/// 移动端按需单次同步执行结果汇总。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileSyncReport {
    /// 本轮处理的出站任务数。
    pub attempted: usize,
    /// 对端验签确认送达的任务数。
    pub delivered: usize,
    /// 中转暂存等待离线拉取的任务数。
    pub staged_on_server: usize,
    /// 可重试网络失败任务数。
    pub retryable_failed: usize,
    /// 触发安全阻断的任务数。
    pub security_blocked: usize,
    /// 过期终结任务数。
    pub expired: usize,
    /// 撤销终结任务数。
    pub revoked: usize,
    /// 分页离线补收新增落盘历史条数。
    pub backfilled: usize,
}

/// 移动端快捷指令 / 快捷磁贴一键加密发送并快速出站同步报告（严禁包含剪贴板明文）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileQuickPushReport {
    /// 新建剪贴板事件的 32 位十六进制标识。
    pub event_id_hex: String,
    /// 自动识别并加密入库的内容类型（`text` 或 `link`）。
    pub kind: ContentKind,
    /// 本次写入 `outbox` 的待发对端设备数（单机模式下为 0）。
    pub queued_targets: usize,
    /// 是否执行了有界快速出站同步。
    pub synced: bool,
    /// 本次快速同步已获对端签名确认送达的任务数。
    pub delivered: usize,
    /// 本次快速同步已暂存至远程中转等待对端拉取的任务数。
    pub staged_on_server: usize,
    /// 本次快速同步因网络暂不可达需后续重试的任务数。
    pub retryable_failed: usize,
    /// 本次快速同步触发安全阻断的任务数。
    pub security_blocked: usize,
}

/// 移动端快捷指令 / 快捷磁贴按用户显式触发拉取的最新非文件记录结果。
///
/// 安全约束：
/// - `explicit_user_action` 固定为 `true`，明确标识明文仅随用户主动触发的快捷指令/磁贴返回；
/// - Rust 共享内核绝不自动覆写移动端系统剪贴板，是否写入由宿主在当前用户显式动作内完成；
/// - 自定义 [`fmt::Debug`] 隐藏 `text` 与 `image_png_base64`，防止任何调试日志意外泄露明文。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileQuickPullResult {
    /// 对应事件的 32 位十六进制标识。
    pub event_id_hex: String,
    /// 事件创建时间戳（Unix 毫秒）。
    pub created_at_ms: u64,
    /// 内容类型（仅非文件类型：`text` / `link` / `image_png`）。
    pub kind: ContentKind,
    /// 截断后的展示摘要。
    pub preview_summary: String,
    /// 按用户显式请求解密出的文本或链接正文（图片场景下为尺寸说明或空）。
    pub text: Option<String>,
    /// 图片类型的 Base64 PNG 数据（非图片为 `None`）。
    pub image_png_base64: Option<String>,
    /// 图片像素宽度（非图片为 `None`）。
    pub image_width: Option<u32>,
    /// 图片像素高度（非图片为 `None`）。
    pub image_height: Option<u32>,
    /// 脱敏后的来源设备标识。
    pub source_device_id_masked: String,
    /// 是否由本机产生。
    pub is_local: bool,
    /// 显式用户触发标记（恒为 `true`，与后台同步严格区分）。
    pub explicit_user_action: bool,
    /// 拉取前是否成功执行了轻量补收同步。
    pub synced_before_pull: bool,
    /// 拉取前本次补收新增落盘的记录数。
    pub backfilled_count: usize,
}

impl fmt::Debug for MobileQuickPullResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MobileQuickPullResult")
            .field("event_id_hex", &self.event_id_hex)
            .field("created_at_ms", &self.created_at_ms)
            .field("kind", &self.kind)
            .field("has_text", &self.text.is_some())
            .field("has_image_png", &self.image_png_base64.is_some())
            .field("source_device_id_masked", &self.source_device_id_masked)
            .field("is_local", &self.is_local)
            .field("explicit_user_action", &self.explicit_user_action)
            .field("synced_before_pull", &self.synced_before_pull)
            .field("backfilled_count", &self.backfilled_count)
            .finish()
    }
}

/// 移动端主应用共享内核门面。
///
/// 内部封装应用层加密 [`SqliteStore`]、[`SyncEngine`] 与流式加密 [`EncryptedFileVault`]，
/// 不常驻重型后台线程池，所有网络配对与单次同步按需启动轻量化运行时并在返回前立即释放。
pub struct MobileCore {
    data_dir: PathBuf,
    engine: Arc<SyncEngine<SqliteStore, SystemClock>>,
    vault: Arc<EncryptedFileVault>,
    platform: MobilePlatform,
    relay_config: Arc<RwLock<Option<MobileRelayConfig>>>,
    pending_relay_invite: Mutex<Option<RelayInviteCode>>,
    send_lock: Mutex<()>,
}

impl MobileCore {
    /// 打开或初始化移动端共享数据目录，自动加载/生成 `identity.key`、`store.sqlite`、`blobs/` 与可选加密中转配置。
    pub fn open(
        data_dir: impl AsRef<Path>,
        platform: MobilePlatform,
        display_name: impl Into<String>,
    ) -> FfiResult<Self> {
        let dir = data_dir.as_ref().to_path_buf();
        let display_name = validate_display_name(display_name.into())?;
        let engine = Arc::new(open_mobile_engine(&dir, platform, display_name)?);
        // 运行期强断言移动端平台禁止自动覆写系统剪贴板。
        if engine.platform().supports_auto_write() {
            return Err(FfiError::SecurityInvariantViolation(
                "移动端内核禁止开启自动写入剪贴板能力".to_string(),
            ));
        }
        let vault = Arc::new(EncryptedFileVault::open(dir.join(FILE_VAULT_DIR))?);
        let relay = load_encrypted_relay_config(&dir, engine.key_material().storage_master_key());

        Ok(Self {
            data_dir: dir,
            engine,
            vault,
            platform,
            relay_config: Arc::new(RwLock::new(relay)),
            pending_relay_invite: Mutex::new(None),
            send_lock: Mutex::new(()),
        })
    }

    /// 返回当前运行所在的移动端平台类别。
    pub fn platform(&self) -> MobilePlatform {
        self.platform
    }

    /// 返回底层同步引擎不可变引用（供上层配对、成员同步与网络传输适配层调用）。
    pub fn engine(&self) -> &SyncEngine<SqliteStore, SystemClock> {
        &self.engine
    }

    /// 返回加密文件分块仓不可变引用。
    pub fn vault(&self) -> &EncryptedFileVault {
        &self.vault
    }

    /// 返回当前已配置的远程中转配置副本（未配置时返回 `None`）。
    pub fn relay_config(&self) -> Option<MobileRelayConfig> {
        self.relay_config.read().ok().and_then(|g| g.clone())
    }

    /// 返回当前已钉扎或 TOFU 锁定的远程中转服务端公钥短指纹（未锁定时返回 `None`）。
    pub fn relay_server_fingerprint(&self) -> Option<String> {
        self.relay_config()
            .and_then(|c| c.server_pubkey)
            .map(|pk| format_server_pubkey_short_fingerprint(&pk))
    }

    /// 统一构造移动端远程密文中转客户端，透传服务端钉扎公钥与设备备注名，
    /// 并注册 TOFU 回调在首次验签服务端公钥时自动加密持久化到 `mobile_relay.cbor`。
    fn build_relay_client(
        &self,
        relay_cfg: &MobileRelayConfig,
        keys: Arc<DeviceKeyMaterial>,
        timeout_ms: u64,
    ) -> FfiResult<RelayClient> {
        let device_label = self
            .engine
            .current_meta()
            .ok()
            .map(|m| m.display_name)
            .filter(|s| !s.is_empty());
        let client_cfg = RelayClientConfig {
            base_url: relay_cfg.url.clone(),
            instance_password: relay_cfg.password.clone(),
            request_timeout_ms: timeout_ms,
            expected_server_pubkey: relay_cfg.server_pubkey,
            device_label,
            pairing_grant: None,
        };
        let relay_state = Arc::clone(&self.relay_config);
        let data_dir = self.data_dir.clone();
        let master_key = Zeroizing::new(*self.engine.key_material().storage_master_key());
        let expected_url = relay_cfg.url.clone();

        let client = RelayClient::new(client_cfg, keys)?.with_on_server_pubkey_observed(Arc::new(
            move |observed_pk| {
                let updated = {
                    let Ok(mut guard) = relay_state.write() else {
                        return;
                    };
                    match guard.as_mut() {
                        Some(cfg) if cfg.url == expected_url && cfg.server_pubkey.is_none() => {
                            cfg.server_pubkey = Some(observed_pk);
                            Some(cfg.clone())
                        }
                        _ => None,
                    }
                };
                if let Some(cfg) = updated {
                    let _ = save_encrypted_relay_config(&data_dir, &master_key, Some(&cfg));
                }
            },
        ));
        Ok(client)
    }

    /// 获取本机脱敏设备摘要、成员概览、文件缓存占用、中转配置态、暂停态与待发任务数量。
    pub fn device_summary(&self) -> FfiResult<MobileDeviceSummary> {
        let meta = self.engine.current_meta()?;
        let group_state = self.engine.active_group_state()?;
        let pending_outbox_count = self.pending_outbox_count()?;
        let file_vault_bytes = self.vault.disk_usage_bytes()?;
        let relay_cfg = self.relay_config();
        let relay_configured = relay_cfg.is_some();
        let relay_server_fingerprint = relay_cfg
            .and_then(|c| c.server_pubkey)
            .map(|pk| format_server_pubkey_short_fingerprint(&pk));

        Ok(MobileDeviceSummary {
            device_id_masked: mask_device_id(&self.engine.device_id()),
            current_group_id_hex: meta.current_group_id.to_hex(),
            self_membership_id_hex: meta.self_membership_id.to_hex(),
            platform: self.platform,
            display_name: meta.display_name,
            active_member_count: group_state.active_members.len(),
            quarantined_member_count: group_state.quarantined_adds.len(),
            paused: meta.paused,
            pending_outbox_count,
            file_vault_bytes,
            relay_configured,
            relay_server_fingerprint,
        })
    }

    /// 手机端主动发送纯文本，原子落盘加密历史并在有对端设备时生成加密待发任务。
    pub fn send_text(&self, text: String) -> FfiResult<EventId> {
        let payload = build_text_payload(text)?;
        let (event_id, _) = self.send_payload_serialized(payload)?;
        Ok(event_id)
    }

    /// 手机端主动发送链接，原子落盘加密历史并在有对端设备时生成加密待发任务。
    pub fn send_link(&self, url: String) -> FfiResult<EventId> {
        let payload = build_link_payload(url)?;
        let (event_id, _) = self.send_payload_serialized(payload)?;
        Ok(event_id)
    }

    /// 手机端主动发送 PNG 图片，原子落盘加密历史并在有对端设备时生成加密待发任务。
    pub fn send_image_png(
        &self,
        png_bytes: Vec<u8>,
        width: u32,
        height: u32,
    ) -> FfiResult<EventId> {
        let payload = build_image_png_payload(png_bytes, width, height)?;
        let (event_id, _) = self.send_payload_serialized(payload)?;
        Ok(event_id)
    }

    /// 手机端流式分块加密发送一个或多个本地文件（256 KiB 分块、≤ 500 MiB），
    /// 若已配置中转且加密分块总字节 ≤ 50 MiB 则自动按需预上传中转分块。
    pub fn send_files(&self, paths: &[PathBuf]) -> FfiResult<MobileSendFileReport> {
        if paths.is_empty() {
            return Err(FfiError::InvalidArgument(
                "至少需要提供一个待发送的文件路径".to_string(),
            ));
        }

        let (
            event_id,
            manifest,
            summary,
            file_count,
            total_size_bytes,
            chunk_count,
            files,
            queued_targets,
            expires_at_ms,
        ) = {
            let _guard = self
                .send_lock
                .lock()
                .map_err(|_| FfiError::LockPoisoned("移动端发送操作锁中毒".to_string()))?;
            if self.engine.is_paused()? {
                return Err(FfiError::Core(CoreError::InvalidState(
                    "同步处于暂停状态，禁止发送文件".to_string(),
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
            let manifest_clone = sealed.manifest.clone();

            let payload = ClipboardPayload::files(sealed.manifest, sealed.thumbnail_png, false);
            let queued_targets = match self.engine.publish_local_payload(event_id, payload) {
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
                event_id,
                manifest_clone,
                summary,
                file_count,
                total_size_bytes,
                chunk_count,
                files,
                queued_targets,
                expires_at_ms,
            )
        };

        // 若有对端且已配置中转且加密分块总量 ≤ 50 MiB，按需上送中转加密分块（网络不可达时不回滚本地落盘）。
        let uploaded_to_relay = if queued_targets > 0 {
            self.try_stage_file_chunks_to_relay(event_id, &manifest, expires_at_ms)
                .unwrap_or(false)
        } else {
            false
        };

        Ok(MobileSendFileReport {
            event_id_hex: event_id.to_hex(),
            file_count,
            total_size_bytes,
            chunk_count,
            summary,
            files,
            queued_targets,
            uploaded_to_relay,
        })
    }

    /// 校验并还原指定文件事件到本地 `out_dir`；若本地密文仓缺失分块则自动从远程中转按需拉取校验后落盘。
    pub fn materialize_file(
        &self,
        event_id: EventId,
        out_dir: &Path,
    ) -> FfiResult<MobileMaterializeFileReport> {
        let entry = self
            .engine
            .get_history_entry(&event_id)?
            .ok_or_else(|| FfiError::InvalidArgument("目标历史记录不存在".to_string()))?;
        if entry.kind != ContentKind::File {
            return Err(FfiError::InvalidArgument(
                "目标历史记录不是文件类型".to_string(),
            ));
        }
        let manifest = entry.payload.file_manifest.ok_or_else(|| {
            FfiError::Storage(StoreError::Corrupted(
                "文件历史条目缺少加密文件清单".to_string(),
            ))
        })?;

        let mut downloaded_chunks = 0usize;
        if !self.vault.has_all_chunks(&manifest) {
            let missing = self.vault.missing_chunks(&manifest);
            let relay_cfg = self.relay_config().ok_or_else(|| {
                FfiError::Net(NetError::NetworkRetryable(
                    "本地缺失加密文件分块且未配置远程中转，无法下载".to_string(),
                ))
            })?;
            let keys = self.load_identity_keys()?;
            let self_mid = self.engine.self_membership_id()?;
            let vault = Arc::clone(&self.vault);
            let client = self.build_relay_client(&relay_cfg, keys, DEFAULT_RELAY_TIMEOUT_MS)?;

            downloaded_chunks = run_current_thread_async(async move {
                let mut count = 0usize;
                for (_file_idx, chunk) in missing {
                    let bytes = client
                        .download_file_chunk(self_mid, event_id, chunk.ciphertext_digest)
                        .await?;
                    vault.write_chunk(&chunk.ciphertext_digest, &bytes)?;
                    count = count.saturating_add(1);
                }
                Ok::<usize, FfiError>(count)
            })?;
        }

        let total_size_bytes = manifest.total_size_bytes;
        let restored_paths = self.vault.materialize_files(&manifest, out_dir)?;
        let paths = restored_paths
            .into_iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();

        Ok(MobileMaterializeFileReport {
            event_id_hex: event_id.to_hex(),
            paths,
            total_size_bytes,
            downloaded_chunks,
        })
    }

    /// 按类型、关键字与游标分页查询加密历史轻量摘要列表（不含图片原始字节，兼容原 4 参签名）。
    pub fn query_history(
        &self,
        kind: Option<ContentKind>,
        keyword: Option<String>,
        cursor: Option<HistoryCursor>,
        limit: usize,
    ) -> FfiResult<HistoryPage> {
        self.query_history_with_options(kind, keyword, false, cursor, limit)
    }

    /// 按类型、关键字、收藏置顶过滤与游标分页查询加密历史轻量摘要列表。
    pub fn query_history_with_options(
        &self,
        kind: Option<ContentKind>,
        keyword: Option<String>,
        pinned_only: bool,
        cursor: Option<HistoryCursor>,
        limit: usize,
    ) -> FfiResult<HistoryPage> {
        let query = HistoryQuery {
            kind,
            keyword,
            pinned_only,
            cursor,
            limit,
        };
        Ok(self.engine.query_history(&query)?)
    }

    /// 零额外查库判断轻量历史摘要关联的文件分块是否已全部在本地密文仓就绪（非文件类型恒为 `true`）。
    pub fn is_summary_files_ready(&self, item: &HistorySummary) -> bool {
        if item.kind != ContentKind::File {
            return true;
        }
        item.file_chunk_digests
            .iter()
            .all(|digest| self.vault.has_chunk(digest))
    }

    /// 按需解密并读取单条完整历史详情（包含全文、Base64 PNG 或文件清单供用户点击复制/还原）。
    pub fn get_history_detail(&self, event_id: EventId) -> FfiResult<Option<MobileHistoryDetail>> {
        let entry = self.engine.get_history_entry(&event_id)?;
        Ok(entry.map(|e| MobileHistoryDetail::from_history_entry(e, &self.vault)))
    }

    /// 接收并验证入站端到端加密信封，同时强制校验移动端绝不触发自动写入系统剪贴板。
    pub fn receive_inbound_envelope(
        &self,
        envelope: &EncryptedEnvelope,
        is_backfill: bool,
    ) -> FfiResult<InboundDecision> {
        let decision = self.engine.receive_envelope(envelope, is_backfill)?;
        // 双重防线：除协议层 PlatformKind 限制外，移动端门面再次强制核验不得自动覆写剪贴板。
        if decision.should_auto_write || decision.auto_write_payload.is_some() {
            return Err(FfiError::SecurityInvariantViolation(
                "移动端禁止对入站事件触发系统剪贴板自动写入".to_string(),
            ));
        }
        Ok(decision)
    }

    /// 统计当前活跃未过期的出站待发任务数（供主 App 启动时检查分享扩展遗留待发队列）。
    pub fn pending_outbox_count(&self) -> FfiResult<usize> {
        let now_ms = SystemClock::new().now_ms();
        let pending = self
            .engine
            .store()
            .list_pending_outbox(now_ms, MAX_PENDING_OUTBOX_SCAN)?;
        Ok(pending.len())
    }

    /// 设置或取消单条历史记录的收藏置顶状态。
    pub fn set_history_pinned(&self, event_id: EventId, pinned: bool) -> FfiResult<bool> {
        Ok(self.engine.set_history_pinned(&event_id, pinned)?)
    }

    /// 删除单条本地剪贴板历史并同步回收孤立加密文件分块与无引用 `event_blobs`。
    pub fn delete_history(&self, event_id: EventId) -> FfiResult<bool> {
        let deleted = self.engine.delete_history(&event_id)?;
        if deleted {
            self.gc_vault_and_storage();
        }
        Ok(deleted)
    }

    /// 清空全部本地剪贴板历史（含收藏项）并回收孤立密文分块与过期存储。
    pub fn clear_history(&self) -> FfiResult<usize> {
        self.clear_history_with_options(false)
    }

    /// 按选项清空本地历史（`keep_pinned == true` 时保留收藏项）并同步回收孤立分块。
    pub fn clear_history_with_options(&self, keep_pinned: bool) -> FfiResult<usize> {
        let cleared = self.engine.clear_history_with_options(keep_pinned)?;
        self.gc_vault_and_storage();
        Ok(cleared)
    }

    /// 按保留条数与最长天数清理过期未收藏历史，并同步执行 `gc_storage` 与密文仓孤立分块 GC。
    pub fn prune_history(
        &self,
        max_items: Option<usize>,
        max_age_ms: Option<u64>,
    ) -> FfiResult<MobilePruneReport> {
        let pruned_ids = self.engine.prune_history(max_items, max_age_ms)?;
        let gc_storage_rows = self.engine.gc_storage(0)?;
        let keep = self.engine.list_referenced_file_digests()?;
        let reclaimed_chunks = self.vault.gc_unreferenced_with_grace(&keep, 0)?;
        let file_vault_bytes = self.vault.disk_usage_bytes()?;

        Ok(MobilePruneReport {
            pruned_count: pruned_ids.len(),
            reclaimed_chunks,
            gc_storage_rows,
            file_vault_bytes,
        })
    }

    /// 切换同步暂停或恢复状态，返回更新后的暂停开关值。
    pub fn set_paused(&self, paused: bool) -> FfiResult<bool> {
        let meta = self.engine.set_paused(paused, None)?;
        Ok(meta.paused)
    }

    /// 列出当前同步组全部活跃成员与待审批隔离成员。
    pub fn list_members(&self) -> FfiResult<MobileMembersReport> {
        let meta = self.engine.current_meta()?;
        let state = self.engine.active_group_state()?;
        let self_mid = meta.self_membership_id;

        let mut active_members: Vec<MobileActiveMemberView> = state
            .active_members
            .values()
            .map(|m| MobileActiveMemberView {
                membership_id_hex: m.membership_id.to_hex(),
                device_id_masked: mask_device_id(&m.device_id()),
                display_name: m.display_name.clone(),
                is_self: m.membership_id == self_mid,
            })
            .collect();
        active_members.sort_by(|a, b| {
            b.is_self
                .cmp(&a.is_self)
                .then_with(|| a.display_name.cmp(&b.display_name))
                .then_with(|| a.membership_id_hex.cmp(&b.membership_id_hex))
        });

        let mut quarantined_members: Vec<MobileQuarantinedMemberView> = state
            .quarantined_adds
            .values()
            .map(|q| MobileQuarantinedMemberView {
                membership_id_hex: q.record.membership_id.to_hex(),
                device_id_masked: mask_device_id(&DeviceId(q.record.subject.device_id)),
                display_name: q.record.display_name.clone(),
                inviter_membership_id_hex: q.record.inviter_membership_id.to_hex(),
                created_at_ms: q.record.created_at_ms,
            })
            .collect();
        quarantined_members.sort_by_key(|q| q.created_at_ms);

        Ok(MobileMembersReport {
            group_id_hex: meta.current_group_id.to_hex(),
            self_membership_id_hex: self_mid.to_hex(),
            active_members,
            quarantined_members,
        })
    }

    /// 审批通过处于隔离态的待确认成员，并在配置中转时尽力广播签名审批记录。
    pub fn approve_member(&self, target: MembershipId) -> FfiResult<MobileMembershipActionReport> {
        let group_id = self.engine.current_group_id()?;
        let self_mid = self.engine.self_membership_id()?;
        let self_proof = self.engine.self_membership_record().ok();
        let (record, outcome) = self.engine.approve_quarantined_member(target)?;
        let after = self.engine.active_group_state()?;
        let targets: Vec<MembershipId> = after
            .peer_members(&self_mid)
            .into_iter()
            .map(|m| m.membership_id)
            .collect();
        self.try_broadcast_membership_via_relay(
            group_id,
            self_mid,
            self_proof,
            targets,
            vec![record],
        );

        Ok(MobileMembershipActionReport {
            target_membership_id_hex: target.to_hex(),
            revoked_outbox_tasks: outcome.revoked_outbox_tasks,
            active_member_count: after.active_members.len(),
            quarantined_member_count: after.quarantined_adds.len(),
        })
    }

    /// 从当前同步组移除指定成员并立即终止其活跃出站任务，同时在修改前抓取对端列表并尽力广播移除记录。
    pub fn remove_member(&self, target: MembershipId) -> FfiResult<MobileMembershipActionReport> {
        let group_id = self.engine.current_group_id()?;
        let self_mid = self.engine.self_membership_id()?;
        let self_proof = self.engine.self_membership_record().ok();
        let pre_state = self.engine.active_group_state()?;
        let targets: Vec<MembershipId> = pre_state
            .peer_members(&self_mid)
            .into_iter()
            .map(|m| m.membership_id)
            .collect();

        let (record, outcome) = self.engine.remove_member(target)?;
        let after = self.engine.active_group_state()?;
        self.try_broadcast_membership_via_relay(
            group_id,
            self_mid,
            self_proof,
            targets,
            vec![record],
        );

        Ok(MobileMembershipActionReport {
            target_membership_id_hex: target.to_hex(),
            revoked_outbox_tasks: outcome.revoked_outbox_tasks,
            active_member_count: after.active_members.len(),
            quarantined_member_count: after.quarantined_adds.len(),
        })
    }

    /// 主动退出当前同步组，终止旧组活跃出站任务并重置为单机创世组（保留全部本地历史），并尽力向原组成员广播退组记录。
    pub fn exit_group(&self) -> FfiResult<MembershipMergeOutcome> {
        let old_group_id = self.engine.current_group_id()?;
        let old_self_mid = self.engine.self_membership_id()?;
        let old_self_proof = self.engine.self_membership_record().ok();
        let pre_state = self.engine.active_group_state()?;
        let targets: Vec<MembershipId> = pre_state
            .peer_members(&old_self_mid)
            .into_iter()
            .map(|m| m.membership_id)
            .collect();

        let (record, outcome) = self.engine.exit_group()?;
        self.try_broadcast_membership_via_relay(
            old_group_id,
            old_self_mid,
            old_self_proof,
            targets,
            vec![record],
        );
        Ok(outcome)
    }

    /// 配置或清空远程密文中转连接信息（允许密码留空以支持白名单设备免密接入，加密落盘 `mobile_relay.cbor`）。
    ///
    /// 当 `url` 与当前已保存地址一致时，自动保留此前已钉扎或 TOFU 锁定的服务端公钥。
    pub fn configure_relay(
        &self,
        url: Option<String>,
        password: Option<String>,
    ) -> FfiResult<bool> {
        self.configure_relay_pinned(url, password, None)
    }

    /// 配置或清空远程密文中转连接信息与可选服务端 Ed25519 钉扎公钥（64 位十六进制）。
    ///
    /// - `url` 为 `None` 或空串时清空配置；
    /// - `password` 允许为 `None` 或空串（支持 `allowlist` 模式下已入白名单设备纯 Ed25519 免密认证）；
    /// - `server_pubkey_hex` 为 `Some(64hex)` 时显式校验并钉扎公钥；为 `Some("")` 时主动清除已有钉扎；
    ///   为 `None` 且中转地址未变更时保留既有钉扎公钥。
    pub fn configure_relay_pinned(
        &self,
        url: Option<String>,
        password: Option<String>,
        server_pubkey_hex: Option<String>,
    ) -> FfiResult<bool> {
        enum PubkeyAction {
            PreserveIfSameUrl,
            Clear,
            Pin([u8; 32]),
        }

        let url_clean = url.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        let pw_clean = password
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let pubkey_action = match server_pubkey_hex {
            None => PubkeyAction::PreserveIfSameUrl,
            Some(raw) if raw.trim().is_empty() => PubkeyAction::Clear,
            Some(raw) => {
                let pk = parse_server_pubkey_hex(&raw).map_err(|_| {
                    FfiError::InvalidArgument(
                        "server_pubkey_hex 必须为合法的 64 位十六进制 Ed25519 服务端公钥"
                            .to_string(),
                    )
                })?;
                PubkeyAction::Pin(pk)
            }
        };

        let existing = self.relay_config();
        let new_cfg = match url_clean {
            None => {
                if pw_clean.is_some() || matches!(pubkey_action, PubkeyAction::Pin(_)) {
                    return Err(FfiError::InvalidArgument(
                        "配置远程中转或钉扎服务端公钥时必须提供有效的 url".to_string(),
                    ));
                }
                None
            }
            Some(url) => {
                let valid_scheme = url.starts_with("https://")
                    || url.starts_with("http://")
                    || url.starts_with("wss://")
                    || url.starts_with("ws://");
                if !valid_scheme {
                    return Err(FfiError::InvalidArgument(
                        "中转地址必须以 http://、https://、ws:// 或 wss:// 开头".to_string(),
                    ));
                }
                let server_pubkey = match pubkey_action {
                    PubkeyAction::Pin(pk) => Some(pk),
                    PubkeyAction::Clear => None,
                    PubkeyAction::PreserveIfSameUrl => existing
                        .as_ref()
                        .filter(|cfg| cfg.url == url)
                        .and_then(|cfg| cfg.server_pubkey),
                };
                Some(MobileRelayConfig {
                    url,
                    password: pw_clean.unwrap_or_default(),
                    server_pubkey,
                })
            }
        };

        save_encrypted_relay_config(
            &self.data_dir,
            self.engine.key_material().storage_master_key(),
            new_cfg.as_ref(),
        )?;

        let configured = new_cfg.is_some();
        let mut guard = self
            .relay_config
            .write()
            .map_err(|_| FfiError::LockPoisoned("中转配置读写锁中毒".to_string()))?;
        *guard = new_cfg;
        Ok(configured)
    }

    /// 自动识别 `zclip-lan://` 与 `zclip-relay://` 配对邀请码并执行端到端加密双签入组。
    ///
    /// 跨网配对支持无密码 `PairingGrant` 自动准入，并自动将邀请码携带或首次验签确认的服务端公钥钉扎落盘。
    pub fn join_pairing_code(
        &self,
        code: &str,
        relay_password: Option<String>,
    ) -> FfiResult<MobilePairJoinReport> {
        let trimmed = code.trim();
        if trimmed.is_empty() {
            return Err(FfiError::InvalidArgument("配对邀请码不能为空".to_string()));
        }

        let keys = self.load_identity_keys()?;
        let meta = self.engine.current_meta()?;

        if trimmed.starts_with(RELAY_INVITE_PREFIX) {
            let invite = RelayInviteCode::decode_string(trimmed)?;
            let password_opt = relay_password
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    self.relay_config()
                        .map(|c| c.password.trim().to_string())
                        .filter(|s| !s.is_empty())
                });

            let relay_url_for_save = invite.relay_url.clone();
            let pw_for_save = password_opt.clone();
            let invite_server_pub = invite.server_identity_pub;
            let display_name = meta.display_name.clone();

            let mut client_cfg = invite
                .to_invitee_relay_config(Some(display_name.clone()), DEFAULT_RELAY_TIMEOUT_MS);
            if let Some(pw) = password_opt {
                client_cfg.instance_password = pw;
            }
            if client_cfg.expected_server_pubkey.is_none() {
                client_cfg.expected_server_pubkey = self
                    .relay_config()
                    .filter(|c| c.url == relay_url_for_save)
                    .and_then(|c| c.server_pubkey);
            }

            let observed_pub = Arc::new(Mutex::new(None::<[u8; 32]>));
            let observed_pub_cb = Arc::clone(&observed_pub);
            let client = RelayClient::new(client_cfg, Arc::clone(&keys))?
                .with_on_server_pubkey_observed(Arc::new(move |pk| {
                    if let Ok(mut slot) = observed_pub_cb.lock() {
                        *slot = Some(pk);
                    }
                }));

            let (completed, client_pinned) = run_current_thread_async(async move {
                let res = invitee_run_relay_pairing(
                    &client,
                    &invite,
                    &keys,
                    display_name,
                    DEFAULT_RELAY_PAIRING_POLL_INTERVAL,
                    Duration::from_secs(DEFAULT_MOBILE_PAIR_TIMEOUT_SECS),
                )
                .await?;
                Ok::<_, FfiError>((res, client.pinned_server_pubkey()))
            })?;

            let joined = self.engine.join_group_with_records(
                &completed.group_records,
                completed.assigned_membership_id,
            )?;

            // 将邀请码自带或握手观测到的服务端长期公钥加密钉扎持久化，防止后续接入遭中间人劫持。
            let pinned_pub = invite_server_pub
                .or_else(|| observed_pub.lock().ok().and_then(|g| *g))
                .or(client_pinned);
            let pinned_hex = pinned_pub.map(hex::encode);
            if self.relay_config().is_none() {
                let _ =
                    self.configure_relay_pinned(Some(relay_url_for_save), pw_for_save, pinned_hex);
            } else if let (Some(existing), Some(pk_hex)) = (self.relay_config(), pinned_hex) {
                if existing.url == relay_url_for_save && existing.server_pubkey.is_none() {
                    let _ = self.configure_relay_pinned(
                        Some(existing.url),
                        if existing.password.is_empty() {
                            None
                        } else {
                            Some(existing.password)
                        },
                        Some(pk_hex),
                    );
                }
            }

            let after = self.engine.active_group_state()?;
            return Ok(MobilePairJoinReport {
                group_id_hex: joined.current_group_id.to_hex(),
                assigned_membership_id_hex: joined.self_membership_id.to_hex(),
                inviter_membership_id_hex: completed.inviter_membership_id.to_hex(),
                active_member_count: after.active_members.len(),
                revoked_old_group_tasks: joined.revoked_old_group_tasks,
            });
        }

        let invite = LanInviteCode::decode_string(trimmed)?;
        let engine = Arc::clone(&self.engine);
        let vault = Arc::clone(&self.vault);
        let self_mid = meta.self_membership_id;
        let display_name = meta.display_name.clone();

        let completed = run_current_thread_async(async move {
            let handlers = build_mobile_lan_handlers(engine, vault);
            let lan_node = LanNode::bind(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                keys,
                self_mid,
                handlers,
            )
            .await?;
            let res = lan_node.pair_with_lan_invite(&invite, &display_name).await;
            lan_node.shutdown().await;
            Ok::<_, FfiError>(res?)
        })?;

        let joined = self
            .engine
            .join_group_with_records(&completed.group_records, completed.assigned_membership_id)?;
        let after = self.engine.active_group_state()?;
        Ok(MobilePairJoinReport {
            group_id_hex: joined.current_group_id.to_hex(),
            assigned_membership_id_hex: joined.self_membership_id.to_hex(),
            inviter_membership_id_hex: completed.inviter_membership_id.to_hex(),
            active_member_count: after.active_members.len(),
            revoked_old_group_tasks: joined.revoked_old_group_tasks,
        })
    }

    /// 通过已配置的远程中转申请一次性端到端加密 `zclip-relay://...` 跨网配对邀请并立即返回邀请码供界面展示。
    ///
    /// 调用方展示邀请码后，可再调用 [`MobileCore::complete_relay_pairing_invite`] 等待并完成对端双签入组。
    pub fn create_relay_pairing_invite(
        &self,
        ttl_secs: Option<u64>,
    ) -> FfiResult<MobileRelayInviteInfo> {
        let relay_cfg = self.relay_config().ok_or_else(|| {
            FfiError::InvalidArgument("创建跨网配对邀请前请先调用 configure_relay 配置中转".into())
        })?;
        let keys = self.load_identity_keys()?;
        let meta = self.engine.current_meta()?;
        let ttl_ms = ttl_secs
            .filter(|v| *v > 0)
            .unwrap_or(DEFAULT_MOBILE_PAIR_TTL_SECS)
            .saturating_mul(1000)
            .clamp(10_000, 10 * 60 * 1000);

        let client =
            self.build_relay_client(&relay_cfg, Arc::clone(&keys), DEFAULT_RELAY_TIMEOUT_MS)?;
        let invite = run_current_thread_async(async move {
            let code = open_relay_pairing_invite(
                &client,
                meta.current_group_id,
                meta.self_membership_id,
                &keys,
                ttl_ms,
            )
            .await?;
            Ok::<_, FfiError>(code)
        })?;

        let info = MobileRelayInviteInfo {
            invite_code: invite.encode_string()?,
            short_code: invite.short_code.clone(),
            relay_url: invite.relay_url.clone(),
            expires_at_ms: invite.expires_at_ms,
        };
        let mut slot = self
            .pending_relay_invite
            .lock()
            .map_err(|_| FfiError::LockPoisoned("跨网配对邀请缓存锁中毒".to_string()))?;
        *slot = Some(invite);
        Ok(info)
    }

    /// 对最近一次通过 [`MobileCore::create_relay_pairing_invite`] 生成的邀请执行跨网双签握手并完成对端入组。
    pub fn complete_relay_pairing_invite(
        &self,
        timeout_secs: Option<u64>,
    ) -> FfiResult<MobilePairInviteCompleted> {
        let invite = {
            let mut slot = self
                .pending_relay_invite
                .lock()
                .map_err(|_| FfiError::LockPoisoned("跨网配对邀请缓存锁中毒".to_string()))?;
            slot.take().ok_or_else(|| {
                FfiError::InvalidArgument(
                    "当前不存在待完成的跨网配对邀请，请先调用 create_relay_pairing_invite"
                        .to_string(),
                )
            })?
        };
        let relay_cfg = self.relay_config().ok_or_else(|| {
            FfiError::InvalidArgument("未配置远程中转，无法完成跨网配对".to_string())
        })?;
        let keys = self.load_identity_keys()?;
        let meta = self.engine.current_meta()?;
        let state = self.engine.active_group_state()?;
        let engine_cb = Arc::clone(&self.engine);
        let timeout = Duration::from_secs(
            timeout_secs
                .filter(|v| *v > 0)
                .unwrap_or(DEFAULT_MOBILE_PAIR_TIMEOUT_SECS),
        );

        let client =
            self.build_relay_client(&relay_cfg, Arc::clone(&keys), DEFAULT_RELAY_TIMEOUT_MS)?;
        let outcome = run_current_thread_async(async move {
            let on_accepted = Arc::new(move |add_record: MembershipRecord, _member: MemberInfo| {
                engine_cb
                    .merge_membership_records(std::slice::from_ref(&add_record))
                    .map_err(|e| e.to_string())?;
                engine_cb.export_group_records().map_err(|e| e.to_string())
            });
            let res = inviter_run_relay_pairing(
                &client,
                &invite,
                meta.current_group_id,
                meta.self_membership_id,
                &keys,
                meta.display_name,
                state.next_deps(),
                on_accepted,
                DEFAULT_RELAY_PAIRING_POLL_INTERVAL,
                timeout,
            )
            .await?;
            Ok::<_, FfiError>(res)
        })?;

        let after = self.engine.active_group_state()?;
        let group_id = self.engine.current_group_id()?;
        Ok(MobilePairInviteCompleted {
            peer_membership_id_hex: outcome.added_member.membership_id.to_hex(),
            peer_device_id_masked: mask_device_id(&outcome.added_member.device_id()),
            peer_display_name: outcome.added_member.display_name,
            group_id_hex: group_id.to_hex(),
            active_member_count: after.active_members.len(),
        })
    }

    /// 执行一次按需跨设备同步：刷新全部待发出站任务 + 分页 `fetch_backfill` 离线补收并提交目标签名回执。
    ///
    /// 安全红线：补收的全部入站信封均经移动端校验断言，永久禁止自动覆写系统剪贴板；
    /// 同步完成后立即释放临时轻量化运行时，零闲置后台线程驻留。
    pub fn sync_now(&self) -> FfiResult<MobileSyncReport> {
        let relay_client = match self.relay_config() {
            Some(cfg) => Some(Arc::new(self.build_relay_client(
                &cfg,
                self.load_identity_keys()?,
                DEFAULT_RELAY_TIMEOUT_MS,
            )?)),
            None => None,
        };
        let keys = self.load_identity_keys()?;
        let meta = self.engine.current_meta()?;
        let self_proof = self.engine.self_membership_record().ok();
        let state = self.engine.active_group_state()?;
        let engine = Arc::clone(&self.engine);
        let vault = Arc::clone(&self.vault);

        run_sync_runtime_async(async move {
            let handle = tokio::runtime::Handle::current();

            // 1. 构建可选远程中转传输器并透传成员归属证明（安全校验阻断必须立即中止，不得静默忽略）。
            let relay_transport = if let Some(client) = relay_client {
                let transport = Arc::new(
                    RelayTransport::new(client, handle.clone())
                        .with_membership_proof(self_proof.clone()),
                );
                let handlers = build_mobile_relay_handlers(Arc::clone(&engine));
                if let Err(err) = transport
                    .connect_ws_with_proof(
                        meta.current_group_id,
                        meta.self_membership_id,
                        self_proof.clone(),
                        handlers,
                    )
                    .await
                {
                    if is_fatal_relay_security_error(&err) {
                        return Err(FfiError::Net(err));
                    }
                }
                Some(transport)
            } else {
                None
            };

            // 2. 启动临时局域网节点（仅单次同步周期有效）并装配路由。
            let lan_handlers = build_mobile_lan_handlers(Arc::clone(&engine), Arc::clone(&vault));
            let lan_node = Arc::new(
                LanNode::bind(
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                    Arc::clone(&keys),
                    meta.self_membership_id,
                    lan_handlers,
                )
                .await?,
            );
            for peer in state.peer_members(&meta.self_membership_id) {
                lan_node.upsert_authorized_peer(peer.clone(), None);
            }
            let lan_transport: Arc<dyn Transport> =
                Arc::new(LanTransport::new(Arc::clone(&lan_node), handle.clone()));
            let relay_dyn = relay_transport
                .as_ref()
                .map(|r| Arc::clone(r) as Arc<dyn Transport>);
            let hybrid = Arc::new(HybridTransport::new(Some(lan_transport), None, relay_dyn));

            let mut report = MobileSyncReport::default();

            // 3. 若配置了远程中转，先执行分页离线补收并逐条提交目标签名回执（附带成员归属证明，严格禁止自动覆写剪贴板）。
            if let Some(relay) = relay_transport.as_ref() {
                let self_mid = engine.self_membership_id()?;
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
                                match engine.receive_envelope(&env, true) {
                                    Ok(decision) => {
                                        if decision.should_auto_write
                                            || decision.auto_write_payload.is_some()
                                        {
                                            if let Some(r) = relay_transport {
                                                r.disconnect_ws();
                                            }
                                            lan_node.shutdown().await;
                                            return Err(FfiError::SecurityInvariantViolation(
                                                "移动端补收事件禁止触发系统剪贴板自动写入"
                                                    .to_string(),
                                            ));
                                        }
                                        let _ =
                                            relay.client().submit_receipt(&decision.receipt).await;
                                        if !decision.is_duplicate {
                                            report.backfilled = report.backfilled.saturating_add(1);
                                        }
                                    }
                                    Err(_) => {
                                        report.security_blocked =
                                            report.security_blocked.saturating_add(1);
                                    }
                                }
                            }
                            if !has_more {
                                break;
                            }
                        }
                        Err(err) => {
                            if err.is_security_blocked() {
                                if let Some(r) = relay_transport {
                                    r.disconnect_ws();
                                }
                                lan_node.shutdown().await;
                                return Err(FfiError::Net(err));
                            }
                            break;
                        }
                    }
                }
            }

            // 4. 在阻塞线程池执行出站队列刷新，避免阻塞 Tokio 异步驱动器。
            let eng_flush = Arc::clone(&engine);
            let hybrid_flush = Arc::clone(&hybrid);
            let flush = tokio::task::spawn_blocking(move || {
                eng_flush.flush_outbox(hybrid_flush.as_ref(), MAX_SYNC_FLUSH_BATCH)
            })
            .await
            .map_err(|e| FfiError::Io(format!("同步出站刷新线程异常: {e}")))??;

            report.attempted = flush.attempted;
            report.delivered = flush.delivered;
            report.staged_on_server = flush.staged_on_server;
            report.retryable_failed = flush.retryable_failed;
            report.security_blocked = report
                .security_blocked
                .saturating_add(flush.security_blocked);
            report.expired = flush.expired;
            report.revoked = flush.revoked;

            if let Some(relay) = relay_transport {
                relay.disconnect_ws();
            }
            lan_node.shutdown().await;
            Ok(report)
        })
    }

    /// 面向 iOS 快捷指令与 Android 快捷磁贴的极低内存一键发送入口：
    /// 自动识别链接或纯文本并原子加密入库，存在对端成员时立即执行一次有界快速出站同步并在返回前释放运行时。
    pub fn quick_push_text_and_sync(&self, text: &str) -> FfiResult<MobileQuickPushReport> {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Err(FfiError::InvalidArgument("发送文本不能为空".to_string()));
        }

        let payload = if is_http_link(trimmed) {
            build_link_payload(trimmed.to_string())?
        } else {
            build_text_payload(text.to_string())?
        };
        let kind = payload.kind;
        let (event_id, queued_targets) = self.send_payload_serialized(payload)?;

        // 单机模式无对端成员时直接返回，零网络与运行时开销。
        if queued_targets == 0 {
            return Ok(MobileQuickPushReport {
                event_id_hex: event_id.to_hex(),
                kind,
                queued_targets: 0,
                synced: false,
                delivered: 0,
                staged_on_server: 0,
                retryable_failed: 0,
                security_blocked: 0,
            });
        }

        match self.quick_flush_outbound() {
            Ok(report) => Ok(MobileQuickPushReport {
                event_id_hex: event_id.to_hex(),
                kind,
                queued_targets,
                synced: true,
                delivered: report.delivered,
                staged_on_server: report.staged_on_server,
                retryable_failed: report.retryable_failed,
                security_blocked: report.security_blocked,
            }),
            Err(err @ FfiError::SecurityInvariantViolation(_)) => Err(err),
            Err(FfiError::Net(err)) if err.is_security_blocked() => Err(FfiError::Net(err)),
            Err(_) => {
                // 密文与待发任务已原子落盘，网络暂不可达时不回滚本地记录，留待后续自动/手动重试。
                Ok(MobileQuickPushReport {
                    event_id_hex: event_id.to_hex(),
                    kind,
                    queued_targets,
                    synced: false,
                    delivered: 0,
                    staged_on_server: 0,
                    retryable_failed: queued_targets,
                    security_blocked: 0,
                })
            }
        }
    }

    /// 面向 iOS 快捷指令与 Android 快捷磁贴的用户显式拉取入口：
    /// 可选先执行一次轻量有界补收，再按用户显式请求解密返回最新一条非文件记录的展示摘要与正文。
    ///
    /// 安全红线：本方法绝不自动覆写移动端系统剪贴板，返回的 `explicit_user_action` 恒为 `true`，
    /// 仅允许宿主快捷指令或快捷磁贴在当前用户主动触发的动作中显式写入剪贴板。
    pub fn quick_pull_latest_for_explicit_copy(
        &self,
        sync_first: bool,
    ) -> FfiResult<Option<MobileQuickPullResult>> {
        let (synced_before_pull, backfilled_count) = if sync_first {
            self.quick_pull_backfill()?
        } else {
            (false, 0)
        };

        // 按时间倒序扫描轻量摘要，跳过文件类型并仅对命中的最新一条非文件记录执行按需解密。
        let mut cursor: Option<HistoryCursor> = None;
        let mut target_summary: Option<HistorySummary> = None;
        for _ in 0..MAX_QUICK_PULL_SCAN_PAGES {
            let page = self.query_history_with_options(
                None,
                None,
                false,
                cursor,
                QUICK_PULL_SCAN_PAGE_LIMIT,
            )?;
            if let Some(found) = page
                .items
                .into_iter()
                .find(|item| item.kind != ContentKind::File)
            {
                target_summary = Some(found);
                break;
            }
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }

        let Some(summary) = target_summary else {
            return Ok(None);
        };
        let Some(entry) = self.engine.get_history_entry(&summary.event_id)? else {
            return Ok(None);
        };
        let image_png_base64 = entry
            .payload
            .image_png
            .as_deref()
            .map(|bytes| BASE64_STANDARD.encode(bytes));

        Ok(Some(MobileQuickPullResult {
            event_id_hex: entry.event_id.to_hex(),
            created_at_ms: entry.created_at_ms,
            kind: entry.kind,
            preview_summary: summary.preview_summary,
            text: entry.payload.text,
            image_png_base64,
            image_width: entry.payload.image_width,
            image_height: entry.payload.image_height,
            source_device_id_masked: mask_device_id(&entry.source_device_id),
            is_local: entry.is_local,
            explicit_user_action: true,
            synced_before_pull,
            backfilled_count,
        }))
    }

    /// 执行一次有界快速出站刷新（专为快捷指令 / 快捷磁贴一键发送设计，使用短超时并在返回前释放运行时）。
    fn quick_flush_outbound(&self) -> FfiResult<MobileSyncReport> {
        let relay_client = match self.relay_config() {
            Some(cfg) => Some(Arc::new(self.build_relay_client(
                &cfg,
                self.load_identity_keys()?,
                QUICK_RELAY_TIMEOUT_MS,
            )?)),
            None => None,
        };
        let keys = self.load_identity_keys()?;
        let meta = self.engine.current_meta()?;
        let self_proof = self.engine.self_membership_record().ok();
        let state = self.engine.active_group_state()?;
        let engine = Arc::clone(&self.engine);
        let vault = Arc::clone(&self.vault);

        run_sync_runtime_async(async move {
            let handle = tokio::runtime::Handle::current();

            let relay_transport = if let Some(client) = relay_client {
                let transport = Arc::new(
                    RelayTransport::new(client, handle.clone())
                        .with_membership_proof(self_proof.clone()),
                );
                let handlers = build_mobile_relay_handlers(Arc::clone(&engine));
                // 快捷发送阶段限制 WS 握手等待时间；若命中安全校验阻断必须立即中止，非安全错误回退 HTTP 暂存。
                if let Ok(Err(err)) = tokio::time::timeout(
                    Duration::from_millis(QUICK_WS_CONNECT_TIMEOUT_MS),
                    transport.connect_ws_with_proof(
                        meta.current_group_id,
                        meta.self_membership_id,
                        self_proof,
                        handlers,
                    ),
                )
                .await
                {
                    if is_fatal_relay_security_error(&err) {
                        return Err(FfiError::Net(err));
                    }
                }
                Some(transport)
            } else {
                None
            };

            let lan_handlers = build_mobile_lan_handlers(Arc::clone(&engine), Arc::clone(&vault));
            let lan_node = Arc::new(
                LanNode::bind(
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                    Arc::clone(&keys),
                    meta.self_membership_id,
                    lan_handlers,
                )
                .await?,
            );
            for peer in state.peer_members(&meta.self_membership_id) {
                lan_node.upsert_authorized_peer(peer.clone(), None);
            }
            let lan_transport: Arc<dyn Transport> =
                Arc::new(LanTransport::new(Arc::clone(&lan_node), handle.clone()));
            let relay_dyn = relay_transport
                .as_ref()
                .map(|r| Arc::clone(r) as Arc<dyn Transport>);
            let hybrid = Arc::new(HybridTransport::new(Some(lan_transport), None, relay_dyn));

            let eng_flush = Arc::clone(&engine);
            let hybrid_flush = Arc::clone(&hybrid);
            let flush = tokio::task::spawn_blocking(move || {
                eng_flush.flush_outbox(hybrid_flush.as_ref(), MAX_QUICK_FLUSH_BATCH)
            })
            .await
            .map_err(|e| FfiError::Io(format!("快捷发送出站刷新线程异常: {e}")))??;

            if let Some(relay) = relay_transport {
                relay.disconnect_ws();
            }
            lan_node.shutdown().await;

            Ok(MobileSyncReport {
                attempted: flush.attempted,
                delivered: flush.delivered,
                staged_on_server: flush.staged_on_server,
                retryable_failed: flush.retryable_failed,
                security_blocked: flush.security_blocked,
                expired: flush.expired,
                revoked: flush.revoked,
                backfilled: 0,
            })
        })
    }

    /// 执行一次轻量有界远程补收（仅单线程运行时、短超时，附带成员归属证明并强制校验移动端绝不自动覆写剪贴板）。
    fn quick_pull_backfill(&self) -> FfiResult<(bool, usize)> {
        let Some(relay_cfg) = self.relay_config() else {
            return Ok((false, 0));
        };
        let keys = self.load_identity_keys()?;
        let self_mid = self.engine.self_membership_id()?;
        let self_proof = self.engine.self_membership_record().ok();
        let engine = Arc::clone(&self.engine);
        let client = self.build_relay_client(&relay_cfg, keys, QUICK_RELAY_TIMEOUT_MS)?;

        run_current_thread_async(async move {
            let mut after_seq = 0u64;
            let mut backfilled = 0usize;
            for _ in 0..MAX_QUICK_BACKFILL_PAGES {
                match client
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
                            return Ok((true, backfilled));
                        }
                        for (seq, env) in envelopes {
                            after_seq = after_seq.max(seq);
                            if let Ok(decision) = engine.receive_envelope(&env, true) {
                                // 双重安全断言：补收过程绝不允许触发系统剪贴板自动写入。
                                if decision.should_auto_write
                                    || decision.auto_write_payload.is_some()
                                {
                                    return Err(FfiError::SecurityInvariantViolation(
                                        "移动端快捷补收事件禁止触发系统剪贴板自动写入".to_string(),
                                    ));
                                }
                                let _ = client.submit_receipt(&decision.receipt).await;
                                if !decision.is_duplicate {
                                    backfilled = backfilled.saturating_add(1);
                                }
                            }
                        }
                        if !has_more {
                            return Ok((true, backfilled));
                        }
                    }
                    Err(err) => {
                        if err.is_security_blocked() {
                            return Err(FfiError::Net(err));
                        }
                        // 非安全网络暂不可达时优雅降级为读取本地最新历史，不阻断用户显式拉取本地记录。
                        return Ok((false, backfilled));
                    }
                }
            }
            Ok((true, backfilled))
        })
    }

    /// 串行化本机主动发送流程，避免单机模式下并发更新序号出现交错覆盖。
    fn send_payload_serialized(&self, payload: ClipboardPayload) -> FfiResult<(EventId, usize)> {
        let _guard = self
            .send_lock
            .lock()
            .map_err(|_| FfiError::LockPoisoned("移动端发送操作锁中毒".to_string()))?;
        dispatch_mobile_outbound(&self.engine, payload)
    }

    /// 立即回收不再被引用的孤立加密文件分块与无活跃引用的 `event_blobs`。
    fn gc_vault_and_storage(&self) {
        let _ = self.engine.gc_storage(0);
        if let Ok(keep) = self.engine.list_referenced_file_digests() {
            let _ = self.vault.gc_unreferenced_with_grace(&keep, 0);
        }
    }

    /// 若配置了中转且文件加密分块总量 ≤ 50 MiB，签名登记并上传全部分块到中转。
    fn try_stage_file_chunks_to_relay(
        &self,
        event_id: EventId,
        manifest: &FileTransferManifest,
        expires_at_ms: u64,
    ) -> FfiResult<bool> {
        let Some(relay_cfg) = self.relay_config() else {
            return Ok(false);
        };
        let total_encrypted_bytes: u64 = manifest
            .files
            .iter()
            .flat_map(|f| f.chunks.iter())
            .map(|c| u64::from(c.ciphertext_len))
            .sum();
        if total_encrypted_bytes > DEFAULT_RELAY_MAX_FILE_BYTES {
            return Ok(false);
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
            return Ok(false);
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
            return Ok(false);
        }

        let keys = self.load_identity_keys()?;
        let vault = Arc::clone(&self.vault);
        let client = self.build_relay_client(&relay_cfg, keys, DEFAULT_RELAY_TIMEOUT_MS)?;
        run_current_thread_async(async move {
            let resp = client
                .stage_signed_file_chunks(event_id, group_id, targets, expires_at_ms, chunks)
                .await?;
            for ticket in &resp.tickets {
                if ticket.already_present {
                    continue;
                }
                let bytes = vault.read_chunk(&ticket.digest)?;
                client.upload_file_chunk_if_needed(ticket, &bytes).await?;
            }
            Ok(true)
        })
    }

    /// 在配置了远程中转时尽力通过短期 WS 连接广播签名成员变更记录（网络失败不影响本地落盘）。
    fn try_broadcast_membership_via_relay(
        &self,
        group_id: GroupId,
        self_mid: MembershipId,
        self_proof: Option<MembershipRecord>,
        targets: Vec<MembershipId>,
        records: Vec<MembershipRecord>,
    ) {
        if targets.is_empty() || records.is_empty() {
            return;
        }
        let Some(relay_cfg) = self.relay_config() else {
            return;
        };
        let Ok(keys) = self.load_identity_keys() else {
            return;
        };
        let Ok(client) = self.build_relay_client(&relay_cfg, keys, DEFAULT_RELAY_TIMEOUT_MS) else {
            return;
        };
        let engine = Arc::clone(&self.engine);

        let _ = run_sync_runtime_async(async move {
            let handle = tokio::runtime::Handle::current();
            let transport = Arc::new(
                RelayTransport::new(Arc::new(client), handle)
                    .with_membership_proof(self_proof.clone()),
            );
            let handlers = build_mobile_relay_handlers(engine);
            if transport
                .connect_ws_with_proof(group_id, self_mid, self_proof, handlers)
                .await
                .is_ok()
            {
                let t = Arc::clone(&transport);
                let delivered = tokio::task::spawn_blocking(move || {
                    t.broadcast_membership(group_id, &targets, &records)
                })
                .await
                .unwrap_or(0);
                if delivered > 0 {
                    tokio::time::sleep(Duration::from_millis(120)).await;
                }
                transport.disconnect_ws();
            }
            Ok(())
        });
    }

    /// 重新加载本机设备长期身份密钥材料供网络节点使用。
    fn load_identity_keys(&self) -> FfiResult<Arc<DeviceKeyMaterial>> {
        let key_path = self.data_dir.join(IDENTITY_KEY_FILE);
        Ok(Arc::new(DeviceKeyMaterial::load_or_create(&key_path)?))
    }
}

/// 判断远程中转 WS 握手错误是否属于必须立即硬阻断的安全异常（服务端身份不匹配、设备吊销、时钟偏差或密码学阻断）。
///
/// 对非安全类 WS 升级拒绝（例如仅开放 HTTP 暂存/补收接口的反代返回 404/405）保留回退 HTTP 同步能力。
fn is_fatal_relay_security_error(err: &NetError) -> bool {
    matches!(
        err,
        NetError::ServerIdentityMismatch { .. }
            | NetError::DeviceRevoked(_)
            | NetError::ClockSkew(_)
            | NetError::SecurityBlocked(_)
            | NetError::Crypto(_)
            | NetError::Protocol(_)
    )
}

/// 在单次极轻量 `current_thread` Tokio 运行时中执行异步网络操作，完成后立即销毁运行时释放资源。
fn run_current_thread_async<F, T>(fut: F) -> FfiResult<T>
where
    F: Future<Output = FfiResult<T>>,
{
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| FfiError::Io(format!("创建轻量异步运行时失败: {e}")))?;
    rt.block_on(fut)
}

/// 在按需创建的 2 线程 Tokio 运行时中执行带 `spawn_blocking` 的单次同步，完成后立即销毁运行时（零闲置线程）。
fn run_sync_runtime_async<F, T>(fut: F) -> FfiResult<T>
where
    F: Future<Output = FfiResult<T>>,
{
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| FfiError::Io(format!("创建同步异步运行时失败: {e}")))?;
    rt.block_on(fut)
}

/// 构造移动端局域网入站处理器（挂载流式密文分块处理器，且严守不自动覆写剪贴板红线）。
fn build_mobile_lan_handlers(
    engine: Arc<SyncEngine<SqliteStore, SystemClock>>,
    vault: Arc<EncryptedFileVault>,
) -> LanHandlers {
    let eng_env = Arc::clone(&engine);
    let on_envelope = Arc::new(move |env: &EncryptedEnvelope, is_backfill: bool| {
        let decision = eng_env
            .receive_envelope(env, is_backfill)
            .map_err(|e| PeerDispatchError::SecurityBlocked(e.to_string()))?;
        if decision.should_auto_write || decision.auto_write_payload.is_some() {
            return Err(PeerDispatchError::SecurityBlocked(
                "mobile_auto_write_forbidden".to_string(),
            ));
        }
        Ok(decision.receipt)
    });
    let on_membership = Arc::new(move |_gid, records: &[MembershipRecord]| {
        engine.merge_membership_records(records).is_ok()
    });
    LanHandlers {
        on_envelope,
        on_membership: Some(on_membership),
        on_cancel: None,
        on_file_chunk_request: Some(file_chunk_handler_from_vault(vault)),
    }
}

/// 构造移动端远程中转 WS 入站处理器（严守不自动覆写系统剪贴板红线）。
fn build_mobile_relay_handlers(
    engine: Arc<SyncEngine<SqliteStore, SystemClock>>,
) -> RelayInboundHandlers {
    let eng_env = Arc::clone(&engine);
    let on_envelope = Arc::new(move |env: &EncryptedEnvelope, is_backfill: bool| {
        let decision = eng_env
            .receive_envelope(env, is_backfill)
            .map_err(|e| PeerDispatchError::SecurityBlocked(e.to_string()))?;
        if decision.should_auto_write || decision.auto_write_payload.is_some() {
            return Err(PeerDispatchError::SecurityBlocked(
                "mobile_auto_write_forbidden".to_string(),
            ));
        }
        Ok(decision.receipt)
    });
    let on_membership = Arc::new(move |_gid, records: &[MembershipRecord]| {
        engine.merge_membership_records(records).is_ok()
    });
    RelayInboundHandlers {
        on_envelope,
        on_membership: Some(on_membership),
        on_cancel: None,
        on_p2p_signal: None,
    }
}

/// 读取并解密移动端加密中转配置文件（文件不存在或解密失败时返回 `None`）。
fn load_encrypted_relay_config(
    data_dir: &Path,
    storage_master_key: &[u8; 32],
) -> Option<MobileRelayConfig> {
    let path = data_dir.join(MOBILE_RELAY_CONFIG_FILE);
    if !path.is_file() {
        return None;
    }
    let blob = fs::read(&path).ok()?;
    let cipher = LocalStorageCipher::derive(storage_master_key, MOBILE_RELAY_PURPOSE).ok()?;
    let plain = cipher.decrypt(&blob, MOBILE_RELAY_AAD).ok()?;
    from_canonical_cbor::<MobileRelayConfig>(&plain).ok()
}

/// 以设备存储主密钥加密并原子写入或删除移动端中转配置文件（Unix 设置 `0600` 权限）。
fn save_encrypted_relay_config(
    data_dir: &Path,
    storage_master_key: &[u8; 32],
    config: Option<&MobileRelayConfig>,
) -> FfiResult<()> {
    let path = data_dir.join(MOBILE_RELAY_CONFIG_FILE);
    let Some(cfg) = config else {
        if path.exists() {
            fs::remove_file(&path).map_err(|e| FfiError::Io(format!("删除中转配置失败: {e}")))?;
        }
        return Ok(());
    };

    let cipher = LocalStorageCipher::derive(storage_master_key, MOBILE_RELAY_PURPOSE)?;
    let plain = to_canonical_cbor(cfg)?;
    let encrypted = cipher.encrypt(&plain, MOBILE_RELAY_AAD)?;

    let tmp_path = data_dir.join(format!(
        ".{MOBILE_RELAY_CONFIG_FILE}.tmp.{}",
        hex::encode(zclip_crypto::random_bytes::<6>())
    ));
    fs::write(&tmp_path, &encrypted)
        .map_err(|e| FfiError::Io(format!("写入临时中转配置失败: {e}")))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    }

    fs::rename(&tmp_path, &path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        FfiError::Io(format!("原子更新中转配置失败: {e}"))
    })?;
    Ok(())
}

/// 打开共享容器目录内的密钥与加密 SQLite 并构造移动端 `SyncEngine`（主应用与分享扩展复用）。
pub(crate) fn open_mobile_engine(
    data_dir: &Path,
    platform: MobilePlatform,
    display_name: String,
) -> FfiResult<SyncEngine<SqliteStore, SystemClock>> {
    if data_dir.as_os_str().is_empty() {
        return Err(FfiError::InvalidArgument(
            "数据目录路径不能为空".to_string(),
        ));
    }
    // 自动加载或创建私有密钥文件（Unix 下自动设置目录 0700、文件 0600，绝不触发钥匙串弹窗）。
    let key_path = data_dir.join(IDENTITY_KEY_FILE);
    let keys = DeviceKeyMaterial::load_or_create(&key_path)?;

    // 使用本机存储主密钥打开应用层加密 SQLite。
    let db_path = data_dir.join(STORE_DB_FILE);
    let store = Arc::new(SqliteStore::open(&db_path, keys.storage_master_key())?);

    let engine = SyncEngine::init(
        keys,
        store,
        Arc::new(SystemClock::new()),
        platform.into_platform_kind(),
        display_name,
    )?;
    Ok(engine)
}

/// 执行移动端主动出站落盘：有有效对端时端到端加密并入队 `outbox`，单机模式下仅原子落盘加密 `history`。
pub(crate) fn dispatch_mobile_outbound(
    engine: &SyncEngine<SqliteStore, SystemClock>,
    payload: ClipboardPayload,
) -> FfiResult<(EventId, usize)> {
    let mut meta = engine.current_meta()?;
    if meta.paused {
        return Err(FfiError::Core(CoreError::InvalidState(
            "同步处于暂停状态，禁止发送剪贴板内容".to_string(),
        )));
    }

    let group_state = engine.active_group_state()?;
    let peers = group_state.peer_members(&meta.self_membership_id);

    if !peers.is_empty() {
        // 多设备组内复用 SyncEngine::send_manual 完成端到端加密、共享密文包与逐目标 outbox 原子落盘。
        let event_id = engine.send_manual(payload, None)?;
        let queued_targets = engine.list_outbox_for_event(&event_id)?.len();
        return Ok((event_id, queued_targets));
    }

    // 单机即用模式：尚无其他对端成员时，直接以单次短事务原子保存加密历史与递增序号。
    let now_ms = SystemClock::new().now_ms();
    let event_id = EventId::random();
    let source_seq = meta.next_source_seq;
    let expires_at_ms = now_ms.saturating_add(MAX_EVENT_TTL_MS);

    meta.next_source_seq = meta.next_source_seq.saturating_add(1);
    meta.last_local_op_ms = now_ms;

    let entry = HistoryEntry {
        event_id,
        origin_group_id: meta.current_group_id,
        source_device_id: engine.device_id(),
        source_membership_id: meta.self_membership_id,
        source_seq,
        created_at_ms: now_ms,
        expires_at_ms,
        kind: payload.kind,
        payload,
        is_local: true,
        is_startup: false,
        is_backfill: false,
        pinned: false,
        note: None,
        ephemeral_expires_at_ms: None,
        content_hash: None,
    };

    engine
        .store()
        .save_outbound_event_atomic(&meta, &entry, None, &[])?;
    Ok((event_id, 0))
}

/// 校验设备展示名称非空并返回去除首尾空白后的名称。
pub(crate) fn validate_display_name(name: String) -> FfiResult<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(FfiError::InvalidArgument(
            "设备展示名称不能为空".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

/// 判断去空白后的单行字符串是否为 `http://` 或 `https://` 链接。
fn is_http_link(raw: &str) -> bool {
    (raw.starts_with("http://") || raw.starts_with("https://"))
        && !raw.chars().any(char::is_whitespace)
}

/// 校验并构造移动端主动发送的纯文本载荷。
pub(crate) fn build_text_payload(text: String) -> FfiResult<ClipboardPayload> {
    if text.is_empty() {
        return Err(FfiError::InvalidArgument("发送文本不能为空".to_string()));
    }
    Ok(ClipboardPayload::text(text, true))
}

/// 校验并构造移动端主动发送的链接载荷。
pub(crate) fn build_link_payload(url: String) -> FfiResult<ClipboardPayload> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err(FfiError::InvalidArgument("发送链接不能为空".to_string()));
    }
    Ok(ClipboardPayload::link(trimmed.to_string(), true))
}

/// 校验并构造移动端主动发送的 PNG 图片载荷。
pub(crate) fn build_image_png_payload(
    png_bytes: Vec<u8>,
    width: u32,
    height: u32,
) -> FfiResult<ClipboardPayload> {
    if png_bytes.is_empty() {
        return Err(FfiError::InvalidArgument(
            "发送的 PNG 图片字节不能为空".to_string(),
        ));
    }
    if width == 0 || height == 0 {
        return Err(FfiError::InvalidArgument(
            "发送的图片宽高必须大于 0".to_string(),
        ));
    }
    Ok(ClipboardPayload::image_png(png_bytes, width, height, true))
}

/// 对 32 字节设备标识做首尾保留的脱敏格式化（例如 `a1b2c3d4...9f8e7d6c`）。
pub(crate) fn mask_device_id(device_id: &DeviceId) -> String {
    let full = device_id.to_hex();
    if full.len() <= 16 {
        return full;
    }
    format!("{}...{}", &full[..8], &full[full.len() - 8..])
}
