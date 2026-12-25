//! 移动端主应用核心门面模块（[`MobileCore`]）。
//!
//! 职责边界：
//! - 统一管理共享数据目录内的私有密钥文件（`identity.key`）与应用层加密数据库（`store.sqlite`）；
//! - 将平台强制限定为 [`MobilePlatform::Android`] 或 [`MobilePlatform::Ios`]，确保
//!   `supports_auto_write() == false`，移动端首版绝不自动覆写系统剪贴板；
//! - 提供主动发送（文本 / 链接 / PNG）、加密历史分页检索、按需解密详情、待发任务计数与组管理能力。

use std::path::Path;
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use zclip_core::{
    Clock, CoreError, InboundDecision, MembershipMergeOutcome, SyncEngine, SystemClock,
};
use zclip_crypto::identity::DeviceKeyMaterial;
use zclip_protocol::delivery::{ClipboardPayload, ContentKind, EncryptedEnvelope};
use zclip_protocol::types::{DeviceId, EventId, PlatformKind, MAX_EVENT_TTL_MS};
use zclip_storage::{HistoryCursor, HistoryEntry, HistoryPage, HistoryQuery, SqliteStore, Store};

use crate::{FfiError, FfiResult};

/// 共享数据目录内的本机私有密钥文件名。
pub const IDENTITY_KEY_FILE: &str = "identity.key";

/// 共享数据目录内的应用层加密 SQLite 文件名。
pub const STORE_DB_FILE: &str = "store.sqlite";

/// 单次统计待发任务时的有界扫描上限，兼顾准确性与移动端低内存预算。
const MAX_PENDING_OUTBOX_SCAN: usize = 4096;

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

/// 移动端设备与同步状态脱敏摘要（严禁包含私钥或剪贴板明文）。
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
    /// 当前同步是否处于暂停状态。
    pub paused: bool,
    /// 当前尚未送达且未过期的出站待发任务数（含分享扩展遗留任务）。
    pub pending_outbox_count: usize,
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
    /// 文本或链接正文（图片场景下为简短尺寸说明）。
    pub text: Option<String>,
    /// PNG 图片的 Base64 编码内容（仅图片类型存在，按需编码）。
    pub image_png_base64: Option<String>,
    /// 图片宽度（像素）。
    pub image_width: Option<u32>,
    /// 图片高度（像素）。
    pub image_height: Option<u32>,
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
    pub(crate) fn from_history_entry(entry: HistoryEntry) -> Self {
        let image_png_base64 = entry
            .payload
            .image_png
            .as_deref()
            .map(|bytes| BASE64_STANDARD.encode(bytes));
        Self {
            event_id_hex: entry.event_id.to_hex(),
            created_at_ms: entry.created_at_ms,
            expires_at_ms: entry.expires_at_ms,
            kind: entry.kind,
            text: entry.payload.text,
            image_png_base64,
            image_width: entry.payload.image_width,
            image_height: entry.payload.image_height,
            source_device_id_masked: mask_device_id(&entry.source_device_id),
            is_local: entry.is_local,
            is_startup: entry.is_startup,
            is_backfill: entry.is_backfill,
        }
    }
}

/// 移动端主应用共享内核门面。
///
/// 内部封装应用层加密 [`SqliteStore`] 与 [`SyncEngine`]，负责在移动设备生命周期内
/// 提供线程安全的发送、查询、入站接收与组状态管理能力。
pub struct MobileCore {
    engine: SyncEngine<SqliteStore, SystemClock>,
    platform: MobilePlatform,
    send_lock: Mutex<()>,
}

impl MobileCore {
    /// 打开或初始化移动端共享数据目录，自动加载/生成 `identity.key` 与加密 `store.sqlite`。
    pub fn open(
        data_dir: impl AsRef<Path>,
        platform: MobilePlatform,
        display_name: impl Into<String>,
    ) -> FfiResult<Self> {
        let display_name = validate_display_name(display_name.into())?;
        let engine = open_mobile_engine(data_dir.as_ref(), platform, display_name)?;
        // 运行期强断言移动端平台禁止自动覆写系统剪贴板。
        if engine.platform().supports_auto_write() {
            return Err(FfiError::SecurityInvariantViolation(
                "移动端内核禁止开启自动写入剪贴板能力".to_string(),
            ));
        }
        Ok(Self {
            engine,
            platform,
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

    /// 获取本机脱敏设备摘要、成员概览、暂停态与待发任务数量。
    pub fn device_summary(&self) -> FfiResult<MobileDeviceSummary> {
        let meta = self.engine.current_meta()?;
        let group_state = self.engine.active_group_state()?;
        let pending_outbox_count = self.pending_outbox_count()?;
        Ok(MobileDeviceSummary {
            device_id_masked: mask_device_id(&self.engine.device_id()),
            current_group_id_hex: meta.current_group_id.to_hex(),
            self_membership_id_hex: meta.self_membership_id.to_hex(),
            platform: self.platform,
            display_name: meta.display_name,
            active_member_count: group_state.active_members.len(),
            paused: meta.paused,
            pending_outbox_count,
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

    /// 按类型、关键字与游标分页查询加密历史轻量摘要列表（不含图片原始字节）。
    pub fn query_history(
        &self,
        kind: Option<ContentKind>,
        keyword: Option<String>,
        cursor: Option<HistoryCursor>,
        limit: usize,
    ) -> FfiResult<HistoryPage> {
        let query = HistoryQuery {
            kind,
            keyword,
            pinned_only: false,
            cursor,
            limit,
        };
        Ok(self.engine.query_history(&query)?)
    }

    /// 按需解密并读取单条完整历史详情（包含全文或 Base64 PNG 图片供用户点击复制）。
    pub fn get_history_detail(&self, event_id: EventId) -> FfiResult<Option<MobileHistoryDetail>> {
        let entry = self.engine.get_history_entry(&event_id)?;
        Ok(entry.map(MobileHistoryDetail::from_history_entry))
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

    /// 删除单条本地剪贴板历史（不影响成员安全记录与防重放状态）。
    pub fn delete_history(&self, event_id: EventId) -> FfiResult<bool> {
        Ok(self.engine.delete_history(&event_id)?)
    }

    /// 清空全部本地剪贴板历史（不影响成员安全记录与防重放状态）。
    pub fn clear_history(&self) -> FfiResult<usize> {
        Ok(self.engine.clear_history()?)
    }

    /// 切换同步暂停或恢复状态，返回更新后的暂停开关值。
    pub fn set_paused(&self, paused: bool) -> FfiResult<bool> {
        let meta = self.engine.set_paused(paused, None)?;
        Ok(meta.paused)
    }

    /// 主动退出当前同步组，终止旧组活跃出站任务并重置为单机创世组（保留全部本地历史）。
    pub fn exit_group(&self) -> FfiResult<MembershipMergeOutcome> {
        let (_record, outcome) = self.engine.exit_group()?;
        Ok(outcome)
    }

    /// 串行化本机主动发送流程，避免单机模式下并发更新序号出现交错覆盖。
    fn send_payload_serialized(&self, payload: ClipboardPayload) -> FfiResult<(EventId, usize)> {
        let _guard = self
            .send_lock
            .lock()
            .map_err(|_| FfiError::LockPoisoned("移动端发送操作锁中毒".to_string()))?;
        dispatch_mobile_outbound(&self.engine, payload)
    }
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
