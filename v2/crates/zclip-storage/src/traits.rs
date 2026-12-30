//! 存储层契约、查询类型与数据结构定义。
//!
//! 设计要点：
//! - 原子提交接口将关联状态合并在单次短事务内，严禁调用方在循环中反复查询或提交数据库；
//! - 历史列表查询仅返回轻量 `HistorySummary`（不含图片大字节），真正复制或预览时才按需读取完整载荷；
//! - 成员安全日志（`members`）与防重放进度（`replay_guard`）独立于剪贴板历史，清理历史绝不丢失安全状态。

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use zclip_crypto::{sha256, CryptoError};
use zclip_protocol::delivery::{ClipboardPayload, ContentKind, DeliveryDescriptor, SignedReceipt};
use zclip_protocol::membership::MembershipRecord;
use zclip_protocol::types::{DeviceId, Digest32, EventId, GroupId, MembershipId};

/// 单条历史记录用户短备注的最大 Unicode 字符数上限。
pub const MAX_HISTORY_NOTE_CHARS: usize = 120;

/// 规范化用户短备注：去除首尾空白，空串归一为 `None`，超长截断至 120 字符。
pub fn normalize_history_note(note: Option<String>) -> Option<String> {
    note.and_then(|raw| {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.chars().take(MAX_HISTORY_NOTE_CHARS).collect())
        }
    })
}

/// 计算剪贴板载荷的纯本地内容 SHA-256 哈希（排除实时资格与 TTL，不暴露任何明文）。
pub fn compute_payload_content_hash(payload: &ClipboardPayload) -> Digest32 {
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(&payload.kind.as_code().to_be_bytes());
    buf.extend_from_slice(&payload.image_width.unwrap_or(0).to_be_bytes());
    buf.extend_from_slice(&payload.image_height.unwrap_or(0).to_be_bytes());
    match payload.text.as_deref() {
        Some(t) => {
            buf.push(1);
            buf.extend_from_slice(&(t.len() as u64).to_be_bytes());
            buf.extend_from_slice(t.as_bytes());
        }
        None => buf.push(0),
    }
    match payload.image_png.as_deref() {
        Some(img) => {
            buf.push(1);
            buf.extend_from_slice(&(img.len() as u64).to_be_bytes());
            // 对图片字节先做一次摘要再拼入，避免大图片整块拷贝。
            buf.extend_from_slice(&sha256(img));
        }
        None => buf.push(0),
    }
    if let Some(ref manifest) = payload.file_manifest {
        buf.push(1);
        buf.extend_from_slice(&manifest.total_size_bytes.to_be_bytes());
        for f in &manifest.files {
            buf.extend_from_slice(f.sha256.as_bytes());
        }
    } else {
        buf.push(0);
    }
    Digest32(sha256(&buf))
}

/// 存储层统一错误类型。
#[derive(Debug, Error)]
pub enum StoreError {
    /// 加解密或规范编码失败（安全失败，必须阻断，不可降级明文）。
    #[error("存储加解密或序列化失败: {0}")]
    Crypto(#[from] CryptoError),

    /// 底层 SQLite 读写失败。
    #[error("SQLite 操作失败: {0}")]
    Sqlite(#[from] rusqlite::Error),

    /// 存储数据损坏、内容冲突或锁异常。
    #[error("存储数据异常或冲突: {0}")]
    Corrupted(String),

    /// 超出存储配额或记录数量上限。
    #[error("超出存储容量限制: {0}")]
    BudgetExceeded(String),
}

/// 存储层统一结果类型。
pub type StoreResult<T> = Result<T, StoreError>;

/// 本机剪贴板去重检查点（以系统启动代次 + 剪贴板变化编号识别操作，不按正文去重）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipboardCheckpoint {
    /// 当前操作系统启动代次标识。
    pub boot_id: String,
    /// 当前剪贴板单调变化编号。
    pub change_count: u64,
}

/// 本机运行期元数据（随身份与同步状态持久化）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRuntimeMeta {
    /// 当前活跃同步组标识（单端同时只存在一个活跃同步组）。
    pub current_group_id: GroupId,
    /// 本机在当前组中的入组标识。
    pub self_membership_id: MembershipId,
    /// 本机展示名称。
    pub display_name: String,
    /// 本机同步暂停开关（暂停期间不采集/不收发正文，但仍保持成员安全状态同步）。
    pub paused: bool,
    /// 下一个分配给本机出站事件的单调序号。
    pub next_source_seq: u64,
    /// 本机最近一次有效操作的时间戳（Unix 毫秒，用于实时自动写入的新旧保护）。
    pub last_local_op_ms: u64,
    /// 最近一次已持久化的本机剪贴板检查点。
    pub checkpoint: Option<ClipboardCheckpoint>,
}

/// 本地剪贴板历史完整记录（包含正文或图片，存储时整体加密落盘）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryEntry {
    /// 事件唯一标识。
    pub event_id: EventId,
    /// 事件产生时的同步组标识。
    pub origin_group_id: GroupId,
    /// 来源设备标识。
    pub source_device_id: DeviceId,
    /// 来源入组标识。
    pub source_membership_id: MembershipId,
    /// 来源单调事件序号。
    pub source_seq: u64,
    /// 事件创建时间戳（Unix 毫秒）。
    pub created_at_ms: u64,
    /// 事件有效期截止时间（Unix 毫秒）。
    pub expires_at_ms: u64,
    /// 内容类型枚举。
    pub kind: ContentKind,
    /// 完整剪贴板载荷（仅在内存中解密后可见）。
    pub payload: ClipboardPayload,
    /// 是否由本机产生。
    pub is_local: bool,
    /// 是否为应用启动时采集的内容（永久不具备实时自动写入资格）。
    pub is_startup: bool,
    /// 是否为离线补收内容（永久不具备实时自动写入资格）。
    pub is_backfill: bool,
    /// 是否已被用户收藏/置顶（收藏项受清空历史与自动容量清理保护）。
    #[serde(default)]
    pub pinned: bool,
    /// 用户自定义加密短备注/别名（最长 120 字符，随加密载荷整体落盘，磁盘绝对零明文）。
    #[serde(default)]
    pub note: Option<String>,
    /// 阅后即焚自动销毁时间戳（Unix 毫秒，`None` 表示常规记录）。
    #[serde(default)]
    pub ephemeral_expires_at_ms: Option<u64>,
    /// 纯本地用于重复折叠匹配的明文内容 SHA-256 哈希（不暴露任何明文；为空时可由载荷计算）。
    #[serde(default)]
    pub content_hash: Option<Digest32>,
}

impl HistoryEntry {
    /// 提取用于历史列表展示的轻量摘要（不含图片大载荷，控制内存占用）。
    pub fn to_summary(&self) -> HistorySummary {
        let (file_count, total_file_bytes, primary_file_name, file_chunk_digests) = self
            .payload
            .file_manifest
            .as_ref()
            .map(|m| {
                let digests = m
                    .files
                    .iter()
                    .flat_map(|f| f.chunks.iter().map(|c| c.ciphertext_digest))
                    .collect();
                (
                    m.files.len(),
                    m.total_size_bytes,
                    m.primary_name().map(str::to_string),
                    digests,
                )
            })
            .unwrap_or_else(|| (0, 0, None, Vec::new()));
        HistorySummary {
            event_id: self.event_id,
            created_at_ms: self.created_at_ms,
            kind: self.kind,
            preview_summary: self.payload.preview_summary(160),
            source_device_id: self.source_device_id,
            source_membership_id: self.source_membership_id,
            is_local: self.is_local,
            is_startup: self.is_startup,
            is_backfill: self.is_backfill,
            pinned: self.pinned,
            note: self.note.clone(),
            ephemeral_expires_at_ms: self.ephemeral_expires_at_ms,
            image_width: self.payload.image_width,
            image_height: self.payload.image_height,
            file_count,
            total_file_bytes,
            primary_file_name,
            file_chunk_digests,
        }
    }

    /// 返回当前记录的内容 SHA-256 哈希（若未预填则基于载荷即时计算）。
    pub fn effective_content_hash(&self) -> Digest32 {
        self.content_hash
            .unwrap_or_else(|| compute_payload_content_hash(&self.payload))
    }
}

/// 历史列表轻量摘要视图（不包含图片原始字节与超长全文）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistorySummary {
    /// 事件标识。
    pub event_id: EventId,
    /// 创建时间戳（Unix 毫秒）。
    pub created_at_ms: u64,
    /// 内容类型。
    pub kind: ContentKind,
    /// 截断后的展示摘要。
    pub preview_summary: String,
    /// 来源设备标识。
    pub source_device_id: DeviceId,
    /// 来源入组标识。
    pub source_membership_id: MembershipId,
    /// 是否本机采集。
    pub is_local: bool,
    /// 是否启动采集。
    pub is_startup: bool,
    /// 是否离线补收。
    pub is_backfill: bool,
    /// 是否已收藏置顶。
    #[serde(default)]
    pub pinned: bool,
    /// 用户自定义加密短备注/别名（最长 120 字符，仅内存中解密可见）。
    #[serde(default)]
    pub note: Option<String>,
    /// 阅后即焚自动销毁时间戳（Unix 毫秒，`None` 表示常规记录）。
    #[serde(default)]
    pub ephemeral_expires_at_ms: Option<u64>,
    /// 图片宽度（若为图片或照片缩略图）。
    pub image_width: Option<u32>,
    /// 图片高度（若为图片或照片缩略图）。
    pub image_height: Option<u32>,
    /// 文件传输条目数量（非文件类型为 0）。
    #[serde(default)]
    pub file_count: usize,
    /// 文件传输总字节大小（非文件类型为 0）。
    #[serde(default)]
    pub total_file_bytes: u64,
    /// 首个共享文件展示名称（非文件类型为 `None`）。
    #[serde(default)]
    pub primary_file_name: Option<String>,
    /// 关联的加密文件分块摘要列表（供上层直接调用 `vault.has_chunk` 检查就绪态，消除 N+1 查库）。
    #[serde(default)]
    pub file_chunk_digests: Vec<Digest32>,
}

/// 历史游标分页定位点（按 `(created_at_ms DESC, event_id DESC)` 严格全序翻页）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryCursor {
    /// 上页最后一条记录的创建时间戳。
    pub created_at_ms: u64,
    /// 上页最后一条记录的事件标识（用于同毫秒内稳定打破平局）。
    pub event_id: EventId,
}

/// 加密历史下推搜索与分页条件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryQuery {
    /// 按内容类型精确筛选（`None` 表示全部类型）。
    pub kind: Option<ContentKind>,
    /// 按关键字不区分大小写匹配正文或摘要（`None` 或空串表示不限）。
    pub keyword: Option<String>,
    /// 是否仅筛选已收藏/置顶条目。
    pub pinned_only: bool,
    /// 分页续扫游标（`None` 表示从最新一条开始）。
    pub cursor: Option<HistoryCursor>,
    /// 单页有界最大条数。
    pub limit: usize,
}

impl Default for HistoryQuery {
    fn default() -> Self {
        Self {
            kind: None,
            keyword: None,
            pinned_only: false,
            cursor: None,
            limit: 50,
        }
    }
}

/// 历史分页查询返回结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryPage {
    /// 本页轻量摘要列表。
    pub items: Vec<HistorySummary>,
    /// 若存在更多匹配记录则返回下一页游标，否则为 `None`。
    pub next_cursor: Option<HistoryCursor>,
}

/// 逐目标出站投递任务状态（严格区分服务端暂存与目标端已保存）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboxStatus {
    /// 等待投递或重试。
    Pending,
    /// 服务端已接受短期密文暂存（不等同于目标已收到）。
    StagedOnServer,
    /// 已验证目标端签名的 `Saved` 回执，投递成功。
    Delivered,
    /// 已验证目标端签名的 `Written` 回执，目标已写入剪贴板。
    WrittenOnTarget,
    /// 目标授权被撤销或主动退出，任务已终止。
    Revoked,
    /// 超出事件有效期，任务已过期终结。
    Expired,
    /// 发生身份、授权或加解密安全校验失败，任务已安全阻断。
    BlockedSecurity,
}

impl OutboxStatus {
    /// 判断该任务是否处于尚未终结的活动状态。
    pub fn is_active(self) -> bool {
        matches!(self, Self::Pending | Self::StagedOnServer)
    }

    /// 转换为 SQLite 整型状态码。
    pub fn as_code(self) -> i64 {
        match self {
            Self::Pending => 1,
            Self::StagedOnServer => 2,
            Self::Delivered => 3,
            Self::WrittenOnTarget => 4,
            Self::Revoked => 5,
            Self::Expired => 6,
            Self::BlockedSecurity => 7,
        }
    }

    /// 由 SQLite 整型状态码恢复。
    pub fn from_code(code: i64) -> Option<Self> {
        match code {
            1 => Some(Self::Pending),
            2 => Some(Self::StagedOnServer),
            3 => Some(Self::Delivered),
            4 => Some(Self::WrittenOnTarget),
            5 => Some(Self::Revoked),
            6 => Some(Self::Expired),
            7 => Some(Self::BlockedSecurity),
            _ => None,
        }
    }
}

/// 针对单个精确 `target_membership_id` 的出站投递任务。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxTask {
    /// 对应事件标识。
    pub event_id: EventId,
    /// 精确目标入组标识（绝不因重新配对迁移给新 ID）。
    pub target_membership_id: MembershipId,
    /// 事件创建时的所属组标识。
    pub origin_group_id: GroupId,
    /// 当前投递状态。
    pub status: OutboxStatus,
    /// 创建时间戳（Unix 毫秒）。
    pub created_at_ms: u64,
    /// 过期时间戳（Unix 毫秒）。
    pub expires_at_ms: u64,
    /// 最近状态更新时间戳（Unix 毫秒）。
    pub updated_at_ms: u64,
    /// 已尝试重试次数。
    pub retry_count: u32,
    /// 脱敏后的最近失败原因（不含正文或密钥）。
    pub last_error: Option<String>,
}

/// 多目标共享的已加密出站事件载荷包（避免按目标数量重复保存大密文）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventBlobRecord {
    /// 事件标识。
    pub event_id: EventId,
    /// 源端签名投递描述符。
    pub descriptor: DeliveryDescriptor,
    /// 端到端加密后的密文体。
    #[serde(with = "serde_bytes")]
    pub ciphertext_body: Vec<u8>,
}

/// 接收端防重放与幂等回执持久化记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayEntry {
    /// 来源入组标识。
    pub source_membership_id: MembershipId,
    /// 事件标识。
    pub event_id: EventId,
    /// 初次接收并验证通过的密文 SHA-256 摘要（用于检测同 ID 篡改攻击）。
    pub ciphertext_digest: Digest32,
    /// 接收时间戳（Unix 毫秒）。
    pub received_at_ms: u64,
    /// 本机已签发的保存回执（合法重传时直接幂等重发，不重复生成历史）。
    pub receipt: SignedReceipt,
}

/// ZClip 统一本地持久化契约。
///
/// 实现必须保证线程安全（`Send + Sync`），所有写操作均为短事务，
/// 且在持久化介质上严禁留存剪贴板正文、图片明文或派生明文索引。
pub trait Store: Send + Sync {
    /// 读取本机运行期元数据（首次启动尚未初始化时返回 `None`）。
    fn load_meta(&self) -> StoreResult<Option<DeviceRuntimeMeta>>;

    /// 保存本机运行期元数据。
    fn save_meta(&self, meta: &DeviceRuntimeMeta) -> StoreResult<()>;

    /// 读取指定同步组的全部不可变签名成员记录。
    fn list_membership_records(&self, group_id: &GroupId) -> StoreResult<Vec<MembershipRecord>>;

    /// 批量幂等追加签名成员记录，返回本次实际新增条数。
    ///
    /// 若同一 `op_id` 出现不同字节内容，必须返回 `StoreError::Corrupted` 阻断污染。
    fn append_membership_records(&self, records: &[MembershipRecord]) -> StoreResult<usize>;

    /// 原子提交一次本机出站事件：更新元数据检查点/序号、保存历史、可选保存共享密文包及逐目标待发任务。
    fn save_outbound_event_atomic(
        &self,
        meta: &DeviceRuntimeMeta,
        entry: &HistoryEntry,
        blob: Option<&EventBlobRecord>,
        tasks: &[OutboxTask],
    ) -> StoreResult<()>;

    /// 原子提交一次已验证的入站事件：保存历史记录与防重放回执记录。
    fn save_inbound_event_atomic(
        &self,
        entry: &HistoryEntry,
        replay: &ReplayEntry,
    ) -> StoreResult<()>;

    /// 分页检索本地历史摘要（支持类型筛选、大小写无关关键字过滤与游标续扫）。
    fn query_history(&self, query: &HistoryQuery) -> StoreResult<HistoryPage>;

    /// 按需读取并解密单条完整历史载荷（供点击复制和详情预览使用）。
    fn get_history_entry(&self, event_id: &EventId) -> StoreResult<Option<HistoryEntry>>;

    /// 删除单条本地历史记录（不影响成员安全日志、防重放记录或未完成投递任务）。
    fn delete_history(&self, event_id: &EventId) -> StoreResult<bool>;

    /// 清空全部本地历史记录，返回清理条数（绝不清理成员安全记录与防重放进度）。
    fn clear_history(&self) -> StoreResult<usize>;

    /// 设置或取消单条历史记录的收藏置顶状态（存在并更新时返回 `true`）。
    fn set_history_pinned(&self, event_id: &EventId, pinned: bool) -> StoreResult<bool>;

    /// 更新单条历史记录的加密短备注（空白自动归一为 `None`，超长截断至 120 字符；存在并更新时返回 `true`）。
    fn set_history_note(&self, event_id: &EventId, note: Option<String>) -> StoreResult<bool>;

    /// 在最近 `dedup_window_ms` 时间窗内查找同 `content_hash` 且非阅后即焚的最近一条历史记录。
    ///
    /// 若命中，在单次短事务内将其 `created_at_ms` 刷新为 `new_created_at_ms`（顶到最前），
    /// 保留原有 `pinned` 与 `note` 不丢失并返回更新后的轻量摘要；未命中返回 `Ok(None)`。
    fn bump_recent_duplicate(
        &self,
        content_hash: &Digest32,
        new_created_at_ms: u64,
        dedup_window_ms: u64,
    ) -> StoreResult<Option<HistorySummary>>;

    /// 删除所有 `ephemeral_expires_at_ms <= Some(now_ms)` 的阅后即焚记录（哪怕被收藏也按安全要求销毁），
    /// 返回被销毁的 `EventId` 列表。
    fn purge_expired_ephemeral(&self, now_ms: u64) -> StoreResult<Vec<EventId>>;

    /// 按选项清空本地历史记录（`keep_pinned == true` 时保留所有收藏条目）。
    fn clear_history_with_options(&self, keep_pinned: bool) -> StoreResult<usize>;

    /// 按最大保留条数与最老过期时长清理未收藏历史，返回被删除的 `EventId` 列表（便于回收孤立文件块）。
    fn prune_history(
        &self,
        max_items: Option<usize>,
        max_age_ms: Option<u64>,
        now_ms: u64,
    ) -> StoreResult<Vec<EventId>>;

    /// 按磁盘缓存字节预算淘汰最老的未收藏文件历史记录，返回被删除的 `EventId` 列表（收藏项永不淘汰）。
    fn prune_unpinned_files_for_budget(&self, max_bytes: u64) -> StoreResult<Vec<EventId>>;

    /// 收集所有现存文件历史条目及活跃出站任务引用的密文分块摘要集合（供密文仓孤立分块垃圾回收）。
    fn list_referenced_file_digests(&self) -> StoreResult<BTreeSet<Digest32>>;

    /// 回收已过期或全部终态的 `outbox`、无活跃出站引用的 `event_blobs` 以及已过期的 `replay_guard` 记录，返回清理总行数。
    fn gc_expired_and_completed(&self, now_ms: u64, retention_ms: u64) -> StoreResult<usize>;

    /// 读取指定事件的共享加密载荷包。
    fn get_event_blob(&self, event_id: &EventId) -> StoreResult<Option<EventBlobRecord>>;

    /// 批量查询处于活跃待发状态且未过期的出站任务（受 `limit` 有界约束）。
    fn list_pending_outbox(&self, now_ms: u64, limit: usize) -> StoreResult<Vec<OutboxTask>>;

    /// 查询某条事件关联的全部逐目标投递任务。
    fn list_outbox_for_event(&self, event_id: &EventId) -> StoreResult<Vec<OutboxTask>>;

    /// 更新单个目标投递任务的状态（推进重试计数并记录脱敏失败原因）。
    fn update_outbox_status(
        &self,
        event_id: &EventId,
        target_membership_id: &MembershipId,
        status: OutboxStatus,
        updated_at_ms: u64,
        last_error: Option<String>,
    ) -> StoreResult<bool>;

    /// 批量终止针对指定被撤销 `target_membership_id` 的全部活跃出站任务，返回终止条数。
    fn revoke_outbox_for_target(
        &self,
        target_membership_id: &MembershipId,
        updated_at_ms: u64,
    ) -> StoreResult<usize>;

    /// 批量终止属于指定旧组的全部活跃出站任务（用于主动退组或本机被移除），返回终止条数。
    fn revoke_outbox_for_group(&self, group_id: &GroupId, updated_at_ms: u64)
        -> StoreResult<usize>;

    /// 查询指定 `(source_membership_id, event_id)` 的防重放记录。
    fn get_replay_entry(
        &self,
        source_membership_id: &MembershipId,
        event_id: &EventId,
    ) -> StoreResult<Option<ReplayEntry>>;

    /// 按 `event_id` 查找对应的防重放记录（供桌面端完成系统剪贴板写入后补签 `Written` 回执）。
    fn get_replay_entry_by_event(&self, event_id: &EventId) -> StoreResult<Option<ReplayEntry>>;

    /// 原地刷新已存在的防重放缓存回执（用于重复事件命中但缓存回执临期/过期时的重签更新，不触碰历史表）。
    fn update_replay_receipt(&self, replay: &ReplayEntry) -> StoreResult<bool>;
}
