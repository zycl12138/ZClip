//! 跨平台共享同步总控引擎（[`SyncEngine`]）。
//!
//! 核心职责：
//! - 首次启动单机即用：自动生成单机创世组，不依赖外部账号或中转服务器；
//! - 本机剪贴板采集：按 `(boot_id, change_count)` 操作代次判重（绝不按正文去重）、
//!   暂停态静默忽略、隐藏/不支持项抑制、启动采集永久禁自动写入与自身写入回环抑制；
//! - 端到端加密出站：冻结有效成员列表，单次加密载荷 + 逐目标封装密钥 + 短事务原子提交；
//! - 出站派发与可验证回执：严格区分服务端暂存（`StagedOnServer`）与目标端签名回执
//!   （`Delivered` / `WrittenOnTarget`），任何安全校验失败立即阻断，绝不降级明文；
//! - 入站接收与防重放：验组、验权、验摘要、防恶意同 ID 重放、合法重传幂等返回原回执，
//!   并在全部条件同时满足时触发桌面端 5 秒实时自动写入及防回环登记；
//! - 平等设备组与精准撤销：移除 `c1` 立即终止 `c1` 活跃出站任务而不影响其他成员或未来新 `c2`，
//!   本机被移除或主动退组时终止旧组任务并重置为全新单机创世组，同时 100% 保留本机历史。

use std::collections::{BTreeSet, VecDeque};
use std::sync::{Arc, Mutex};

use thiserror::Error;
use tracing::{debug, info, warn};
use zclip_crypto::identity::{DeviceKeyMaterial, DevicePublicIdentity};
use zclip_crypto::{sha256, CryptoError};
use zclip_protocol::delivery::{
    open_clipboard_envelope, seal_clipboard_envelope, CancelReason, ClipboardPayload, ContentKind,
    DeliveryDescriptor, EncryptedEnvelope, ReceiptPhase, SignedCancel, SignedReceipt,
};
use zclip_protocol::membership::{
    evaluate_group_records, validate_incoming_records, GroupState, MembershipRecord,
};
use zclip_protocol::types::{
    DeviceId, Digest32, EventId, GroupId, MembershipId, PlatformKind, DEFAULT_REALTIME_WINDOW_MS,
    MAX_CONTROL_TTL_MS, MAX_EVENT_TTL_MS, MAX_RECORD_DEPS,
};
use zclip_protocol::ProtocolError;
use zclip_storage::__serde::{Deserialize, Serialize};
use zclip_storage::{
    compute_payload_content_hash, ClipboardCheckpoint, DeviceRuntimeMeta, EventBlobRecord,
    HistoryEntry, HistoryPage, HistoryQuery, OutboxStatus, OutboxTask, ReplayEntry, Store,
    StoreError,
};

use crate::clock::Clock;
use crate::secret_guard::{
    inspect_text_sensitivity, is_high_risk_secret, is_otp, SecretGuardPolicy, SensitiveMatchKind,
};
use crate::transport::{SendOutcome, Transport};

/// 自身写入剪贴板后的默认回环抑制窗口（5 秒，单位毫秒）。
pub const SELF_WRITE_SUPPRESS_WINDOW_MS: u64 = 5_000;

/// 自身写入回环抑制环形队列最大容量（保留最近 8 条写入指纹）。
const MAX_SELF_WRITE_GUARD_ENTRIES: usize = 8;

/// 出站任务指数退避基础间隔（2 秒，依次 2s/4s/8s/16s/32s/60s）。
pub const OUTBOX_BACKOFF_BASE_MS: u64 = 2_000;

/// 出站任务指数退避最大间隔上限（60 秒）。
pub const OUTBOX_BACKOFF_MAX_MS: u64 = 60_000;

/// 已在服务端暂存（`StagedOnServer`）任务重新探测直连的默认间隔（30 秒）。
pub const OUTBOX_STAGED_RETRY_INTERVAL_MS: u64 = 30_000;

/// 重复入站命中缓存回执时触发自动重签的剩余有效期阈值（30 秒）。
const RECEIPT_REFRESH_MARGIN_MS: u64 = 30_000;

/// 入站取消记录的内存有界集合上限（防源端取消后迟到重放被重新接受）。
const MAX_CANCELLED_INBOUND_ENTRIES: usize = 256;

/// 同步核心引擎统一错误类型（所有错误信息严禁包含剪贴板明文、私钥或配对凭据）。
#[derive(Debug, Error)]
pub enum CoreError {
    /// 安全校验失败（篡改、重放冲突、错组、未授权、伪造回执或解密失败），必须阻断。
    #[error("安全阻断: {0}")]
    SecurityBlocked(String),

    /// 协议层校验错误。
    #[error("协议校验失败: {0}")]
    Protocol(#[from] ProtocolError),

    /// 密码学运算失败。
    #[error("密码学运算失败: {0}")]
    Crypto(#[from] CryptoError),

    /// 本地持久化存储错误。
    #[error("存储操作失败: {0}")]
    Storage(#[from] StoreError),

    /// 当前业务状态或入参前置条件不满足。
    #[error("非法操作或状态不满足: {0}")]
    InvalidState(String),

    /// 内部并发队列或锁不可用。
    #[error("队列或内部状态不可用: {0}")]
    QueueUnavailable(String),
}

/// 同步核心引擎统一结果类型。
pub type CoreResult<T> = Result<T, CoreError>;

/// 本机剪贴板采集输入参数。
#[derive(Debug, Clone)]
pub struct LocalCaptureInput {
    /// 当前操作系统启动代次标识。
    pub boot_id: String,
    /// 当前系统剪贴板变化编号。
    pub change_count: u64,
    /// 本次读取到的剪贴板载荷（暂停态或隐藏/不支持项时可传 `None`）。
    pub payload: Option<ClipboardPayload>,
    /// 是否为应用刚启动时采集的既有剪贴板内容（为 `true` 时强制 `realtime_eligible = false`）。
    pub is_startup: bool,
    /// 是否为密码管理器标记的隐藏/敏感项或不支持的类型。
    pub is_hidden_or_unsupported: bool,
}

/// 本机剪贴板采集结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaptureOutcome {
    /// 同步处于暂停状态，未读取或入库任何正文。
    IgnoredPaused,
    /// 与最近已持久化的 `(boot_id, change_count)` 一致，跳过重复采集。
    IgnoredDuplicateCheckpoint,
    /// 隐藏项、敏感项、不支持类型或空载荷，已抑制。
    SuppressedHiddenOrUnsupported,
    /// 匹配到最近由 ZClip 自身写入系统剪贴板的内容指纹，已抑制回环。
    SuppressedSelfWrite,
    /// 已作为全新剪贴板事件接纳并原子提交落盘。
    Captured {
        /// 生成的新事件标识。
        event_id: EventId,
        /// 为当前组有效对端成员生成的出站任务数量（单机模式为 0）。
        outbound_task_count: usize,
    },
}

/// 本机智能采集策略选项（`Default` 关闭所有附加策略以完全兼容既有采集行为）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(crate = "zclip_storage::__serde")]
pub struct LocalCaptureOptions {
    /// 重复折叠置顶时间窗（毫秒，如 24 小时 `86_400_000`；`None` 或 `Some(0)` 表示关闭）。
    pub dedup_window_ms: Option<u64>,
    /// 敏感凭据守卫处置策略（`Default` 为 `Off`；推荐按需启用 `LocalOnly` 或 `Ignore`）。
    pub secret_guard: SecretGuardPolicy,
    /// 识别到一次性验证码（OTP）时的自动焚毁秒数（`None` 或 `Some(0)` 表示关闭）。
    pub otp_auto_expire_secs: Option<u32>,
}

impl Default for LocalCaptureOptions {
    fn default() -> Self {
        Self {
            dedup_window_ms: None,
            secret_guard: SecretGuardPolicy::Off,
            otp_auto_expire_secs: None,
        }
    }
}

impl LocalCaptureOptions {
    /// 返回桌面端推荐智能策略：24 小时重复折叠置顶、高危凭据仅存本机、OTP 90 秒阅后即焚。
    pub fn recommended() -> Self {
        Self {
            dedup_window_ms: Some(24 * 60 * 60 * 1_000),
            secret_guard: SecretGuardPolicy::LocalOnly,
            otp_auto_expire_secs: Some(90),
        }
    }
}

/// 带重复折叠置顶、敏感凭据守卫与 OTP 阅后即焚的本机智能采集结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SmartCaptureOutcome {
    /// 同步处于暂停状态，未读取或入库任何正文。
    IgnoredPaused,
    /// 与最近已持久化的 `(boot_id, change_count)` 一致，跳过重复采集。
    IgnoredDuplicateCheckpoint,
    /// 隐藏项、敏感项、不支持类型或空载荷，已抑制。
    SuppressedHiddenOrUnsupported,
    /// 匹配到最近由 ZClip 自身写入系统剪贴板的内容指纹，已抑制回环。
    SuppressedSelfWrite,
    /// 命中高危凭据且策略为 `SecretGuardPolicy::Ignore`，已直接跳过不入库不同步。
    IgnoredSensitiveSecret {
        /// 命中的高危凭据类别。
        kind: SensitiveMatchKind,
    },
    /// 在去重时间窗内命中近期重复记录，已原地刷新时间戳置顶（保留收藏与加密备注）。
    DeduplicatedBumped {
        /// 被原地置顶复用的既有事件标识。
        event_id: EventId,
    },
    /// 已作为全新剪贴板事件接纳并原子提交落盘。
    Captured {
        /// 生成的新事件标识。
        event_id: EventId,
        /// 为当前组有效对端成员生成的出站任务数量（单机或 `LocalOnly` 敏感项为 0）。
        outbound_task_count: usize,
        /// 若命中敏感凭据或一次性验证码，附带命中类别。
        sensitive_match: Option<SensitiveMatchKind>,
        /// 是否因 `SecretGuardPolicy::LocalOnly` 仅存本机而未跨设备同步。
        local_only_secret: bool,
        /// 若为阅后即焚条目，附带自动销毁时间戳（Unix 毫秒）。
        ephemeral_expires_at_ms: Option<u64>,
    },
}

/// 出站队列单轮批量派发汇总报告。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FlushReport {
    /// 本轮扫描处理的活跃任务总数。
    pub attempted: usize,
    /// 目标端已验签确认送达（`Delivered` 或 `WrittenOnTarget`）的任务数。
    pub delivered: usize,
    /// 远程中转服务端仅暂存（`StagedOnServer`，未冒充送达）的任务数。
    pub staged_on_server: usize,
    /// 可重试网络失败并保留待发的任务数。
    pub retryable_failed: usize,
    /// 因安全校验失败被永久阻断（`BlockedSecurity`）的任务数。
    pub security_blocked: usize,
    /// 收到伪造或错绑回执（未推进状态并已记录安全异常）的次数。
    pub invalid_receipts: usize,
    /// 本轮检测到超过有效期并标记为 `Expired` 的任务数。
    pub expired: usize,
    /// 因目标已撤销或跨组被标记为 `Revoked` 的任务数。
    pub revoked: usize,
}

/// 入站加密信封接收与实时自动写入决策结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboundDecision {
    /// 对应事件标识。
    pub event_id: EventId,
    /// 本机签发的保存确认回执（合法重传时幂等返回初次保存的原回执）。
    pub receipt: SignedReceipt,
    /// 当满足实时自动写入条件时额外签发的 `Written` 阶段回执。
    pub written_receipt: Option<SignedReceipt>,
    /// 是否为已接收过的合法重传（`true` 时未新增历史且不触发自动写入）。
    pub is_duplicate: bool,
    /// 是否满足全部条件、应立即写入系统剪贴板。
    pub should_auto_write: bool,
    /// 当 `should_auto_write == true` 时附带解密后的载荷供平台壳写入系统剪贴板。
    pub auto_write_payload: Option<ClipboardPayload>,
}

/// 合并签名成员记录后的状态变更结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MembershipMergeOutcome {
    /// 本次新写入存储的不可变成员记录条数。
    pub inserted_records: usize,
    /// 本次新被移除或退出的成员入组标识列表。
    pub newly_removed_targets: Vec<MembershipId>,
    /// 本次联动终止的活跃出站任务总数。
    pub revoked_outbox_tasks: usize,
    /// 本机是否因被移除或主动退出而自动回到单机创世组。
    pub self_reset_to_standalone: bool,
    /// 合并或重置后的当前组标识。
    pub current_group_id: GroupId,
    /// 合并或重置后的本机入组标识。
    pub self_membership_id: MembershipId,
}

/// 被邀请加入新同步组后的切换结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinGroupOutcome {
    /// 切换前被终止的旧组活跃出站任务数量。
    pub revoked_old_group_tasks: usize,
    /// 切换后的当前同步组标识。
    pub current_group_id: GroupId,
    /// 切换后的本机入组标识。
    pub self_membership_id: MembershipId,
}

/// 最近由 ZClip 自身写入系统剪贴板的轻量指纹守卫条目（零明文驻留）。
#[derive(Debug, Clone, Copy)]
struct SelfWriteGuard {
    fingerprint: Option<Digest32>,
    image_dims: Option<(u32, u32)>,
    image_rgba_digest: Option<Digest32>,
    recorded_at_ms: u64,
}

/// 引擎内存可变运行态（由短锁保护）。
#[derive(Default)]
struct EngineRuntimeState {
    self_write_guards: VecDeque<SelfWriteGuard>,
    cancelled_inbound_order: VecDeque<(MembershipId, EventId)>,
    cancelled_inbound_set: BTreeSet<(MembershipId, EventId)>,
    /// 定时隐身（Timed Pause）到期恢复时间戳（Unix 毫秒，`None` 表示未启用定时隐身）。
    pause_until_ms: Option<u64>,
}

/// ZClip v2 跨平台共享同步核心引擎。
pub struct SyncEngine<S: Store, C: Clock> {
    keys: DeviceKeyMaterial,
    store: Arc<S>,
    clock: Arc<C>,
    platform: PlatformKind,
    runtime: Mutex<EngineRuntimeState>,
}

impl<S: Store, C: Clock> SyncEngine<S, C> {
    /// 初始化同步引擎；首次启动若存储中无元数据则自动生成单机创世组并落盘。
    ///
    /// 若重启恢复时检测到本机 `self_membership_id` 在旧组中已被移除/退出（例如上次在写完删除记录与重置单机组之间崩溃），
    /// 自动撤销旧组残留出站任务并平稳旋转为全新单机创世组，确保绝不永久启动失败。
    pub fn init(
        keys: DeviceKeyMaterial,
        store: Arc<S>,
        clock: Arc<C>,
        platform: PlatformKind,
        display_name: impl Into<String>,
    ) -> CoreResult<Self> {
        let display_name = display_name.into();
        let now_ms = clock.now_ms();

        if let Some(mut meta) = store.load_meta()? {
            // 恢复重启前状态时校验当前组成员记录合法性，绝不篡改既有检查点与序号。
            let records = store.list_membership_records(&meta.current_group_id)?;
            let state = evaluate_group_records(&records)?;
            if !state.is_active(&meta.self_membership_id) {
                if state.removed_memberships.contains(&meta.self_membership_id) {
                    // 崩溃自愈：上次写完删除/退出记录后尚未完成单机组切换即崩溃，启动时自动收尾。
                    let old_group_id = meta.current_group_id;
                    let revoked = store.revoke_outbox_for_group(&old_group_id, now_ms)?;
                    let genesis =
                        MembershipRecord::create_genesis(&keys, meta.display_name.clone(), now_ms)?;
                    let (new_group_id, new_membership_id) = extract_genesis_ids(&genesis)?;
                    store.append_membership_records(&[genesis])?;
                    meta.current_group_id = new_group_id;
                    meta.self_membership_id = new_membership_id;
                    store.save_meta(&meta)?;
                    warn!(
                        old_group_id = %old_group_id,
                        new_group_id = %new_group_id,
                        revoked_outbox_tasks = revoked,
                        "检测到上次退组/被移除后未完成单机组切换，已自动撤销旧组任务并自愈到全新单机创世组"
                    );
                } else {
                    return Err(CoreError::InvalidState(
                        "已持久化的本机入组标识在当前组记录中无效".to_string(),
                    ));
                }
            } else {
                info!(
                    group_id = %meta.current_group_id,
                    membership_id = %meta.self_membership_id,
                    paused = meta.paused,
                    "恢复同步引擎运行状态"
                );
            }
        } else {
            // 首次启动单机即用：自动生成单机创世组，不依赖外部服务器或手动建组。
            let genesis = MembershipRecord::create_genesis(&keys, display_name.clone(), now_ms)?;
            let (group_id, membership_id) = extract_genesis_ids(&genesis)?;
            store.append_membership_records(&[genesis])?;

            let meta = DeviceRuntimeMeta {
                current_group_id: group_id,
                self_membership_id: membership_id,
                display_name,
                paused: false,
                next_source_seq: 1,
                last_local_op_ms: 0,
                checkpoint: None,
            };
            store.save_meta(&meta)?;
            info!(
                group_id = %group_id,
                membership_id = %membership_id,
                "首次启动自动初始化单机创世组"
            );
        }

        Ok(Self {
            keys,
            store,
            clock,
            platform,
            runtime: Mutex::new(EngineRuntimeState::default()),
        })
    }

    /// 返回本机设备身份唯一标识。
    pub fn device_id(&self) -> DeviceId {
        DeviceId(self.keys.device_id())
    }

    /// 返回可安全对外共享的本机公开身份（不含私钥）。
    pub fn public_identity(&self) -> DevicePublicIdentity {
        self.keys.public_identity()
    }

    /// 返回本机密钥材料的不可变引用（供上层配对握手完成双签使用，严禁写入日志）。
    pub fn key_material(&self) -> &DeviceKeyMaterial {
        &self.keys
    }

    /// 返回当前引擎运行的平台类型。
    pub fn platform(&self) -> PlatformKind {
        self.platform
    }

    /// 返回底层存储句柄。
    pub fn store(&self) -> &Arc<S> {
        &self.store
    }

    /// 拆解引擎并归还本机密钥材料、存储与时钟句柄（便于热重启或纯内存重启恢复测试）。
    pub fn into_parts(self) -> (DeviceKeyMaterial, Arc<S>, Arc<C>) {
        (self.keys, self.store, self.clock)
    }

    /// 读取当前持久化运行元数据。
    pub fn current_meta(&self) -> CoreResult<DeviceRuntimeMeta> {
        self.load_meta_required()
    }

    /// 返回当前活跃同步组标识。
    pub fn current_group_id(&self) -> CoreResult<GroupId> {
        Ok(self.load_meta_required()?.current_group_id)
    }

    /// 返回本机在当前同步组中的入组标识。
    pub fn self_membership_id(&self) -> CoreResult<MembershipId> {
        Ok(self.load_meta_required()?.self_membership_id)
    }

    /// 查询当前是否处于暂停同步状态。
    pub fn is_paused(&self) -> CoreResult<bool> {
        Ok(self.load_meta_required()?.paused)
    }

    /// 计算并返回当前活跃同步组的确定性成员视图。
    pub fn active_group_state(&self) -> CoreResult<GroupState> {
        let meta = self.load_meta_required()?;
        self.evaluate_group(&meta.current_group_id)
    }

    /// 导出当前同步组的全部不可变签名成员记录（供组内成员增量同步或新成员加入使用）。
    pub fn export_group_records(&self) -> CoreResult<Vec<MembershipRecord>> {
        let meta = self.load_meta_required()?;
        Ok(self.store.list_membership_records(&meta.current_group_id)?)
    }

    /// 查找并返回本机当前 `self_membership_id` 对应的签名入组记录（`Genesis` 或 `Add`），
    /// 供远程中转路由绑定与补收时提供密码学归属证明。
    pub fn self_membership_record(&self) -> CoreResult<MembershipRecord> {
        let meta = self.load_meta_required()?;
        let records = self.store.list_membership_records(&meta.current_group_id)?;
        records
            .into_iter()
            .find(|rec| match rec {
                MembershipRecord::Genesis(g) => g.membership_id == meta.self_membership_id,
                MembershipRecord::Add(a) => a.membership_id == meta.self_membership_id,
                _ => false,
            })
            .ok_or_else(|| {
                CoreError::InvalidState("未找到本机当前入组身份对应的签名成员记录".to_string())
            })
    }

    /// 切换同步暂停或恢复状态。
    ///
    /// 恢复时若提供 `resume_checkpoint`，仅保存新的操作代次基线，绝不补采暂停期间的剪贴板内容。
    /// 手动切换暂停状态会自动清除已设置的定时隐身截止时间。
    pub fn set_paused(
        &self,
        paused: bool,
        resume_checkpoint: Option<ClipboardCheckpoint>,
    ) -> CoreResult<DeviceRuntimeMeta> {
        let mut guard = self.lock_runtime()?;
        guard.pause_until_ms = None;
        let mut meta = self.load_meta_required()?;
        meta.paused = paused;
        if !paused {
            if let Some(cp) = resume_checkpoint {
                meta.checkpoint = Some(cp);
            }
        }
        self.store.save_meta(&meta)?;
        Ok(meta)
    }

    /// 开启定时隐身（Timed Pause）：立即暂停同步并记录到期自动恢复时间戳（Unix 毫秒）。
    pub fn set_paused_until(&self, until_ms: u64) -> CoreResult<DeviceRuntimeMeta> {
        let mut guard = self.lock_runtime()?;
        let mut meta = self.load_meta_required()?;
        meta.paused = true;
        guard.pause_until_ms = Some(until_ms);
        self.store.save_meta(&meta)?;
        Ok(meta)
    }

    /// 查询当前定时隐身的到期时间戳（Unix 毫秒，未设置或已恢复时返回 `None`）。
    pub fn pause_until_ms(&self) -> CoreResult<Option<u64>> {
        let guard = self.lock_runtime()?;
        Ok(guard.pause_until_ms)
    }

    /// 检查定时隐身是否已到期；若到期则自动将 `paused` 恢复为 `false` 并返回 `Ok(true)`。
    pub fn check_timed_pause_expiry(&self) -> CoreResult<bool> {
        let mut guard = self.lock_runtime()?;
        let now_ms = self.clock.now_ms();
        self.check_timed_pause_expiry_locked(&mut guard, now_ms)
    }

    /// 登记一次刚由 ZClip 自身写入系统剪贴板的内容指纹（仅保存 32 字节摘要，防后续采集回环）。
    pub fn record_self_write(&self, payload: &ClipboardPayload) -> CoreResult<()> {
        let mut guard = self.lock_runtime()?;
        let now_ms = self.clock.now_ms();
        Self::record_self_write_locked(&mut guard, payload, now_ms);
        Ok(())
    }

    /// 登记一次由平台层直接写入系统剪贴板的图片尺寸与 RGBA 像素摘要（兼容系统重编码 PNG 导致的字节差异）。
    pub fn record_self_write_image(
        &self,
        width: u32,
        height: u32,
        rgba_digest: Digest32,
    ) -> CoreResult<()> {
        let mut guard = self.lock_runtime()?;
        let now_ms = self.clock.now_ms();
        Self::prune_expired_self_writes(&mut guard, now_ms);
        while guard.self_write_guards.len() >= MAX_SELF_WRITE_GUARD_ENTRIES {
            guard.self_write_guards.pop_front();
        }
        guard.self_write_guards.push_back(SelfWriteGuard {
            fingerprint: None,
            image_dims: Some((width, height)),
            image_rgba_digest: Some(rgba_digest),
            recorded_at_ms: now_ms,
        });
        Ok(())
    }

    /// 供平台剪贴板监听器按 `(width, height, rgba_digest)` 检查并一次性消费自身写入的图片回环守卫。
    pub fn check_and_consume_self_write_image(
        &self,
        width: u32,
        height: u32,
        rgba_digest: Digest32,
    ) -> CoreResult<bool> {
        let mut guard = self.lock_runtime()?;
        let now_ms = self.clock.now_ms();
        Self::prune_expired_self_writes(&mut guard, now_ms);
        if let Some(idx) = guard.self_write_guards.iter().position(|entry| {
            entry.image_dims == Some((width, height))
                && (entry.image_rgba_digest == Some(rgba_digest)
                    || entry.image_rgba_digest.is_none())
        }) {
            guard.self_write_guards.remove(idx);
            return Ok(true);
        }
        Ok(false)
    }

    /// 处理本机系统剪贴板采集上报（保持既有兼容语义，不启用智能去重与敏感凭据拦截）。
    pub fn ingest_local_capture(&self, input: LocalCaptureInput) -> CoreResult<CaptureOutcome> {
        match self.capture_local_smart(input, LocalCaptureOptions::default())? {
            SmartCaptureOutcome::IgnoredPaused => Ok(CaptureOutcome::IgnoredPaused),
            SmartCaptureOutcome::IgnoredDuplicateCheckpoint => {
                Ok(CaptureOutcome::IgnoredDuplicateCheckpoint)
            }
            SmartCaptureOutcome::SuppressedHiddenOrUnsupported
            | SmartCaptureOutcome::IgnoredSensitiveSecret { .. } => {
                Ok(CaptureOutcome::SuppressedHiddenOrUnsupported)
            }
            SmartCaptureOutcome::SuppressedSelfWrite => Ok(CaptureOutcome::SuppressedSelfWrite),
            SmartCaptureOutcome::DeduplicatedBumped { event_id } => Ok(CaptureOutcome::Captured {
                event_id,
                outbound_task_count: 0,
            }),
            SmartCaptureOutcome::Captured {
                event_id,
                outbound_task_count,
                ..
            } => Ok(CaptureOutcome::Captured {
                event_id,
                outbound_task_count,
            }),
        }
    }

    /// 处理带智能隐私守卫、OTP 阅后即焚与重复折叠置顶的本机剪贴板采集上报。
    pub fn capture_local_smart(
        &self,
        input: LocalCaptureInput,
        options: LocalCaptureOptions,
    ) -> CoreResult<SmartCaptureOutcome> {
        let mut guard = self.lock_runtime()?;
        let now_ms = self.clock.now_ms();
        // 先检查定时隐身是否到期，到期后自动恢复采集与同步。
        let _ = self.check_timed_pause_expiry_locked(&mut guard, now_ms)?;
        let mut meta = self.load_meta_required()?;

        // 1. 暂停期间直接忽略，不读取、不记录也不外发正文。
        if meta.paused {
            return Ok(SmartCaptureOutcome::IgnoredPaused);
        }

        // 2. 严格按操作系统 (boot_id, change_count) 操作代次判重。
        let checkpoint = ClipboardCheckpoint {
            boot_id: input.boot_id,
            change_count: input.change_count,
        };
        if meta.checkpoint.as_ref() == Some(&checkpoint) {
            return Ok(SmartCaptureOutcome::IgnoredDuplicateCheckpoint);
        }

        // 3. 隐藏敏感项、不支持类型或空载荷直接抑制，只推进检查点防止重复扫描。
        let Some(mut payload) = input.payload else {
            meta.checkpoint = Some(checkpoint);
            self.store.save_meta(&meta)?;
            return Ok(SmartCaptureOutcome::SuppressedHiddenOrUnsupported);
        };
        if input.is_hidden_or_unsupported {
            meta.checkpoint = Some(checkpoint);
            self.store.save_meta(&meta)?;
            return Ok(SmartCaptureOutcome::SuppressedHiddenOrUnsupported);
        }

        // 4. 自身写入剪贴板回环抑制（有界环形队列、5 秒 TTL；仅消费命中条目，不匹配时不清空整队列）。
        let content_hash = compute_payload_content_hash(&payload);
        let img_dims = (payload.kind == ContentKind::ImagePng)
            .then(|| payload.image_width.zip(payload.image_height))
            .flatten();
        Self::prune_expired_self_writes(&mut guard, now_ms);
        let matched_idx = guard
            .self_write_guards
            .iter()
            .position(|sw| sw.fingerprint == Some(content_hash))
            .or_else(|| {
                img_dims.and_then(|dims| {
                    guard.self_write_guards.iter().position(|sw| {
                        sw.image_dims == Some(dims) && sw.image_rgba_digest.is_none()
                    })
                })
            });
        if let Some(idx) = matched_idx {
            guard.self_write_guards.remove(idx);
            meta.checkpoint = Some(checkpoint);
            self.store.save_meta(&meta)?;
            debug!("抑制本机自身写入触发的剪贴板回环采集");
            return Ok(SmartCaptureOutcome::SuppressedSelfWrite);
        }

        // 5. 启动时采集到的既有剪贴板内容永久不具备实时自动写入资格。
        if input.is_startup {
            payload.realtime_eligible = false;
        }

        // 6. 敏感凭据守卫与 OTP 阅后即焚检测（仅对文本/链接执行零明文日志扫描）。
        let otp_ttl = options.otp_auto_expire_secs.filter(|&secs| secs > 0);
        let need_scan = options.secret_guard != SecretGuardPolicy::Off || otp_ttl.is_some();
        let mut sensitive_match = None;
        let mut local_only_secret = false;
        if need_scan && matches!(payload.kind, ContentKind::Text | ContentKind::Link) {
            if let Some(text) = payload.text.as_deref() {
                if let Some(kind) = inspect_text_sensitivity(text) {
                    if is_high_risk_secret(kind) {
                        match options.secret_guard {
                            SecretGuardPolicy::Off => {}
                            SecretGuardPolicy::Ignore => {
                                meta.checkpoint = Some(checkpoint);
                                self.store.save_meta(&meta)?;
                                debug!(?kind, "命中高危凭据且策略为 Ignore，已跳过入库与同步");
                                return Ok(SmartCaptureOutcome::IgnoredSensitiveSecret { kind });
                            }
                            SecretGuardPolicy::LocalOnly => {
                                sensitive_match = Some(kind);
                                local_only_secret = true;
                                debug!(?kind, "命中高危凭据且策略为 LocalOnly，仅存本机加密库");
                            }
                        }
                    } else if is_otp(kind) {
                        sensitive_match = Some(kind);
                        if let Some(ttl_secs) = otp_ttl {
                            payload.ephemeral_ttl_secs = Some(ttl_secs);
                        }
                    }
                }
            }
        }

        let ephemeral_expires_at_ms = payload
            .ephemeral_ttl_secs
            .filter(|&secs| secs > 0)
            .map(|secs| now_ms.saturating_add(u64::from(secs).saturating_mul(1_000)));

        // 7. 重复折叠置顶：启用去重窗且非启动采集、非文件、非阅后即焚时，优先原地置顶近期同内容条目。
        if let Some(dedup_window_ms) = options.dedup_window_ms.filter(|&w| w > 0) {
            if !input.is_startup
                && payload.kind != ContentKind::File
                && ephemeral_expires_at_ms.is_none()
            {
                if let Some(bumped) =
                    self.store
                        .bump_recent_duplicate(&content_hash, now_ms, dedup_window_ms)?
                {
                    meta.checkpoint = Some(checkpoint);
                    meta.last_local_op_ms = now_ms;
                    self.store.save_meta(&meta)?;
                    return Ok(SmartCaptureOutcome::DeduplicatedBumped {
                        event_id: bumped.event_id,
                    });
                }
            }
        }

        let group_state = self.evaluate_group(&meta.current_group_id)?;
        let peers = group_state.peer_members(&meta.self_membership_id);

        let event_id = EventId::random();
        let source_seq = meta.next_source_seq;
        let expires_at_ms = now_ms.saturating_add(MAX_EVENT_TTL_MS);

        // 若存在有效对端成员且非 LocalOnly 高危凭据，则冻结目标并端到端加密载荷。
        let (blob, tasks) = if peers.is_empty() || local_only_secret {
            (None, Vec::new())
        } else {
            let envelope = seal_clipboard_envelope(
                event_id,
                meta.current_group_id,
                meta.self_membership_id,
                &self.keys,
                source_seq,
                &peers,
                &payload,
                now_ms,
                MAX_EVENT_TTL_MS,
            )?;
            let outbox_tasks: Vec<OutboxTask> = peers
                .iter()
                .map(|member| OutboxTask {
                    event_id,
                    target_membership_id: member.membership_id,
                    origin_group_id: meta.current_group_id,
                    status: OutboxStatus::Pending,
                    created_at_ms: now_ms,
                    expires_at_ms,
                    updated_at_ms: now_ms,
                    retry_count: 0,
                    last_error: None,
                })
                .collect();
            let blob = EventBlobRecord {
                event_id,
                descriptor: envelope.descriptor,
                ciphertext_body: envelope.ciphertext_body,
            };
            (Some(blob), outbox_tasks)
        };

        // 构造更新后的元数据与历史记录，在单次短事务内原子落盘。
        meta.next_source_seq = meta.next_source_seq.saturating_add(1);
        meta.checkpoint = Some(checkpoint);
        if !input.is_startup {
            meta.last_local_op_ms = now_ms;
        }

        let entry = HistoryEntry {
            event_id,
            origin_group_id: meta.current_group_id,
            source_device_id: self.device_id(),
            source_membership_id: meta.self_membership_id,
            source_seq,
            created_at_ms: now_ms,
            expires_at_ms,
            kind: payload.kind,
            payload,
            is_local: true,
            is_startup: input.is_startup,
            is_backfill: false,
            pinned: false,
            note: None,
            ephemeral_expires_at_ms,
            content_hash: Some(content_hash),
        };

        self.store
            .save_outbound_event_atomic(&meta, &entry, blob.as_ref(), &tasks)?;

        Ok(SmartCaptureOutcome::Captured {
            event_id,
            outbound_task_count: tasks.len(),
            sensitive_match,
            local_only_secret,
            ephemeral_expires_at_ms,
        })
    }

    /// 手动向当前组全部或指定部分有效成员发送一条新剪贴板事件（永久不具备实时自动写入资格）。
    pub fn send_manual(
        &self,
        mut payload: ClipboardPayload,
        target_memberships: Option<&[MembershipId]>,
    ) -> CoreResult<EventId> {
        // 手动补发/定向发送永久禁用对端自动覆盖系统剪贴板。
        payload.realtime_eligible = false;
        let _guard = self.lock_runtime()?;
        let mut meta = self.load_meta_required()?;
        if meta.paused {
            return Err(CoreError::InvalidState(
                "同步处于暂停状态，禁止发送剪贴板内容".to_string(),
            ));
        }

        let group_state = self.evaluate_group(&meta.current_group_id)?;
        let selected_targets = match target_memberships {
            None => group_state.peer_members(&meta.self_membership_id),
            Some(ids) => {
                let mut seen = BTreeSet::new();
                let mut list = Vec::with_capacity(ids.len());
                for mid in ids {
                    if *mid == meta.self_membership_id {
                        return Err(CoreError::InvalidState(
                            "手动发送目标不能包含本机自身".to_string(),
                        ));
                    }
                    if !seen.insert(*mid) {
                        continue;
                    }
                    let member = group_state.active_members.get(mid).ok_or_else(|| {
                        CoreError::SecurityBlocked(
                            "手动发送目标未在当前同步组中获得有效授权".to_string(),
                        )
                    })?;
                    list.push(member);
                }
                list
            }
        };

        if selected_targets.is_empty() {
            return Err(CoreError::InvalidState(
                "当前没有可发送的有效目标设备".to_string(),
            ));
        }

        let now_ms = self.clock.now_ms();
        let event_id = EventId::random();
        let source_seq = meta.next_source_seq;
        let expires_at_ms = now_ms.saturating_add(MAX_EVENT_TTL_MS);

        let envelope = seal_clipboard_envelope(
            event_id,
            meta.current_group_id,
            meta.self_membership_id,
            &self.keys,
            source_seq,
            &selected_targets,
            &payload,
            now_ms,
            MAX_EVENT_TTL_MS,
        )?;
        let tasks: Vec<OutboxTask> = selected_targets
            .iter()
            .map(|member| OutboxTask {
                event_id,
                target_membership_id: member.membership_id,
                origin_group_id: meta.current_group_id,
                status: OutboxStatus::Pending,
                created_at_ms: now_ms,
                expires_at_ms,
                updated_at_ms: now_ms,
                retry_count: 0,
                last_error: None,
            })
            .collect();
        let blob = EventBlobRecord {
            event_id,
            descriptor: envelope.descriptor,
            ciphertext_body: envelope.ciphertext_body,
        };

        meta.next_source_seq = meta.next_source_seq.saturating_add(1);
        meta.last_local_op_ms = now_ms;

        let ephemeral_expires_at_ms = payload
            .ephemeral_ttl_secs
            .filter(|&secs| secs > 0)
            .map(|secs| now_ms.saturating_add(u64::from(secs).saturating_mul(1_000)));
        let content_hash = Some(compute_payload_content_hash(&payload));
        let entry = HistoryEntry {
            event_id,
            origin_group_id: meta.current_group_id,
            source_device_id: self.device_id(),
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
            ephemeral_expires_at_ms,
            content_hash,
        };

        self.store
            .save_outbound_event_atomic(&meta, &entry, Some(&blob), &tasks)?;
        Ok(event_id)
    }

    /// 主动发布一条剪贴板或文件事件（兼容单机模式：无对端时仅加密落盘历史，有对端时同步入队出站）。
    pub fn publish_local_payload(
        &self,
        event_id: EventId,
        payload: ClipboardPayload,
    ) -> CoreResult<usize> {
        let _guard = self.lock_runtime()?;
        let mut meta = self.load_meta_required()?;
        if meta.paused {
            return Err(CoreError::InvalidState(
                "同步处于暂停状态，禁止发送内容".to_string(),
            ));
        }

        let group_state = self.evaluate_group(&meta.current_group_id)?;
        let peers = group_state.peer_members(&meta.self_membership_id);

        let now_ms = self.clock.now_ms();
        let source_seq = meta.next_source_seq;
        let expires_at_ms = now_ms.saturating_add(MAX_EVENT_TTL_MS);

        let (blob, tasks) = if peers.is_empty() {
            (None, Vec::new())
        } else {
            let envelope = seal_clipboard_envelope(
                event_id,
                meta.current_group_id,
                meta.self_membership_id,
                &self.keys,
                source_seq,
                &peers,
                &payload,
                now_ms,
                MAX_EVENT_TTL_MS,
            )?;
            let outbox_tasks: Vec<OutboxTask> = peers
                .iter()
                .map(|member| OutboxTask {
                    event_id,
                    target_membership_id: member.membership_id,
                    origin_group_id: meta.current_group_id,
                    status: OutboxStatus::Pending,
                    created_at_ms: now_ms,
                    expires_at_ms,
                    updated_at_ms: now_ms,
                    retry_count: 0,
                    last_error: None,
                })
                .collect();
            let blob = EventBlobRecord {
                event_id,
                descriptor: envelope.descriptor,
                ciphertext_body: envelope.ciphertext_body,
            };
            (Some(blob), outbox_tasks)
        };

        meta.next_source_seq = meta.next_source_seq.saturating_add(1);
        meta.last_local_op_ms = now_ms;

        let ephemeral_expires_at_ms = payload
            .ephemeral_ttl_secs
            .filter(|&secs| secs > 0)
            .map(|secs| now_ms.saturating_add(u64::from(secs).saturating_mul(1_000)));
        let content_hash = Some(compute_payload_content_hash(&payload));
        let entry = HistoryEntry {
            event_id,
            origin_group_id: meta.current_group_id,
            source_device_id: self.device_id(),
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
            ephemeral_expires_at_ms,
            content_hash,
        };

        self.store
            .save_outbound_event_atomic(&meta, &entry, blob.as_ref(), &tasks)?;
        Ok(tasks.len())
    }

    /// 设置或取消单条历史记录的收藏置顶状态。
    pub fn set_history_pinned(&self, event_id: &EventId, pinned: bool) -> CoreResult<bool> {
        Ok(self.store.set_history_pinned(event_id, pinned)?)
    }

    /// 更新单条历史记录的加密短备注（空白自动归一为 `None`，超长截断至 120 字符）。
    pub fn set_history_note(&self, event_id: &EventId, note: Option<String>) -> CoreResult<bool> {
        Ok(self.store.set_history_note(event_id, note)?)
    }

    /// 清理全部已到期的阅后即焚历史记录（哪怕被误标收藏也按安全策略彻底销毁），返回被销毁的事件 ID 列表。
    pub fn purge_expired_ephemeral(&self) -> CoreResult<Vec<EventId>> {
        let now_ms = self.clock.now_ms();
        Ok(self.store.purge_expired_ephemeral(now_ms)?)
    }

    /// 按选项清空本地历史（`keep_pinned == true` 时保留全部收藏条目）。
    pub fn clear_history_with_options(&self, keep_pinned: bool) -> CoreResult<usize> {
        Ok(self.store.clear_history_with_options(keep_pinned)?)
    }

    /// 按最大条数与保留时长自动清理过期未收藏历史，返回被删除的事件 ID 列表。
    pub fn prune_history(
        &self,
        max_items: Option<usize>,
        max_age_ms: Option<u64>,
    ) -> CoreResult<Vec<EventId>> {
        let now_ms = self.clock.now_ms();
        Ok(self.store.prune_history(max_items, max_age_ms, now_ms)?)
    }

    /// 收集全部现存文件历史记录及活跃出站任务引用的加密分块摘要集合（用于密文仓孤立分块 GC）。
    pub fn list_referenced_file_digests(&self) -> CoreResult<BTreeSet<Digest32>> {
        Ok(self.store.list_referenced_file_digests()?)
    }

    /// 按磁盘缓存字节预算淘汰最老的未收藏文件历史记录，返回被删除的事件 ID 列表。
    pub fn prune_unpinned_files_for_budget(&self, max_bytes: u64) -> CoreResult<Vec<EventId>> {
        Ok(self.store.prune_unpinned_files_for_budget(max_bytes)?)
    }

    /// 垃圾回收已过期或全部终态的 `outbox`、无活跃引用的 `event_blobs` 与过期 `replay_guard`，返回清理总行数。
    pub fn gc_storage(&self, retention_ms: u64) -> CoreResult<usize> {
        let now_ms = self.clock.now_ms();
        Ok(self.store.gc_expired_and_completed(now_ms, retention_ms)?)
    }

    /// 更新本机持久化展示名称。
    pub fn update_display_name(
        &self,
        new_name: impl Into<String>,
    ) -> CoreResult<DeviceRuntimeMeta> {
        let _guard = self.lock_runtime()?;
        let mut meta = self.load_meta_required()?;
        let trimmed = new_name.into().trim().to_string();
        if trimmed.is_empty() {
            return Err(CoreError::InvalidState("设备名称不能为空".to_string()));
        }
        meta.display_name = trimmed.chars().take(64).collect();
        self.store.save_meta(&meta)?;
        Ok(meta)
    }

    /// 分页查询本地历史轻量摘要列表。
    pub fn query_history(&self, query: &HistoryQuery) -> CoreResult<HistoryPage> {
        Ok(self.store.query_history(query)?)
    }

    /// 按需解密并读取单条完整历史记录。
    pub fn get_history_entry(&self, event_id: &EventId) -> CoreResult<Option<HistoryEntry>> {
        Ok(self.store.get_history_entry(event_id)?)
    }

    /// 删除单条本地历史记录（不影响成员安全状态与防重放记录）。
    pub fn delete_history(&self, event_id: &EventId) -> CoreResult<bool> {
        Ok(self.store.delete_history(event_id)?)
    }

    /// 清空全部本地历史记录（绝不影响成员安全状态与防重放记录）。
    pub fn clear_history(&self) -> CoreResult<usize> {
        Ok(self.store.clear_history()?)
    }

    /// 查询指定事件的全部逐目标出站任务状态。
    pub fn list_outbox_for_event(&self, event_id: &EventId) -> CoreResult<Vec<OutboxTask>> {
        Ok(self.store.list_outbox_for_event(event_id)?)
    }

    /// 批量拉取出站活跃任务并通过 `transport` 逐目标派发（默认跳过未到指数退避或暂存重探窗口的任务）。
    pub fn flush_outbox(&self, transport: &dyn Transport, limit: usize) -> CoreResult<FlushReport> {
        self.flush_outbox_with_options(transport, limit, false)
    }

    /// 带控制选项的批量出站派发：`force_staged == true` 时显式触发对 `StagedOnServer` 任务的直连重试。
    ///
    /// 安全与性能约束：
    /// - 基于 `retry_count` 与 `updated_at_ms` 实施 2s~60s 指数退避，`StagedOnServer` 默认 30s 重探，
    ///   且扩大候选扫描窗跳过退避中任务，杜绝离线设备饿死在线设备；
    /// - 每次发包前后加锁复核最新成员授权态与任务当前状态，并发撤销后立即丢弃回执、绝不覆盖终态；
    /// - 按需逐事件读取密文体，最多仅在内存中保留当前正在处理的单条事件载荷包，杜绝 `limit × 32 MiB` 峰值暴涨。
    pub fn flush_outbox_with_options(
        &self,
        transport: &dyn Transport,
        limit: usize,
        force_staged: bool,
    ) -> CoreResult<FlushReport> {
        let mut report = FlushReport::default();
        if limit == 0 {
            return Ok(report);
        }

        let now_ms = {
            let _guard = self.lock_runtime()?;
            let meta = self.load_meta_required()?;
            if meta.paused {
                return Ok(report);
            }
            self.clock.now_ms()
        };

        // 扩大候选扫描窗口以跳过处于指数退避期的离线任务，避免在线目标被饿死。
        let scan_limit = limit.saturating_mul(8).clamp(limit, 512);
        let candidate_tasks = self.store.list_pending_outbox(0, scan_limit)?;
        // 仅缓存相邻任务共享的最近 1 条事件密文包，切换到下一事件时立即释放内存。
        let mut current_blob: Option<EventBlobRecord> = None;

        for task in candidate_tasks {
            if report.attempted >= limit {
                break;
            }
            if !is_outbox_task_due(&task, now_ms, force_staged) {
                continue;
            }

            // 1. 发包前加锁复核最新元数据、成员授权态与任务实时状态（防并发撤销/退组/暂停竞态）。
            let pre_check = {
                let _guard = self.lock_runtime()?;
                let meta = self.load_meta_required()?;
                if meta.paused {
                    return Ok(report);
                }
                let latest_now = self.clock.now_ms();
                let current_task = self
                    .store
                    .list_outbox_for_event(&task.event_id)?
                    .into_iter()
                    .find(|t| t.target_membership_id == task.target_membership_id);
                let Some(live_task) = current_task else {
                    continue;
                };
                if !live_task.status.is_active() {
                    continue;
                }
                if latest_now > live_task.expires_at_ms {
                    self.store.update_outbox_status(
                        &live_task.event_id,
                        &live_task.target_membership_id,
                        OutboxStatus::Expired,
                        latest_now,
                        Some("event_expired".to_string()),
                    )?;
                    report.attempted += 1;
                    report.expired += 1;
                    continue;
                }

                let group_state = self.evaluate_group(&meta.current_group_id)?;
                if live_task.origin_group_id != meta.current_group_id
                    || !group_state.is_active(&live_task.target_membership_id)
                {
                    self.store.update_outbox_status(
                        &live_task.event_id,
                        &live_task.target_membership_id,
                        OutboxStatus::Revoked,
                        latest_now,
                        Some("target_not_active".to_string()),
                    )?;
                    report.attempted += 1;
                    report.revoked += 1;
                    continue;
                }

                // 按需加载当前事件的密文体（与上一条相同时直接复用，否则替换并释放旧密文）。
                let need_load = current_blob
                    .as_ref()
                    .map_or(true, |b| b.event_id != live_task.event_id);
                if need_load {
                    current_blob = self.store.get_event_blob(&live_task.event_id)?;
                }
                let Some(ref blob) = current_blob else {
                    self.store.update_outbox_status(
                        &live_task.event_id,
                        &live_task.target_membership_id,
                        OutboxStatus::BlockedSecurity,
                        latest_now,
                        Some("missing_event_blob".to_string()),
                    )?;
                    report.attempted += 1;
                    report.security_blocked += 1;
                    continue;
                };

                (
                    live_task,
                    EncryptedEnvelope {
                        descriptor: blob.descriptor.clone(),
                        ciphertext_body: blob.ciphertext_body.clone(),
                    },
                )
            };

            let (live_task, envelope) = pre_check;
            report.attempted += 1;

            // 2. 释放内部锁执行网络投递，避免阻塞并发成员同步或用户操作。
            let outcome = transport.send_envelope(live_task.target_membership_id, &envelope);

            // 3. 发包后重新加锁复核最新成员授权态与任务当前状态，并发撤销后绝不覆盖终态。
            {
                let _guard = self.lock_runtime()?;
                let meta = self.load_meta_required()?;
                let post_now = self.clock.now_ms();
                let current_task = self
                    .store
                    .list_outbox_for_event(&live_task.event_id)?
                    .into_iter()
                    .find(|t| t.target_membership_id == live_task.target_membership_id);
                let Some(fresh_task) = current_task else {
                    continue;
                };
                if !fresh_task.status.is_active() {
                    debug!(
                        event_id = %live_task.event_id,
                        target_membership_id = %live_task.target_membership_id,
                        status = ?fresh_task.status,
                        "发包期间出站任务已被并发终止，丢弃滞后投递结果"
                    );
                    continue;
                }

                let group_state = self.evaluate_group(&meta.current_group_id)?;
                if fresh_task.origin_group_id != meta.current_group_id
                    || !group_state.is_active(&fresh_task.target_membership_id)
                {
                    let _ = self.store.update_outbox_status(
                        &fresh_task.event_id,
                        &fresh_task.target_membership_id,
                        OutboxStatus::Revoked,
                        post_now,
                        Some("target_revoked_inflight".to_string()),
                    )?;
                    report.revoked += 1;
                    continue;
                }

                let Some(ref blob) = current_blob else {
                    continue;
                };

                match outcome {
                    SendOutcome::AcceptedByPeer { route: _, receipt } => {
                        match self.apply_receipt_with_context(
                            &receipt,
                            &fresh_task,
                            blob,
                            &group_state,
                        ) {
                            Ok(_) => {
                                report.delivered += 1;
                            }
                            Err(err) => {
                                // 伪造或错绑回执绝不推进任务状态，仅记录脱敏安全告警。
                                warn!(
                                    event_id = %fresh_task.event_id,
                                    target_membership_id = %fresh_task.target_membership_id,
                                    error = %err,
                                    "收到非法或错绑回执，拒绝推进投递状态"
                                );
                                report.invalid_receipts += 1;
                            }
                        }
                    }
                    SendOutcome::StagedOnServer => {
                        // 服务端暂存仅推进为 StagedOnServer，绝不能冒充目标已送达。
                        if self.store.update_outbox_status(
                            &fresh_task.event_id,
                            &fresh_task.target_membership_id,
                            OutboxStatus::StagedOnServer,
                            post_now,
                            None,
                        )? {
                            report.staged_on_server += 1;
                        }
                    }
                    SendOutcome::NetworkRetryable(reason) => {
                        if self.store.update_outbox_status(
                            &fresh_task.event_id,
                            &fresh_task.target_membership_id,
                            OutboxStatus::Pending,
                            post_now,
                            Some(sanitize_reason(&reason)),
                        )? {
                            report.retryable_failed += 1;
                        }
                    }
                    SendOutcome::SecurityBlocked(reason) => {
                        // 安全校验失败必须立即阻断该目标任务，严禁重试或降级明文。
                        warn!(
                            event_id = %fresh_task.event_id,
                            target_membership_id = %fresh_task.target_membership_id,
                            reason = %sanitize_reason(&reason),
                            "出站投递触发安全阻断，立即停止重试"
                        );
                        if self.store.update_outbox_status(
                            &fresh_task.event_id,
                            &fresh_task.target_membership_id,
                            OutboxStatus::BlockedSecurity,
                            post_now,
                            Some(sanitize_reason(&reason)),
                        )? {
                            report.security_blocked += 1;
                        }
                    }
                }
            }
        }

        Ok(report)
    }

    /// 严格核验目标端返回的可验证接收回执并推进对应出站任务状态。
    ///
    /// 验签失败、字段错绑（如 `c1 -> c2`）、目标已撤销或任务已终结时均返回 [`CoreError::SecurityBlocked`]，
    /// 绝不推进任务状态。
    pub fn apply_receipt(&self, receipt: &SignedReceipt) -> CoreResult<OutboxStatus> {
        let _guard = self.lock_runtime()?;
        let meta = self.load_meta_required()?;
        let group_state = self.evaluate_group(&meta.current_group_id)?;

        let blob = self
            .store
            .get_event_blob(&receipt.event_id)?
            .ok_or_else(|| CoreError::SecurityBlocked("回执关联的出站事件不存在".to_string()))?;

        let tasks = self.store.list_outbox_for_event(&receipt.event_id)?;
        let task = tasks
            .into_iter()
            .find(|t| t.target_membership_id == receipt.target_membership_id)
            .ok_or_else(|| {
                CoreError::SecurityBlocked(
                    "回执中的 target_membership_id 不存在对应出站任务".to_string(),
                )
            })?;

        self.apply_receipt_with_context(receipt, &task, &blob, &group_state)
    }

    /// 接收并验证入站端到端加密事件，执行防重放、解密落盘及桌面实时自动写入决策。
    pub fn receive_envelope(
        &self,
        envelope: &EncryptedEnvelope,
        is_backfill: bool,
    ) -> CoreResult<InboundDecision> {
        let mut guard = self.lock_runtime()?;
        let meta = self.load_meta_required()?;
        let group_state = self.evaluate_group(&meta.current_group_id)?;
        let now_ms = self.clock.now_ms();
        let desc = &envelope.descriptor;

        // 1. 强校验所属组与双端授权身份，任何不匹配立即安全阻断。
        if desc.origin_group_id != meta.current_group_id {
            return Err(CoreError::SecurityBlocked(
                "入站事件所属组与本机当前活跃组不匹配".to_string(),
            ));
        }
        if !group_state.is_active(&meta.self_membership_id) {
            return Err(CoreError::SecurityBlocked(
                "本机当前入组身份未处于有效授权状态".to_string(),
            ));
        }
        if desc.source_membership_id == meta.self_membership_id {
            return Err(CoreError::SecurityBlocked(
                "拒绝接收来源为本机自身的入站事件".to_string(),
            ));
        }
        let source_member = group_state
            .active_members
            .get(&desc.source_membership_id)
            .ok_or_else(|| {
                CoreError::SecurityBlocked("入站事件来源成员未授权或已被撤销".to_string())
            })?;
        if source_member.device_id() != desc.source_device_id {
            return Err(CoreError::SecurityBlocked(
                "入站事件来源 device_id 与组成员公钥绑定不一致".to_string(),
            ));
        }
        if !desc.targets.contains(&meta.self_membership_id) {
            return Err(CoreError::SecurityBlocked(
                "本机入组标识不在入站事件授权目标列表中".to_string(),
            ));
        }

        // 1.5 防未来时钟偏移超限与验签前置：先校验来源签名再访问 replay_guard，杜绝未授权探测。
        if desc.created_at_ms > now_ms.saturating_add(MAX_CONTROL_TTL_MS) {
            return Err(CoreError::SecurityBlocked(
                "入站事件时间戳超前本机时钟超过 300 秒".to_string(),
            ));
        }
        desc.verify_source_signature(&source_member.identity.signing_public_key, now_ms)
            .map_err(|e| CoreError::SecurityBlocked(format!("入站描述符验签失败: {e}")))?;

        if guard
            .cancelled_inbound_set
            .contains(&(desc.source_membership_id, desc.event_id))
        {
            return Err(CoreError::SecurityBlocked(
                "该入站事件已被来源端签名取消".to_string(),
            ));
        }

        // 2. 防重放与幂等检查：核对是否已处理过 (source_membership_id, event_id)。
        if let Some(mut existing) = self
            .store
            .get_replay_entry(&desc.source_membership_id, &desc.event_id)?
        {
            let actual_body_digest = Digest32(sha256(&envelope.ciphertext_body));
            let incoming_desc_digest = desc.unsigned_digest().map_err(|e| {
                CoreError::SecurityBlocked(format!("重传事件描述符摘要计算失败: {e}"))
            })?;
            if desc.ciphertext_digest == existing.ciphertext_digest
                && actual_body_digest == existing.ciphertext_digest
                && incoming_desc_digest == existing.receipt.descriptor_digest
            {
                // 合法重传：若缓存回执已过期或剩余有效期不足 30 秒，用当前 now_ms 自动重签新鲜回执并持久化更新。
                let receipt = if now_ms.saturating_add(RECEIPT_REFRESH_MARGIN_MS)
                    >= existing.receipt.expires_at_ms
                {
                    let fresh = SignedReceipt::sign_from_existing(
                        &existing.receipt,
                        &self.keys,
                        existing.receipt.phase,
                        now_ms,
                    )?;
                    existing.receipt = fresh.clone();
                    let _ = self.store.update_replay_receipt(&existing)?;
                    fresh
                } else {
                    existing.receipt
                };
                return Ok(InboundDecision {
                    event_id: desc.event_id,
                    receipt,
                    written_receipt: None,
                    is_duplicate: true,
                    should_auto_write: false,
                    auto_write_payload: None,
                });
            }
            // 同 event_id 携带不同摘要或不同描述符：明确判定为篡改重放攻击。
            return Err(CoreError::SecurityBlocked(
                "检测到相同 event_id 但密文或描述符摘要不一致的恶意重放".to_string(),
            ));
        }

        // 3. 验证密文完整性并解封解密载荷（任何异常一律安全阻断）。
        let payload = open_clipboard_envelope(
            envelope,
            &source_member.identity.signing_public_key,
            meta.self_membership_id,
            &self.keys,
            now_ms,
        )
        .map_err(|e| CoreError::SecurityBlocked(format!("入站密文验签或解密失败: {e}")))?;

        // 4. 签发 Saved 回执并与历史记录在单次短事务内原子落盘。
        let saved_receipt = SignedReceipt::sign_for_descriptor(
            desc,
            meta.self_membership_id,
            &self.keys,
            ReceiptPhase::Saved,
            now_ms,
        )?;
        let ephemeral_expires_at_ms = payload
            .ephemeral_ttl_secs
            .filter(|&secs| secs > 0)
            .map(|secs| now_ms.saturating_add(u64::from(secs).saturating_mul(1_000)));
        let content_hash = Some(compute_payload_content_hash(&payload));
        let entry = HistoryEntry {
            event_id: desc.event_id,
            origin_group_id: desc.origin_group_id,
            source_device_id: desc.source_device_id,
            source_membership_id: desc.source_membership_id,
            source_seq: desc.source_seq,
            created_at_ms: desc.created_at_ms,
            expires_at_ms: desc.expires_at_ms,
            kind: payload.kind,
            payload: payload.clone(),
            is_local: false,
            is_startup: false,
            is_backfill,
            pinned: false,
            note: None,
            ephemeral_expires_at_ms,
            content_hash,
        };
        let replay = ReplayEntry {
            source_membership_id: desc.source_membership_id,
            event_id: desc.event_id,
            ciphertext_digest: desc.ciphertext_digest,
            received_at_ms: now_ms,
            receipt: saved_receipt.clone(),
        };
        self.store.save_inbound_event_atomic(&entry, &replay)?;

        // 5. 严格判定是否触发桌面端实时自动写入剪贴板（同时防过去超窗与未来超窗 > 5s）。
        let should_auto_write = self.platform.supports_auto_write()
            && !meta.paused
            && !is_backfill
            && payload.realtime_eligible
            && desc.created_at_ms <= now_ms.saturating_add(DEFAULT_REALTIME_WINDOW_MS)
            && now_ms.saturating_sub(desc.created_at_ms) <= DEFAULT_REALTIME_WINDOW_MS
            && desc.created_at_ms >= meta.last_local_op_ms;

        // 注意：receive_envelope 仅签发 Saved 回执，Written 回执必须由上层在真实写入系统剪贴板成功后调用 sign_written_receipt 签发。
        let auto_write_payload = if should_auto_write {
            // 预先登记自身写入内容指纹，防止系统剪贴板监听器紧接着回采并循环发送。
            Self::record_self_write_locked(&mut guard, &payload, now_ms);
            Some(payload)
        } else {
            None
        };

        Ok(InboundDecision {
            event_id: desc.event_id,
            receipt: saved_receipt,
            written_receipt: None,
            is_duplicate: false,
            should_auto_write,
            auto_write_payload,
        })
    }

    /// 供上层在真实写入系统剪贴板成功后，基于已保存的入站事件补签 `Written` 阶段可验证回执。
    pub fn sign_written_receipt(&self, event_id: &EventId) -> CoreResult<SignedReceipt> {
        let _guard = self.lock_runtime()?;
        let meta = self.load_meta_required()?;
        let now_ms = self.clock.now_ms();
        let replay = self
            .store
            .get_replay_entry_by_event(event_id)?
            .ok_or_else(|| {
                CoreError::InvalidState(
                    "指定入站事件不存在防重放保存记录，无法签发 Written 回执".to_string(),
                )
            })?;
        if replay.receipt.origin_group_id != meta.current_group_id
            || replay.receipt.target_membership_id != meta.self_membership_id
        {
            return Err(CoreError::SecurityBlocked(
                "入站事件与本机当前同步组或入组身份不匹配，拒绝签发 Written 回执".to_string(),
            ));
        }
        Ok(SignedReceipt::sign_from_existing(
            &replay.receipt,
            &self.keys,
            ReceiptPhase::Written,
            now_ms,
        )?)
    }

    /// 验签并应用收到的精确任务取消指令（支持源端取消 `SourceCancel` 与目标拒收 `RecipientReject`）。
    ///
    /// 返回 `Ok(true)` 表示取消指令实际生效（撤销了活跃出站任务或登记了未接收事件的拦截标记），
    /// 返回 `Ok(false)` 表示目标任务已终结或事件已接收落盘，绝不覆盖已送达状态。
    pub fn apply_inbound_cancel(&self, cancel: &SignedCancel) -> CoreResult<bool> {
        let mut guard = self.lock_runtime()?;
        let meta = self.load_meta_required()?;
        let group_state = self.evaluate_group(&meta.current_group_id)?;
        let now_ms = self.clock.now_ms();

        if cancel.origin_group_id != meta.current_group_id {
            return Err(CoreError::SecurityBlocked(
                "取消指令所属组与本机当前活跃组不匹配".to_string(),
            ));
        }

        match cancel.reason {
            CancelReason::RecipientReject => {
                if cancel.source_membership_id != meta.self_membership_id {
                    return Err(CoreError::SecurityBlocked(
                        "RecipientReject 的 source_membership_id 与本机不匹配".to_string(),
                    ));
                }
                let target_member = group_state
                    .active_members
                    .get(&cancel.target_membership_id)
                    .ok_or_else(|| {
                        CoreError::SecurityBlocked(
                            "RecipientReject 签名方未处于当前组有效授权状态".to_string(),
                        )
                    })?;
                cancel
                    .verify(&target_member.identity.signing_public_key, now_ms)
                    .map_err(|e| CoreError::SecurityBlocked(format!("取消指令验签失败: {e}")))?;

                let Some(blob) = self.store.get_event_blob(&cancel.event_id)? else {
                    return Ok(false);
                };
                if blob.descriptor.unsigned_digest()? != cancel.descriptor_digest {
                    return Err(CoreError::SecurityBlocked(
                        "取消指令 descriptor_digest 与本地出站事件不匹配".to_string(),
                    ));
                }
                // update_outbox_status 自带终态守卫：仅撤销 Pending/StagedOnServer，不覆盖已 Delivered 任务。
                Ok(self.store.update_outbox_status(
                    &cancel.event_id,
                    &cancel.target_membership_id,
                    OutboxStatus::Revoked,
                    now_ms,
                    Some("recipient_rejected".to_string()),
                )?)
            }
            CancelReason::SourceCancel => {
                if cancel.target_membership_id != meta.self_membership_id {
                    return Err(CoreError::SecurityBlocked(
                        "SourceCancel 的 target_membership_id 与本机不匹配".to_string(),
                    ));
                }
                let source_member = group_state
                    .active_members
                    .get(&cancel.source_membership_id)
                    .ok_or_else(|| {
                        CoreError::SecurityBlocked(
                            "SourceCancel 来源成员未处于当前组有效授权状态".to_string(),
                        )
                    })?;
                cancel
                    .verify(&source_member.identity.signing_public_key, now_ms)
                    .map_err(|e| CoreError::SecurityBlocked(format!("取消指令验签失败: {e}")))?;

                if self
                    .store
                    .get_replay_entry(&cancel.source_membership_id, &cancel.event_id)?
                    .is_some()
                {
                    return Ok(false);
                }

                let key = (cancel.source_membership_id, cancel.event_id);
                if guard.cancelled_inbound_set.insert(key) {
                    guard.cancelled_inbound_order.push_back(key);
                    while guard.cancelled_inbound_order.len() > MAX_CANCELLED_INBOUND_ENTRIES {
                        if let Some(oldest) = guard.cancelled_inbound_order.pop_front() {
                            guard.cancelled_inbound_set.remove(&oldest);
                        }
                    }
                    Ok(true)
                } else {
                    Ok(false)
                }
            }
        }
    }

    /// 合并接收到的不可变签名成员变更记录，并联动终止被移除成员或旧组的活跃出站任务。
    ///
    /// 注意：即使处于同步暂停状态也允许合并成员安全记录，确保撤销语义及时生效。
    pub fn merge_membership_records(
        &self,
        incoming: &[MembershipRecord],
    ) -> CoreResult<MembershipMergeOutcome> {
        let _guard = self.lock_runtime()?;
        self.merge_membership_records_locked(incoming)
    }

    /// 由本机作为邀请方与被邀请设备完成双签，生成 `Add` 记录并合入当前同步组。
    pub fn invite_member(
        &self,
        invitee_keys: &DeviceKeyMaterial,
        invitee_display_name: impl Into<String>,
    ) -> CoreResult<(MembershipRecord, MembershipId)> {
        let _guard = self.lock_runtime()?;
        let meta = self.load_meta_required()?;
        let group_state = self.evaluate_group(&meta.current_group_id)?;
        if !group_state.is_active(&meta.self_membership_id) {
            return Err(CoreError::SecurityBlocked(
                "本机当前未处于有效组成员状态，禁止邀请新成员".to_string(),
            ));
        }

        let now_ms = self.clock.now_ms();
        let add_record = MembershipRecord::create_add(
            meta.current_group_id,
            meta.self_membership_id,
            &self.keys,
            invitee_keys,
            invitee_display_name,
            group_state.next_deps(),
            now_ms,
        )?;
        let new_membership_id = match &add_record {
            MembershipRecord::Add(a) => a.membership_id,
            _ => unreachable!("create_add 必然返回 Add 记录"),
        };

        self.merge_membership_records_locked(std::slice::from_ref(&add_record))?;
        Ok((add_record, new_membership_id))
    }

    /// 被邀请设备验证并切换到目标同步组：终止旧组活跃出站任务，同时 100% 保留既有本地历史。
    pub fn join_group_with_records(
        &self,
        records: &[MembershipRecord],
        assigned_membership_id: MembershipId,
    ) -> CoreResult<JoinGroupOutcome> {
        let _guard = self.lock_runtime()?;
        let mut meta = self.load_meta_required()?;
        let now_ms = self.clock.now_ms();

        // 先在内存中完整验证新组全部记录，防止非法记录污染本地存储。
        let new_state = evaluate_group_records(records)
            .map_err(|e| CoreError::SecurityBlocked(format!("新组成员记录校验失败: {e}")))?;

        let self_member = new_state
            .active_members
            .get(&assigned_membership_id)
            .ok_or_else(|| {
                CoreError::SecurityBlocked("分配的入组标识在新组中未处于有效授权状态".to_string())
            })?;
        if self_member.device_id() != self.device_id() {
            return Err(CoreError::SecurityBlocked(
                "分配的入组标识不属于本机设备身份".to_string(),
            ));
        }

        let mut revoked_old_group_tasks = 0usize;
        if meta.current_group_id != new_state.group_id
            || meta.self_membership_id != assigned_membership_id
        {
            // 切换组或重新入组获得新 membership_id 时，立即终止旧组活跃任务，绝不迁移旧任务。
            revoked_old_group_tasks = self
                .store
                .revoke_outbox_for_group(&meta.current_group_id, now_ms)?;
        }

        self.store.append_membership_records(records)?;
        meta.current_group_id = new_state.group_id;
        meta.self_membership_id = assigned_membership_id;
        self.store.save_meta(&meta)?;

        Ok(JoinGroupOutcome {
            revoked_old_group_tasks,
            current_group_id: meta.current_group_id,
            self_membership_id: meta.self_membership_id,
        })
    }

    /// 签发针对指定 `target_membership_id` 的移除记录并立即终止其全部活跃待发任务。
    pub fn remove_member(
        &self,
        target_membership_id: MembershipId,
    ) -> CoreResult<(MembershipRecord, MembershipMergeOutcome)> {
        let _guard = self.lock_runtime()?;
        let meta = self.load_meta_required()?;
        if target_membership_id == meta.self_membership_id {
            return Err(CoreError::InvalidState(
                "移除本机自身请调用 exit_group".to_string(),
            ));
        }

        let group_state = self.evaluate_group(&meta.current_group_id)?;
        if !group_state.is_active(&meta.self_membership_id) {
            return Err(CoreError::SecurityBlocked(
                "本机当前未处于有效授权状态，禁止移除成员".to_string(),
            ));
        }
        if !group_state.is_active(&target_membership_id)
            && !group_state
                .quarantined_adds
                .contains_key(&target_membership_id)
        {
            return Err(CoreError::InvalidState(
                "目标入组标识不在当前组有效或待确认成员中".to_string(),
            ));
        }

        let now_ms = self.clock.now_ms();
        let mut deps = group_state.next_deps();
        // 始终将目标成员（有效或隔离中）的入组/创世记录摘要直接纳入 deps，
        // 既满足 Remove 必须因果依赖目标入组记录的强约束，也保证单条 Remove 乱序早于中间记录到达时仍可独立验证。
        let target_digest = group_state
            .active_members
            .get(&target_membership_id)
            .map(|m| m.record_digest)
            .or_else(|| {
                group_state
                    .quarantined_adds
                    .get(&target_membership_id)
                    .map(|q| q.digest)
            });
        if let Some(td) = target_digest {
            if !deps.contains(&td) {
                if deps.len() >= MAX_RECORD_DEPS {
                    deps.pop();
                }
                deps.push(td);
            }
        }
        let remove_record = MembershipRecord::create_remove(
            meta.current_group_id,
            target_membership_id,
            meta.self_membership_id,
            &self.keys,
            deps,
            now_ms,
        )?;
        let outcome = self.merge_membership_records_locked(std::slice::from_ref(&remove_record))?;
        Ok((remove_record, outcome))
    }

    /// 主动退出当前同步组：签发 `Exit` 记录、终止旧组全部活跃任务、重置为单机创世组并保留本地历史。
    pub fn exit_group(&self) -> CoreResult<(MembershipRecord, MembershipMergeOutcome)> {
        let _guard = self.lock_runtime()?;
        let meta = self.load_meta_required()?;
        let group_state = self.evaluate_group(&meta.current_group_id)?;
        if !group_state.is_active(&meta.self_membership_id) {
            return Err(CoreError::InvalidState(
                "本机当前不在有效同步组中".to_string(),
            ));
        }

        let now_ms = self.clock.now_ms();
        let exit_record = MembershipRecord::create_exit(
            meta.current_group_id,
            meta.self_membership_id,
            &self.keys,
            group_state.next_deps(),
            now_ms,
        )?;
        let outcome = self.merge_membership_records_locked(std::slice::from_ref(&exit_record))?;
        Ok((exit_record, outcome))
    }

    /// 作为存续有效成员，对并发冲突中被隔离的邀请记录签发补充认可（`Approval`）使其转正生效。
    pub fn approve_quarantined_member(
        &self,
        target_membership_id: MembershipId,
    ) -> CoreResult<(MembershipRecord, MembershipMergeOutcome)> {
        let _guard = self.lock_runtime()?;
        let meta = self.load_meta_required()?;
        let group_state = self.evaluate_group(&meta.current_group_id)?;
        if !group_state.is_active(&meta.self_membership_id) {
            return Err(CoreError::SecurityBlocked(
                "本机当前未处于有效授权状态，禁止签发补充认可".to_string(),
            ));
        }

        let quarantined = group_state
            .quarantined_adds
            .get(&target_membership_id)
            .ok_or_else(|| {
                CoreError::InvalidState("指定入组标识不在待确认隔离列表中".to_string())
            })?;

        let now_ms = self.clock.now_ms();
        let approval_record = MembershipRecord::create_approval(
            meta.current_group_id,
            &quarantined.record,
            meta.self_membership_id,
            &self.keys,
            group_state.next_deps(),
            now_ms,
        )?;
        let outcome =
            self.merge_membership_records_locked(std::slice::from_ref(&approval_record))?;
        Ok((approval_record, outcome))
    }

    /// 签发针对单个精确目标任务的取消指令，校验目标任务存在且不覆盖已送达任务，并可选立即发送。
    pub fn cancel_outbox_task(
        &self,
        event_id: EventId,
        target_membership_id: MembershipId,
        transport: Option<&dyn Transport>,
    ) -> CoreResult<SignedCancel> {
        let _guard = self.lock_runtime()?;
        let meta = self.load_meta_required()?;
        let now_ms = self.clock.now_ms();
        let blob = self
            .store
            .get_event_blob(&event_id)?
            .ok_or_else(|| CoreError::InvalidState("指定出站事件不存在".to_string()))?;

        if blob.descriptor.source_membership_id != meta.self_membership_id {
            return Err(CoreError::SecurityBlocked(
                "仅事件原始来源身份可签发 SourceCancel".to_string(),
            ));
        }

        let target_task = self
            .store
            .list_outbox_for_event(&event_id)?
            .into_iter()
            .find(|t| t.target_membership_id == target_membership_id)
            .ok_or_else(|| CoreError::InvalidState("指定目标出站任务不存在".to_string()))?;

        if matches!(
            target_task.status,
            OutboxStatus::Delivered | OutboxStatus::WrittenOnTarget
        ) {
            return Err(CoreError::InvalidState(
                "已送达的目标出站任务不可取消".to_string(),
            ));
        }

        let cancel = SignedCancel::sign(
            &blob.descriptor,
            target_membership_id,
            CancelReason::SourceCancel,
            &self.keys,
            now_ms,
        )?;
        if target_task.status.is_active() {
            self.store.update_outbox_status(
                &event_id,
                &target_membership_id,
                OutboxStatus::Revoked,
                now_ms,
                Some("source_cancelled".to_string()),
            )?;
        }

        if let Some(t) = transport {
            let _ = t.send_cancel(target_membership_id, &cancel);
        }
        Ok(cancel)
    }

    /// 内部回执核验与状态推进实现（由 `apply_receipt` 与 `flush_outbox` 共用）。
    fn apply_receipt_with_context(
        &self,
        receipt: &SignedReceipt,
        task: &OutboxTask,
        blob: &EventBlobRecord,
        group_state: &GroupState,
    ) -> CoreResult<OutboxStatus> {
        // 已撤销、已过期或已安全阻断的任务绝不允许被任何回执复活或推进。
        if matches!(
            task.status,
            OutboxStatus::Revoked | OutboxStatus::Expired | OutboxStatus::BlockedSecurity
        ) {
            return Err(CoreError::SecurityBlocked(
                "出站任务已终止或撤销，拒绝接受回执".to_string(),
            ));
        }

        let target_member = group_state
            .active_members
            .get(&task.target_membership_id)
            .ok_or_else(|| {
                CoreError::SecurityBlocked("回执对应目标入组标识已不在当前组有效成员中".to_string())
            })?;

        let now_ms = self.clock.now_ms();
        receipt
            .verify_against(
                &blob.descriptor,
                task.target_membership_id,
                &target_member.identity.signing_public_key,
                now_ms,
            )
            .map_err(|e| CoreError::SecurityBlocked(format!("接收回执验签或绑定核验失败: {e}")))?;

        // 状态单调推进：WrittenOnTarget 不被迟到的 Saved 回执回退。
        let next_status = match (task.status, receipt.phase) {
            (OutboxStatus::WrittenOnTarget, _) | (_, ReceiptPhase::Written) => {
                OutboxStatus::WrittenOnTarget
            }
            (_, ReceiptPhase::Saved) => OutboxStatus::Delivered,
        };

        if task.status != next_status {
            let updated = self.store.update_outbox_status(
                &task.event_id,
                &task.target_membership_id,
                next_status,
                now_ms,
                None,
            )?;
            if !updated {
                return Err(CoreError::SecurityBlocked(
                    "出站任务已被并发终止，拒绝覆盖终态".to_string(),
                ));
            }
        }
        Ok(next_status)
    }

    /// 在持锁前提下执行成员记录合并与撤销联动。
    fn merge_membership_records_locked(
        &self,
        incoming: &[MembershipRecord],
    ) -> CoreResult<MembershipMergeOutcome> {
        let mut meta = self.load_meta_required()?;
        let now_ms = self.clock.now_ms();
        if incoming.is_empty() {
            return Ok(MembershipMergeOutcome {
                inserted_records: 0,
                newly_removed_targets: Vec::new(),
                revoked_outbox_tasks: 0,
                self_reset_to_standalone: false,
                current_group_id: meta.current_group_id,
                self_membership_id: meta.self_membership_id,
            });
        }

        for rec in incoming {
            if rec.group_id() != meta.current_group_id {
                return Err(CoreError::SecurityBlocked(
                    "收到所属组不匹配的成员变更记录".to_string(),
                ));
            }
        }

        let existing = self.store.list_membership_records(&meta.current_group_id)?;
        let before_state = evaluate_group_records(&existing)?;

        // 先在内存中执行严格验签与授权门禁校验，阻断任何伪造/无效签名记录落盘污染存储。
        let after_state = validate_incoming_records(&existing, incoming)
            .map_err(|e| CoreError::SecurityBlocked(format!("成员记录合并校验失败: {e}")))?;

        let inserted_records = self.store.append_membership_records(incoming)?;

        // 找出所有新进入删除集合或从有效成员集合消失的入组标识。
        let mut newly_removed_set: BTreeSet<MembershipId> = after_state
            .removed_memberships
            .difference(&before_state.removed_memberships)
            .copied()
            .collect();
        for prev_mid in before_state.active_members.keys() {
            if !after_state.is_active(prev_mid) {
                newly_removed_set.insert(*prev_mid);
            }
        }

        let newly_removed_targets: Vec<MembershipId> = newly_removed_set.into_iter().collect();
        let mut revoked_outbox_tasks = 0usize;

        // 精确终止每一个新被移除 target_membership_id 的活跃出站任务，绝不影响其他有效成员或未来新 ID。
        for target_mid in &newly_removed_targets {
            if *target_mid != meta.self_membership_id {
                revoked_outbox_tasks += self.store.revoke_outbox_for_target(target_mid, now_ms)?;
            }
        }

        let mut self_reset_to_standalone = false;
        if !after_state.is_active(&meta.self_membership_id) {
            // 本机已被移除或主动退组：终止旧组全部活跃任务，回到单机创世组，同时保留全部本地历史。
            let old_group_id = meta.current_group_id;
            revoked_outbox_tasks += self.store.revoke_outbox_for_group(&old_group_id, now_ms)?;
            self.reset_to_standalone_group_locked(&mut meta, now_ms)?;
            self_reset_to_standalone = true;
            info!(
                old_group_id = %old_group_id,
                new_group_id = %meta.current_group_id,
                revoked_outbox_tasks,
                "本机退出或被移出同步组，已回到单机模式并保留本地历史"
            );
        }

        Ok(MembershipMergeOutcome {
            inserted_records,
            newly_removed_targets,
            revoked_outbox_tasks,
            self_reset_to_standalone,
            current_group_id: meta.current_group_id,
            self_membership_id: meta.self_membership_id,
        })
    }

    /// 重置为全新的单机创世组（保留本机既有历史、序号、暂停开关与检查点）。
    fn reset_to_standalone_group_locked(
        &self,
        meta: &mut DeviceRuntimeMeta,
        now_ms: u64,
    ) -> CoreResult<()> {
        let genesis =
            MembershipRecord::create_genesis(&self.keys, meta.display_name.clone(), now_ms)?;
        let (new_group_id, new_membership_id) = extract_genesis_ids(&genesis)?;
        self.store.append_membership_records(&[genesis])?;
        meta.current_group_id = new_group_id;
        meta.self_membership_id = new_membership_id;
        self.store.save_meta(meta)?;
        Ok(())
    }

    /// 在持锁前提下清理超过 TTL 的自身写入回环指纹条目。
    fn prune_expired_self_writes(guard: &mut EngineRuntimeState, now_ms: u64) {
        guard
            .self_write_guards
            .retain(|sw| now_ms.saturating_sub(sw.recorded_at_ms) <= SELF_WRITE_SUPPRESS_WINDOW_MS);
    }

    /// 在持锁前提下检查定时隐身是否到期；若到期则自动恢复 `paused = false`。
    fn check_timed_pause_expiry_locked(
        &self,
        guard: &mut EngineRuntimeState,
        now_ms: u64,
    ) -> CoreResult<bool> {
        let Some(until_ms) = guard.pause_until_ms else {
            return Ok(false);
        };
        if now_ms < until_ms {
            return Ok(false);
        }
        guard.pause_until_ms = None;
        let mut meta = self.load_meta_required()?;
        if meta.paused {
            meta.paused = false;
            self.store.save_meta(&meta)?;
            return Ok(true);
        }
        Ok(false)
    }

    /// 在持锁前提下向有界环形队列追加自身写入回环指纹。
    fn record_self_write_locked(
        guard: &mut EngineRuntimeState,
        payload: &ClipboardPayload,
        now_ms: u64,
    ) {
        Self::prune_expired_self_writes(guard, now_ms);
        while guard.self_write_guards.len() >= MAX_SELF_WRITE_GUARD_ENTRIES {
            guard.self_write_guards.pop_front();
        }
        let image_dims = (payload.kind == ContentKind::ImagePng)
            .then(|| payload.image_width.zip(payload.image_height))
            .flatten();
        guard.self_write_guards.push_back(SelfWriteGuard {
            fingerprint: Some(compute_payload_content_hash(payload)),
            image_dims,
            image_rgba_digest: None,
            recorded_at_ms: now_ms,
        });
    }

    /// 加载并求值指定同步组的确定性成员视图。
    fn evaluate_group(&self, group_id: &GroupId) -> CoreResult<GroupState> {
        let records = self.store.list_membership_records(group_id)?;
        Ok(evaluate_group_records(&records)?)
    }

    /// 读取必须存在的本机运行期元数据。
    fn load_meta_required(&self) -> CoreResult<DeviceRuntimeMeta> {
        self.store
            .load_meta()?
            .ok_or_else(|| CoreError::InvalidState("同步引擎尚未初始化运行元数据".to_string()))
    }

    /// 获取内部运行态短锁。
    fn lock_runtime(&self) -> CoreResult<std::sync::MutexGuard<'_, EngineRuntimeState>> {
        self.runtime
            .lock()
            .map_err(|_| CoreError::QueueUnavailable("同步引擎内部状态锁中毒".to_string()))
    }
}

/// 从创世记录提取 `(GroupId, MembershipId)`。
fn extract_genesis_ids(record: &MembershipRecord) -> CoreResult<(GroupId, MembershipId)> {
    match record {
        MembershipRecord::Genesis(g) => Ok((g.group_id, g.membership_id)),
        _ => Err(CoreError::InvalidState("期望创世成员记录".to_string())),
    }
}

/// 对传输错误原因做长度与字符脱敏，确保不将意外长文本写入持久化状态。
fn sanitize_reason(reason: &str) -> String {
    let trimmed = reason.trim();
    if trimmed.is_empty() {
        return "unknown_error".to_string();
    }
    trimmed.chars().take(128).collect()
}

/// 判断单个出站任务在 `now_ms` 时刻是否已到达可发送/重探窗口（实施 2s~60s 指数退避与 30s 暂存重探间隔）。
fn is_outbox_task_due(task: &OutboxTask, now_ms: u64, force_staged: bool) -> bool {
    if now_ms > task.expires_at_ms {
        return true;
    }
    match task.status {
        OutboxStatus::Pending => {
            if task.retry_count == 0 {
                true
            } else {
                let shift = (task.retry_count - 1).min(5);
                let backoff_ms = OUTBOX_BACKOFF_BASE_MS
                    .saturating_mul(1u64 << shift)
                    .min(OUTBOX_BACKOFF_MAX_MS);
                now_ms >= task.updated_at_ms.saturating_add(backoff_ms)
            }
        }
        OutboxStatus::StagedOnServer => {
            force_staged
                || now_ms
                    >= task
                        .updated_at_ms
                        .saturating_add(OUTBOX_STAGED_RETRY_INTERVAL_MS)
        }
        _ => false,
    }
}

/// 便捷构造仅含投递描述符和密文体的测试校验辅助（不暴露明文）。
pub fn descriptor_matches_group(descriptor: &DeliveryDescriptor, group_id: &GroupId) -> bool {
    descriptor.origin_group_id == *group_id
}
