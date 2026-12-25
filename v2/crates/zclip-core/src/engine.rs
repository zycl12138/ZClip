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

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};

use thiserror::Error;
use tracing::{debug, info, warn};
use zclip_crypto::identity::{DeviceKeyMaterial, DevicePublicIdentity};
use zclip_crypto::{sha256, CryptoError};
use zclip_protocol::delivery::{
    open_clipboard_envelope, seal_clipboard_envelope, CancelReason, ClipboardPayload,
    DeliveryDescriptor, EncryptedEnvelope, ReceiptPhase, SignedCancel, SignedReceipt,
};
use zclip_protocol::membership::{evaluate_group_records, GroupState, MembershipRecord};
use zclip_protocol::types::{
    DeviceId, Digest32, EventId, GroupId, MembershipId, PlatformKind, DEFAULT_REALTIME_WINDOW_MS,
    MAX_EVENT_TTL_MS,
};
use zclip_protocol::ProtocolError;
use zclip_storage::{
    ClipboardCheckpoint, DeviceRuntimeMeta, EventBlobRecord, HistoryEntry, HistoryPage,
    HistoryQuery, OutboxStatus, OutboxTask, ReplayEntry, Store, StoreError,
};

use crate::clock::Clock;
use crate::transport::{SendOutcome, Transport};

/// 自身写入剪贴板后的默认回环抑制窗口（10 秒，单位毫秒）。
pub const SELF_WRITE_SUPPRESS_WINDOW_MS: u64 = 10_000;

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

/// 最近一次由 ZClip 自身写入系统剪贴板的轻量指纹守卫（零明文驻留）。
#[derive(Debug, Clone, Copy)]
struct SelfWriteGuard {
    fingerprint: Digest32,
    recorded_at_ms: u64,
}

/// 引擎内存可变运行态（由短锁保护）。
#[derive(Default)]
struct EngineRuntimeState {
    self_write_guard: Option<SelfWriteGuard>,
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
    pub fn init(
        keys: DeviceKeyMaterial,
        store: Arc<S>,
        clock: Arc<C>,
        platform: PlatformKind,
        display_name: impl Into<String>,
    ) -> CoreResult<Self> {
        let display_name = display_name.into();
        let now_ms = clock.now_ms();

        if let Some(meta) = store.load_meta()? {
            // 恢复重启前状态时校验当前组成员记录合法性，绝不篡改既有检查点与序号。
            let records = store.list_membership_records(&meta.current_group_id)?;
            let state = evaluate_group_records(&records)?;
            if !state.is_active(&meta.self_membership_id) {
                return Err(CoreError::InvalidState(
                    "已持久化的本机入组标识在当前组记录中无效".to_string(),
                ));
            }
            info!(
                group_id = %meta.current_group_id,
                membership_id = %meta.self_membership_id,
                paused = meta.paused,
                "恢复同步引擎运行状态"
            );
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

    /// 切换同步暂停或恢复状态。
    ///
    /// 恢复时若提供 `resume_checkpoint`，仅保存新的操作代次基线，绝不补采暂停期间的剪贴板内容。
    pub fn set_paused(
        &self,
        paused: bool,
        resume_checkpoint: Option<ClipboardCheckpoint>,
    ) -> CoreResult<DeviceRuntimeMeta> {
        let _guard = self.lock_runtime()?;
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

    /// 登记一次刚由 ZClip 自身写入系统剪贴板的内容指纹（仅保存 32 字节摘要，防后续采集回环）。
    pub fn record_self_write(&self, payload: &ClipboardPayload) -> CoreResult<()> {
        let mut guard = self.lock_runtime()?;
        let now_ms = self.clock.now_ms();
        Self::record_self_write_locked(&mut guard, payload, now_ms);
        Ok(())
    }

    /// 处理本机系统剪贴板采集上报。
    pub fn ingest_local_capture(&self, input: LocalCaptureInput) -> CoreResult<CaptureOutcome> {
        let mut guard = self.lock_runtime()?;
        let mut meta = self.load_meta_required()?;

        // 1. 暂停期间直接忽略，不读取、不记录也不外发正文。
        if meta.paused {
            return Ok(CaptureOutcome::IgnoredPaused);
        }

        // 2. 严格按操作系统 (boot_id, change_count) 操作代次判重，严禁按正文内容去重。
        let checkpoint = ClipboardCheckpoint {
            boot_id: input.boot_id,
            change_count: input.change_count,
        };
        if meta.checkpoint.as_ref() == Some(&checkpoint) {
            return Ok(CaptureOutcome::IgnoredDuplicateCheckpoint);
        }

        // 3. 隐藏敏感项、不支持类型或空载荷直接抑制，只推进检查点防止重复扫描。
        let Some(mut payload) = input.payload else {
            meta.checkpoint = Some(checkpoint);
            self.store.save_meta(&meta)?;
            return Ok(CaptureOutcome::SuppressedHiddenOrUnsupported);
        };
        if input.is_hidden_or_unsupported {
            meta.checkpoint = Some(checkpoint);
            self.store.save_meta(&meta)?;
            return Ok(CaptureOutcome::SuppressedHiddenOrUnsupported);
        }

        // 4. 自身写入剪贴板回环抑制（匹配命中后一次性消费，避免误杀用户随后的真实同文本复制）。
        let now_ms = self.clock.now_ms();
        let fp = payload_content_fingerprint(&payload);
        if let Some(sw) = guard.self_write_guard {
            let within_window =
                now_ms.saturating_sub(sw.recorded_at_ms) <= SELF_WRITE_SUPPRESS_WINDOW_MS;
            if within_window && sw.fingerprint == fp {
                guard.self_write_guard = None;
                meta.checkpoint = Some(checkpoint);
                self.store.save_meta(&meta)?;
                debug!("抑制本机自身写入触发的剪贴板回环采集");
                return Ok(CaptureOutcome::SuppressedSelfWrite);
            }
            // 超窗或内容已变化，清除旧的回环指纹守卫。
            guard.self_write_guard = None;
        }

        // 5. 启动时采集到的既有剪贴板内容永久不具备实时自动写入资格。
        if input.is_startup {
            payload.realtime_eligible = false;
        }

        let group_state = self.evaluate_group(&meta.current_group_id)?;
        let peers = group_state.peer_members(&meta.self_membership_id);

        let event_id = EventId::random();
        let source_seq = meta.next_source_seq;
        let expires_at_ms = now_ms.saturating_add(MAX_EVENT_TTL_MS);

        // 若存在有效对端成员，则冻结本次目标并单次端到端加密载荷 + 逐目标封装内容密钥。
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
        };

        self.store
            .save_outbound_event_atomic(&meta, &entry, blob.as_ref(), &tasks)?;

        Ok(CaptureOutcome::Captured {
            event_id,
            outbound_task_count: tasks.len(),
        })
    }

    /// 手动向当前组全部或指定部分有效成员发送一条新剪贴板事件。
    pub fn send_manual(
        &self,
        payload: ClipboardPayload,
        target_memberships: Option<&[MembershipId]>,
    ) -> CoreResult<EventId> {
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
        };

        self.store
            .save_outbound_event_atomic(&meta, &entry, blob.as_ref(), &tasks)?;
        Ok(tasks.len())
    }

    /// 设置或取消单条历史记录的收藏置顶状态。
    pub fn set_history_pinned(&self, event_id: &EventId, pinned: bool) -> CoreResult<bool> {
        Ok(self.store.set_history_pinned(event_id, pinned)?)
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

    /// 收集全部现存文件历史记录引用的加密分块摘要集合（用于密文仓孤立分块 GC）。
    pub fn list_referenced_file_digests(&self) -> CoreResult<BTreeSet<Digest32>> {
        Ok(self.store.list_referenced_file_digests()?)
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

    /// 批量拉取出站活跃任务并通过 `transport` 逐目标派发。
    ///
    /// 性能优化：单次批量查询活跃任务，按 `event_id` 内存缓存共享密文包，避免在循环内重复读库。
    pub fn flush_outbox(&self, transport: &dyn Transport, limit: usize) -> CoreResult<FlushReport> {
        let mut report = FlushReport::default();
        if limit == 0 {
            return Ok(report);
        }

        let (meta, group_state, now_ms) = {
            let _guard = self.lock_runtime()?;
            let meta = self.load_meta_required()?;
            if meta.paused {
                return Ok(report);
            }
            let group_state = self.evaluate_group(&meta.current_group_id)?;
            (meta, group_state, self.clock.now_ms())
        };

        // 使用 now_ms = 0 批量取出所有活跃任务，以便将已过期任务显式推进为 Expired。
        let active_tasks = self.store.list_pending_outbox(0, limit)?;
        let mut blob_cache: HashMap<EventId, Option<EventBlobRecord>> = HashMap::new();

        for task in active_tasks {
            report.attempted += 1;

            // 1. 先检查事件绝对有效期，已过期直接标为 Expired 停止重试。
            if now_ms > task.expires_at_ms {
                self.store.update_outbox_status(
                    &task.event_id,
                    &task.target_membership_id,
                    OutboxStatus::Expired,
                    now_ms,
                    Some("event_expired".to_string()),
                )?;
                report.expired += 1;
                continue;
            }

            // 2. 二次校验组与目标授权：防止跨组或已撤销成员在任意竞态下被误发。
            if task.origin_group_id != meta.current_group_id
                || !group_state.is_active(&task.target_membership_id)
            {
                self.store.update_outbox_status(
                    &task.event_id,
                    &task.target_membership_id,
                    OutboxStatus::Revoked,
                    now_ms,
                    Some("target_not_active".to_string()),
                )?;
                report.revoked += 1;
                continue;
            }

            // 3. 同一事件多目标共享一份密文载荷包，按 event_id 缓存避免重复查库。
            let blob_opt = match blob_cache.get(&task.event_id) {
                Some(cached) => cached.as_ref(),
                None => {
                    let loaded = self.store.get_event_blob(&task.event_id)?;
                    blob_cache.insert(task.event_id, loaded);
                    blob_cache.get(&task.event_id).and_then(Option::as_ref)
                }
            };
            let Some(blob) = blob_opt else {
                self.store.update_outbox_status(
                    &task.event_id,
                    &task.target_membership_id,
                    OutboxStatus::BlockedSecurity,
                    now_ms,
                    Some("missing_event_blob".to_string()),
                )?;
                report.security_blocked += 1;
                continue;
            };

            let envelope = EncryptedEnvelope {
                descriptor: blob.descriptor.clone(),
                ciphertext_body: blob.ciphertext_body.clone(),
            };

            match transport.send_envelope(task.target_membership_id, &envelope) {
                SendOutcome::AcceptedByPeer { route: _, receipt } => {
                    match self.apply_receipt_with_context(&receipt, &task, blob, &group_state) {
                        Ok(_) => {
                            report.delivered += 1;
                        }
                        Err(err) => {
                            // 伪造或错绑回执绝不推进任务状态，仅记录脱敏安全告警。
                            warn!(
                                event_id = %task.event_id,
                                target_membership_id = %task.target_membership_id,
                                error = %err,
                                "收到非法或错绑回执，拒绝推进投递状态"
                            );
                            report.invalid_receipts += 1;
                        }
                    }
                }
                SendOutcome::StagedOnServer => {
                    // 服务端暂存仅推进为 StagedOnServer，绝不能冒充目标已送达。
                    self.store.update_outbox_status(
                        &task.event_id,
                        &task.target_membership_id,
                        OutboxStatus::StagedOnServer,
                        now_ms,
                        None,
                    )?;
                    report.staged_on_server += 1;
                }
                SendOutcome::NetworkRetryable(reason) => {
                    self.store.update_outbox_status(
                        &task.event_id,
                        &task.target_membership_id,
                        OutboxStatus::Pending,
                        now_ms,
                        Some(sanitize_reason(&reason)),
                    )?;
                    report.retryable_failed += 1;
                }
                SendOutcome::SecurityBlocked(reason) => {
                    // 安全校验失败必须立即阻断该目标任务，严禁重试或降级明文。
                    warn!(
                        event_id = %task.event_id,
                        target_membership_id = %task.target_membership_id,
                        reason = %sanitize_reason(&reason),
                        "出站投递触发安全阻断，立即停止重试"
                    );
                    self.store.update_outbox_status(
                        &task.event_id,
                        &task.target_membership_id,
                        OutboxStatus::BlockedSecurity,
                        now_ms,
                        Some(sanitize_reason(&reason)),
                    )?;
                    report.security_blocked += 1;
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

        // 2. 防重放与幂等检查：先核对是否已处理过 (source_membership_id, event_id)。
        if let Some(existing) = self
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
                // 合法重传：直接幂等返回初次保存的原回执，绝不重复入库或二次自动写入。
                return Ok(InboundDecision {
                    event_id: desc.event_id,
                    receipt: existing.receipt,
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

        // 3. 验证来源签名、密文完整性并解封解密载荷（任何异常一律安全阻断）。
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
        };
        let replay = ReplayEntry {
            source_membership_id: desc.source_membership_id,
            event_id: desc.event_id,
            ciphertext_digest: desc.ciphertext_digest,
            received_at_ms: now_ms,
            receipt: saved_receipt.clone(),
        };
        self.store.save_inbound_event_atomic(&entry, &replay)?;

        // 5. 严格判定是否触发桌面端实时自动写入剪贴板（全部条件同时满足方可触发）。
        let should_auto_write = self.platform.supports_auto_write()
            && !meta.paused
            && !is_backfill
            && payload.realtime_eligible
            && now_ms.saturating_sub(desc.created_at_ms) <= DEFAULT_REALTIME_WINDOW_MS
            && desc.created_at_ms >= meta.last_local_op_ms;

        let (written_receipt, auto_write_payload) = if should_auto_write {
            // 预先登记自身写入内容指纹，防止系统剪贴板监听器紧接着回采并循环发送。
            Self::record_self_write_locked(&mut guard, &payload, now_ms);
            let written = SignedReceipt::sign_for_descriptor(
                desc,
                meta.self_membership_id,
                &self.keys,
                ReceiptPhase::Written,
                now_ms,
            )?;
            (Some(written), Some(payload))
        } else {
            (None, None)
        };

        Ok(InboundDecision {
            event_id: desc.event_id,
            receipt: saved_receipt,
            written_receipt,
            is_duplicate: false,
            should_auto_write,
            auto_write_payload,
        })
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
        let remove_record = MembershipRecord::create_remove(
            meta.current_group_id,
            target_membership_id,
            meta.self_membership_id,
            &self.keys,
            group_state.next_deps(),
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

    /// 签发针对单个精确目标任务的取消指令，将本地对应任务标记为 `Revoked` 并可选立即发送。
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

        let cancel = SignedCancel::sign(
            &blob.descriptor,
            target_membership_id,
            CancelReason::SourceCancel,
            &self.keys,
            now_ms,
        )?;
        self.store.update_outbox_status(
            &event_id,
            &target_membership_id,
            OutboxStatus::Revoked,
            now_ms,
            Some("source_cancelled".to_string()),
        )?;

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

        self.store.update_outbox_status(
            &task.event_id,
            &task.target_membership_id,
            next_status,
            now_ms,
            None,
        )?;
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

        // 先在内存中试算合并结果，验证通过后才持久化，避免非法记录污染存储。
        let mut combined = Vec::with_capacity(existing.len() + incoming.len());
        combined.extend(existing);
        combined.extend(incoming.iter().cloned());
        let after_state = evaluate_group_records(&combined)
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

    /// 在持锁前提下更新自身写入回环指纹。
    fn record_self_write_locked(
        guard: &mut EngineRuntimeState,
        payload: &ClipboardPayload,
        now_ms: u64,
    ) {
        guard.self_write_guard = Some(SelfWriteGuard {
            fingerprint: payload_content_fingerprint(payload),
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

/// 计算剪贴板载荷的内容指纹（仅覆盖实际剪贴板内容字段，排除 `realtime_eligible` 标记，零明文驻留）。
fn payload_content_fingerprint(payload: &ClipboardPayload) -> Digest32 {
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

/// 对传输错误原因做长度与字符脱敏，确保不将意外长文本写入持久化状态。
fn sanitize_reason(reason: &str) -> String {
    let trimmed = reason.trim();
    if trimmed.is_empty() {
        return "unknown_error".to_string();
    }
    trimmed.chars().take(128).collect()
}

/// 便捷构造仅含投递描述符和密文体的测试校验辅助（不暴露明文）。
pub fn descriptor_matches_group(descriptor: &DeliveryDescriptor, group_id: &GroupId) -> bool {
    descriptor.origin_group_id == *group_id
}
