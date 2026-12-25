//! 传输通道抽象与纯内存多设备模拟总线。
//!
//! 局域网直连、P2P 直连（预留）与密文中转共享相同的 [`Transport`] 契约；
//! [`MemoryTransport`] 在纯内存中模拟多设备路由、节点离线、服务端暂存、
//! 乱序/重复投递以及密文/回执篡改等故障注入，绝不绑定任何真实网络端口。

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use zclip_protocol::delivery::{EncryptedEnvelope, SignedCancel, SignedReceipt};
use zclip_protocol::membership::MembershipRecord;
use zclip_protocol::types::{GroupId, MembershipId};

/// 单次投递实际使用的传输通道类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryRoute {
    /// 局域网直连通道。
    LanDirect,
    /// 点对点直连通道（预留扩展）。
    P2pDirect,
    /// 远程密文中转服务端通道。
    RelayServer,
}

/// 向单个精确目标投递加密信封后的传输层结果。
///
/// 该枚举仅作为单次同步调用的瞬态返回值，不常驻队列或集合，保留 `SignedReceipt` 直值以减少堆分配。
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendOutcome {
    /// 目标对端已接收并返回目标签名回执（需由调用方进一步验签核实）。
    AcceptedByPeer {
        /// 实际投递成功的路由通道。
        route: DeliveryRoute,
        /// 目标对端返回的可验证签名回执。
        receipt: SignedReceipt,
    },
    /// 远程密文中转服务端已短期暂存密文（不等同于目标已送达）。
    StagedOnServer,
    /// 可重试的网络或对端暂不可达故障（仅包含脱敏原因码）。
    NetworkRetryable(String),
    /// 发生安全校验失败，必须阻断重试且严禁换通道或降级明文。
    SecurityBlocked(String),
}

/// 跨通道统一传输抽象（纯同步接口，便于核心引擎与上层运行时按需桥接）。
pub trait Transport: Send + Sync {
    /// 向指定 `target_membership_id` 投递端到端加密信封。
    fn send_envelope(
        &self,
        target_membership_id: MembershipId,
        envelope: &EncryptedEnvelope,
    ) -> SendOutcome;

    /// 向多个目标广播不可变签名成员变更记录，返回成功接收的目标数量。
    fn broadcast_membership(
        &self,
        group_id: GroupId,
        targets: &[MembershipId],
        records: &[MembershipRecord],
    ) -> usize;

    /// 向指定目标发送精确任务取消指令，返回是否投递成功。
    fn send_cancel(&self, target_membership_id: MembershipId, cancel: &SignedCancel) -> bool;
}

/// 纯内存对端投递处理回调返回错误类别。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerDispatchError {
    /// 对端安全校验阻断（篡改、未授权、错组、恶意重放等）。
    SecurityBlocked(String),
    /// 对端临时不可用或可重试错误。
    Retryable(String),
}

/// 挂载到 [`MemoryTransport`] 的入站加密信封处理回调（参数为信封与是否离线补收标记）。
pub type EnvelopeHandler =
    Arc<dyn Fn(&EncryptedEnvelope, bool) -> Result<SignedReceipt, PeerDispatchError> + Send + Sync>;

/// 挂载到 [`MemoryTransport`] 的成员记录同步处理回调。
pub type MembershipHandler = Arc<dyn Fn(GroupId, &[MembershipRecord]) -> bool + Send + Sync>;

/// 挂载到 [`MemoryTransport`] 的取消指令处理回调。
pub type CancelHandler = Arc<dyn Fn(&SignedCancel) -> bool + Send + Sync>;

/// 发送前拦截并改写信封的故障注入钩子（用于模拟密文篡改、AAD 篡改或攻击载荷）。
pub type EnvelopeMutator =
    Arc<dyn Fn(MembershipId, EncryptedEnvelope) -> EncryptedEnvelope + Send + Sync>;

/// 返回前拦截并改写回执的故障注入钩子（用于模拟伪造回执或错绑 `c1 -> c2` 回执）。
pub type ReceiptMutator = Arc<dyn Fn(MembershipId, SignedReceipt) -> SignedReceipt + Send + Sync>;

/// 挂载在内存总线上的单个设备端点回调集合。
#[derive(Clone)]
pub struct MemoryPeerEndpoint {
    /// 处理入站加密信封并返回签名回执。
    pub on_envelope: EnvelopeHandler,
    /// 处理成员变更记录同步（可选）。
    pub on_membership: Option<MembershipHandler>,
    /// 处理精确取消指令（可选）。
    pub on_cancel: Option<CancelHandler>,
}

/// 针对单个目标节点的内存模拟行为策略。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetRoutePolicy {
    /// 节点在线并通过指定路由直达。
    Online(DeliveryRoute),
    /// 节点离线，返回可重试网络错误。
    Offline,
    /// 节点不在线但中转服务端在线：将密文信封暂存于中转队列并返回 `StagedOnServer`。
    StageOnRelay,
    /// 固定返回可重试网络故障。
    NetworkError(String),
    /// 固定返回安全阻断故障。
    SecurityBlocked(String),
}

/// 内存传输总线的内部状态。
#[derive(Default)]
struct MemoryTransportState {
    /// 已注册的设备端点：`membership_id -> endpoint`。
    endpoints: BTreeMap<MembershipId, MemoryPeerEndpoint>,
    /// 逐目标路由与故障策略（未配置时默认 `Online(LanDirect)`）。
    policies: BTreeMap<MembershipId, TargetRoutePolicy>,
    /// 模拟密文中转服务端按目标暂存的信封队列。
    relay_staged: BTreeMap<MembershipId, Vec<EncryptedEnvelope>>,
    /// 模拟网络重复投递次数（默认 1，大于 1 时模拟同一信封多次重复到达）。
    duplicate_deliveries: BTreeMap<MembershipId, usize>,
    /// 逐目标密文信封篡改注入器。
    envelope_mutators: BTreeMap<MembershipId, EnvelopeMutator>,
    /// 逐目标回执篡改注入器。
    receipt_mutators: BTreeMap<MembershipId, ReceiptMutator>,
    /// 记录发往各目标的取消指令，便于测试断言。
    sent_cancels: BTreeMap<MembershipId, Vec<SignedCancel>>,
}

/// 纯内存多设备路由模拟总线（零真实端口，线程安全）。
#[derive(Clone, Default)]
pub struct MemoryTransport {
    inner: Arc<RwLock<MemoryTransportState>>,
}

impl MemoryTransport {
    /// 创建一个空的纯内存模拟总线。
    pub fn new() -> Self {
        Self::default()
    }

    /// 为指定 `membership_id` 注册设备处理端点。
    pub fn register_endpoint(&self, membership_id: MembershipId, endpoint: MemoryPeerEndpoint) {
        let mut guard = self.inner.write().expect("内存总线写锁异常");
        guard.endpoints.insert(membership_id, endpoint);
    }

    /// 注销指定 `membership_id` 的设备处理端点。
    pub fn unregister_endpoint(&self, membership_id: &MembershipId) {
        let mut guard = self.inner.write().expect("内存总线写锁异常");
        guard.endpoints.remove(membership_id);
    }

    /// 为指定目标设置路由或故障注入策略。
    pub fn set_policy(&self, target_membership_id: MembershipId, policy: TargetRoutePolicy) {
        let mut guard = self.inner.write().expect("内存总线写锁异常");
        guard.policies.insert(target_membership_id, policy);
    }

    /// 配置向指定目标发送时重复投递的次数（至少为 1，设为 2 可模拟重复投递）。
    pub fn set_duplicate_delivery_count(&self, target_membership_id: MembershipId, count: usize) {
        let mut guard = self.inner.write().expect("内存总线写锁异常");
        guard
            .duplicate_deliveries
            .insert(target_membership_id, count.max(1));
    }

    /// 为指定目标挂载密文信封篡改钩子（模拟中间人篡改密文或 AAD）。
    pub fn set_envelope_mutator(
        &self,
        target_membership_id: MembershipId,
        mutator: Option<EnvelopeMutator>,
    ) {
        let mut guard = self.inner.write().expect("内存总线写锁异常");
        match mutator {
            Some(m) => {
                guard.envelope_mutators.insert(target_membership_id, m);
            }
            None => {
                guard.envelope_mutators.remove(&target_membership_id);
            }
        }
    }

    /// 为指定目标挂载回执篡改钩子（模拟伪造签名或错绑 `c1 -> c2` 回执）。
    pub fn set_receipt_mutator(
        &self,
        target_membership_id: MembershipId,
        mutator: Option<ReceiptMutator>,
    ) {
        let mut guard = self.inner.write().expect("内存总线写锁异常");
        match mutator {
            Some(m) => {
                guard.receipt_mutators.insert(target_membership_id, m);
            }
            None => {
                guard.receipt_mutators.remove(&target_membership_id);
            }
        }
    }

    /// 读取并清空指定目标在中转服务端暂存的全部加密信封（可由测试按任意顺序模拟乱序补收）。
    pub fn take_staged_envelopes(
        &self,
        target_membership_id: &MembershipId,
    ) -> Vec<EncryptedEnvelope> {
        let mut guard = self.inner.write().expect("内存总线写锁异常");
        guard
            .relay_staged
            .remove(target_membership_id)
            .unwrap_or_default()
    }

    /// 查看指定目标当前在模拟中转服务端暂存的信封数量。
    pub fn staged_count(&self, target_membership_id: &MembershipId) -> usize {
        let guard = self.inner.read().expect("内存总线读锁异常");
        guard
            .relay_staged
            .get(target_membership_id)
            .map(Vec::len)
            .unwrap_or(0)
    }

    /// 将模拟中转服务端暂存的信封以离线补收模式（`is_backfill = true`）回放投递给目标端点。
    ///
    /// 若 `reverse_order == true`，则以逆序投递以模拟网络乱序补收。
    pub fn replay_staged_as_backfill(
        &self,
        target_membership_id: MembershipId,
        reverse_order: bool,
    ) -> Vec<Result<SignedReceipt, PeerDispatchError>> {
        let mut staged = self.take_staged_envelopes(&target_membership_id);
        if reverse_order {
            staged.reverse();
        }
        let endpoint = {
            let guard = self.inner.read().expect("内存总线读锁异常");
            guard.endpoints.get(&target_membership_id).cloned()
        };
        let Some(ep) = endpoint else {
            return staged
                .into_iter()
                .map(|_| {
                    Err(PeerDispatchError::Retryable(
                        "peer_unregistered".to_string(),
                    ))
                })
                .collect();
        };
        staged
            .iter()
            .map(|env| (ep.on_envelope)(env, true))
            .collect()
    }

    /// 读取发往指定目标的全部取消指令记录（便于测试断言）。
    pub fn recorded_cancels(&self, target_membership_id: &MembershipId) -> Vec<SignedCancel> {
        let guard = self.inner.read().expect("内存总线读锁异常");
        guard
            .sent_cancels
            .get(target_membership_id)
            .cloned()
            .unwrap_or_default()
    }
}

impl Transport for MemoryTransport {
    fn send_envelope(
        &self,
        target_membership_id: MembershipId,
        envelope: &EncryptedEnvelope,
    ) -> SendOutcome {
        // 先在短锁内提取路由策略、端点和故障注入器，避免持锁回调导致重入死锁。
        let (policy, endpoint, env_mutator, receipt_mutator, deliveries) = {
            let mut guard = self.inner.write().expect("内存总线写锁异常");
            let policy = guard
                .policies
                .get(&target_membership_id)
                .cloned()
                .unwrap_or(TargetRoutePolicy::Online(DeliveryRoute::LanDirect));

            if matches!(policy, TargetRoutePolicy::StageOnRelay) {
                let staged_env = match guard.envelope_mutators.get(&target_membership_id) {
                    Some(m) => m(target_membership_id, envelope.clone()),
                    None => envelope.clone(),
                };
                guard
                    .relay_staged
                    .entry(target_membership_id)
                    .or_default()
                    .push(staged_env);
                return SendOutcome::StagedOnServer;
            }

            let endpoint = guard.endpoints.get(&target_membership_id).cloned();
            let env_mutator = guard.envelope_mutators.get(&target_membership_id).cloned();
            let receipt_mutator = guard.receipt_mutators.get(&target_membership_id).cloned();
            let deliveries = guard
                .duplicate_deliveries
                .get(&target_membership_id)
                .copied()
                .unwrap_or(1);
            (policy, endpoint, env_mutator, receipt_mutator, deliveries)
        };

        let route = match policy {
            TargetRoutePolicy::Online(r) => r,
            TargetRoutePolicy::Offline => {
                return SendOutcome::NetworkRetryable("peer_offline".to_string());
            }
            TargetRoutePolicy::StageOnRelay => unreachable!("已在持锁阶段处理"),
            TargetRoutePolicy::NetworkError(code) => return SendOutcome::NetworkRetryable(code),
            TargetRoutePolicy::SecurityBlocked(code) => return SendOutcome::SecurityBlocked(code),
        };

        let Some(ep) = endpoint else {
            return SendOutcome::NetworkRetryable("peer_not_registered".to_string());
        };

        let wire_envelope = match env_mutator {
            Some(m) => m(target_membership_id, envelope.clone()),
            None => envelope.clone(),
        };

        let mut last_result = None;
        for _ in 0..deliveries {
            last_result = Some((ep.on_envelope)(&wire_envelope, false));
        }

        match last_result.expect("deliveries 至少为 1") {
            Ok(mut receipt) => {
                if let Some(m) = receipt_mutator {
                    receipt = m(target_membership_id, receipt);
                }
                SendOutcome::AcceptedByPeer { route, receipt }
            }
            Err(PeerDispatchError::SecurityBlocked(reason)) => SendOutcome::SecurityBlocked(reason),
            Err(PeerDispatchError::Retryable(reason)) => SendOutcome::NetworkRetryable(reason),
        }
    }

    fn broadcast_membership(
        &self,
        group_id: GroupId,
        targets: &[MembershipId],
        records: &[MembershipRecord],
    ) -> usize {
        // 先收集在线目标回调句柄再逐个投递，避免在回调期间持有总线锁。
        let handlers: Vec<MembershipHandler> = {
            let guard = self.inner.read().expect("内存总线读锁异常");
            targets
                .iter()
                .filter_map(|mid| {
                    let policy = guard
                        .policies
                        .get(mid)
                        .cloned()
                        .unwrap_or(TargetRoutePolicy::Online(DeliveryRoute::LanDirect));
                    if !matches!(policy, TargetRoutePolicy::Online(_)) {
                        return None;
                    }
                    guard
                        .endpoints
                        .get(mid)
                        .and_then(|ep| ep.on_membership.clone())
                })
                .collect()
        };

        let mut delivered = 0usize;
        for handler in handlers {
            if handler(group_id, records) {
                delivered += 1;
            }
        }
        delivered
    }

    fn send_cancel(&self, target_membership_id: MembershipId, cancel: &SignedCancel) -> bool {
        let handler = {
            let mut guard = self.inner.write().expect("内存总线写锁异常");
            guard
                .sent_cancels
                .entry(target_membership_id)
                .or_default()
                .push(cancel.clone());
            let policy = guard
                .policies
                .get(&target_membership_id)
                .cloned()
                .unwrap_or(TargetRoutePolicy::Online(DeliveryRoute::LanDirect));
            if !matches!(policy, TargetRoutePolicy::Online(_)) {
                return false;
            }
            guard
                .endpoints
                .get(&target_membership_id)
                .and_then(|ep| ep.on_cancel.clone())
        };

        match handler {
            Some(cb) => cb(cancel),
            None => false,
        }
    }
}
