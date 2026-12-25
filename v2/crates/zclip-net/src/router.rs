//! 逐目标三层自动择路器（[`HybridTransport`]）。
//!
//! 择路原则与安全红线：
//! 1. **三层优先级**：每个目标成员独立维护路由与探测退避状态，按 `LanDirect` -> `P2pDirect` -> `RelayServer` 逐级择路；
//! 2. **安全失败绝不回退红线**：无论 `LanDirect` 还是 `P2pDirect` 返回 `SendOutcome::SecurityBlocked(reason)`，
//!    立即原样返回 `SecurityBlocked`，严禁回退下一层通道，绝不降级明文；
//! 3. **独立退避与自动恢复**：
//!    - 局域网不可达时自动尝试 P2P 直连并记录局域网指数退避探测时间；
//!    - P2P 不可达时自动回退远程密文中转并独立记录 P2P 指数退避探测时间；
//!    - 退避窗口到期后自动低频探测上层通道，验证通过后无感回切至 `P2pDirect` 或 `LanDirect`；
//! 4. **逐设备路由观测**：通过 [`HybridTransport::all_route_states`] 导出全部目标成员当前实际传输通道与退避快照。

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use tracing::{debug, info, warn};
use zclip_core::{Clock, DeliveryRoute, SendOutcome, SystemClock, Transport};
use zclip_protocol::delivery::{EncryptedEnvelope, SignedCancel};
use zclip_protocol::membership::MembershipRecord;
use zclip_protocol::types::{GroupId, MembershipId};

/// 局域网不可达回退后的默认初始探测退避时间（5 秒）。
pub const DEFAULT_INITIAL_LAN_PROBE_BACKOFF_MS: u64 = 5_000;

/// 局域网探测退避上限（60 秒）。
pub const DEFAULT_MAX_LAN_PROBE_BACKOFF_MS: u64 = 60_000;

/// P2P 不可达回退中转后的默认初始探测退避时间（5 秒）。
pub const DEFAULT_INITIAL_P2P_PROBE_BACKOFF_MS: u64 = 5_000;

/// P2P 探测退避上限（60 秒）。
pub const DEFAULT_MAX_P2P_PROBE_BACKOFF_MS: u64 = 60_000;

/// 逐目标自动择路器退避配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridRouterConfig {
    /// 首次局域网失败回退后，等待多久再低频探测局域网（毫秒）。
    pub initial_lan_probe_backoff_ms: u64,
    /// 连续局域网探测失败时的最大退避间隔（毫秒）。
    pub max_lan_probe_backoff_ms: u64,
}

impl Default for HybridRouterConfig {
    fn default() -> Self {
        Self {
            initial_lan_probe_backoff_ms: DEFAULT_INITIAL_LAN_PROBE_BACKOFF_MS,
            max_lan_probe_backoff_ms: DEFAULT_MAX_LAN_PROBE_BACKOFF_MS,
        }
    }
}

/// 单个目标成员的当前路由状态与 LAN/P2P 独立探测退避元数据。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TargetRouteState {
    /// 当前活跃路由通道。
    pub route: DeliveryRoute,
    /// 连续局域网网络失败次数（用于局域网指数退避计算）。
    pub consecutive_lan_failures: u32,
    /// 下一次允许探测局域网恢复的时间戳（Unix 毫秒）。
    pub next_lan_probe_at_ms: u64,
    /// 连续 P2P 网络失败次数（用于 P2P 独立指数退避计算）。
    pub consecutive_p2p_failures: u32,
    /// 下一次允许探测 P2P 恢复的时间戳（Unix 毫秒）。
    pub next_p2p_probe_at_ms: u64,
}

/// 组合局域网直连、QUIC P2P 直连与远程密文中转的三层逐目标自动择路器。
pub struct HybridTransport {
    lan: Option<Arc<dyn Transport>>,
    p2p: Option<Arc<dyn Transport>>,
    relay: Option<Arc<dyn Transport>>,
    clock: Arc<dyn Clock>,
    config: HybridRouterConfig,
    initial_p2p_probe_backoff_ms: u64,
    max_p2p_probe_backoff_ms: u64,
    routes: RwLock<BTreeMap<MembershipId, TargetRouteState>>,
}

impl HybridTransport {
    /// 使用系统时钟与默认退避参数构造三层逐目标自动择路器。
    pub fn new(
        lan: Option<Arc<dyn Transport>>,
        p2p: Option<Arc<dyn Transport>>,
        relay: Option<Arc<dyn Transport>>,
    ) -> Self {
        Self::with_clock_and_config(
            lan,
            p2p,
            relay,
            Arc::new(SystemClock),
            HybridRouterConfig::default(),
        )
    }

    /// 使用可控时钟（支持测试注入 `FakeClock`）与自定义退避参数构造择路器。
    pub fn with_clock_and_config(
        lan: Option<Arc<dyn Transport>>,
        p2p: Option<Arc<dyn Transport>>,
        relay: Option<Arc<dyn Transport>>,
        clock: Arc<dyn Clock>,
        config: HybridRouterConfig,
    ) -> Self {
        let initial_p2p_probe_backoff_ms = config.initial_lan_probe_backoff_ms;
        let max_p2p_probe_backoff_ms = config.max_lan_probe_backoff_ms;
        Self {
            lan,
            p2p,
            relay,
            clock,
            config,
            initial_p2p_probe_backoff_ms,
            max_p2p_probe_backoff_ms,
            routes: RwLock::new(BTreeMap::new()),
        }
    }

    /// 为 P2P 通道配置独立的指数退避探测窗口（毫秒）。
    pub fn with_p2p_probe_backoff(mut self, initial_ms: u64, max_ms: u64) -> Self {
        self.initial_p2p_probe_backoff_ms = initial_ms.max(1);
        self.max_p2p_probe_backoff_ms = max_ms.max(self.initial_p2p_probe_backoff_ms);
        self
    }

    /// 查询指定目标成员当前所处的传输路由通道（尚未发生过成功或回退路由时返回 `None`）。
    pub fn route_state_for(&self, target_membership_id: &MembershipId) -> Option<DeliveryRoute> {
        self.routes
            .read()
            .ok()
            .and_then(|map| map.get(target_membership_id).map(|s| s.route))
    }

    /// 查询指定目标成员完整的三层路由与探测退避状态快照（便于诊断与测试断言）。
    pub fn route_detail_for(
        &self,
        target_membership_id: &MembershipId,
    ) -> Option<TargetRouteState> {
        self.routes
            .read()
            .ok()
            .and_then(|map| map.get(target_membership_id).copied())
    }

    /// 导出全部已追踪目标成员的当前路由状态快照（供桌面端逐设备展示实际传输通道）。
    pub fn all_route_states(&self) -> BTreeMap<MembershipId, TargetRouteState> {
        self.routes
            .read()
            .map(|map| map.clone())
            .unwrap_or_default()
    }

    /// 清除指定目标的路由缓存（例如成员被移除或网络拓扑重置时调用）。
    pub fn clear_route_state(&self, target_membership_id: &MembershipId) {
        if let Ok(mut guard) = self.routes.write() {
            guard.remove(target_membership_id);
        }
    }

    /// 计算给定连续失败次数对应的指数退避时长（毫秒）。
    fn compute_backoff_ms(initial_ms: u64, max_ms: u64, consecutive_failures: u32) -> u64 {
        let base = initial_ms.max(1);
        let max = max_ms.max(base);
        let shift = consecutive_failures.saturating_sub(1).min(20);
        base.saturating_mul(1u64 << shift).min(max)
    }

    /// 判断当前时刻是否应当尝试（或低频探测）局域网直连。
    fn should_try_lan(&self, target_membership_id: &MembershipId, now_ms: u64) -> bool {
        if self.lan.is_none() {
            return false;
        }
        let guard = self.routes.read().expect("路由表读锁异常");
        match guard.get(target_membership_id) {
            None => true,
            Some(state) => {
                state.route == DeliveryRoute::LanDirect || now_ms >= state.next_lan_probe_at_ms
            }
        }
    }

    /// 判断当前时刻是否应当尝试（或低频探测）P2P 直连。
    fn should_try_p2p(&self, target_membership_id: &MembershipId, now_ms: u64) -> bool {
        if self.p2p.is_none() {
            return false;
        }
        let guard = self.routes.read().expect("路由表读锁异常");
        match guard.get(target_membership_id) {
            None => true,
            Some(state) => {
                state.route == DeliveryRoute::P2pDirect || now_ms >= state.next_p2p_probe_at_ms
            }
        }
    }

    /// 记录局域网直连成功，清零局域网退避状态并无感切换至 `LanDirect`。
    fn record_lan_success(&self, target_membership_id: MembershipId) {
        let mut guard = self.routes.write().expect("路由表写锁异常");
        let prev = guard.get(&target_membership_id).copied();
        if let Some(prev_state) = prev {
            if prev_state.route != DeliveryRoute::LanDirect {
                info!(
                    target = %target_membership_id,
                    from = ?prev_state.route,
                    "局域网探测恢复成功，自动回切至 LanDirect"
                );
            }
        }
        let entry = guard
            .entry(target_membership_id)
            .or_insert(TargetRouteState {
                route: DeliveryRoute::LanDirect,
                consecutive_lan_failures: 0,
                next_lan_probe_at_ms: 0,
                consecutive_p2p_failures: 0,
                next_p2p_probe_at_ms: 0,
            });
        entry.route = DeliveryRoute::LanDirect;
        entry.consecutive_lan_failures = 0;
        entry.next_lan_probe_at_ms = 0;
    }

    /// 记录局域网网络失败并推进局域网指数退避下一次探测时间戳。
    fn record_lan_network_failure(&self, target_membership_id: MembershipId, now_ms: u64) {
        let mut guard = self.routes.write().expect("路由表写锁异常");
        let entry = guard
            .entry(target_membership_id)
            .or_insert(TargetRouteState {
                route: DeliveryRoute::LanDirect,
                consecutive_lan_failures: 0,
                next_lan_probe_at_ms: 0,
                consecutive_p2p_failures: 0,
                next_p2p_probe_at_ms: 0,
            });
        entry.consecutive_lan_failures = entry.consecutive_lan_failures.saturating_add(1);
        let backoff_ms = Self::compute_backoff_ms(
            self.config.initial_lan_probe_backoff_ms,
            self.config.max_lan_probe_backoff_ms,
            entry.consecutive_lan_failures,
        );
        entry.next_lan_probe_at_ms = now_ms.saturating_add(backoff_ms);
        debug!(
            target = %target_membership_id,
            failures = entry.consecutive_lan_failures,
            backoff_ms,
            "局域网不可达，更新局域网指数退避探测时间"
        );
    }

    /// 记录 P2P 直连成功，清零 P2P 退避状态并切换至 `P2pDirect`（保留局域网探测计划）。
    fn record_p2p_success(&self, target_membership_id: MembershipId) {
        let mut guard = self.routes.write().expect("路由表写锁异常");
        if let Some(prev) = guard.get(&target_membership_id) {
            if prev.route == DeliveryRoute::RelayServer {
                info!(target = %target_membership_id, "P2P 探测恢复成功，自动回切至 P2pDirect");
            }
        }
        let entry = guard
            .entry(target_membership_id)
            .or_insert(TargetRouteState {
                route: DeliveryRoute::P2pDirect,
                consecutive_lan_failures: 0,
                next_lan_probe_at_ms: 0,
                consecutive_p2p_failures: 0,
                next_p2p_probe_at_ms: 0,
            });
        entry.route = DeliveryRoute::P2pDirect;
        entry.consecutive_p2p_failures = 0;
        entry.next_p2p_probe_at_ms = 0;
    }

    /// 记录 P2P 网络失败并推进 P2P 独立指数退避下一次探测时间戳。
    fn record_p2p_network_failure(&self, target_membership_id: MembershipId, now_ms: u64) {
        let mut guard = self.routes.write().expect("路由表写锁异常");
        let entry = guard
            .entry(target_membership_id)
            .or_insert(TargetRouteState {
                route: DeliveryRoute::P2pDirect,
                consecutive_lan_failures: 0,
                next_lan_probe_at_ms: 0,
                consecutive_p2p_failures: 0,
                next_p2p_probe_at_ms: 0,
            });
        entry.consecutive_p2p_failures = entry.consecutive_p2p_failures.saturating_add(1);
        let backoff_ms = Self::compute_backoff_ms(
            self.initial_p2p_probe_backoff_ms,
            self.max_p2p_probe_backoff_ms,
            entry.consecutive_p2p_failures,
        );
        entry.next_p2p_probe_at_ms = now_ms.saturating_add(backoff_ms);
        debug!(
            target = %target_membership_id,
            failures = entry.consecutive_p2p_failures,
            backoff_ms,
            "P2P 不可达，更新 P2P 指数退避探测时间"
        );
    }

    /// 记录当前目标通过中转投递后的路由态（保留既有局域网与 P2P 探测时间戳）。
    fn record_relay_route(&self, target_membership_id: MembershipId) {
        let mut guard = self.routes.write().expect("路由表写锁异常");
        let entry = guard
            .entry(target_membership_id)
            .or_insert(TargetRouteState {
                route: DeliveryRoute::RelayServer,
                consecutive_lan_failures: 0,
                next_lan_probe_at_ms: 0,
                consecutive_p2p_failures: 0,
                next_p2p_probe_at_ms: 0,
            });
        entry.route = DeliveryRoute::RelayServer;
    }
}

impl Transport for HybridTransport {
    fn send_envelope(
        &self,
        target_membership_id: MembershipId,
        envelope: &EncryptedEnvelope,
    ) -> SendOutcome {
        let now_ms = self.clock.now_ms();
        let mut last_retryable: Option<String> = None;

        // 1. 第一层：局域网直连优先（含 P2P/中转期间退避到期后的低频自动探测回切）。
        if self.should_try_lan(&target_membership_id, now_ms) {
            if let Some(lan) = self.lan.as_ref() {
                match lan.send_envelope(target_membership_id, envelope) {
                    SendOutcome::AcceptedByPeer { route, receipt } => {
                        self.record_lan_success(target_membership_id);
                        return SendOutcome::AcceptedByPeer { route, receipt };
                    }
                    // 安全失败红线：严禁回退 P2P 或中转，必须立刻原样阻断！
                    SendOutcome::SecurityBlocked(reason) => {
                        warn!(
                            target = %target_membership_id,
                            reason = %reason,
                            "局域网返回安全阻断，严禁回退 P2P 或中转"
                        );
                        return SendOutcome::SecurityBlocked(reason);
                    }
                    SendOutcome::NetworkRetryable(reason) => {
                        self.record_lan_network_failure(target_membership_id, now_ms);
                        last_retryable = Some(reason);
                    }
                    SendOutcome::StagedOnServer => {
                        return SendOutcome::StagedOnServer;
                    }
                }
            }
        }

        // 2. 第二层：QUIC P2P 直连（独立退避与自动恢复，同样严守安全失败绝不回退中转红线）。
        if self.should_try_p2p(&target_membership_id, now_ms) {
            if let Some(p2p) = self.p2p.as_ref() {
                match p2p.send_envelope(target_membership_id, envelope) {
                    SendOutcome::AcceptedByPeer { route, receipt } => {
                        self.record_p2p_success(target_membership_id);
                        return SendOutcome::AcceptedByPeer { route, receipt };
                    }
                    SendOutcome::SecurityBlocked(reason) => {
                        warn!(
                            target = %target_membership_id,
                            reason = %reason,
                            "P2P 通道返回安全阻断，严禁回退中转"
                        );
                        return SendOutcome::SecurityBlocked(reason);
                    }
                    SendOutcome::NetworkRetryable(reason) => {
                        self.record_p2p_network_failure(target_membership_id, now_ms);
                        last_retryable = Some(reason);
                    }
                    SendOutcome::StagedOnServer => {
                        return SendOutcome::StagedOnServer;
                    }
                }
            }
        }

        // 3. 第三层：远程密文中转兜底（在线送达或暂存 StagedOnServer）。
        if let Some(relay) = self.relay.as_ref() {
            match relay.send_envelope(target_membership_id, envelope) {
                SendOutcome::AcceptedByPeer { route, receipt } => {
                    self.record_relay_route(target_membership_id);
                    return SendOutcome::AcceptedByPeer { route, receipt };
                }
                SendOutcome::StagedOnServer => {
                    self.record_relay_route(target_membership_id);
                    return SendOutcome::StagedOnServer;
                }
                SendOutcome::SecurityBlocked(reason) => {
                    return SendOutcome::SecurityBlocked(reason);
                }
                SendOutcome::NetworkRetryable(reason) => {
                    return SendOutcome::NetworkRetryable(reason);
                }
            }
        }

        SendOutcome::NetworkRetryable(
            last_retryable.unwrap_or_else(|| "no_transport_available".to_string()),
        )
    }

    fn broadcast_membership(
        &self,
        group_id: GroupId,
        targets: &[MembershipId],
        records: &[MembershipRecord],
    ) -> usize {
        if targets.is_empty() {
            return 0;
        }
        // 逐目标优先走局域网广播，未送达的目标依次通过 P2P 或中转补充投递，避免重复计数。
        let mut delivered = 0usize;
        for &target in targets {
            let single = [target];
            if self
                .lan
                .as_ref()
                .is_some_and(|t| t.broadcast_membership(group_id, &single, records) > 0)
            {
                delivered += 1;
                continue;
            }
            if self
                .p2p
                .as_ref()
                .is_some_and(|t| t.broadcast_membership(group_id, &single, records) > 0)
            {
                delivered += 1;
                continue;
            }
            if self
                .relay
                .as_ref()
                .is_some_and(|t| t.broadcast_membership(group_id, &single, records) > 0)
            {
                delivered += 1;
            }
        }
        delivered
    }

    fn send_cancel(&self, target_membership_id: MembershipId, cancel: &SignedCancel) -> bool {
        let mut ok = false;
        if let Some(lan) = self.lan.as_ref() {
            if lan.send_cancel(target_membership_id, cancel) {
                ok = true;
            }
        }
        if !ok {
            if let Some(p2p) = self.p2p.as_ref() {
                if p2p.send_cancel(target_membership_id, cancel) {
                    ok = true;
                }
            }
        }
        // 远程中转可能同时存有离线暂存任务，因此即使局域网或 P2P 成功也顺带通知中转清理暂存。
        if let Some(relay) = self.relay.as_ref() {
            if relay.send_cancel(target_membership_id, cancel) {
                ok = true;
            }
        }
        ok
    }
}
