//! 跨平台轻量网络变化与系统休眠唤醒监控模块（[`NetworkMonitor`]）。
//!
//! 设计要点（借鉴 iroh / Tailscale，零额外系统权限，跨 macOS / Windows / Linux 通用）：
//! 1. **网卡集合变化检测**：复用 [`detect_local_lan_ipv4_addrs`] 与 [`filter_and_sort_lan_addrs`]
//!    计算排序去重后的有效非回环 IPv4 指纹快照，仅在集合变化时触发通知，静止态几乎零开销；
//! 2. **系统休眠唤醒检测**：同时比对 `Instant` 单调时钟与 `SystemTime` 挂钟差值跳变，
//!    以及单次休眠周期实际单调耗时是否远超预期（`elapsed > expected + wake_jump_threshold`），
//!    兼容休眠期间单调时钟冻结（macOS/部分 Linux）与单调时钟继续推进（Windows）两类平台；
//! 3. **防抖合并与低开销**：内置防抖窗口将短时间内多张网卡/DHCP 连续抖动合并为单次通知，
//!    避免唤醒或切网瞬间的打洞与重连风暴；
//! 4. **零泄漏停机**：通过 `watch` 通道与 [`NetworkMonitor::shutdown`] / `Drop` 保证后台任务立即退出。

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::runtime::Handle;
use tokio::sync::{broadcast, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info};

use crate::lan::{detect_local_lan_ipv4_addrs, filter_and_sort_lan_addrs};

/// 网络状态后台轮询的默认周期（4 秒）。
pub const DEFAULT_NETWORK_POLL_INTERVAL: Duration = Duration::from_secs(4);

/// 多网卡连续抖动合并的默认防抖窗口（1500 毫秒）。
pub const DEFAULT_NETWORK_DEBOUNCE_WINDOW: Duration = Duration::from_millis(1_500);

/// 判定系统休眠唤醒的默认时钟跳变阈值（10 秒）。
pub const DEFAULT_WAKE_JUMP_THRESHOLD: Duration = Duration::from_secs(10);

/// 广播通道默认容量（足以容纳突发事件而不占用过多内存）。
const NETWORK_EVENT_CHANNEL_CAPACITY: usize = 32;

/// 连续抖动时防抖窗口的最大延展倍数（防止网卡持续震荡导致事件长期饿死）。
const MAX_DEBOUNCE_EXTENSION_MULTIPLIER: u32 = 3;

/// 网络变化探针回调类型（返回本机原始 IPv4 列表，便于测试注入可控网卡快照）。
pub type NetworkAddrProbe = Arc<dyn Fn() -> Vec<Ipv4Addr> + Send + Sync>;

/// 触发全通道快路径恢复的网络事件类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkChangeKind {
    /// 本机有效非回环网卡 IPv4 地址集合发生变化（如 Wi-Fi 切换、热点连接、VPN 上下线）。
    InterfacesChanged,
    /// 检测到系统经历休眠后唤醒（单调时钟与挂钟差值跳变或休眠周期大幅超时）。
    SystemWake,
    /// 外部显式手动触发恢复。
    Manual,
}

/// 网络变化或系统唤醒通知事件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkChangeEvent {
    /// 触发事件的具体类型。
    pub kind: NetworkChangeKind,
    /// 检测到事件时的 Unix 毫秒时间戳。
    pub detected_at_ms: u64,
    /// 当前本机有效非回环局域网 IPv4 地址快照（已过滤、排序并去重）。
    pub local_addrs: Vec<Ipv4Addr>,
}

/// [`NetworkMonitor`] 运行参数配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkMonitorConfig {
    /// 静止态下检测本机网卡与时钟跳变的轮询间隔（默认 4 秒）。
    pub poll_interval: Duration,
    /// 连续网络抖动合并的防抖窗口（默认 1500 毫秒；设为 0 则立即发射）。
    pub debounce_window: Duration,
    /// 判定为系统休眠唤醒的时钟跳变阈值（默认 10 秒）。
    pub wake_jump_threshold: Duration,
}

impl Default for NetworkMonitorConfig {
    fn default() -> Self {
        Self {
            poll_interval: DEFAULT_NETWORK_POLL_INTERVAL,
            debounce_window: DEFAULT_NETWORK_DEBOUNCE_WINDOW,
            wake_jump_threshold: DEFAULT_WAKE_JUMP_THRESHOLD,
        }
    }
}

impl NetworkMonitorConfig {
    /// 规范化配置边界，避免非法零轮询导致后台忙等。
    fn normalized(self) -> Self {
        Self {
            poll_interval: self.poll_interval.max(Duration::from_millis(10)),
            debounce_window: self.debounce_window,
            wake_jump_threshold: self.wake_jump_threshold.max(Duration::from_millis(100)),
        }
    }
}

/// 获取当前系统挂钟的 Unix 毫秒时间戳。
fn current_wall_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 复用 [`filter_and_sort_lan_addrs`] 将原始 IPv4 列表规整为过滤、排序且去重的有效非回环指纹快照。
///
/// 仅保留有效局域网/非回环 IPv4；完全断网仅剩 `127.0.0.1` 时返回空列表，便于准确区分离线与联网切换。
pub fn normalize_local_ipv4_snapshot(addrs: &[Ipv4Addr]) -> Vec<Ipv4Addr> {
    let candidates: Vec<SocketAddr> = addrs
        .iter()
        .copied()
        .map(|ip| SocketAddr::new(IpAddr::V4(ip), 1))
        .collect();
    filter_and_sort_lan_addrs(&candidates)
        .into_iter()
        .filter_map(|addr| match addr.ip() {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(_) => None,
        })
        .collect()
}

/// 采集当前本机规整后的有效非回环 IPv4 地址指纹快照。
pub fn snapshot_local_ipv4_addrs() -> Vec<Ipv4Addr> {
    normalize_local_ipv4_snapshot(&detect_local_lan_ipv4_addrs())
}

/// 根据单调时钟增量与挂钟差值跳变，判定期间是否发生了系统休眠后唤醒（纯逻辑，跨平台通用）。
///
/// 满足以下任一条件即视为系统休眠唤醒：
/// 1. 挂钟正向推进量相对单调时钟多出超过 `wake_jump_threshold`（休眠期单调时钟暂停，常见于 macOS/Linux）；
/// 2. 单次等待实际单调耗时超过 `expected_interval + wake_jump_threshold`（休眠期单调时钟持续推进，常见于 Windows）。
pub fn detect_system_wake(
    mono_elapsed: Duration,
    prev_wall_ms: u64,
    now_wall_ms: u64,
    expected_interval: Duration,
    wake_jump_threshold: Duration,
) -> bool {
    let threshold_ms = wake_jump_threshold.as_millis() as u64;
    let mono_ms = mono_elapsed.as_millis() as u64;
    let expected_ms = expected_interval.as_millis() as u64;
    // 使用 saturating_sub 防御系统时间手动回拨导致的无符号下溢与误报。
    let wall_forward_ms = now_wall_ms.saturating_sub(prev_wall_ms);

    let wall_vs_mono_jump = wall_forward_ms.saturating_sub(mono_ms) > threshold_ms;
    let sleep_overrun = mono_ms > expected_ms.saturating_add(threshold_ms);

    wall_vs_mono_jump || sleep_overrun
}

/// 合并防抖窗口内的事件类型，保留更高语义优先级（`Manual` > `SystemWake` > `InterfacesChanged`）。
fn merge_change_kind(
    existing: Option<NetworkChangeKind>,
    incoming: NetworkChangeKind,
) -> NetworkChangeKind {
    match (existing, incoming) {
        (Some(NetworkChangeKind::Manual), _) | (_, NetworkChangeKind::Manual) => {
            NetworkChangeKind::Manual
        }
        (Some(NetworkChangeKind::SystemWake), _) | (_, NetworkChangeKind::SystemWake) => {
            NetworkChangeKind::SystemWake
        }
        _ => NetworkChangeKind::InterfacesChanged,
    }
}

/// 可确定性驱动的纯逻辑网络变化与休眠唤醒检测状态机（支持测试直接注入时钟与网卡快照）。
#[derive(Debug)]
pub struct NetworkChangeDetector {
    config: NetworkMonitorConfig,
    last_mono: Option<Instant>,
    last_wall_ms: Option<u64>,
    committed_addrs: Option<Vec<Ipv4Addr>>,
    last_observed_addrs: Option<Vec<Ipv4Addr>>,
    pending_kind: Option<NetworkChangeKind>,
    debounce_started_at: Option<Instant>,
    debounce_deadline: Option<Instant>,
}

impl NetworkChangeDetector {
    /// 使用指定监控参数构造纯逻辑检测状态机。
    pub fn new(config: NetworkMonitorConfig) -> Self {
        Self {
            config: config.normalized(),
            last_mono: None,
            last_wall_ms: None,
            committed_addrs: None,
            last_observed_addrs: None,
            pending_kind: None,
            debounce_started_at: None,
            debounce_deadline: None,
        }
    }

    /// 喂入一次时钟与本机网卡 IPv4 采样，在防抖窗口收敛或休眠唤醒就绪时输出合并后的变更事件。
    pub fn evaluate_sample(
        &mut self,
        mono_now: Instant,
        wall_now_ms: u64,
        expected_interval: Duration,
        raw_addrs: &[Ipv4Addr],
    ) -> Option<NetworkChangeEvent> {
        let addrs = normalize_local_ipv4_snapshot(raw_addrs);

        // 首次采样仅建立初始基线，不触发虚假网络变化事件。
        let (Some(prev_mono), Some(prev_wall_ms)) = (self.last_mono, self.last_wall_ms) else {
            self.last_mono = Some(mono_now);
            self.last_wall_ms = Some(wall_now_ms);
            self.committed_addrs = Some(addrs.clone());
            self.last_observed_addrs = Some(addrs);
            return None;
        };

        let mono_elapsed = mono_now.saturating_duration_since(prev_mono);
        let wake_detected = detect_system_wake(
            mono_elapsed,
            prev_wall_ms,
            wall_now_ms,
            expected_interval,
            self.config.wake_jump_threshold,
        );
        let addrs_changed_since_last = self.last_observed_addrs.as_ref() != Some(&addrs);
        let addrs_changed_since_committed = self.committed_addrs.as_ref() != Some(&addrs);

        self.last_mono = Some(mono_now);
        self.last_wall_ms = Some(wall_now_ms);
        self.last_observed_addrs = Some(addrs.clone());

        let incoming_kind = if wake_detected {
            Some(NetworkChangeKind::SystemWake)
        } else if addrs_changed_since_last
            || (self.pending_kind.is_none() && addrs_changed_since_committed)
        {
            Some(NetworkChangeKind::InterfacesChanged)
        } else {
            None
        };

        if let Some(kind) = incoming_kind {
            let merged = merge_change_kind(self.pending_kind, kind);
            if self.config.debounce_window.is_zero() {
                return Some(self.commit_event(merged, wall_now_ms, addrs));
            }
            self.pending_kind = Some(merged);
            let started = *self.debounce_started_at.get_or_insert(mono_now);
            let max_deadline = started
                + self
                    .config
                    .debounce_window
                    .saturating_mul(MAX_DEBOUNCE_EXTENSION_MULTIPLIER);
            let desired_deadline = (mono_now + self.config.debounce_window).min(max_deadline);
            self.debounce_deadline = Some(desired_deadline);

            // 若网卡连续抖动已触达最大防抖上限，立即发射避免无限延迟。
            if mono_now >= desired_deadline {
                return Some(self.commit_event(merged, wall_now_ms, addrs));
            }
            return None;
        }

        // 防抖静默期到期：将窗口内累积的变化合并为单次事件发射，并携带当前最新 IPv4 快照。
        if let (Some(kind), Some(deadline)) = (self.pending_kind, self.debounce_deadline) {
            if mono_now >= deadline {
                return Some(self.commit_event(kind, wall_now_ms, addrs));
            }
        }

        None
    }

    /// 计算下一次采样前应当休眠的时长：静止态按 `poll_interval`，防抖期内精准等待至防抖截止点。
    pub fn next_sleep_duration(&self, mono_now: Instant) -> Duration {
        if let Some(deadline) = self.debounce_deadline {
            let remaining = deadline.saturating_duration_since(mono_now);
            remaining
                .min(self.config.poll_interval)
                .max(Duration::from_millis(1))
        } else {
            self.config.poll_interval
        }
    }

    /// 是否有尚未到达防抖截止点的挂起变化事件。
    pub fn has_pending_event(&self) -> bool {
        self.pending_kind.is_some()
    }

    /// 提交并清空挂起状态，更新已提交地址基线。
    fn commit_event(
        &mut self,
        kind: NetworkChangeKind,
        wall_now_ms: u64,
        addrs: Vec<Ipv4Addr>,
    ) -> NetworkChangeEvent {
        self.pending_kind = None;
        self.debounce_started_at = None;
        self.debounce_deadline = None;
        self.committed_addrs = Some(addrs.clone());
        NetworkChangeEvent {
            kind,
            detected_at_ms: wall_now_ms,
            local_addrs: addrs,
        }
    }
}

/// 跨平台轻量网络变化与系统休眠唤醒后台监控器。
pub struct NetworkMonitor {
    event_tx: broadcast::Sender<NetworkChangeEvent>,
    probe: NetworkAddrProbe,
    shutdown_tx: watch::Sender<bool>,
    task: StdMutex<Option<JoinHandle<()>>>,
}

impl NetworkMonitor {
    /// 使用当前 Tokio 运行时与默认本机 IPv4 探针启动网络变化监控器。
    pub fn start(config: NetworkMonitorConfig) -> Self {
        Self::start_on(config, &Handle::current())
    }

    /// 在指定 Tokio 运行时句柄上启动默认网络变化监控器。
    pub fn start_on(config: NetworkMonitorConfig, runtime: &Handle) -> Self {
        let probe: NetworkAddrProbe = Arc::new(detect_local_lan_ipv4_addrs);
        Self::start_with_probe_on(config, probe, runtime)
    }

    /// 使用当前 Tokio 运行时与自定义地址探针启动监控器（便于集成测试注入可控网卡切换）。
    pub fn start_with_probe(config: NetworkMonitorConfig, probe: NetworkAddrProbe) -> Self {
        Self::start_with_probe_on(config, probe, &Handle::current())
    }

    /// 在指定 Tokio 运行时句柄上使用自定义地址探针启动监控器。
    pub fn start_with_probe_on(
        config: NetworkMonitorConfig,
        probe: NetworkAddrProbe,
        runtime: &Handle,
    ) -> Self {
        let config = config.normalized();
        let (event_tx, _) = broadcast::channel(NETWORK_EVENT_CHANNEL_CAPACITY);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let bg_tx = event_tx.clone();
        let bg_probe = Arc::clone(&probe);

        let handle = runtime.spawn(async move {
            let mut detector = NetworkChangeDetector::new(config);
            // 立即建立首次基线采样。
            let initial_addrs = (bg_probe)();
            let _ = detector.evaluate_sample(
                Instant::now(),
                current_wall_ms(),
                Duration::ZERO,
                &initial_addrs,
            );

            loop {
                if *shutdown_rx.borrow() {
                    break;
                }
                let sleep_dur = detector.next_sleep_duration(Instant::now());
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            debug!("网络变化监控器收到停机信号，优雅退出");
                            break;
                        }
                    }
                    _ = tokio::time::sleep(sleep_dur) => {}
                }
                if *shutdown_rx.borrow() {
                    break;
                }

                let raw_addrs = (bg_probe)();
                if let Some(event) = detector.evaluate_sample(
                    Instant::now(),
                    current_wall_ms(),
                    sleep_dur,
                    &raw_addrs,
                ) {
                    info!(
                        kind = ?event.kind,
                        local_addr_count = event.local_addrs.len(),
                        "检测到网络拓扑变化或系统唤醒，广播快路径恢复事件"
                    );
                    let _ = bg_tx.send(event);
                }
            }
        });

        Self {
            event_tx,
            probe,
            shutdown_tx,
            task: StdMutex::new(Some(handle)),
        }
    }

    /// 订阅网络变化与系统休眠唤醒通知流。
    pub fn subscribe(&self) -> broadcast::Receiver<NetworkChangeEvent> {
        self.event_tx.subscribe()
    }

    /// 手动立即触发一次全通道网络恢复事件（绕过防抖等待）。
    pub fn trigger_manual(&self) -> NetworkChangeEvent {
        let local_addrs = normalize_local_ipv4_snapshot(&(self.probe)());
        let event = NetworkChangeEvent {
            kind: NetworkChangeKind::Manual,
            detected_at_ms: current_wall_ms(),
            local_addrs,
        };
        let _ = self.event_tx.send(event.clone());
        event
    }

    /// 优雅停止后台监控任务并回收句柄（幂等安全，防止任务泄漏）。
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        if let Ok(mut guard) = self.task.lock() {
            if let Some(handle) = guard.take() {
                handle.abort();
            }
        }
    }
}

impl Drop for NetworkMonitor {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_snapshot_filters_loopback_and_dedups_by_priority() {
        let raw = vec![
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(169, 254, 10, 2),
            Ipv4Addr::new(10, 0, 0, 8),
            Ipv4Addr::new(192, 168, 1, 20),
            Ipv4Addr::new(192, 168, 1, 20),
        ];
        let normalized = normalize_local_ipv4_snapshot(&raw);
        assert_eq!(
            normalized,
            vec![Ipv4Addr::new(192, 168, 1, 20), Ipv4Addr::new(10, 0, 0, 8)]
        );

        // 仅剩回环地址时规整为空列表，准确反映离线状态。
        assert!(normalize_local_ipv4_snapshot(&[Ipv4Addr::LOCALHOST]).is_empty());
    }

    #[test]
    fn detect_system_wake_handles_wall_jump_sleep_overrun_and_backward_clock() {
        let interval = Duration::from_secs(4);
        let threshold = Duration::from_secs(10);

        // 正常 4 秒轮询：不误报。
        assert!(!detect_system_wake(
            Duration::from_secs(4),
            1_000_000,
            1_004_000,
            interval,
            threshold,
        ));

        // 场景 A：休眠期间单调时钟冻结（mono 仅走 4s，但挂钟前进 60s -> 差值 56s > 10s）。
        assert!(detect_system_wake(
            Duration::from_secs(4),
            1_000_000,
            1_060_000,
            interval,
            threshold,
        ));

        // 场景 B：休眠期间单调时钟持续推进（单次 4s sleep 实际耗时 25s > 4s + 10s）。
        assert!(detect_system_wake(
            Duration::from_secs(25),
            1_000_000,
            1_025_000,
            interval,
            threshold,
        ));

        // 场景 C：挂钟向后校时回拨，不误报也不发生无符号下溢。
        assert!(!detect_system_wake(
            Duration::from_secs(4),
            2_000_000,
            1_950_000,
            interval,
            threshold,
        ));

        // 场景 D：轻微 NTP 正向校时（+5s <= 10s 阈值），不误报。
        assert!(!detect_system_wake(
            Duration::from_secs(4),
            1_000_000,
            1_009_000,
            interval,
            threshold,
        ));
    }

    #[test]
    fn detector_debounces_burst_interface_changes_and_preserves_system_wake_priority() {
        let config = NetworkMonitorConfig {
            poll_interval: Duration::from_secs(4),
            debounce_window: Duration::from_millis(1_500),
            wake_jump_threshold: Duration::from_secs(10),
        };
        let mut detector = NetworkChangeDetector::new(config);
        let t0 = Instant::now();
        let wall0 = 1_700_000_000_000u64;

        // t=0：初始化基线，不触发事件。
        assert!(detector
            .evaluate_sample(t0, wall0, Duration::ZERO, &[Ipv4Addr::new(192, 168, 1, 10)])
            .is_none());

        // t=4s：网卡未变化，不触发。
        assert!(detector
            .evaluate_sample(
                t0 + Duration::from_secs(4),
                wall0 + 4_000,
                Duration::from_secs(4),
                &[Ipv4Addr::new(192, 168, 1, 10)],
            )
            .is_none());

        // t=8s：Wi-Fi 切换，进入防抖窗口（不立即发射）。
        assert!(detector
            .evaluate_sample(
                t0 + Duration::from_secs(8),
                wall0 + 8_000,
                Duration::from_secs(4),
                &[Ipv4Addr::new(10, 0, 0, 2)],
            )
            .is_none());
        assert!(detector.has_pending_event());
        assert_eq!(
            detector.next_sleep_duration(t0 + Duration::from_secs(8)),
            Duration::from_millis(1_500)
        );

        // t=8.6s：防抖窗口内第二张网卡上线，继续合并并刷新截止时间至 10.1s。
        assert!(detector
            .evaluate_sample(
                t0 + Duration::from_millis(8_600),
                wall0 + 8_600,
                Duration::from_millis(600),
                &[Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(192, 168, 2, 5)],
            )
            .is_none());

        // t=10.1s：防抖静默期到期，发射合并后的单次事件，携带最新排序去重 IPv4 快照。
        let ev = detector
            .evaluate_sample(
                t0 + Duration::from_millis(10_100),
                wall0 + 10_100,
                Duration::from_millis(1_500),
                &[Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(192, 168, 2, 5)],
            )
            .expect("防抖到期应发射合并后的单次事件");
        assert_eq!(ev.kind, NetworkChangeKind::InterfacesChanged);
        assert_eq!(ev.detected_at_ms, wall0 + 10_100);
        assert_eq!(
            ev.local_addrs,
            vec![Ipv4Addr::new(192, 168, 2, 5), Ipv4Addr::new(10, 0, 0, 2)]
        );
        assert!(!detector.has_pending_event());

        // 随后模拟系统休眠 30 秒唤醒（挂钟前进 30s，单调仅走 4s），且唤醒后紧跟一次 DHCP 地址更新。
        assert!(detector
            .evaluate_sample(
                t0 + Duration::from_millis(14_100),
                wall0 + 40_100,
                Duration::from_secs(4),
                &[Ipv4Addr::new(10, 0, 0, 2)],
            )
            .is_none());
        assert!(detector
            .evaluate_sample(
                t0 + Duration::from_millis(14_800),
                wall0 + 40_800,
                Duration::from_millis(700),
                &[Ipv4Addr::new(192, 168, 88, 9)],
            )
            .is_none());
        let wake_ev = detector
            .evaluate_sample(
                t0 + Duration::from_millis(16_300),
                wall0 + 42_300,
                Duration::from_millis(1_500),
                &[Ipv4Addr::new(192, 168, 88, 9)],
            )
            .expect("休眠唤醒合并防抖后应发射 SystemWake");
        assert_eq!(wake_ev.kind, NetworkChangeKind::SystemWake);
        assert_eq!(wake_ev.local_addrs, vec![Ipv4Addr::new(192, 168, 88, 9)]);
    }
}
