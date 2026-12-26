//! 低功耗自适应退避剪贴板监听模块。
//!
//! 特性：
//! - 轮询快路径与防回环：优先查询 `backend.fast_change_count()`，未变化直接跳过；
//!   变化后先检查 `backend.is_self_write_sequence(seq)`，命中自写序号直接推进基线并跳过采集（零读取、零 PNG 编码、零文件重打包）；
//! - 所有同步剪贴板读取、文件 `stat` 与 PNG 编码均通过 `tokio::task::spawn_blocking` 执行，绝不阻塞 Tokio 异步工作线程；
//! - 基于 `tokio::time::interval` 实现活跃 `250ms` / 连续空闲逐步退避至 `1500ms` 的极低功耗轮询；
//! - 支持原子暂停标志与即时唤醒恢复通知（`Arc<Notify>`）：暂停期间零读取；调用 `resume()` 立即唤醒刷新基线，
//!   且仅在基线刷新成功后才清除 `was_paused`，杜绝恢复后新复制被吞或刷新失败漏放暂停期隐私；
//! - 支持排除应用黑名单热更新与隐藏项静默抑制，严禁输出任何剪贴板明文或敏感路径日志；
//! - 提供优雅停止句柄，停止时立即唤醒并回收后台协程，确保零任务与内存泄漏。

use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio::sync::{mpsc, watch, Notify};
use tokio::task::JoinHandle;
use tokio::time::{Instant, MissedTickBehavior};
use tracing::{debug, warn};
use zclip_protocol::delivery::ClipboardPayload;

use crate::backend::{ClipboardBackend, ClipboardError, ClipboardResult};
use crate::normalize::{classify_and_normalize, default_excluded_apps, is_app_excluded};

/// 默认活跃轮询间隔（250 毫秒）。
pub const DEFAULT_ACTIVE_INTERVAL_MS: u64 = 250;

/// 默认最大空闲退避轮询间隔（1500 毫秒）。
pub const DEFAULT_MAX_IDLE_INTERVAL_MS: u64 = 1_500;

/// 默认每次空闲退避递增步长（250 毫秒）。
pub const DEFAULT_IDLE_STEP_MS: u64 = 250;

/// 连续多少次无变化后开始逐步拉长轮询间隔。
pub const DEFAULT_IDLE_TICKS_BEFORE_BACKOFF: u32 = 4;

/// 默认事件通道有界容量（防止消费端慢时无限堆积内存）。
pub const DEFAULT_EVENT_CHANNEL_CAPACITY: usize = 64;

/// 剪贴板监听器配置参数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatcherConfig {
    /// 检测到变化时的活跃轮询间隔（毫秒）。
    pub active_interval_ms: u64,
    /// 连续空闲时的最大退避间隔（毫秒）。
    pub max_idle_interval_ms: u64,
    /// 每次退避递增步长（毫秒）。
    pub idle_step_ms: u64,
    /// 连续空闲达到该次数后开始逐步退避。
    pub idle_ticks_before_backoff: u32,
    /// 有界事件通道容量。
    pub channel_capacity: usize,
    /// 启动时是否先采集一次当前剪贴板（标记为 `is_startup = true`）。
    pub emit_startup_snapshot: bool,
    /// 需要静默排除同步的来源应用关键字黑名单（规范化词边界与段匹配）。
    pub excluded_apps: Vec<String>,
}

impl Default for WatcherConfig {
    fn default() -> Self {
        Self {
            active_interval_ms: DEFAULT_ACTIVE_INTERVAL_MS,
            max_idle_interval_ms: DEFAULT_MAX_IDLE_INTERVAL_MS,
            idle_step_ms: DEFAULT_IDLE_STEP_MS,
            idle_ticks_before_backoff: DEFAULT_IDLE_TICKS_BEFORE_BACKOFF,
            channel_capacity: DEFAULT_EVENT_CHANNEL_CAPACITY,
            emit_startup_snapshot: true,
            excluded_apps: default_excluded_apps(),
        }
    }
}

impl WatcherConfig {
    /// 计算当前连续空闲计数对应的下一次轮询间隔。
    pub(crate) fn interval_for_idle_ticks(&self, idle_ticks: u32) -> Duration {
        let active = self.active_interval_ms.max(10);
        let max_idle = self.max_idle_interval_ms.max(active);
        let step = self.idle_step_ms.max(1);

        if idle_ticks < self.idle_ticks_before_backoff {
            return Duration::from_millis(active);
        }
        let extra_steps = u64::from(idle_ticks - self.idle_ticks_before_backoff + 1);
        let next_ms = active
            .saturating_add(extra_steps.saturating_mul(step))
            .min(max_idle);
        Duration::from_millis(next_ms)
    }
}

/// 剪贴板监听器发出的单次标准化变更事件（可直接映射为 `zclip_core::LocalCaptureInput` 或文件流式入仓）。
///
/// `Debug` 输出严格脱敏，仅打印类型与数量，绝不泄露正文、像素或文件路径。
#[derive(Clone, PartialEq, Eq)]
pub struct ClipboardWatchEvent {
    /// 当前操作系统启动代次标识。
    pub boot_id: String,
    /// 本次读取到的剪贴板变化编号。
    pub change_count: u64,
    /// 标准化后的剪贴板载荷（隐藏项、黑名单拦截、空内容或文件待流式入仓时为 `None`）。
    pub payload: Option<ClipboardPayload>,
    /// 采集到的本地文件路径列表（非空时交由桌面运行时做流式加密入仓）。
    pub file_paths: Vec<PathBuf>,
    /// 是否为启动时首次采集（为 `true` 时载荷 `realtime_eligible` 恒为 `false`）。
    pub is_startup: bool,
    /// 是否被判定为隐藏项、排除应用黑名单拦截、空内容或不支持类型。
    pub is_hidden_or_unsupported: bool,
}

impl fmt::Debug for ClipboardWatchEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClipboardWatchEvent")
            .field("boot_id", &self.boot_id)
            .field("change_count", &self.change_count)
            .field("payload_kind", &self.payload.as_ref().map(|p| p.kind))
            .field("file_count", &self.file_paths.len())
            .field("is_startup", &self.is_startup)
            .field("is_hidden_or_unsupported", &self.is_hidden_or_unsupported)
            .finish()
    }
}

/// [`ClipboardWatchEvent`] 的兼容类型别名。
pub type WatcherEvent = ClipboardWatchEvent;

/// 剪贴板后台监听器控制句柄（支持原子暂停、即时唤醒恢复、黑名单热更新与零泄漏优雅停止）。
pub struct ClipboardWatcher {
    paused: Arc<AtomicBool>,
    resume_notify: Arc<Notify>,
    excluded_apps: Arc<RwLock<Vec<String>>>,
    shutdown_tx: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

impl ClipboardWatcher {
    /// 启动后台剪贴板监听任务，返回控制句柄与有界事件接收端。
    pub fn start<B: ClipboardBackend + 'static>(
        backend: Arc<B>,
        config: WatcherConfig,
    ) -> (Self, mpsc::Receiver<ClipboardWatchEvent>) {
        Self::start_with_pause_flag(backend, config, Arc::new(AtomicBool::new(false)))
    }

    /// 使用外部共享的原子暂停标志启动后台剪贴板监听任务。
    pub fn start_with_pause_flag<B: ClipboardBackend + 'static>(
        backend: Arc<B>,
        config: WatcherConfig,
        paused: Arc<AtomicBool>,
    ) -> (Self, mpsc::Receiver<ClipboardWatchEvent>) {
        let capacity = config.channel_capacity.max(1);
        let (event_tx, event_rx) = mpsc::channel(capacity);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let paused_worker = Arc::clone(&paused);
        let resume_notify = Arc::new(Notify::new());
        let resume_notify_worker = Arc::clone(&resume_notify);
        let excluded_apps = Arc::new(RwLock::new(config.excluded_apps.clone()));
        let excluded_worker = Arc::clone(&excluded_apps);

        let task = tokio::spawn(run_watcher_loop(
            backend,
            config,
            paused_worker,
            resume_notify_worker,
            excluded_worker,
            event_tx,
            shutdown_rx,
        ));

        (
            Self {
                paused,
                resume_notify,
                excluded_apps,
                shutdown_tx,
                task: Some(task),
            },
            event_rx,
        )
    }

    /// 获取与监听器共享的原子暂停标志引用。
    pub fn pause_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.paused)
    }

    /// 查询监听器当前是否处于暂停状态。
    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Acquire)
    }

    /// 暂停剪贴板监听（暂停期间完全不调用后端读接口）。
    pub fn pause(&self) {
        self.paused.store(true, Ordering::Release);
    }

    /// 恢复剪贴板监听并立即唤醒后台循环刷新基线（不补采暂停期间复制的内容，也不吞掉恢复后的新复制）。
    pub fn resume(&self) {
        self.paused.store(false, Ordering::Release);
        self.resume_notify.notify_one();
    }

    /// 热更新排除同步的应用关键字黑名单（立即生效，无需重启监听器）。
    pub fn update_excluded_apps(&self, apps: Vec<String>) {
        let mut guard = self
            .excluded_apps
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = apps;
    }

    /// 获取当前生效的排除应用黑名单副本。
    pub fn excluded_apps(&self) -> Vec<String> {
        self.excluded_apps
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// 优雅停止监听器并等待后台任务完全退出，确保零协程泄漏。
    pub async fn stop(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.task.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for ClipboardWatcher {
    fn drop(&mut self) {
        // 即使调用方忘记显式调用 `stop().await`，也能通过关闭信号立即终止后台循环。
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
    }
}

/// 原生序号快路径与自写防回环探测结果。
enum FastCheckResult {
    /// 原生序号未变化，可直接跳过本次快照读取。
    Unchanged,
    /// 原生序号命中本进程自写记录，应直接推进基线并跳过采集。
    SelfWrite(u64),
    /// 序号发生变化或后端不支持快路径，需要进入 `poll_once` 读取快照。
    NeedRead,
}

/// 单次 `poll_once` 执行结果（驱动主循环状态推进与退避策略）。
enum PollOutcome {
    /// 成功读取并推进了新的剪贴板序号。
    Advanced(u64),
    /// 读取到自写序号，推进基线但不发出事件。
    SkippedSelfWrite(u64),
    /// 剪贴板序号未变化。
    Unchanged,
    /// 剪贴板短暂被占用或读取期间发生 TOCTOU 变化，保持活跃间隔尽快重试。
    RetrySoon,
    /// 事件接收端已关闭，监听器应立即退出。
    ChannelClosed,
    /// 发生一般读取失败错误，保留原基线待后续重试。
    ReadError,
}

/// `spawn_blocking` 内部单次快照读取与归一化结果。
enum BlockingPollResult {
    /// 读取到新序号并产出待发送的事件（若 `should_emit = false` 则为 `None`）。
    Ready {
        change_count: u64,
        event: Option<ClipboardWatchEvent>,
    },
    /// 命中自写序号，直接跳过采集。
    SkippedSelfWrite(u64),
    /// 快照序号与上一次一致，无新变化。
    Unchanged,
    /// 剪贴板被占用或发生并发变更，需下个周期重试。
    Occupied,
    /// 读取失败。
    Error(ClipboardError),
}

/// 在阻塞线程池中执行原生序号快路径与自写序号判重，避免互斥锁或系统 IPC 阻塞 Tokio 工作线程。
async fn check_fast_change_or_self_write<B: ClipboardBackend + 'static>(
    backend: Arc<B>,
    prev_count: Option<u64>,
) -> FastCheckResult {
    match tokio::task::spawn_blocking(move || {
        let Some(fast_seq) = backend.fast_change_count() else {
            return FastCheckResult::NeedRead;
        };
        if prev_count == Some(fast_seq) {
            return FastCheckResult::Unchanged;
        }
        if backend.is_self_write_sequence(fast_seq) {
            return FastCheckResult::SelfWrite(fast_seq);
        }
        FastCheckResult::NeedRead
    })
    .await
    {
        Ok(res) => res,
        Err(err) => {
            warn!(error = %err, "快路径序号探测阻塞任务异常中断");
            FastCheckResult::NeedRead
        }
    }
}

/// 在阻塞线程池中刷新暂停恢复后的剪贴板基线序号（优先使用原生快路径零内容读取，否则回退读取快照）。
async fn refresh_baseline_after_resume<B: ClipboardBackend + 'static>(
    backend: Arc<B>,
) -> ClipboardResult<u64> {
    tokio::task::spawn_blocking(move || {
        if let Some(seq) = backend.fast_change_count() {
            Ok(seq)
        } else {
            backend.read_snapshot().map(|snap| snap.change_count)
        }
    })
    .await
    .map_err(|e| ClipboardError::ReadFailed(format!("刷新恢复基线任务异常: {e}")))?
}

/// 监听器主循环：执行启动采集、原子暂停短路、即时恢复基线刷新、原生序号快路径退避与优雅退出。
async fn run_watcher_loop<B: ClipboardBackend + 'static>(
    backend: Arc<B>,
    config: WatcherConfig,
    paused: Arc<AtomicBool>,
    resume_notify: Arc<Notify>,
    excluded_apps: Arc<RwLock<Vec<String>>>,
    event_tx: mpsc::Sender<ClipboardWatchEvent>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut last_change_count: Option<u64> = None;
    let mut idle_ticks: u32 = 0;
    let mut was_paused = paused.load(Ordering::Acquire);

    // 启动瞬间若未暂停且未收到停止信号，先检查自写快路径并按需执行首次采集（强制 realtime_eligible=false）。
    if !was_paused && !*shutdown_rx.borrow() {
        match check_fast_change_or_self_write(Arc::clone(&backend), None).await {
            FastCheckResult::SelfWrite(seq) => {
                last_change_count = Some(seq);
                debug!(change_count = seq, "启动基线命中自写序号，跳过首次采集");
            }
            FastCheckResult::Unchanged | FastCheckResult::NeedRead => {
                match poll_once(
                    Arc::clone(&backend),
                    Arc::clone(&excluded_apps),
                    &event_tx,
                    None,
                    config.emit_startup_snapshot,
                    true,
                )
                .await
                {
                    PollOutcome::Advanced(seq) | PollOutcome::SkippedSelfWrite(seq) => {
                        last_change_count = Some(seq);
                    }
                    PollOutcome::ChannelClosed => {
                        debug!("启动阶段事件接收端已关闭，剪贴板监听任务退出");
                        return;
                    }
                    PollOutcome::Unchanged | PollOutcome::RetrySoon | PollOutcome::ReadError => {}
                }
            }
        }
    }

    let mut current_period = config.interval_for_idle_ticks(idle_ticks);
    let mut ticker = create_interval(current_period);

    loop {
        tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    debug!("收到停止信号，剪贴板监听任务优雅退出");
                    break;
                }
            }
            _ = resume_notify.notified() => {
                if *shutdown_rx.borrow() {
                    break;
                }
                if paused.load(Ordering::Acquire) {
                    was_paused = true;
                    continue;
                }

                // 调用 `resume()` 后立即唤醒刷新基线，杜绝 1.5s 退避窗口内的新复制被误当成暂停期基线吞掉。
                match refresh_baseline_after_resume(Arc::clone(&backend)).await {
                    Ok(seq) => {
                        last_change_count = Some(seq);
                        was_paused = false;
                        debug!(change_count = seq, "暂停恢复通知已立即刷新剪贴板基线");
                    }
                    Err(err) => {
                        // 基线刷新失败时严禁将 was_paused 置为 false，防止下周期漏放暂停期隐私内容。
                        was_paused = true;
                        warn!(error = %err, "暂停恢复通知刷新基线失败，保持待恢复状态并在下周期重试");
                    }
                }
                idle_ticks = 0;
                maybe_update_interval(&config, idle_ticks, &mut current_period, &mut ticker);
            }
            _ = ticker.tick() => {
                if *shutdown_rx.borrow() {
                    break;
                }

                // 暂停期间严格短路：绝不调用 backend.read_snapshot() 或 fast_change_count()。
                if paused.load(Ordering::Acquire) {
                    was_paused = true;
                    idle_ticks = idle_ticks.saturating_add(1);
                    maybe_update_interval(&config, idle_ticks, &mut current_period, &mut ticker);
                    continue;
                }

                // 从暂停态恢复（或上次基线刷新失败后的重试）：仅在刷新成功后才清除 `was_paused`。
                if was_paused {
                    match refresh_baseline_after_resume(Arc::clone(&backend)).await {
                        Ok(seq) => {
                            last_change_count = Some(seq);
                            was_paused = false;
                            debug!(change_count = seq, "暂停恢复，已成功刷新剪贴板基线");
                        }
                        Err(err) => {
                            warn!(error = %err, "暂停恢复刷新基线失败，保持待恢复状态并在下个周期重试");
                        }
                    }
                    idle_ticks = 0;
                    maybe_update_interval(&config, idle_ticks, &mut current_period, &mut ticker);
                    continue;
                }

                // 轮询快路径与自写序号防回环检查：未变化或命中自写序号直接跳过完整读取与编码。
                let prev_count = last_change_count;
                match check_fast_change_or_self_write(Arc::clone(&backend), prev_count).await {
                    FastCheckResult::Unchanged => {
                        idle_ticks = idle_ticks.saturating_add(1);
                        maybe_update_interval(&config, idle_ticks, &mut current_period, &mut ticker);
                        continue;
                    }
                    FastCheckResult::SelfWrite(seq) => {
                        last_change_count = Some(seq);
                        debug!(change_count = seq, "快路径命中自写序号，已推进基线并跳过采集");
                        idle_ticks = idle_ticks.saturating_add(1);
                        maybe_update_interval(&config, idle_ticks, &mut current_period, &mut ticker);
                        continue;
                    }
                    FastCheckResult::NeedRead => {}
                }

                let is_initial = prev_count.is_none();
                match poll_once(
                    Arc::clone(&backend),
                    Arc::clone(&excluded_apps),
                    &event_tx,
                    prev_count,
                    !is_initial || config.emit_startup_snapshot,
                    is_initial,
                )
                .await
                {
                    PollOutcome::Advanced(new_count) => {
                        last_change_count = Some(new_count);
                        idle_ticks = 0;
                    }
                    PollOutcome::SkippedSelfWrite(new_count) => {
                        last_change_count = Some(new_count);
                        idle_ticks = idle_ticks.saturating_add(1);
                    }
                    PollOutcome::Unchanged => {
                        idle_ticks = idle_ticks.saturating_add(1);
                    }
                    PollOutcome::RetrySoon => {
                        // 剪贴板暂时被占用或读取发生 TOCTOU：不推进基线，保持活跃周期尽快重试。
                        idle_ticks = 0;
                    }
                    PollOutcome::ChannelClosed => {
                        debug!("事件接收端已关闭，剪贴板监听任务退出");
                        break;
                    }
                    PollOutcome::ReadError => {
                        if event_tx.is_closed() {
                            debug!("事件接收端已关闭，剪贴板监听任务退出");
                            break;
                        }
                        idle_ticks = idle_ticks.saturating_add(1);
                    }
                }

                maybe_update_interval(&config, idle_ticks, &mut current_period, &mut ticker);
            }
        }
    }
}

/// 通过 `tokio::task::spawn_blocking` 执行单次同步剪贴板读取、文件 `stat`、敏感过滤与 PNG 编码，
/// 仅当变化编号改变且非自写序号时向异步通道推送事件。
async fn poll_once<B: ClipboardBackend + 'static>(
    backend: Arc<B>,
    excluded_apps: Arc<RwLock<Vec<String>>>,
    event_tx: &mpsc::Sender<ClipboardWatchEvent>,
    last_change_count: Option<u64>,
    should_emit: bool,
    is_startup: bool,
) -> PollOutcome {
    let blocking_result = tokio::task::spawn_blocking(move || {
        let snapshot = match backend.read_snapshot() {
            Ok(snap) => snap,
            Err(ClipboardError::Occupied) => return BlockingPollResult::Occupied,
            Err(err) => return BlockingPollResult::Error(err),
        };

        let change_count = snapshot.change_count;
        if last_change_count == Some(change_count) {
            return BlockingPollResult::Unchanged;
        }

        // 无快路径平台或并发写回场景下的兜底自写防回环校验。
        if backend.is_self_write_sequence(change_count) {
            return BlockingPollResult::SkippedSelfWrite(change_count);
        }

        if !should_emit {
            return BlockingPollResult::Ready {
                change_count,
                event: None,
            };
        }

        let excluded_hit = {
            let list = excluded_apps
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            is_app_excluded(snapshot.source_app.as_deref(), &list)
        };

        // 1. 隐藏敏感项或命中排除应用黑名单：静默抑制，严禁输出明文日志与文件路径。
        if snapshot.is_concealed || excluded_hit {
            debug!(
                change_count,
                is_concealed = snapshot.is_concealed,
                excluded_hit,
                "剪贴板快照命中隐藏标记或排除应用黑名单，已静默抑制"
            );
            return BlockingPollResult::Ready {
                change_count,
                event: Some(ClipboardWatchEvent {
                    boot_id: backend.boot_id(),
                    change_count,
                    payload: None,
                    file_paths: Vec::new(),
                    is_startup,
                    is_hidden_or_unsupported: true,
                }),
            };
        }

        // 2. 若复制了本地文件列表（未隐藏且未命中黑名单），直接携带 `file_paths` 上报给桌面运行时。
        let event = if !snapshot.file_paths.is_empty() {
            ClipboardWatchEvent {
                boot_id: backend.boot_id(),
                change_count,
                payload: None,
                file_paths: snapshot.file_paths,
                is_startup,
                is_hidden_or_unsupported: false,
            }
        } else {
            // 3. 无文件列表时在阻塞线程内完成图片 PNG 编码 / 链接 / 文本归一化。
            let payload = classify_and_normalize(snapshot, is_startup);
            let is_hidden_or_unsupported = payload.is_none();
            ClipboardWatchEvent {
                boot_id: backend.boot_id(),
                change_count,
                payload,
                file_paths: Vec::new(),
                is_startup,
                is_hidden_or_unsupported,
            }
        };

        BlockingPollResult::Ready {
            change_count,
            event: Some(event),
        }
    })
    .await;

    match blocking_result {
        Ok(BlockingPollResult::Ready {
            change_count,
            event: Some(event),
        }) => {
            if event_tx.send(event).await.is_err() {
                PollOutcome::ChannelClosed
            } else {
                PollOutcome::Advanced(change_count)
            }
        }
        Ok(BlockingPollResult::Ready {
            change_count,
            event: None,
        }) => PollOutcome::Advanced(change_count),
        Ok(BlockingPollResult::SkippedSelfWrite(change_count)) => {
            debug!(change_count, "快照读取路径命中自写序号，跳过采集并推进基线");
            PollOutcome::SkippedSelfWrite(change_count)
        }
        Ok(BlockingPollResult::Unchanged) => PollOutcome::Unchanged,
        Ok(BlockingPollResult::Occupied) => {
            debug!("剪贴板正被占用或读取期间并发变化，保持活跃周期重试");
            PollOutcome::RetrySoon
        }
        Ok(BlockingPollResult::Error(err)) => {
            warn!(error = %err, "读取剪贴板快照失败");
            PollOutcome::ReadError
        }
        Err(join_err) => {
            warn!(error = %join_err, "剪贴板阻塞读取任务执行异常");
            PollOutcome::ReadError
        }
    }
}

/// 创建一个跳过立即首拍的 `tokio::time::Interval`（避免修改退避间隔时立刻重复触发）。
fn create_interval(period: Duration) -> tokio::time::Interval {
    let mut interval = tokio::time::interval_at(Instant::now() + period, period);
    interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
    interval
}

/// 当退避间隔发生变化时平滑重建 `tokio::time::Interval`。
fn maybe_update_interval(
    config: &WatcherConfig,
    idle_ticks: u32,
    current_period: &mut Duration,
    ticker: &mut tokio::time::Interval,
) {
    let desired = config.interval_for_idle_ticks(idle_ticks);
    if desired != *current_period {
        *current_period = desired;
        *ticker = create_interval(desired);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adaptive_backoff_progresses_from_250ms_to_1500ms() {
        let cfg = WatcherConfig::default();
        // 活跃期保持 250ms，连续空闲达阈值后逐步退避并封顶 1500ms。
        assert_eq!(cfg.interval_for_idle_ticks(0), Duration::from_millis(250));
        assert_eq!(cfg.interval_for_idle_ticks(3), Duration::from_millis(250));
        assert_eq!(cfg.interval_for_idle_ticks(4), Duration::from_millis(500));
        assert_eq!(cfg.interval_for_idle_ticks(5), Duration::from_millis(750));
        assert_eq!(cfg.interval_for_idle_ticks(8), Duration::from_millis(1500));
        assert_eq!(cfg.interval_for_idle_ticks(99), Duration::from_millis(1500));
    }
}
