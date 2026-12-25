//! 有界串行复制队列模块。
//!
//! 设计红线：
//! - 队列槽位内只保存轻量 [`CopyRequest`]（`request_id`、`event_id`、`window_generation`），
//!   严禁把剪贴板正文或大图片明文常驻队列，确保内存占用极致紧凑；
//! - 按 FIFO 严格串行从 `Store::get_history_entry` 按需解密读取载荷并交给写入回调执行，写完即释放；
//! - 单次读取或系统写入失败绝不阻断后续排队请求，且如实返回失败原因，严禁伪报成功；
//! - [`SerialCopyQueue::shutdown`] 立即拒绝新入队并等待所有已接纳请求完整执行后干净退出，零后台任务泄漏。

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use thiserror::Error;
use tokio::sync::{mpsc, oneshot, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use zclip_protocol::delivery::ClipboardPayload;
use zclip_protocol::types::EventId;
use zclip_storage::Store;

/// 复制队列默认最大有界容量。
pub const DEFAULT_COPY_QUEUE_CAPACITY: usize = 32;

/// 轻量复制请求元数据（严禁包含任何剪贴板正文或图片字节）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CopyRequest {
    /// 队列内单调递增的请求标识。
    pub request_id: u64,
    /// 目标历史事件标识（执行时再按需从存储解密读取）。
    pub event_id: EventId,
    /// 触发该复制请求的界面窗口代次（便于上层识别窗口重建或过期展示）。
    pub window_generation: u64,
}

/// 入队阶段的错误类别。
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CopyQueueError {
    /// 队列已达有界容量上限，拒绝接纳新请求。
    #[error("复制队列已满（容量上限 {capacity}），请稍后重试")]
    QueueFull {
        /// 当前队列最大容量。
        capacity: usize,
    },

    /// 队列已进入关闭状态，不再接受新请求。
    #[error("复制队列已关闭")]
    Closed,

    /// 等待结果通道意外中断。
    #[error("复制请求结果通道已取消")]
    ResultDropped,
}

/// 单次复制执行失败的具体原因（脱敏，绝不包含剪贴板正文）。
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CopyFailure {
    /// 目标历史记录已被删除或不存在。
    #[error("历史记录不存在或已被删除: {0}")]
    EntryNotFound(EventId),

    /// 读取并解密历史记录时存储层返回失败。
    #[error("读取历史记录失败: {0}")]
    StoreFailed(String),

    /// 平台剪贴板写入回调执行失败。
    #[error("写入系统剪贴板失败: {0}")]
    WriterFailed(String),

    /// 后台阻塞执行线程异常终止。
    #[error("复制执行任务异常中断: {0}")]
    ExecutionPanicked(String),
}

/// 单次复制请求最终执行结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyOutcome {
    /// 对应的轻量复制请求信息。
    pub request: CopyRequest,
    /// 实际执行结果（成功为 `Ok(())`，失败则如实携带 [`CopyFailure`]）。
    pub result: Result<(), CopyFailure>,
}

/// 系统剪贴板写入回调签名（由平台壳或引擎在读取载荷后同步写入系统剪贴板）。
pub type CopyWriterFn =
    Arc<dyn Fn(&CopyRequest, &ClipboardPayload) -> Result<(), String> + Send + Sync>;

/// 内部排队任务结构（只携带轻量元数据、回传通道与容量许可）。
struct QueuedCopyJob {
    request: CopyRequest,
    reply: oneshot::Sender<CopyOutcome>,
    _permit: OwnedSemaphorePermit,
}

/// 已成功入队的复制请求凭据，可用于异步等待该条请求的最终结果。
pub struct CopyTicket {
    request: CopyRequest,
    rx: oneshot::Receiver<CopyOutcome>,
}

impl CopyTicket {
    /// 返回本次请求的轻量元数据。
    pub fn request(&self) -> CopyRequest {
        self.request
    }

    /// 等待该条复制请求串行执行完成并获取真实结果。
    pub async fn wait(self) -> Result<CopyOutcome, CopyQueueError> {
        self.rx.await.map_err(|_| CopyQueueError::ResultDropped)
    }
}

/// 有界 FIFO 串行复制队列。
pub struct SerialCopyQueue {
    capacity: usize,
    next_request_id: AtomicU64,
    closed: AtomicBool,
    permits: Arc<Semaphore>,
    sender: Mutex<Option<mpsc::Sender<QueuedCopyJob>>>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl SerialCopyQueue {
    /// 使用默认最大容量（32）启动有界串行复制队列。
    pub fn with_default_capacity<S: Store + 'static>(store: Arc<S>, writer: CopyWriterFn) -> Self {
        Self::new(store, writer, DEFAULT_COPY_QUEUE_CAPACITY)
    }

    /// 使用指定最大容量启动有界串行复制队列（容量最小修正为 1）。
    pub fn new<S: Store + 'static>(store: Arc<S>, writer: CopyWriterFn, capacity: usize) -> Self {
        let capacity = capacity.max(1);
        let permits = Arc::new(Semaphore::new(capacity));
        let (tx, mut rx) = mpsc::channel::<QueuedCopyJob>(capacity);

        // 单一后台协程按 FIFO 严格串行消费；每次实际 IO / 系统剪贴板写入在阻塞线程池中执行，
        // 避免长时间阻塞 Tokio 异步调度线程，且单条载荷执行完毕即刻释放内存。
        let worker = tokio::spawn(async move {
            while let Some(job) = rx.recv().await {
                let request = job.request;
                let store_ref = Arc::clone(&store);
                let writer_ref = Arc::clone(&writer);

                let exec_result = tokio::task::spawn_blocking(move || {
                    execute_single_copy(&*store_ref, &writer_ref, &request)
                })
                .await;

                let result = match exec_result {
                    Ok(r) => r,
                    Err(join_err) => Err(CopyFailure::ExecutionPanicked(join_err.to_string())),
                };

                // 忽略调用方提前丢弃 ticket 的情况，继续处理后续 FIFO 请求。
                let _ = job.reply.send(CopyOutcome { request, result });
                drop(job._permit);
            }
        });

        Self {
            capacity,
            next_request_id: AtomicU64::new(1),
            closed: AtomicBool::new(false),
            permits,
            sender: Mutex::new(Some(tx)),
            worker: Mutex::new(Some(worker)),
        }
    }

    /// 返回队列最大有界容量。
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// 返回队列是否已关闭。
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// 将一条轻量复制请求入队；若队列已关闭或已达有界容量上限则立即拒绝。
    pub fn enqueue(
        &self,
        event_id: EventId,
        window_generation: u64,
    ) -> Result<CopyTicket, CopyQueueError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(CopyQueueError::Closed);
        }

        // 先锁定 sender 确保与 shutdown() 互斥，防止关闭瞬间并发塞入逃逸请求。
        let sender_guard = self.sender.lock().map_err(|_| CopyQueueError::Closed)?;
        let Some(tx) = sender_guard.as_ref() else {
            return Err(CopyQueueError::Closed);
        };

        // 使用有界信号量精确限制“正在执行 + 排队等待”的总槽位数，杜绝满载竞争。
        let permit =
            self.permits
                .clone()
                .try_acquire_owned()
                .map_err(|_| CopyQueueError::QueueFull {
                    capacity: self.capacity,
                })?;

        let request_id = self.next_request_id.fetch_add(1, Ordering::SeqCst);
        let request = CopyRequest {
            request_id,
            event_id,
            window_generation,
        };
        let (reply_tx, reply_rx) = oneshot::channel();
        let job = QueuedCopyJob {
            request,
            reply: reply_tx,
            _permit: permit,
        };

        tx.try_send(job).map_err(|err| match err {
            mpsc::error::TrySendError::Full(_) => CopyQueueError::QueueFull {
                capacity: self.capacity,
            },
            mpsc::error::TrySendError::Closed(_) => CopyQueueError::Closed,
        })?;

        Ok(CopyTicket {
            request,
            rx: reply_rx,
        })
    }

    /// 关闭队列入口，立即拒绝后续新请求，并等待所有已接纳请求执行完毕后干净退出。
    pub async fn shutdown(&self) {
        self.closed.store(true, Ordering::SeqCst);
        // 丢弃 Sender 以关闭入队通道，后台 worker 将消费完所有已接纳请求后自然退出。
        if let Ok(mut guard) = self.sender.lock() {
            guard.take();
        }
        let handle = self.worker.lock().ok().and_then(|mut guard| guard.take());
        if let Some(h) = handle {
            let _ = h.await;
        }
    }
}

impl Drop for SerialCopyQueue {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::SeqCst);
        if let Ok(mut guard) = self.sender.lock() {
            guard.take();
        }
    }
}

/// 按需从存储解密读取单条历史载荷并交给写入回调执行。
fn execute_single_copy<S: Store>(
    store: &S,
    writer: &CopyWriterFn,
    request: &CopyRequest,
) -> Result<(), CopyFailure> {
    let entry = store
        .get_history_entry(&request.event_id)
        .map_err(|e| CopyFailure::StoreFailed(e.to_string()))?;

    let Some(entry) = entry else {
        return Err(CopyFailure::EntryNotFound(request.event_id));
    };

    writer(request, &entry.payload).map_err(CopyFailure::WriterFailed)
}
