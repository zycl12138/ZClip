//! ZClip v2 跨平台共享同步核心引擎。
//!
//! 职责边界：
//! - [`clock`]：可控时钟契约（生产 [`SystemClock`] 与测试 [`FakeClock`]）；
//! - [`transport`]：跨通道统一传输抽象与纯内存多设备模拟总线 [`MemoryTransport`]；
//! - [`copy_queue`]：有界 FIFO 串行复制队列 [`SerialCopyQueue`]（仅存轻量元数据、按需解密）；
//! - [`engine`]：同步总控引擎 [`SyncEngine`]（单机即用、操作代次去重、回环抑制、端到端加密投递、
//!   可验证回执核验、桌面实时自动写入决策与平等设备组撤销联动）。

pub mod clock;
pub mod copy_queue;
pub mod engine;
pub mod transport;

pub use clock::{Clock, FakeClock, SystemClock};
pub use copy_queue::{
    CopyFailure, CopyOutcome, CopyQueueError, CopyRequest, CopyTicket, CopyWriterFn,
    SerialCopyQueue, DEFAULT_COPY_QUEUE_CAPACITY,
};
pub use engine::{
    CaptureOutcome, CoreError, CoreResult, FlushReport, InboundDecision, JoinGroupOutcome,
    LocalCaptureInput, MembershipMergeOutcome, SyncEngine, OUTBOX_BACKOFF_BASE_MS,
    OUTBOX_BACKOFF_MAX_MS, OUTBOX_STAGED_RETRY_INTERVAL_MS, SELF_WRITE_SUPPRESS_WINDOW_MS,
};
pub use transport::{
    CancelHandler, DeliveryRoute, EnvelopeHandler, EnvelopeMutator, MembershipHandler,
    MemoryPeerEndpoint, MemoryTransport, PeerDispatchError, ReceiptMutator, SendOutcome,
    TargetRoutePolicy, Transport,
};
