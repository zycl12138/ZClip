//! ZClip v2 存储抽象与实现层。
//!
//! 职责边界：
//! - `traits`：定义 `Store` 统一持久化契约、游标分页参数与业务记录结构；
//! - `memory`：零磁盘、纯内存的 `MemoryStore`，供核心引擎与多设备同步单元测试使用；
//! - `sqlite`：基于 `rusqlite` 的应用层加密 SQLite 实现（落盘零明文、短事务、密文流式搜索分页、
//!   安全成员记录与剪贴板历史完全隔离）。

pub mod file_vault;
pub mod memory;
pub mod sqlite;
pub mod traits;

#[doc(hidden)]
pub use serde as __serde;

pub use file_vault::{EncryptedFileVault, SealedFilesOutcome, DEFAULT_GC_GRACE_SECS};
pub use memory::MemoryStore;
pub use sqlite::SqliteStore;
pub use traits::{
    compute_payload_content_hash, normalize_history_note, ClipboardCheckpoint, DeviceRuntimeMeta,
    EventBlobRecord, HistoryCursor, HistoryEntry, HistoryPage, HistoryQuery, HistorySummary,
    OutboxStatus, OutboxTask, ReplayEntry, Store, StoreError, StoreResult, MAX_HISTORY_NOTE_CHARS,
};
