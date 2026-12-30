//! ZClip v2 跨平台移动端共享内核门面与轻量 C ABI。
//!
//! 模块划分：
//! - [`mobile_core`]：移动端主应用核心门面 [`MobileCore`]（单机即用、文本/链接/PNG/流式分块文件收发、
//!   加密历史分页查询、收藏/删除/清理/裁剪、成员审批与退组、跨网/局域网双签配对、按需单次同步及
//!   移动端永久禁止自动覆写系统剪贴板的安全护栏）；
//! - [`share_ext`]：面向 iOS Share Extension 与 Android Share Intent 的极低内存单次入队入口
//!   [`ShareExtensionBridge`]，短事务写入共享容器后立即释放全部句柄与密钥内存；
//! - [`c_api`]：带空指针防护与 `catch_unwind` 的安全 C ABI 导出层，供 Swift / Kotlin / C 桥接调用。

pub mod c_api;
pub mod mobile_core;
pub mod share_ext;

use thiserror::Error;
use zclip_core::CoreError;
use zclip_crypto::CryptoError;
use zclip_net::NetError;
use zclip_storage::StoreError;

pub use mobile_core::{
    MobileActiveMemberView, MobileCore, MobileDeviceSummary, MobileHistoryDetail,
    MobileMaterializeFileReport, MobileMembersReport, MobileMembershipActionReport,
    MobilePairInviteCompleted, MobilePairJoinReport, MobilePlatform, MobilePruneReport,
    MobileQuarantinedMemberView, MobileQuickPullResult, MobileQuickPushReport, MobileRelayConfig,
    MobileRelayInviteInfo, MobileSendFileReport, MobileSyncReport, IDENTITY_KEY_FILE,
    MOBILE_RELAY_CONFIG_FILE, STORE_DB_FILE,
};
pub use share_ext::{ShareEnqueueReceipt, ShareExtensionBridge};

/// 移动端共享内核门面与 FFI 层统一错误类型（所有错误信息严禁包含剪贴板明文、私钥或中转密码）。
#[derive(Debug, Error)]
pub enum FfiError {
    /// 入参为空、格式非法或超出合理约束。
    #[error("参数非法: {0}")]
    InvalidArgument(String),

    /// 本地文件读写错误。
    #[error("本地文件操作失败: {0}")]
    Io(String),

    /// 本地密钥文件加载或持久化失败。
    #[error("设备身份密钥操作失败: {0}")]
    Crypto(#[from] CryptoError),

    /// 本地加密 SQLite 存储或密文文件仓访问失败。
    #[error("本地加密存储失败: {0}")]
    Storage(#[from] StoreError),

    /// 同步核心引擎执行失败。
    #[error("同步引擎错误: {0}")]
    Core(#[from] CoreError),

    /// 网络传输、局域网/跨网配对或远程中转执行失败。
    #[error("网络同步错误: {0}")]
    Net(#[from] NetError),

    /// JSON 编解码失败。
    #[error("JSON 编解码失败: {0}")]
    Json(#[from] serde_json::Error),

    /// 内部并发锁异常。
    #[error("内部状态锁不可用: {0}")]
    LockPoisoned(String),

    /// 触发移动端安全不变量阻断（例如意外尝试自动覆写移动端剪贴板）。
    #[error("安全不变量阻断: {0}")]
    SecurityInvariantViolation(String),
}

/// 移动端共享内核门面统一结果类型。
pub type FfiResult<T> = Result<T, FfiError>;
