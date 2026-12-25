//! ZClip v2 协议核心（实用精简版 `zclip/v2`）。
//!
//! 本 crate 保持纯内存、零 IO，由全端客户端与服务端直接复用，确保线格式和签名规则编译期对齐。
//! 包含：
//! - 强类型定长标识与安全资源预算常量；
//! - 无账号平等设备组不可变签名记录与确定性合并状态机；
//! - 剪贴板载荷、端到端投递描述符、目标签名保存回执与精确取消指令；
//! - 客户端与服务端共用的精简传输消息信封。

pub mod delivery;
pub mod membership;
pub mod relay;
pub mod types;
pub mod wire;

use thiserror::Error;
use zclip_crypto::CryptoError;

/// 协议校验与状态机错误集合。
#[derive(Debug, Error)]
pub enum ProtocolError {
    /// 密码学签名、编解码或加解密校验失败。
    #[error("安全校验失败: {0}")]
    Crypto(#[from] CryptoError),

    /// 协议版本不兼容或拒绝旧协议静默降级。
    #[error("不兼容的协议版本: {0}")]
    VersionIncompatible(String),

    /// 字段取值、长度或数量超出安全预算。
    #[error("协议字段或配额超限: {0}")]
    BudgetExceeded(String),

    /// 检测到跨组、跨入组身份或跨事件的错绑。
    #[error("身份或上下文绑定不匹配: {0}")]
    BindingMismatch(String),

    /// 同一操作 ID 对应不同内容，疑似篡改或重放冲突。
    #[error("操作标识内容冲突: {0}")]
    ConflictingOperation(String),

    /// 操作人未取得有效授权（含已被移除的入组身份）。
    #[error("成员未授权或已撤销: {0}")]
    Unauthorized(String),

    /// 事件或指令已超过有效期。
    #[error("消息已过期: {0}")]
    Expired(String),

    /// 缺少创世记录或基础成员上下文。
    #[error("缺少有效创世记录")]
    MissingGenesis,
}

/// 协议层统一结果类型。
pub type ProtocolResult<T> = Result<T, ProtocolError>;
