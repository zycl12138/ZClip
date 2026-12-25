//! `zclip-net` 统一网络与安全传输错误定义。
//!
//! 安全约束：
//! - 严格区分“安全校验阻断（[`NetError::SecurityBlocked`]）”与“可重试网络故障（[`NetError::NetworkRetryable`]）”；
//! - 任何安全校验失败映射到 [`SendOutcome::SecurityBlocked`]，严禁回退中转或降级明文；
//! - 所有错误信息均经过脱敏处理，严禁包含剪贴板明文、私钥或实例密码。

use thiserror::Error;
use zclip_core::SendOutcome;
use zclip_crypto::CryptoError;
use zclip_protocol::ProtocolError;

/// 网络传输、局域网直连、配对协商与远程中转错误集合。
#[derive(Debug, Error)]
pub enum NetError {
    /// 安全校验失败（未授权身份、签名校验失败、证书绑定不匹配、摘要篡改等），必须立即阻断。
    #[error("安全校验阻断: {0}")]
    SecurityBlocked(String),

    /// 可重试的网络或对端暂不可达故障（连接超时、断网、中转 5xx 等）。
    #[error("网络可重试故障: {0}")]
    NetworkRetryable(String),

    /// 帧长度非法或超过 34 MiB 硬上限（防范畸形包导致 OOM）。
    #[error("帧长度越界: 实际 {actual} 字节，上限 {max} 字节")]
    FrameTooLarge {
        /// 实际声明或编码的帧长度。
        actual: usize,
        /// 允许的最大帧长度。
        max: usize,
    },

    /// 线格式 CBOR 编解码失败。
    #[error("CBOR 编解码失败: {0}")]
    Codec(String),

    /// TLS 1.3 证书生成、配置或握手失败。
    #[error("TLS 1.3 通道错误: {0}")]
    Tls(String),

    /// 局域网 mDNS 广播或发现服务错误。
    #[error("mDNS 服务错误: {0}")]
    Mdns(String),

    /// 远程中转服务端返回的脱敏错误响应。
    #[error("远程中转拒绝请求（{code}，retryable={retryable}）: {message}")]
    RelayRejected {
        /// 机器可读错误码。
        code: String,
        /// 服务端标示是否可重试（安全失败恒为 `false`）。
        retryable: bool,
        /// 脱敏错误说明。
        message: String,
    },

    /// 远程中转实例认证失败（实例密码错误或挑战签名被拒绝）。
    #[error("远程中转认证失败: {0}")]
    AuthFailed(String),

    /// 配对协商流程状态或参数错误。
    #[error("配对协商失败: {0}")]
    Pairing(String),

    /// 协议层校验错误。
    #[error("协议校验错误: {0}")]
    Protocol(#[from] ProtocolError),

    /// 密码学校验或签名错误。
    #[error("密码学错误: {0}")]
    Crypto(#[from] CryptoError),

    /// 底层网络 IO 错误。
    #[error("网络 IO 错误: {0}")]
    Io(#[from] std::io::Error),
}

/// 网络层统一结果类型。
pub type NetResult<T> = Result<T, NetError>;

impl NetError {
    /// 判断该错误是否属于安全校验阻断（严禁回退中转或重试降级）。
    pub fn is_security_blocked(&self) -> bool {
        match self {
            Self::SecurityBlocked(_) | Self::Protocol(_) | Self::Crypto(_) => true,
            Self::RelayRejected { retryable, .. } => !retryable,
            _ => false,
        }
    }

    /// 将内部网络错误转换为同步核心层统一 [`SendOutcome`]。
    pub fn to_send_outcome(&self) -> SendOutcome {
        match self {
            Self::SecurityBlocked(reason) => SendOutcome::SecurityBlocked(reason.clone()),
            Self::Protocol(err) => SendOutcome::SecurityBlocked(format!("protocol_error:{err}")),
            Self::Crypto(err) => SendOutcome::SecurityBlocked(format!("crypto_error:{err}")),
            Self::RelayRejected {
                code,
                retryable: false,
                ..
            } => SendOutcome::SecurityBlocked(format!("relay_rejected:{code}")),
            Self::RelayRejected {
                code,
                retryable: true,
                ..
            } => SendOutcome::NetworkRetryable(format!("relay_retryable:{code}")),
            Self::AuthFailed(reason) => {
                SendOutcome::SecurityBlocked(format!("relay_auth:{reason}"))
            }
            Self::FrameTooLarge { .. } => {
                SendOutcome::SecurityBlocked("frame_too_large".to_string())
            }
            Self::Codec(reason) => SendOutcome::NetworkRetryable(format!("codec:{reason}")),
            Self::Tls(reason) => SendOutcome::NetworkRetryable(format!("tls:{reason}")),
            Self::NetworkRetryable(reason) => SendOutcome::NetworkRetryable(reason.clone()),
            Self::Mdns(reason) => SendOutcome::NetworkRetryable(format!("mdns:{reason}")),
            Self::Pairing(reason) => SendOutcome::SecurityBlocked(format!("pairing:{reason}")),
            Self::Io(err) => SendOutcome::NetworkRetryable(format!("io:{}", err.kind())),
        }
    }
}
