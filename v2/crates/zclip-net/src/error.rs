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

    /// 服务端 Ed25519 长期身份公钥与本地已钉扎指纹不匹配，疑似假冒中转或跳板机中间人劫持。
    #[error("服务端身份公钥指纹不匹配（期望 {expected_fingerprint}，实际 {actual_fingerprint}），疑似假冒中转或中间人劫持")]
    ServerIdentityMismatch {
        /// 本地已钉扎或邀请码声明的服务端公钥短指纹。
        expected_fingerprint: String,
        /// 握手实际收到的服务端公钥短指纹。
        actual_fingerprint: String,
    },

    /// 本机与服务端时钟偏差超过 ±120 秒（PoP 请求签名被服务端拒绝）。
    #[error("本机与服务端时钟偏差超过 ±120 秒: {0}")]
    ClockSkew(String),

    /// 当前设备已被服务端管理员吊销，禁止继续接入。
    #[error("当前设备已被服务端管理员吊销: {0}")]
    DeviceRevoked(String),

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
    ///
    /// 与 [`Self::to_send_outcome`] 保持严格一致：返回 `true` 当且仅当转换为 [`SendOutcome::SecurityBlocked`]。
    pub fn is_security_blocked(&self) -> bool {
        match self {
            Self::SecurityBlocked(_)
            | Self::ServerIdentityMismatch { .. }
            | Self::ClockSkew(_)
            | Self::DeviceRevoked(_)
            | Self::Protocol(_)
            | Self::Crypto(_)
            | Self::FrameTooLarge { .. } => true,
            Self::RelayRejected { retryable, .. } => !retryable,
            Self::AuthFailed(_)
            | Self::NetworkRetryable(_)
            | Self::Codec(_)
            | Self::Tls(_)
            | Self::Mdns(_)
            | Self::Pairing(_)
            | Self::Io(_) => false,
        }
    }

    /// 将内部网络错误转换为同步核心层统一 [`SendOutcome`]。
    ///
    /// 注意：[`Self::AuthFailed`] 映射为 [`SendOutcome::NetworkRetryable`]，
    /// 避免用户临时输错中转实例密码或令牌失效时永久锁死所有历史待发任务。
    pub fn to_send_outcome(&self) -> SendOutcome {
        match self {
            Self::SecurityBlocked(reason) => SendOutcome::SecurityBlocked(reason.clone()),
            Self::ServerIdentityMismatch {
                expected_fingerprint,
                actual_fingerprint,
            } => SendOutcome::SecurityBlocked(format!(
                "server_identity_mismatch:expected={expected_fingerprint},actual={actual_fingerprint}"
            )),
            Self::ClockSkew(reason) => SendOutcome::SecurityBlocked(format!("clock_skew:{reason}")),
            Self::DeviceRevoked(reason) => {
                SendOutcome::SecurityBlocked(format!("device_revoked:{reason}"))
            }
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
                SendOutcome::NetworkRetryable(format!("relay_auth:{reason}"))
            }
            Self::FrameTooLarge { .. } => {
                SendOutcome::SecurityBlocked("frame_too_large".to_string())
            }
            Self::Codec(reason) => SendOutcome::NetworkRetryable(format!("codec:{reason}")),
            Self::Tls(reason) => SendOutcome::NetworkRetryable(format!("tls:{reason}")),
            Self::NetworkRetryable(reason) => SendOutcome::NetworkRetryable(reason.clone()),
            Self::Mdns(reason) => SendOutcome::NetworkRetryable(format!("mdns:{reason}")),
            Self::Pairing(reason) => SendOutcome::NetworkRetryable(format!("pairing:{reason}")),
            Self::Io(err) => SendOutcome::NetworkRetryable(format!("io:{}", err.kind())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_failed_is_retryable_and_semantics_are_consistent() {
        let cases: Vec<NetError> = vec![
            NetError::SecurityBlocked("bad_sig".to_string()),
            NetError::NetworkRetryable("timeout".to_string()),
            NetError::FrameTooLarge {
                actual: 100,
                max: 64,
            },
            NetError::Codec("bad_cbor".to_string()),
            NetError::Tls("handshake".to_string()),
            NetError::Mdns("browse".to_string()),
            NetError::RelayRejected {
                code: "forbidden".to_string(),
                retryable: false,
                message: "denied".to_string(),
            },
            NetError::RelayRejected {
                code: "busy".to_string(),
                retryable: true,
                message: "retry".to_string(),
            },
            NetError::AuthFailed("wrong_password".to_string()),
            NetError::ServerIdentityMismatch {
                expected_fingerprint: "AAAA-BBBB-CCCC-DDDD".to_string(),
                actual_fingerprint: "1111-2222-3333-4444".to_string(),
            },
            NetError::ClockSkew("skew_exceeds_120s".to_string()),
            NetError::DeviceRevoked("revoked_by_admin".to_string()),
            NetError::Pairing("timeout".to_string()),
            NetError::Io(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                "refused",
            )),
        ];

        for err in cases {
            let outcome = err.to_send_outcome();
            assert_eq!(
                err.is_security_blocked(),
                matches!(outcome, SendOutcome::SecurityBlocked(_)),
                "is_security_blocked 与 to_send_outcome 语义必须一致: {err:?}"
            );
        }

        let auth_err = NetError::AuthFailed("wrong_password".to_string());
        assert!(!auth_err.is_security_blocked());
        assert!(matches!(
            auth_err.to_send_outcome(),
            SendOutcome::NetworkRetryable(ref msg) if msg.contains("relay_auth")
        ));

        let mismatch_err = NetError::ServerIdentityMismatch {
            expected_fingerprint: "AAAA-BBBB-CCCC-DDDD".to_string(),
            actual_fingerprint: "1111-2222-3333-4444".to_string(),
        };
        assert!(mismatch_err.is_security_blocked());
        assert!(matches!(
            mismatch_err.to_send_outcome(),
            SendOutcome::SecurityBlocked(ref msg) if msg.contains("server_identity_mismatch")
        ));

        let skew_err = NetError::ClockSkew("skew_exceeds_120s".to_string());
        assert!(skew_err.is_security_blocked());
        assert!(matches!(
            skew_err.to_send_outcome(),
            SendOutcome::SecurityBlocked(ref msg) if msg.contains("clock_skew")
        ));

        let revoked_err = NetError::DeviceRevoked("revoked_by_admin".to_string());
        assert!(revoked_err.is_security_blocked());
        assert!(matches!(
            revoked_err.to_send_outcome(),
            SendOutcome::SecurityBlocked(ref msg) if msg.contains("device_revoked")
        ));
    }
}
