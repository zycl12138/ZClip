//! ZClip 统一密码学基础层。
//!
//! 职责边界：
//! - 确定性 CBOR 编解码（RFC 8949 core），保证全端签名字节严格一致；
//! - 设备身份密钥管理（Ed25519 签名 + X25519 协商 + 本地存储保护密钥），
//!   使用应用专属私有文件自动解锁，严禁访问系统钥匙串，严禁将私钥写入日志；
//! - 域分离签名与严格验签；
//! - 全路径应用层端到端认证加密（XChaCha20-Poly1305 + X25519 + HKDF-SHA256）及本地存储加密。

pub mod auth;
pub mod canonical;
pub mod e2ee;
pub mod identity;
pub mod signing;

pub use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use sha2::{Digest, Sha256};
use thiserror::Error;

/// 当前协议域前缀，用于隔离不同协议版本与用途的签名字节。
pub const PROTOCOL_DOMAIN_PREFIX: &str = "zclip/v2";

/// 密码学操作错误集合。
///
/// 任何安全校验失败都必须阻断对应处理，严禁静默降级或回退明文。
#[derive(Debug, Error)]
pub enum CryptoError {
    /// 确定性 CBOR 编码或校验失败。
    #[error("确定性 CBOR 校验失败: {0}")]
    InvalidCanonicalCbor(String),

    /// 签名验证失败或公钥无效。
    #[error("签名校验失败: {0}")]
    InvalidSignature(String),

    /// 密钥协商失败（如全零低阶点公钥）。
    #[error("密钥协商失败: {0}")]
    KeyAgreementFailed(String),

    /// AEAD 加密失败。
    #[error("认证加密失败")]
    EncryptionFailed,

    /// AEAD 解密或完整性校验失败（密文、Tag 或 AAD 被篡改或密钥不匹配）。
    #[error("认证解密或完整性校验失败")]
    DecryptionFailed,

    /// 输入字节长度不符合协议约定。
    #[error("字节长度非法: 期望 {expected}，实际 {actual}")]
    InvalidLength {
        /// 期望字节数。
        expected: usize,
        /// 实际字节数。
        actual: usize,
    },

    /// 本地密钥文件读写或权限校验失败。
    #[error("本地密钥文件访问失败: {0}")]
    KeyFileError(String),
}

/// 密码层统一结果类型。
pub type CryptoResult<T> = Result<T, CryptoError>;

/// 计算字节切片的 SHA-256 摘要。
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// 生成指定长度的密码学安全随机字节。
pub fn random_bytes<const N: usize>() -> [u8; N] {
    use rand::RngCore;
    let mut buf = [0u8; N];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    buf
}
