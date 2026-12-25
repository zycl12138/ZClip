//! 域分离 Ed25519 签名与严格验签模块。
//!
//! 签名原文格式固定为：
//! `ASCII("zclip/v2/") || ASCII(kind) || 0x00 || ASCII(role) || 0x00 || canonical_cbor(unsigned)`
//!
//! 通过在签名字节前显式绑定协议域、对象类型与签名角色，彻底杜绝跨类型重放与角色混淆攻击。

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::Serialize;

use crate::canonical::to_canonical_cbor;
use crate::{CryptoError, CryptoResult, PROTOCOL_DOMAIN_PREFIX};

/// 构造待签名的域分离字节流。
pub fn build_signing_bytes<T: Serialize>(
    kind: &str,
    role: &str,
    unsigned_object: &T,
) -> CryptoResult<Vec<u8>> {
    let payload = to_canonical_cbor(unsigned_object)?;
    let mut msg = Vec::with_capacity(
        PROTOCOL_DOMAIN_PREFIX.len() + 1 + kind.len() + 1 + role.len() + 1 + payload.len(),
    );
    msg.extend_from_slice(PROTOCOL_DOMAIN_PREFIX.as_bytes());
    msg.push(b'/');
    msg.extend_from_slice(kind.as_bytes());
    msg.push(0x00);
    msg.extend_from_slice(role.as_bytes());
    msg.push(0x00);
    msg.extend_from_slice(&payload);
    Ok(msg)
}

/// 使用 Ed25519 私钥对未签名对象执行域分离签名，返回 64 字节签名。
pub fn sign_canonical<T: Serialize>(
    signing_key: &SigningKey,
    kind: &str,
    role: &str,
    unsigned_object: &T,
) -> CryptoResult<[u8; 64]> {
    let msg = build_signing_bytes(kind, role, unsigned_object)?;
    let sig = signing_key.sign(&msg);
    Ok(sig.to_bytes())
}

/// 使用 Ed25519 公钥对对象执行严格域分离验签。
pub fn verify_canonical<T: Serialize>(
    public_key: &[u8; 32],
    kind: &str,
    role: &str,
    unsigned_object: &T,
    signature_bytes: &[u8; 64],
) -> CryptoResult<()> {
    let verifying_key = VerifyingKey::from_bytes(public_key)
        .map_err(|e| CryptoError::InvalidSignature(format!("无效公钥: {e}")))?;
    let sig = Signature::from_bytes(signature_bytes);
    let msg = build_signing_bytes(kind, role, unsigned_object)?;

    verifying_key
        .verify_strict(&msg, &sig)
        .map_err(|e| CryptoError::InvalidSignature(format!("签名验证未通过: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::DeviceKeyMaterial;
    use serde::Serialize;

    #[derive(Serialize)]
    struct DemoPayload {
        seq: u64,
        note: &'static str,
    }

    #[test]
    fn domain_and_role_separation_prevents_confusion() {
        let keys = DeviceKeyMaterial::generate();
        let pub_key = keys.public_identity().signing_public_key;
        let obj = DemoPayload {
            seq: 7,
            note: "clip",
        };

        let sig = sign_canonical(&keys.signing_key(), "delivery", "source", &obj).unwrap();
        verify_canonical(&pub_key, "delivery", "source", &obj, &sig).expect("正确域与角色应通过");

        // 更换 kind 或 role 必须验签失败。
        assert!(verify_canonical(&pub_key, "receipt", "source", &obj, &sig).is_err());
        assert!(verify_canonical(&pub_key, "delivery", "target", &obj, &sig).is_err());

        // 篡改任一签名位必须失败。
        let mut tampered = sig;
        tampered[0] ^= 0x01;
        assert!(verify_canonical(&pub_key, "delivery", "source", &obj, &tampered).is_err());
    }
}
