//! 全路径端到端认证加密与本地存储保护模块。
//!
//! 密码构造：
//! - 内容加密：`body = nonce24 || XChaCha20-Poly1305(content_key32, nonce24, plaintext, aad_content)`；
//! - 目标密钥封装：每个目标单独生成临时 X25519 密钥对，派生 `wrap_key = HKDF-SHA256(shared, salt=event_id, info="zclip/v2/wrap/"||target_membership_id||eph_pub)`，
//!   并将 `eph_pub` 纳入 AEAD AAD，输出固定 **104 字节** `eph_pub32 || nonce24 || AEAD(wrap_key, nonce24, content_key32, bound_aad_wrap)`；
//! - 本地存储加密：使用本机独立 `storage_master_key` 按表与记录上下文派生子密钥并执行 XChaCha20-Poly1305 保护，确保落盘零明文。

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use serde::Serialize;
use sha2::Sha256;
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::canonical::to_canonical_cbor;
use crate::{random_bytes, sha256, CryptoError, CryptoResult, PROTOCOL_DOMAIN_PREFIX};

/// XChaCha20-Poly1305 随机 Nonce 长度（24 字节）。
pub const NONCE_LEN: usize = 24;

/// Poly1305 认证标签长度（16 字节）。
pub const TAG_LEN: usize = 16;

/// 内容体相比明文的固定密文开销（24B nonce + 16B tag = 40 字节）。
pub const BODY_OVERHEAD_LEN: usize = NONCE_LEN + TAG_LEN;

/// 逐目标密钥封装固定总长度：32B 临时公钥 + 24B nonce + 32B 密文 + 16B tag = 104 字节。
pub const WRAPPED_KEY_LEN: usize = 32 + NONCE_LEN + 32 + TAG_LEN;

/// 单次内容事件使用的临时对称加密密钥，释放时自动清零。
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ContentKey([u8; 32]);

impl ContentKey {
    /// 随机生成一把 32 字节一次性内容加密密钥。
    pub fn generate() -> Self {
        Self(random_bytes::<32>())
    }

    /// 由已知 32 字节构造内容密钥句柄。
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// 访问原始密钥字节引用。
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// 绑定在内容密文上的关联认证数据（AAD）。
#[derive(Debug, Clone, Copy, Serialize)]
pub struct ContentAad {
    /// 事件唯一标识。
    #[serde(with = "serde_bytes")]
    pub event_id: [u8; 16],
    /// 原同步组标识。
    #[serde(with = "serde_bytes")]
    pub origin_group_id: [u8; 16],
    /// 来源设备标识。
    #[serde(with = "serde_bytes")]
    pub source_device_id: [u8; 32],
    /// 来源入组标识。
    #[serde(with = "serde_bytes")]
    pub source_membership_id: [u8; 16],
    /// 来源单调事件序号。
    pub source_seq: u64,
    /// 创建时间戳（Unix 毫秒）。
    pub created_at_ms: u64,
}

/// 绑定在逐目标密钥封装上的关联认证数据（AAD）。
#[derive(Debug, Clone, Copy, Serialize)]
pub struct WrapAad {
    /// 事件唯一标识。
    #[serde(with = "serde_bytes")]
    pub event_id: [u8; 16],
    /// 原同步组标识。
    #[serde(with = "serde_bytes")]
    pub origin_group_id: [u8; 16],
    /// 来源设备标识。
    #[serde(with = "serde_bytes")]
    pub source_device_id: [u8; 32],
    /// 来源入组标识。
    #[serde(with = "serde_bytes")]
    pub source_membership_id: [u8; 16],
    /// 精确目标入组标识（防止将旧入组 ID 的密钥材料转给新 ID）。
    #[serde(with = "serde_bytes")]
    pub target_membership_id: [u8; 16],
    /// 对应密文体的 SHA-256 摘要。
    #[serde(with = "serde_bytes")]
    pub ciphertext_digest: [u8; 32],
}

/// 内容加密结果：包含带 24 字节 nonce 的完整密文与 SHA-256 摘要。
#[derive(Debug, Clone)]
pub struct EncryptedBody {
    /// `nonce24 || ciphertext_with_tag`。
    pub body: Vec<u8>,
    /// `SHA-256(body)`。
    pub ciphertext_digest: [u8; 32],
}

/// 使用一次性内容密钥加密明文载荷，返回带 nonce 的密文体与摘要。
pub fn encrypt_content_body(
    content_key: &ContentKey,
    plaintext: &[u8],
    aad: &ContentAad,
) -> CryptoResult<EncryptedBody> {
    let aad_bytes = to_canonical_cbor(aad)?;
    let nonce_bytes = random_bytes::<NONCE_LEN>();
    let cipher = XChaCha20Poly1305::new(content_key.as_bytes().into());
    let encrypted = cipher
        .encrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad: &aad_bytes,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;

    let mut body = Vec::with_capacity(NONCE_LEN + encrypted.len());
    body.extend_from_slice(&nonce_bytes);
    body.extend_from_slice(&encrypted);
    let ciphertext_digest = sha256(&body);

    Ok(EncryptedBody {
        body,
        ciphertext_digest,
    })
}

/// 使用内容密钥校验并解密内容密文体。
pub fn decrypt_content_body(
    content_key: &ContentKey,
    body: &[u8],
    aad: &ContentAad,
) -> CryptoResult<Vec<u8>> {
    if body.len() < BODY_OVERHEAD_LEN {
        return Err(CryptoError::DecryptionFailed);
    }
    let aad_bytes = to_canonical_cbor(aad)?;
    let (nonce_bytes, ciphertext) = body.split_at(NONCE_LEN);
    let cipher = XChaCha20Poly1305::new(content_key.as_bytes().into());
    cipher
        .decrypt(
            XNonce::from_slice(nonce_bytes),
            Payload {
                msg: ciphertext,
                aad: &aad_bytes,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)
}

/// 将调用方提供的 [`WrapAad`] 与本次封装生成的临时 X25519 公钥 `eph_pub` 绑定的规范认证数据。
#[derive(Serialize)]
struct BoundWrapAad<'a> {
    #[serde(with = "serde_bytes")]
    event_id: &'a [u8; 16],
    #[serde(with = "serde_bytes")]
    origin_group_id: &'a [u8; 16],
    #[serde(with = "serde_bytes")]
    source_device_id: &'a [u8; 32],
    #[serde(with = "serde_bytes")]
    source_membership_id: &'a [u8; 16],
    #[serde(with = "serde_bytes")]
    target_membership_id: &'a [u8; 16],
    #[serde(with = "serde_bytes")]
    ciphertext_digest: &'a [u8; 32],
    #[serde(with = "serde_bytes")]
    eph_pub: &'a [u8; 32],
}

/// 构造包含 `eph_pub` 绑定的封装 AAD 规范 CBOR 字节，防止 X25519 低阶挠子群注入。
fn encode_bound_wrap_aad(aad: &WrapAad, eph_pub: &[u8; 32]) -> CryptoResult<Vec<u8>> {
    to_canonical_cbor(&BoundWrapAad {
        event_id: &aad.event_id,
        origin_group_id: &aad.origin_group_id,
        source_device_id: &aad.source_device_id,
        source_membership_id: &aad.source_membership_id,
        target_membership_id: &aad.target_membership_id,
        ciphertext_digest: &aad.ciphertext_digest,
        eph_pub,
    })
}

/// 为指定接收目标封装内容密钥，输出固定 104 字节的 `wrapped_key`。
pub fn wrap_content_key_for_target(
    content_key: &ContentKey,
    target_agreement_public_key: &[u8; 32],
    aad: &WrapAad,
) -> CryptoResult<[u8; WRAPPED_KEY_LEN]> {
    let peer_pub = X25519PublicKey::from(*target_agreement_public_key);
    let ephemeral = EphemeralSecret::random_from_rng(OsRng);
    let eph_pub = X25519PublicKey::from(&ephemeral);
    let eph_pub_bytes = eph_pub.to_bytes();
    let shared = ephemeral.diffie_hellman(&peer_pub);

    // 拒绝低阶点/全零共享秘密，阻断弱公钥攻击。
    if !shared.was_contributory() {
        return Err(CryptoError::KeyAgreementFailed(
            "目标协商公钥未产生有效共享秘密".to_string(),
        ));
    }

    // 使用 Zeroizing 包装派生密钥，确保任何 `?` 提前返回路径都自动清零。
    let wrap_key = derive_wrap_key(
        shared.as_bytes(),
        &aad.event_id,
        &aad.target_membership_id,
        &eph_pub_bytes,
    )?;
    let aad_bytes = encode_bound_wrap_aad(aad, &eph_pub_bytes)?;
    let nonce_bytes = random_bytes::<NONCE_LEN>();
    let cipher = XChaCha20Poly1305::new((&*wrap_key).into());
    let encrypted = cipher
        .encrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: content_key.as_bytes(),
                aad: &aad_bytes,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;

    if encrypted.len() != 32 + TAG_LEN {
        return Err(CryptoError::InvalidLength {
            expected: 32 + TAG_LEN,
            actual: encrypted.len(),
        });
    }

    let mut out = [0u8; WRAPPED_KEY_LEN];
    out[..32].copy_from_slice(&eph_pub_bytes);
    out[32..32 + NONCE_LEN].copy_from_slice(&nonce_bytes);
    out[32 + NONCE_LEN..].copy_from_slice(&encrypted);
    Ok(out)
}

/// 目标设备使用自身 X25519 静态私钥解封 104 字节的 `wrapped_key`。
pub fn unwrap_content_key(
    target_agreement_secret: &StaticSecret,
    wrapped_key: &[u8; WRAPPED_KEY_LEN],
    aad: &WrapAad,
) -> CryptoResult<ContentKey> {
    let mut eph_pub_bytes = [0u8; 32];
    eph_pub_bytes.copy_from_slice(&wrapped_key[..32]);
    let eph_pub = X25519PublicKey::from(eph_pub_bytes);

    let shared = target_agreement_secret.diffie_hellman(&eph_pub);
    if !shared.was_contributory() {
        return Err(CryptoError::KeyAgreementFailed(
            "临时公钥未产生有效共享秘密".to_string(),
        ));
    }

    // 使用 Zeroizing 包装派生密钥与解封明文，确保错误路径自动擦除。
    let wrap_key = derive_wrap_key(
        shared.as_bytes(),
        &aad.event_id,
        &aad.target_membership_id,
        &eph_pub_bytes,
    )?;
    let aad_bytes = encode_bound_wrap_aad(aad, &eph_pub_bytes)?;
    let nonce_bytes = &wrapped_key[32..32 + NONCE_LEN];
    let ciphertext = &wrapped_key[32 + NONCE_LEN..];

    let cipher = XChaCha20Poly1305::new((&*wrap_key).into());
    let plain_key = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(nonce_bytes),
                Payload {
                    msg: ciphertext,
                    aad: &aad_bytes,
                },
            )
            .map_err(|_| CryptoError::DecryptionFailed)?,
    );

    if plain_key.len() != 32 {
        return Err(CryptoError::InvalidLength {
            expected: 32,
            actual: plain_key.len(),
        });
    }

    let mut key_arr = Zeroizing::new([0u8; 32]);
    key_arr.copy_from_slice(&plain_key);
    Ok(ContentKey::from_bytes(*key_arr))
}

/// 本地存储加密器：使用本机主密钥派生独立子密钥保护 SQLite 密文列。
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct LocalStorageCipher {
    subkey: [u8; 32],
}

impl LocalStorageCipher {
    /// 由设备本地存储主密钥派生指定用途的独立加密子密钥。
    pub fn derive(storage_master_key: &[u8; 32], purpose: &str) -> CryptoResult<Self> {
        let hk = Hkdf::<Sha256>::new(None, storage_master_key);
        let mut info = Vec::with_capacity(PROTOCOL_DOMAIN_PREFIX.len() + 10 + purpose.len());
        info.extend_from_slice(PROTOCOL_DOMAIN_PREFIX.as_bytes());
        info.extend_from_slice(b"/local/");
        info.extend_from_slice(purpose.as_bytes());

        let mut subkey = [0u8; 32];
        hk.expand(&info, &mut subkey)
            .map_err(|_| CryptoError::EncryptionFailed)?;
        Ok(Self { subkey })
    }

    /// 加密本地记录，绑定上下文 AAD（例如表名与主键），防止跨行替换密文。
    pub fn encrypt(&self, plaintext: &[u8], aad: &[u8]) -> CryptoResult<Vec<u8>> {
        let nonce_bytes = random_bytes::<NONCE_LEN>();
        let cipher = XChaCha20Poly1305::new((&self.subkey).into());
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| CryptoError::EncryptionFailed)?;

        let mut out = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// 解密本地记录并校验上下文 AAD 完整性。
    pub fn decrypt(&self, blob: &[u8], aad: &[u8]) -> CryptoResult<Vec<u8>> {
        if blob.len() < BODY_OVERHEAD_LEN {
            return Err(CryptoError::DecryptionFailed);
        }
        let (nonce_bytes, ciphertext) = blob.split_at(NONCE_LEN);
        let cipher = XChaCha20Poly1305::new((&self.subkey).into());
        cipher
            .decrypt(
                XNonce::from_slice(nonce_bytes),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| CryptoError::DecryptionFailed)
    }
}

/// 通过 HKDF-SHA256 派生目标密钥封装专用对称密钥（显式绑定 `eph_pub` 防挠子群注入）。
fn derive_wrap_key(
    shared_secret: &[u8; 32],
    event_id: &[u8; 16],
    target_membership_id: &[u8; 16],
    eph_pub: &[u8; 32],
) -> CryptoResult<Zeroizing<[u8; 32]>> {
    let hk = Hkdf::<Sha256>::new(Some(event_id), shared_secret);
    let mut info = Vec::with_capacity(PROTOCOL_DOMAIN_PREFIX.len() + 6 + 16 + 32);
    info.extend_from_slice(PROTOCOL_DOMAIN_PREFIX.as_bytes());
    info.extend_from_slice(b"/wrap/");
    info.extend_from_slice(target_membership_id);
    info.extend_from_slice(eph_pub);

    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(&info, &mut *out)
        .map_err(|_| CryptoError::EncryptionFailed)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::DeviceKeyMaterial;

    #[test]
    fn e2ee_encrypt_wrap_unwrap_and_tamper_detection() {
        let alice = DeviceKeyMaterial::generate();
        let bob = DeviceKeyMaterial::generate();
        let eve = DeviceKeyMaterial::generate();

        let event_id = random_bytes::<16>();
        let group_id = random_bytes::<16>();
        let alice_mid = random_bytes::<16>();
        let bob_mid = random_bytes::<16>();
        let plaintext = "机密剪贴板正文：ZClip E2EE 测试".as_bytes();

        let content_aad = ContentAad {
            event_id,
            origin_group_id: group_id,
            source_device_id: alice.device_id(),
            source_membership_id: alice_mid,
            source_seq: 1,
            created_at_ms: 1_735_000_000_000,
        };
        let key = ContentKey::generate();
        let encrypted = encrypt_content_body(&key, plaintext, &content_aad).unwrap();
        assert_eq!(encrypted.body.len(), plaintext.len() + BODY_OVERHEAD_LEN);

        let wrap_aad = WrapAad {
            event_id,
            origin_group_id: group_id,
            source_device_id: alice.device_id(),
            source_membership_id: alice_mid,
            target_membership_id: bob_mid,
            ciphertext_digest: encrypted.ciphertext_digest,
        };
        let wrapped = wrap_content_key_for_target(
            &key,
            &bob.public_identity().agreement_public_key,
            &wrap_aad,
        )
        .unwrap();
        assert_eq!(wrapped.len(), WRAPPED_KEY_LEN);

        // 合法接收者 Bob 解封并解密成功。
        let bob_key = unwrap_content_key(&bob.agreement_secret(), &wrapped, &wrap_aad).unwrap();
        let decrypted = decrypt_content_body(&bob_key, &encrypted.body, &content_aad).unwrap();
        assert_eq!(decrypted, plaintext);

        // 未授权设备 Eve 无法解封。
        assert!(unwrap_content_key(&eve.agreement_secret(), &wrapped, &wrap_aad).is_err());

        // 错绑 target_membership_id（例如将 c1 密钥材料塞给 c2）必须失败。
        let mut wrong_mid_aad = wrap_aad;
        wrong_mid_aad.target_membership_id = random_bytes::<16>();
        assert!(unwrap_content_key(&bob.agreement_secret(), &wrapped, &wrong_mid_aad).is_err());

        // 篡改密文任意 1 字节必须失败。
        let mut bad_body = encrypted.body.clone();
        let last = bad_body.len() - 1;
        bad_body[last] ^= 0x80;
        assert!(decrypt_content_body(&bob_key, &bad_body, &content_aad).is_err());

        // 全零恶意协商公钥必须被拒绝。
        assert!(wrap_content_key_for_target(&key, &[0u8; 32], &wrap_aad).is_err());

        // 篡改 wrapped_key 头部 eph_pub 的任一字节（包括低阶挠子群注入或最高位翻转）必须解封失败。
        let mut tampered_eph = wrapped;
        tampered_eph[31] ^= 0x80;
        assert!(unwrap_content_key(&bob.agreement_secret(), &tampered_eph, &wrap_aad).is_err());

        // 校验 derive_wrap_key 输出强绑定 eph_pub。
        let shared = [0x42u8; 32];
        let k1 = derive_wrap_key(&shared, &event_id, &bob_mid, &[0x11u8; 32]).unwrap();
        let k2 = derive_wrap_key(&shared, &event_id, &bob_mid, &[0x22u8; 32]).unwrap();
        assert_ne!(&*k1, &*k2);
    }

    #[test]
    fn local_storage_cipher_binds_aad() {
        let keys = DeviceKeyMaterial::generate();
        let cipher = LocalStorageCipher::derive(keys.storage_master_key(), "history").unwrap();
        let plain = b"secret note";
        let blob = cipher.encrypt(plain, b"history:row1").unwrap();

        assert_eq!(cipher.decrypt(&blob, b"history:row1").unwrap(), plain);
        // 挪到其他行（AAD 不同）必须解密失败。
        assert!(cipher.decrypt(&blob, b"history:row2").is_err());
        // 密文中不应出现明文子串。
        assert!(!blob.windows(plain.len()).any(|w| w == plain));
    }
}
