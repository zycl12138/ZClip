//! 公网零信任中转认证、临时 X25519 密钥协商、PoP 请求签名与服务端长期身份密钥模块。
//!
//! 安全设计目标：
//! - 密码、注册码及会话密钥均 **永不以明文形式出现在网络请求体或请求头**；
//! - 客户端与中转服务端通过 1-RTT 临时 X25519 ECDH + 双向 Ed25519 签名派生仅驻留内存的
//!   `auth_proof_key` 与 `session_mac_key`，即使 TLS 终结跳板机被攻破也无法窃取或重放会话；
//! - 服务端独立持久化 Ed25519 长期身份密钥（Unix `0600` 原子落盘），供客户端执行 TOFU/公钥指纹钉扎；
//! - 所有密钥材料均实现 `ZeroizeOnDrop` 且 `Debug` 输出严禁泄露敏感字节。

use std::fmt;
use std::fs;
use std::io::Write;
use std::path::Path;

use ed25519_dalek::{SigningKey, VerifyingKey};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::canonical::{from_canonical_cbor, to_canonical_cbor};
use crate::identity::{
    ensure_private_dir, verify_private_file_permissions, write_private_file_bytes,
};
use crate::{random_bytes, sha256, CryptoError, CryptoResult};

/// 服务端长期身份密钥文件格式版本。
const SERVER_IDENTITY_FILE_VERSION: u64 = 1;
/// SHA-256 分组长度（字节），用于 RFC 2104 HMAC-SHA256 计算。
const SHA256_BLOCK_LEN: usize = 64;

/// 常量时间比较两个字节切片是否完全一致，消除早退计时侧信道。
pub fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

/// 按 RFC 2104 纯 Rust 计算 HMAC-SHA256，并在离开作用域时自动擦除内部填充块。
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut key_block = Zeroizing::new([0u8; SHA256_BLOCK_LEN]);
    if key.len() > SHA256_BLOCK_LEN {
        let hashed = sha256(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Zeroizing::new([0x36u8; SHA256_BLOCK_LEN]);
    let mut opad = Zeroizing::new([0x5cu8; SHA256_BLOCK_LEN]);
    for i in 0..SHA256_BLOCK_LEN {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(*ipad);
    inner.update(data);
    let inner_digest: [u8; 32] = inner.finalize().into();

    let mut outer = Sha256::new();
    outer.update(*opad);
    outer.update(inner_digest);
    outer.finalize().into()
}

/// 常量时间验证给定消息的 HMAC-SHA256 标签。
pub fn verify_hmac_sha256(key: &[u8], data: &[u8], expected: &[u8; 32]) -> bool {
    let actual = hmac_sha256(key, data);
    constant_time_eq_bytes(&actual, expected)
}

/// 对中转连接密码或一次性注册码执行域分离 SHA-256 摘要（用于服务端数据库仅存哈希与零明文证明）。
pub fn hash_relay_credential(secret: &str) -> [u8; 32] {
    const DOMAIN: &[u8] = b"zclip/v2/relay-credential-v1\0";
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN);
    hasher.update(secret.as_bytes());
    hasher.finalize().into()
}

/// 基于当次握手派生的 `auth_proof_key` 与凭据哈希计算零明文认证证明。
pub fn compute_credential_proof(auth_proof_key: &[u8; 32], credential_hash: &[u8; 32]) -> [u8; 32] {
    const DOMAIN: &[u8] = b"zclip/v2/auth-credential-proof\0";
    let mut msg = Zeroizing::new(Vec::with_capacity(DOMAIN.len() + 32));
    msg.extend_from_slice(DOMAIN);
    msg.extend_from_slice(credential_hash);
    hmac_sha256(auth_proof_key, &msg)
}

/// 校验零明文凭据证明。
pub fn verify_credential_proof(
    auth_proof_key: &[u8; 32],
    credential_hash: &[u8; 32],
    expected_proof: &[u8; 32],
) -> bool {
    let actual = compute_credential_proof(auth_proof_key, credential_hash);
    constant_time_eq_bytes(&actual, expected_proof)
}

/// 计算跨网配对自动准入票据的零明文证明（绑定 `pairing_id` 与 `pairing_secret`）。
pub fn compute_pairing_grant_proof(
    auth_proof_key: &[u8; 32],
    pairing_id: &[u8; 16],
    pairing_secret: &[u8; 16],
) -> [u8; 32] {
    const DOMAIN: &[u8] = b"zclip/v2/auth-pairing-grant-proof\0";
    let mut msg = Zeroizing::new(Vec::with_capacity(DOMAIN.len() + 32));
    msg.extend_from_slice(DOMAIN);
    msg.extend_from_slice(pairing_id);
    msg.extend_from_slice(pairing_secret);
    hmac_sha256(auth_proof_key, &msg)
}

/// 校验跨网配对自动准入票据证明。
pub fn verify_pairing_grant_proof(
    auth_proof_key: &[u8; 32],
    pairing_id: &[u8; 16],
    pairing_secret: &[u8; 16],
    expected_proof: &[u8; 32],
) -> bool {
    let actual = compute_pairing_grant_proof(auth_proof_key, pairing_id, pairing_secret);
    constant_time_eq_bytes(&actual, expected_proof)
}

/// 单次认证握手使用的临时 X25519 密钥对（释放时自动清零私钥）。
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct EphemeralX25519Key {
    secret: [u8; 32],
    public: [u8; 32],
}

impl fmt::Debug for EphemeralX25519Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EphemeralX25519Key")
            .field("public", &hex::encode(&self.public[..8]))
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

impl EphemeralX25519Key {
    /// 生成一套全新的临时 X25519 密钥对。
    pub fn generate() -> Self {
        let secret = StaticSecret::random_from_rng(OsRng);
        let public = X25519PublicKey::from(&secret).to_bytes();
        Self {
            secret: secret.to_bytes(),
            public,
        }
    }

    /// 返回临时 X25519 公钥原始字节。
    pub fn public_bytes(&self) -> [u8; 32] {
        self.public
    }

    /// 与对端临时公钥执行 X25519 ECDH 密钥协商，并严格拒绝低阶点/全零共享秘密。
    pub fn diffie_hellman(&self, peer_public: &[u8; 32]) -> CryptoResult<Zeroizing<[u8; 32]>> {
        let secret = StaticSecret::from(self.secret);
        let shared = secret.diffie_hellman(&X25519PublicKey::from(*peer_public));
        if !shared.was_contributory() {
            return Err(CryptoError::KeyAgreementFailed(
                "对端临时 X25519 公钥为低阶非贡献点，已拒绝握手".to_string(),
            ));
        }
        Ok(Zeroizing::new(shared.to_bytes()))
    }
}

/// 单次认证握手协商出的会话级认证密钥材料（永不出网，释放时自动清零）。
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct RelayAuthKeys {
    /// 仅用于本轮握手校验密码/注册码/配对票据证明的短期密钥。
    pub auth_proof_key: [u8; 32],
    /// 绑定当前会话的请求 PoP（Proof-of-Possession）HMAC 密钥，绝不出现在任何 HTTP 报文内。
    pub session_mac_key: [u8; 32],
}

impl fmt::Debug for RelayAuthKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayAuthKeys")
            .field("auth_proof_key", &"[REDACTED]")
            .field("session_mac_key", &"[REDACTED]")
            .finish()
    }
}

/// 由临时 X25519 共享秘密与完整握手上下文经 HKDF-SHA256 派生 `auth_proof_key` 与 `session_mac_key`。
#[allow(clippy::too_many_arguments)]
pub fn derive_relay_auth_keys(
    shared_secret: &[u8; 32],
    challenge_id: &[u8; 16],
    client_nonce: &[u8; 16],
    server_nonce: &[u8; 32],
    client_eph_pub: &[u8; 32],
    server_eph_pub: &[u8; 32],
    device_id: &[u8; 32],
    server_identity_pub: &[u8; 32],
) -> CryptoResult<RelayAuthKeys> {
    const SALT_DOMAIN: &[u8] = b"zclip/v2/relay-auth-salt\0";
    const INFO_DOMAIN: &[u8] = b"zclip/v2/relay-auth-keys\0";

    let mut salt_hasher = Sha256::new();
    salt_hasher.update(SALT_DOMAIN);
    salt_hasher.update(challenge_id);
    salt_hasher.update(client_nonce);
    salt_hasher.update(server_nonce);
    let salt: [u8; 32] = salt_hasher.finalize().into();

    let mut info = Vec::with_capacity(INFO_DOMAIN.len() + 32 * 4);
    info.extend_from_slice(INFO_DOMAIN);
    info.extend_from_slice(client_eph_pub);
    info.extend_from_slice(server_eph_pub);
    info.extend_from_slice(device_id);
    info.extend_from_slice(server_identity_pub);

    let hk = Hkdf::<Sha256>::new(Some(&salt), shared_secret);
    let mut okm = Zeroizing::new([0u8; 64]);
    hk.expand(&info, &mut *okm)
        .map_err(|_| CryptoError::KeyAgreementFailed("HKDF 派生中转会话密钥失败".to_string()))?;

    let mut auth_proof_key = [0u8; 32];
    let mut session_mac_key = [0u8; 32];
    auth_proof_key.copy_from_slice(&okm[..32]);
    session_mac_key.copy_from_slice(&okm[32..64]);
    Ok(RelayAuthKeys {
        auth_proof_key,
        session_mac_key,
    })
}

/// 将请求中关键业务控制头计算为确定性 SHA-256 摘要，纳入 PoP MAC 防止反代篡改请求头。
pub fn compute_extra_headers_digest(
    upload_token: Option<&str>,
    target_membership: Option<&str>,
    event_id: Option<&str>,
) -> [u8; 32] {
    const DOMAIN: &[u8] = b"zclip/v2/pop-headers-v1\0";
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN);
    for val in [upload_token, target_membership, event_id] {
        let s = val.map(str::trim).unwrap_or("");
        hasher.update((s.len() as u32).to_be_bytes());
        hasher.update(s.as_bytes());
    }
    hasher.finalize().into()
}

/// 计算单次 HTTP 或 WebSocket 升级请求的 PoP（Proof-of-Possession）HMAC-SHA256 标签。
///
/// 注意：`canonical_path` 必须是从 `/v1/...` 起算的规范协议路径，不得包含反代秘密子路径前缀，
/// 从而确保跳板机 `handle_path` 剥离前缀后前后端计算出的 MAC 完全一致。
pub fn compute_request_pop_mac(
    session_mac_key: &[u8; 32],
    method: &str,
    canonical_path: &str,
    timestamp_ms: u64,
    body_sha256: &[u8; 32],
    extra_headers_digest: &[u8; 32],
) -> [u8; 32] {
    const DOMAIN: &[u8] = b"zclip/v2/relay-pop-v1\0";
    let method_upper = method.trim().to_ascii_uppercase();
    let mut msg = Vec::with_capacity(
        DOMAIN.len() + method_upper.len() + canonical_path.len() + 2 + 8 + 32 + 32,
    );
    msg.extend_from_slice(DOMAIN);
    msg.extend_from_slice(method_upper.as_bytes());
    msg.push(0);
    msg.extend_from_slice(canonical_path.as_bytes());
    msg.push(0);
    msg.extend_from_slice(&timestamp_ms.to_be_bytes());
    msg.extend_from_slice(body_sha256);
    msg.extend_from_slice(extra_headers_digest);
    hmac_sha256(session_mac_key, &msg)
}

/// 常量时间校验单次请求的 PoP HMAC-SHA256 标签。
#[allow(clippy::too_many_arguments)]
pub fn verify_request_pop_mac(
    session_mac_key: &[u8; 32],
    method: &str,
    canonical_path: &str,
    timestamp_ms: u64,
    body_sha256: &[u8; 32],
    extra_headers_digest: &[u8; 32],
    expected_mac: &[u8; 32],
) -> bool {
    let actual = compute_request_pop_mac(
        session_mac_key,
        method,
        canonical_path,
        timestamp_ms,
        body_sha256,
        extra_headers_digest,
    );
    constant_time_eq_bytes(&actual, expected_mac)
}

/// 将 32 字节服务端 Ed25519 公钥格式化为易核对的短指纹（前 8 字节大写十六进制分四组）。
pub fn format_server_pubkey_short_fingerprint(pubkey: &[u8; 32]) -> String {
    let digest = sha256(pubkey);
    let hex_str = hex::encode(&digest[..8]).to_ascii_uppercase();
    format!(
        "{}-{}-{}-{}",
        &hex_str[0..4],
        &hex_str[4..8],
        &hex_str[8..12],
        &hex_str[12..16]
    )
}

/// 解析 64 字符十六进制服务端 Ed25519 公钥，并校验其为合法 Ed25519 曲线点。
pub fn parse_server_pubkey_hex(raw: &str) -> CryptoResult<[u8; 32]> {
    let trimmed = raw.trim();
    let decoded = hex::decode(trimmed)
        .map_err(|e| CryptoError::InvalidSignature(format!("服务端公钥十六进制格式非法: {e}")))?;
    if decoded.len() != 32 {
        return Err(CryptoError::InvalidLength {
            expected: 32,
            actual: decoded.len(),
        });
    }
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&decoded);
    VerifyingKey::from_bytes(&bytes)
        .map_err(|e| CryptoError::InvalidSignature(format!("非法服务端 Ed25519 公钥: {e}")))?;
    Ok(bytes)
}

/// 服务端长期 Ed25519 身份密钥（供客户端 TOFU/公钥指纹钉扎校验，防假后端或跳板机劫持）。
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ServerIdentityKey {
    signing_secret: [u8; 32],
}

impl fmt::Debug for ServerIdentityKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerIdentityKey")
            .field("public_key", &self.public_key_hex())
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct StoredServerIdentityFile {
    version: u64,
    #[serde(with = "serde_bytes")]
    signing_secret: [u8; 32],
}

impl ServerIdentityKey {
    /// 随机生成一套新的服务端长期 Ed25519 身份密钥。
    pub fn generate() -> Self {
        let signing = SigningKey::generate(&mut OsRng);
        Self {
            signing_secret: signing.to_bytes(),
        }
    }

    /// 构造用于签发握手挑战的 Ed25519 `SigningKey`。
    pub fn signing_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.signing_secret)
    }

    /// 导出 32 字节服务端 Ed25519 公钥。
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.signing_key().verifying_key().to_bytes()
    }

    /// 导出 64 字符小写十六进制服务端公钥（用于客户端钉扎配置）。
    pub fn public_key_hex(&self) -> String {
        hex::encode(self.public_key_bytes())
    }

    /// 导出便于人工目视核对的短指纹（`XXXX-XXXX-XXXX-XXXX`）。
    pub fn short_fingerprint(&self) -> String {
        format_server_pubkey_short_fingerprint(&self.public_key_bytes())
    }

    /// 原子加载或首次创建服务端身份密钥文件（Unix 强制目录 `0700`、文件 `0600`）。
    pub fn load_or_create(path: &Path) -> CryptoResult<Self> {
        let parent = path
            .parent()
            .ok_or_else(|| CryptoError::KeyFileError("服务端密钥路径缺少父目录".to_string()))?;
        ensure_private_dir(parent)?;

        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        match opts.open(path) {
            Ok(mut file) => {
                let key = Self::generate();
                let stored = StoredServerIdentityFile {
                    version: SERVER_IDENTITY_FILE_VERSION,
                    signing_secret: key.signing_secret,
                };
                let write_res = (|| -> CryptoResult<()> {
                    let encoded = Zeroizing::new(to_canonical_cbor(&stored)?);
                    file.write_all(&encoded).map_err(|e| {
                        CryptoError::KeyFileError(format!("写入服务端身份密钥失败: {e}"))
                    })?;
                    file.sync_all().map_err(|e| {
                        CryptoError::KeyFileError(format!("刷盘服务端身份密钥失败: {e}"))
                    })?;
                    Ok(())
                })();
                if let Err(err) = write_res {
                    drop(file);
                    let _ = fs::remove_file(path);
                    return Err(err);
                }
                Ok(key)
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                verify_private_file_permissions(path)?;
                let raw = Zeroizing::new(fs::read(path).map_err(|err| {
                    CryptoError::KeyFileError(format!("读取服务端身份密钥失败: {err}"))
                })?);
                let parsed: StoredServerIdentityFile = from_canonical_cbor(&raw)?;
                if parsed.version != SERVER_IDENTITY_FILE_VERSION {
                    return Err(CryptoError::KeyFileError(format!(
                        "不支持的服务端身份密钥版本: {}",
                        parsed.version
                    )));
                }
                Ok(Self {
                    signing_secret: parsed.signing_secret,
                })
            }
            Err(e) => Err(CryptoError::KeyFileError(format!(
                "原子创建服务端身份密钥失败: {e}"
            ))),
        }
    }

    /// 原子覆盖写入服务端身份密钥文件（用于密钥轮换场景）。
    pub fn save_to_private_file(&self, path: &Path) -> CryptoResult<()> {
        let parent = path
            .parent()
            .ok_or_else(|| CryptoError::KeyFileError("服务端密钥路径缺少父目录".to_string()))?;
        ensure_private_dir(parent)?;

        let stored = StoredServerIdentityFile {
            version: SERVER_IDENTITY_FILE_VERSION,
            signing_secret: self.signing_secret,
        };
        let encoded = Zeroizing::new(to_canonical_cbor(&stored)?);
        let tmp_name = format!(".server_identity.tmp.{}", hex::encode(random_bytes::<6>()));
        let tmp_path = parent.join(tmp_name);
        write_private_file_bytes(&tmp_path, &encoded)?;
        fs::rename(&tmp_path, path).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            CryptoError::KeyFileError(format!("原子替换服务端身份密钥失败: {e}"))
        })?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 使用 RFC 4231 官方测试向量 1 与 2 校验纯 Rust HMAC-SHA256 正确性。
    #[test]
    fn hmac_sha256_matches_rfc4231_vectors() {
        // Test Case 1
        let key1 = [0x0bu8; 20];
        let mac1 = hmac_sha256(&key1, b"Hi There");
        assert_eq!(
            hex::encode(mac1),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert!(verify_hmac_sha256(&key1, b"Hi There", &mac1));

        // Test Case 2
        let mac2 = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex::encode(mac2),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        // 长密钥（> 64 字节）分支校验
        let long_key = [0xaau8; 131];
        let mac6 = hmac_sha256(
            &long_key,
            b"Test Using Larger Than Block-Size Key - Hash Key First",
        );
        assert_eq!(
            hex::encode(mac6),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    /// 验证临时 X25519 协商对称性、低阶点拒绝与 HKDF 会话密钥派生一致性。
    #[test]
    fn ephemeral_x25519_and_relay_auth_keys_agree_and_reject_low_order() {
        let client_eph = EphemeralX25519Key::generate();
        let server_eph = EphemeralX25519Key::generate();

        let shared_c = client_eph
            .diffie_hellman(&server_eph.public_bytes())
            .expect("合法对端公钥协商应成功");
        let shared_s = server_eph
            .diffie_hellman(&client_eph.public_bytes())
            .expect("合法对端公钥协商应成功");
        assert_eq!(*shared_c, *shared_s);

        // 全零低阶点必须拒绝。
        assert!(client_eph.diffie_hellman(&[0u8; 32]).is_err());

        let cid = [0x11; 16];
        let cnonce = [0x22; 16];
        let snonce = [0x33; 32];
        let dev = [0x44; 32];
        let srv = [0x55; 32];

        let keys_c = derive_relay_auth_keys(
            &shared_c,
            &cid,
            &cnonce,
            &snonce,
            &client_eph.public_bytes(),
            &server_eph.public_bytes(),
            &dev,
            &srv,
        )
        .unwrap();
        let keys_s = derive_relay_auth_keys(
            &shared_s,
            &cid,
            &cnonce,
            &snonce,
            &client_eph.public_bytes(),
            &server_eph.public_bytes(),
            &dev,
            &srv,
        )
        .unwrap();
        assert_eq!(keys_c, keys_s);
        assert_ne!(keys_c.auth_proof_key, keys_c.session_mac_key);

        // 零明文凭据证明与篡改拦截。
        let cred_hash = hash_relay_credential("zc_enroll_test_secret_12345");
        let proof = compute_credential_proof(&keys_c.auth_proof_key, &cred_hash);
        assert!(verify_credential_proof(
            &keys_s.auth_proof_key,
            &cred_hash,
            &proof
        ));
        let wrong_hash = hash_relay_credential("zc_enroll_wrong_secret");
        assert!(!verify_credential_proof(
            &keys_s.auth_proof_key,
            &wrong_hash,
            &proof
        ));
    }

    /// 验证请求 PoP MAC 绑定方法、规范路径、时间戳、体摘要与附加头，任意篡改均拒绝。
    #[test]
    fn request_pop_mac_detects_any_field_tampering() {
        let mac_key = [0x7Au8; 32];
        let body_hash = sha256(b"payload-cbor");
        let headers_hash = compute_extra_headers_digest(Some("tok-1"), Some("mid-1"), Some("ev-1"));
        let mac = compute_request_pop_mac(
            &mac_key,
            "POST",
            "/v1/events/stage",
            1_700_000_000_000,
            &body_hash,
            &headers_hash,
        );

        assert!(verify_request_pop_mac(
            &mac_key,
            "post",
            "/v1/events/stage",
            1_700_000_000_000,
            &body_hash,
            &headers_hash,
            &mac
        ));
        // 篡改路径、时间、体摘要、附加头均必须拒绝。
        assert!(!verify_request_pop_mac(
            &mac_key,
            "POST",
            "/v1/files/stage",
            1_700_000_000_000,
            &body_hash,
            &headers_hash,
            &mac
        ));
        assert!(!verify_request_pop_mac(
            &mac_key,
            "POST",
            "/v1/events/stage",
            1_700_000_000_001,
            &body_hash,
            &headers_hash,
            &mac
        ));
        let tampered_headers =
            compute_extra_headers_digest(Some("tok-2"), Some("mid-1"), Some("ev-1"));
        assert!(!verify_request_pop_mac(
            &mac_key,
            "POST",
            "/v1/events/stage",
            1_700_000_000_000,
            &body_hash,
            &tampered_headers,
            &mac
        ));
    }

    /// 验证服务端长期身份密钥原子持久化、重载一致性、公钥解析与 Debug 脱敏。
    #[test]
    fn server_identity_key_persists_and_parses_cleanly() {
        let dir = std::env::temp_dir().join(format!(
            "zclip_server_id_test_{}",
            hex::encode(random_bytes::<6>())
        ));
        let path = dir.join("server_identity.key");
        let k1 = ServerIdentityKey::load_or_create(&path).unwrap();
        let k2 = ServerIdentityKey::load_or_create(&path).unwrap();
        assert_eq!(k1.public_key_bytes(), k2.public_key_bytes());
        assert_eq!(k1.short_fingerprint(), k2.short_fingerprint());
        assert_eq!(k1.short_fingerprint().len(), 19);

        let parsed = parse_server_pubkey_hex(&k1.public_key_hex()).unwrap();
        assert_eq!(parsed, k1.public_key_bytes());

        let dbg = format!("{k1:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains(&hex::encode(k1.signing_secret)));

        let _ = fs::remove_dir_all(&dir);
    }
}
