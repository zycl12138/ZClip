//! 设备身份与本地私有密钥管理模块。
//!
//! 约束：
//! - 每台设备自动生成独立的 Ed25519 签名密钥、X25519 协商密钥与本地存储主密钥；
//! - `device_id = SHA-256(signing_public_key)`；
//! - 密钥保存在应用专属私有文件中自动解锁，绝不调用系统钥匙串弹窗；
//! - Unix 平台强制目录 `0700`、文件 `0600` 并通过临时文件原子替换落盘；
//! - 所有内存私钥实现 `Zeroize`，且 `Debug` 输出严禁泄露任何私钥字节。

use std::fmt;
use std::fs;
use std::io::Write;
use std::path::Path;

use ed25519_dalek::{SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::canonical::{from_canonical_cbor, to_canonical_cbor};
use crate::{random_bytes, sha256, CryptoError, CryptoResult};

/// 密钥文件格式版本号，用于未来平滑演进。
const KEY_FILE_VERSION: u64 = 1;

/// 设备公开身份信息（可安全广播或存入日志，不含任何私钥）。
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DevicePublicIdentity {
    /// 设备唯一标识：`SHA-256(signing_public_key)`。
    #[serde(with = "serde_bytes")]
    pub device_id: [u8; 32],
    /// Ed25519 签名公钥。
    #[serde(with = "serde_bytes")]
    pub signing_public_key: [u8; 32],
    /// X25519 密钥协商公钥。
    #[serde(with = "serde_bytes")]
    pub agreement_public_key: [u8; 32],
}

impl fmt::Debug for DevicePublicIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DevicePublicIdentity")
            .field("device_id", &hex::encode(&self.device_id[..8]))
            .field("signing_pub", &hex::encode(&self.signing_public_key[..8]))
            .field(
                "agreement_pub",
                &hex::encode(&self.agreement_public_key[..8]),
            )
            .finish()
    }
}

impl DevicePublicIdentity {
    /// 校验设备标识与签名公钥的绑定关系是否成立。
    pub fn verify_binding(&self) -> CryptoResult<()> {
        let expected = derive_device_id(&self.signing_public_key);
        if expected != self.device_id {
            return Err(CryptoError::InvalidSignature(
                "device_id 与 signing_public_key 派生值不一致".to_string(),
            ));
        }
        // 同时确认签名公钥本身是有效的曲线点。
        VerifyingKey::from_bytes(&self.signing_public_key)
            .map_err(|e| CryptoError::InvalidSignature(format!("非法签名公钥: {e}")))?;
        Ok(())
    }
}

/// 由 Ed25519 签名公钥派生 32 字节 `device_id`。
pub fn derive_device_id(signing_public_key: &[u8; 32]) -> [u8; 32] {
    sha256(signing_public_key)
}

/// 本机完整密钥包（包含设备身份私钥与本地存储保护主密钥）。
///
/// 释放时通过 `ZeroizeOnDrop` 自动擦除内存中的敏感字节。
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DeviceKeyMaterial {
    /// Ed25519 签名私钥原始字节。
    signing_secret: [u8; 32],
    /// X25519 协商私钥原始字节。
    agreement_secret: [u8; 32],
    /// 本地数据库与派生缓存的认证加密主密钥（32 字节）。
    storage_master_key: [u8; 32],
}

impl fmt::Debug for DeviceKeyMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceKeyMaterial")
            .field("public", &self.public_identity())
            .field("secrets", &"[REDACTED]")
            .finish()
    }
}

/// 磁盘私有密钥文件的规范持久化结构。
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct StoredKeyFile {
    version: u64,
    #[serde(with = "serde_bytes")]
    signing_secret: [u8; 32],
    #[serde(with = "serde_bytes")]
    agreement_secret: [u8; 32],
    #[serde(with = "serde_bytes")]
    storage_master_key: [u8; 32],
}

impl DeviceKeyMaterial {
    /// 生成一套全新的密码学安全随机本机密钥材料。
    pub fn generate() -> Self {
        let signing = SigningKey::generate(&mut OsRng);
        let agreement = StaticSecret::random_from_rng(OsRng);
        let storage_master_key = random_bytes::<32>();
        Self {
            signing_secret: signing.to_bytes(),
            agreement_secret: agreement.to_bytes(),
            storage_master_key,
        }
    }

    /// 构造 Ed25519 签名密钥句柄（仅内部运算使用）。
    pub fn signing_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.signing_secret)
    }

    /// 构造 X25519 静态协商私钥句柄。
    pub fn agreement_secret(&self) -> StaticSecret {
        StaticSecret::from(self.agreement_secret)
    }

    /// 返回本地存储加密主密钥引用。
    pub fn storage_master_key(&self) -> &[u8; 32] {
        &self.storage_master_key
    }

    /// 导出可安全对外共享的设备公开身份。
    pub fn public_identity(&self) -> DevicePublicIdentity {
        let signing_public_key = self.signing_key().verifying_key().to_bytes();
        let agreement_public_key = X25519PublicKey::from(&self.agreement_secret()).to_bytes();
        let device_id = derive_device_id(&signing_public_key);
        DevicePublicIdentity {
            device_id,
            signing_public_key,
            agreement_public_key,
        }
    }

    /// 导出设备标识。
    pub fn device_id(&self) -> [u8; 32] {
        self.public_identity().device_id
    }

    /// 将密钥材料原子写入应用专属私有文件（Unix 强制目录 0700、文件 0600）。
    pub fn save_to_private_file(&self, path: &Path) -> CryptoResult<()> {
        let parent = path
            .parent()
            .ok_or_else(|| CryptoError::KeyFileError("密钥文件路径缺少父目录".to_string()))?;
        ensure_private_dir(parent)?;

        let record = StoredKeyFile {
            version: KEY_FILE_VERSION,
            signing_secret: self.signing_secret,
            agreement_secret: self.agreement_secret,
            storage_master_key: self.storage_master_key,
        };
        let mut encoded = to_canonical_cbor(&record)?;

        // 先写入同目录临时文件再原子重命名，防止中途异常留下半截文件。
        let tmp_name = format!(
            ".{}.tmp.{}",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("identity"),
            hex::encode(random_bytes::<6>())
        );
        let tmp_path = parent.join(tmp_name);

        let write_result = write_private_file_bytes(&tmp_path, &encoded);
        encoded.zeroize();
        write_result?;

        fs::rename(&tmp_path, path).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            CryptoError::KeyFileError(format!("原子替换密钥文件失败: {e}"))
        })?;
        Ok(())
    }

    /// 从应用专属私有文件加载密钥材料，加载前校验文件权限。
    pub fn load_from_private_file(path: &Path) -> CryptoResult<Self> {
        verify_private_file_permissions(path)?;
        let mut raw = fs::read(path)
            .map_err(|e| CryptoError::KeyFileError(format!("读取密钥文件失败: {e}")))?;
        let parsed: StoredKeyFile = from_canonical_cbor(&raw)?;
        raw.zeroize();

        if parsed.version != KEY_FILE_VERSION {
            return Err(CryptoError::KeyFileError(format!(
                "不支持的密钥文件版本: {}",
                parsed.version
            )));
        }
        Ok(Self {
            signing_secret: parsed.signing_secret,
            agreement_secret: parsed.agreement_secret,
            storage_master_key: parsed.storage_master_key,
        })
    }

    /// 若密钥文件已存在则加载，否则自动生成并安全持久化（首次启动单机即用）。
    pub fn load_or_create(path: &Path) -> CryptoResult<Self> {
        if path.exists() {
            Self::load_from_private_file(path)
        } else {
            let keys = Self::generate();
            keys.save_to_private_file(path)?;
            Ok(keys)
        }
    }
}

/// 确保父目录存在且在 Unix 下为 `0700` 权限。
fn ensure_private_dir(dir: &Path) -> CryptoResult<()> {
    if !dir.exists() {
        fs::create_dir_all(dir)
            .map_err(|e| CryptoError::KeyFileError(format!("创建私有目录失败: {e}")))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o700);
        fs::set_permissions(dir, perms)
            .map_err(|e| CryptoError::KeyFileError(format!("设置私有目录 0700 权限失败: {e}")))?;
    }
    Ok(())
}

/// 以仅当前用户可读写模式创建文件并刷新落盘。
fn write_private_file_bytes(path: &Path, data: &[u8]) -> CryptoResult<()> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts
        .open(path)
        .map_err(|e| CryptoError::KeyFileError(format!("创建私有密钥文件失败: {e}")))?;
    file.write_all(data)
        .map_err(|e| CryptoError::KeyFileError(format!("写入私有密钥文件失败: {e}")))?;
    file.sync_all()
        .map_err(|e| CryptoError::KeyFileError(format!("同步刷盘密钥文件失败: {e}")))?;
    Ok(())
}

/// 校验现有密钥文件在 Unix 平台上没有对同组或其他用户开放权限。
fn verify_private_file_permissions(path: &Path) -> CryptoResult<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::metadata(path)
            .map_err(|e| CryptoError::KeyFileError(format!("读取密钥文件元数据失败: {e}")))?;
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(CryptoError::KeyFileError(format!(
                "密钥文件权限过宽（当前 {:03o}，要求 0600），拒绝加载",
                mode
            )));
        }
    }
    #[cfg(not(unix))]
    {
        // 非 Unix 平台校验文件存在且可读；阶段 2 在 Windows 原生壳补充专用账户 ACL 校验。
        if !path.is_file() {
            return Err(CryptoError::KeyFileError(
                "密钥路径不是有效文件".to_string(),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_and_verify_public_binding() {
        let keys = DeviceKeyMaterial::generate();
        let pub_id = keys.public_identity();
        pub_id.verify_binding().expect("合法身份绑定应通过");

        // Debug 输出不得泄露私钥。
        let debug_text = format!("{keys:?}");
        assert!(debug_text.contains("[REDACTED]"));
        assert!(!debug_text.contains(&hex::encode(keys.signing_secret)));
    }

    #[test]
    fn private_file_roundtrip_and_permission_guard() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "zclip_crypto_test_{}",
            hex::encode(random_bytes::<6>())
        ));
        let key_path = tmp_dir.join("identity.key");

        let created = DeviceKeyMaterial::load_or_create(&key_path).expect("首次应创建成功");
        let loaded = DeviceKeyMaterial::load_or_create(&key_path).expect("二次应读取成功");
        assert_eq!(created.public_identity(), loaded.public_identity());
        assert_eq!(created.storage_master_key(), loaded.storage_master_key());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // 故意放宽权限为 0644，必须拒绝加载。
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
            let err = DeviceKeyMaterial::load_from_private_file(&key_path).unwrap_err();
            assert!(matches!(err, CryptoError::KeyFileError(_)));
        }

        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
