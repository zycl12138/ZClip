//! 桌面端加密 `settings.cbor` 只读解析模块。
//!
//! 职责边界：
//! - 当 CLI 未显式通过命令行参数或 `ZCLIP_RELAY_URL` 等环境变量指定中转时，
//!   自动复用设备主密钥派生 `LocalStorageCipher::derive(storage_master_key, "desktop_settings")`
//!   并以 AAD = `b"zclip:desktop:settings:v1"` 只读解密共享数据目录下的 `settings.cbor`；
//! - 提取桌面端已保存的 `relay_server_url`、`relay_password`（允许为空以支持白名单免密认证）、
//!   `relay_server_pubkey`（服务端 Ed25519 钉扎公钥）、`p2p_enabled` 与 `stun_servers`，
//!   绝不修改或覆写桌面端偏好文件，也绝不将中转密码写入日志或调试文本。

use std::fmt;
use std::fs;
use std::path::Path;

use serde::Deserialize;
use tracing::warn;
use zclip_crypto::auth::parse_server_pubkey_hex;
use zclip_crypto::canonical::from_canonical_cbor;
use zclip_crypto::e2ee::LocalStorageCipher;

use crate::app::RelayConfig;

/// 桌面端加密偏好文件名（与 `v2/apps/desktop` 保持一致）。
pub const DESKTOP_SETTINGS_FILE: &str = "settings.cbor";

/// 桌面端偏好加密派生用途标识（与 `SettingsStore::new` 保持一致）。
pub const DESKTOP_SETTINGS_PURPOSE: &str = "desktop_settings";

/// 桌面端偏好加密 AAD 上下文绑定（与 `SETTINGS_AAD` 保持一致）。
pub const DESKTOP_SETTINGS_AAD: &[u8] = b"zclip:desktop:settings:v1";

/// 桌面端支持的偏好配置版本号。
const SUPPORTED_SETTINGS_VERSION: u64 = 1;

/// 返回默认启用布尔值。
fn default_true() -> bool {
    true
}

/// 返回默认备用公共 STUN 服务器列表（与桌面端默认口径一致）。
pub fn default_stun_servers() -> Vec<String> {
    vec![
        "stun.cloudflare.com:3478".to_string(),
        "stun.l.google.com:19302".to_string(),
    ]
}

/// 仅提取 CLI 网络层关心的桌面端加密设置子集（自动忽略桌面 UI 字段）。
#[derive(Deserialize)]
struct RawDesktopSettingsSubset {
    /// 配置文件格式版本。
    #[serde(default)]
    version: u64,
    /// 可选的远程中转服务器地址。
    #[serde(default)]
    relay_server_url: Option<String>,
    /// 可选的远程中转访问密码（白名单模式下允许为空）。
    #[serde(default)]
    relay_password: Option<String>,
    /// 可选的已钉扎远程中转服务端 Ed25519 公钥（64 位十六进制字符串）。
    #[serde(default)]
    relay_server_pubkey: Option<String>,
    /// 是否启用 QUIC P2P UDP 打洞直连。
    #[serde(default = "default_true")]
    p2p_enabled: bool,
    /// 备用公共 STUN 服务器列表。
    #[serde(default = "default_stun_servers")]
    stun_servers: Vec<String>,
}

/// 从桌面端 `settings.cbor` 只读加载的网络同步配置（自定义 `Debug` 严格隐藏中转密码）。
#[derive(Clone, PartialEq, Eq)]
pub struct DesktopNetworkSettings {
    /// 已保存的中转连接配置（只要中转地址非空即为 `Some`，密码可为空以支持白名单免密）。
    pub relay: Option<RelayConfig>,
    /// 是否启用 QUIC P2P UDP 打洞直连。
    pub p2p_enabled: bool,
    /// 备用公共 STUN 服务器地址列表。
    pub stun_servers: Vec<String>,
}

impl Default for DesktopNetworkSettings {
    /// 返回默认网络同步配置（无中转、启用 P2P、默认公共 STUN 列表）。
    fn default() -> Self {
        Self {
            relay: None,
            p2p_enabled: true,
            stun_servers: default_stun_servers(),
        }
    }
}

impl fmt::Debug for DesktopNetworkSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DesktopNetworkSettings")
            .field("relay", &self.relay)
            .field("p2p_enabled", &self.p2p_enabled)
            .field("stun_servers", &self.stun_servers)
            .finish()
    }
}

/// 尝试以设备主密钥只读解密 `data_dir/settings.cbor` 并提取网络与中转配置。
///
/// 若文件不存在返回 `None`；若解密或解析失败记录脱敏警告并返回 `None`，不阻断 CLI 正常启动。
pub fn load_desktop_network_settings(
    data_dir: &Path,
    storage_master_key: &[u8; 32],
) -> Option<DesktopNetworkSettings> {
    let path = data_dir.join(DESKTOP_SETTINGS_FILE);
    if !path.is_file() {
        return None;
    }

    match decrypt_desktop_network_settings(&path, storage_master_key) {
        Ok(settings) => Some(settings),
        Err(reason) => {
            warn!(reason = %reason, "只读加载桌面端 settings.cbor 失败，回退默认网络配置");
            None
        }
    }
}

/// 解密并解析指定路径的桌面端 `settings.cbor` 文件。
fn decrypt_desktop_network_settings(
    path: &Path,
    storage_master_key: &[u8; 32],
) -> Result<DesktopNetworkSettings, String> {
    let blob = fs::read(path).map_err(|e| format!("读取 settings.cbor 失败: {e}"))?;
    let cipher = LocalStorageCipher::derive(storage_master_key, DESKTOP_SETTINGS_PURPOSE)
        .map_err(|e| format!("派生配置解密密钥失败: {e}"))?;
    let plain = cipher
        .decrypt(&blob, DESKTOP_SETTINGS_AAD)
        .map_err(|e| format!("AEAD 校验或解密失败: {e}"))?;
    let raw: RawDesktopSettingsSubset =
        from_canonical_cbor(&plain).map_err(|e| format!("解析规范 CBOR 失败: {e}"))?;

    if raw.version != SUPPORTED_SETTINGS_VERSION {
        return Err(format!("不支持的桌面端配置版本: {}", raw.version));
    }

    // 只要中转地址非空即启用中转配置，允许密码为空（支持已入白名单设备纯 Ed25519 免密认证）。
    let relay = raw
        .relay_server_url
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(|url| {
            let password = raw
                .relay_password
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let server_pubkey = raw
                .relay_server_pubkey
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .and_then(|hex_pub| match parse_server_pubkey_hex(hex_pub) {
                    Ok(pk) => Some(pk),
                    Err(_) => {
                        warn!(
                            "桌面端 settings.cbor 中的 relay_server_pubkey 格式非法，回退为未钉扎状态"
                        );
                        None
                    }
                });
            RelayConfig {
                url,
                password,
                server_pubkey,
            }
        });

    let stun_servers: Vec<String> = raw
        .stun_servers
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s.contains(':'))
        .collect();

    Ok(DesktopNetworkSettings {
        relay,
        p2p_enabled: raw.p2p_enabled,
        stun_servers,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Serialize;
    use zclip_crypto::auth::{format_server_pubkey_short_fingerprint, ServerIdentityKey};
    use zclip_crypto::canonical::to_canonical_cbor;
    use zclip_crypto::identity::DeviceKeyMaterial;
    use zclip_crypto::random_bytes;

    /// 模拟桌面端完整 `DesktopSettings` 结构的 CBOR 载荷，验证未知 UI 字段会被安全忽略。
    #[derive(Serialize)]
    struct MockDesktopSettings {
        version: u64,
        device_name: String,
        theme: String,
        glass_enabled: bool,
        relay_server_url: Option<String>,
        relay_password: Option<String>,
        relay_server_pubkey: Option<String>,
        p2p_enabled: bool,
        stun_servers: Vec<String>,
    }

    /// 验证 CLI 能以与桌面端完全一致的密钥派生与 AAD 只读解密 `settings.cbor`（含服务端钉扎公钥与密码脱敏）。
    #[test]
    fn decrypts_desktop_settings_cbor_and_redacts_password() {
        let dir = std::env::temp_dir().join(format!(
            "zclip_cli_settings_test_{}",
            hex::encode(random_bytes::<6>())
        ));
        fs::create_dir_all(&dir).unwrap();

        let keys = DeviceKeyMaterial::generate();
        let server_id = ServerIdentityKey::generate();
        let server_pub = server_id.public_key_bytes();
        let server_pub_hex = server_id.public_key_hex();
        let expected_fp = format_server_pubkey_short_fingerprint(&server_pub);

        let mock = MockDesktopSettings {
            version: 1,
            device_name: "MacBook-Pro".to_string(),
            theme: "dark".to_string(),
            glass_enabled: true,
            relay_server_url: Some("https://relay.zclip.local:8787".to_string()),
            relay_password: Some("TOP_SECRET_DESKTOP_RELAY_PW".to_string()),
            relay_server_pubkey: Some(server_pub_hex),
            p2p_enabled: false,
            stun_servers: vec!["stun.example.org:3478".to_string()],
        };

        let cipher =
            LocalStorageCipher::derive(keys.storage_master_key(), DESKTOP_SETTINGS_PURPOSE)
                .unwrap();
        let plain = to_canonical_cbor(&mock).unwrap();
        let encrypted = cipher.encrypt(&plain, DESKTOP_SETTINGS_AAD).unwrap();
        fs::write(dir.join(DESKTOP_SETTINGS_FILE), &encrypted).unwrap();

        let loaded = load_desktop_network_settings(&dir, keys.storage_master_key())
            .expect("应成功解密桌面端加密 settings.cbor");
        assert!(!loaded.p2p_enabled);
        assert_eq!(loaded.stun_servers, vec!["stun.example.org:3478"]);
        let relay = loaded.relay.as_ref().expect("应读取到中转配置");
        assert_eq!(relay.url, "https://relay.zclip.local:8787");
        assert_eq!(relay.password, "TOP_SECRET_DESKTOP_RELAY_PW");
        assert_eq!(relay.server_pubkey, Some(server_pub));

        let debug_out = format!("{loaded:?}");
        assert!(!debug_out.contains("TOP_SECRET_DESKTOP_RELAY_PW"));
        assert!(debug_out.contains("[REDACTED]"));
        assert!(debug_out.contains(&expected_fp));

        // 错误主密钥应静默返回 None，不崩溃不泄露。
        let wrong_keys = DeviceKeyMaterial::generate();
        assert!(load_desktop_network_settings(&dir, wrong_keys.storage_master_key()).is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    /// 验证 `relay_password: None`（白名单免密模式）且携带合法/非法 `relay_server_pubkey` 的 `settings.cbor` 读取行为。
    #[test]
    fn decrypts_passwordless_settings_with_valid_and_invalid_server_pubkey() {
        let dir = std::env::temp_dir().join(format!(
            "zclip_cli_settings_pwless_{}",
            hex::encode(random_bytes::<6>())
        ));
        fs::create_dir_all(&dir).unwrap();

        let keys = DeviceKeyMaterial::generate();
        let server_id = ServerIdentityKey::generate();
        let server_pub = server_id.public_key_bytes();
        let cipher =
            LocalStorageCipher::derive(keys.storage_master_key(), DESKTOP_SETTINGS_PURPOSE)
                .unwrap();

        // 1. 无密码 + 合法服务端公钥：必须成功返回 RelayConfig（password 为空串，server_pubkey 正确解析）。
        let mock_valid = MockDesktopSettings {
            version: 1,
            device_name: "Mac-Allowlist".to_string(),
            theme: "light".to_string(),
            glass_enabled: false,
            relay_server_url: Some("https://relay.allowlist.example".to_string()),
            relay_password: None,
            relay_server_pubkey: Some(server_id.public_key_hex()),
            p2p_enabled: true,
            stun_servers: vec![],
        };
        let enc_valid = cipher
            .encrypt(
                &to_canonical_cbor(&mock_valid).unwrap(),
                DESKTOP_SETTINGS_AAD,
            )
            .unwrap();
        fs::write(dir.join(DESKTOP_SETTINGS_FILE), &enc_valid).unwrap();

        let loaded_valid = load_desktop_network_settings(&dir, keys.storage_master_key())
            .expect("无密码白名单 settings.cbor 应成功加载");
        let relay = loaded_valid
            .relay
            .expect("仅有 relay_server_url 时也应返回 Some(RelayConfig)");
        assert_eq!(relay.url, "https://relay.allowlist.example");
        assert!(relay.password.is_empty());
        assert_eq!(relay.server_pubkey, Some(server_pub));

        // 2. 非法 relay_server_pubkey：记脱敏 warn 并回退 None，不阻断启动。
        let mock_invalid = MockDesktopSettings {
            version: 1,
            device_name: "Mac-Allowlist".to_string(),
            theme: "light".to_string(),
            glass_enabled: false,
            relay_server_url: Some("https://relay.allowlist.example".to_string()),
            relay_password: None,
            relay_server_pubkey: Some("not-a-valid-64hex-pubkey".to_string()),
            p2p_enabled: true,
            stun_servers: vec![],
        };
        let enc_invalid = cipher
            .encrypt(
                &to_canonical_cbor(&mock_invalid).unwrap(),
                DESKTOP_SETTINGS_AAD,
            )
            .unwrap();
        fs::write(dir.join(DESKTOP_SETTINGS_FILE), &enc_invalid).unwrap();

        let loaded_invalid = load_desktop_network_settings(&dir, keys.storage_master_key())
            .expect("非法 relay_server_pubkey 不应阻断加载");
        let relay_fb = loaded_invalid.relay.expect("仍应保留中转 URL");
        assert_eq!(relay_fb.url, "https://relay.allowlist.example");
        assert!(relay_fb.password.is_empty());
        assert_eq!(relay_fb.server_pubkey, None);

        let _ = fs::remove_dir_all(&dir);
    }
}
