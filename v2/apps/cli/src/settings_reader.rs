//! 桌面端加密 `settings.cbor` 只读解析模块。
//!
//! 职责边界：
//! - 当 CLI 未显式通过 `ZCLIP_RELAY_URL` / `ZCLIP_RELAY_PASSWORD` 环境变量指定中转时，
//!   自动复用设备主密钥派生 `LocalStorageCipher::derive(storage_master_key, "desktop_settings")`
//!   并以 AAD = `b"zclip:desktop:settings:v1"` 只读解密共享数据目录下的 `settings.cbor`；
//! - 提取桌面端已保存的 `relay_server_url`、`relay_password`、`p2p_enabled` 与 `stun_servers`，
//!   绝不修改或覆写桌面端偏好文件，也绝不将中转密码写入日志或调试文本。

use std::fmt;
use std::fs;
use std::path::Path;

use serde::Deserialize;
use tracing::warn;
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
    /// 可选的远程中转访问密码。
    #[serde(default)]
    relay_password: Option<String>,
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
    /// 已保存的完整中转连接配置（仅当地址与密码均非空时为 `Some`）。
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

    let relay = match (raw.relay_server_url, raw.relay_password) {
        (Some(url), Some(pw)) => {
            let url = url.trim().to_string();
            let pw = pw.trim().to_string();
            if !url.is_empty() && !pw.is_empty() {
                Some(RelayConfig { url, password: pw })
            } else {
                None
            }
        }
        _ => None,
    };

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
        p2p_enabled: bool,
        stun_servers: Vec<String>,
    }

    /// 验证 CLI 能以与桌面端完全一致的密钥派生与 AAD 只读解密 `settings.cbor`。
    #[test]
    fn decrypts_desktop_settings_cbor_and_redacts_password() {
        let dir = std::env::temp_dir().join(format!(
            "zclip_cli_settings_test_{}",
            hex::encode(random_bytes::<6>())
        ));
        fs::create_dir_all(&dir).unwrap();

        let keys = DeviceKeyMaterial::generate();
        let mock = MockDesktopSettings {
            version: 1,
            device_name: "MacBook-Pro".to_string(),
            theme: "dark".to_string(),
            glass_enabled: true,
            relay_server_url: Some("https://relay.zclip.local:8787".to_string()),
            relay_password: Some("TOP_SECRET_DESKTOP_RELAY_PW".to_string()),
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

        let debug_out = format!("{loaded:?}");
        assert!(!debug_out.contains("TOP_SECRET_DESKTOP_RELAY_PW"));
        assert!(debug_out.contains("[REDACTED]"));

        // 错误主密钥应静默返回 None，不崩溃不泄露。
        let wrong_keys = DeviceKeyMaterial::generate();
        assert!(load_desktop_network_settings(&dir, wrong_keys.storage_master_key()).is_none());

        let _ = fs::remove_dir_all(&dir);
    }
}
