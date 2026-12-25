//! 服务端运行配置与环境变量加载模块。
//!
//! 负责管理监听地址、实例接入密码、数据目录与各项资源配额，
//! 默认配额与架构基准保持一致，并严禁在 `Debug` 日志中泄露接入密码。

use std::env;
use std::fmt;
use std::path::PathBuf;

use thiserror::Error;

/// 默认监听地址。
pub const DEFAULT_BIND_ADDR: &str = "0.0.0.0:8787";
/// 默认最大活跃同步组数量。
pub const DEFAULT_MAX_GROUPS: usize = 10;
/// 默认单组最大暂存事件数。
pub const DEFAULT_MAX_STAGED_EVENTS_PER_GROUP: usize = 1000;
/// 默认离线暂存保留时长（7 天，单位毫秒）。
pub const DEFAULT_STAGING_RETENTION_MS: u64 = 7 * 24 * 60 * 60 * 1000;
/// 默认单组最大密文 Blob 占用（512 MiB）。
pub const DEFAULT_MAX_GROUP_BLOB_BYTES: u64 = 512 * 1024 * 1024;
/// 默认实例总密文 Blob 占用（5 GiB）。
pub const DEFAULT_MAX_INSTANCE_BLOB_BYTES: u64 = 5 * 1024 * 1024 * 1024;
/// 默认后台过期清理周期（300 秒）。
pub const DEFAULT_CLEANUP_INTERVAL_SECS: u64 = 300;

/// 配置解析与校验错误。
#[derive(Debug, Error)]
pub enum ConfigError {
    /// 实例连接密码缺失或为空白。
    #[error("实例连接密码不能为空，请通过 ZCLIP_SERVER_INSTANCE_PASSWORD 配置")]
    EmptyInstancePassword,

    /// 环境变量数值解析失败。
    #[error("环境变量 {key} 解析失败: {reason}")]
    InvalidEnvValue {
        /// 出错的环境变量名称。
        key: String,
        /// 错误说明。
        reason: String,
    },

    /// 配额或时间参数非法。
    #[error("配置参数非法: {0}")]
    InvalidConfig(String),
}

/// ZClip 轻量中转服务端配置。
#[derive(Clone, PartialEq, Eq)]
pub struct ServerConfig {
    /// HTTP 与 WebSocket 监听地址（默认 `0.0.0.0:8787`）。
    pub bind_addr: String,
    /// 自建实例连接密码（仅用于接入实例，绝不授予任何同步组权限）。
    pub instance_password: String,
    /// 数据持久化目录；为 `None` 时运行于纯内存 SQLite 与内存 Blob 模式。
    pub data_dir: Option<PathBuf>,
    /// 实例允许暂存的最大活跃同步组数。
    pub max_groups: usize,
    /// 单组允许保留的最大暂存事件数。
    pub max_staged_events_per_group: usize,
    /// 服务端暂存保留上限（毫秒，受事件自身 `expires_at_ms` 进一步收紧）。
    pub staging_retention_ms: u64,
    /// 单组唯一密文 Blob 总字节上限。
    pub max_group_blob_bytes: u64,
    /// 实例全部唯一密文 Blob 总字节上限。
    pub max_instance_blob_bytes: u64,
    /// 后台过期数据与孤儿密文清理间隔（秒）。
    pub cleanup_interval_secs: u64,
}

impl fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerConfig")
            .field("bind_addr", &self.bind_addr)
            .field("instance_password", &"[REDACTED]")
            .field("data_dir", &self.data_dir)
            .field("max_groups", &self.max_groups)
            .field(
                "max_staged_events_per_group",
                &self.max_staged_events_per_group,
            )
            .field("staging_retention_ms", &self.staging_retention_ms)
            .field("max_group_blob_bytes", &self.max_group_blob_bytes)
            .field("max_instance_blob_bytes", &self.max_instance_blob_bytes)
            .field("cleanup_interval_secs", &self.cleanup_interval_secs)
            .finish()
    }
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind_addr: DEFAULT_BIND_ADDR.to_string(),
            instance_password: String::new(),
            data_dir: None,
            max_groups: DEFAULT_MAX_GROUPS,
            max_staged_events_per_group: DEFAULT_MAX_STAGED_EVENTS_PER_GROUP,
            staging_retention_ms: DEFAULT_STAGING_RETENTION_MS,
            max_group_blob_bytes: DEFAULT_MAX_GROUP_BLOB_BYTES,
            max_instance_blob_bytes: DEFAULT_MAX_INSTANCE_BLOB_BYTES,
            cleanup_interval_secs: DEFAULT_CLEANUP_INTERVAL_SECS,
        }
    }
}

impl ServerConfig {
    /// 构造供测试使用的零磁盘内存配置，默认绑定 `127.0.0.1:0`。
    pub fn for_test(instance_password: impl Into<String>) -> Self {
        Self {
            bind_addr: "127.0.0.1:0".to_string(),
            instance_password: instance_password.into(),
            data_dir: None,
            ..Self::default()
        }
    }

    /// 从环境变量 `ZCLIP_SERVER_*` 加载配置并执行完整性校验。
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_env_with(|key| env::var(key).ok())
    }

    /// 通过自定义键值读取器解析配置（便于单元测试无全局环境污染地验证解析逻辑）。
    pub fn from_env_with<F>(get: F) -> Result<Self, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let mut cfg = Self::default();

        if let Some(bind) = non_empty(get("ZCLIP_SERVER_BIND_ADDR")) {
            cfg.bind_addr = bind;
        }
        // 兼容 ZCLIP_SERVER_INSTANCE_PASSWORD 与简写 ZCLIP_SERVER_PASSWORD。
        if let Some(pwd) = non_empty(get("ZCLIP_SERVER_INSTANCE_PASSWORD"))
            .or_else(|| non_empty(get("ZCLIP_SERVER_PASSWORD")))
        {
            cfg.instance_password = pwd;
        }
        if let Some(dir) = non_empty(get("ZCLIP_SERVER_DATA_DIR")) {
            cfg.data_dir = Some(PathBuf::from(dir));
        }
        if let Some(v) = parse_env_number::<usize>(&get, "ZCLIP_SERVER_MAX_GROUPS")? {
            cfg.max_groups = v;
        }
        if let Some(v) =
            parse_env_number::<usize>(&get, "ZCLIP_SERVER_MAX_STAGED_EVENTS_PER_GROUP")?
        {
            cfg.max_staged_events_per_group = v;
        }
        if let Some(v) = parse_env_number::<u64>(&get, "ZCLIP_SERVER_STAGING_RETENTION_MS")? {
            cfg.staging_retention_ms = v;
        }
        if let Some(v) = parse_env_number::<u64>(&get, "ZCLIP_SERVER_MAX_GROUP_BLOB_BYTES")? {
            cfg.max_group_blob_bytes = v;
        }
        if let Some(v) = parse_env_number::<u64>(&get, "ZCLIP_SERVER_MAX_INSTANCE_BLOB_BYTES")? {
            cfg.max_instance_blob_bytes = v;
        }
        if let Some(v) = parse_env_number::<u64>(&get, "ZCLIP_SERVER_CLEANUP_INTERVAL_SECS")? {
            cfg.cleanup_interval_secs = v;
        }

        cfg.validate()?;
        Ok(cfg)
    }

    /// 校验配置合法性，确保实例密码非空且各项配额均大于零。
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.instance_password.trim().is_empty() {
            return Err(ConfigError::EmptyInstancePassword);
        }
        if self.bind_addr.trim().is_empty() {
            return Err(ConfigError::InvalidConfig("监听地址不能为空".to_string()));
        }
        if self.max_groups == 0 {
            return Err(ConfigError::InvalidConfig(
                "max_groups 必须大于 0".to_string(),
            ));
        }
        if self.max_staged_events_per_group == 0 {
            return Err(ConfigError::InvalidConfig(
                "max_staged_events_per_group 必须大于 0".to_string(),
            ));
        }
        if self.staging_retention_ms == 0 {
            return Err(ConfigError::InvalidConfig(
                "staging_retention_ms 必须大于 0".to_string(),
            ));
        }
        if self.max_group_blob_bytes == 0 {
            return Err(ConfigError::InvalidConfig(
                "max_group_blob_bytes 必须大于 0".to_string(),
            ));
        }
        if self.max_instance_blob_bytes < self.max_group_blob_bytes {
            return Err(ConfigError::InvalidConfig(
                "max_instance_blob_bytes 不能小于 max_group_blob_bytes".to_string(),
            ));
        }
        if self.cleanup_interval_secs == 0 {
            return Err(ConfigError::InvalidConfig(
                "cleanup_interval_secs 必须大于 0".to_string(),
            ));
        }
        Ok(())
    }
}

/// 过滤空白环境变量值。
fn non_empty(value: Option<String>) -> Option<String> {
    value.and_then(|v| {
        let trimmed = v.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    })
}

/// 解析数值型环境变量。
fn parse_env_number<T>(
    get: &impl Fn(&str) -> Option<String>,
    key: &str,
) -> Result<Option<T>, ConfigError>
where
    T: std::str::FromStr,
    T::Err: fmt::Display,
{
    match non_empty(get(key)) {
        None => Ok(None),
        Some(raw) => raw
            .parse::<T>()
            .map(Some)
            .map_err(|e| ConfigError::InvalidEnvValue {
                key: key.to_string(),
                reason: e.to_string(),
            }),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    #[test]
    fn default_quotas_and_redacted_debug() {
        let cfg = ServerConfig::for_test("super-secret-pass");
        assert_eq!(cfg.max_groups, 10);
        assert_eq!(cfg.max_staged_events_per_group, 1000);
        assert_eq!(cfg.staging_retention_ms, 7 * 24 * 60 * 60 * 1000);
        assert_eq!(cfg.max_group_blob_bytes, 512 * 1024 * 1024);
        assert_eq!(cfg.max_instance_blob_bytes, 5 * 1024 * 1024 * 1024);
        assert_eq!(cfg.cleanup_interval_secs, 300);

        let debug_text = format!("{cfg:?}");
        assert!(!debug_text.contains("super-secret-pass"));
        assert!(debug_text.contains("[REDACTED]"));
    }

    #[test]
    fn from_env_requires_password_and_parses_overrides() {
        let empty: HashMap<&str, &str> = HashMap::new();
        assert!(matches!(
            ServerConfig::from_env_with(|k| empty.get(k).map(|v| (*v).to_string())),
            Err(ConfigError::EmptyInstancePassword)
        ));

        let mut env_map = HashMap::new();
        env_map.insert("ZCLIP_SERVER_BIND_ADDR", "127.0.0.1:9999");
        env_map.insert("ZCLIP_SERVER_INSTANCE_PASSWORD", "test-pass");
        env_map.insert("ZCLIP_SERVER_DATA_DIR", "/tmp/zclip-data");
        env_map.insert("ZCLIP_SERVER_MAX_GROUPS", "4");
        env_map.insert("ZCLIP_SERVER_MAX_STAGED_EVENTS_PER_GROUP", "250");
        env_map.insert("ZCLIP_SERVER_STAGING_RETENTION_MS", "3600000");
        env_map.insert("ZCLIP_SERVER_MAX_GROUP_BLOB_BYTES", "1048576");
        env_map.insert("ZCLIP_SERVER_MAX_INSTANCE_BLOB_BYTES", "4194304");
        env_map.insert("ZCLIP_SERVER_CLEANUP_INTERVAL_SECS", "60");

        let cfg =
            ServerConfig::from_env_with(|k| env_map.get(k).map(|v| (*v).to_string())).unwrap();
        assert_eq!(cfg.bind_addr, "127.0.0.1:9999");
        assert_eq!(cfg.data_dir, Some(PathBuf::from("/tmp/zclip-data")));
        assert_eq!(cfg.max_groups, 4);
        assert_eq!(cfg.max_staged_events_per_group, 250);
        assert_eq!(cfg.staging_retention_ms, 3_600_000);
        assert_eq!(cfg.max_group_blob_bytes, 1_048_576);
        assert_eq!(cfg.max_instance_blob_bytes, 4_194_304);
        assert_eq!(cfg.cleanup_interval_secs, 60);
    }
}
