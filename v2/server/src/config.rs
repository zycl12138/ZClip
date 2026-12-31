//! 服务端运行配置与环境变量加载模块。
//!
//! 负责管理监听地址、鉴权模式、可信反代 CIDR 与反代密钥、同步组白名单、
//! 实例接入密码（含轮换过渡期旧密码）、数据目录、连接并发配额及各项资源配额，
//! 并严禁在 `Debug` 日志中泄露任何密码或反代密钥。

use std::env;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

use thiserror::Error;
use zclip_protocol::types::{GroupId, DEFAULT_RELAY_MAX_FILE_BYTES};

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
/// 默认单 IP 最大活跃 WebSocket 连接数。
pub const DEFAULT_MAX_WS_PER_IP: usize = 16;
/// 默认单设备最大活跃 WebSocket 连接数。
pub const DEFAULT_MAX_WS_PER_DEVICE: usize = 4;
/// 默认全局并发流式 Blob 上传许可数。
pub const DEFAULT_MAX_CONCURRENT_BLOB_UPLOADS: usize = 4;
/// 默认单次流式 Blob 上传超时时间（秒）。
pub const DEFAULT_BLOB_UPLOAD_TIMEOUT_SECS: u64 = 60;

/// 服务端设备准入鉴权模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMode {
    /// 严格设备白名单模式：无需配置实例密码，仅放行已准入设备、一次性注册码与跨网配对自动准入。
    Allowlist,
    /// 混合模式：已准入设备免密重连，新设备可通过一次性注册码、跨网配对或实例密码准入并自动入白名单。
    Hybrid,
    /// 纯密码模式：每次认证均校验实例密码（或过渡期旧密码），同时仍阻断被吊销设备。
    Password,
}

impl AuthMode {
    /// 返回协议层固定模式字符串（`"allowlist"` / `"hybrid"` / `"password"`）。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allowlist => "allowlist",
            Self::Hybrid => "hybrid",
            Self::Password => "password",
        }
    }

    /// 从环境变量文本解析鉴权模式（不区分大小写）。
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("allowlist") {
            Some(Self::Allowlist)
        } else if trimmed.eq_ignore_ascii_case("hybrid") {
            Some(Self::Hybrid)
        } else if trimmed.eq_ignore_ascii_case("password") {
            Some(Self::Password)
        } else {
            None
        }
    }
}

/// 纯 Rust 无外部依赖 CIDR 网段定义（同时支持 IPv4 与 IPv6 单 IP 及 `/prefix`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpCidr {
    /// 归一化（已清零主机位）后的网络地址。
    network: IpAddr,
    /// 前缀长度（IPv4 为 `0..=32`，IPv6 为 `0..=128`）。
    prefix_len: u8,
}

impl IpCidr {
    /// 解析单个 IP 或 CIDR 字符串（例如 `10.10.10.1`、`10.10.10.0/24`、`::1/128`）。
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("CIDR 不能为空".to_string());
        }

        let (ip_str, prefix_opt) = match trimmed.split_once('/') {
            Some((ip_part, prefix_part)) => (ip_part.trim(), Some(prefix_part.trim())),
            None => (trimmed, None),
        };

        let parsed_ip: IpAddr = ip_str
            .parse()
            .map_err(|e| format!("非法 IP 地址 '{ip_str}': {e}"))?;

        match normalize_ip(parsed_ip) {
            IpAddr::V4(v4) => {
                let prefix_len = match prefix_opt {
                    None => 32,
                    Some(p) => p
                        .parse::<u8>()
                        .map_err(|e| format!("非法 IPv4 前缀长度 '{p}': {e}"))?,
                };
                if prefix_len > 32 {
                    return Err(format!("IPv4 前缀长度 {prefix_len} 超出 0..=32"));
                }
                let mask = ipv4_mask(prefix_len);
                let masked = Ipv4Addr::from(u32::from(v4) & mask);
                Ok(Self {
                    network: IpAddr::V4(masked),
                    prefix_len,
                })
            }
            IpAddr::V6(v6) => {
                let prefix_len = match prefix_opt {
                    None => 128,
                    Some(p) => p
                        .parse::<u8>()
                        .map_err(|e| format!("非法 IPv6 前缀长度 '{p}': {e}"))?,
                };
                if prefix_len > 128 {
                    return Err(format!("IPv6 前缀长度 {prefix_len} 超出 0..=128"));
                }
                let mask = ipv6_mask(prefix_len);
                let masked = Ipv6Addr::from(u128::from(v6) & mask);
                Ok(Self {
                    network: IpAddr::V6(masked),
                    prefix_len,
                })
            }
        }
    }

    /// 判断给定 IP 地址是否落在本 CIDR 网段内（自动兼容 IPv4-mapped IPv6 地址）。
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.network, normalize_ip(ip)) {
            (IpAddr::V4(net), IpAddr::V4(target)) => {
                let mask = ipv4_mask(self.prefix_len);
                (u32::from(target) & mask) == u32::from(net)
            }
            (IpAddr::V6(net), IpAddr::V6(target)) => {
                let mask = ipv6_mask(self.prefix_len);
                (u128::from(target) & mask) == u128::from(net)
            }
            _ => false,
        }
    }
}

/// 解析逗号分隔的 CIDR 列表（忽略首尾空白与空项）。
pub fn parse_cidr_list(raw: &str) -> Result<Vec<IpCidr>, String> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        out.push(IpCidr::parse(trimmed)?);
    }
    Ok(out)
}

/// 配置解析与校验错误。
#[derive(Debug, Error)]
pub enum ConfigError {
    /// Hybrid 或 Password 模式下实例连接密码缺失或为空白。
    #[error("当前鉴权模式下实例连接密码不能为空，请通过 ZCLIP_SERVER_INSTANCE_PASSWORD 配置或切换至 allowlist 模式")]
    EmptyInstancePassword,

    /// 环境变量数值或格式解析失败。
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
    /// 内置 UDP STUN / 地址反射服务监听地址（未设置时默认与 `bind_addr` 相同；为 `None` 时关闭）。
    pub udp_stun_bind_addr: Option<String>,
    /// 对外宣告的公网 UDP STUN / 地址反射地址（容器/NAT 场景下配置，鉴权能力响应优先返回该地址）。
    pub public_stun_addr: Option<String>,
    /// 服务端设备准入鉴权模式（`allowlist` / `hybrid` / `password`）。
    pub auth_mode: AuthMode,
    /// 自建实例连接密码（仅用于接入实例，绝不授予任何同步组权限；`allowlist` 模式允许为空）。
    pub instance_password: String,
    /// 密码轮换过渡期旧密码（配置后在过渡窗口内同时接受新旧密码的零明文证明）。
    pub instance_password_previous: Option<String>,
    /// 可信反向代理来源网段列表（默认空，不信任任何代理头）。
    pub trusted_proxies: Vec<IpCidr>,
    /// 可选反代双因子鉴权密钥（与 `trusted_proxies` 联合校验 `x-zclip-proxy-auth`）。
    pub proxy_secret: Option<String>,
    /// 可选允许接入的同步组白名单（配置后仅放行列表内的 `GroupId`）。
    pub allowed_groups: Option<Vec<GroupId>>,
    /// 是否允许已授权老设备通过跨网配对引导单次自动准入 1 台新设备（默认 `true`）。
    pub allow_peer_invite_enroll: bool,
    /// 单源 IP 最大活跃 WebSocket 连接数（默认 16）。
    pub max_ws_per_ip: usize,
    /// 单设备最大活跃 WebSocket 连接数（默认 4）。
    pub max_ws_per_device: usize,
    /// 全局并发流式密文 Blob 上传上限（默认 4）。
    pub max_concurrent_blob_uploads: usize,
    /// 单次流式密文 Blob 上传超时时间（默认 60 秒）。
    pub blob_upload_timeout_secs: u64,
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
    /// 跨网中转单次文件分块暂存总大小上限（默认 50 MiB）。
    pub max_relay_file_bytes: u64,
    /// 后台过期数据与孤儿密文清理间隔（秒）。
    pub cleanup_interval_secs: u64,
}

impl fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerConfig")
            .field("bind_addr", &self.bind_addr)
            .field("udp_stun_bind_addr", &self.udp_stun_bind_addr)
            .field("public_stun_addr", &self.public_stun_addr)
            .field("auth_mode", &self.auth_mode)
            .field("instance_password", &"[REDACTED]")
            .field(
                "instance_password_previous",
                &self
                    .instance_password_previous
                    .as_ref()
                    .map(|_| "[REDACTED]"),
            )
            .field("trusted_proxies", &self.trusted_proxies)
            .field(
                "proxy_secret",
                &self.proxy_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("allowed_groups", &self.allowed_groups)
            .field("allow_peer_invite_enroll", &self.allow_peer_invite_enroll)
            .field("max_ws_per_ip", &self.max_ws_per_ip)
            .field("max_ws_per_device", &self.max_ws_per_device)
            .field(
                "max_concurrent_blob_uploads",
                &self.max_concurrent_blob_uploads,
            )
            .field("blob_upload_timeout_secs", &self.blob_upload_timeout_secs)
            .field("data_dir", &self.data_dir)
            .field("max_groups", &self.max_groups)
            .field(
                "max_staged_events_per_group",
                &self.max_staged_events_per_group,
            )
            .field("staging_retention_ms", &self.staging_retention_ms)
            .field("max_group_blob_bytes", &self.max_group_blob_bytes)
            .field("max_instance_blob_bytes", &self.max_instance_blob_bytes)
            .field("max_relay_file_bytes", &self.max_relay_file_bytes)
            .field("cleanup_interval_secs", &self.cleanup_interval_secs)
            .finish()
    }
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind_addr: DEFAULT_BIND_ADDR.to_string(),
            udp_stun_bind_addr: Some(DEFAULT_BIND_ADDR.to_string()),
            public_stun_addr: None,
            auth_mode: AuthMode::Allowlist,
            instance_password: String::new(),
            instance_password_previous: None,
            trusted_proxies: Vec::new(),
            proxy_secret: None,
            allowed_groups: None,
            allow_peer_invite_enroll: true,
            max_ws_per_ip: DEFAULT_MAX_WS_PER_IP,
            max_ws_per_device: DEFAULT_MAX_WS_PER_DEVICE,
            max_concurrent_blob_uploads: DEFAULT_MAX_CONCURRENT_BLOB_UPLOADS,
            blob_upload_timeout_secs: DEFAULT_BLOB_UPLOAD_TIMEOUT_SECS,
            data_dir: None,
            max_groups: DEFAULT_MAX_GROUPS,
            max_staged_events_per_group: DEFAULT_MAX_STAGED_EVENTS_PER_GROUP,
            staging_retention_ms: DEFAULT_STAGING_RETENTION_MS,
            max_group_blob_bytes: DEFAULT_MAX_GROUP_BLOB_BYTES,
            max_instance_blob_bytes: DEFAULT_MAX_INSTANCE_BLOB_BYTES,
            max_relay_file_bytes: DEFAULT_RELAY_MAX_FILE_BYTES,
            cleanup_interval_secs: DEFAULT_CLEANUP_INTERVAL_SECS,
        }
    }
}

impl ServerConfig {
    /// 构造供测试使用的零磁盘内存配置，默认 `Hybrid` 鉴权模式并绑定 `127.0.0.1:0`。
    pub fn for_test(instance_password: impl Into<String>) -> Self {
        Self {
            bind_addr: "127.0.0.1:0".to_string(),
            udp_stun_bind_addr: Some("127.0.0.1:0".to_string()),
            auth_mode: AuthMode::Hybrid,
            instance_password: instance_password.into(),
            data_dir: None,
            ..Self::default()
        }
    }

    /// 构造供测试使用的纯白名单零磁盘内存配置（无需实例密码）。
    pub fn for_test_allowlist() -> Self {
        Self {
            bind_addr: "127.0.0.1:0".to_string(),
            udp_stun_bind_addr: Some("127.0.0.1:0".to_string()),
            auth_mode: AuthMode::Allowlist,
            instance_password: String::new(),
            data_dir: None,
            ..Self::default()
        }
    }

    /// 判断目标同步组是否被当前实例允许接入（未配置 `allowed_groups` 时默认放行）。
    pub fn is_group_allowed(&self, group_id: GroupId) -> bool {
        self.allowed_groups
            .as_ref()
            .map_or(true, |groups| groups.contains(&group_id))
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
        // 未设置 ZCLIP_SERVER_UDP_BIND_ADDR 时默认复用 bind_addr；设为 off/none/disabled 时关闭。
        cfg.udp_stun_bind_addr = match non_empty(get("ZCLIP_SERVER_UDP_BIND_ADDR")) {
            None => Some(cfg.bind_addr.clone()),
            Some(raw) if is_disabled_literal(&raw) => None,
            Some(addr) => Some(addr),
        };
        if let Some(pub_stun) = non_empty(get("ZCLIP_SERVER_PUBLIC_STUN_ADDR")) {
            cfg.public_stun_addr = Some(pub_stun);
        }
        // 兼容 ZCLIP_SERVER_INSTANCE_PASSWORD 与简写 ZCLIP_SERVER_PASSWORD。
        if let Some(pwd) = non_empty(get("ZCLIP_SERVER_INSTANCE_PASSWORD"))
            .or_else(|| non_empty(get("ZCLIP_SERVER_PASSWORD")))
        {
            cfg.instance_password = pwd;
        }
        if let Some(prev_pwd) = non_empty(get("ZCLIP_SERVER_PASSWORD_PREVIOUS")) {
            cfg.instance_password_previous = Some(prev_pwd);
        }
        // 鉴权模式：显式指定按指定解析；未指定时有密码默认 hybrid，无密码默认 allowlist。
        cfg.auth_mode = match non_empty(get("ZCLIP_SERVER_AUTH_MODE")) {
            Some(raw) => AuthMode::parse(&raw).ok_or_else(|| ConfigError::InvalidEnvValue {
                key: "ZCLIP_SERVER_AUTH_MODE".to_string(),
                reason: format!("不支持的鉴权模式 '{raw}'，允许值为 allowlist / hybrid / password"),
            })?,
            None => {
                if cfg.instance_password.trim().is_empty() {
                    AuthMode::Allowlist
                } else {
                    AuthMode::Hybrid
                }
            }
        };
        if let Some(raw_proxies) = non_empty(get("ZCLIP_SERVER_TRUSTED_PROXIES")) {
            cfg.trusted_proxies =
                parse_cidr_list(&raw_proxies).map_err(|reason| ConfigError::InvalidEnvValue {
                    key: "ZCLIP_SERVER_TRUSTED_PROXIES".to_string(),
                    reason,
                })?;
        }
        if let Some(secret) = non_empty(get("ZCLIP_SERVER_PROXY_SECRET")) {
            cfg.proxy_secret = Some(secret);
        }
        if let Some(raw_groups) = non_empty(get("ZCLIP_SERVER_ALLOWED_GROUPS")) {
            let mut groups = Vec::new();
            for part in raw_groups.split(',') {
                let trimmed = part.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let gid =
                    GroupId::from_hex(trimmed).ok_or_else(|| ConfigError::InvalidEnvValue {
                        key: "ZCLIP_SERVER_ALLOWED_GROUPS".to_string(),
                        reason: format!("非法同步组十六进制标识 '{trimmed}'（应为 32 位十六进制）"),
                    })?;
                if !groups.contains(&gid) {
                    groups.push(gid);
                }
            }
            if !groups.is_empty() {
                cfg.allowed_groups = Some(groups);
            }
        }
        if let Some(raw_bool) = non_empty(get("ZCLIP_SERVER_ALLOW_PEER_INVITE_ENROLL")) {
            cfg.allow_peer_invite_enroll =
                parse_bool_literal(&raw_bool).ok_or_else(|| ConfigError::InvalidEnvValue {
                    key: "ZCLIP_SERVER_ALLOW_PEER_INVITE_ENROLL".to_string(),
                    reason: format!("非法布尔值 '{raw_bool}'"),
                })?;
        }
        if let Some(v) = parse_env_number::<usize>(&get, "ZCLIP_SERVER_MAX_WS_PER_IP")? {
            cfg.max_ws_per_ip = v;
        }
        if let Some(v) = parse_env_number::<usize>(&get, "ZCLIP_SERVER_MAX_WS_PER_DEVICE")? {
            cfg.max_ws_per_device = v;
        }
        if let Some(v) =
            parse_env_number::<usize>(&get, "ZCLIP_SERVER_MAX_CONCURRENT_BLOB_UPLOADS")?
        {
            cfg.max_concurrent_blob_uploads = v;
        }
        if let Some(v) = parse_env_number::<u64>(&get, "ZCLIP_SERVER_BLOB_UPLOAD_TIMEOUT_SECS")? {
            cfg.blob_upload_timeout_secs = v;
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
        if let Some(v) = parse_env_number::<u64>(&get, "ZCLIP_SERVER_MAX_RELAY_FILE_BYTES")? {
            cfg.max_relay_file_bytes = v;
        }
        if let Some(v) = parse_env_number::<u64>(&get, "ZCLIP_SERVER_CLEANUP_INTERVAL_SECS")? {
            cfg.cleanup_interval_secs = v;
        }

        cfg.validate()?;
        Ok(cfg)
    }

    /// 校验配置合法性，确保非 `Allowlist` 模式下实例密码非空且各项配额与并发参数均大于零。
    pub fn validate(&self) -> Result<(), ConfigError> {
        if matches!(self.auth_mode, AuthMode::Hybrid | AuthMode::Password)
            && self.instance_password.trim().is_empty()
        {
            return Err(ConfigError::EmptyInstancePassword);
        }
        if self.bind_addr.trim().is_empty() {
            return Err(ConfigError::InvalidConfig("监听地址不能为空".to_string()));
        }
        if let Some(ref udp_addr) = self.udp_stun_bind_addr {
            if udp_addr.trim().is_empty() {
                return Err(ConfigError::InvalidConfig(
                    "udp_stun_bind_addr 不能为空字符串".to_string(),
                ));
            }
        }
        if let Some(ref pub_stun) = self.public_stun_addr {
            if pub_stun.trim().is_empty() {
                return Err(ConfigError::InvalidConfig(
                    "public_stun_addr 不能为空字符串".to_string(),
                ));
            }
        }
        if self.max_ws_per_ip == 0 {
            return Err(ConfigError::InvalidConfig(
                "max_ws_per_ip 必须大于 0".to_string(),
            ));
        }
        if self.max_ws_per_device == 0 {
            return Err(ConfigError::InvalidConfig(
                "max_ws_per_device 必须大于 0".to_string(),
            ));
        }
        if self.max_concurrent_blob_uploads == 0 {
            return Err(ConfigError::InvalidConfig(
                "max_concurrent_blob_uploads 必须大于 0".to_string(),
            ));
        }
        if self.blob_upload_timeout_secs == 0 {
            return Err(ConfigError::InvalidConfig(
                "blob_upload_timeout_secs 必须大于 0".to_string(),
            ));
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
        if self.staging_retention_ms == 0 || self.staging_retention_ms > i64::MAX as u64 {
            return Err(ConfigError::InvalidConfig(
                "staging_retention_ms 必须在 1..=i64::MAX 范围内".to_string(),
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
        if self.max_relay_file_bytes == 0 {
            return Err(ConfigError::InvalidConfig(
                "max_relay_file_bytes 必须大于 0".to_string(),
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

/// 将 IPv4-mapped IPv6 地址（如 `::ffff:127.0.0.1`）归一化为 IPv4，确保双栈监听下 CIDR 匹配一致。
fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        other => other,
    }
}

/// 计算 IPv4 CIDR 位掩码（`0..=32`）。
fn ipv4_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        !0u32 << (32 - prefix_len)
    }
}

/// 计算 IPv6 CIDR 位掩码（`0..=128`）。
fn ipv6_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else {
        !0u128 << (128 - prefix_len)
    }
}

/// 判断字符串是否为显式关闭开关字面量（不区分大小写）。
fn is_disabled_literal(value: &str) -> bool {
    value.eq_ignore_ascii_case("off")
        || value.eq_ignore_ascii_case("none")
        || value.eq_ignore_ascii_case("disabled")
}

/// 解析常见布尔环境变量字面量（`true`/`1`/`yes`/`on` 或 `false`/`0`/`no`/`off`）。
fn parse_bool_literal(value: &str) -> Option<bool> {
    let v = value.trim();
    if v.eq_ignore_ascii_case("true")
        || v == "1"
        || v.eq_ignore_ascii_case("yes")
        || v.eq_ignore_ascii_case("on")
    {
        Some(true)
    } else if v.eq_ignore_ascii_case("false")
        || v == "0"
        || v.eq_ignore_ascii_case("no")
        || v.eq_ignore_ascii_case("off")
    {
        Some(false)
    } else {
        None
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
        let mut cfg = ServerConfig::for_test("super-secret-pass");
        cfg.instance_password_previous = Some("old-rotation-secret".to_string());
        cfg.proxy_secret = Some("bastion-proxy-secret".to_string());
        assert_eq!(cfg.auth_mode, AuthMode::Hybrid);
        assert_eq!(cfg.max_groups, 10);
        assert_eq!(cfg.max_staged_events_per_group, 1000);
        assert_eq!(cfg.staging_retention_ms, 7 * 24 * 60 * 60 * 1000);
        assert_eq!(cfg.max_group_blob_bytes, 512 * 1024 * 1024);
        assert_eq!(cfg.max_instance_blob_bytes, 5 * 1024 * 1024 * 1024);
        assert_eq!(cfg.max_relay_file_bytes, DEFAULT_RELAY_MAX_FILE_BYTES);
        assert_eq!(cfg.udp_stun_bind_addr.as_deref(), Some("127.0.0.1:0"));
        assert_eq!(cfg.cleanup_interval_secs, 300);
        assert_eq!(cfg.max_ws_per_ip, 16);
        assert_eq!(cfg.max_ws_per_device, 4);
        assert_eq!(cfg.max_concurrent_blob_uploads, 4);
        assert_eq!(cfg.blob_upload_timeout_secs, 60);
        assert!(cfg.allow_peer_invite_enroll);

        let debug_text = format!("{cfg:?}");
        assert!(!debug_text.contains("super-secret-pass"));
        assert!(!debug_text.contains("old-rotation-secret"));
        assert!(!debug_text.contains("bastion-proxy-secret"));
        assert!(debug_text.contains("[REDACTED]"));
    }

    #[test]
    fn auth_mode_auto_selection_and_validation() {
        // 未配置密码且未指定模式时默认 allowlist，可直接通过校验无需实例密码。
        let empty: HashMap<&str, &str> = HashMap::new();
        let allowlist_cfg =
            ServerConfig::from_env_with(|k| empty.get(k).map(|v| (*v).to_string())).unwrap();
        assert_eq!(allowlist_cfg.auth_mode, AuthMode::Allowlist);
        assert!(allowlist_cfg.instance_password.is_empty());

        // 显式指定 hybrid 或 password 但缺少密码必须报错。
        for mode in ["hybrid", "password"] {
            let mut m = HashMap::new();
            m.insert("ZCLIP_SERVER_AUTH_MODE", mode);
            assert!(matches!(
                ServerConfig::from_env_with(|k| m.get(k).map(|v| (*v).to_string())),
                Err(ConfigError::EmptyInstancePassword)
            ));
        }

        // 配置密码且未指定模式时自动推导为 hybrid。
        let mut with_pwd = HashMap::new();
        with_pwd.insert("ZCLIP_SERVER_INSTANCE_PASSWORD", "test-pass");
        let hybrid_cfg =
            ServerConfig::from_env_with(|k| with_pwd.get(k).map(|v| (*v).to_string())).unwrap();
        assert_eq!(hybrid_cfg.auth_mode, AuthMode::Hybrid);
    }

    #[test]
    fn ip_cidr_parsing_and_matching() {
        let list =
            parse_cidr_list("10.10.10.1, 10.10.20.0/24, 100.64.0.0/10, ::1/128, fd00::/8").unwrap();
        assert_eq!(list.len(), 5);

        assert!(list[0].contains("10.10.10.1".parse().unwrap()));
        assert!(!list[0].contains("10.10.10.2".parse().unwrap()));
        assert!(list[1].contains("10.10.20.99".parse().unwrap()));
        assert!(!list[1].contains("10.10.21.1".parse().unwrap()));
        assert!(list[2].contains("100.100.1.2".parse().unwrap()));
        assert!(!list[2].contains("100.128.0.1".parse().unwrap()));
        assert!(list[3].contains("::1".parse().unwrap()));
        assert!(!list[3].contains("::2".parse().unwrap()));
        assert!(list[4].contains("fd12:3456::1".parse().unwrap()));
        // IPv4-mapped IPv6 地址应自动匹配 IPv4 CIDR。
        assert!(list[0].contains("::ffff:10.10.10.1".parse().unwrap()));

        assert!(IpCidr::parse("10.0.0.1/33").is_err());
        assert!(IpCidr::parse("::1/129").is_err());
    }

    #[test]
    fn from_env_parses_all_security_and_quota_overrides() {
        let g1 = GroupId::random();
        let g2 = GroupId::random();
        let groups_csv = format!("{}, {}", g1.to_hex(), g2.to_hex());

        let mut env_map = HashMap::new();
        env_map.insert("ZCLIP_SERVER_BIND_ADDR", "127.0.0.1:9999");
        env_map.insert("ZCLIP_SERVER_AUTH_MODE", "password");
        env_map.insert("ZCLIP_SERVER_INSTANCE_PASSWORD", "test-pass");
        env_map.insert("ZCLIP_SERVER_PASSWORD_PREVIOUS", "old-pass");
        env_map.insert("ZCLIP_SERVER_TRUSTED_PROXIES", "10.10.10.1/32,127.0.0.1");
        env_map.insert("ZCLIP_SERVER_PROXY_SECRET", "proxy-sec-123");
        env_map.insert("ZCLIP_SERVER_ALLOWED_GROUPS", groups_csv.as_str());
        env_map.insert("ZCLIP_SERVER_ALLOW_PEER_INVITE_ENROLL", "false");
        env_map.insert("ZCLIP_SERVER_MAX_WS_PER_IP", "8");
        env_map.insert("ZCLIP_SERVER_MAX_WS_PER_DEVICE", "2");
        env_map.insert("ZCLIP_SERVER_MAX_CONCURRENT_BLOB_UPLOADS", "6");
        env_map.insert("ZCLIP_SERVER_BLOB_UPLOAD_TIMEOUT_SECS", "45");
        env_map.insert("ZCLIP_SERVER_DATA_DIR", "/tmp/zclip-data");
        env_map.insert("ZCLIP_SERVER_MAX_GROUPS", "4");
        env_map.insert("ZCLIP_SERVER_MAX_STAGED_EVENTS_PER_GROUP", "250");
        env_map.insert("ZCLIP_SERVER_STAGING_RETENTION_MS", "3600000");
        env_map.insert("ZCLIP_SERVER_MAX_GROUP_BLOB_BYTES", "1048576");
        env_map.insert("ZCLIP_SERVER_MAX_INSTANCE_BLOB_BYTES", "4194304");
        env_map.insert("ZCLIP_SERVER_MAX_RELAY_FILE_BYTES", "10485760");
        env_map.insert("ZCLIP_SERVER_CLEANUP_INTERVAL_SECS", "60");

        let cfg =
            ServerConfig::from_env_with(|k| env_map.get(k).map(|v| (*v).to_string())).unwrap();
        assert_eq!(cfg.bind_addr, "127.0.0.1:9999");
        assert_eq!(cfg.auth_mode, AuthMode::Password);
        assert_eq!(cfg.instance_password_previous.as_deref(), Some("old-pass"));
        assert_eq!(cfg.trusted_proxies.len(), 2);
        assert_eq!(cfg.proxy_secret.as_deref(), Some("proxy-sec-123"));
        assert!(cfg.is_group_allowed(g1));
        assert!(cfg.is_group_allowed(g2));
        assert!(!cfg.is_group_allowed(GroupId::random()));
        assert!(!cfg.allow_peer_invite_enroll);
        assert_eq!(cfg.max_ws_per_ip, 8);
        assert_eq!(cfg.max_ws_per_device, 2);
        assert_eq!(cfg.max_concurrent_blob_uploads, 6);
        assert_eq!(cfg.blob_upload_timeout_secs, 45);
        assert_eq!(cfg.udp_stun_bind_addr.as_deref(), Some("127.0.0.1:9999"));
        assert_eq!(cfg.data_dir, Some(PathBuf::from("/tmp/zclip-data")));
        assert_eq!(cfg.max_groups, 4);
        assert_eq!(cfg.max_staged_events_per_group, 250);
        assert_eq!(cfg.staging_retention_ms, 3_600_000);
        assert_eq!(cfg.max_group_blob_bytes, 1_048_576);
        assert_eq!(cfg.max_instance_blob_bytes, 4_194_304);
        assert_eq!(cfg.max_relay_file_bytes, 10_485_760);
        assert_eq!(cfg.cleanup_interval_secs, 60);
    }

    #[test]
    fn from_env_udp_stun_disable_and_max_relay_file_validation() {
        for disabled in ["off", "OFF", "none", "None", "disabled", "DISABLED"] {
            let mut env_map = HashMap::new();
            env_map.insert("ZCLIP_SERVER_INSTANCE_PASSWORD", "test-pass");
            env_map.insert("ZCLIP_SERVER_UDP_BIND_ADDR", disabled);
            let cfg =
                ServerConfig::from_env_with(|k| env_map.get(k).map(|v| (*v).to_string())).unwrap();
            assert_eq!(cfg.udp_stun_bind_addr, None);
        }

        let mut custom_udp = HashMap::new();
        custom_udp.insert("ZCLIP_SERVER_INSTANCE_PASSWORD", "test-pass");
        custom_udp.insert("ZCLIP_SERVER_UDP_BIND_ADDR", "0.0.0.0:3478");
        let cfg =
            ServerConfig::from_env_with(|k| custom_udp.get(k).map(|v| (*v).to_string())).unwrap();
        assert_eq!(cfg.udp_stun_bind_addr.as_deref(), Some("0.0.0.0:3478"));

        let mut zero_file = HashMap::new();
        zero_file.insert("ZCLIP_SERVER_INSTANCE_PASSWORD", "test-pass");
        zero_file.insert("ZCLIP_SERVER_MAX_RELAY_FILE_BYTES", "0");
        assert!(matches!(
            ServerConfig::from_env_with(|k| zero_file.get(k).map(|v| (*v).to_string())),
            Err(ConfigError::InvalidConfig(_))
        ));

        let mut pub_stun_env = HashMap::new();
        pub_stun_env.insert("ZCLIP_SERVER_INSTANCE_PASSWORD", "test-pass");
        pub_stun_env.insert("ZCLIP_SERVER_PUBLIC_STUN_ADDR", "relay.example.com:8787");
        let cfg =
            ServerConfig::from_env_with(|k| pub_stun_env.get(k).map(|v| (*v).to_string())).unwrap();
        assert_eq!(
            cfg.public_stun_addr.as_deref(),
            Some("relay.example.com:8787")
        );

        let mut huge_retention = ServerConfig::for_test("test-pass");
        huge_retention.staging_retention_ms = (i64::MAX as u64) + 1;
        assert!(matches!(
            huge_retention.validate(),
            Err(ConfigError::InvalidConfig(_))
        ));
    }
}
