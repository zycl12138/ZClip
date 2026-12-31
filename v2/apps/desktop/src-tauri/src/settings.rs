//! 桌面端偏好设置的加密私有持久化模块。
//!
//! 安全约束：
//! - 使用设备主密钥派生专用 `LocalStorageCipher` 加密规范 CBOR 后原子落盘，
//!   磁盘中绝不出现中转连接密码或配置明文；
//! - Unix 平台强制目录 `0700`、文件 `0600`，加载前校验权限与 AEAD 完整性；
//! - 自定义 `Debug` 实现始终脱敏 `relay_password`，杜绝凭据进入任何日志。

use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use zclip_clipboard::default_excluded_apps;
use zclip_core::SecretGuardPolicy;
use zclip_crypto::auth::{format_server_pubkey_short_fingerprint, parse_server_pubkey_hex};
use zclip_crypto::canonical::{from_canonical_cbor, to_canonical_cbor};
use zclip_crypto::e2ee::LocalStorageCipher;
use zclip_crypto::{random_bytes, CryptoError};

use crate::sleep::{QuickWindowSleepMode, DEFAULT_QUICK_SLEEP_SECS};

/// 偏好文件 AAD 上下文绑定，防止与其它加密文件混用替换。
const SETTINGS_AAD: &[u8] = b"zclip:desktop:settings:v1";

/// 偏好文件当前格式版本号。
const SETTINGS_VERSION: u64 = 1;

/// 默认全局唤出快捷键（macOS 为 `Cmd+Shift+V`，Windows/Linux 为 `Ctrl+Shift+V`）。
pub const DEFAULT_QUICK_SHORTCUT: &str = "CommandOrControl+Shift+V";

/// 桌面端主题模式。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemeMode {
    /// 跟随操作系统外观设置。
    #[default]
    System,
    /// 浅色主题。
    Light,
    /// 深色主题。
    Dark,
}

/// 默认自动清理保留的最大未收藏历史条数。
pub const DEFAULT_MAX_HISTORY_ITEMS: usize = 500;

/// 默认自动清理保留的最长历史天数。
pub const DEFAULT_MAX_HISTORY_DAYS: u32 = 30;

/// 默认本地加密文件缓存配额上限（MiB）。
pub const DEFAULT_MAX_CACHE_MB: u64 = 1024;

/// 默认跨网经中转自动下载文件的大小阈值（MiB，超过则按需点击下载）。
pub const DEFAULT_AUTO_DOWNLOAD_RELAY_FILE_MB: u64 = 2;

/// 默认背景通透度（0 完全不透明，100 为系统材质最大通透）。
pub const DEFAULT_WINDOW_TRANSLUCENCY: u8 = 100;

/// 默认边缘吸附悬停展开延迟（毫秒）。
pub const DEFAULT_HOVER_EXPAND_DELAY_MS: u32 = 140;

/// 默认边缘吸附鼠标离开自动收起延迟（毫秒）。
pub const DEFAULT_LEAVE_COLLAPSE_DELAY_MS: u32 = 320;

/// 默认边缘收起把手宽度（像素，支持 6 或 10）。
pub const DEFAULT_COLLAPSED_STRIP_WIDTH: u8 = 6;

/// 默认快捷浮窗展开宽度（逻辑像素）。
pub const DEFAULT_QUICK_WIDTH: u16 = 380;

/// 默认快捷浮窗展开高度（逻辑像素）。
pub const DEFAULT_QUICK_HEIGHT: u16 = 520;

/// 默认 OTP 一次性验证码自动焚毁秒数（60 秒；0 表示关闭）。
pub const DEFAULT_OTP_AUTO_EXPIRE_SECS: u32 = 60;

/// 默认自动检查更新周期（分钟，10 分钟）。
pub const DEFAULT_UPDATE_CHECK_INTERVAL_MINUTES: u64 = 10;

/// 默认更新源模式（优先国内镜像加速，失败自动回退 GitHub 直连）。
pub const DEFAULT_UPDATE_MIRROR_MODE: &str = "auto";

/// 返回默认开启的布尔值（供 serde 向下兼容反序列化旧配置使用）。
fn default_true() -> bool {
    true
}

/// 返回默认窗口背景通透度。
fn default_window_translucency() -> u8 {
    DEFAULT_WINDOW_TRANSLUCENCY
}

/// 返回默认吸附边（右侧）。
fn default_dock_side() -> String {
    "right".to_string()
}

/// 返回默认悬停展开延迟（毫秒）。
fn default_hover_expand_delay_ms() -> u32 {
    DEFAULT_HOVER_EXPAND_DELAY_MS
}

/// 返回默认离开收起延迟（毫秒）。
fn default_leave_collapse_delay_ms() -> u32 {
    DEFAULT_LEAVE_COLLAPSE_DELAY_MS
}

/// 返回默认边缘收起条宽度。
fn default_collapsed_strip_width() -> u8 {
    DEFAULT_COLLAPSED_STRIP_WIDTH
}

/// 返回默认快捷浮窗展开宽度。
fn default_quick_width() -> u16 {
    DEFAULT_QUICK_WIDTH
}

/// 返回默认快捷浮窗展开高度。
fn default_quick_height() -> u16 {
    DEFAULT_QUICK_HEIGHT
}

/// 返回默认历史保留条数。
fn default_max_history_items() -> usize {
    DEFAULT_MAX_HISTORY_ITEMS
}

/// 返回默认历史保留天数。
fn default_max_history_days() -> u32 {
    DEFAULT_MAX_HISTORY_DAYS
}

/// 返回默认缓存上限（MiB）。
fn default_max_cache_mb() -> u64 {
    DEFAULT_MAX_CACHE_MB
}

/// 返回默认跨网自动下载阈值（MiB）。
fn default_auto_download_relay_file_mb() -> u64 {
    DEFAULT_AUTO_DOWNLOAD_RELAY_FILE_MB
}

/// 返回默认敏感凭据守卫策略（仅存本机加密库，绝不跨设备外发）。
fn default_secret_guard_policy() -> SecretGuardPolicy {
    SecretGuardPolicy::LocalOnly
}

/// 返回默认 OTP 一次性验证码自动焚毁秒数。
fn default_otp_auto_expire_secs() -> u32 {
    DEFAULT_OTP_AUTO_EXPIRE_SECS
}

/// 返回默认自动检查更新间隔（分钟）。
fn default_update_check_interval_minutes() -> u64 {
    DEFAULT_UPDATE_CHECK_INTERVAL_MINUTES
}

/// 返回默认更新加速源模式（`"auto"`）。
fn default_update_mirror_mode() -> String {
    DEFAULT_UPDATE_MIRROR_MODE.to_string()
}

/// 规范化自动检查更新间隔（0 回退默认值 10 分钟，有效范围 5..=1440 分钟）。
pub fn normalize_update_check_interval_minutes(minutes: u64) -> u64 {
    if minutes == 0 {
        return DEFAULT_UPDATE_CHECK_INTERVAL_MINUTES;
    }
    minutes.clamp(5, 1440)
}

/// 判断更新加速源模式是否合法（仅允许 `"auto"` / `"direct"` / `"custom"`）。
pub fn is_valid_update_mirror_mode(mode: &str) -> bool {
    matches!(mode, "auto" | "direct" | "custom")
}

/// 校验并规范化已读更新亮点版本号（去除前导 `v`，限制长度与安全字符集）。
pub fn normalize_last_seen_version_opt(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    if trimmed.is_empty() || trimmed.len() > 32 {
        return None;
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'+')
    {
        return None;
    }
    Some(trimmed.to_string())
}

/// 校验并规范化自定义 GitHub 更新镜像前缀地址。
///
/// 空串表示清空自定义镜像；非空值必须是合法 `https://` 地址，
/// 禁止携带账号密码、查询参数、锚点或空白字符，统一归一化为单斜杠 `/` 结尾。
pub fn normalize_update_mirror_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.len() > 256 || trimmed.chars().any(char::is_whitespace) {
        return Err("镜像地址格式无效（长度超限或包含空白字符）".to_string());
    }
    let parsed = url::Url::parse(trimmed)
        .map_err(|_| "镜像地址格式无效，请输入完整的 https:// 网址".to_string())?;
    if parsed.scheme() != "https" {
        return Err("出于安全考虑，自定义更新镜像仅支持 https:// 协议".to_string());
    }
    if parsed.host_str().map(str::is_empty).unwrap_or(true) {
        return Err("镜像地址缺少有效域名".to_string());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("镜像地址不能包含账号密码".to_string());
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("镜像前缀不需要包含查询参数或锚点".to_string());
    }
    let mut normalized = parsed.as_str().to_string();
    while normalized.ends_with('/') {
        normalized.pop();
    }
    normalized.push('/');
    Ok(normalized)
}

/// 返回默认备用公共 STUN 服务器列表。
pub fn default_stun_servers() -> Vec<String> {
    vec![
        "stun.cloudflare.com:3478".to_string(),
        "stun.l.google.com:19302".to_string(),
    ]
}

/// 桌面端完整持久化设置结构。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopSettings {
    /// 配置格式版本号。
    pub version: u64,
    /// 本机在设备组中展示的名称。
    pub device_name: String,
    /// 外观主题模式（浅色 / 深色 / 跟随系统）。
    pub theme: ThemeMode,
    /// 毛玻璃背景总开关（第一版遵循减法原则，不提供逐窗通透度滑杆）。
    pub glass_enabled: bool,
    /// 唤出或收起快捷浮窗的全局快捷键。
    pub quick_shortcut: String,
    /// 快捷浮窗是否默认保持固定态。
    pub quick_pinned: bool,
    /// 快捷浮窗隐藏后自动销毁 WebView 的等待秒数（默认 300 秒；为 0 表示立即释放）。
    pub quick_sleep_secs: u64,
    /// 是否启用常驻秒开模式（为 `true` 时对应 `QuickWindowSleepMode::KeepWarm`）。
    pub quick_keep_warm: bool,
    /// 可选的远程自建密文中转服务器地址。
    pub relay_server_url: Option<String>,
    /// 可选的远程中转服务访问密码或一次性注册码（严禁明文落盘或写入日志；白名单模式入组后可留空）。
    pub relay_password: Option<String>,
    /// 可选的已钉扎远程中转服务端长期 Ed25519 公钥（64 位小写十六进制；兼容旧版配置默认 `None`）。
    #[serde(default)]
    pub relay_server_pubkey: Option<String>,
    /// 是否开启登录时静默后台自启动。
    #[serde(default)]
    pub auto_start: bool,
    /// 是否开启脱敏系统通知（收到新文件或设备入组时提示，绝不含明文正文）。
    #[serde(default = "default_true")]
    pub notifications_enabled: bool,
    /// 自动跳过采集的应用黑名单（不区分大小写子串匹配，默认屏蔽常见密码管理器）。
    #[serde(default = "default_excluded_apps")]
    pub excluded_apps: Vec<String>,
    /// 自动清理保留的最大未收藏历史条数（0 表示不限）。
    #[serde(default = "default_max_history_items")]
    pub max_history_items: usize,
    /// 自动清理保留的最大未收藏历史天数（0 表示不限）。
    #[serde(default = "default_max_history_days")]
    pub max_history_days: u32,
    /// 本地加密文件密文仓磁盘缓存配额上限（MiB）。
    #[serde(default = "default_max_cache_mb")]
    pub max_cache_mb: u64,
    /// 是否启用跨网纯 Rust QUIC P2P UDP 打洞直连。
    #[serde(default = "default_true")]
    pub p2p_enabled: bool,
    /// 备用公共 STUN 服务器列表（用于辅助检测 NAT 类型，格式 `host:port`）。
    #[serde(default = "default_stun_servers")]
    pub stun_servers: Vec<String>,
    /// 经远程中转接收到文件时的自动下载体积阈值（MiB，超过则显示“点击下载”按需拉取）。
    #[serde(default = "default_auto_download_relay_file_mb")]
    pub auto_download_relay_file_mb: u64,
    /// 主窗口左侧导航栏是否折叠（默认展开 `false`）。
    #[serde(default)]
    pub sidebar_collapsed: bool,
    /// 主窗口毛玻璃背景通透度（0–100%，0 为完全不透明，100 为系统材质最大通透）。
    #[serde(default = "default_window_translucency")]
    pub main_window_translucency: u8,
    /// 快捷列表浮窗毛玻璃背景通透度（0–100%）。
    #[serde(default = "default_window_translucency")]
    pub quick_window_translucency: u8,
    /// 是否开启桌面边缘磁吸自动收起（参考 ZMemo 单窗水滴吸附方案，默认开启）。
    #[serde(default = "default_true")]
    pub edge_dock_enabled: bool,
    /// 边缘吸附默认停靠侧（`"left"` 或 `"right"`）。
    #[serde(default = "default_dock_side")]
    pub dock_side: String,
    /// 鼠标悬停边缘条后自动展开浮窗的延迟（毫秒，0–1000）。
    #[serde(default = "default_hover_expand_delay_ms")]
    pub hover_expand_delay_ms: u32,
    /// 鼠标离开已吸附浮窗后自动收起的延迟（毫秒，100–2000）。
    #[serde(default = "default_leave_collapse_delay_ms")]
    pub leave_collapse_delay_ms: u32,
    /// 边缘收起触发条宽度（6 或 10 逻辑像素）。
    #[serde(default = "default_collapsed_strip_width")]
    pub collapsed_strip_width: u8,
    /// 快捷浮窗记忆展开宽度（逻辑像素，300–560）。
    #[serde(default = "default_quick_width")]
    pub quick_width: u16,
    /// 快捷浮窗记忆展开高度（逻辑像素，340–780）。
    #[serde(default = "default_quick_height")]
    pub quick_height: u16,
    /// 是否在磁吸接近边缘时请求系统对齐触感反馈（仅 macOS 生效）。
    #[serde(default = "default_true")]
    pub docking_haptics: bool,
    /// 点击或回车复制历史条目后是否自动向原前台应用发送系统粘贴快捷键（默认关闭）。
    #[serde(default)]
    pub auto_paste_enabled: bool,
    /// 是否默认以纯文本清洗模式粘贴文本与链接（去除零宽字符与冗余格式，默认关闭）。
    #[serde(default)]
    pub plain_text_paste_default: bool,
    /// 是否启用 24 小时重复复制内容折叠置顶（默认开启）。
    #[serde(default = "default_true")]
    pub dedup_enabled: bool,
    /// 高危敏感凭据守卫策略（`"off"` / `"local_only"` / `"ignore"`，默认仅存本机）。
    #[serde(default = "default_secret_guard_policy")]
    pub secret_guard_policy: SecretGuardPolicy,
    /// 识别到一次性验证码（OTP）时的自动焚毁秒数（范围 `0..=600`，`0` 表示关闭）。
    #[serde(default = "default_otp_auto_expire_secs")]
    pub otp_auto_expire_secs: u32,
    /// 是否自动定期检查软件新版本（默认开启）。
    #[serde(default = "default_true")]
    pub auto_check_updates: bool,
    /// 自动检查更新的时间间隔（分钟，范围 `5..=1440`，默认 `10`）。
    #[serde(default = "default_update_check_interval_minutes")]
    pub update_check_interval_minutes: u64,
    /// 发现新版本时是否在空闲安全态下自动下载校验并重启更新（默认关闭）。
    #[serde(default)]
    pub auto_install_updates: bool,
    /// 更新加速源策略（`"auto"` 国内镜像优先 / `"direct"` GitHub 直连 / `"custom"` 自定义镜像）。
    #[serde(default = "default_update_mirror_mode")]
    pub update_mirror_mode: String,
    /// 自定义 HTTPS 更新镜像前缀地址（`update_mirror_mode == "custom"` 时优先使用）。
    #[serde(default)]
    pub update_mirror_url: String,
    /// 用户已阅读过“更新亮点”弹窗的最新版本号（用于升级后单次自动展示去重）。
    #[serde(default)]
    pub last_seen_version: Option<String>,
}

impl fmt::Debug for DesktopSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DesktopSettings")
            .field("version", &self.version)
            .field("device_name", &self.device_name)
            .field("theme", &self.theme)
            .field("glass_enabled", &self.glass_enabled)
            .field("quick_shortcut", &self.quick_shortcut)
            .field("quick_pinned", &self.quick_pinned)
            .field("quick_sleep_secs", &self.quick_sleep_secs)
            .field("quick_keep_warm", &self.quick_keep_warm)
            .field("relay_server_url", &self.relay_server_url)
            .field(
                "relay_password",
                &self.relay_password.as_ref().map(|_| "[REDACTED]"),
            )
            .field("relay_server_fingerprint", &self.relay_server_fingerprint())
            .field("auto_start", &self.auto_start)
            .field("notifications_enabled", &self.notifications_enabled)
            .field("excluded_apps_count", &self.excluded_apps.len())
            .field("max_history_items", &self.max_history_items)
            .field("max_history_days", &self.max_history_days)
            .field("max_cache_mb", &self.max_cache_mb)
            .field("p2p_enabled", &self.p2p_enabled)
            .field("stun_servers", &self.stun_servers)
            .field(
                "auto_download_relay_file_mb",
                &self.auto_download_relay_file_mb,
            )
            .field("sidebar_collapsed", &self.sidebar_collapsed)
            .field("main_window_translucency", &self.main_window_translucency)
            .field("quick_window_translucency", &self.quick_window_translucency)
            .field("edge_dock_enabled", &self.edge_dock_enabled)
            .field("dock_side", &self.dock_side)
            .field("hover_expand_delay_ms", &self.hover_expand_delay_ms)
            .field("leave_collapse_delay_ms", &self.leave_collapse_delay_ms)
            .field("collapsed_strip_width", &self.collapsed_strip_width)
            .field("quick_width", &self.quick_width)
            .field("quick_height", &self.quick_height)
            .field("docking_haptics", &self.docking_haptics)
            .field("auto_paste_enabled", &self.auto_paste_enabled)
            .field("plain_text_paste_default", &self.plain_text_paste_default)
            .field("dedup_enabled", &self.dedup_enabled)
            .field("secret_guard_policy", &self.secret_guard_policy)
            .field("otp_auto_expire_secs", &self.otp_auto_expire_secs)
            .field("auto_check_updates", &self.auto_check_updates)
            .field(
                "update_check_interval_minutes",
                &self.update_check_interval_minutes,
            )
            .field("auto_install_updates", &self.auto_install_updates)
            .field("update_mirror_mode", &self.update_mirror_mode)
            .field("has_update_mirror_url", &!self.update_mirror_url.is_empty())
            .field("last_seen_version", &self.last_seen_version)
            .finish()
    }
}

impl Default for DesktopSettings {
    fn default() -> Self {
        Self {
            version: SETTINGS_VERSION,
            device_name: default_device_name(),
            theme: ThemeMode::System,
            glass_enabled: true,
            quick_shortcut: DEFAULT_QUICK_SHORTCUT.to_string(),
            quick_pinned: false,
            quick_sleep_secs: DEFAULT_QUICK_SLEEP_SECS,
            quick_keep_warm: false,
            relay_server_url: None,
            relay_password: None,
            relay_server_pubkey: None,
            auto_start: false,
            notifications_enabled: true,
            excluded_apps: default_excluded_apps(),
            max_history_items: DEFAULT_MAX_HISTORY_ITEMS,
            max_history_days: DEFAULT_MAX_HISTORY_DAYS,
            max_cache_mb: DEFAULT_MAX_CACHE_MB,
            p2p_enabled: true,
            stun_servers: default_stun_servers(),
            auto_download_relay_file_mb: DEFAULT_AUTO_DOWNLOAD_RELAY_FILE_MB,
            sidebar_collapsed: false,
            main_window_translucency: DEFAULT_WINDOW_TRANSLUCENCY,
            quick_window_translucency: DEFAULT_WINDOW_TRANSLUCENCY,
            edge_dock_enabled: true,
            dock_side: default_dock_side(),
            hover_expand_delay_ms: DEFAULT_HOVER_EXPAND_DELAY_MS,
            leave_collapse_delay_ms: DEFAULT_LEAVE_COLLAPSE_DELAY_MS,
            collapsed_strip_width: DEFAULT_COLLAPSED_STRIP_WIDTH,
            quick_width: DEFAULT_QUICK_WIDTH,
            quick_height: DEFAULT_QUICK_HEIGHT,
            docking_haptics: true,
            auto_paste_enabled: false,
            plain_text_paste_default: false,
            dedup_enabled: true,
            secret_guard_policy: SecretGuardPolicy::LocalOnly,
            otp_auto_expire_secs: DEFAULT_OTP_AUTO_EXPIRE_SECS,
            auto_check_updates: true,
            update_check_interval_minutes: DEFAULT_UPDATE_CHECK_INTERVAL_MINUTES,
            auto_install_updates: false,
            update_mirror_mode: default_update_mirror_mode(),
            update_mirror_url: String::new(),
            last_seen_version: None,
        }
    }
}

impl DesktopSettings {
    /// 将持久化配置转换为快捷浮窗休眠策略枚举。
    pub fn sleep_mode(&self) -> QuickWindowSleepMode {
        if self.quick_keep_warm {
            QuickWindowSleepMode::KeepWarm
        } else if self.quick_sleep_secs == 0 {
            QuickWindowSleepMode::Immediate
        } else {
            QuickWindowSleepMode::AfterIdleSecs(self.quick_sleep_secs)
        }
    }

    /// 根据休眠策略枚举同步更新持久化字段。
    pub fn apply_sleep_mode(&mut self, mode: QuickWindowSleepMode) {
        match mode {
            QuickWindowSleepMode::Immediate => {
                self.quick_keep_warm = false;
                self.quick_sleep_secs = 0;
            }
            QuickWindowSleepMode::AfterIdleSecs(secs) => {
                self.quick_keep_warm = false;
                self.quick_sleep_secs = secs.max(1);
            }
            QuickWindowSleepMode::KeepWarm => {
                self.quick_keep_warm = true;
            }
        }
    }

    /// 校验并规范化设置字段，阻止非法地址或空快捷键落盘。
    pub fn normalize_and_validate(&mut self) -> Result<(), SettingsError> {
        self.version = SETTINGS_VERSION;

        let trimmed_name = self.device_name.trim();
        if trimmed_name.is_empty() {
            return Err(SettingsError::InvalidInput("设备名称不能为空".to_string()));
        }
        self.device_name = trimmed_name.chars().take(64).collect();

        let trimmed_shortcut = self.quick_shortcut.trim();
        if trimmed_shortcut.is_empty() || trimmed_shortcut.len() > 64 {
            return Err(SettingsError::InvalidInput(
                "全局快捷键不能为空且长度不能超过 64 字符".to_string(),
            ));
        }
        self.quick_shortcut = trimmed_shortcut.to_string();

        if let Some(url) = self.relay_server_url.take() {
            let trimmed = url.trim();
            if !trimmed.is_empty() {
                let parsed = url::Url::parse(trimmed).map_err(|_| {
                    SettingsError::InvalidInput(
                        "中转服务器地址格式无效，必须为合法的 http:// 或 https:// 地址".to_string(),
                    )
                })?;
                let valid_scheme =
                    matches!(parsed.scheme(), "http" | "https") && parsed.host_str().is_some();
                if !valid_scheme {
                    return Err(SettingsError::InvalidInput(
                        "中转服务器地址仅允许以 http:// 或 https:// 开头".to_string(),
                    ));
                }
                self.relay_server_url = Some(trimmed.to_string());
            }
        }

        if let Some(pw) = self.relay_password.take() {
            let trimmed = pw.trim();
            if !trimmed.is_empty() {
                self.relay_password = Some(trimmed.to_string());
            }
        }

        if let Some(pubkey_hex) = self.relay_server_pubkey.take() {
            let trimmed = pubkey_hex.trim();
            if !trimmed.is_empty() {
                let parsed = parse_server_pubkey_hex(trimmed).map_err(|_| {
                    SettingsError::InvalidInput(
                        "服务端公钥格式无效，必须为 64 位合法十六进制 Ed25519 公钥".to_string(),
                    )
                })?;
                self.relay_server_pubkey = Some(hex::encode(parsed));
            }
        }

        // 清洗并去重排除应用黑名单（最多 64 项）。
        let mut clean_apps = Vec::new();
        for app in self.excluded_apps.drain(..) {
            let t = app.trim();
            if !t.is_empty()
                && !clean_apps
                    .iter()
                    .any(|existing: &String| existing.eq_ignore_ascii_case(t))
            {
                clean_apps.push(t.chars().take(64).collect());
                if clean_apps.len() >= 64 {
                    break;
                }
            }
        }
        self.excluded_apps = clean_apps;

        // 清洗并去重备用 STUN 地址（最多 8 项）。
        let mut clean_stun = Vec::new();
        for addr in self.stun_servers.drain(..) {
            let t = addr.trim();
            if !t.is_empty() && t.contains(':') && !clean_stun.iter().any(|s| s == t) {
                clean_stun.push(t.chars().take(128).collect());
                if clean_stun.len() >= 8 {
                    break;
                }
            }
        }
        self.stun_servers = clean_stun;

        self.max_history_items = self.max_history_items.min(100_000);
        self.max_history_days = self.max_history_days.min(3650);
        self.max_cache_mb = self.max_cache_mb.clamp(64, 65_536);
        self.auto_download_relay_file_mb = self.auto_download_relay_file_mb.min(50);
        self.main_window_translucency = self.main_window_translucency.min(100);
        self.quick_window_translucency = self.quick_window_translucency.min(100);
        self.dock_side = match self.dock_side.trim().to_ascii_lowercase().as_str() {
            "left" => "left".to_string(),
            _ => "right".to_string(),
        };
        self.hover_expand_delay_ms = self.hover_expand_delay_ms.min(1000);
        self.leave_collapse_delay_ms = self.leave_collapse_delay_ms.clamp(100, 2000);
        self.collapsed_strip_width = if self.collapsed_strip_width >= 8 {
            10
        } else {
            6
        };
        self.quick_width = self.quick_width.clamp(300, 560);
        self.quick_height = self.quick_height.clamp(340, 780);
        self.otp_auto_expire_secs = self.otp_auto_expire_secs.min(600);
        self.update_check_interval_minutes =
            normalize_update_check_interval_minutes(self.update_check_interval_minutes);

        let normalized_mirror_mode = self.update_mirror_mode.trim().to_ascii_lowercase();
        if !is_valid_update_mirror_mode(&normalized_mirror_mode) {
            return Err(SettingsError::InvalidInput(
                "更新加速源模式仅支持 auto、direct 或 custom".to_string(),
            ));
        }
        self.update_mirror_mode = normalized_mirror_mode;
        self.update_mirror_url = normalize_update_mirror_url(&self.update_mirror_url)
            .map_err(SettingsError::InvalidInput)?;
        self.last_seen_version = self
            .last_seen_version
            .as_deref()
            .and_then(normalize_last_seen_version_opt);

        Ok(())
    }

    /// 解析当前已保存的 32 字节服务端 Ed25519 长期身份公钥（未设置或非法时返回 `None`）。
    pub fn relay_server_pubkey_bytes(&self) -> Option<[u8; 32]> {
        self.relay_server_pubkey
            .as_deref()
            .and_then(|hex_str| parse_server_pubkey_hex(hex_str).ok())
    }

    /// 返回当前已钉扎服务端公钥的可读短指纹（`XXXX-XXXX-XXXX-XXXX`）。
    pub fn relay_server_fingerprint(&self) -> Option<String> {
        self.relay_server_pubkey_bytes()
            .as_ref()
            .map(format_server_pubkey_short_fingerprint)
    }

    /// 将前端或后台提交的设置补丁应用到当前配置副本，返回受影响的外部子系统变更标记。
    ///
    /// 关键安全联动：当 `relay_server_url` 发生实质变更且本次补丁未显式指定新的
    /// `relay_server_pubkey` 时，自动清空旧服务端公钥，避免旧指纹卡死新服务器的首次 TOFU 钉扎。
    pub fn apply_patch(&mut self, patch: &UpdateSettingsRequest) -> SettingsPatchEffects {
        let mut effects = SettingsPatchEffects::default();

        if let Some(ref name) = patch.device_name {
            self.device_name = name.clone();
        }
        if let Some(theme) = patch.theme {
            self.theme = theme;
        }
        if let Some(glass) = patch.glass_enabled {
            self.glass_enabled = glass;
        }
        if let Some(ref shortcut) = patch.quick_shortcut {
            self.quick_shortcut = shortcut.clone();
        }
        if let Some(pinned) = patch.quick_pinned {
            self.quick_pinned = pinned;
        }
        if let Some(mode) = patch.sleep_mode {
            self.apply_sleep_mode(mode);
        }

        let old_url = self
            .relay_server_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let explicit_new_pubkey = patch
            .relay_server_pubkey
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        if let Some(ref url) = patch.relay_server_url {
            let trimmed = url.trim();
            let next_url = if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            };
            let url_changed = old_url != next_url;
            self.relay_server_url = next_url;
            effects.relay_changed = true;
            if url_changed && explicit_new_pubkey.is_none() {
                self.relay_server_pubkey = None;
            }
        }
        if patch.clear_relay_password {
            self.relay_password = None;
            effects.relay_changed = true;
        } else if let Some(ref pw) = patch.relay_password {
            let trimmed = pw.trim();
            if !trimmed.is_empty() {
                self.relay_password = Some(trimmed.to_string());
                effects.relay_changed = true;
            }
        }
        if patch.clear_relay_server_pubkey {
            if self.relay_server_pubkey.is_some() {
                self.relay_server_pubkey = None;
                effects.relay_changed = true;
            }
        } else if let Some(new_pk) = explicit_new_pubkey {
            let changed = !self
                .relay_server_pubkey
                .as_deref()
                .is_some_and(|old| old.eq_ignore_ascii_case(&new_pk));
            self.relay_server_pubkey = Some(new_pk);
            if changed {
                effects.relay_changed = true;
            }
        }
        if let Some(auto_start) = patch.auto_start {
            self.auto_start = auto_start;
        }
        if let Some(notifications_enabled) = patch.notifications_enabled {
            self.notifications_enabled = notifications_enabled;
        }
        if let Some(ref excluded_apps) = patch.excluded_apps {
            self.excluded_apps = excluded_apps.clone();
            effects.excluded_changed = true;
        }
        if let Some(max_history_items) = patch.max_history_items {
            self.max_history_items = max_history_items;
        }
        if let Some(max_history_days) = patch.max_history_days {
            self.max_history_days = max_history_days;
        }
        if let Some(max_cache_mb) = patch.max_cache_mb {
            self.max_cache_mb = max_cache_mb;
        }
        if let Some(p2p_enabled) = patch.p2p_enabled {
            self.p2p_enabled = p2p_enabled;
            effects.p2p_changed = true;
        }
        if let Some(ref stun_servers) = patch.stun_servers {
            self.stun_servers = stun_servers.clone();
            effects.p2p_changed = true;
        }
        if let Some(auto_dl_mb) = patch.auto_download_relay_file_mb {
            self.auto_download_relay_file_mb = auto_dl_mb;
        }
        if let Some(sidebar_collapsed) = patch.sidebar_collapsed {
            self.sidebar_collapsed = sidebar_collapsed;
        }
        if let Some(main_t) = patch.main_window_translucency {
            self.main_window_translucency = main_t;
        }
        if let Some(quick_t) = patch.quick_window_translucency {
            self.quick_window_translucency = quick_t;
        }
        if let Some(edge_dock) = patch.edge_dock_enabled {
            self.edge_dock_enabled = edge_dock;
        }
        if let Some(ref side) = patch.dock_side {
            self.dock_side = side.clone();
        }
        if let Some(hover_ms) = patch.hover_expand_delay_ms {
            self.hover_expand_delay_ms = hover_ms;
        }
        if let Some(leave_ms) = patch.leave_collapse_delay_ms {
            self.leave_collapse_delay_ms = leave_ms;
        }
        if let Some(strip_w) = patch.collapsed_strip_width {
            self.collapsed_strip_width = strip_w;
        }
        if let Some(w) = patch.quick_width {
            self.quick_width = w;
        }
        if let Some(h) = patch.quick_height {
            self.quick_height = h;
        }
        if let Some(haptics) = patch.docking_haptics {
            self.docking_haptics = haptics;
        }
        if let Some(auto_paste) = patch.auto_paste_enabled {
            self.auto_paste_enabled = auto_paste;
        }
        if let Some(plain_default) = patch.plain_text_paste_default {
            self.plain_text_paste_default = plain_default;
        }
        if let Some(dedup) = patch.dedup_enabled {
            self.dedup_enabled = dedup;
        }
        if let Some(policy) = patch.secret_guard_policy {
            self.secret_guard_policy = policy;
        }
        if let Some(otp_secs) = patch.otp_auto_expire_secs {
            self.otp_auto_expire_secs = otp_secs;
        }
        if let Some(auto_check) = patch.auto_check_updates {
            self.auto_check_updates = auto_check;
        }
        if let Some(interval_mins) = patch.update_check_interval_minutes {
            self.update_check_interval_minutes = interval_mins;
        }
        if let Some(auto_install) = patch.auto_install_updates {
            self.auto_install_updates = auto_install;
        }
        if let Some(ref mode) = patch.update_mirror_mode {
            self.update_mirror_mode = mode.clone();
        }
        if let Some(ref mirror_url) = patch.update_mirror_url {
            self.update_mirror_url = mirror_url.clone();
        }
        if let Some(ref seen) = patch.last_seen_version {
            self.last_seen_version = if seen.trim().is_empty() {
                None
            } else {
                Some(seen.clone())
            };
        }

        effects
    }

    /// 生成面向前端界面的脱敏配置视图（不向界面回传明文密码）。
    pub fn to_sanitized_view(&self) -> DesktopSettingsView {
        DesktopSettingsView {
            device_name: self.device_name.clone(),
            theme: self.theme,
            glass_enabled: self.glass_enabled,
            quick_shortcut: self.quick_shortcut.clone(),
            quick_pinned: self.quick_pinned,
            quick_sleep_secs: self.quick_sleep_secs,
            sleep_mode: self.sleep_mode(),
            relay_server_url: self.relay_server_url.clone(),
            has_relay_password: self.relay_password.is_some(),
            relay_server_pubkey: self.relay_server_pubkey.clone(),
            relay_server_fingerprint: self.relay_server_fingerprint(),
            auto_start: self.auto_start,
            notifications_enabled: self.notifications_enabled,
            excluded_apps: self.excluded_apps.clone(),
            max_history_items: self.max_history_items,
            max_history_days: self.max_history_days,
            max_cache_mb: self.max_cache_mb,
            p2p_enabled: self.p2p_enabled,
            stun_servers: self.stun_servers.clone(),
            auto_download_relay_file_mb: self.auto_download_relay_file_mb,
            sidebar_collapsed: self.sidebar_collapsed,
            main_window_translucency: self.main_window_translucency,
            quick_window_translucency: self.quick_window_translucency,
            edge_dock_enabled: self.edge_dock_enabled,
            dock_side: self.dock_side.clone(),
            hover_expand_delay_ms: self.hover_expand_delay_ms,
            leave_collapse_delay_ms: self.leave_collapse_delay_ms,
            collapsed_strip_width: self.collapsed_strip_width,
            quick_width: self.quick_width,
            quick_height: self.quick_height,
            docking_haptics: self.docking_haptics,
            auto_paste_enabled: self.auto_paste_enabled,
            plain_text_paste_default: self.plain_text_paste_default,
            dedup_enabled: self.dedup_enabled,
            secret_guard_policy: self.secret_guard_policy,
            otp_auto_expire_secs: self.otp_auto_expire_secs,
            auto_check_updates: self.auto_check_updates,
            update_check_interval_minutes: self.update_check_interval_minutes,
            auto_install_updates: self.auto_install_updates,
            update_mirror_mode: self.update_mirror_mode.clone(),
            update_mirror_url: self.update_mirror_url.clone(),
            last_seen_version: self.last_seen_version.clone(),
        }
    }
}

/// 面向前端的安全设置视图（绝不回传中转连接密码明文）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DesktopSettingsView {
    /// 本机展示名称。
    pub device_name: String,
    /// 外观主题。
    pub theme: ThemeMode,
    /// 是否开启毛玻璃背景。
    pub glass_enabled: bool,
    /// 快捷浮窗全局快捷键。
    pub quick_shortcut: String,
    /// 快捷浮窗是否固定。
    pub quick_pinned: bool,
    /// 休眠秒数（当策略为闲置释放时生效）。
    pub quick_sleep_secs: u64,
    /// 当前快捷浮窗休眠策略。
    pub sleep_mode: QuickWindowSleepMode,
    /// 远程中转服务器地址。
    pub relay_server_url: Option<String>,
    /// 是否已配置远程中转连接密码或一次性注册码。
    pub has_relay_password: bool,
    /// 已锁定的远程中转服务端 Ed25519 公钥（64 位小写十六进制，供核对或复制）。
    #[serde(default)]
    pub relay_server_pubkey: Option<String>,
    /// 已锁定的远程中转服务端公钥短指纹（`XXXX-XXXX-XXXX-XXXX`）。
    #[serde(default)]
    pub relay_server_fingerprint: Option<String>,
    /// 是否开启登录静默自启。
    pub auto_start: bool,
    /// 是否开启脱敏系统通知。
    pub notifications_enabled: bool,
    /// 排除采集的应用黑名单。
    pub excluded_apps: Vec<String>,
    /// 自动清理最大未收藏历史条数（0 不限）。
    pub max_history_items: usize,
    /// 自动清理最大未收藏历史天数（0 不限）。
    pub max_history_days: u32,
    /// 本地加密文件缓存配额上限（MiB）。
    pub max_cache_mb: u64,
    /// 是否开启 P2P UDP 打洞直连。
    pub p2p_enabled: bool,
    /// 备用公共 STUN 服务器列表。
    pub stun_servers: Vec<String>,
    /// 跨网中转自动下载文件体积阈值（MiB）。
    pub auto_download_relay_file_mb: u64,
    /// 主窗口侧边栏是否折叠。
    pub sidebar_collapsed: bool,
    /// 主窗口毛玻璃背景通透度（0–100）。
    pub main_window_translucency: u8,
    /// 快捷浮窗毛玻璃背景通透度（0–100）。
    pub quick_window_translucency: u8,
    /// 是否开启桌面边缘磁吸自动收起。
    pub edge_dock_enabled: bool,
    /// 默认停靠边（`"left"` 或 `"right"`）。
    pub dock_side: String,
    /// 悬停边缘条展开延迟（毫秒）。
    pub hover_expand_delay_ms: u32,
    /// 鼠标移出自动收起延迟（毫秒）。
    pub leave_collapse_delay_ms: u32,
    /// 边缘收起触发条宽度（6 或 10）。
    pub collapsed_strip_width: u8,
    /// 快捷浮窗展开宽度（逻辑像素）。
    pub quick_width: u16,
    /// 快捷浮窗展开高度（逻辑像素）。
    pub quick_height: u16,
    /// 吸附对齐触感开关（macOS）。
    pub docking_haptics: bool,
    /// 是否默认开启复制后自动粘贴回原应用。
    #[serde(default)]
    pub auto_paste_enabled: bool,
    /// 是否默认以纯文本清洗模式粘贴。
    #[serde(default)]
    pub plain_text_paste_default: bool,
    /// 是否启用 24 小时重复复制折叠置顶。
    #[serde(default = "default_true")]
    pub dedup_enabled: bool,
    /// 敏感凭据守卫策略（`"off"` / `"local_only"` / `"ignore"`）。
    #[serde(default = "default_secret_guard_policy")]
    pub secret_guard_policy: SecretGuardPolicy,
    /// 一次性验证码（OTP）自动焚毁秒数（`0..=600`，`0` 表示关闭）。
    #[serde(default = "default_otp_auto_expire_secs")]
    pub otp_auto_expire_secs: u32,
    /// 是否自动定期检查软件新版本。
    #[serde(default = "default_true")]
    pub auto_check_updates: bool,
    /// 自动检查更新间隔（分钟，5..=1440）。
    #[serde(default = "default_update_check_interval_minutes")]
    pub update_check_interval_minutes: u64,
    /// 是否在发现新版本且窗口安全空闲时自动下载校验并重启更新。
    #[serde(default)]
    pub auto_install_updates: bool,
    /// 更新加速源策略（`"auto"` / `"direct"` / `"custom"`）。
    #[serde(default = "default_update_mirror_mode")]
    pub update_mirror_mode: String,
    /// 自定义 HTTPS 更新镜像前缀地址。
    #[serde(default)]
    pub update_mirror_url: String,
    /// 用户已阅读过更新亮点的最新版本号。
    #[serde(default)]
    pub last_seen_version: Option<String>,
}

/// 前端提交的部分设置更新请求。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateSettingsRequest {
    /// 可选的新设备名称。
    pub device_name: Option<String>,
    /// 可选的新主题模式。
    pub theme: Option<ThemeMode>,
    /// 可选的新毛玻璃总开关。
    pub glass_enabled: Option<bool>,
    /// 可选的新全局快捷键。
    pub quick_shortcut: Option<String>,
    /// 可选的快捷浮窗固定状态。
    pub quick_pinned: Option<bool>,
    /// 可选的快捷浮窗休眠策略。
    pub sleep_mode: Option<QuickWindowSleepMode>,
    /// 可选的远程中转服务器地址（传入空串表示清空）。
    pub relay_server_url: Option<String>,
    /// 可选的新远程中转连接密码（仅非空时覆盖，空串不改动既有密码）。
    pub relay_password: Option<String>,
    /// 是否显式清空已保存的远程中转连接密码。
    #[serde(default)]
    pub clear_relay_password: bool,
    /// 可选的新远程中转服务端 Ed25519 公钥（64 位十六进制；空串不改动既有公钥）。
    #[serde(default)]
    pub relay_server_pubkey: Option<String>,
    /// 是否显式清空已锁定的远程中转服务端公钥（用于更换/重装服务器后重新 TOFU）。
    #[serde(default)]
    pub clear_relay_server_pubkey: bool,
    /// 可选的开机静默自启开关。
    pub auto_start: Option<bool>,
    /// 可选的脱敏系统通知开关。
    pub notifications_enabled: Option<bool>,
    /// 可选的排除应用黑名单全量覆盖。
    pub excluded_apps: Option<Vec<String>>,
    /// 可选的最大未收藏历史保留条数。
    pub max_history_items: Option<usize>,
    /// 可选的最大未收藏历史保留天数。
    pub max_history_days: Option<u32>,
    /// 可选的本地加密文件缓存配额上限（MiB）。
    pub max_cache_mb: Option<u64>,
    /// 可选的 P2P 打洞总开关。
    pub p2p_enabled: Option<bool>,
    /// 可选的备用公共 STUN 服务器列表。
    pub stun_servers: Option<Vec<String>>,
    /// 可选的跨网中转自动下载阈值（MiB）。
    pub auto_download_relay_file_mb: Option<u64>,
    /// 可选的主窗口侧边栏折叠状态。
    pub sidebar_collapsed: Option<bool>,
    /// 可选的主窗口毛玻璃通透度（0–100）。
    pub main_window_translucency: Option<u8>,
    /// 可选的快捷浮窗毛玻璃通透度（0–100）。
    pub quick_window_translucency: Option<u8>,
    /// 可选的桌面边缘磁吸自动收起开关。
    pub edge_dock_enabled: Option<bool>,
    /// 可选的默认吸附边（`"left"` / `"right"`）。
    pub dock_side: Option<String>,
    /// 可选的悬停展开延迟（毫秒）。
    pub hover_expand_delay_ms: Option<u32>,
    /// 可选的移出收起延迟（毫秒）。
    pub leave_collapse_delay_ms: Option<u32>,
    /// 可选的边缘收起触发条宽度（6 / 10）。
    pub collapsed_strip_width: Option<u8>,
    /// 可选的快捷浮窗展开宽度。
    pub quick_width: Option<u16>,
    /// 可选的快捷浮窗展开高度。
    pub quick_height: Option<u16>,
    /// 可选的吸附触感反馈开关（macOS）。
    pub docking_haptics: Option<bool>,
    /// 可选的一键直贴默认开关。
    #[serde(default)]
    pub auto_paste_enabled: Option<bool>,
    /// 可选的默认纯文本粘贴开关。
    #[serde(default)]
    pub plain_text_paste_default: Option<bool>,
    /// 可选的 24 小时重复内容折叠置顶开关。
    #[serde(default)]
    pub dedup_enabled: Option<bool>,
    /// 可选的敏感凭据守卫策略。
    #[serde(default)]
    pub secret_guard_policy: Option<SecretGuardPolicy>,
    /// 可选的 OTP 一次性验证码自动焚毁秒数（0 表示关闭，上限 600）。
    #[serde(default)]
    pub otp_auto_expire_secs: Option<u32>,
    /// 可选的自动检查更新开关。
    #[serde(default)]
    pub auto_check_updates: Option<bool>,
    /// 可选的自动检查更新间隔（分钟）。
    #[serde(default)]
    pub update_check_interval_minutes: Option<u64>,
    /// 可选的发现新版本自动下载安装开关。
    #[serde(default)]
    pub auto_install_updates: Option<bool>,
    /// 可选的更新加速源策略（`"auto"` / `"direct"` / `"custom"`）。
    #[serde(default)]
    pub update_mirror_mode: Option<String>,
    /// 可选的自定义 HTTPS 更新镜像前缀地址（空串清空）。
    #[serde(default)]
    pub update_mirror_url: Option<String>,
    /// 可选的已读更新亮点版本号（空串清空）。
    #[serde(default)]
    pub last_seen_version: Option<String>,
}

/// 设置补丁应用后的外部子系统联动变更标记。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SettingsPatchEffects {
    /// 远程中转配置（地址、凭据或钉扎公钥）是否发生变更。
    pub relay_changed: bool,
    /// 排除采集应用黑名单是否发生变更。
    pub excluded_changed: bool,
    /// P2P 开关或 STUN 列表是否发生变更。
    pub p2p_changed: bool,
}

/// 偏好设置读写错误集合。
#[derive(Debug, Error)]
pub enum SettingsError {
    /// 配置字段校验不通过。
    #[error("配置参数无效: {0}")]
    InvalidInput(String),

    /// 加解密或规范 CBOR 校验失败。
    #[error("配置加解密或完整性校验失败: {0}")]
    Crypto(#[from] CryptoError),

    /// 本地文件系统读写失败。
    #[error("配置文件读写失败: {0}")]
    Io(String),
}

/// 加密私有偏好存储器。
pub struct SettingsStore {
    path: PathBuf,
    cipher: LocalStorageCipher,
}

impl SettingsStore {
    /// 使用设备本地存储主密钥派生专用加密器并绑定私有配置文件路径。
    pub fn new(path: PathBuf, storage_master_key: &[u8; 32]) -> Result<Self, SettingsError> {
        let cipher = LocalStorageCipher::derive(storage_master_key, "desktop_settings")?;
        Ok(Self { path, cipher })
    }

    /// 返回加密配置文件绝对路径。
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// 读取并解密本地配置；若文件尚不存在则返回默认配置。
    pub fn load_or_default(&self) -> Result<DesktopSettings, SettingsError> {
        if !self.path.exists() {
            return Ok(DesktopSettings::default());
        }
        self.load()
    }

    /// 严格校验权限并解密加载本地配置。
    pub fn load(&self) -> Result<DesktopSettings, SettingsError> {
        verify_private_file_permissions(&self.path)?;
        let blob = fs::read(&self.path)
            .map_err(|e| SettingsError::Io(format!("读取配置文件失败: {e}")))?;
        let plain = self.cipher.decrypt(&blob, SETTINGS_AAD)?;
        let mut settings: DesktopSettings = from_canonical_cbor(&plain)?;
        if settings.version != SETTINGS_VERSION {
            return Err(SettingsError::InvalidInput(format!(
                "不支持的配置文件版本: {}",
                settings.version
            )));
        }
        settings.normalize_and_validate()?;
        Ok(settings)
    }

    /// 校验、加密并原子写入私有配置文件（Unix 强制目录 `0700`、文件 `0600`）。
    pub fn save(&self, settings: &DesktopSettings) -> Result<(), SettingsError> {
        let mut normalized = settings.clone();
        normalized.normalize_and_validate()?;

        let parent = self
            .path
            .parent()
            .ok_or_else(|| SettingsError::Io("配置文件路径缺少父目录".to_string()))?;
        ensure_private_dir(parent)?;

        let plain = to_canonical_cbor(&normalized)?;
        let encrypted = self.cipher.encrypt(&plain, SETTINGS_AAD)?;

        let tmp_name = format!(
            ".{}.tmp.{}",
            self.path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("settings"),
            hex::encode(random_bytes::<6>())
        );
        let tmp_path = parent.join(tmp_name);

        write_private_file_bytes(&tmp_path, &encrypted)?;
        fs::rename(&tmp_path, &self.path).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            SettingsError::Io(format!("原子替换配置文件失败: {e}"))
        })?;
        Ok(())
    }
}

/// 生成友好的默认本机设备名称。
fn default_device_name() -> String {
    let env_host = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    if let Some(host) = env_host {
        return host.chars().take(48).collect();
    }

    #[cfg(target_os = "macos")]
    {
        "ZClip Mac".to_string()
    }
    #[cfg(target_os = "windows")]
    {
        "ZClip Windows".to_string()
    }
    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    {
        "ZClip Desktop".to_string()
    }
}

/// 确保父目录存在且在 Unix 下为 `0700` 私有权限。
fn ensure_private_dir(dir: &Path) -> Result<(), SettingsError> {
    if !dir.exists() {
        fs::create_dir_all(dir).map_err(|e| SettingsError::Io(format!("创建配置目录失败: {e}")))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| SettingsError::Io(format!("设置配置目录 0700 权限失败: {e}")))?;
    }
    Ok(())
}

/// 以仅当前用户可读写模式创建临时文件并刷盘。
fn write_private_file_bytes(path: &Path, data: &[u8]) -> Result<(), SettingsError> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts
        .open(path)
        .map_err(|e| SettingsError::Io(format!("创建临时配置文件失败: {e}")))?;
    file.write_all(data)
        .map_err(|e| SettingsError::Io(format!("写入临时配置文件失败: {e}")))?;
    file.sync_all()
        .map_err(|e| SettingsError::Io(format!("同步刷盘配置文件失败: {e}")))?;
    Ok(())
}

/// 校验现有配置文件未对同组或其他用户开放权限。
fn verify_private_file_permissions(path: &Path) -> Result<(), SettingsError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::metadata(path)
            .map_err(|e| SettingsError::Io(format!("读取配置文件元数据失败: {e}")))?;
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(SettingsError::Io(format!(
                "配置文件权限过宽（当前 {:03o}，要求 0600），拒绝加载",
                mode
            )));
        }
    }
    #[cfg(not(unix))]
    {
        if !path.is_file() {
            return Err(SettingsError::Io("配置路径不是有效文件".to_string()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use zclip_crypto::identity::DeviceKeyMaterial;

    #[test]
    fn default_settings_values_and_redacted_debug() {
        let mut settings = DesktopSettings::default();
        assert_eq!(settings.theme, ThemeMode::System);
        assert!(settings.glass_enabled);
        assert_eq!(settings.quick_shortcut, DEFAULT_QUICK_SHORTCUT);
        assert!(!settings.quick_pinned);
        assert_eq!(settings.quick_sleep_secs, 300);
        assert_eq!(
            settings.sleep_mode(),
            QuickWindowSleepMode::AfterIdleSecs(300)
        );

        settings.relay_password = Some("UltraSecretPass!2026".to_string());
        let debug_text = format!("{settings:?}");
        assert!(debug_text.contains("[REDACTED]"));
        assert!(!debug_text.contains("UltraSecretPass!2026"));

        let view = settings.to_sanitized_view();
        assert!(view.has_relay_password);
    }

    #[test]
    fn encrypted_settings_roundtrip_and_no_plaintext_password_on_disk() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "zclip_desktop_settings_test_{}",
            hex::encode(random_bytes::<6>())
        ));
        let settings_path = tmp_dir.join("settings.cbor");
        let keys = DeviceKeyMaterial::generate();
        let store = SettingsStore::new(settings_path.clone(), keys.storage_master_key())
            .expect("创建配置存储应成功");

        // 首次尚无文件时返回默认配置。
        let initial = store.load_or_default().expect("无文件时应返回默认配置");
        assert_eq!(initial.quick_sleep_secs, 300);

        let secret_password = "ZClip-Relay-Secret-Password-98765";
        let mut updated = initial;
        updated.device_name = "我的办公 Mac".to_string();
        updated.theme = ThemeMode::Dark;
        updated.glass_enabled = false;
        updated.quick_shortcut = "CommandOrControl+Alt+V".to_string();
        updated.quick_pinned = true;
        updated.apply_sleep_mode(QuickWindowSleepMode::KeepWarm);
        updated.relay_server_url = Some("https://relay.example.com".to_string());
        updated.relay_password = Some(secret_password.to_string());

        store.save(&updated).expect("保存加密配置应成功");

        // 验证磁盘密文中不包含明文密码、中转地址或设备名。
        let raw_bytes = fs::read(&settings_path).expect("读取磁盘密文文件应成功");
        assert!(
            !raw_bytes
                .windows(secret_password.len())
                .any(|w| w == secret_password.as_bytes()),
            "磁盘配置文件严禁包含中转密码明文"
        );
        assert!(
            !raw_bytes
                .windows("relay.example.com".len())
                .any(|w| w == b"relay.example.com"),
            "磁盘配置文件严禁包含明文服务器地址"
        );

        // 模拟重启后重新打开配置存储并恢复全部字段。
        let reopened = SettingsStore::new(settings_path.clone(), keys.storage_master_key())
            .expect("重新打开配置存储应成功");
        let loaded = reopened.load().expect("重启后应无损恢复配置");
        assert_eq!(loaded, updated);
        assert_eq!(loaded.sleep_mode(), QuickWindowSleepMode::KeepWarm);

        // 用另一台设备主密钥尝试读取必须解密失败。
        let other_keys = DeviceKeyMaterial::generate();
        let wrong_store =
            SettingsStore::new(settings_path.clone(), other_keys.storage_master_key())
                .expect("构造异密钥存储");
        assert!(wrong_store.load().is_err());

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn settings_reject_invalid_relay_scheme() {
        for bad in [
            "ftp://invalid.example.com",
            "ws://relay.example.com",
            "wss://relay.example.com",
            "javascript:alert(1)",
            "https://",
        ] {
            let mut settings = DesktopSettings {
                relay_server_url: Some(bad.to_string()),
                ..Default::default()
            };
            assert!(
                matches!(
                    settings.normalize_and_validate(),
                    Err(SettingsError::InvalidInput(_))
                ),
                "应拒绝非法中转地址: {bad}"
            );
        }

        for good in ["http://127.0.0.1:8787", "https://relay.example.com/path"] {
            let mut settings = DesktopSettings {
                relay_server_url: Some(good.to_string()),
                ..Default::default()
            };
            assert!(
                settings.normalize_and_validate().is_ok(),
                "应接受合法中转地址: {good}"
            );
        }
    }

    #[test]
    fn appearance_and_edge_dock_fields_normalize_and_roundtrip() {
        let mut settings = DesktopSettings {
            sidebar_collapsed: true,
            main_window_translucency: 180,
            quick_window_translucency: 72,
            edge_dock_enabled: true,
            dock_side: "LEFT".to_string(),
            hover_expand_delay_ms: 2500,
            leave_collapse_delay_ms: 20,
            collapsed_strip_width: 9,
            quick_width: 999,
            quick_height: 100,
            docking_haptics: false,
            ..Default::default()
        };
        settings
            .normalize_and_validate()
            .expect("外观与边缘吸附字段规范化应成功");

        assert!(settings.sidebar_collapsed);
        assert_eq!(settings.main_window_translucency, 100);
        assert_eq!(settings.quick_window_translucency, 72);
        assert_eq!(settings.dock_side, "left");
        assert_eq!(settings.hover_expand_delay_ms, 1000);
        assert_eq!(settings.leave_collapse_delay_ms, 100);
        assert_eq!(settings.collapsed_strip_width, 10);
        assert_eq!(settings.quick_width, 560);
        assert_eq!(settings.quick_height, 340);
        assert!(!settings.docking_haptics);
    }

    #[test]
    fn smart_paste_and_privacy_settings_normalize_serialize_and_roundtrip() {
        let mut settings = DesktopSettings::default();
        assert!(!settings.auto_paste_enabled);
        assert!(!settings.plain_text_paste_default);
        assert!(settings.dedup_enabled);
        assert_eq!(settings.secret_guard_policy, SecretGuardPolicy::LocalOnly);
        assert_eq!(settings.otp_auto_expire_secs, 60);

        // 超过 600 秒的 OTP 自动焚毁值应裁剪至 600。
        settings.auto_paste_enabled = true;
        settings.plain_text_paste_default = true;
        settings.dedup_enabled = false;
        settings.secret_guard_policy = SecretGuardPolicy::Ignore;
        settings.otp_auto_expire_secs = 9999;
        settings
            .normalize_and_validate()
            .expect("智能粘贴与隐私字段规范化应成功");
        assert_eq!(settings.otp_auto_expire_secs, 600);

        // 0 秒表示关闭 OTP 自动焚毁，应原样保留。
        let mut disabled_otp = settings.clone();
        disabled_otp.otp_auto_expire_secs = 0;
        disabled_otp.normalize_and_validate().unwrap();
        assert_eq!(disabled_otp.otp_auto_expire_secs, 0);

        // 校验视图 JSON 严格满足冻结的 camelCase + snake_case 枚举命名契约。
        let view = settings.to_sanitized_view();
        let json = serde_json::to_value(&view).expect("序列化 DesktopSettingsView 应成功");
        assert_eq!(json["autoPasteEnabled"], serde_json::json!(true));
        assert_eq!(json["plainTextPasteDefault"], serde_json::json!(true));
        assert_eq!(json["dedupEnabled"], serde_json::json!(false));
        assert_eq!(json["secretGuardPolicy"], serde_json::json!("ignore"));
        assert_eq!(json["otpAutoExpireSecs"], serde_json::json!(600));

        assert_eq!(
            serde_json::to_value(SecretGuardPolicy::Off).unwrap(),
            serde_json::json!("off")
        );
        assert_eq!(
            serde_json::to_value(SecretGuardPolicy::LocalOnly).unwrap(),
            serde_json::json!("local_only")
        );

        // 验证加密 CBOR 持久化往返不丢新字段。
        let tmp_dir = std::env::temp_dir().join(format!(
            "zclip_desktop_settings_smart_{}",
            hex::encode(random_bytes::<6>())
        ));
        let path = tmp_dir.join("settings.cbor");
        let keys = DeviceKeyMaterial::generate();
        let store = SettingsStore::new(path, keys.storage_master_key()).unwrap();
        store.save(&settings).unwrap();
        let loaded = store.load().unwrap();
        assert!(loaded.auto_paste_enabled);
        assert!(loaded.plain_text_paste_default);
        assert!(!loaded.dedup_enabled);
        assert_eq!(loaded.secret_guard_policy, SecretGuardPolicy::Ignore);
        assert_eq!(loaded.otp_auto_expire_secs, 600);
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn updater_settings_validate_mirror_url_interval_and_roundtrip() {
        let mut settings = DesktopSettings::default();
        assert!(settings.auto_check_updates);
        assert_eq!(settings.update_check_interval_minutes, 10);
        assert!(!settings.auto_install_updates);
        assert_eq!(settings.update_mirror_mode, "auto");
        assert!(settings.update_mirror_url.is_empty());
        assert_eq!(settings.last_seen_version, None);

        // 规范化自定义 HTTPS 镜像地址、检查频率与版本号。
        settings.update_check_interval_minutes = 2;
        settings.update_mirror_mode = "CUSTOM".to_string();
        settings.update_mirror_url = "https://mirror.example.com/gh".to_string();
        settings.last_seen_version = Some("v0.0.2".to_string());
        settings.auto_install_updates = true;
        settings
            .normalize_and_validate()
            .expect("合法自动更新配置应通过校验");

        assert_eq!(settings.update_check_interval_minutes, 5);
        assert_eq!(settings.update_mirror_mode, "custom");
        assert_eq!(settings.update_mirror_url, "https://mirror.example.com/gh/");
        assert_eq!(settings.last_seen_version.as_deref(), Some("0.0.2"));

        // 脱敏 Debug 绝不泄露自定义镜像地址明文。
        let debug_text = format!("{settings:?}");
        assert!(!debug_text.contains("mirror.example.com"));
        assert!(debug_text.contains("has_update_mirror_url: true"));

        // 非法镜像地址与非法模式必须被拒绝。
        for bad_url in [
            "http://insecure.mirror.example.com/",
            "https://user:pass@mirror.example.com/",
            "https://mirror.example.com/?token=1",
            "https://mirror.example.com/#frag",
            "not-a-url",
        ] {
            let mut bad = DesktopSettings {
                update_mirror_url: bad_url.to_string(),
                ..Default::default()
            };
            assert!(
                bad.normalize_and_validate().is_err(),
                "应拒绝非法更新镜像地址: {bad_url}"
            );
        }

        let mut bad_mode = DesktopSettings {
            update_mirror_mode: "invalid-mode".to_string(),
            ..Default::default()
        };
        assert!(bad_mode.normalize_and_validate().is_err());

        // 加密 CBOR 持久化往返保留全部自动更新字段。
        let tmp_dir = std::env::temp_dir().join(format!(
            "zclip_desktop_settings_updater_{}",
            hex::encode(random_bytes::<6>())
        ));
        let path = tmp_dir.join("settings.cbor");
        let keys = DeviceKeyMaterial::generate();
        let store = SettingsStore::new(path, keys.storage_master_key()).unwrap();
        store.save(&settings).unwrap();
        let loaded = store.load().unwrap();
        assert_eq!(loaded.update_mirror_mode, "custom");
        assert_eq!(loaded.update_mirror_url, "https://mirror.example.com/gh/");
        assert_eq!(loaded.last_seen_version.as_deref(), Some("0.0.2"));
        assert!(loaded.auto_install_updates);
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn relay_server_pubkey_validates_normalizes_and_formats_fingerprint() {
        use zclip_crypto::auth::ServerIdentityKey;

        let server_key = ServerIdentityKey::generate();
        let pub_hex_lower = server_key.public_key_hex();
        let pub_hex_upper = format!("  {}  ", pub_hex_lower.to_ascii_uppercase());

        // 1. 合法大写带空白公钥应规范化为 64 位小写十六进制，并在视图与 Debug 中安全展示短指纹。
        let mut settings = DesktopSettings {
            relay_server_url: Some("https://relay.example.com".to_string()),
            relay_password: Some("SecretRelayPass!123".to_string()),
            relay_server_pubkey: Some(pub_hex_upper),
            ..Default::default()
        };
        settings
            .normalize_and_validate()
            .expect("合法服务端 Ed25519 公钥应通过校验");
        assert_eq!(
            settings.relay_server_pubkey.as_deref(),
            Some(pub_hex_lower.as_str())
        );
        let expected_fp = server_key.short_fingerprint();
        assert_eq!(
            settings.relay_server_fingerprint().as_deref(),
            Some(expected_fp.as_str())
        );

        let view = settings.to_sanitized_view();
        assert_eq!(
            view.relay_server_pubkey.as_deref(),
            Some(pub_hex_lower.as_str())
        );
        assert_eq!(
            view.relay_server_fingerprint.as_deref(),
            Some(expected_fp.as_str())
        );
        let view_json = serde_json::to_value(&view).expect("序列化视图应成功");
        assert_eq!(
            view_json["relayServerPubkey"],
            serde_json::json!(pub_hex_lower)
        );
        assert_eq!(
            view_json["relayServerFingerprint"],
            serde_json::json!(expected_fp)
        );

        let debug_text = format!("{settings:?}");
        assert!(debug_text.contains("[REDACTED]"));
        assert!(!debug_text.contains("SecretRelayPass!123"));
        assert!(debug_text.contains(&expected_fp));

        // 2. 纯空白公钥应归一为 None。
        let mut blank = DesktopSettings {
            relay_server_pubkey: Some("   \t ".to_string()),
            ..Default::default()
        };
        blank
            .normalize_and_validate()
            .expect("空白服务端公钥应归一为 None");
        assert_eq!(blank.relay_server_pubkey, None);

        // 3. 长度非法或非十六进制字符的公钥必须被拒绝。
        for bad in ["abcd", "zz".repeat(32).as_str(), &"0".repeat(63)] {
            let mut invalid = DesktopSettings {
                relay_server_pubkey: Some(bad.to_string()),
                ..Default::default()
            };
            assert!(
                matches!(
                    invalid.normalize_and_validate(),
                    Err(SettingsError::InvalidInput(_))
                ),
                "应拒绝非法服务端公钥: {bad}"
            );
        }
    }

    #[test]
    fn relay_server_pubkey_patch_clear_and_url_change_linkage() {
        use zclip_crypto::auth::ServerIdentityKey;

        let key1 = ServerIdentityKey::generate();
        let key2 = ServerIdentityKey::generate();

        let mut settings = DesktopSettings {
            relay_server_url: Some("https://relay-a.example.com".to_string()),
            relay_server_pubkey: Some(key1.public_key_hex()),
            ..Default::default()
        };
        settings.normalize_and_validate().unwrap();

        // 1. 仅保存相同中转地址（未提供新公钥）时保留原有已锁定公钥。
        let same_url_effects = settings.apply_patch(&UpdateSettingsRequest {
            relay_server_url: Some("https://relay-a.example.com".to_string()),
            ..Default::default()
        });
        assert!(same_url_effects.relay_changed);
        assert_eq!(
            settings.relay_server_pubkey.as_deref(),
            Some(key1.public_key_hex().as_str())
        );

        // 2. 更换为不同的中转地址且补丁未指定新公钥时，必须自动清空旧公钥允许重新 TOFU。
        let switch_effects = settings.apply_patch(&UpdateSettingsRequest {
            relay_server_url: Some("https://relay-b.example.com".to_string()),
            ..Default::default()
        });
        assert!(switch_effects.relay_changed);
        assert_eq!(settings.relay_server_pubkey, None);

        // 3. 更换中转地址同时显式指定新公钥时，应应用并校验新公钥。
        let switch_with_pk = settings.apply_patch(&UpdateSettingsRequest {
            relay_server_url: Some("https://relay-c.example.com".to_string()),
            relay_server_pubkey: Some(key2.public_key_hex()),
            ..Default::default()
        });
        assert!(switch_with_pk.relay_changed);
        settings.normalize_and_validate().unwrap();
        assert_eq!(
            settings.relay_server_pubkey.as_deref(),
            Some(key2.public_key_hex().as_str())
        );

        // 4. 显式重置指纹（clear_relay_server_pubkey）应清空公钥并标记中转变更。
        let clear_effects = settings.apply_patch(&UpdateSettingsRequest {
            clear_relay_server_pubkey: true,
            ..Default::default()
        });
        assert!(clear_effects.relay_changed);
        assert_eq!(settings.relay_server_pubkey, None);
    }

    #[test]
    fn legacy_settings_cbor_without_relay_server_pubkey_loads_as_none() {
        /// 模拟未包含 `relay_server_pubkey` 字段的旧版 `settings.cbor` 载荷。
        #[derive(Serialize)]
        struct LegacyDesktopSettings {
            version: u64,
            device_name: String,
            theme: ThemeMode,
            glass_enabled: bool,
            quick_shortcut: String,
            quick_pinned: bool,
            quick_sleep_secs: u64,
            quick_keep_warm: bool,
            relay_server_url: Option<String>,
            relay_password: Option<String>,
        }

        let tmp_dir = std::env::temp_dir().join(format!(
            "zclip_desktop_settings_legacy_pubkey_{}",
            hex::encode(random_bytes::<6>())
        ));
        fs::create_dir_all(&tmp_dir).unwrap();
        let settings_path = tmp_dir.join("settings.cbor");
        let keys = DeviceKeyMaterial::generate();
        let store = SettingsStore::new(settings_path.clone(), keys.storage_master_key()).unwrap();

        let legacy = LegacyDesktopSettings {
            version: SETTINGS_VERSION,
            device_name: "旧版工作站".to_string(),
            theme: ThemeMode::Dark,
            glass_enabled: true,
            quick_shortcut: DEFAULT_QUICK_SHORTCUT.to_string(),
            quick_pinned: false,
            quick_sleep_secs: 300,
            quick_keep_warm: false,
            relay_server_url: Some("https://legacy-relay.example.com".to_string()),
            relay_password: None,
        };
        let cipher =
            LocalStorageCipher::derive(keys.storage_master_key(), "desktop_settings").unwrap();
        let plain = to_canonical_cbor(&legacy).unwrap();
        let encrypted = cipher.encrypt(&plain, SETTINGS_AAD).unwrap();
        write_private_file_bytes(&settings_path, &encrypted).unwrap();

        let loaded = store.load().expect("旧版 settings.cbor 应向下兼容反序列化");
        assert_eq!(loaded.device_name, "旧版工作站");
        assert_eq!(
            loaded.relay_server_url.as_deref(),
            Some("https://legacy-relay.example.com")
        );
        assert_eq!(loaded.relay_password, None);
        assert_eq!(loaded.relay_server_pubkey, None);
        assert_eq!(loaded.relay_server_fingerprint(), None);

        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
