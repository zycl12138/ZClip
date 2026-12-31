//! 官方 Tauri v2 自动更新与国内镜像容灾模块（参考 ZMemo 生产级安全实现）。
//!
//! 核心安全与稳定性约束：
//! - 严格复用 `tauri-plugin-updater` 内嵌 Minisign Ed25519 公钥签名验证，绝不绕过验签或降级 HTTP；
//! - 支持「国内镜像加速 / GitHub 直连 / 自定义 HTTPS 镜像」三档源策略，支持清单与安装包双层自动容灾回退；
//! - 强制 HTTPS-only、禁用 Referer、自定义防 SSRF 重定向策略（封禁内网/回环/链路本地/CGNAT 与超跳重定向）；
//! - 流式下载实时执行 256 MiB 体积硬上限，超限立即中止任务，防止恶意或异常大响应耗尽内存；
//! - 自动更新前支持跨窗口安全态探测，避免在用户编辑备注、配对核对或文件传输中途打断重启；
//! - 所有结构化日志仅记录固定 ASCII 错误类别与 HTTP 状态码，绝不泄露自定义镜像域名、端口或路径。

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Listener, Manager, Url};
use tauri_plugin_updater::UpdaterExt;
use tracing::{error, info, warn};
use zclip_crypto::random_bytes;

use crate::commands::SharedDesktopRuntime;
use crate::settings::normalize_update_mirror_url;

/// 前端订阅的更新下载/安装阶段进度事件名。
pub const EVENT_UPDATE_PROGRESS: &str = "zclip://update-progress";

/// 自动更新前向存活窗口广播的安全态探测事件名。
pub const EVENT_UPDATE_SAFETY_PROBE: &str = "zclip://update-safety-probe";

/// 存活窗口响应自动更新安全态探测的回执事件名。
pub const EVENT_UPDATE_SAFETY_REPLY: &str = "zclip://update-safety-reply";

/// 安装前跨窗口安全态确认超时时间（毫秒）。
const PRE_INSTALL_PROBE_TIMEOUT: Duration = Duration::from_millis(2500);

/// 官方 ZClip 仓库 Releases URL 前缀（仅允许从此官方前缀进行镜像改写）。
const CANONICAL_RELEASES_PREFIX: &str = "https://github.com/zycl12138/ZClip/";

/// 官方 `latest.json` 清单地址。
const CANONICAL_LATEST_MANIFEST_URL: &str =
    "https://github.com/zycl12138/ZClip/releases/latest/download/latest.json";

/// 内置国内加速镜像节点（按优先级依次尝试，最终自动回退 GitHub 直连）。
const BUILTIN_MIRRORS: &[(&str, &str)] = &[
    ("gh-proxy.com", "https://gh-proxy.com/"),
    ("hk.gh-proxy.com", "https://hk.gh-proxy.com/"),
    ("ghproxy.net", "https://ghproxy.net/"),
];

/// GitHub 直连展示名称。
const DIRECT_LABEL: &str = "GitHub 直连";
/// GitHub 直连日志脱敏标签。
const DIRECT_LOG_LABEL: &str = "direct";
/// 自定义镜像日志脱敏标签（严禁输出真实域名/端口/路径）。
const CUSTOM_LOG_LABEL: &str = "custom-mirror";

/// 单次检查更新清单超时时间。
const CHECK_TIMEOUT: Duration = Duration::from_secs(10);
/// 单次下载更新包超时时间。
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(120);
/// 最大允许 HTTPS 重定向跳数。
const MAX_UPDATE_REDIRECT_HOPS: usize = 10;
/// 单个更新安装包下载体积硬上限（256 MiB）。
const MAX_UPDATE_DOWNLOAD_BYTES: u64 = 256 * 1024 * 1024;

/// 进程级安装并发互斥标记，防止重复触发多路下载安装。
static INSTALL_UPDATE_IN_FLIGHT: AtomicBool = AtomicBool::new(false);

/// 面向前端的检查更新结果 DTO。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct UpdateCheckResultDto {
    /// 当前运行的应用版本号。
    pub current_version: String,
    /// 是否检测到可升级的新版本。
    pub available: bool,
    /// 新版本号（有更新时存在）。
    pub version: Option<String>,
    /// 新版本发布日期（RFC 3339 文本，若清单提供）。
    pub date: Option<String>,
    /// 新版本面向用户的更新说明 Markdown。
    pub body: Option<String>,
    /// 面向用户的友好错误文案（全部线路失败时返回）。
    pub error: Option<String>,
    /// 命中的更新源展示名称（如 `"gh-proxy.com"` 或 `"GitHub 直连"`）。
    pub source: Option<String>,
}

/// 面向前端的更新下载与安装进度事件载荷。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct UpdateProgressPayload {
    /// 当前阶段：`"downloading"` / `"installing"` / `"restarting"`。
    pub phase: String,
    /// 已下载字节数。
    pub downloaded: u64,
    /// 总字节数（若服务端提供 `Content-Length`）。
    pub total: Option<u64>,
    /// 下载百分比（`0..=100`）。
    pub percent: Option<u8>,
}

/// 基于 RAII 的安装并发保护守卫，离开作用域自动释放锁。
struct InstallInFlightGuard;

impl InstallInFlightGuard {
    /// 尝试获取全局唯一安装执行权；若已有任务在进行则返回 `None`。
    fn try_acquire() -> Option<Self> {
        INSTALL_UPDATE_IN_FLIGHT
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| Self)
    }
}

impl Drop for InstallInFlightGuard {
    /// 释放安装并发锁。
    fn drop(&mut self) {
        INSTALL_UPDATE_IN_FLIGHT.store(false, Ordering::Release);
    }
}

/// 单个候选更新线路定义。
#[derive(Debug, Clone, PartialEq, Eq)]
struct UpdateSource {
    /// 面向前端展示的线路名称。
    label: String,
    /// 面向日志记录的脱敏标识（自定义镜像固定为 `"custom-mirror"`）。
    log_label: String,
    /// 可选 HTTPS 镜像前缀；`None` 表示 GitHub 直连。
    mirror_prefix: Option<String>,
}

impl UpdateSource {
    /// 构造 GitHub 直连更新源。
    fn direct() -> Self {
        Self {
            label: DIRECT_LABEL.to_string(),
            log_label: DIRECT_LOG_LABEL.to_string(),
            mirror_prefix: None,
        }
    }

    /// 判断当前线路是否为 GitHub 直连。
    fn is_direct(&self) -> bool {
        self.mirror_prefix.is_none()
    }
}

/// 返回最近一次验证成功可用线路的进程内缓存槽。
fn last_working_source() -> &'static Mutex<Option<UpdateSource>> {
    static CELL: OnceLock<Mutex<Option<UpdateSource>>> = OnceLock::new();
    CELL.get_or_init(|| Mutex::new(None))
}

/// 读取最近一次验证可用的更新线路。
fn read_last_working_source() -> Option<UpdateSource> {
    last_working_source()
        .lock()
        .ok()
        .and_then(|guard| guard.clone())
}

/// 记住本次验签成功的更新线路，后续优先复用以降低探测延迟。
fn remember_working_source(source: &UpdateSource) {
    if let Ok(mut guard) = last_working_source().lock() {
        *guard = Some(source.clone());
    }
}

/// 安装前安全态探测广播载荷。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct UpdateSafetyProbePayload {
    request_id: String,
    version: String,
    phase: String,
}

/// 窗口回传的安全态确认载荷。
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateSafetyReplyPayload {
    request_id: String,
    window_label: String,
    safe: bool,
    #[serde(default)]
    reason: Option<String>,
}

/// 跨窗口安装前安全态汇聚判定结果。
#[derive(Debug, Clone, PartialEq, Eq)]
enum WindowSafetyDecision {
    /// 所有受控窗口均已确认可安全重启更新。
    Safe,
    /// 至少一个窗口正处于编辑或传输状态，暂缓更新。
    Unsafe {
        window_label: String,
        reason: Option<String>,
    },
    /// 等待部分窗口回复超时，按 fail-closed 原则暂缓更新。
    Timeout { missing_windows: Vec<String> },
}

/// 判断给定窗口标签是否参与自动更新前安全态确认（目前仅主窗口包含编辑表单与配对确认）。
fn is_safety_relevant_window(label: &str) -> bool {
    label == crate::MAIN_WINDOW_LABEL
}

/// 跨窗口安全态确认追踪器。
struct WindowSafetyTracker {
    request_id: String,
    expected_windows: HashSet<String>,
    confirmed_safe: HashSet<String>,
}

impl WindowSafetyTracker {
    /// 创建追踪器，记录本次探测的唯一请求 ID 与待确认窗口集合。
    fn new(request_id: String, expected_windows: HashSet<String>) -> Self {
        Self {
            request_id,
            expected_windows,
            confirmed_safe: HashSet::new(),
        }
    }

    /// 吸收单条窗口回执；若已可给出最终安全或暂缓结论则返回 `Some`。
    fn observe(&mut self, reply: UpdateSafetyReplyPayload) -> Option<WindowSafetyDecision> {
        if reply.request_id != self.request_id {
            return None;
        }
        if !reply.safe {
            return Some(WindowSafetyDecision::Unsafe {
                window_label: reply.window_label,
                reason: reply.reason,
            });
        }
        if self.expected_windows.contains(&reply.window_label) {
            self.confirmed_safe.insert(reply.window_label);
        }
        if self.confirmed_safe.len() >= self.expected_windows.len() {
            return Some(WindowSafetyDecision::Safe);
        }
        None
    }

    /// 构造超时暂缓结论，列出未及时应答的窗口标签列表。
    fn timeout_decision(&self) -> WindowSafetyDecision {
        let mut missing: Vec<String> = self
            .expected_windows
            .difference(&self.confirmed_safe)
            .cloned()
            .collect();
        missing.sort();
        WindowSafetyDecision::Timeout {
            missing_windows: missing,
        }
    }
}

/// 在给定超时时间内阻塞等待全部相关窗口回复安全态确认（无忙轮询）。
fn wait_for_window_safety(
    rx: mpsc::Receiver<UpdateSafetyReplyPayload>,
    mut tracker: WindowSafetyTracker,
    timeout: Duration,
) -> WindowSafetyDecision {
    if tracker.expected_windows.is_empty() {
        return WindowSafetyDecision::Safe;
    }
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return tracker.timeout_decision();
        }
        match rx.recv_timeout(remaining) {
            Ok(reply) => {
                if let Some(decision) = tracker.observe(reply) {
                    return decision;
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                return tracker.timeout_decision();
            }
        }
    }
}

/// 自动更新重启前再次向所有相关存活窗口确认无未保存输入或进行中文件传输。
async fn confirm_all_windows_safe_before_install(
    app: &AppHandle,
    version: &str,
) -> Result<(), String> {
    let expected_windows: HashSet<String> = app
        .webview_windows()
        .keys()
        .filter(|label| is_safety_relevant_window(label))
        .cloned()
        .collect();
    if expected_windows.is_empty() {
        return Ok(());
    }

    let request_id = hex::encode(random_bytes::<12>());
    let expected_count = expected_windows.len();
    let tracker = WindowSafetyTracker::new(request_id.clone(), expected_windows);
    let (tx, rx) = mpsc::channel::<UpdateSafetyReplyPayload>();

    let listener_id = app.listen(EVENT_UPDATE_SAFETY_REPLY, move |event| {
        if let Ok(reply) = serde_json::from_str::<UpdateSafetyReplyPayload>(event.payload()) {
            let _ = tx.send(reply);
        }
    });

    if let Err(err) = app.emit(
        EVENT_UPDATE_SAFETY_PROBE,
        UpdateSafetyProbePayload {
            request_id,
            version: version.to_string(),
            phase: "pre-install".to_string(),
        },
    ) {
        app.unlisten(listener_id);
        warn!(error = %err, "发送安装前窗口安全态探测失败");
        return Err("UPDATE_DEFERRED: 发送安装前安全确认失败，已安全暂缓更新".to_string());
    }

    let decision = tauri::async_runtime::spawn_blocking(move || {
        wait_for_window_safety(rx, tracker, PRE_INSTALL_PROBE_TIMEOUT)
    })
    .await;
    app.unlisten(listener_id);

    match decision {
        Ok(WindowSafetyDecision::Safe) => {
            info!(
                expected_count,
                version, "安装前窗口安全态确认全部通过，准备执行重启更新"
            );
            Ok(())
        }
        Ok(WindowSafetyDecision::Unsafe {
            window_label,
            reason,
        }) => {
            info!(window_label = %window_label, "自动更新安装前检测到活跃操作，已安全暂缓");
            let msg = reason
                .map(|r| r.trim().to_string())
                .filter(|r| !r.is_empty())
                .unwrap_or_else(|| "检测到正在编辑或传输任务，已暂缓自动更新".to_string());
            Err(format!("UPDATE_DEFERRED: {msg}"))
        }
        Ok(WindowSafetyDecision::Timeout { missing_windows }) => {
            warn!(
                missing = %missing_windows.join(","),
                "等待窗口安全态确认超时，按安全策略暂缓自动更新"
            );
            Err("UPDATE_DEFERRED: 等待窗口确认当前状态超时，已安全暂缓更新".to_string())
        }
        Err(_) => {
            warn!("安装前安全态探测任务异常，已安全暂缓更新");
            Err("UPDATE_DEFERRED: 安装前状态确认异常，已安全暂缓更新".to_string())
        }
    }
}

/// 解析镜像配置读取结果；发生异常时严格降级为 GitHub 直连，绝不越权经过第三方节点。
fn resolve_mirror_settings_result(
    result: Option<Result<(String, String), String>>,
) -> (String, String) {
    match result {
        Some(Ok(pair)) => pair,
        _ => ("direct".to_string(), String::new()),
    }
}

/// 从桌面运行时安全读取当前更新加速源模式与自定义镜像前缀。
fn read_mirror_settings(app: &AppHandle) -> (String, String) {
    let raw = app.try_state::<SharedDesktopRuntime>().map(|rt| {
        rt.current_settings()
            .map(|s| (s.update_mirror_mode, s.update_mirror_url))
            .map_err(|e| e.to_string())
    });
    if !matches!(raw, Some(Ok(_))) {
        warn!("读取更新镜像设置失败，已安全降级为 GitHub 直连模式");
    }
    resolve_mirror_settings_result(raw)
}

/// 生成自定义镜像的前端友好展示名（仅在 UI 内显示域名，日志始终使用固定脱敏标签）。
fn custom_source_label(normalized_prefix: &str) -> String {
    Url::parse(normalized_prefix)
        .ok()
        .and_then(|u| u.host_str().map(|h| format!("自定义镜像 ({h})")))
        .unwrap_or_else(|| "自定义镜像".to_string())
}

/// 剥离错误信息中的 `http://` / `https://` URL，避免把 URL 端口号（如 `:404`）误判为 HTTP 状态码。
fn strip_urls_for_classification(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = match (rest.find("http://"), rest.find("https://")) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    } {
        out.push_str(&rest[..pos]);
        let after = &rest[pos..];
        let end = after
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ')' | ']' | '>' | ','))
            .unwrap_or(after.len());
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}

/// 从去 URL 后的错误信息中提取明确的 HTTP 4xx/5xx 状态码。
fn extract_http_status_code(err_str: &str) -> Option<u16> {
    let cleaned = strip_urls_for_classification(err_str).to_ascii_lowercase();
    for marker in [
        "status code ",
        "status: ",
        "status=",
        "status ",
        "http status ",
        "http ",
    ] {
        let mut slice = cleaned.as_str();
        while let Some(idx) = slice.find(marker) {
            let after = &slice[idx + marker.len()..];
            let trimmed = after.trim_start_matches(['(', '[', ':']);
            let digits: String = trimmed.chars().take_while(|c| c.is_ascii_digit()).collect();
            if digits.len() == 3 {
                let next_ok = trimmed[3..]
                    .chars()
                    .next()
                    .map(|c| !c.is_ascii_digit())
                    .unwrap_or(true);
                if next_ok {
                    if let Ok(code) = digits.parse::<u16>() {
                        if (400..=599).contains(&code) {
                            return Some(code);
                        }
                    }
                }
            }
            slice = after;
        }
    }
    if cleaned.contains("404 not found") {
        return Some(404);
    }
    None
}

/// 将更新器底层错误归类为固定 ASCII 类别令牌与可选状态码，保证日志零泄露自定义镜像地址与路径。
fn summarize_updater_error_for_log(err_str: &str) -> String {
    let cleaned = strip_urls_for_classification(err_str).to_ascii_lowercase();
    let status = extract_http_status_code(err_str);
    let category = if cleaned.contains("signature")
        || cleaned.contains("minisign")
        || cleaned.contains("pubkey")
        || cleaned.contains("public key")
        || cleaned.contains("verify")
    {
        "signature-verify"
    } else if cleaned.contains("redirect") {
        "redirect-blocked"
    } else if cleaned.contains("size limit") || cleaned.contains("exceeded max download") {
        "size-limit"
    } else if cleaned.contains("timed out") || cleaned.contains("timeout") {
        "timeout"
    } else if cleaned.contains("tls")
        || cleaned.contains("ssl")
        || cleaned.contains("certificate")
        || cleaned.contains("handshake")
    {
        "tls"
    } else if cleaned.contains("dns")
        || cleaned.contains("lookup")
        || cleaned.contains("resolve")
        || cleaned.contains("connection refused")
        || cleaned.contains("connection reset")
        || cleaned.contains("connect")
        || cleaned.contains("network")
        || cleaned.contains("unreachable")
        || cleaned.contains("broken pipe")
        || cleaned.contains("eof")
        || cleaned.contains("error sending request")
    {
        "network"
    } else if cleaned.contains("invalid canonical")
        || cleaned.contains("invalid mirrored")
        || cleaned.contains("invalid url")
        || cleaned.contains("invalid endpoint")
        || cleaned.contains("https")
    {
        "invalid-url"
    } else if cleaned.contains("valid release json") {
        "release-not-found"
    } else if status.is_some() {
        "http-error"
    } else if cleaned.contains("json")
        || cleaned.contains("deserialize")
        || cleaned.contains("parse")
        || cleaned.contains("decode")
    {
        "parse-error"
    } else if cleaned.contains("install")
        || cleaned.contains("permission")
        || cleaned.contains("zip")
        || cleaned.contains("tar")
        || cleaned.contains("extract")
        || cleaned.contains("io error")
    {
        "install-io"
    } else {
        "request-failed"
    };

    match status {
        Some(code) => format!("{category} (status={code})"),
        None => category.to_string(),
    }
}

/// 按用户更新源设置构建有序容灾候选链路。
///
/// - `"direct"`：仅尝试 GitHub 直连，绝不经过第三方加速节点；
/// - `"custom"`：已校验自定义 HTTPS 镜像优先，随后依次回退内置镜像与 GitHub 直连；
/// - `"auto"`（默认）：内置国内镜像（若记忆了上次可用线路则置顶），最后回退 GitHub 直连。
fn build_update_sources(
    mode: &str,
    custom_url: &str,
    preferred: Option<&UpdateSource>,
    allow_promote_preferred: bool,
) -> Vec<UpdateSource> {
    let normalized_mode = mode.trim().to_ascii_lowercase();
    if normalized_mode == "direct" {
        return vec![UpdateSource::direct()];
    }

    let mut list: Vec<UpdateSource> = Vec::with_capacity(BUILTIN_MIRRORS.len() + 2);
    let mut push_unique = |src: UpdateSource| {
        if !list
            .iter()
            .any(|item| item.mirror_prefix == src.mirror_prefix)
        {
            list.push(src);
        }
    };

    let has_custom_head = if normalized_mode == "custom" {
        match normalize_update_mirror_url(custom_url) {
            Ok(norm) if !norm.is_empty() => {
                push_unique(UpdateSource {
                    label: custom_source_label(&norm),
                    log_label: CUSTOM_LOG_LABEL.to_string(),
                    mirror_prefix: Some(norm),
                });
                true
            }
            _ => false,
        }
    } else {
        false
    };

    for (label, prefix) in BUILTIN_MIRRORS {
        push_unique(UpdateSource {
            label: (*label).to_string(),
            log_label: (*label).to_string(),
            mirror_prefix: Some((*prefix).to_string()),
        });
    }
    push_unique(UpdateSource::direct());

    // 提升上次已验证成功的节点至首位（不覆盖用户显式配置的自定义镜像首位）。
    if allow_promote_preferred && !has_custom_head {
        if let Some(pref) = preferred {
            if let Some(idx) = list
                .iter()
                .position(|item| item.mirror_prefix == pref.mirror_prefix)
            {
                if idx > 0 {
                    let chosen = list.remove(idx);
                    list.insert(0, chosen);
                }
            }
        }
    }

    list
}

/// 严格白名单校验官方 ZClip Releases 及 GitHub 发行资产域名（禁止非 HTTPS、内嵌凭据、非默认端口）。
fn is_allowed_canonical_release_url(url: &Url) -> bool {
    if url.scheme() != "https" {
        return false;
    }
    if !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    if url.port().is_some() {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    if host.eq_ignore_ascii_case("github.com") {
        return url.as_str().starts_with(CANONICAL_RELEASES_PREFIX);
    }
    host.eq_ignore_ascii_case("objects.githubusercontent.com")
        || host.eq_ignore_ascii_case("release-assets.githubusercontent.com")
}

/// 判断 IPv4 地址是否属于回环、私网、链路本地、CGNAT 或广播/组播等禁连网段。
fn is_disallowed_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64;
    let is_zero_net = octets[0] == 0;
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_link_local()
        || ip.is_private()
        || ip.is_broadcast()
        || ip.is_multicast()
        || is_cgnat
        || is_zero_net
}

/// 判断 IPv6 地址（含 IPv4 映射/兼容地址）是否属于禁连内网/回环网段。
fn is_disallowed_ipv6(ip: Ipv6Addr) -> bool {
    let segs = ip.segments();
    if segs[0] == 0
        && segs[1] == 0
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0
        && (segs[5] == 0xffff || (segs[5] == 0 && (segs[6] != 0 || segs[7] > 1)))
    {
        let [a, b] = segs[6].to_be_bytes();
        let [c, d] = segs[7].to_be_bytes();
        return is_disallowed_ipv4(Ipv4Addr::new(a, b, c, d));
    }
    let seg0 = segs[0];
    let is_unique_local = (seg0 & 0xfe00) == 0xfc00;
    let is_link_local = (seg0 & 0xffc0) == 0xfe80;
    ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || is_unique_local || is_link_local
}

/// 校验重定向目标地址安全性，防止更新器被劫持重定向至内网服务或明文 HTTP。
fn validate_redirect_url(url: &Url) -> Result<(), &'static str> {
    if url.scheme() != "https" {
        return Err("redirect blocked: non-https scheme");
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("redirect blocked: embedded credentials");
    }
    let Some(raw_host) = url.host_str() else {
        return Err("redirect blocked: missing host");
    };
    let trimmed_host = raw_host.trim_end_matches('.');
    if trimmed_host.is_empty() {
        return Err("redirect blocked: empty host");
    }

    let ip_candidate = trimmed_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed_host);
    if let Ok(ip) = ip_candidate.parse::<IpAddr>() {
        let disallowed = match ip {
            IpAddr::V4(v4) => is_disallowed_ipv4(v4),
            IpAddr::V6(v6) => is_disallowed_ipv6(v6),
        };
        if disallowed {
            return Err("redirect blocked: private or loopback IP");
        }
        return Ok(());
    }

    let lower_host = trimmed_host.to_ascii_lowercase();
    if lower_host == "localhost"
        || lower_host.ends_with(".localhost")
        || lower_host == "local"
        || lower_host.ends_with(".local")
    {
        return Err("redirect blocked: local hostname");
    }

    Ok(())
}

/// 构建防 SSRF 与限跳数的 HTTPS 重定向策略。
fn build_updater_redirect_policy() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() > MAX_UPDATE_REDIRECT_HOPS {
            return attempt.error("redirect blocked: too many redirects");
        }
        match validate_redirect_url(attempt.url()) {
            Ok(()) => attempt.follow(),
            Err(reason) => attempt.error(reason),
        }
    })
}

/// 为指定更新清单端点构造单次受控 `tauri_plugin_updater::Updater` 实例。
fn build_updater_for_endpoint(
    app: &AppHandle,
    endpoint_url: Url,
    timeout: Duration,
) -> Result<tauri_plugin_updater::Updater, String> {
    let app_for_exit = app.clone();
    app.updater_builder()
        .endpoints(vec![endpoint_url])
        .and_then(|builder| {
            builder
                .timeout(timeout)
                .configure_client(|client_builder| {
                    client_builder
                        .https_only(true)
                        .referer(false)
                        .redirect(build_updater_redirect_policy())
                })
                .on_before_exit(move || {
                    crate::perform_shutdown_once(&app_for_exit);
                    app_for_exit.cleanup_before_exit();
                })
                .build()
        })
        .map_err(|e| e.to_string())
}

/// 判断已知总长度或累计已下载字节是否超过 256 MiB 安全上限。
fn is_download_size_exceeded(content_length: Option<u64>, downloaded: u64) -> bool {
    content_length.is_some_and(|len| len > MAX_UPDATE_DOWNLOAD_BYTES)
        || downloaded > MAX_UPDATE_DOWNLOAD_BYTES
}

/// 按白名单规则将官方 ZClip Release URL 改写为镜像加速地址（禁止重复加前缀与改写非官方域名）。
fn rewrite_release_url(canonical_url: &str, mirror_prefix: Option<&str>) -> Result<Url, String> {
    let parsed_canonical =
        Url::parse(canonical_url).map_err(|e| format!("invalid canonical update URL: {e}"))?;
    if parsed_canonical.scheme() != "https" {
        return Err("invalid canonical update URL: must use https".to_string());
    }
    if !parsed_canonical.username().is_empty() || parsed_canonical.password().is_some() {
        return Err("invalid canonical update URL: credentials are not allowed".to_string());
    }
    if !is_allowed_canonical_release_url(&parsed_canonical) {
        return Err("invalid canonical update URL: untrusted release host".to_string());
    }

    let Some(raw_prefix) = mirror_prefix else {
        return Ok(parsed_canonical);
    };

    let prefix = normalize_update_mirror_url(raw_prefix)?;
    if prefix.is_empty() {
        return Ok(parsed_canonical);
    }

    let canonical_str = parsed_canonical.as_str();
    if !canonical_str.starts_with(CANONICAL_RELEASES_PREFIX) || canonical_str.starts_with(&prefix) {
        return Ok(parsed_canonical);
    }

    let combined = format!("{prefix}{canonical_str}");
    Url::parse(&combined).map_err(|e| format!("invalid mirrored update URL: {e}"))
}

/// 仅在确认明确 HTTP 404 时才判定“尚无已发布清单”；403/429/5xx 绝不误报为“已是最新”。
fn is_manifest_not_found_error(err_str: &str) -> bool {
    extract_http_status_code(err_str) == Some(404)
}

/// 返回当前桌面端应用版本号（与 `tauri.conf.json` / `Cargo.toml` 同步）。
#[tauri::command]
pub fn get_app_version(app: AppHandle) -> String {
    app.package_info().version.to_string()
}

/// 按配置的更新加速源策略检查 GitHub Releases 上是否存在更高版本的签名发行包。
#[tauri::command]
pub async fn check_for_update(app: AppHandle) -> Result<UpdateCheckResultDto, String> {
    let current_version = app.package_info().version.to_string();
    let (mirror_mode, mirror_url) = read_mirror_settings(&app);
    let preferred = read_last_working_source();
    let sources = build_update_sources(&mirror_mode, &mirror_url, preferred.as_ref(), true);

    info!(
        current_version = %current_version,
        mirror_mode = %mirror_mode,
        candidates = sources.len(),
        "开始检查 ZClip 软件更新"
    );

    let mut direct_not_found = false;
    let mut last_err_summary = String::new();

    for source in &sources {
        let endpoint_url = match rewrite_release_url(
            CANONICAL_LATEST_MANIFEST_URL,
            source.mirror_prefix.as_deref(),
        ) {
            Ok(u) => u,
            Err(err) => {
                let summary = summarize_updater_error_for_log(&err);
                warn!(source = %source.log_label, summary = %summary, "跳过无效更新清单端点");
                last_err_summary = summary;
                continue;
            }
        };

        let updater = match build_updater_for_endpoint(&app, endpoint_url, CHECK_TIMEOUT) {
            Ok(u) => u,
            Err(err) => {
                let summary = summarize_updater_error_for_log(&err);
                warn!(source = %source.log_label, summary = %summary, "初始化更新客户端失败");
                last_err_summary = summary;
                continue;
            }
        };

        match updater.check().await {
            Ok(Some(update)) => {
                if let Err(err) = rewrite_release_url(update.download_url.as_str(), None) {
                    let summary = summarize_updater_error_for_log(&err);
                    warn!(
                        source = %source.log_label,
                        summary = %summary,
                        "更新清单包含未授权下载地址，已拒绝并尝试下一线路"
                    );
                    last_err_summary = summary;
                    continue;
                }
                let new_version = update.version.clone();
                let date = update.date.map(|d| d.to_string());
                let body = update.body.clone();
                remember_working_source(source);
                info!(
                    source = %source.log_label,
                    current_version = %current_version,
                    new_version = %new_version,
                    "检测到可升级的新版本"
                );
                return Ok(UpdateCheckResultDto {
                    current_version,
                    available: true,
                    version: Some(new_version),
                    date,
                    body,
                    error: None,
                    source: Some(source.label.clone()),
                });
            }
            Ok(None) => {
                remember_working_source(source);
                info!(source = %source.log_label, "当前已是最新版本");
                return Ok(UpdateCheckResultDto {
                    current_version,
                    available: false,
                    version: None,
                    date: None,
                    body: None,
                    error: None,
                    source: Some(source.label.clone()),
                });
            }
            Err(err) => {
                let err_str = err.to_string();
                let summary = summarize_updater_error_for_log(&err_str);
                if source.is_direct() && is_manifest_not_found_error(&err_str) {
                    direct_not_found = true;
                }
                warn!(source = %source.log_label, summary = %summary, "通过当前线路检查更新失败");
                last_err_summary = summary;
            }
        }
    }

    if direct_not_found {
        info!(summary = %last_err_summary, "远程仓库尚未发布带自动更新清单的版本");
        return Ok(UpdateCheckResultDto {
            current_version,
            available: false,
            version: None,
            date: None,
            body: None,
            error: None,
            source: Some(DIRECT_LABEL.to_string()),
        });
    }

    let friendly_err = if mirror_mode.eq_ignore_ascii_case("direct") {
        "无法直连 GitHub 更新服务器，可尝试切回「国内镜像加速」后重试"
    } else {
        "无法连接更新服务器（已尝试国内镜像与直连），请检查网络或配置自定义镜像后重试"
    };
    Ok(UpdateCheckResultDto {
        current_version,
        available: false,
        version: None,
        date: None,
        body: None,
        error: Some(friendly_err.to_string()),
        source: None,
    })
}

/// 下载、校验 Minisign 公钥签名、优雅释放后台状态并安装更新后自动重启应用。
#[tauri::command]
pub async fn install_update(
    app: AppHandle,
    confirm_before_install: Option<bool>,
) -> Result<(), String> {
    let _in_flight_guard = InstallInFlightGuard::try_acquire()
        .ok_or_else(|| "已有更新任务正在进行中，请稍候".to_string())?;
    let need_confirm = confirm_before_install.unwrap_or(false);
    let (update, bytes) = download_and_verify_update(&app).await?;

    if need_confirm {
        // 自动安装重启前再做一次跨窗口确认；若暂缓则立即释放安装包内存字节。
        confirm_all_windows_safe_before_install(&app, &update.version).await?;
    }

    // 在 Windows 上 `update.install` 会拉起安装器并直接退出进程而不触发 `RunEvent::Exit`，
    // 因此必须在此先优雅关闭网络桥接、刷完复制队列并清理 `received/` 临时明文目录。
    crate::perform_shutdown_once(&app);

    let _ = app.emit(
        EVENT_UPDATE_PROGRESS,
        UpdateProgressPayload {
            phase: "installing".to_string(),
            downloaded: bytes.len() as u64,
            total: Some(bytes.len() as u64),
            percent: Some(100),
        },
    );

    update.install(&bytes).map_err(|e| {
        let summary = summarize_updater_error_for_log(&e.to_string());
        error!(summary = %summary, "安装更新失败");
        format!("安装更新失败：{e}")
    })?;

    info!("更新安装完成，即将重启 ZClip");
    let _ = app.emit(
        EVENT_UPDATE_PROGRESS,
        UpdateProgressPayload {
            phase: "restarting".to_string(),
            downloaded: 0,
            total: None,
            percent: Some(100),
        },
    );
    app.restart();
}

/// 清单检查阶段三态结果（便于对双层容灾逻辑做纯内存单元测试）。
enum ManifestCheckOutcome<U> {
    Update(U),
    UpToDate,
    Failed(String),
}

/// 流式下载候选安装包并实时校验 256 MiB 体积上限及内置 Minisign 公钥签名。
async fn download_candidate_with_limit(
    app: &AppHandle,
    candidate: tauri_plugin_updater::Update,
) -> Result<Vec<u8>, String> {
    let downloaded_acc = Arc::new(AtomicU64::new(0));
    let last_pct = Arc::new(AtomicU64::new(u64::MAX));
    let size_exceeded = Arc::new(AtomicBool::new(false));
    let (abort_tx, mut abort_rx) = tauri::async_runtime::channel::<()>(1);

    let progress_app = app.clone();
    let downloaded_for_cb = Arc::clone(&downloaded_acc);
    let last_pct_for_cb = Arc::clone(&last_pct);
    let size_exceeded_for_cb = Arc::clone(&size_exceeded);

    // `candidate.download` 会在返回 `Ok(bytes)` 前自动用 `tauri.conf.json` 公钥校验 Minisign 签名。
    let download_task = tauri::async_runtime::spawn(async move {
        candidate
            .download(
                move |chunk_len, content_len| {
                    let total_done = downloaded_for_cb
                        .fetch_add(chunk_len as u64, Ordering::Relaxed)
                        .saturating_add(chunk_len as u64);
                    if is_download_size_exceeded(content_len, total_done) {
                        if !size_exceeded_for_cb.swap(true, Ordering::AcqRel) {
                            let _ = abort_tx.try_send(());
                        }
                        return;
                    }
                    let pct = content_len.and_then(|total| {
                        total_done
                            .saturating_mul(100)
                            .checked_div(total)
                            .map(|p| p.min(100) as u8)
                    });
                    let key = pct.map(u64::from).unwrap_or(total_done / (128 * 1024));
                    if last_pct_for_cb.swap(key, Ordering::Relaxed) != key {
                        let _ = progress_app.emit(
                            EVENT_UPDATE_PROGRESS,
                            UpdateProgressPayload {
                                phase: "downloading".to_string(),
                                downloaded: total_done,
                                total: content_len,
                                percent: pct,
                            },
                        );
                    }
                },
                || {},
            )
            .await
    });

    let abort_handle = download_task.inner().abort_handle();
    let watcher_task = tauri::async_runtime::spawn(async move {
        if abort_rx.recv().await.is_some() {
            abort_handle.abort();
        }
    });

    let join_result = download_task.await;
    watcher_task.abort();

    if size_exceeded.load(Ordering::Acquire) {
        return Err(format!(
            "download exceeded max download size limit ({MAX_UPDATE_DOWNLOAD_BYTES} bytes)"
        ));
    }

    match join_result {
        Ok(Ok(bytes)) => {
            if bytes.len() as u64 > MAX_UPDATE_DOWNLOAD_BYTES {
                return Err(format!(
                    "download exceeded max download size limit ({MAX_UPDATE_DOWNLOAD_BYTES} bytes)"
                ));
            }
            Ok(bytes)
        }
        Ok(Err(err)) => Err(err.to_string()),
        Err(err) => Err(format!("download task failed: {err}")),
    }
}

/// 执行清单与安装包下载的双层容灾调度：若某镜像清单陈旧、资产 404 或验签失败，自动切换下一清单源直至直连。
async fn run_manifest_download_failover<U, FCheck, FCheckFut, FDownload, FDownloadFut>(
    check_sources: &[UpdateSource],
    mirror_mode: &str,
    mirror_url: &str,
    mut check_manifest: FCheck,
    mut try_download: FDownload,
) -> Result<(U, Vec<u8>, UpdateSource), (bool, bool, String)>
where
    U: Clone,
    FCheck: FnMut(UpdateSource) -> FCheckFut,
    FCheckFut: std::future::Future<Output = ManifestCheckOutcome<U>>,
    FDownload: FnMut(U, UpdateSource) -> FDownloadFut,
    FDownloadFut: std::future::Future<Output = Result<Vec<u8>, String>>,
{
    let mut saw_up_to_date = false;
    let mut saw_manifest_with_failed_download = false;
    let mut last_err_summary = String::new();

    for source in check_sources {
        let update = match check_manifest(source.clone()).await {
            ManifestCheckOutcome::Update(u) => u,
            ManifestCheckOutcome::UpToDate => {
                saw_up_to_date = true;
                if source.is_direct() {
                    break;
                }
                continue;
            }
            ManifestCheckOutcome::Failed(summary) => {
                last_err_summary = summary;
                continue;
            }
        };

        let mut download_sources =
            build_update_sources(mirror_mode, mirror_url, Some(source), false);
        // 优先用刚成功拉取清单的同一线路下载安装包。
        if let Some(idx) = download_sources
            .iter()
            .position(|item| item.mirror_prefix == source.mirror_prefix)
        {
            if idx > 0 {
                let chosen = download_sources.remove(idx);
                download_sources.insert(0, chosen);
            }
        }

        let mut last_download_summary = String::new();
        for dl_source in &download_sources {
            match try_download(update.clone(), dl_source.clone()).await {
                Ok(bytes) => {
                    return Ok((update, bytes, dl_source.clone()));
                }
                Err(summary) => {
                    last_download_summary = summary;
                }
            }
        }

        saw_manifest_with_failed_download = true;
        last_err_summary = last_download_summary;
        warn!(
            source = %source.log_label,
            summary = %last_err_summary,
            "当前清单对应的全部下载源均失败，尝试切换下一清单源"
        );
    }

    Err((
        saw_up_to_date,
        saw_manifest_with_failed_download,
        last_err_summary,
    ))
}

/// 综合清单检查与安装包签名下载容灾，返回已通过公钥验签的安装包字节。
async fn download_and_verify_update(
    app: &AppHandle,
) -> Result<(tauri_plugin_updater::Update, Vec<u8>), String> {
    let (mirror_mode, mirror_url) = read_mirror_settings(app);
    let preferred = read_last_working_source();
    let check_sources = build_update_sources(&mirror_mode, &mirror_url, preferred.as_ref(), true);

    let app_for_check = app.clone();
    let app_for_download = app.clone();

    let outcome = run_manifest_download_failover(
        &check_sources,
        &mirror_mode,
        &mirror_url,
        move |source| {
            let app = app_for_check.clone();
            async move {
                let endpoint_url = match rewrite_release_url(
                    CANONICAL_LATEST_MANIFEST_URL,
                    source.mirror_prefix.as_deref(),
                ) {
                    Ok(u) => u,
                    Err(err) => {
                        let summary = summarize_updater_error_for_log(&err);
                        warn!(source = %source.log_label, summary = %summary, "安装前更新清单地址无效");
                        return ManifestCheckOutcome::Failed(summary);
                    }
                };

                let updater = match build_updater_for_endpoint(&app, endpoint_url, CHECK_TIMEOUT) {
                    Ok(u) => u,
                    Err(err) => {
                        let summary = summarize_updater_error_for_log(&err);
                        warn!(source = %source.log_label, summary = %summary, "安装前更新客户端初始化失败");
                        return ManifestCheckOutcome::Failed(summary);
                    }
                };

                match updater.check().await {
                    Ok(Some(update)) => {
                        if let Err(err) = rewrite_release_url(update.download_url.as_str(), None) {
                            let summary = summarize_updater_error_for_log(&err);
                            warn!(
                                source = %source.log_label,
                                summary = %summary,
                                "更新清单包含未授权下载地址，已跳过"
                            );
                            return ManifestCheckOutcome::Failed(summary);
                        }
                        ManifestCheckOutcome::Update(update)
                    }
                    Ok(None) => ManifestCheckOutcome::UpToDate,
                    Err(err) => {
                        let summary = summarize_updater_error_for_log(&err.to_string());
                        warn!(source = %source.log_label, summary = %summary, "安装前检查更新失败");
                        ManifestCheckOutcome::Failed(summary)
                    }
                }
            }
        },
        move |update, dl_source| {
            let app = app_for_download.clone();
            async move {
                let canonical_download_url = update.download_url.to_string();
                let rewritten_url = match rewrite_release_url(
                    &canonical_download_url,
                    dl_source.mirror_prefix.as_deref(),
                ) {
                    Ok(u) => u,
                    Err(err) => {
                        let summary = summarize_updater_error_for_log(&err);
                        warn!(source = %dl_source.log_label, summary = %summary, "下载端点地址无效");
                        return Err(summary);
                    }
                };

                let version = update.version.clone();
                info!(version = %version, source = %dl_source.log_label, "开始下载并验签更新包");

                let _ = app.emit(
                    EVENT_UPDATE_PROGRESS,
                    UpdateProgressPayload {
                        phase: "downloading".to_string(),
                        downloaded: 0,
                        total: None,
                        percent: Some(0),
                    },
                );

                let mut candidate = update;
                candidate.download_url = rewritten_url;
                candidate.timeout = Some(DOWNLOAD_TIMEOUT);

                match download_candidate_with_limit(&app, candidate).await {
                    Ok(bytes) => {
                        info!(
                            version = %version,
                            source = %dl_source.log_label,
                            bytes = bytes.len(),
                            "更新包下载并完成 Minisign 公钥验签"
                        );
                        Ok(bytes)
                    }
                    Err(err) => {
                        let summary = summarize_updater_error_for_log(&err);
                        warn!(
                            source = %dl_source.log_label,
                            summary = %summary,
                            "当前下载源下载或验签失败，切换下一备用源"
                        );
                        Err(summary)
                    }
                }
            }
        },
    )
    .await;

    match outcome {
        Ok((update, bytes, verified_source)) => {
            remember_working_source(&verified_source);
            Ok((update, bytes))
        }
        Err((saw_up_to_date, saw_manifest_with_failed_download, last_err_summary)) => {
            if saw_up_to_date && !saw_manifest_with_failed_download {
                return Err("当前已是最新版本，无需更新".to_string());
            }
            if saw_manifest_with_failed_download {
                error!(summary = %last_err_summary, "全部更新源下载或签名校验均失败");
                return Err(
                    "下载或校验更新失败（所有源均失败），请检查网络或切换更新源后重试".to_string(),
                );
            }
            warn!(summary = %last_err_summary, "安装前检查更新在全部线路上均失败");
            Err("安装前重新检查更新失败，请检查网络或切换更新源后重试".to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 验证 auto / direct / custom 三种更新源模式的排序、置顶与去重策略。
    #[test]
    fn build_update_sources_respects_auto_direct_and_custom_modes() {
        let auto = build_update_sources("auto", "", None, true);
        assert_eq!(auto.len(), BUILTIN_MIRRORS.len() + 1);
        assert_eq!(
            auto[0].mirror_prefix.as_deref(),
            Some("https://gh-proxy.com/")
        );
        assert_eq!(
            auto[1].mirror_prefix.as_deref(),
            Some("https://hk.gh-proxy.com/")
        );
        assert_eq!(
            auto[2].mirror_prefix.as_deref(),
            Some("https://ghproxy.net/")
        );
        assert!(auto.last().unwrap().is_direct());
        assert_eq!(auto.last().unwrap().log_label, DIRECT_LOG_LABEL);

        // auto 模式可将上次验证成功的线路置顶。
        let pref = UpdateSource {
            label: "ghproxy.net".to_string(),
            log_label: "ghproxy.net".to_string(),
            mirror_prefix: Some("https://ghproxy.net/".to_string()),
        };
        let auto_pref = build_update_sources("auto", "", Some(&pref), true);
        assert_eq!(
            auto_pref[0].mirror_prefix.as_deref(),
            Some("https://ghproxy.net/")
        );
        assert_eq!(auto_pref.len(), BUILTIN_MIRRORS.len() + 1);

        // direct 模式严格只连 GitHub，绝不夹带记忆镜像。
        let direct = build_update_sources("direct", "https://my.mirror.test/", Some(&pref), true);
        assert_eq!(direct.len(), 1);
        assert!(direct[0].is_direct());

        // custom 模式保证用户自定义镜像排第一，日志标签固定脱敏。
        let custom = build_update_sources("custom", "https://my.mirror.test/gh", Some(&pref), true);
        assert_eq!(
            custom[0].mirror_prefix.as_deref(),
            Some("https://my.mirror.test/gh/")
        );
        assert_eq!(custom[0].label, "自定义镜像 (my.mirror.test)");
        assert_eq!(custom[0].log_label, CUSTOM_LOG_LABEL);
        assert_eq!(custom.len(), BUILTIN_MIRRORS.len() + 2);
        assert!(custom.last().unwrap().is_direct());

        // custom 与内置镜像相同时自动去重。
        let custom_dup = build_update_sources("custom", "https://ghproxy.net", None, true);
        assert_eq!(custom_dup.len(), BUILTIN_MIRRORS.len() + 1);
        assert_eq!(
            custom_dup[0].mirror_prefix.as_deref(),
            Some("https://ghproxy.net/")
        );
    }

    /// 验证官方发布地址白名单改写、禁止重复加前缀及拒绝未授权域名。
    #[test]
    fn rewrite_release_url_allowlists_official_zclip_and_rejects_untrusted() {
        let manifest = CANONICAL_LATEST_MANIFEST_URL;
        assert_eq!(
            rewrite_release_url(manifest, Some("https://gh-proxy.com"))
                .unwrap()
                .as_str(),
            "https://gh-proxy.com/https://github.com/zycl12138/ZClip/releases/latest/download/latest.json"
        );

        let bin = "https://github.com/zycl12138/ZClip/releases/download/v0.0.3/ZClip-0.0.3-windows-x64-setup.exe";
        assert_eq!(
            rewrite_release_url(bin, Some("https://my.cdn.test/proxy/"))
                .unwrap()
                .as_str(),
            "https://my.cdn.test/proxy/https://github.com/zycl12138/ZClip/releases/download/v0.0.3/ZClip-0.0.3-windows-x64-setup.exe"
        );
        assert_eq!(rewrite_release_url(bin, None).unwrap().as_str(), bin);

        // GitHub 官方资产 CDN 域名透传但不盲目叠加镜像前缀。
        let asset = "https://release-assets.githubusercontent.com/github-production-release-asset/123/ZClip.dmg";
        assert_eq!(
            rewrite_release_url(asset, Some("https://gh-proxy.com/"))
                .unwrap()
                .as_str(),
            asset
        );

        // 拒绝明文 HTTP 镜像与非官方仓库/内网/凭据/路径穿越地址。
        assert!(rewrite_release_url(bin, Some("http://insecure.mirror/")).is_err());
        for forbidden in [
            "https://evil.example.com/ZClip.exe",
            "https://github.com/otheruser/otherrepo/releases/download/v1.0/app.exe",
            "https://github.com/zycl12138/ZClip/../../other/repo/app.exe",
            "https://user:pass@github.com/zycl12138/ZClip/releases/latest/download/latest.json",
            "http://github.com/zycl12138/ZClip/releases/latest/download/latest.json",
            "https://127.0.0.1/latest.json",
            "https://github.com:8443/zycl12138/ZClip/releases/latest/download/latest.json",
        ] {
            assert!(
                rewrite_release_url(forbidden, None).is_err(),
                "必须拒绝非官方地址: {forbidden}"
            );
            assert!(
                rewrite_release_url(forbidden, Some("https://gh-proxy.com/")).is_err(),
                "带镜像时同样必须拒绝非官方地址: {forbidden}"
            );
        }
    }

    /// 验证明确 404 与 403/429/5xx 区分，以及读取配置失败时降级直连。
    #[test]
    fn status_classification_and_direct_fallback_on_settings_error() {
        assert!(!is_manifest_not_found_error(
            "Could not fetch a valid release JSON from the remote"
        ));
        assert!(!is_manifest_not_found_error("HTTP status 403 Forbidden"));
        assert!(!is_manifest_not_found_error(
            "HTTP status 429 Too Many Requests"
        ));
        assert!(!is_manifest_not_found_error("HTTP status 502 Bad Gateway"));
        assert!(!is_manifest_not_found_error(
            "error sending request for url (https://127.0.0.1:404/latest.json): connection refused"
        ));
        assert!(is_manifest_not_found_error("HTTP status 404 Not Found"));
        assert!(is_manifest_not_found_error("status code 404"));

        assert_eq!(
            resolve_mirror_settings_result(None),
            ("direct".to_string(), String::new())
        );
        assert_eq!(
            resolve_mirror_settings_result(Some(Err("locked".to_string()))),
            ("direct".to_string(), String::new())
        );
    }

    /// 验证错误日志脱敏摘要绝不泄露自定义镜像主机、端口或路径。
    #[test]
    fn error_summary_never_leaks_custom_mirror_details() {
        let secret_url = "https://corp-mirror.internal.test:8443/team%20alpha/secret-gw/";
        let sources = build_update_sources("custom", secret_url, None, true);
        assert_eq!(sources[0].log_label, CUSTOM_LOG_LABEL);

        let err_http = format!("HTTP status 502 Bad Gateway for url ({secret_url}latest.json)");
        let err_sig = format!("signature verification failed for {secret_url}ZClip.exe");
        let err_dns = format!(
            "error sending request for url ({secret_url}latest.json): dns error for corp-mirror.internal.test"
        );

        assert_eq!(
            summarize_updater_error_for_log(&err_http),
            "http-error (status=502)"
        );
        assert_eq!(
            summarize_updater_error_for_log(&err_sig),
            "signature-verify"
        );
        assert_eq!(summarize_updater_error_for_log(&err_dns), "network");

        for sample in [&err_http, &err_sig, &err_dns] {
            let summary = summarize_updater_error_for_log(sample);
            for forbidden in [
                "corp-mirror",
                "internal.test",
                "8443",
                "secret-gw",
                "team%20alpha",
                "https://",
            ] {
                assert!(
                    !summary.contains(forbidden),
                    "脱敏日志摘要泄露敏感片段 {forbidden}: {summary}"
                );
            }
        }
    }

    /// 验证重定向防 SSRF 校验与 256 MiB 下载体积硬上限。
    #[test]
    fn redirect_ssrf_guard_and_download_size_limit() {
        let _policy = build_updater_redirect_policy();

        for allowed in [
            "https://github.com/zycl12138/ZClip/releases/download/v0.0.3/ZClip.dmg",
            "https://objects.githubusercontent.com/github-production-release-asset/123",
            "https://release-assets.githubusercontent.com/asset.exe",
            "https://172.32.0.1/public-cdn.bin",
        ] {
            let parsed = Url::parse(allowed).unwrap();
            assert!(
                validate_redirect_url(&parsed).is_ok(),
                "应放行合法 HTTPS 重定向: {allowed}"
            );
        }

        for blocked in [
            "http://github.com/zycl12138/ZClip/releases/latest/download/latest.json",
            "https://user:pass@objects.githubusercontent.com/asset.bin",
            "https://127.0.0.1/secret",
            "https://[::1]/secret",
            "https://169.254.169.254/latest/meta-data/",
            "https://10.0.0.1/internal",
            "https://172.16.0.1/internal",
            "https://192.168.1.1/internal",
            "https://100.64.0.1/cgnat",
            "https://[fc00::1]/internal",
            "https://[fe80::1]/link-local",
            "https://[::ffff:127.0.0.1]/mapped-loopback",
            "https://localhost/admin",
            "https://printer.local/firmware",
        ] {
            let parsed = Url::parse(blocked).unwrap();
            assert!(
                validate_redirect_url(&parsed).is_err(),
                "必须拦截止步 SSRF/非 HTTPS 重定向: {blocked}"
            );
        }

        assert!(!is_download_size_exceeded(
            Some(MAX_UPDATE_DOWNLOAD_BYTES),
            MAX_UPDATE_DOWNLOAD_BYTES
        ));
        assert!(is_download_size_exceeded(
            Some(MAX_UPDATE_DOWNLOAD_BYTES + 1),
            1024
        ));
        assert!(is_download_size_exceeded(
            None,
            MAX_UPDATE_DOWNLOAD_BYTES + 1
        ));
    }

    /// 验证安装并发守卫互斥与 Drop 自动释放。
    #[test]
    fn install_in_flight_guard_blocks_concurrent_runs() {
        let guard = InstallInFlightGuard::try_acquire().expect("首次获取并发锁应成功");
        assert!(InstallInFlightGuard::try_acquire().is_none());
        drop(guard);
        assert!(InstallInFlightGuard::try_acquire().is_some());
    }

    /// 验证窗口安全态追踪器对安全确认、活跃暂缓、过期请求忽略与超时的判定。
    #[test]
    fn window_safety_tracker_handles_safe_unsafe_and_timeout() {
        assert!(is_safety_relevant_window(crate::MAIN_WINDOW_LABEL));
        assert!(!is_safety_relevant_window(crate::QUICK_WINDOW_LABEL));

        let expected: HashSet<String> =
            [crate::MAIN_WINDOW_LABEL.to_string()].into_iter().collect();

        // 1. 忽略旧 requestId，接受匹配的 safe 回复。
        let (tx, rx) = mpsc::channel();
        tx.send(UpdateSafetyReplyPayload {
            request_id: "stale".to_string(),
            window_label: crate::MAIN_WINDOW_LABEL.to_string(),
            safe: false,
            reason: Some("old".to_string()),
        })
        .unwrap();
        tx.send(UpdateSafetyReplyPayload {
            request_id: "req-1".to_string(),
            window_label: crate::MAIN_WINDOW_LABEL.to_string(),
            safe: true,
            reason: None,
        })
        .unwrap();
        assert_eq!(
            wait_for_window_safety(
                rx,
                WindowSafetyTracker::new("req-1".to_string(), expected.clone()),
                Duration::from_millis(200),
            ),
            WindowSafetyDecision::Safe
        );

        // 2. 活跃编辑或文件传输回复 unsafe 立即暂缓。
        let (tx2, rx2) = mpsc::channel();
        tx2.send(UpdateSafetyReplyPayload {
            request_id: "req-2".to_string(),
            window_label: crate::MAIN_WINDOW_LABEL.to_string(),
            safe: false,
            reason: Some("有文件正在传输，已暂缓自动更新".to_string()),
        })
        .unwrap();
        assert_eq!(
            wait_for_window_safety(
                rx2,
                WindowSafetyTracker::new("req-2".to_string(), expected.clone()),
                Duration::from_millis(200),
            ),
            WindowSafetyDecision::Unsafe {
                window_label: crate::MAIN_WINDOW_LABEL.to_string(),
                reason: Some("有文件正在传输，已暂缓自动更新".to_string()),
            }
        );

        // 3. 无回复时安全超时暂缓。
        let (_tx3, rx3) = mpsc::channel();
        assert_eq!(
            wait_for_window_safety(
                rx3,
                WindowSafetyTracker::new("req-3".to_string(), expected),
                Duration::from_millis(30),
            ),
            WindowSafetyDecision::Timeout {
                missing_windows: vec![crate::MAIN_WINDOW_LABEL.to_string()],
            }
        );
    }

    /// 验证镜像清单损坏或签名校验失败时双层容灾能继续回退到 GitHub 直连成功完成。
    #[test]
    fn manifest_download_failover_falls_through_bad_mirror_to_direct() {
        let sources = build_update_sources("auto", "", None, false);
        let bad_prefix = sources[0].mirror_prefix.clone();
        let good_direct = UpdateSource::direct();

        let visited = Arc::new(Mutex::new(Vec::<String>::new()));
        let visited_cb = Arc::clone(&visited);

        let result = tauri::async_runtime::block_on(run_manifest_download_failover(
            &sources,
            "auto",
            "",
            move |src| {
                let visited = Arc::clone(&visited_cb);
                let bad_prefix = bad_prefix.clone();
                async move {
                    visited.lock().unwrap().push(src.log_label.clone());
                    if src.mirror_prefix == bad_prefix {
                        ManifestCheckOutcome::Update("bad-manifest".to_string())
                    } else if src.is_direct() {
                        ManifestCheckOutcome::Update("good-manifest".to_string())
                    } else {
                        ManifestCheckOutcome::UpToDate
                    }
                }
            },
            move |tag, dl_src| async move {
                if tag == "bad-manifest" {
                    Err("signature-verify".to_string())
                } else if dl_src.is_direct() {
                    Ok(b"verified-zclip-installer".to_vec())
                } else {
                    Err("network".to_string())
                }
            },
        ));

        let (tag, bytes, verified_source) = result.expect("应成功越过异常镜像并由直连完成下载");
        assert_eq!(tag, "good-manifest");
        assert_eq!(bytes, b"verified-zclip-installer");
        assert_eq!(verified_source, good_direct);
        let visited = visited.lock().unwrap();
        assert_eq!(visited.first().map(String::as_str), Some("gh-proxy.com"));
        assert_eq!(visited.last().map(String::as_str), Some(DIRECT_LOG_LABEL));
    }
}
