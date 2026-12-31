//! 桌面端平台能力与三层混合网络传输总装桥接模块。
//!
//! 职责：
//! - 将 `zclip-clipboard` 的 [`SystemClipboard`] 文本/图片/文件写回能力与低功耗 [`ClipboardWatcher`]
//!   （原生序号快路径 + 密码管理器屏蔽 + 热更新应用黑名单 + 文件复制监听）接入 [`DesktopRuntime`]；
//! - 启动局域网 TLS 1.3 节点（[`LanNode`]）、mDNS 服务广播/发现（[`LanDiscovery`]）、
//!   单端口复用纯 Rust QUIC P2P UDP 打洞节点（[`P2pNode`]）与支持热重载的自建密文中转（[`RelayTransport`]），
//!   通过三层逐目标择路器 [`HybridTransport`]（`LanDirect` -> `P2pDirect` -> `RelayServer`）统一投递；
//! - 挂载流式端到端加密文件分块拉取服务与按需/自动分块下载器（带 `zclip://transfer-progress` 实时进度）；
//! - 暴露局域网双签配对（含离线 SVG 二维码）、跨网密文引导配对（`zclip-relay://` + 二维码）、
//!   NAT/P2P 诊断与手动触发打洞能力；
//! - 显式退出时按顺序优雅关闭全部协程与套接字，杜绝后台任务或句柄泄漏。

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tauri::async_runtime::JoinHandle;
use tauri::{AppHandle, Emitter};
use tokio::sync::{oneshot, watch, Notify};
use tracing::{debug, info, warn};
use zclip_clipboard::{
    decode_png_to_rgba, ClipboardBackend, ClipboardWatcher, SystemClipboard, WatcherConfig,
};
use zclip_core::{
    DeliveryRoute, LocalCaptureInput, PeerDispatchError, SmartCaptureOutcome, SyncEngine,
    SystemClock, Transport,
};
use zclip_crypto::auth::parse_server_pubkey_hex;
use zclip_crypto::identity::DeviceKeyMaterial;
use zclip_net::{
    file_chunk_handler_from_vault, invitee_run_relay_pairing,
    inviter_run_relay_pairing_with_confirm, open_relay_pairing_invite, HybridTransport,
    LanDiscovery, LanHandlers, LanInviteCode, LanNode, LanTransport, NetError, NetworkChangeEvent,
    NetworkChangeKind, NetworkMonitor, NetworkMonitorConfig, P2pHandlers, P2pNode, P2pTransport,
    PairingConfirmPrompt, PairingSasConfirmCallback, RelayClient, RelayClientConfig,
    RelayInboundHandlers, RelayInviteCode, RelaySession, RelayTransport, DEFAULT_P2P_PUNCH_TIMEOUT,
    DEFAULT_PAIRING_INVITE_TTL_MS, DEFAULT_RELAY_PAIRING_POLL_INTERVAL,
    DEFAULT_RELAY_PAIRING_TTL_MS, DEFAULT_RELAY_TIMEOUT_MS, DEFAULT_STUN_PROBE_TIMEOUT,
    LAN_INVITE_PREFIX, RELAY_INVITE_PREFIX,
};
use zclip_protocol::delivery::{ClipboardPayload, ContentKind, FileTransferManifest};
use zclip_protocol::relay::{StageFileChunkSpec, ENROLLMENT_TOKEN_PREFIX};
use zclip_protocol::types::{
    DeviceId, Digest32, EventId, MembershipId, DEFAULT_RELAY_MAX_FILE_BYTES,
};
use zclip_storage::SqliteStore;

use crate::commands::SharedDesktopRuntime;
use crate::emit_state_changed;
use crate::notify::send_redacted_notification;
use crate::qrcode::render_qr_svg;
use crate::runtime::{
    format_short_hex, CacheUsageDto, DeviceGroupInfoDto, ExternalHooks, SyncChannelStatus,
};

/// 后台网络同步轮询与 mDNS 地址刷新基础间隔（3 秒，空闲时零数据库/网络开销）。
const NET_SYNC_TICK_SECS: u64 = 3;

/// 低功耗后台定时维护间隔（5 秒；无活跃定时隐身或阅后即焚条目时仅读内存原子标记，零 SQLite 唤醒）。
const MAINTENANCE_TICK_SECS: u64 = 5;

/// 后台历史保留策略与密文仓孤儿分块自动清理间隔（约每 10 分钟，200 个 tick）。
const AUTO_PRUNE_TICK_INTERVAL: u64 = 200;

/// 后台周期性尝试 P2P 打洞的间隔（约每 30 秒，10 个 tick）。
const P2P_RETRY_TICK_INTERVAL: u64 = 10;

/// 后台周期性刷新公网 NAT 映射保活间隔（约每 120 秒，40 个 tick）。
const NAT_REFRESH_TICK_INTERVAL: u64 = 40;

/// 离线补收单次分页上限（防死循环与内存膨胀）。
const MAX_BACKFILL_PAGES: usize = 20;

/// 离线补收每页拉取条数。
const BACKFILL_PAGE_LIMIT: usize = 50;

/// 6 位 SAS 核对码人工确认弹窗默认超时时间（60 秒，超时默认拒绝）。
const PAIRING_CONFIRM_TIMEOUT_SECS: u64 = 60;

/// 桌面退出阶段等待后台桥接关闭的最长超时时间（超时直接中止残留任务，防止阻塞 GUI 主线程）。
const BRIDGE_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(3);

/// 待补传中转文件队列上限与最大重试次数。
const MAX_PENDING_FILE_STAGES: usize = 32;
const MAX_FILE_STAGE_RETRIES: u32 = 10;

/// 向前端广播流式文件分块传输进度的事件名。
pub const EVENT_TRANSFER_PROGRESS: &str = "zclip://transfer-progress";

/// 向前端发起 6 位 SAS 核对码人工确认弹窗的事件名。
pub const EVENT_PAIRING_CONFIRM_REQUEST: &str = "zclip://pairing-confirm-request";

/// 面向前端的 6 位 SAS 核对码人工入组确认请求事件 DTO（与前端 `api.ts` 严格对齐）。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PairingConfirmRequestDto {
    /// 配对会话十六进制唯一标识。
    pub session_id: String,
    /// 配对模式：`lan` 或 `relay`。
    pub mode: String,
    /// 对端设备展示名称。
    pub peer_name: String,
    /// 对端设备脱敏短指纹。
    pub peer_device_short_id: String,
    /// 6 位十进制 SAS 核对码。
    pub verification_code: String,
    /// 确认弹窗过期时间戳（Unix 毫秒）。
    pub expires_at_ms: u64,
}

/// 待补传远程中转加密文件分块的队列条目。
#[derive(Debug, Clone)]
struct PendingFileStageEntry {
    event_id: EventId,
    attempts: u32,
    next_retry_at: Instant,
}

/// 有界去重的中转文件分块补传队列（按指数退避重试，防止首传瞬断导致远端 404）。
#[derive(Default)]
struct PendingFileStageQueue {
    entries: VecDeque<PendingFileStageEntry>,
}

impl PendingFileStageQueue {
    /// 入队或更新某文件事件的下一次退避重试时间；超出上限时淘汰最早条目或放弃已超次数的事件。
    fn schedule_retry(&mut self, event_id: EventId, now: Instant) {
        if let Some(existing) = self.entries.iter_mut().find(|e| e.event_id == event_id) {
            existing.attempts = existing.attempts.saturating_add(1);
            if existing.attempts >= MAX_FILE_STAGE_RETRIES {
                self.entries.retain(|e| e.event_id != event_id);
                return;
            }
            existing.next_retry_at = now + stage_retry_backoff(existing.attempts);
            return;
        }
        while self.entries.len() >= MAX_PENDING_FILE_STAGES {
            self.entries.pop_front();
        }
        self.entries.push_back(PendingFileStageEntry {
            event_id,
            attempts: 1,
            next_retry_at: now + stage_retry_backoff(1),
        });
    }

    /// 移除已完成或永久无需补传的事件。
    fn remove(&mut self, event_id: &EventId) {
        self.entries.retain(|e| &e.event_id != event_id);
    }

    /// 取出当前已到期的全部待补传事件 ID 列表。
    fn take_due(&mut self, now: Instant) -> Vec<EventId> {
        let mut due = Vec::new();
        for entry in &self.entries {
            if entry.next_retry_at <= now {
                due.push(entry.event_id);
            }
        }
        due
    }

    /// 返回当前排队数量。
    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }
}

/// 计算中转文件补传退避时长（5s -> 10s -> 20s -> 40s -> 80s -> 120s 上限）。
fn stage_retry_backoff(attempt: u32) -> Duration {
    let shift = attempt.saturating_sub(1).min(5);
    let secs = (5u64.saturating_mul(1u64 << shift)).min(120);
    Duration::from_secs(secs)
}

/// 单次向中转登记并上传文件分块的尝试结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StageAttemptOutcome {
    /// 已全部上传或服务端命中去重。
    Uploaded,
    /// 超出 50 MiB 密文配额、无目标成员或记录不存在等永久跳过场景。
    PermanentSkip,
    /// 中转未在线或网络瞬断，可稍后退避重试。
    RetryableFailed,
}

/// 并发文件下载去重集合的 RAII 守卫，确保下载完成、报错或任务被取消时必定释放事件锁。
struct InflightDownloadGuard {
    set: Arc<std::sync::Mutex<HashSet<EventId>>>,
    event_id: EventId,
}

impl InflightDownloadGuard {
    /// 尝试登记某文件事件的下载权；若已在下载中返回 `None`。
    fn try_acquire(
        set: Arc<std::sync::Mutex<HashSet<EventId>>>,
        event_id: EventId,
    ) -> Option<Self> {
        let mut guard = set.lock().ok()?;
        if !guard.insert(event_id) {
            return None;
        }
        drop(guard);
        Some(Self { set, event_id })
    }
}

impl Drop for InflightDownloadGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.set.lock() {
            guard.remove(&self.event_id);
        }
    }
}

/// SAS 配对人工确认待决表类型别名。
type PendingPairingConfirmMap = Arc<std::sync::Mutex<HashMap<String, oneshot::Sender<bool>>>>;

/// 面向前端的配对邀请码响应 DTO（局域网 `zclip-lan://` 与跨网 `zclip-relay://` 共用结构）。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LanPairingInviteDto {
    /// 配对模式：`lan` 或 `relay`。
    pub mode: String,
    /// 完整可复制粘贴的邀请码字符串。
    pub invite_code: String,
    /// 6 位展示核对码。
    pub short_code: String,
    /// 离线生成的内联二维码 `<svg>` 字符串。
    pub qr_svg: String,
    /// 监听地址或中转地址列表。
    pub addrs: Vec<String>,
    /// 邀请过期时间戳（Unix 毫秒）。
    pub expires_at_ms: u64,
}

/// 面向前端的附近局域网候选设备 DTO（已过滤已配对成员，仅作候选不代表信任）。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NearbyDeviceDto {
    /// mDNS 服务名。
    pub service_name: String,
    /// 脱敏设备短指纹。
    pub device_fingerprint: String,
    /// 候选局域网地址列表。
    pub addresses: Vec<String>,
}

/// 面向前端的远程中转连通性检测结果 DTO。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RelayTestResultDto {
    /// 是否认证连通成功。
    pub ok: bool,
    /// 脱敏状态说明。
    pub message: String,
    /// 服务端长期 Ed25519 公钥短指纹（`XXXX-XXXX-XXXX-XXXX`）。
    #[serde(default)]
    pub server_fingerprint: Option<String>,
    /// 服务端当前启用的准入模式（`"allowlist"` / `"hybrid"` / `"password"`）。
    #[serde(default)]
    pub auth_mode: Option<String>,
    /// 当前设备是否已被纳入服务端持久白名单（入白名单后可免密接入）。
    #[serde(default)]
    pub device_enrolled: Option<bool>,
}

/// 面向前端的手工立即同步结果 DTO。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncNowResultDto {
    /// 本轮送达目标数。
    pub delivered: usize,
    /// 本轮服务端暂存数。
    pub staged_on_server: usize,
    /// 本轮离线补收条数。
    pub backfilled: usize,
}

/// 面向前端的流式文件分块下载实时进度事件 DTO。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransferProgressDto {
    /// 所属文件事件十六进制 ID。
    pub event_id: String,
    /// 已完成分块数。
    pub completed_chunks: usize,
    /// 总分块数。
    pub total_chunks: usize,
    /// 已传输字节数。
    pub bytes_done: u64,
    /// 文件总字节数。
    pub total_bytes: u64,
    /// 是否全部下载并校验完成。
    pub done: bool,
    /// 失败时的脱敏错误提示（成功或进行中为 `None`）。
    pub error: Option<String>,
}

/// 面向前端的 NAT / P2P / 通道与缓存诊断快照 DTO。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkDiagnosticsDto {
    /// 本机局域网 TLS 1.3 监听端口。
    pub lan_listen_port: Option<u16>,
    /// 是否开启了 P2P 打洞能力。
    pub p2p_enabled: bool,
    /// 本机单端口复用 UDP 监听地址。
    pub p2p_local_udp_addr: Option<String>,
    /// STUN/中转 UDP 反射观测到的公网映射地址。
    pub p2p_external_addr: Option<String>,
    /// 推断的本机 NAT 类型（`open` / `full_cone` / `restricted_cone` / `symmetric` / `unknown`）。
    pub nat_kind: String,
    /// 当前已建立 QUIC P2P 直连的对端设备数。
    pub p2p_connected_peers: usize,
    /// 累计 P2P 打洞尝试次数。
    pub p2p_punch_attempts: u64,
    /// 累计 P2P 打洞成功次数。
    pub p2p_punch_successes: u64,
    /// 是否配置了远程中转服务器。
    pub relay_configured: bool,
    /// 当前远程中转 WebSocket 是否已连上。
    pub relay_ws_connected: bool,
    /// 本地加密库与文件分块仓磁盘占用统计。
    pub cache_usage: CacheUsageDto,
}

/// 桌面端后台桥接守护句柄（管理剪贴板监听、局域网/P2P/中转三层网络、流式文件、SAS 配对确认与优雅退出）。
pub struct DesktopBridge {
    app: AppHandle,
    runtime: SharedDesktopRuntime,
    shutdown_tx: watch::Sender<bool>,
    relay_reload_notify: Arc<Notify>,
    watcher: Arc<std::sync::Mutex<Option<ClipboardWatcher>>>,
    network_monitor: std::sync::Mutex<Option<NetworkMonitor>>,
    lan_discovery: std::sync::Mutex<Option<LanDiscovery>>,
    lan_node: Arc<RwLock<Option<Arc<LanNode>>>>,
    lan_authorized_mids: Arc<std::sync::Mutex<HashSet<MembershipId>>>,
    p2p_node: Arc<RwLock<Option<Arc<P2pNode>>>>,
    hybrid_transport: Arc<RwLock<Option<Arc<HybridTransport>>>>,
    relay_transport: Arc<RwLock<Option<Arc<RelayTransport>>>>,
    pending_pairing_confirms: PendingPairingConfirmMap,
    pending_file_stages: Arc<std::sync::Mutex<PendingFileStageQueue>>,
    inflight_downloads: Arc<std::sync::Mutex<HashSet<EventId>>>,
    relay_pairing_task: std::sync::Mutex<Option<JoinHandle<()>>>,
    tasks: std::sync::Mutex<Vec<JoinHandle<()>>>,
}

impl DesktopBridge {
    /// 启动桌面端剪贴板监听与三层混合网络桥接，并自动注入 [`DesktopRuntime`] 的外部钩子。
    pub fn start(app: AppHandle, runtime: SharedDesktopRuntime) -> Arc<Self> {
        let initial_paused = runtime.is_paused().unwrap_or(false);
        let initial_excluded = runtime
            .current_settings()
            .map(|s| s.excluded_apps)
            .unwrap_or_default();
        let paused_flag = Arc::new(AtomicBool::new(initial_paused));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let relay_reload_notify = Arc::new(Notify::new());

        let clipboard_backend: Option<Arc<SystemClipboard>> =
            Some(Arc::new(SystemClipboard::new()));

        let lan_node_slot: Arc<RwLock<Option<Arc<LanNode>>>> = Arc::new(RwLock::new(None));
        let lan_authorized_mids: Arc<std::sync::Mutex<HashSet<MembershipId>>> =
            Arc::new(std::sync::Mutex::new(HashSet::new()));
        let p2p_node_slot: Arc<RwLock<Option<Arc<P2pNode>>>> = Arc::new(RwLock::new(None));
        let hybrid_slot: Arc<RwLock<Option<Arc<HybridTransport>>>> = Arc::new(RwLock::new(None));
        let relay_transport_slot: Arc<RwLock<Option<Arc<RelayTransport>>>> =
            Arc::new(RwLock::new(None));
        let watcher_holder: Arc<std::sync::Mutex<Option<ClipboardWatcher>>> =
            Arc::new(std::sync::Mutex::new(None));
        let pending_pairing_confirms: PendingPairingConfirmMap =
            Arc::new(std::sync::Mutex::new(HashMap::new()));
        let pending_file_stages: Arc<std::sync::Mutex<PendingFileStageQueue>> =
            Arc::new(std::sync::Mutex::new(PendingFileStageQueue::default()));
        let inflight_downloads: Arc<std::sync::Mutex<HashSet<EventId>>> =
            Arc::new(std::sync::Mutex::new(HashSet::new()));

        let mut tasks = Vec::new();

        // 1. 启动低功耗自适应剪贴板监听器（支持原生序号快路径、隐藏项抑制、黑名单热更新与文件复制监听）。
        if let Some(backend) = clipboard_backend.clone() {
            let watcher_cfg = WatcherConfig {
                excluded_apps: initial_excluded,
                ..WatcherConfig::default()
            };
            let (watcher, mut event_rx) = tauri::async_runtime::block_on(async {
                ClipboardWatcher::start_with_pause_flag(
                    Arc::clone(&backend),
                    watcher_cfg,
                    Arc::clone(&paused_flag),
                )
            });

            if let Ok(mut g) = watcher_holder.lock() {
                *g = Some(watcher);
            }

            let rt_for_clip = Arc::clone(&runtime);
            let app_for_clip = app.clone();
            let hybrid_for_clip = Arc::clone(&hybrid_slot);
            let relay_for_clip = Arc::clone(&relay_transport_slot);
            let stages_for_clip = Arc::clone(&pending_file_stages);
            let mut clip_shutdown_rx = shutdown_rx.clone();

            let clip_task = tauri::async_runtime::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        changed = clip_shutdown_rx.changed() => {
                            if changed.is_err() || *clip_shutdown_rx.borrow() {
                                break;
                            }
                        }
                        maybe_evt = event_rx.recv() => {
                            let Some(evt) = maybe_evt else {
                                break;
                            };
                            // 优先处理系统剪贴板复制的文件列表（协同检查点去重与自写文件路径防回环）。
                            if !evt.file_paths.is_empty() && !evt.is_startup && !evt.is_hidden_or_unsupported {
                                let rt_seal = Arc::clone(&rt_for_clip);
                                let boot_id = evt.boot_id;
                                let change_count = evt.change_count;
                                let paths = evt.file_paths;
                                let sealed_res = tauri::async_runtime::spawn_blocking(move || {
                                    rt_seal.publish_captured_files(boot_id, change_count, paths)
                                })
                                .await;
                                match sealed_res {
                                    Ok(Ok(Some((summary, outbound_count)))) => {
                                        if let Some(eid) = EventId::from_hex(&summary.event_id) {
                                            rt_for_clip.push_paste_stack_if_enabled(
                                                eid,
                                                summary.preview_summary.clone(),
                                            );
                                            emit_state_changed(&app_for_clip, &rt_for_clip);
                                            if outbound_count > 0 {
                                                stage_file_chunks_or_enqueue_retry(
                                                    Arc::clone(&rt_for_clip),
                                                    Arc::clone(&relay_for_clip),
                                                    Arc::clone(&stages_for_clip),
                                                    eid,
                                                )
                                                .await;
                                                trigger_flush_blocking(
                                                    Arc::clone(&rt_for_clip),
                                                    Arc::clone(&hybrid_for_clip),
                                                )
                                                .await;
                                            }
                                        } else {
                                            emit_state_changed(&app_for_clip, &rt_for_clip);
                                        }
                                    }
                                    Ok(Ok(None)) => {
                                        debug!("跳过重复检查点或自身写入触发的剪贴板文件回环");
                                    }
                                    Ok(Err(err)) => {
                                        debug!(error = %err, "采集剪贴板文件列表跳过或超出上限");
                                    }
                                    Err(err) => {
                                        warn!(error = %err, "后台封包剪贴板文件任务异常");
                                    }
                                }
                                continue;
                            }

                            // 图片双保险防回环：若系统重编码 PNG 导致密文/字节差异，再按 RGBA 像素摘要核验一次自写守卫。
                            if !evt.is_startup && !evt.is_hidden_or_unsupported {
                                if let Some(ref payload) = evt.payload {
                                    if payload.kind == ContentKind::ImagePng {
                                        if let Some(ref png) = payload.image_png {
                                            let png_owned = png.clone();
                                            let engine_check = Arc::clone(rt_for_clip.engine());
                                            let is_self_img = tauri::async_runtime::spawn_blocking(move || {
                                                let Ok(rgba) = decode_png_to_rgba(&png_owned) else {
                                                    return false;
                                                };
                                                let digest = Digest32(zclip_crypto::sha256(&rgba.bytes));
                                                engine_check
                                                    .check_and_consume_self_write_image(rgba.width, rgba.height, digest)
                                                    .unwrap_or(false)
                                            })
                                            .await
                                            .unwrap_or(false);
                                            if is_self_img {
                                                let _ = rt_for_clip.ingest_external_capture(LocalCaptureInput {
                                                    boot_id: evt.boot_id,
                                                    change_count: evt.change_count,
                                                    payload: None,
                                                    is_startup: false,
                                                    is_hidden_or_unsupported: true,
                                                });
                                                debug!("按 RGBA 像素摘要拦截图片自写回环");
                                                continue;
                                            }
                                        }
                                    }
                                }
                            }

                            let input = LocalCaptureInput {
                                boot_id: evt.boot_id,
                                change_count: evt.change_count,
                                payload: evt.payload,
                                is_startup: evt.is_startup,
                                is_hidden_or_unsupported: evt.is_hidden_or_unsupported,
                            };
                            match rt_for_clip.capture_external_smart(input) {
                                Ok(SmartCaptureOutcome::Captured {
                                    outbound_task_count,
                                    ..
                                }) => {
                                    emit_state_changed(&app_for_clip, &rt_for_clip);
                                    if outbound_task_count > 0 {
                                        trigger_flush_blocking(
                                            Arc::clone(&rt_for_clip),
                                            Arc::clone(&hybrid_for_clip),
                                        )
                                        .await;
                                    }
                                }
                                Ok(SmartCaptureOutcome::DeduplicatedBumped { .. }) => {
                                    // 重复折叠置顶仅刷新前端展示，不重复推送出站网络流量。
                                    emit_state_changed(&app_for_clip, &rt_for_clip);
                                }
                                Ok(SmartCaptureOutcome::IgnoredSensitiveSecret { kind }) => {
                                    debug!(?kind, "高危凭据已被隐私守卫忽略，未入库且未外发");
                                }
                                Ok(_) => {}
                                Err(err) => {
                                    warn!(error = %err, "接入本机智能剪贴板采集事件失败");
                                }
                            }
                        }
                    }
                }
            });
            tasks.push(clip_task);
        }

        // 2. 启动每 5 秒极轻后台定时维护循环（日常无活跃定时隐身与阅后即焚条目时零 SQLite 唤醒）。
        {
            let rt_maint = Arc::clone(&runtime);
            let app_maint = app.clone();
            let hybrid_maint = Arc::clone(&hybrid_slot);
            let cb_maint = clipboard_backend.clone();
            let mut maint_shutdown_rx = shutdown_rx.clone();
            let maint_task = tauri::async_runtime::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_secs(MAINTENANCE_TICK_SECS));
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                // 跳过立即触发的首拍，避免与冷启动初始化重复。
                ticker.tick().await;

                loop {
                    tokio::select! {
                        biased;
                        changed = maint_shutdown_rx.changed() => {
                            if changed.is_err() || *maint_shutdown_rx.borrow() {
                                break;
                            }
                        }
                        _ = ticker.tick() => {
                            // 1. 定时隐身到期自动恢复同步、恢复监听、刷新托盘文案并冲刷积压队列。
                            match rt_maint.check_timed_pause_expiry() {
                                Ok(true) => {
                                    info!("定时隐身已到期，自动恢复剪贴板采集与同步");
                                    crate::refresh_tray_pause_label(&app_maint, false);
                                    emit_state_changed(&app_maint, &rt_maint);
                                    trigger_flush_blocking(
                                        Arc::clone(&rt_maint),
                                        Arc::clone(&hybrid_maint),
                                    )
                                    .await;
                                }
                                Ok(false) => {}
                                Err(err) => {
                                    warn!(error = %err, "后台检查定时隐身到期状态失败");
                                }
                            }

                            // 2. 阅后即焚 OTP 到期自动销毁，并按脱敏哈希比对按需清空残留的系统剪贴板验证码。
                            match rt_maint.purge_expired_ephemeral_if_due() {
                                Ok(purged) if !purged.is_empty() => {
                                    info!(
                                        purged_count = purged.len(),
                                        "已自动销毁到期的阅后即焚条目"
                                    );
                                    let hashes: Vec<Digest32> = purged
                                        .into_iter()
                                        .filter_map(|(_, h)| h)
                                        .collect();
                                    if !hashes.is_empty() {
                                        if let Some(cb) = cb_maint.clone() {
                                            let rt_clear = Arc::clone(&rt_maint);
                                            let _ = tauri::async_runtime::spawn_blocking(move || {
                                                clear_clipboard_if_matching_ephemeral(
                                                    &cb, &rt_clear, &hashes,
                                                );
                                            })
                                            .await;
                                        }
                                    }
                                    emit_state_changed(&app_maint, &rt_maint);
                                }
                                Ok(_) => {}
                                Err(err) => {
                                    warn!(error = %err, "后台销毁到期阅后即焚条目失败");
                                }
                            }
                        }
                    }
                }
            });
            tasks.push(maint_task);
        }

        // 3. 构造并注入 ExternalHooks（与 DesktopBridge 共享同一份 watcher_holder，确保黑名单与暂停态实时热生效）。
        let hooks = build_external_hooks(
            clipboard_backend.clone(),
            Arc::clone(&runtime),
            Arc::clone(&paused_flag),
            Arc::clone(&watcher_holder),
            Arc::clone(&lan_node_slot),
            Arc::clone(&lan_authorized_mids),
            Arc::clone(&hybrid_slot),
            Arc::clone(&p2p_node_slot),
            Arc::clone(&relay_transport_slot),
            Arc::clone(&relay_reload_notify),
        );
        if let Err(err) = runtime.set_external_hooks(hooks) {
            warn!(error = %err, "注入桌面端外部钩子失败");
        }

        // 3. 后台启动局域网 TLS 1.3、mDNS、纯 Rust QUIC P2P UDP 打洞与支持热重载的远程中转管理循环。
        let bridge = Arc::new(Self {
            app: app.clone(),
            runtime: Arc::clone(&runtime),
            shutdown_tx,
            relay_reload_notify: Arc::clone(&relay_reload_notify),
            watcher: watcher_holder,
            network_monitor: std::sync::Mutex::new(None),
            lan_discovery: std::sync::Mutex::new(None),
            lan_node: Arc::clone(&lan_node_slot),
            lan_authorized_mids: Arc::clone(&lan_authorized_mids),
            p2p_node: Arc::clone(&p2p_node_slot),
            hybrid_transport: Arc::clone(&hybrid_slot),
            relay_transport: Arc::clone(&relay_transport_slot),
            pending_pairing_confirms,
            pending_file_stages: Arc::clone(&pending_file_stages),
            inflight_downloads: Arc::clone(&inflight_downloads),
            relay_pairing_task: std::sync::Mutex::new(None),
            tasks: std::sync::Mutex::new(tasks),
        });

        let bridge_for_net = Arc::clone(&bridge);
        let net_task = tauri::async_runtime::spawn(async move {
            run_network_supervisor(
                bridge_for_net,
                runtime,
                app,
                clipboard_backend,
                lan_node_slot,
                lan_authorized_mids,
                p2p_node_slot,
                hybrid_slot,
                relay_transport_slot,
                pending_file_stages,
                inflight_downloads,
                relay_reload_notify,
                shutdown_rx,
            )
            .await;
        });
        if let Ok(mut guard) = bridge.tasks.lock() {
            guard.push(net_task);
        }

        bridge
    }

    /// 获取本机局域网 TLS 监听端口（尚未完成初始化时返回 `None`）。
    pub fn lan_listen_port(&self) -> Option<u16> {
        self.lan_node
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|n| n.local_addr().port()))
    }

    /// 列出 mDNS 发现到的附近局域网未配对候选设备。
    pub fn list_nearby_devices(&self) -> Vec<NearbyDeviceDto> {
        let Ok(state) = self.runtime.engine().active_group_state() else {
            return Vec::new();
        };
        let self_fp = LanDiscovery::device_short_fingerprint(&self.runtime.engine().device_id());
        let paired_fps: std::collections::HashSet<String> = state
            .active_members
            .values()
            .map(|m| LanDiscovery::device_short_fingerprint(&m.device_id()))
            .collect();

        let discovered = self
            .lan_discovery
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(LanDiscovery::discovered_peers))
            .unwrap_or_default();

        discovered
            .into_iter()
            .filter(|d| {
                d.device_fingerprint != self_fp && !paired_fps.contains(&d.device_fingerprint)
            })
            .map(|d| NearbyDeviceDto {
                service_name: d.fullname,
                device_fingerprint: d.device_fingerprint,
                addresses: d.addresses.into_iter().map(|a| a.to_string()).collect(),
            })
            .collect()
    }

    /// 开启限时 5 分钟的局域网配对邀请窗口（对接 6 位 SAS 核对码人工确认弹窗）并生成 `zclip-lan://...` 邀请码与离线二维码。
    pub fn create_lan_pairing_invite(&self) -> Result<LanPairingInviteDto, String> {
        let lan_node = self
            .lan_node
            .read()
            .ok()
            .and_then(|g| g.clone())
            .ok_or_else(|| "局域网服务尚未就绪，请稍后重试".to_string())?;

        let state = self
            .runtime
            .engine()
            .active_group_state()
            .map_err(|e| e.to_string())?;
        let group_id = self
            .runtime
            .engine()
            .current_group_id()
            .map_err(|e| e.to_string())?;
        let settings = self.runtime.current_settings().map_err(|e| e.to_string())?;
        let notify_enabled = settings.notifications_enabled;

        let rt_cb = Arc::clone(&self.runtime);
        let app_cb = self.app.clone();
        let hybrid_cb = Arc::clone(&self.hybrid_transport);
        let lan_cb = Arc::clone(&lan_node);
        let lan_mids_cb = Arc::clone(&self.lan_authorized_mids);
        let confirm_cb = self.build_pairing_confirm_callback("lan");

        let invite = lan_node
            .open_pairing_invite_with_confirm(
                group_id,
                settings.device_name,
                state.next_deps(),
                None,
                DEFAULT_PAIRING_INVITE_TTL_MS,
                Some(confirm_cb),
                Arc::new(move |add_record, member_info, peer_addr| {
                    rt_cb
                        .engine()
                        .merge_membership_records(std::slice::from_ref(&add_record))
                        .map_err(|e| e.to_string())?;
                    // 立刻将新加入的局域网对端及连接地址写入白名单，无需等待 3 秒周期刷新。
                    lan_cb.upsert_authorized_peer(member_info.clone(), peer_addr);
                    if let Ok(mut mids) = lan_mids_cb.lock() {
                        mids.insert(member_info.membership_id);
                    }
                    let full_records = rt_cb
                        .engine()
                        .export_group_records()
                        .map_err(|e| e.to_string())?;

                    notify_other_group_members(
                        &rt_cb,
                        &hybrid_cb,
                        member_info.membership_id,
                        &full_records,
                    );
                    send_redacted_notification(
                        notify_enabled,
                        "ZClip 设备已加入",
                        &format!(
                            "设备 {} 已通过局域网配对加入同步组",
                            member_info.display_name
                        ),
                    );
                    emit_state_changed(&app_cb, &rt_cb);
                    Ok(full_records)
                }),
            )
            .map_err(|e| e.to_string())?;

        let invite_code = invite.encode_string().map_err(|e| e.to_string())?;
        let qr_svg = render_qr_svg(&invite_code).unwrap_or_default();
        Ok(LanPairingInviteDto {
            mode: "lan".to_string(),
            invite_code,
            short_code: invite.short_code,
            qr_svg,
            addrs: invite.addrs,
            expires_at_ms: invite.expires_at_ms,
        })
    }

    /// 取消当前待配对的局域网邀请窗口。
    pub fn cancel_lan_pairing_invite(&self) {
        if let Some(node) = self.lan_node.read().ok().and_then(|g| g.clone()) {
            node.cancel_pairing_invite();
        }
    }

    /// 开启限时 5 分钟的互联网跨网配对引导会话（对接 6 位 SAS 核对码人工确认弹窗），生成 `zclip-relay://...` 邀请码与二维码并在后台等待对端双签加入。
    pub async fn create_relay_pairing_invite(&self) -> Result<LanPairingInviteDto, String> {
        let client = self.build_configured_relay_client()?;
        let state = self
            .runtime
            .engine()
            .active_group_state()
            .map_err(|e| e.to_string())?;
        let group_id = self
            .runtime
            .engine()
            .current_group_id()
            .map_err(|e| e.to_string())?;
        let self_mid = self
            .runtime
            .engine()
            .self_membership_id()
            .map_err(|e| e.to_string())?;
        let settings = self.runtime.current_settings().map_err(|e| e.to_string())?;
        let keys = self.load_device_keys()?;

        let invite = open_relay_pairing_invite(
            &client,
            group_id,
            self_mid,
            &keys,
            DEFAULT_RELAY_PAIRING_TTL_MS,
        )
        .await
        .map_err(|e| format_relay_net_error(&e))?;

        let invite_code = invite.encode_string().map_err(|e| e.to_string())?;
        let qr_svg = render_qr_svg(&invite_code).unwrap_or_default();
        let dto = LanPairingInviteDto {
            mode: "relay".to_string(),
            invite_code,
            short_code: invite.short_code.clone(),
            qr_svg,
            addrs: vec![invite.relay_url.clone()],
            expires_at_ms: invite.expires_at_ms,
        };

        // 取消前一次尚未结束的跨网配对等待任务，启动新的后台端到端加密轮询协商。
        self.cancel_relay_pairing_invite();
        let rt_cb = Arc::clone(&self.runtime);
        let app_cb = self.app.clone();
        let hybrid_cb = Arc::clone(&self.hybrid_transport);
        let reload_cb = Arc::clone(&self.relay_reload_notify);
        let notify_enabled = settings.notifications_enabled;
        let deps = state.next_deps();
        let display_name = settings.device_name;
        let confirm_cb = self.build_pairing_confirm_callback("relay");

        let handle = tauri::async_runtime::spawn(async move {
            let rt_inner = Arc::clone(&rt_cb);
            let app_inner = app_cb.clone();
            let hybrid_inner = Arc::clone(&hybrid_cb);
            let res = inviter_run_relay_pairing_with_confirm(
                &client,
                &invite,
                group_id,
                self_mid,
                &keys,
                display_name,
                deps,
                Some(confirm_cb),
                Arc::new(move |add_record, member_info| {
                    rt_inner
                        .engine()
                        .merge_membership_records(std::slice::from_ref(&add_record))
                        .map_err(|e| e.to_string())?;
                    let full_records = rt_inner
                        .engine()
                        .export_group_records()
                        .map_err(|e| e.to_string())?;
                    notify_other_group_members(
                        &rt_inner,
                        &hybrid_inner,
                        member_info.membership_id,
                        &full_records,
                    );
                    send_redacted_notification(
                        notify_enabled,
                        "ZClip 跨网设备已加入",
                        &format!(
                            "设备 {} 已通过互联网跨网配对加入同步组",
                            member_info.display_name
                        ),
                    );
                    emit_state_changed(&app_inner, &rt_inner);
                    Ok(full_records)
                }),
                DEFAULT_RELAY_PAIRING_POLL_INTERVAL,
                Duration::from_millis(DEFAULT_RELAY_PAIRING_TTL_MS),
            )
            .await;

            match res {
                Ok(outcome) => {
                    info!(
                        member = %outcome.added_member.membership_id,
                        "跨网双签配对成功完成"
                    );
                    reload_cb.notify_one();
                }
                Err(err) => {
                    debug!(error = %err, "跨网配对等待任务结束");
                }
            }
        });

        if let Ok(mut guard) = self.relay_pairing_task.lock() {
            *guard = Some(handle);
        }

        Ok(dto)
    }

    /// 构造 6 位 SAS 核对码异步人工确认回调：向前端主窗口发射确认事件并等待 60 秒（超时默认拒绝）。
    fn build_pairing_confirm_callback(&self, mode: &'static str) -> PairingSasConfirmCallback {
        let app = self.app.clone();
        let pending_map = Arc::clone(&self.pending_pairing_confirms);
        Arc::new(move |prompt: PairingConfirmPrompt| {
            let app_inner = app.clone();
            let pending_inner = Arc::clone(&pending_map);
            Box::pin(async move {
                let session_id = hex::encode(prompt.session_id);
                let (tx, rx) = oneshot::channel::<bool>();
                if let Ok(mut map) = pending_inner.lock() {
                    map.insert(session_id.clone(), tx);
                }

                let expires_at_ms =
                    current_unix_ms().saturating_add(PAIRING_CONFIRM_TIMEOUT_SECS * 1000);
                let payload = PairingConfirmRequestDto {
                    session_id: session_id.clone(),
                    mode: mode.to_string(),
                    peer_name: prompt.peer_name,
                    peer_device_short_id: format_short_hex(&prompt.peer_device_short_id),
                    verification_code: prompt.verification_code,
                    expires_at_ms,
                };
                if let Err(err) = app_inner.emit(EVENT_PAIRING_CONFIRM_REQUEST, payload) {
                    warn!(error = %err, "发送配对 6 位核对码确认弹窗事件失败，默认拒绝入组");
                    if let Ok(mut map) = pending_inner.lock() {
                        map.remove(&session_id);
                    }
                    return false;
                }

                let decision =
                    tokio::time::timeout(Duration::from_secs(PAIRING_CONFIRM_TIMEOUT_SECS), rx)
                        .await;

                if let Ok(mut map) = pending_inner.lock() {
                    map.remove(&session_id);
                }

                match decision {
                    Ok(Ok(approved)) => approved,
                    Ok(Err(_)) => false,
                    Err(_) => {
                        warn!(session_id = %session_id, "配对 6 位核对码人工确认超时，已默认拒绝");
                        false
                    }
                }
            })
        })
    }

    /// 回传前端 6 位 SAS 核对码弹窗中的人工确认决定（同意或拒绝）。
    pub fn respond_pairing_confirmation(
        &self,
        session_id: &str,
        approved: bool,
    ) -> Result<(), String> {
        resolve_pairing_confirmation(&self.pending_pairing_confirms, session_id, approved)
    }

    /// 取消当前正在等待的跨网配对引导任务。
    pub fn cancel_relay_pairing_invite(&self) {
        if let Ok(mut guard) = self.relay_pairing_task.lock() {
            if let Some(handle) = guard.take() {
                handle.abort();
            }
        }
    }

    /// 统一配对入口：自动识别局域网 `zclip-lan://...` 或跨网 `zclip-relay://...` 邀请码并完成双签入组。
    pub async fn join_by_pairing_code(
        &self,
        raw_code: &str,
        relay_password_override: Option<&str>,
    ) -> Result<DeviceGroupInfoDto, String> {
        let trimmed = raw_code.trim();
        if trimmed.starts_with(RELAY_INVITE_PREFIX) {
            return self
                .join_by_relay_pairing_code(trimmed, relay_password_override)
                .await;
        }
        if !trimmed.starts_with(LAN_INVITE_PREFIX) {
            return Err(
                "无法识别的邀请码格式，必须以 zclip-lan:// 或 zclip-relay:// 开头".to_string(),
            );
        }

        let invite = LanInviteCode::decode_string(trimmed).map_err(|e| e.to_string())?;
        let lan_node = self
            .lan_node
            .read()
            .ok()
            .and_then(|g| g.clone())
            .ok_or_else(|| "局域网服务尚未就绪，请稍后重试".to_string())?;

        let settings = self.runtime.current_settings().map_err(|e| e.to_string())?;

        let completed = lan_node
            .pair_with_lan_invite(&invite, &settings.device_name)
            .await
            .map_err(|e| e.to_string())?;

        // 本地验证全量成员记录并原子切换当前同步组（保留本机全部既有历史）。
        self.runtime
            .engine()
            .join_group_with_records(&completed.group_records, completed.assigned_membership_id)
            .map_err(|e| e.to_string())?;

        // 立刻刷新局域网/P2P 白名单与邀请方地址，并通知远程中转携带最新成员归属证明重新绑定路由。
        sync_authorized_peers_to_nodes(
            &self.runtime,
            &lan_node,
            &self.lan_authorized_mids,
            self.p2p_node.read().ok().and_then(|g| g.clone()).as_deref(),
        );
        lan_node.update_peer_addr(completed.inviter_membership_id, completed.inviter_addr);
        rebind_or_reload_relay_membership(
            &self.runtime,
            &self.relay_transport,
            &self.relay_reload_notify,
        )
        .await;

        emit_state_changed(&self.app, &self.runtime);
        self.runtime
            .get_device_group_info()
            .map_err(|e| e.to_string())
    }

    /// 经自建中转引导信箱执行端到端加密双签跨网配对入组（支持 `PairingGrant` 无密码准入与服务端公钥继承钉扎）。
    async fn join_by_relay_pairing_code(
        &self,
        raw_code: &str,
        relay_password_override: Option<&str>,
    ) -> Result<DeviceGroupInfoDto, String> {
        let invite =
            RelayInviteCode::decode_string(raw_code).map_err(|e| format_relay_net_error(&e))?;
        let settings = self.runtime.current_settings().map_err(|e| e.to_string())?;
        let override_pw = relay_password_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let same_relay_url =
            settings.relay_server_url.as_deref().map(str::trim) == Some(invite.relay_url.trim());

        let config = build_relay_invitee_config(&invite, &settings, relay_password_override);
        let keys = self.load_device_keys()?;
        let client =
            RelayClient::new(config, Arc::clone(&keys)).map_err(|e| format_relay_net_error(&e))?;

        let completed = invitee_run_relay_pairing(
            &client,
            &invite,
            &keys,
            &settings.device_name,
            DEFAULT_RELAY_PAIRING_POLL_INTERVAL,
            Duration::from_secs(60),
        )
        .await
        .map_err(|e| format_relay_net_error(&e))?;

        self.runtime
            .engine()
            .join_group_with_records(&completed.group_records, completed.assigned_membership_id)
            .map_err(|e| e.to_string())?;

        // 配对成功后自动继承中转地址与服务端公钥指纹（优先采用邀请码带外公钥，兼容旧邀请码则取握手已验签公钥）。
        let resolved_server_pubkey_hex = invite
            .server_identity_pub
            .or_else(|| client.pinned_server_pubkey())
            .map(hex::encode);
        let device_enrolled = client
            .ensure_session()
            .await
            .map(|s| s.server_capabilities.device_enrolled)
            .unwrap_or(false);
        let password_to_save = override_pw
            .clone()
            .filter(|pw| !(device_enrolled && pw.starts_with(ENROLLMENT_TOKEN_PREFIX)));

        let url_changed = !same_relay_url;
        let pubkey_changed = resolved_server_pubkey_hex.is_some()
            && settings.relay_server_pubkey != resolved_server_pubkey_hex;
        let password_changed = password_to_save.is_some()
            && settings.relay_password.as_deref() != password_to_save.as_deref();
        let clear_old_password = (url_changed && password_to_save.is_none())
            || (device_enrolled
                && same_relay_url
                && settings
                    .relay_password
                    .as_deref()
                    .is_some_and(|pw| pw.trim().starts_with(ENROLLMENT_TOKEN_PREFIX)));

        let settings_updated =
            url_changed || pubkey_changed || password_changed || clear_old_password;
        if settings_updated {
            let _ = self
                .runtime
                .update_settings(crate::settings::UpdateSettingsRequest {
                    relay_server_url: Some(invite.relay_url.clone()),
                    relay_password: password_to_save,
                    clear_relay_password: clear_old_password,
                    relay_server_pubkey: resolved_server_pubkey_hex,
                    ..Default::default()
                });
        }

        if let Some(lan_node) = self.lan_node.read().ok().and_then(|g| g.clone()) {
            sync_authorized_peers_to_nodes(
                &self.runtime,
                &lan_node,
                &self.lan_authorized_mids,
                self.p2p_node.read().ok().and_then(|g| g.clone()).as_deref(),
            );
        }
        if settings_updated {
            self.relay_reload_notify.notify_one();
        } else {
            rebind_or_reload_relay_membership(
                &self.runtime,
                &self.relay_transport,
                &self.relay_reload_notify,
            )
            .await;
        }
        emit_state_changed(&self.app, &self.runtime);

        self.runtime
            .get_device_group_info()
            .map_err(|e| e.to_string())
    }

    /// 流式加密一组本地文件或照片发送至当前同步组（支持局域网/P2P 500 MiB 及中转 50 MiB）。
    pub async fn send_local_files(
        &self,
        paths: Vec<PathBuf>,
    ) -> Result<crate::runtime::HistorySummaryDto, String> {
        let rt = Arc::clone(&self.runtime);
        let (summary, outbound_count) =
            tauri::async_runtime::spawn_blocking(move || rt.publish_local_files(paths))
                .await
                .map_err(|e| format!("后台加密文件任务异常: {e}"))?
                .map_err(|e| e.to_string())?;

        emit_state_changed(&self.app, &self.runtime);

        if outbound_count > 0 {
            if let Some(eid) = EventId::from_hex(&summary.event_id) {
                stage_file_chunks_or_enqueue_retry(
                    Arc::clone(&self.runtime),
                    Arc::clone(&self.relay_transport),
                    Arc::clone(&self.pending_file_stages),
                    eid,
                )
                .await;
            }
            trigger_flush_blocking(
                Arc::clone(&self.runtime),
                Arc::clone(&self.hybrid_transport),
            )
            .await;
        }
        Ok(summary)
    }

    /// 按需或自动流式下载指定文件事件缺失的加密分块（按 `LanDirect -> P2pDirect -> Relay` 顺序拉取并校验摘要，带并发下载去重）。
    pub async fn download_history_files(&self, event_id_hex: &str) -> Result<usize, String> {
        let event_id = EventId::from_hex(event_id_hex.trim())
            .ok_or_else(|| "事件 eventId 格式无效".to_string())?;
        download_event_files_inner(
            self.app.clone(),
            Arc::clone(&self.runtime),
            Arc::clone(&self.lan_node),
            Arc::clone(&self.p2p_node),
            Arc::clone(&self.relay_transport),
            Arc::clone(&self.inflight_downloads),
            event_id,
        )
        .await
    }

    /// 手动触发立即派发待发队列、重试待补传中转文件与分页拉全远程离线补收。
    pub async fn trigger_sync_now(&self) -> Result<SyncNowResultDto, String> {
        let mut backfilled = 0usize;
        if let Some(relay) = self.relay_transport.read().ok().and_then(|g| g.clone()) {
            if let Ok(self_mid) = self.runtime.engine().self_membership_id() {
                backfilled = fetch_all_backfill(
                    self.app.clone(),
                    Arc::clone(&self.runtime),
                    Arc::clone(&self.lan_node),
                    Arc::clone(&self.p2p_node),
                    Arc::clone(&self.relay_transport),
                    Arc::clone(&self.inflight_downloads),
                    relay.client(),
                    self_mid,
                )
                .await;
            }
            retry_due_pending_file_stages(
                Arc::clone(&self.runtime),
                Arc::clone(&self.relay_transport),
                Arc::clone(&self.pending_file_stages),
            )
            .await;
        }

        let (delivered, staged_on_server) =
            if let Some(hybrid) = self.hybrid_transport.read().ok().and_then(|g| g.clone()) {
                let rt = Arc::clone(&self.runtime);
                let report = tauri::async_runtime::spawn_blocking(move || {
                    rt.engine().flush_outbox(hybrid.as_ref(), 64)
                })
                .await
                .map_err(|e| format!("同步任务执行异常: {e}"))?
                .map_err(|e| e.to_string())?;
                (report.delivered, report.staged_on_server)
            } else {
                (0, 0)
            };

        if backfilled > 0 || delivered > 0 || staged_on_server > 0 {
            emit_state_changed(&self.app, &self.runtime);
        }

        Ok(SyncNowResultDto {
            delivered,
            staged_on_server,
            backfilled,
        })
    }

    /// 立即测试当前已保存的远程中转服务器地址与零信任准入状态（支持白名单免密、一次性注册码与普通密码）。
    pub async fn test_relay_connection(&self) -> RelayTestResultDto {
        let client = match self.build_configured_relay_client() {
            Ok(c) => c,
            Err(msg) => {
                return RelayTestResultDto {
                    ok: false,
                    message: msg,
                    server_fingerprint: None,
                    auth_mode: None,
                    device_enrolled: None,
                };
            }
        };

        let base_url = client.config().base_url.clone();
        match client.authenticate().await {
            Ok(session) => {
                clear_consumed_enrollment_token_if_needed(
                    &self.runtime,
                    &self.app,
                    &base_url,
                    &session,
                );
                let fp = session.server_fingerprint();
                let auth_mode = session.server_capabilities.auth_mode.clone();
                let enrolled = session.server_capabilities.device_enrolled;
                let mode_cn = format_auth_mode_cn(&auth_mode);
                let enroll_cn = if enrolled {
                    "本机已入白名单（后续免密接入）"
                } else {
                    "当前按实例密码鉴权"
                };
                RelayTestResultDto {
                    ok: true,
                    message: format!(
                        "已通过零信任双向认证连接中转服务端 · 指纹 {fp} · {mode_cn} · {enroll_cn}"
                    ),
                    server_fingerprint: Some(fp),
                    auth_mode: Some(auth_mode),
                    device_enrolled: Some(enrolled),
                }
            }
            Err(e) => RelayTestResultDto {
                ok: false,
                message: format_relay_net_error(&e),
                server_fingerprint: None,
                auth_mode: None,
                device_enrolled: None,
            },
        }
    }

    /// 获取当前局域网、P2P NAT 映射、中转连通与缓存磁盘占用的实时诊断快照。
    pub fn get_network_diagnostics(&self) -> Result<NetworkDiagnosticsDto, String> {
        let settings = self.runtime.current_settings().map_err(|e| e.to_string())?;
        let cache_usage = self
            .runtime
            .disk_usage_summary()
            .map_err(|e| e.to_string())?;

        let p2p_diag = self
            .p2p_node
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|n| n.diagnostics()));
        let relay_ws_connected = self
            .relay_transport
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|r| r.is_ws_connected()))
            .unwrap_or(false);

        Ok(NetworkDiagnosticsDto {
            lan_listen_port: self.lan_listen_port(),
            p2p_enabled: settings.p2p_enabled,
            p2p_local_udp_addr: p2p_diag.as_ref().map(|d| d.local_udp_addr.to_string()),
            p2p_external_addr: p2p_diag
                .as_ref()
                .and_then(|d| d.external_addr.map(|a| a.to_string())),
            nat_kind: p2p_diag
                .as_ref()
                .map(|d| format_nat_kind(d.nat_kind))
                .unwrap_or_else(|| "unknown".to_string()),
            p2p_connected_peers: p2p_diag.as_ref().map_or(0, |d| d.connected_peers.len()),
            p2p_punch_attempts: p2p_diag.as_ref().map_or(0, |d| d.punch_attempts),
            p2p_punch_successes: p2p_diag.as_ref().map_or(0, |d| d.punch_successes),
            relay_configured: settings.relay_server_url.is_some(),
            relay_ws_connected,
            cache_usage,
        })
    }

    /// 主动触发一轮 STUN / 中转 UDP 地址反射探测，更新 NAT 分类与公网映射地址。
    pub async fn probe_nat_now(&self) -> Result<NetworkDiagnosticsDto, String> {
        let p2p = self
            .p2p_node
            .read()
            .ok()
            .and_then(|g| g.clone())
            .ok_or_else(|| "P2P UDP 节点尚未就绪".to_string())?;
        let settings = self.runtime.current_settings().map_err(|e| e.to_string())?;
        let stun_addrs =
            resolve_stun_targets(settings.relay_server_url.as_deref(), &settings.stun_servers)
                .await;
        if !stun_addrs.is_empty() {
            let _ = p2p.probe_nat(&stun_addrs, DEFAULT_STUN_PROBE_TIMEOUT).await;
        }
        emit_state_changed(&self.app, &self.runtime);
        self.get_network_diagnostics()
    }

    /// 主动向当前所有尚未局域网直连的同步组对端尝试一轮 QUIC P2P UDP 打洞。
    pub async fn trigger_p2p_punch_all(&self) -> Result<usize, String> {
        let p2p = self
            .p2p_node
            .read()
            .ok()
            .and_then(|g| g.clone())
            .ok_or_else(|| "P2P UDP 节点尚未就绪".to_string())?;
        let settings = self.runtime.current_settings().map_err(|e| e.to_string())?;
        if !settings.p2p_enabled {
            return Err("当前已在设置中关闭 P2P UDP 打洞功能".to_string());
        }
        let self_mid = self
            .runtime
            .engine()
            .self_membership_id()
            .map_err(|e| e.to_string())?;
        let state = self
            .runtime
            .engine()
            .active_group_state()
            .map_err(|e| e.to_string())?;
        let mut succeeded = 0usize;
        for peer in state.peer_members(&self_mid) {
            if p2p
                .initiate_hole_punch(peer.membership_id, DEFAULT_P2P_PUNCH_TIMEOUT)
                .await
                .is_ok()
            {
                succeeded += 1;
            }
        }
        emit_state_changed(&self.app, &self.runtime);
        Ok(succeeded)
    }

    /// 优雅停止全部后台监听、网络协程、P2P/LAN 节点与 mDNS 服务（带总超时上限，超时强制 `abort()` 绝不卡死 GUI 主线程）。
    pub async fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        self.relay_reload_notify.notify_waiters();
        self.cancel_relay_pairing_invite();
        reject_all_pending_pairing_confirms(&self.pending_pairing_confirms);

        let watcher = self.watcher.lock().ok().and_then(|mut g| g.take());
        let net_monitor = self.network_monitor.lock().ok().and_then(|mut g| g.take());
        let relay = self.relay_transport.write().ok().and_then(|mut g| g.take());
        let discovery = self.lan_discovery.lock().ok().and_then(|mut g| g.take());
        let p2p_node = self.p2p_node.write().ok().and_then(|mut g| g.take());
        let lan_node = self.lan_node.write().ok().and_then(|mut g| g.take());
        let tasks: Vec<JoinHandle<()>> = self
            .tasks
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default();

        if let Some(monitor) = net_monitor {
            monitor.shutdown();
        }
        if let Some(r) = relay {
            r.disconnect_ws();
        }
        if let Some(disc) = discovery {
            disc.shutdown();
        }

        let remaining_tasks = Arc::new(std::sync::Mutex::new(tasks));
        let tasks_for_wait = Arc::clone(&remaining_tasks);
        let graceful = tokio::time::timeout(BRIDGE_SHUTDOWN_TIMEOUT, async move {
            if let Some(w) = watcher {
                w.stop().await;
            }
            if let Some(p2p) = p2p_node {
                p2p.shutdown().await;
            }
            if let Some(node) = lan_node {
                node.shutdown().await;
            }
            let handles: Vec<JoinHandle<()>> = tasks_for_wait
                .lock()
                .map(|mut g| std::mem::take(&mut *g))
                .unwrap_or_default();
            for task in handles {
                let _ = task.await;
            }
        })
        .await;

        if graceful.is_err() {
            warn!(
                timeout_ms = BRIDGE_SHUTDOWN_TIMEOUT.as_millis() as u64,
                "桌面端桥接优雅关闭超时，正在强制中止未结束后台任务"
            );
            if let Ok(mut guard) = remaining_tasks.lock() {
                for task in guard.drain(..) {
                    task.abort();
                }
            }
        } else {
            info!("桌面端剪贴板与三层混合网络桥接服务已全部优雅停止");
        }
    }

    /// 从私有密钥文件加载本机设备身份密钥。
    fn load_device_keys(&self) -> Result<Arc<DeviceKeyMaterial>, String> {
        let key_path = self.runtime.data_dir().join("identity.key");
        DeviceKeyMaterial::load_or_create(&key_path)
            .map(Arc::new)
            .map_err(|e| format!("加载设备身份失败: {e}"))
    }

    /// 根据当前加密设置构造远程中转客户端（支持白名单免密、服务端公钥钉扎与首次 TOFU 自动落盘）。
    fn build_configured_relay_client(&self) -> Result<Arc<RelayClient>, String> {
        let settings = self
            .runtime
            .current_settings()
            .map_err(|_| "读取桌面设置失败".to_string())?;
        let keys = self.load_device_keys()?;
        build_relay_client_from_settings(&self.runtime, &self.app, keys, &settings)
    }
}

/// 构造注入 [`DesktopRuntime`] 的真实剪贴板与三层网络钩子。
#[allow(clippy::too_many_arguments)]
fn build_external_hooks(
    clipboard: Option<Arc<SystemClipboard>>,
    runtime: SharedDesktopRuntime,
    paused_flag: Arc<AtomicBool>,
    watcher_holder: Arc<std::sync::Mutex<Option<ClipboardWatcher>>>,
    lan_slot: Arc<RwLock<Option<Arc<LanNode>>>>,
    lan_authorized_mids: Arc<std::sync::Mutex<HashSet<MembershipId>>>,
    hybrid_slot: Arc<RwLock<Option<Arc<HybridTransport>>>>,
    p2p_slot: Arc<RwLock<Option<Arc<P2pNode>>>>,
    relay_slot: Arc<RwLock<Option<Arc<RelayTransport>>>>,
    relay_reload_notify: Arc<Notify>,
) -> ExternalHooks {
    let rt_for_writer = Arc::clone(&runtime);
    let clipboard_writer = clipboard.as_ref().map(|cb| {
        let cb = Arc::clone(cb);
        let engine = Arc::clone(rt_for_writer.engine());
        let writer: crate::runtime::ClipboardWriterHook =
            Arc::new(move |_req, payload| write_payload_to_clipboard(&cb, &engine, payload));
        writer
    });

    let clipboard_files_writer = clipboard.map(|cb| {
        let writer: crate::runtime::ClipboardFilesWriterHook =
            Arc::new(move |paths| cb.write_files(paths).map_err(|e| e.to_string()));
        writer
    });

    let watcher_for_pause = Arc::clone(&watcher_holder);
    let on_capture_paused_changed: crate::runtime::CaptureStateHook = Arc::new(move |paused| {
        paused_flag.store(paused, Ordering::Release);
        if let Ok(guard) = watcher_for_pause.lock() {
            if let Some(watcher) = guard.as_ref() {
                if paused {
                    watcher.pause();
                } else {
                    watcher.resume();
                }
            }
        }
    });

    let on_excluded_apps_changed: crate::runtime::ExcludedAppsHook = Arc::new(move |apps| {
        if let Ok(guard) = watcher_holder.lock() {
            if let Some(watcher) = guard.as_ref() {
                watcher.update_excluded_apps(apps);
            }
        }
    });

    let rt_for_status = Arc::clone(&runtime);
    let hybrid_for_status = Arc::clone(&hybrid_slot);
    let p2p_for_status = Arc::clone(&p2p_slot);
    let relay_for_status = Arc::clone(&relay_slot);
    let query_channel_status: crate::runtime::NetworkStatusHook = Arc::new(move || {
        let Ok(state) = rt_for_status.engine().active_group_state() else {
            return SyncChannelStatus::LocalOnly;
        };
        let Ok(self_mid) = rt_for_status.engine().self_membership_id() else {
            return SyncChannelStatus::LocalOnly;
        };
        let peer_ids: Vec<MembershipId> = state
            .peer_members(&self_mid)
            .into_iter()
            .map(|p| p.membership_id)
            .collect();
        let hybrid_routes = hybrid_for_status
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|h| h.all_route_states()))
            .unwrap_or_default();
        let p2p_connected = p2p_for_status
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|p| p.diagnostics().connected_peers))
            .unwrap_or_default();
        let relay_online = relay_for_status
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|r| r.is_ws_connected()))
            .unwrap_or(false);

        compute_channel_status(&peer_ids, &hybrid_routes, &p2p_connected, relay_online)
    });

    let rt_for_routes = Arc::clone(&runtime);
    let hybrid_for_routes = Arc::clone(&hybrid_slot);
    let p2p_for_routes = Arc::clone(&p2p_slot);
    let relay_for_routes = Arc::clone(&relay_slot);
    let query_member_routes: crate::runtime::MemberRoutesHook = Arc::new(move || {
        let mut map = BTreeMap::new();
        if let Ok(guard) = hybrid_for_routes.read() {
            if let Some(hybrid) = guard.as_ref() {
                for (mid, state) in hybrid.all_route_states() {
                    let label = match state.route {
                        DeliveryRoute::LanDirect => "lan",
                        DeliveryRoute::P2pDirect => "p2p",
                        DeliveryRoute::RelayServer => "relay",
                    };
                    map.insert(mid, label.to_string());
                }
            }
        }
        if let Ok(guard) = p2p_for_routes.read() {
            if let Some(p2p) = guard.as_ref() {
                for mid in p2p.diagnostics().connected_peers {
                    map.entry(mid).or_insert_with(|| "p2p".to_string());
                }
            }
        }
        let relay_online = relay_for_routes
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|r| r.is_ws_connected()))
            .unwrap_or(false);
        if relay_online {
            if let (Ok(state), Ok(self_mid)) = (
                rt_for_routes.engine().active_group_state(),
                rt_for_routes.engine().self_membership_id(),
            ) {
                for peer in state.peer_members(&self_mid) {
                    map.entry(peer.membership_id)
                        .or_insert_with(|| "relay".to_string());
                }
            }
        }
        map
    });

    let rt_for_bcast = Arc::clone(&runtime);
    let lan_for_bcast = Arc::clone(&lan_slot);
    let lan_mids_for_bcast = Arc::clone(&lan_authorized_mids);
    let p2p_for_bcast = Arc::clone(&p2p_slot);
    let relay_for_bcast = Arc::clone(&relay_slot);
    let hybrid_for_bcast = Arc::clone(&hybrid_slot);
    let reload_for_bcast = Arc::clone(&relay_reload_notify);
    let on_membership_broadcast: crate::runtime::MembershipBroadcastHook =
        Arc::new(move |group_id, targets, records| {
            let rt_inner = Arc::clone(&rt_for_bcast);
            let lan_inner = Arc::clone(&lan_for_bcast);
            let lan_mids_inner = Arc::clone(&lan_mids_for_bcast);
            let p2p_inner = Arc::clone(&p2p_for_bcast);
            let relay_inner = Arc::clone(&relay_for_bcast);
            let hybrid_inner = Arc::clone(&hybrid_for_bcast);
            let reload_inner = Arc::clone(&reload_for_bcast);

            tauri::async_runtime::spawn(async move {
                // 1. 先使用调用方在变更引擎状态前抓取的精确目标名单广播签名记录，确保被移出成员与旧组对端收到通知。
                if !targets.is_empty() && !records.is_empty() {
                    if let Some(hybrid) = hybrid_inner.read().ok().and_then(|g| g.clone()) {
                        let _ = tauri::async_runtime::spawn_blocking(move || {
                            let _ = hybrid.broadcast_membership(group_id, &targets, &records);
                        })
                        .await;
                    }
                }

                // 2. 广播完成后立刻收紧 LanNode / P2pNode 授权白名单，清除已移除成员或旧组全部成员。
                if let Some(lan) = lan_inner.read().ok().and_then(|g| g.clone()) {
                    let p2p = p2p_inner.read().ok().and_then(|g| g.clone());
                    sync_authorized_peers_to_nodes(
                        &rt_inner,
                        &lan,
                        &lan_mids_inner,
                        p2p.as_deref(),
                    );
                }

                // 3. 若本机所在同步组发生切换（如主动退组回到全新单机创世组），立即携带最新归属证明重绑或重建中转 WS。
                let group_changed = rt_inner
                    .engine()
                    .current_group_id()
                    .map(|cur| cur != group_id)
                    .unwrap_or(false);
                if group_changed {
                    info!("检测到本机已切换同步组，立即携带最新成员归属证明重绑中转 WS 路由");
                    rebind_or_reload_relay_membership(&rt_inner, &relay_inner, &reload_inner).await;
                }
            });
        });

    let reload_for_relay = Arc::clone(&relay_reload_notify);
    let on_relay_config_changed: crate::runtime::RelayConfigHook =
        Arc::new(move |_url, _has_pw| {
            info!("检测到远程中转服务器配置变更，通知后台网络服务热重载连接");
            reload_for_relay.notify_one();
        });

    let on_p2p_config_changed: crate::runtime::P2pConfigHook = Arc::new(move |_enabled, _stuns| {
        info!("检测到 P2P / STUN 配置变更，通知后台网络服务热重载");
        relay_reload_notify.notify_one();
    });

    ExternalHooks {
        clipboard_writer,
        clipboard_files_writer,
        on_capture_paused_changed: Some(on_capture_paused_changed),
        on_excluded_apps_changed: Some(on_excluded_apps_changed),
        query_channel_status: Some(query_channel_status),
        query_member_routes: Some(query_member_routes),
        on_membership_broadcast: Some(on_membership_broadcast),
        on_relay_config_changed: Some(on_relay_config_changed),
        on_p2p_config_changed: Some(on_p2p_config_changed),
    }
}

/// 根据活跃对端路由状态、P2P 连接数与中转 WS 在线状态计算同步通道展示徽章（全离线且无中转时返回 `LocalOnly`）。
fn compute_channel_status(
    peer_ids: &[MembershipId],
    hybrid_routes: &BTreeMap<MembershipId, zclip_net::TargetRouteState>,
    p2p_connected: &[MembershipId],
    relay_online: bool,
) -> SyncChannelStatus {
    if peer_ids.is_empty() {
        return SyncChannelStatus::LocalOnly;
    }
    if peer_ids.iter().any(|mid| {
        hybrid_routes
            .get(mid)
            .is_some_and(|s| s.route == DeliveryRoute::LanDirect)
    }) {
        return SyncChannelStatus::LanDirect;
    }
    if peer_ids.iter().any(|mid| {
        hybrid_routes
            .get(mid)
            .is_some_and(|s| s.route == DeliveryRoute::P2pDirect)
            || p2p_connected.contains(mid)
    }) {
        return SyncChannelStatus::P2pDirect;
    }
    if relay_online
        || peer_ids.iter().any(|mid| {
            hybrid_routes
                .get(mid)
                .is_some_and(|s| s.route == DeliveryRoute::RelayServer)
        })
    {
        return SyncChannelStatus::Relay;
    }
    SyncChannelStatus::LocalOnly
}

/// 将解密后的 [`ClipboardPayload`] 写入系统剪贴板（支持文本、链接与 PNG 图片；写图片前登记 RGBA 像素摘要双保险防回环）。
fn write_payload_to_clipboard(
    clipboard: &SystemClipboard,
    engine: &SyncEngine<SqliteStore, SystemClock>,
    payload: &ClipboardPayload,
) -> Result<(), String> {
    match payload.kind {
        ContentKind::Text | ContentKind::Link => {
            let text = payload
                .text
                .as_deref()
                .ok_or_else(|| "剪贴板文本载荷缺失".to_string())?;
            clipboard.write_text(text).map_err(|e| e.to_string())
        }
        ContentKind::ImagePng => {
            let png = payload
                .image_png
                .as_deref()
                .ok_or_else(|| "剪贴板图片载荷缺失".to_string())?;
            let rgba = decode_png_to_rgba(png).map_err(|e| e.to_string())?;
            let rgba_digest = Digest32(zclip_crypto::sha256(&rgba.bytes));
            let _ = engine.record_self_write_image(rgba.width, rgba.height, rgba_digest);
            clipboard.write_image_rgba(&rgba).map_err(|e| e.to_string())
        }
        ContentKind::File => Err("文件类型需先下载到本地后再写入文件剪贴板".to_string()),
    }
}

/// 在不阻塞 Tokio 异步工作线程的前提下执行系统剪贴板写入（多线程运行时自动通过 `block_in_place + spawn_blocking` 卸载）。
fn run_clipboard_write_off_async_worker(
    clipboard: Arc<SystemClipboard>,
    engine: Arc<SyncEngine<SqliteStore, SystemClock>>,
    payload: ClipboardPayload,
) -> Result<(), String> {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread {
            return tokio::task::block_in_place(|| {
                handle.block_on(async move {
                    tokio::task::spawn_blocking(move || {
                        write_payload_to_clipboard(&clipboard, &engine, &payload)
                    })
                    .await
                    .map_err(|e| format!("后台写入系统剪贴板任务异常: {e}"))?
                })
            });
        }
    }
    write_payload_to_clipboard(&clipboard, &engine, &payload)
}

/// 在后台初始化并维护局域网 TLS 1.3、mDNS、QUIC P2P UDP 打洞与远程中转热重载循环。
#[allow(clippy::too_many_arguments)]
async fn run_network_supervisor(
    bridge: Arc<DesktopBridge>,
    runtime: SharedDesktopRuntime,
    app: AppHandle,
    clipboard: Option<Arc<SystemClipboard>>,
    lan_node_slot: Arc<RwLock<Option<Arc<LanNode>>>>,
    lan_authorized_mids: Arc<std::sync::Mutex<HashSet<MembershipId>>>,
    p2p_node_slot: Arc<RwLock<Option<Arc<P2pNode>>>>,
    hybrid_slot: Arc<RwLock<Option<Arc<HybridTransport>>>>,
    relay_slot: Arc<RwLock<Option<Arc<RelayTransport>>>>,
    pending_file_stages: Arc<std::sync::Mutex<PendingFileStageQueue>>,
    inflight_downloads: Arc<std::sync::Mutex<HashSet<EventId>>>,
    relay_reload_notify: Arc<Notify>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let key_path = runtime.data_dir().join("identity.key");
    let keys = match DeviceKeyMaterial::load_or_create(&key_path) {
        Ok(k) => Arc::new(k),
        Err(err) => {
            warn!(error = %err, "网络桥接加载设备身份失败，保持单机运行");
            return;
        }
    };

    let Ok(self_mid) = runtime.engine().self_membership_id() else {
        return;
    };

    let handle = tokio::runtime::Handle::current();

    // 1. 绑定局域网 TLS 1.3 监听节点（挂载流式加密文件分块拉取、Written 回执、on_cancel 与自重置重连回调）。
    let lan_handlers = build_inbound_handlers(
        Arc::clone(&runtime),
        app.clone(),
        clipboard.clone(),
        Arc::clone(&lan_node_slot),
        Arc::clone(&lan_authorized_mids),
        Arc::clone(&p2p_node_slot),
        Arc::clone(&relay_slot),
        Arc::clone(&inflight_downloads),
        Arc::clone(&relay_reload_notify),
        true,
    );
    let lan_bind_res = tokio::select! {
        biased;
        changed = shutdown_rx.changed() => {
            if changed.is_err() || *shutdown_rx.borrow() {
                return;
            }
            return;
        }
        res = LanNode::bind(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            Arc::clone(&keys),
            self_mid,
            lan_handlers,
        ) => res,
    };
    let lan_node = match lan_bind_res {
        Ok(node) => Arc::new(node),
        Err(err) => {
            warn!(error = %err, "绑定局域网 TLS 监听节点失败，已降级");
            return;
        }
    };
    let listen_port = lan_node.local_addr().port();
    info!(port = listen_port, "局域网 TLS 1.3 同步监听已启动");

    if let Ok(mut guard) = lan_node_slot.write() {
        *guard = Some(Arc::clone(&lan_node));
    }

    // 2. 绑定单端口复用纯 Rust QUIC P2P UDP 打洞节点（同样挂载完整入站处理器）。
    let p2p_handlers: P2pHandlers = build_inbound_handlers(
        Arc::clone(&runtime),
        app.clone(),
        clipboard.clone(),
        Arc::clone(&lan_node_slot),
        Arc::clone(&lan_authorized_mids),
        Arc::clone(&p2p_node_slot),
        Arc::clone(&relay_slot),
        Arc::clone(&inflight_downloads),
        Arc::clone(&relay_reload_notify),
        true,
    )
    .into();
    let p2p_bind_res = tokio::select! {
        biased;
        changed = shutdown_rx.changed() => {
            if changed.is_err() || *shutdown_rx.borrow() {
                return;
            }
            return;
        }
        res = P2pNode::bind(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            Arc::clone(&keys),
            self_mid,
            p2p_handlers,
        ) => res,
    };
    let p2p_node = match p2p_bind_res {
        Ok(node) => {
            let arc = Arc::new(node);
            info!(udp_addr = %arc.local_addr(), "QUIC P2P 单端口复用 UDP 节点已启动");
            Some(arc)
        }
        Err(err) => {
            warn!(error = %err, "绑定 QUIC P2P UDP 节点失败，将使用局域网与中转回退");
            None
        }
    };

    if let Ok(mut guard) = p2p_node_slot.write() {
        *guard = p2p_node.clone();
    }

    sync_authorized_peers_to_nodes(
        &runtime,
        &lan_node,
        &lan_authorized_mids,
        p2p_node.as_deref(),
    );

    // 3. 启动 mDNS 广播与发现（仅暴露 device_id 短指纹，不授予信任）。
    let discovery = match LanDiscovery::new() {
        Ok(disc) => {
            let dev_id = DeviceId(keys.device_id());
            if let Err(err) = disc.advertise(&dev_id, listen_port) {
                warn!(error = %err, "注册局域网 mDNS 广播失败");
            }
            if let Err(err) = disc.start_browsing() {
                warn!(error = %err, "启动局域网 mDNS 发现失败");
            }
            Some(disc)
        }
        Err(err) => {
            warn!(error = %err, "初始化局域网 mDNS 发现服务失败");
            None
        }
    };
    if let Ok(mut guard) = bridge.lan_discovery.lock() {
        *guard = discovery;
    }

    let lan_transport: Arc<dyn Transport> =
        Arc::new(LanTransport::new(Arc::clone(&lan_node), handle.clone()));
    let p2p_transport_base: Option<Arc<dyn Transport>> = p2p_node.as_ref().map(|node| {
        Arc::new(P2pTransport::new(Arc::clone(node), handle.clone())) as Arc<dyn Transport>
    });

    // 4. 初次按设置建立远程中转、绑定 P2P 信令并装配三层 HybridTransport（可被退出信号即时取消）。
    tokio::select! {
        biased;
        changed = shutdown_rx.changed() => {
            if changed.is_err() || *shutdown_rx.borrow() {
                return;
            }
        }
        _ = reload_relay_p2p_and_hybrid(
            &runtime,
            Arc::clone(&keys),
            &app,
            clipboard.clone(),
            Arc::clone(&lan_transport),
            p2p_transport_base.clone(),
            &lan_node_slot,
            &lan_authorized_mids,
            &p2p_node_slot,
            &relay_slot,
            &hybrid_slot,
            &pending_file_stages,
            &inflight_downloads,
            &relay_reload_notify,
            handle.clone(),
        ) => {}
    }

    // 启动时静默执行一次历史保留策略与孤立密文分块清理。
    let _ = runtime.prune_history_and_gc();

    // 启动跨平台轻量网络拓扑与系统休眠唤醒监控器（退出时统一 shutdown()，绝不泄漏）。
    let net_monitor = NetworkMonitor::start(NetworkMonitorConfig::default());
    let mut net_change_rx = net_monitor.subscribe();
    if let Ok(mut guard) = bridge.network_monitor.lock() {
        *guard = Some(net_monitor);
    }

    // 5. 低频后台同步、网络切换/唤醒秒级恢复、待补传文件重试、NAT 映射保活、P2P 探测与热重载循环。
    let mut ticker = tokio::time::interval(Duration::from_secs(NET_SYNC_TICK_SECS));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut tick_count: u64 = 0;

    loop {
        tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            net_evt = net_change_rx.recv() => {
                let change_event = match net_evt {
                    Ok(ev) => Some(ev),
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => Some(NetworkChangeEvent {
                        kind: NetworkChangeKind::InterfacesChanged,
                        detected_at_ms: current_unix_ms(),
                        local_addrs: Vec::new(),
                    }),
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => None,
                };
                if let Some(event) = change_event {
                    handle_network_topology_changed(
                        &bridge,
                        &runtime,
                        &app,
                        &lan_node_slot,
                        &p2p_node_slot,
                        &relay_slot,
                        &hybrid_slot,
                        &inflight_downloads,
                        &event,
                    )
                    .await;
                }
            }
            _ = relay_reload_notify.notified() => {
                sync_authorized_peers_to_nodes(
                    &runtime,
                    &lan_node,
                    &lan_authorized_mids,
                    p2p_node.as_deref(),
                );
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = reload_relay_p2p_and_hybrid(
                        &runtime,
                        Arc::clone(&keys),
                        &app,
                        clipboard.clone(),
                        Arc::clone(&lan_transport),
                        p2p_transport_base.clone(),
                        &lan_node_slot,
                        &lan_authorized_mids,
                        &p2p_node_slot,
                        &relay_slot,
                        &hybrid_slot,
                        &pending_file_stages,
                        &inflight_downloads,
                        &relay_reload_notify,
                        handle.clone(),
                    ) => {}
                }
                emit_state_changed(&app, &runtime);
            }
            _ = ticker.tick() => {
                tick_count = tick_count.saturating_add(1);
                sync_authorized_peers_to_nodes(
                    &runtime,
                    &lan_node,
                    &lan_authorized_mids,
                    p2p_node.as_deref(),
                );
                if let Ok(guard) = bridge.lan_discovery.lock() {
                    if let Some(disc) = guard.as_ref() {
                        refresh_peer_addresses_from_mdns(&runtime, &lan_node, disc);
                    }
                }
                let relay_online = relay_slot
                    .read()
                    .ok()
                    .and_then(|g| g.as_ref().map(|r| r.is_ws_connected()))
                    .unwrap_or(false);
                if !runtime.is_paused().unwrap_or(false) {
                    if relay_online {
                        tokio::select! {
                            biased;
                            changed = shutdown_rx.changed() => {
                                if changed.is_err() || *shutdown_rx.borrow() {
                                    break;
                                }
                            }
                            _ = retry_due_pending_file_stages(
                                Arc::clone(&runtime),
                                Arc::clone(&relay_slot),
                                Arc::clone(&pending_file_stages),
                            ) => {}
                        }
                    }
                    tokio::select! {
                        biased;
                        changed = shutdown_rx.changed() => {
                            if changed.is_err() || *shutdown_rx.borrow() {
                                break;
                            }
                        }
                        _ = trigger_flush_blocking(Arc::clone(&runtime), Arc::clone(&hybrid_slot)) => {}
                    }
                }
                // 周期性尝试对中转中的非局域网成员发起后台 P2P 打洞升级。
                if tick_count % P2P_RETRY_TICK_INTERVAL == 0 {
                    if let Some(p2p) = p2p_node.as_ref() {
                        let p2p_enabled = runtime
                            .current_settings()
                            .map(|s| s.p2p_enabled)
                            .unwrap_or(true);
                        if p2p_enabled && relay_online {
                            maybe_punch_relay_peers(&runtime, &hybrid_slot, p2p);
                        }
                    }
                }
                // 每 120 秒按需刷新公网 NAT 映射，保持 UDP 映射新鲜。
                if tick_count % NAT_REFRESH_TICK_INTERVAL == 0 {
                    if let Some(p2p) = p2p_node.as_ref() {
                        if let Ok(settings) = runtime.current_settings() {
                            if settings.p2p_enabled {
                                let p2p_refresh = Arc::clone(p2p);
                                let relay_url = settings.relay_server_url;
                                let stun_list = settings.stun_servers;
                                tauri::async_runtime::spawn(async move {
                                    let addrs =
                                        resolve_stun_targets(relay_url.as_deref(), &stun_list).await;
                                    if !addrs.is_empty() {
                                        let _ = p2p_refresh
                                            .refresh_nat_if_stale(&addrs, Duration::from_secs(120))
                                            .await;
                                    }
                                });
                            }
                        }
                    }
                }
                // 周期性执行自动历史裁剪、配额淘汰与孤立密文分块 GC。
                if tick_count % AUTO_PRUNE_TICK_INTERVAL == 0 {
                    let _ = runtime.prune_history_and_gc();
                }
            }
        }
    }
}

/// 响应网卡切换或系统休眠唤醒事件：触发全通道快路径恢复、刷新 mDNS、强制重探 STUN、冲刷出站并拉取离线补收。
#[allow(clippy::too_many_arguments)]
async fn handle_network_topology_changed(
    bridge: &Arc<DesktopBridge>,
    runtime: &SharedDesktopRuntime,
    app: &AppHandle,
    lan_slot: &Arc<RwLock<Option<Arc<LanNode>>>>,
    p2p_slot: &Arc<RwLock<Option<Arc<P2pNode>>>>,
    relay_slot: &Arc<RwLock<Option<Arc<RelayTransport>>>>,
    hybrid_slot: &Arc<RwLock<Option<Arc<HybridTransport>>>>,
    inflight_downloads: &Arc<std::sync::Mutex<HashSet<EventId>>>,
    event: &NetworkChangeEvent,
) {
    let hybrid = hybrid_slot.read().ok().and_then(|g| g.clone());
    let p2p = p2p_slot.read().ok().and_then(|g| g.clone());
    let relay = relay_slot.read().ok().and_then(|g| g.clone());

    // 1. 立即执行轻量非阻塞通道恢复（重置探测退避、刷新 mDNS 广播、失效 NAT 缓存、唤醒中转重连）。
    {
        let disc_guard = bridge.lan_discovery.lock().ok();
        let disc_ref = disc_guard.as_ref().and_then(|g| g.as_ref());
        if let Some(ref h) = hybrid {
            h.on_network_changed(event, disc_ref, p2p.as_deref(), relay.as_deref());
        } else if let Some(disc) = disc_ref {
            let _ = disc.refresh_local_broadcast();
        }
    }

    // 2. 若启用了 P2P，异步强制重探 STUN 刷新新网卡公网映射并在完成后通知前端刷新诊断。
    if let Some(p2p_node) = p2p {
        if let Ok(settings) = runtime.current_settings() {
            if settings.p2p_enabled {
                let app_probe = app.clone();
                let rt_probe = Arc::clone(runtime);
                let relay_url = settings.relay_server_url;
                let stun_list = settings.stun_servers;
                tauri::async_runtime::spawn(async move {
                    let addrs = resolve_stun_targets(relay_url.as_deref(), &stun_list).await;
                    if !addrs.is_empty() {
                        let _ = p2p_node.force_refresh_nat(&addrs).await;
                        emit_state_changed(&app_probe, &rt_probe);
                    }
                });
            }
        }
    }

    // 3. 若当前未暂停同步，立即冲刷待发队列并拉取远程离线补收。
    if !runtime.is_paused().unwrap_or(false) {
        trigger_flush_blocking(Arc::clone(runtime), Arc::clone(hybrid_slot)).await;
        if let Some(r) = relay {
            if let Ok(self_mid) = runtime.engine().self_membership_id() {
                let _ = fetch_all_backfill(
                    app.clone(),
                    Arc::clone(runtime),
                    Arc::clone(lan_slot),
                    Arc::clone(p2p_slot),
                    Arc::clone(relay_slot),
                    Arc::clone(inflight_downloads),
                    r.client(),
                    self_mid,
                )
                .await;
            }
        }
    }

    emit_state_changed(app, runtime);
}

/// 若系统剪贴板当前仍停留在刚被销毁的阅后即焚 OTP 内容，则登记空串自写守卫后覆写清空（绝不输出任何明文日志）。
fn clear_clipboard_if_matching_ephemeral(
    clipboard: &SystemClipboard,
    runtime: &SharedDesktopRuntime,
    expired_trimmed_hashes: &[Digest32],
) {
    let Ok(snapshot) = clipboard.read_snapshot() else {
        return;
    };
    let Some(text) = snapshot.text.as_deref() else {
        return;
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return;
    }
    let current_hash = Digest32(zclip_crypto::sha256(trimmed.as_bytes()));
    if expired_trimmed_hashes.contains(&current_hash) {
        runtime.record_empty_clipboard_self_write();
        if let Err(err) = clipboard.write_text("") {
            debug!(error = %err, "清空已过期阅后即焚系统剪贴板内容失败");
        }
    }
}

/// 断开旧远程中转连接，按最新设置重连、刷新 P2P 信令与 STUN 探测，并装配三层 [`HybridTransport`]。
#[allow(clippy::too_many_arguments)]
async fn reload_relay_p2p_and_hybrid(
    runtime: &SharedDesktopRuntime,
    keys: Arc<DeviceKeyMaterial>,
    app: &AppHandle,
    clipboard: Option<Arc<SystemClipboard>>,
    lan_transport: Arc<dyn Transport>,
    p2p_transport_base: Option<Arc<dyn Transport>>,
    lan_slot: &Arc<RwLock<Option<Arc<LanNode>>>>,
    lan_authorized_mids: &Arc<std::sync::Mutex<HashSet<MembershipId>>>,
    p2p_slot: &Arc<RwLock<Option<Arc<P2pNode>>>>,
    relay_slot: &Arc<RwLock<Option<Arc<RelayTransport>>>>,
    hybrid_slot: &Arc<RwLock<Option<Arc<HybridTransport>>>>,
    pending_file_stages: &Arc<std::sync::Mutex<PendingFileStageQueue>>,
    inflight_downloads: &Arc<std::sync::Mutex<HashSet<EventId>>>,
    relay_reload_notify: &Arc<Notify>,
    handle: tokio::runtime::Handle,
) {
    if let Some(old_relay) = relay_slot.write().ok().and_then(|mut g| g.take()) {
        old_relay.disconnect_ws();
    }

    let (Ok(group_id), Ok(self_mid)) = (
        runtime.engine().current_group_id(),
        runtime.engine().self_membership_id(),
    ) else {
        return;
    };

    let settings = runtime.current_settings().unwrap_or_default();
    let p2p_node = p2p_slot.read().ok().and_then(|g| g.clone());

    let new_relay = maybe_connect_relay(
        runtime,
        keys,
        group_id,
        self_mid,
        app.clone(),
        clipboard,
        Arc::clone(lan_slot),
        Arc::clone(lan_authorized_mids),
        Arc::clone(p2p_slot),
        Arc::clone(relay_slot),
        Arc::clone(hybrid_slot),
        Arc::clone(pending_file_stages),
        Arc::clone(inflight_downloads),
        Arc::clone(relay_reload_notify),
        handle.clone(),
    )
    .await;

    // 绑定 P2P 节点的 WS 信令发送回调并按配置执行一次非阻塞 NAT 探测；禁用 P2P 时清空授权表立刻关闭全部现有 QUIC 连接。
    if let Some(p2p) = p2p_node {
        if settings.p2p_enabled {
            if let Some(lan) = lan_slot.read().ok().and_then(|g| g.clone()) {
                sync_authorized_peers_to_nodes(runtime, &lan, lan_authorized_mids, Some(&p2p));
            }
            let sender = new_relay.as_ref().map(|relay| {
                let relay_clone = Arc::clone(relay);
                Arc::new(move |target_mid, from_mid, signal| {
                    relay_clone.send_p2p_signal(target_mid, from_mid, signal)
                }) as zclip_net::P2pSignalSender
            });
            p2p.set_signal_sender(sender);

            let relay_url = settings.relay_server_url.clone();
            let stun_list = settings.stun_servers.clone();
            let p2p_probe = Arc::clone(&p2p);
            tauri::async_runtime::spawn(async move {
                let addrs = resolve_stun_targets(relay_url.as_deref(), &stun_list).await;
                if !addrs.is_empty() {
                    let res = p2p_probe
                        .probe_nat(&addrs, DEFAULT_STUN_PROBE_TIMEOUT)
                        .await;
                    debug!(
                        nat_kind = ?res.nat_kind,
                        external = ?res.external_addr,
                        "完成后台 NAT 类型与公网映射探测"
                    );
                }
            });
        } else {
            p2p.set_signal_sender(None);
            p2p.set_authorized_peers(Vec::new());
            info!("已按设置关闭 P2P 打洞，并断开全部现有 QUIC 直连");
        }
    }

    let p2p_dyn = if settings.p2p_enabled {
        p2p_transport_base
    } else {
        None
    };
    let relay_dyn: Option<Arc<dyn Transport>> = new_relay
        .as_ref()
        .map(|r| Arc::clone(r) as Arc<dyn Transport>);
    let hybrid = Arc::new(HybridTransport::new(
        Some(lan_transport),
        p2p_dyn,
        relay_dyn,
    ));
    if let Ok(mut guard) = hybrid_slot.write() {
        *guard = Some(hybrid);
    }
}

/// 构造局域网与 P2P 共用的入站业务、取消通知、成员合并与流式文件分块回调处理器。
#[allow(clippy::too_many_arguments)]
fn build_inbound_handlers(
    runtime: SharedDesktopRuntime,
    app: AppHandle,
    clipboard: Option<Arc<SystemClipboard>>,
    lan_slot: Arc<RwLock<Option<Arc<LanNode>>>>,
    lan_authorized_mids: Arc<std::sync::Mutex<HashSet<MembershipId>>>,
    p2p_slot: Arc<RwLock<Option<Arc<P2pNode>>>>,
    relay_slot: Arc<RwLock<Option<Arc<RelayTransport>>>>,
    inflight_downloads: Arc<std::sync::Mutex<HashSet<EventId>>>,
    relay_reload_notify: Arc<Notify>,
    is_direct_channel: bool,
) -> LanHandlers {
    let rt_env = Arc::clone(&runtime);
    let app_env = app.clone();
    let cb_env = clipboard;
    let lan_for_env = Arc::clone(&lan_slot);
    let p2p_for_env = Arc::clone(&p2p_slot);
    let relay_for_env = Arc::clone(&relay_slot);
    let inflight_for_env = Arc::clone(&inflight_downloads);
    let on_envelope = Arc::new(
        move |env: &zclip_protocol::delivery::EncryptedEnvelope, is_backfill: bool| {
            let decision = rt_env
                .receive_external_envelope(env, is_backfill)
                .map_err(|e| PeerDispatchError::SecurityBlocked(e.to_string()))?;
            let mut receipt = decision.receipt;
            if decision.should_auto_write {
                if let (Some(cb), Some(payload)) = (cb_env.clone(), decision.auto_write_payload) {
                    match run_clipboard_write_off_async_worker(
                        cb,
                        Arc::clone(rt_env.engine()),
                        payload,
                    ) {
                        Ok(()) => {
                            if let Ok(written_receipt) =
                                rt_env.engine().sign_written_receipt(&decision.event_id)
                            {
                                receipt = written_receipt;
                            }
                        }
                        Err(err) => {
                            warn!(
                                event_id = %decision.event_id,
                                error = %err,
                                "直连入站自动写入剪贴板失败，回退 Saved 回执"
                            );
                        }
                    }
                }
            }
            if !decision.is_duplicate {
                handle_inbound_file_and_notify(
                    app_env.clone(),
                    Arc::clone(&rt_env),
                    Arc::clone(&lan_for_env),
                    Arc::clone(&p2p_for_env),
                    Arc::clone(&relay_for_env),
                    Arc::clone(&inflight_for_env),
                    decision.event_id,
                    is_direct_channel,
                );
            }
            emit_state_changed(&app_env, &rt_env);
            Ok(receipt)
        },
    );

    let rt_mem = Arc::clone(&runtime);
    let app_mem = app.clone();
    let lan_for_mem = Arc::clone(&lan_slot);
    let lan_mids_for_mem = Arc::clone(&lan_authorized_mids);
    let p2p_for_mem = Arc::clone(&p2p_slot);
    let relay_for_mem = Arc::clone(&relay_slot);
    let reload_for_mem = Arc::clone(&relay_reload_notify);
    let on_membership = Arc::new(
        move |_gid, records: &[zclip_protocol::membership::MembershipRecord]| match rt_mem
            .engine()
            .merge_membership_records(records)
        {
            Ok(outcome) => {
                if let Some(lan) = lan_for_mem.read().ok().and_then(|g| g.clone()) {
                    let p2p = p2p_for_mem.read().ok().and_then(|g| g.clone());
                    sync_authorized_peers_to_nodes(
                        &rt_mem,
                        &lan,
                        &lan_mids_for_mem,
                        p2p.as_deref(),
                    );
                }
                if outcome.self_reset_to_standalone {
                    info!("直连入站成员变更触发本机退回单机组，立即重绑或重建中转 WS 与授权表");
                    let rt_rb = Arc::clone(&rt_mem);
                    let relay_rb = Arc::clone(&relay_for_mem);
                    let reload_rb = Arc::clone(&reload_for_mem);
                    tauri::async_runtime::spawn(async move {
                        rebind_or_reload_relay_membership(&rt_rb, &relay_rb, &reload_rb).await;
                    });
                }
                emit_state_changed(&app_mem, &rt_mem);
                true
            }
            Err(err) => {
                warn!(error = %err, "合并直连通道成员记录失败");
                false
            }
        },
    );

    let rt_cancel = Arc::clone(&runtime);
    let app_cancel = app;
    let on_cancel =
        Arc::new(move |cancel: &zclip_protocol::delivery::SignedCancel| {
            match rt_cancel.engine().apply_inbound_cancel(cancel) {
                Ok(applied) => {
                    if applied {
                        emit_state_changed(&app_cancel, &rt_cancel);
                    }
                    applied
                }
                Err(err) => {
                    warn!(error = %err, "直连入站取消指令安全校验未通过，已阻断");
                    false
                }
            }
        });

    let file_chunk_handler = file_chunk_handler_from_vault(Arc::clone(runtime.file_vault()));

    LanHandlers {
        on_envelope,
        on_membership: Some(on_membership),
        on_cancel: Some(on_cancel),
        on_file_chunk_request: Some(file_chunk_handler),
    }
}

/// 根据设置按需连接自建远程中转服务端：先写入 `relay_slot` 消除竞态，注册断线重连回调，并分页拉全离线补收事件。
#[allow(clippy::too_many_arguments)]
async fn maybe_connect_relay(
    runtime: &SharedDesktopRuntime,
    keys: Arc<DeviceKeyMaterial>,
    group_id: zclip_protocol::types::GroupId,
    self_mid: MembershipId,
    app: AppHandle,
    clipboard: Option<Arc<SystemClipboard>>,
    lan_slot: Arc<RwLock<Option<Arc<LanNode>>>>,
    lan_authorized_mids: Arc<std::sync::Mutex<HashSet<MembershipId>>>,
    p2p_slot: Arc<RwLock<Option<Arc<P2pNode>>>>,
    relay_slot: Arc<RwLock<Option<Arc<RelayTransport>>>>,
    hybrid_slot: Arc<RwLock<Option<Arc<HybridTransport>>>>,
    pending_file_stages: Arc<std::sync::Mutex<PendingFileStageQueue>>,
    inflight_downloads: Arc<std::sync::Mutex<HashSet<EventId>>>,
    relay_reload_notify: Arc<Notify>,
    handle: tokio::runtime::Handle,
) -> Option<Arc<RelayTransport>> {
    let settings = runtime.current_settings().ok()?;
    let base_url = settings.relay_server_url.as_deref()?.trim().to_string();
    if base_url.is_empty() {
        return None;
    }

    let client = match build_relay_client_from_settings(runtime, &app, keys, &settings) {
        Ok(c) => c,
        Err(err) => {
            warn!(error = %err, "初始化远程中转客户端失败");
            return None;
        }
    };

    let membership_proof = runtime.engine().self_membership_record().ok();
    let transport = Arc::new(
        RelayTransport::new(Arc::clone(&client), handle)
            .with_membership_proof(membership_proof.clone()),
    );

    // 注册 WS 断线自动重连成功回调：重连后清理已消费注册码、分页拉全离线补收、补传待上传中转文件并刷新出站队列。
    {
        let app_rc = app.clone();
        let rt_rc = Arc::clone(runtime);
        let lan_rc = Arc::clone(&lan_slot);
        let p2p_rc = Arc::clone(&p2p_slot);
        let relay_rc = Arc::clone(&relay_slot);
        let hybrid_rc = Arc::clone(&hybrid_slot);
        let stages_rc = Arc::clone(&pending_file_stages);
        let inflight_rc = Arc::clone(&inflight_downloads);
        let client_rc = Arc::clone(&client);
        let base_url_rc = base_url.clone();
        transport.set_on_reconnected(Some(Arc::new(move || {
            let app_t = app_rc.clone();
            let rt_t = Arc::clone(&rt_rc);
            let lan_t = Arc::clone(&lan_rc);
            let p2p_t = Arc::clone(&p2p_rc);
            let relay_t = Arc::clone(&relay_rc);
            let hybrid_t = Arc::clone(&hybrid_rc);
            let stages_t = Arc::clone(&stages_rc);
            let inflight_t = Arc::clone(&inflight_rc);
            let client_t = Arc::clone(&client_rc);
            let base_url_t = base_url_rc.clone();
            tauri::async_runtime::spawn(async move {
                info!("远程中转 WS 自动重连成功，立即触发离线分页补收与待发队列刷新");
                if let Ok(session) = client_t.ensure_session().await {
                    clear_consumed_enrollment_token_if_needed(&rt_t, &app_t, &base_url_t, &session);
                }
                if let Ok(cur_mid) = rt_t.engine().self_membership_id() {
                    let _ = fetch_all_backfill(
                        app_t.clone(),
                        Arc::clone(&rt_t),
                        lan_t,
                        p2p_t,
                        Arc::clone(&relay_t),
                        inflight_t,
                        &client_t,
                        cur_mid,
                    )
                    .await;
                }
                if !rt_t.is_paused().unwrap_or(false) {
                    retry_due_pending_file_stages(Arc::clone(&rt_t), relay_t, stages_t).await;
                    trigger_flush_blocking(Arc::clone(&rt_t), hybrid_t).await;
                }
                emit_state_changed(&app_t, &rt_t);
            });
        })));
    }

    // 先写入 relay_slot，再执行 connect_ws 与离线补收，消除补收/入站触发文件下载时 relay_slot 为空的竞态。
    if let Ok(mut guard) = relay_slot.write() {
        *guard = Some(Arc::clone(&transport));
    }

    let rt_env = Arc::clone(runtime);
    let app_env = app.clone();
    let cb_env = clipboard;
    let lan_for_env = Arc::clone(&lan_slot);
    let p2p_for_env = Arc::clone(&p2p_slot);
    let relay_for_env = Arc::clone(&relay_slot);
    let inflight_for_env = Arc::clone(&inflight_downloads);

    let rt_sig = Arc::clone(runtime);
    let p2p_for_sig = Arc::clone(&p2p_slot);
    let on_p2p_signal: zclip_net::P2pSignalHandler = Arc::new(move |from_mid, signal| {
        if !rt_sig
            .current_settings()
            .map(|s| s.p2p_enabled)
            .unwrap_or(true)
        {
            debug!(from = %from_mid, "P2P 功能已关闭，忽略入站打洞信令");
            return;
        }
        if let Some(p2p) = p2p_for_sig.read().ok().and_then(|g| g.clone()) {
            tauri::async_runtime::spawn(async move {
                if let Err(err) = p2p.handle_incoming_signal(from_mid, signal).await {
                    debug!(from = %from_mid, error = %err, "处理入站 P2P 打洞信令未通过");
                }
            });
        }
    });

    let rt_cancel = Arc::clone(runtime);
    let app_cancel = app.clone();
    let on_cancel =
        Arc::new(move |cancel: &zclip_protocol::delivery::SignedCancel| {
            match rt_cancel.engine().apply_inbound_cancel(cancel) {
                Ok(applied) => {
                    if applied {
                        emit_state_changed(&app_cancel, &rt_cancel);
                    }
                    applied
                }
                Err(err) => {
                    warn!(error = %err, "中转入站取消指令安全校验未通过，已阻断");
                    false
                }
            }
        });

    let handlers = RelayInboundHandlers {
        on_envelope: Arc::new(move |env, is_backfill| {
            let decision = rt_env
                .receive_external_envelope(env, is_backfill)
                .map_err(|e| PeerDispatchError::SecurityBlocked(e.to_string()))?;
            let mut receipt = decision.receipt;
            if decision.should_auto_write {
                if let (Some(cb), Some(payload)) = (cb_env.clone(), decision.auto_write_payload) {
                    match run_clipboard_write_off_async_worker(
                        cb,
                        Arc::clone(rt_env.engine()),
                        payload,
                    ) {
                        Ok(()) => {
                            if let Ok(written_receipt) =
                                rt_env.engine().sign_written_receipt(&decision.event_id)
                            {
                                receipt = written_receipt;
                            }
                        }
                        Err(err) => {
                            warn!(
                                event_id = %decision.event_id,
                                error = %err,
                                "中转入站自动写入剪贴板失败，回退 Saved 回执"
                            );
                        }
                    }
                }
            }
            if !decision.is_duplicate {
                handle_inbound_file_and_notify(
                    app_env.clone(),
                    Arc::clone(&rt_env),
                    Arc::clone(&lan_for_env),
                    Arc::clone(&p2p_for_env),
                    Arc::clone(&relay_for_env),
                    Arc::clone(&inflight_for_env),
                    decision.event_id,
                    false,
                );
            }
            emit_state_changed(&app_env, &rt_env);
            Ok(receipt)
        }),
        on_membership: Some({
            let rt_m = Arc::clone(runtime);
            let app_m = app.clone();
            let lan_m = Arc::clone(&lan_slot);
            let lan_mids_m = Arc::clone(&lan_authorized_mids);
            let p2p_m = Arc::clone(&p2p_slot);
            let relay_m = Arc::clone(&relay_slot);
            let reload_m = Arc::clone(&relay_reload_notify);
            Arc::new(
                move |_gid, recs| match rt_m.engine().merge_membership_records(recs) {
                    Ok(outcome) => {
                        if let Some(lan) = lan_m.read().ok().and_then(|g| g.clone()) {
                            let p2p = p2p_m.read().ok().and_then(|g| g.clone());
                            sync_authorized_peers_to_nodes(
                                &rt_m,
                                &lan,
                                &lan_mids_m,
                                p2p.as_deref(),
                            );
                        }
                        if outcome.self_reset_to_standalone {
                            info!("中转入站成员变更触发本机退回单机组，立即重绑或重建中转 WS 与授权表");
                            let rt_rb = Arc::clone(&rt_m);
                            let relay_rb = Arc::clone(&relay_m);
                            let reload_rb = Arc::clone(&reload_m);
                            tauri::async_runtime::spawn(async move {
                                rebind_or_reload_relay_membership(&rt_rb, &relay_rb, &reload_rb)
                                    .await;
                            });
                        }
                        emit_state_changed(&app_m, &rt_m);
                        true
                    }
                    Err(err) => {
                        warn!(error = %err, "合并中转通道成员记录失败");
                        false
                    }
                },
            )
        }),
        on_cancel: Some(on_cancel),
        on_p2p_signal: Some(on_p2p_signal),
    };

    if let Err(err) = transport
        .connect_ws_with_proof(group_id, self_mid, membership_proof, handlers)
        .await
    {
        warn!(error = %err, "连接远程中转 WebSocket 失败，将在投递时按需重试");
    } else {
        info!("已连接远程密文中转 WebSocket 通道（含 P2P 信令转发与成员归属证明）");
        if let Ok(session) = client.ensure_session().await {
            clear_consumed_enrollment_token_if_needed(runtime, &app, &base_url, &session);
        }
        let _ = fetch_all_backfill(
            app.clone(),
            Arc::clone(runtime),
            lan_slot,
            p2p_slot,
            relay_slot,
            inflight_downloads,
            &client,
            self_mid,
        )
        .await;
    }

    Some(transport)
}

/// 循环分页拉全远程离线补收事件（最多 20 页防死循环），并对新落盘的文件事件触发按阈值自动下载与脱敏通知。
#[allow(clippy::too_many_arguments)]
async fn fetch_all_backfill(
    app: AppHandle,
    runtime: SharedDesktopRuntime,
    lan_slot: Arc<RwLock<Option<Arc<LanNode>>>>,
    p2p_slot: Arc<RwLock<Option<Arc<P2pNode>>>>,
    relay_slot: Arc<RwLock<Option<Arc<RelayTransport>>>>,
    inflight_downloads: Arc<std::sync::Mutex<HashSet<EventId>>>,
    client: &RelayClient,
    self_mid: MembershipId,
) -> usize {
    let mut total_new = 0usize;
    let mut after_seq = 0u64;
    let membership_proof = runtime.engine().self_membership_record().ok();

    for _page in 0..MAX_BACKFILL_PAGES {
        let Ok((envelopes, has_more)) = client
            .fetch_backfill_with_proof(
                self_mid,
                after_seq,
                BACKFILL_PAGE_LIMIT,
                membership_proof.clone(),
            )
            .await
        else {
            break;
        };
        if envelopes.is_empty() {
            break;
        }
        let prev_seq = after_seq;
        for (server_seq, env) in envelopes {
            after_seq = after_seq.max(server_seq);
            if let Ok(decision) = runtime.receive_external_envelope(&env, true) {
                let _ = client.submit_receipt(&decision.receipt).await;
                if !decision.is_duplicate {
                    total_new = total_new.saturating_add(1);
                    handle_inbound_file_and_notify(
                        app.clone(),
                        Arc::clone(&runtime),
                        Arc::clone(&lan_slot),
                        Arc::clone(&p2p_slot),
                        Arc::clone(&relay_slot),
                        Arc::clone(&inflight_downloads),
                        decision.event_id,
                        false,
                    );
                }
            }
        }
        if !has_more || after_seq <= prev_seq {
            break;
        }
    }

    if total_new > 0 {
        emit_state_changed(&app, &runtime);
    }
    total_new
}

/// 收到新文件事件后：按策略决定直连自动拉取还是跨网按需下载，并发送脱敏系统通知。
#[allow(clippy::too_many_arguments)]
fn handle_inbound_file_and_notify(
    app: AppHandle,
    runtime: SharedDesktopRuntime,
    lan_slot: Arc<RwLock<Option<Arc<LanNode>>>>,
    p2p_slot: Arc<RwLock<Option<Arc<P2pNode>>>>,
    relay_slot: Arc<RwLock<Option<Arc<RelayTransport>>>>,
    inflight_downloads: Arc<std::sync::Mutex<HashSet<EventId>>>,
    event_id: EventId,
    is_direct_channel: bool,
) {
    let Ok(Some(entry)) = runtime.engine().get_history_entry(&event_id) else {
        return;
    };
    if entry.kind != ContentKind::File {
        return;
    }
    let Some(manifest) = entry.payload.file_manifest else {
        return;
    };
    let settings = runtime.current_settings().unwrap_or_default();
    let file_count = manifest.files.len();
    send_redacted_notification(
        settings.notifications_enabled,
        "ZClip 收到共享文件",
        &format!(
            "收到 {file_count} 个加密文件（{}）",
            zclip_protocol::delivery::format_human_bytes(manifest.total_size_bytes)
        ),
    );

    let auto_relay_limit = settings.auto_download_relay_file_mb * 1024 * 1024;
    let should_auto_download = is_direct_channel || manifest.total_size_bytes <= auto_relay_limit;
    if should_auto_download && !runtime.file_vault().has_all_chunks(&manifest) {
        tauri::async_runtime::spawn(async move {
            let _ = download_event_files_inner(
                app,
                runtime,
                lan_slot,
                p2p_slot,
                relay_slot,
                inflight_downloads,
                event_id,
            )
            .await;
        });
    }
}

/// 计算文件清单全部加密分块的密文总字节数（用于与中转 50 MiB 密文配额精确对齐）。
fn manifest_total_ciphertext_bytes(manifest: &FileTransferManifest) -> u64 {
    manifest
        .files
        .iter()
        .flat_map(|f| f.chunks.iter())
        .fold(0u64, |acc, c| {
            acc.saturating_add(u64::from(c.ciphertext_len))
        })
}

/// 尝试向中转签署并上传加密文件分块；失败时自动入队有界退避重试队列。
async fn stage_file_chunks_or_enqueue_retry(
    runtime: SharedDesktopRuntime,
    relay_slot: Arc<RwLock<Option<Arc<RelayTransport>>>>,
    pending_stages: Arc<std::sync::Mutex<PendingFileStageQueue>>,
    event_id: EventId,
) {
    match stage_file_chunks_to_relay_if_eligible(runtime, relay_slot, event_id).await {
        StageAttemptOutcome::Uploaded | StageAttemptOutcome::PermanentSkip => {
            if let Ok(mut q) = pending_stages.lock() {
                q.remove(&event_id);
            }
        }
        StageAttemptOutcome::RetryableFailed => {
            if let Ok(mut q) = pending_stages.lock() {
                q.schedule_retry(event_id, Instant::now());
            }
        }
    }
}

/// 重试全部已到期的待补传中转文件事件。
async fn retry_due_pending_file_stages(
    runtime: SharedDesktopRuntime,
    relay_slot: Arc<RwLock<Option<Arc<RelayTransport>>>>,
    pending_stages: Arc<std::sync::Mutex<PendingFileStageQueue>>,
) {
    let due_ids = pending_stages
        .lock()
        .map(|mut q| q.take_due(Instant::now()))
        .unwrap_or_default();
    for eid in due_ids {
        stage_file_chunks_or_enqueue_retry(
            Arc::clone(&runtime),
            Arc::clone(&relay_slot),
            Arc::clone(&pending_stages),
            eid,
        )
        .await;
    }
}

/// 若配置了远程中转且加密分块总字节未超过 50 MiB 中转配额，调用 `stage_signed_file_chunks` 签名登记并流式上传缺失分块。
async fn stage_file_chunks_to_relay_if_eligible(
    runtime: SharedDesktopRuntime,
    relay_slot: Arc<RwLock<Option<Arc<RelayTransport>>>>,
    event_id: EventId,
) -> StageAttemptOutcome {
    let Ok(Some(entry)) = runtime.engine().get_history_entry(&event_id) else {
        return StageAttemptOutcome::PermanentSkip;
    };
    if entry.expires_at_ms <= current_unix_ms() {
        return StageAttemptOutcome::PermanentSkip;
    }
    let Some(manifest) = entry.payload.file_manifest else {
        return StageAttemptOutcome::PermanentSkip;
    };
    let total_ciphertext_bytes = manifest_total_ciphertext_bytes(&manifest);
    if total_ciphertext_bytes > DEFAULT_RELAY_MAX_FILE_BYTES {
        info!(
            event_id = %event_id,
            ciphertext_bytes = total_ciphertext_bytes,
            "文件加密后总字节大于 50 MiB 中转配额上限，仅走局域网与 P2P 直连流式传输"
        );
        return StageAttemptOutcome::PermanentSkip;
    }
    let Some(relay) = relay_slot.read().ok().and_then(|g| g.clone()) else {
        // 仅在配置了中转服务器但尚未连接时排队等待重试；未配置中转则永久跳过。
        let relay_configured = runtime
            .current_settings()
            .map(|s| s.relay_server_url.is_some())
            .unwrap_or(false);
        return if relay_configured {
            StageAttemptOutcome::RetryableFailed
        } else {
            StageAttemptOutcome::PermanentSkip
        };
    };

    let Ok(group_id) = runtime.engine().current_group_id() else {
        return StageAttemptOutcome::PermanentSkip;
    };
    let Ok(self_mid) = runtime.engine().self_membership_id() else {
        return StageAttemptOutcome::PermanentSkip;
    };
    let Ok(state) = runtime.engine().active_group_state() else {
        return StageAttemptOutcome::PermanentSkip;
    };
    let targets: Vec<MembershipId> = state
        .peer_members(&self_mid)
        .into_iter()
        .map(|m| m.membership_id)
        .collect();
    if targets.is_empty() {
        return StageAttemptOutcome::PermanentSkip;
    }

    let chunks: Vec<StageFileChunkSpec> = manifest
        .files
        .iter()
        .flat_map(|f| {
            f.chunks.iter().map(|c| StageFileChunkSpec {
                digest: c.ciphertext_digest,
                length: c.ciphertext_len,
            })
        })
        .collect();
    if chunks.is_empty() {
        return StageAttemptOutcome::PermanentSkip;
    }

    match relay
        .client()
        .stage_signed_file_chunks(event_id, group_id, targets, entry.expires_at_ms, chunks)
        .await
    {
        Ok(resp) => {
            let vault = Arc::clone(runtime.file_vault());
            for ticket in resp.tickets {
                if ticket.already_present {
                    continue;
                }
                let v = Arc::clone(&vault);
                let digest = ticket.digest;
                match tauri::async_runtime::spawn_blocking(move || v.read_chunk(&digest)).await {
                    Ok(Ok(chunk_bytes)) => {
                        if let Err(err) = relay
                            .client()
                            .upload_file_chunk_if_needed(&ticket, &chunk_bytes)
                            .await
                        {
                            warn!(error = %err, "向中转上传加密文件分块失败，已加入退避补传队列");
                            return StageAttemptOutcome::RetryableFailed;
                        }
                    }
                    Ok(Err(err)) => {
                        warn!(error = %err, "读取本地加密分块失败，取消中转上传");
                        return StageAttemptOutcome::PermanentSkip;
                    }
                    Err(err) => {
                        warn!(error = %err, "读取本地加密分块阻塞任务异常");
                        return StageAttemptOutcome::RetryableFailed;
                    }
                }
            }
            StageAttemptOutcome::Uploaded
        }
        Err(err) => {
            debug!(error = %err, "向中转签名登记加密文件分块未成功，已加入退避补传队列");
            StageAttemptOutcome::RetryableFailed
        }
    }
}

/// 按 `LanDirect -> P2pDirect -> Relay` 优先级流式拉取文件事件缺失的所有加密分块，带按 `event_id` 的并发下载去重。
async fn download_event_files_inner(
    app: AppHandle,
    runtime: SharedDesktopRuntime,
    lan_slot: Arc<RwLock<Option<Arc<LanNode>>>>,
    p2p_slot: Arc<RwLock<Option<Arc<P2pNode>>>>,
    relay_slot: Arc<RwLock<Option<Arc<RelayTransport>>>>,
    inflight_downloads: Arc<std::sync::Mutex<HashSet<EventId>>>,
    event_id: EventId,
) -> Result<usize, String> {
    let Some(_inflight_guard) = InflightDownloadGuard::try_acquire(inflight_downloads, event_id)
    else {
        return Err("该文件正在下载中，请勿重复并发下载".to_string());
    };

    let entry = runtime
        .engine()
        .get_history_entry(&event_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "历史记录不存在".to_string())?;
    let manifest = entry
        .payload
        .file_manifest
        .ok_or_else(|| "该条目不包含文件传输清单".to_string())?;

    let vault = Arc::clone(runtime.file_vault());
    let total_chunks = manifest.total_chunks();
    let total_bytes = manifest.total_size_bytes;
    let missing = vault.missing_chunks(&manifest);
    if missing.is_empty() {
        return Ok(0);
    }

    let source_mid = entry.source_membership_id;
    let self_mid = runtime
        .engine()
        .self_membership_id()
        .map_err(|e| e.to_string())?;
    let lan_node = lan_slot.read().ok().and_then(|g| g.clone());
    let p2p_node = p2p_slot.read().ok().and_then(|g| g.clone());
    let relay = relay_slot.read().ok().and_then(|g| g.clone());

    let mut completed_chunks = total_chunks.saturating_sub(missing.len());
    let mut bytes_done: u64 = 0;
    let mut downloaded = 0usize;
    let event_hex = event_id.to_hex();

    for (file_idx, chunk) in missing {
        let mut fetched: Option<Vec<u8>> = None;

        // 1. 优先尝试局域网 TLS 1.3 直连流式拉取（支持 500 MiB 大文件高速内网传输）。
        if let Some(ref lan) = lan_node {
            if let Ok(data) = lan
                .fetch_file_chunk(
                    source_mid,
                    event_id,
                    file_idx,
                    chunk.index,
                    chunk.ciphertext_digest,
                )
                .await
            {
                fetched = Some(data);
            }
        }

        // 2. 局域网未达则尝试 QUIC P2P UDP 打洞直连流式拉取。
        if fetched.is_none() {
            if let Some(ref p2p) = p2p_node {
                if let Ok(data) = p2p
                    .fetch_file_chunk(
                        source_mid,
                        event_id,
                        file_idx,
                        chunk.index,
                        chunk.ciphertext_digest,
                    )
                    .await
                {
                    fetched = Some(data);
                }
            }
        }

        // 3. 直连与 P2P 均未达时，从自建中转按精确入组身份权限拉取加密分块。
        if fetched.is_none() {
            if let Some(ref r) = relay {
                if let Ok(data) = r
                    .client()
                    .download_file_chunk(self_mid, event_id, chunk.ciphertext_digest)
                    .await
                {
                    fetched = Some(data);
                }
            }
        }

        let Some(ciphertext) = fetched else {
            let err_msg =
                "无法从发送方（局域网/P2P）或中转获取加密文件分块，请确保源设备在线".to_string();
            let _ = app.emit(
                EVENT_TRANSFER_PROGRESS,
                TransferProgressDto {
                    event_id: event_hex,
                    completed_chunks,
                    total_chunks,
                    bytes_done,
                    total_bytes,
                    done: false,
                    error: Some(err_msg.clone()),
                },
            );
            return Err(err_msg);
        };

        let chunk_len = ciphertext.len() as u64;
        let v_write = Arc::clone(&vault);
        let digest = chunk.ciphertext_digest;
        tauri::async_runtime::spawn_blocking(move || v_write.write_chunk(&digest, &ciphertext))
            .await
            .map_err(|e| format!("写入分块密文仓任务异常: {e}"))?
            .map_err(|e| e.to_string())?;

        downloaded += 1;
        completed_chunks += 1;
        bytes_done = bytes_done.saturating_add(chunk_len).min(total_bytes);

        let _ = app.emit(
            EVENT_TRANSFER_PROGRESS,
            TransferProgressDto {
                event_id: event_hex.clone(),
                completed_chunks,
                total_chunks,
                bytes_done,
                total_bytes,
                done: completed_chunks >= total_chunks,
                error: None,
            },
        );
    }

    emit_state_changed(&app, &runtime);
    Ok(downloaded)
}

/// 通知组内其他有效成员同步最新成员记录（不阻断主流程）。
fn notify_other_group_members(
    runtime: &SharedDesktopRuntime,
    hybrid_slot: &Arc<RwLock<Option<Arc<HybridTransport>>>>,
    exclude_mid: MembershipId,
    full_records: &[zclip_protocol::membership::MembershipRecord],
) {
    if let (Ok(gid), Ok(self_mid), Ok(st)) = (
        runtime.engine().current_group_id(),
        runtime.engine().self_membership_id(),
        runtime.engine().active_group_state(),
    ) {
        let others: Vec<MembershipId> = st
            .peer_members(&self_mid)
            .into_iter()
            .filter(|m| m.membership_id != exclude_mid)
            .map(|m| m.membership_id)
            .collect();
        if !others.is_empty() {
            if let Some(hybrid) = hybrid_slot.read().ok().and_then(|g| g.clone()) {
                let recs = full_records.to_vec();
                tauri::async_runtime::spawn_blocking(move || {
                    let _ = hybrid.broadcast_membership(gid, &others, &recs);
                });
            }
        }
    }
}

/// 将引擎当前有效平等成员列表同步至局域网与 P2P 节点（彻底清除已移除及退组前旧组成员，P2P 禁用时清空 P2P 白名单）。
fn sync_authorized_peers_to_nodes(
    runtime: &SharedDesktopRuntime,
    lan_node: &LanNode,
    lan_authorized_mids: &std::sync::Mutex<HashSet<MembershipId>>,
    p2p_node: Option<&P2pNode>,
) {
    let Ok(self_mid) = runtime.engine().self_membership_id() else {
        return;
    };
    let Ok(state) = runtime.engine().active_group_state() else {
        return;
    };
    lan_node.set_self_membership_id(self_mid);
    let peers: Vec<_> = state.peer_members(&self_mid).into_iter().cloned().collect();
    let active_mids: HashSet<MembershipId> = peers.iter().map(|p| p.membership_id).collect();

    for peer in &peers {
        lan_node.upsert_authorized_peer(peer.clone(), None);
    }
    for removed in &state.removed_memberships {
        lan_node.remove_authorized_peer(removed);
    }
    // 清理退组或切组后遗留在 LanNode 白名单中的旧组成员。
    if let Ok(mut tracked) = lan_authorized_mids.lock() {
        for stale in tracked.difference(&active_mids) {
            lan_node.remove_authorized_peer(stale);
        }
        *tracked = active_mids;
    }

    if let Some(p2p) = p2p_node {
        p2p.set_self_membership_id(self_mid);
        let p2p_enabled = runtime
            .current_settings()
            .map(|s| s.p2p_enabled)
            .unwrap_or(true);
        if p2p_enabled {
            p2p.set_authorized_peers(peers);
        } else {
            p2p.set_authorized_peers(Vec::new());
        }
    }
}

/// 对当前处于中转路由且尚未打通 P2P 的对端成员发起非阻塞后台打洞尝试。
fn maybe_punch_relay_peers(
    runtime: &SharedDesktopRuntime,
    hybrid_slot: &Arc<RwLock<Option<Arc<HybridTransport>>>>,
    p2p: &Arc<P2pNode>,
) {
    let Ok(self_mid) = runtime.engine().self_membership_id() else {
        return;
    };
    let Ok(state) = runtime.engine().active_group_state() else {
        return;
    };
    let connected = p2p.diagnostics().connected_peers;
    let route_states = hybrid_slot
        .read()
        .ok()
        .and_then(|g| g.as_ref().map(|h| h.all_route_states()))
        .unwrap_or_default();

    for peer in state.peer_members(&self_mid) {
        let mid = peer.membership_id;
        let is_lan = route_states
            .get(&mid)
            .is_some_and(|s| s.route == DeliveryRoute::LanDirect);
        if is_lan || connected.contains(&mid) {
            continue;
        }
        let p2p_clone = Arc::clone(p2p);
        tauri::async_runtime::spawn(async move {
            let _ = p2p_clone
                .initiate_hole_punch(mid, DEFAULT_P2P_PUNCH_TIMEOUT)
                .await;
        });
    }
}

/// 解析自建中转服务器内置 UDP STUN 地址与备用公共 STUN 服务器列表。
async fn resolve_stun_targets(
    relay_url: Option<&str>,
    fallback_stuns: &[String],
) -> Vec<SocketAddr> {
    let mut host_ports: Vec<String> = Vec::new();
    if let Some(url_str) = relay_url {
        if let Ok(parsed) = url::Url::parse(url_str.trim()) {
            if let Some(host) = parsed.host_str() {
                let port = parsed.port_or_known_default().unwrap_or(8787);
                host_ports.push(format!("{host}:{port}"));
            }
        }
    }
    for s in fallback_stuns {
        let trimmed = s.trim();
        if !trimmed.is_empty() && !host_ports.iter().any(|x| x == trimmed) {
            host_ports.push(trimmed.to_string());
        }
    }

    tauri::async_runtime::spawn_blocking(move || {
        let mut resolved = Vec::new();
        for hp in host_ports {
            if let Ok(addrs) = hp.to_socket_addrs() {
                if let Some(addr) = addrs.into_iter().find(|a| a.is_ipv4()) {
                    if !resolved.contains(&addr) {
                        resolved.push(addr);
                    }
                }
            }
        }
        resolved
    })
    .await
    .unwrap_or_default()
}

/// 格式化 NAT 类型为统一蛇形字符串供前端徽章展示。
fn format_nat_kind(kind: zclip_protocol::relay::NatKind) -> String {
    match kind {
        zclip_protocol::relay::NatKind::Open => "open".to_string(),
        zclip_protocol::relay::NatKind::FullCone => "full_cone".to_string(),
        zclip_protocol::relay::NatKind::RestrictedCone => "restricted_cone".to_string(),
        zclip_protocol::relay::NatKind::Symmetric => "symmetric".to_string(),
        zclip_protocol::relay::NatKind::Unknown => "unknown".to_string(),
    }
}

/// 将 mDNS 发现到的候选局域网地址列表匹配到已授权成员（只匹配已获批公钥的短指纹，不建立新信任）。
fn refresh_peer_addresses_from_mdns(
    runtime: &SharedDesktopRuntime,
    lan_node: &LanNode,
    discovery: &LanDiscovery,
) {
    let Ok(self_mid) = runtime.engine().self_membership_id() else {
        return;
    };
    let Ok(state) = runtime.engine().active_group_state() else {
        return;
    };
    let discovered = discovery.discovered_peers();
    if discovered.is_empty() {
        return;
    }

    for peer in state.peer_members(&self_mid) {
        let expected_fp = LanDiscovery::device_short_fingerprint(&peer.device_id());
        if let Some(found) = discovered
            .iter()
            .find(|d| d.device_fingerprint == expected_fp)
        {
            if !found.addresses.is_empty() {
                lan_node.update_peer_addrs(peer.membership_id, found.addresses.clone());
                debug!(
                    membership_id = %peer.membership_id,
                    addr_count = found.addresses.len(),
                    "已根据 mDNS 更新已授权局域网对端候选地址"
                );
            }
        }
    }
}

/// 在阻塞线程池中按需刷新待发队列，避免阻塞异步主循环。
async fn trigger_flush_blocking(
    runtime: SharedDesktopRuntime,
    hybrid_slot: Arc<RwLock<Option<Arc<HybridTransport>>>>,
) {
    let hybrid_opt = hybrid_slot.read().ok().and_then(|g| g.clone());
    let Some(hybrid) = hybrid_opt else {
        return;
    };
    let _ = tauri::async_runtime::spawn_blocking(move || {
        if let Err(err) = runtime.engine().flush_outbox(hybrid.as_ref(), 32) {
            debug!(error = %err, "后台派发出站任务出现错误");
        }
    })
    .await;
}

/// 将人工确认决定投递至挂起的配对会话 `oneshot`。
fn resolve_pairing_confirmation(
    pending_map: &PendingPairingConfirmMap,
    session_id: &str,
    approved: bool,
) -> Result<(), String> {
    let key = session_id.trim();
    if key.is_empty() {
        return Err("配对会话 sessionId 不能为空".to_string());
    }
    let tx = pending_map
        .lock()
        .map_err(|_| "配对确认状态锁异常".to_string())?
        .remove(key)
        .ok_or_else(|| "配对确认请求已过期或不存在".to_string())?;
    let _ = tx.send(approved);
    Ok(())
}

/// 优雅退出时拒绝所有仍在等待的配对 SAS 人工确认会话。
fn reject_all_pending_pairing_confirms(pending_map: &PendingPairingConfirmMap) {
    if let Ok(mut map) = pending_map.lock() {
        for (_, tx) in map.drain() {
            let _ = tx.send(false);
        }
    }
}

/// 将桌面偏好设置转换为零信任远程中转客户端配置（支持白名单免密与服务端公钥钉扎）。
fn build_relay_client_config_from_settings(
    settings: &crate::settings::DesktopSettings,
) -> Result<RelayClientConfig, String> {
    let base_url = settings
        .relay_server_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "尚未配置远程中转服务器地址".to_string())?;
    let password = settings
        .relay_password
        .as_deref()
        .map(str::trim)
        .unwrap_or_default()
        .to_string();
    let expected_server_pubkey = match settings
        .relay_server_pubkey
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw_hex) => Some(parse_server_pubkey_hex(raw_hex).map_err(|_| {
            "已保存的服务端公钥格式无效，请重置指纹或修正 64 位十六进制公钥后重试".to_string()
        })?),
        None => None,
    };

    Ok(RelayClientConfig {
        base_url: base_url.to_string(),
        instance_password: password,
        request_timeout_ms: DEFAULT_RELAY_TIMEOUT_MS,
        expected_server_pubkey,
        device_label: Some(settings.device_name.clone()),
        pairing_grant: None,
    })
}

/// 根据桌面加密设置构造远程中转客户端，并挂载首次 TOFU 服务端公钥自动持久化回调。
fn build_relay_client_from_settings(
    runtime: &SharedDesktopRuntime,
    app: &AppHandle,
    keys: Arc<DeviceKeyMaterial>,
    settings: &crate::settings::DesktopSettings,
) -> Result<Arc<RelayClient>, String> {
    let config = build_relay_client_config_from_settings(settings)?;
    let expected_url = config.base_url.clone();
    let observer = build_tofu_pubkey_observer(Arc::clone(runtime), app.clone(), expected_url);
    RelayClient::new(config, keys)
        .map(|client| Arc::new(client.with_on_server_pubkey_observed(observer)))
        .map_err(|e| format_relay_net_error(&e))
}

/// 为跨网配对被邀请方构造中转客户端配置（默认通过邀请码 `PairingGrant` 免密准入并继承服务端公钥钉扎）。
fn build_relay_invitee_config(
    invite: &RelayInviteCode,
    settings: &crate::settings::DesktopSettings,
    relay_password_override: Option<&str>,
) -> RelayClientConfig {
    let same_relay_url =
        settings.relay_server_url.as_deref().map(str::trim) == Some(invite.relay_url.trim());
    let override_pw = relay_password_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let local_pw = if same_relay_url {
        settings
            .relay_password
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    } else {
        None
    };

    let mut config = if let Some(pw) = override_pw {
        RelayClientConfig {
            base_url: invite.relay_url.clone(),
            instance_password: pw,
            request_timeout_ms: DEFAULT_RELAY_TIMEOUT_MS,
            expected_server_pubkey: invite.server_identity_pub,
            device_label: Some(settings.device_name.clone()),
            pairing_grant: None,
        }
    } else if let Some(pw) = local_pw {
        RelayClientConfig {
            base_url: invite.relay_url.clone(),
            instance_password: pw,
            request_timeout_ms: DEFAULT_RELAY_TIMEOUT_MS,
            expected_server_pubkey: invite.server_identity_pub,
            device_label: Some(settings.device_name.clone()),
            pairing_grant: Some((invite.pairing_id, invite.pairing_secret)),
        }
    } else {
        invite.to_invitee_relay_config(Some(settings.device_name.clone()), DEFAULT_RELAY_TIMEOUT_MS)
    };

    if config.expected_server_pubkey.is_none() && same_relay_url {
        config.expected_server_pubkey = settings.relay_server_pubkey_bytes();
    }
    config
}

/// 构造首次 TOFU 观测到服务端公钥时的持久化回调（只落盘并刷新状态事件，绝不触发重连死循环）。
fn build_tofu_pubkey_observer(
    runtime: SharedDesktopRuntime,
    app: AppHandle,
    expected_url: String,
) -> Arc<dyn Fn([u8; 32]) + Send + Sync> {
    Arc::new(move |pubkey: [u8; 32]| {
        match runtime.persist_tofu_server_pubkey(&expected_url, pubkey) {
            Ok(true) => {
                info!(
                    server_fingerprint = %zclip_crypto::auth::format_server_pubkey_short_fingerprint(&pubkey),
                    "首次 TOFU 已自动锁定并持久化远程中转服务端公钥指纹"
                );
                emit_state_changed(&app, &runtime);
            }
            Ok(false) => {}
            Err(err) => {
                warn!(error = %err, "持久化 TOFU 服务端公钥失败");
            }
        }
    })
}

/// 若认证返回的会话表明本机已入服务端持久白名单，则自动清理本地残留的一次性注册码（`zc_enroll_` 开头）。
fn clear_consumed_enrollment_token_if_needed(
    runtime: &SharedDesktopRuntime,
    app: &AppHandle,
    expected_url: &str,
    session: &RelaySession,
) {
    if !session.server_capabilities.device_enrolled {
        return;
    }
    match runtime.clear_consumed_enrollment_token(expected_url) {
        Ok(true) => {
            info!("本机已纳入中转白名单，已自动清理本地一次性注册码，后续将免密接入");
            emit_state_changed(app, runtime);
        }
        Ok(false) => {}
        Err(err) => {
            warn!(error = %err, "自动清理已消费的一次性注册码失败");
        }
    }
}

/// 成员入组、离组或重置后，优先携带最新成员归属证明原地重绑中转 WS 路由；未连接或失败时触发重载。
async fn rebind_or_reload_relay_membership(
    runtime: &SharedDesktopRuntime,
    relay_slot: &Arc<RwLock<Option<Arc<RelayTransport>>>>,
    relay_reload_notify: &Arc<Notify>,
) {
    let (Ok(group_id), Ok(self_mid)) = (
        runtime.engine().current_group_id(),
        runtime.engine().self_membership_id(),
    ) else {
        relay_reload_notify.notify_one();
        return;
    };
    let membership_proof = runtime.engine().self_membership_record().ok();
    let relay = relay_slot.read().ok().and_then(|g| g.clone());
    if let Some(transport) = relay {
        if transport.is_ws_connected() {
            match transport
                .rebind_membership_with_proof(group_id, self_mid, membership_proof)
                .await
            {
                Ok(()) => {
                    info!(
                        membership_id = %self_mid,
                        "已携带最新成员归属证明原地重绑远程中转 WS 路由"
                    );
                    return;
                }
                Err(err) => {
                    debug!(error = %err, "原地重绑中转 WS 路由未成功，转为触发后台重载");
                }
            }
        }
    }
    relay_reload_notify.notify_one();
}

/// 将服务端准入模式标识格式化为中文展示文案。
fn format_auth_mode_cn(auth_mode: &str) -> &str {
    match auth_mode.trim() {
        "allowlist" => "白名单模式",
        "hybrid" => "混合模式",
        "password" => "密码模式",
        other => other,
    }
}

/// 将远程中转网络与零信任安全错误转换为清晰、可操作的中文提示文案。
fn format_relay_net_error(err: &NetError) -> String {
    match err {
        NetError::ServerIdentityMismatch {
            expected_fingerprint,
            actual_fingerprint,
        } => format!(
            "服务端公钥指纹不匹配（已锁定：{expected_fingerprint}，当前收到：{actual_fingerprint}）。可能遭遇伪造服务端或服务器重装了密钥；若确认更换了中转服务器，请点击「重置指纹」后重试"
        ),
        NetError::ClockSkew(reason) => format!(
            "本机与中转服务器系统时间偏差超过 ±120 秒（{reason}），请开启系统自动校准网络时间后重试"
        ),
        NetError::DeviceRevoked(reason) => format!(
            "当前设备已被中转服务器管理员吊销（{reason}），已阻断接入。请联系管理员重新批准本机设备或签发新的一次性注册码"
        ),
        NetError::AuthFailed(reason) => format!(
            "中转零信任认证未通过（{reason}）。若服务端为白名单模式，请粘贴一次性注册码（zc_enroll_...）或联系管理员批准本机设备"
        ),
        NetError::RelayRejected { code, message, .. } => {
            format!("中转服务端拒绝请求（{code}）：{message}")
        }
        other => format!("连接或认证失败：{other}"),
    }
}

/// 获取当前 Unix 毫秒时间戳。
fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use zclip_protocol::delivery::{FileChunkRef, FileItemMeta};

    #[test]
    fn pending_file_stage_queue_dedups_backoffs_and_bounds_capacity() {
        let mut q = PendingFileStageQueue::default();
        let now = Instant::now();
        let e1 = EventId::random();

        q.schedule_retry(e1, now);
        assert_eq!(q.len(), 1);
        assert!(q.take_due(now).is_empty());
        assert_eq!(q.take_due(now + Duration::from_secs(5)), vec![e1]);

        // 连续重试至上限后自动淘汰，不无限占用内存。
        let mut cursor = now;
        for _ in 1..MAX_FILE_STAGE_RETRIES {
            cursor += Duration::from_secs(120);
            q.schedule_retry(e1, cursor);
        }
        assert_eq!(q.len(), 0);

        // 超出队列容量上限时淘汰最早条目。
        for _ in 0..(MAX_PENDING_FILE_STAGES + 5) {
            q.schedule_retry(EventId::random(), now);
        }
        assert_eq!(q.len(), MAX_PENDING_FILE_STAGES);
    }

    #[test]
    fn inflight_download_guard_prevents_concurrent_same_event_and_releases_on_drop() {
        let set = Arc::new(std::sync::Mutex::new(HashSet::new()));
        let e1 = EventId::random();
        let e2 = EventId::random();

        let g1 = InflightDownloadGuard::try_acquire(Arc::clone(&set), e1);
        assert!(g1.is_some());
        // 同一事件并发下载必须被拦截。
        assert!(InflightDownloadGuard::try_acquire(Arc::clone(&set), e1).is_none());
        // 不同事件允许并发下载。
        let g2 = InflightDownloadGuard::try_acquire(Arc::clone(&set), e2);
        assert!(g2.is_some());

        drop(g1);
        // 释放后可再次下载。
        assert!(InflightDownloadGuard::try_acquire(Arc::clone(&set), e1).is_some());
        drop(g2);
    }

    #[tokio::test]
    async fn pairing_confirmation_resolve_and_shutdown_reject() {
        let map: PendingPairingConfirmMap = Arc::new(std::sync::Mutex::new(HashMap::new()));

        let (tx1, rx1) = oneshot::channel();
        map.lock().unwrap().insert("sess-approve".to_string(), tx1);
        resolve_pairing_confirmation(&map, "sess-approve", true).unwrap();
        assert!(rx1.await.unwrap());

        assert!(resolve_pairing_confirmation(&map, "missing", true).is_err());

        let (tx2, rx2) = oneshot::channel();
        map.lock().unwrap().insert("sess-shutdown".to_string(), tx2);
        reject_all_pending_pairing_confirms(&map);
        assert!(!rx2.await.unwrap());
    }

    #[test]
    fn compute_channel_status_reports_local_only_when_all_peers_offline_and_relay_down() {
        let peer_a = MembershipId([1u8; 16]);
        let empty_routes = BTreeMap::new();

        assert_eq!(
            compute_channel_status(&[], &empty_routes, &[], false),
            SyncChannelStatus::LocalOnly
        );
        // 有已配对对端但全部离线且中转未连，不得误报 LanDirect。
        assert_eq!(
            compute_channel_status(&[peer_a], &empty_routes, &[], false),
            SyncChannelStatus::LocalOnly
        );
        // 中转在线但无直连时应返回 Relay。
        assert_eq!(
            compute_channel_status(&[peer_a], &empty_routes, &[], true),
            SyncChannelStatus::Relay
        );
        // P2P 已连上时优先返回 P2pDirect。
        assert_eq!(
            compute_channel_status(&[peer_a], &empty_routes, &[peer_a], true),
            SyncChannelStatus::P2pDirect
        );
    }

    #[test]
    fn manifest_ciphertext_bytes_reflects_encrypted_overhead() {
        let manifest = FileTransferManifest {
            transfer_id: EventId::random(),
            file_key: [7u8; 32],
            total_size_bytes: DEFAULT_RELAY_MAX_FILE_BYTES,
            files: vec![FileItemMeta {
                relative_name: "big.bin".to_string(),
                mime_type: "application/octet-stream".to_string(),
                size_bytes: DEFAULT_RELAY_MAX_FILE_BYTES,
                sha256: Digest32([0u8; 32]),
                chunk_size: 256 * 1024,
                chunks: vec![
                    FileChunkRef {
                        index: 0,
                        ciphertext_digest: Digest32([1u8; 32]),
                        ciphertext_len: (DEFAULT_RELAY_MAX_FILE_BYTES as u32) - 1024,
                    },
                    FileChunkRef {
                        index: 1,
                        ciphertext_digest: Digest32([2u8; 32]),
                        ciphertext_len: 1024 + 40,
                    },
                ],
            }],
        };
        assert!(manifest_total_ciphertext_bytes(&manifest) > DEFAULT_RELAY_MAX_FILE_BYTES);
    }

    #[test]
    fn relay_client_config_allows_passwordless_and_validates_pubkey() {
        use crate::settings::DesktopSettings;
        use zclip_crypto::auth::ServerIdentityKey;

        let server_key = ServerIdentityKey::generate();

        // 1. 仅配置中转地址（无密码）应合法构造，支持 allowlist 免密模式。
        let settings = DesktopSettings {
            device_name: "MacBook-Air".to_string(),
            relay_server_url: Some("https://relay.example.com".to_string()),
            relay_password: None,
            relay_server_pubkey: Some(server_key.public_key_hex()),
            ..Default::default()
        };
        let cfg = build_relay_client_config_from_settings(&settings)
            .expect("白名单免密配置应允许密码为空");
        assert_eq!(cfg.base_url, "https://relay.example.com");
        assert!(cfg.instance_password.is_empty());
        assert_eq!(
            cfg.expected_server_pubkey,
            Some(server_key.public_key_bytes())
        );
        assert_eq!(cfg.device_label.as_deref(), Some("MacBook-Air"));
        assert_eq!(cfg.pairing_grant, None);

        // 2. 缺少中转地址应返回明确中文提示。
        let missing_url = DesktopSettings::default();
        assert!(build_relay_client_config_from_settings(&missing_url).is_err());

        // 3. 损坏或格式非法的服务端公钥必须被拦截。
        let bad_pk = DesktopSettings {
            relay_server_url: Some("https://relay.example.com".to_string()),
            relay_server_pubkey: Some("not-valid-hex".to_string()),
            ..Default::default()
        };
        let err = build_relay_client_config_from_settings(&bad_pk)
            .expect_err("非法服务端公钥格式必须报错");
        assert!(err.contains("服务端公钥格式无效"));
    }

    #[test]
    fn relay_invitee_config_inherits_pairing_grant_and_server_pubkey() {
        use crate::settings::DesktopSettings;
        use zclip_crypto::auth::ServerIdentityKey;

        let server_key = ServerIdentityKey::generate();
        let invite = RelayInviteCode {
            protocol: zclip_protocol::types::PROTOCOL_VERSION.to_string(),
            relay_url: "https://new-relay.example.com".to_string(),
            pairing_id: [1u8; 16],
            pairing_secret: [2u8; 16],
            e2ee_key: [3u8; 32],
            inviter_device_id: DeviceId([4u8; 32]),
            short_code: "123456".to_string(),
            expires_at_ms: 9_999_999_999_999,
            server_identity_pub: Some(server_key.public_key_bytes()),
        };

        // 1. 本地配置了旧中转地址与旧密码：加入新中转时绝不泄漏旧密码，直接走 PairingGrant + 公钥钉扎。
        let other_url_settings = DesktopSettings {
            device_name: "新入组设备".to_string(),
            relay_server_url: Some("https://old-relay.example.com".to_string()),
            relay_password: Some("old-server-secret".to_string()),
            ..Default::default()
        };
        let cfg1 = build_relay_invitee_config(&invite, &other_url_settings, None);
        assert!(cfg1.instance_password.is_empty());
        assert_eq!(cfg1.pairing_grant, Some(([1u8; 16], [2u8; 16])));
        assert_eq!(
            cfg1.expected_server_pubkey,
            Some(server_key.public_key_bytes())
        );
        assert_eq!(cfg1.device_label.as_deref(), Some("新入组设备"));

        // 2. 同地址已有密码且未填覆盖密码：携带本地密码的同时仍保留公钥钉扎与 pairing_grant。
        let same_url_settings = DesktopSettings {
            device_name: "同中转设备".to_string(),
            relay_server_url: Some("https://new-relay.example.com".to_string()),
            relay_password: Some("existing-pw".to_string()),
            ..Default::default()
        };
        let cfg2 = build_relay_invitee_config(&invite, &same_url_settings, None);
        assert_eq!(cfg2.instance_password, "existing-pw");
        assert_eq!(cfg2.pairing_grant, Some(([1u8; 16], [2u8; 16])));
        assert_eq!(
            cfg2.expected_server_pubkey,
            Some(server_key.public_key_bytes())
        );

        // 3. 显式传入密码覆盖：优先使用覆盖密码并严格钉扎邀请码中的服务端公钥。
        let cfg3 = build_relay_invitee_config(&invite, &same_url_settings, Some("override-pw"));
        assert_eq!(cfg3.instance_password, "override-pw");
        assert_eq!(
            cfg3.expected_server_pubkey,
            Some(server_key.public_key_bytes())
        );
    }

    #[test]
    fn relay_net_error_formats_actionable_chinese_messages_and_test_dto_serializes() {
        let mismatch = NetError::ServerIdentityMismatch {
            expected_fingerprint: "AAAA-BBBB-CCCC-DDDD".to_string(),
            actual_fingerprint: "1111-2222-3333-4444".to_string(),
        };
        let mismatch_msg = format_relay_net_error(&mismatch);
        assert!(mismatch_msg.contains("AAAA-BBBB-CCCC-DDDD"));
        assert!(mismatch_msg.contains("1111-2222-3333-4444"));
        assert!(mismatch_msg.contains("重置指纹"));

        let skew = NetError::ClockSkew("skew=300s".to_string());
        let skew_msg = format_relay_net_error(&skew);
        assert!(skew_msg.contains("±120 秒"));
        assert!(skew_msg.contains("校准网络时间"));

        let revoked = NetError::DeviceRevoked("revoked_by_admin".to_string());
        let revoked_msg = format_relay_net_error(&revoked);
        assert!(revoked_msg.contains("吊销"));
        assert!(revoked_msg.contains("重新批准"));

        let dto = RelayTestResultDto {
            ok: true,
            message: "ok".to_string(),
            server_fingerprint: Some("A1B2-C3D4-E5F6-7890".to_string()),
            auth_mode: Some("allowlist".to_string()),
            device_enrolled: Some(true),
        };
        let json = serde_json::to_value(&dto).expect("序列化 RelayTestResultDto 应成功");
        assert_eq!(
            json["serverFingerprint"],
            serde_json::json!("A1B2-C3D4-E5F6-7890")
        );
        assert_eq!(json["authMode"], serde_json::json!("allowlist"));
        assert_eq!(json["deviceEnrolled"], serde_json::json!(true));
    }
}
