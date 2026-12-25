//! 桌面端平台能力与网络传输总装桥接模块。
//!
//! 职责：
//! - 将 `zclip-clipboard` 的 [`SystemClipboard`] 写回逻辑与低功耗 [`ClipboardWatcher`] 接入 [`DesktopRuntime`]；
//! - 启动局域网 TLS 1.3 节点（[`LanNode`]）、mDNS 服务广播/发现（[`LanDiscovery`]），
//!   并按用户偏好按需连接自建远程中转服务端（[`RelayTransport`]），通过 [`HybridTransport`] 统一逐目标择路；
//! - 严格遵循安全红线：写剪贴板前登记自身回环抑制标记，严禁把正文、私钥或中转密码写入日志；
//! - 显式退出时按顺序优雅停止剪贴板监听器、网络同步协程、mDNS 与节点连接，杜绝后台任务泄漏。

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tauri::async_runtime::JoinHandle;
use tauri::AppHandle;
use tokio::sync::watch;
use tracing::{debug, info, warn};
use zclip_clipboard::{
    decode_png_to_rgba, ClipboardBackend, ClipboardWatcher, SystemClipboard, WatcherConfig,
};
use zclip_core::{CaptureOutcome, DeliveryRoute, LocalCaptureInput, PeerDispatchError, Transport};
use zclip_crypto::identity::DeviceKeyMaterial;
use zclip_net::{
    HybridTransport, LanDiscovery, LanHandlers, LanNode, LanTransport, RelayClient,
    RelayClientConfig, RelayInboundHandlers, RelayTransport, DEFAULT_RELAY_TIMEOUT_MS,
};
use zclip_protocol::delivery::{ClipboardPayload, ContentKind};
use zclip_protocol::types::{DeviceId, MembershipId};

use crate::commands::SharedDesktopRuntime;
use crate::emit_state_changed;
use crate::runtime::{ExternalHooks, SyncChannelStatus};

/// 后台网络同步轮询与 mDNS 地址刷新基础间隔（3 秒，空闲时零数据库/网络开销）。
const NET_SYNC_TICK_SECS: u64 = 3;

/// 桌面端后台桥接守护句柄（管理剪贴板监听、局域网/中转网络与优雅退出）。
pub struct DesktopBridge {
    shutdown_tx: watch::Sender<bool>,
    watcher: std::sync::Mutex<Option<ClipboardWatcher>>,
    lan_discovery: std::sync::Mutex<Option<LanDiscovery>>,
    lan_node: std::sync::Mutex<Option<Arc<LanNode>>>,
    relay_transport: Arc<RwLock<Option<Arc<RelayTransport>>>>,
    tasks: std::sync::Mutex<Vec<JoinHandle<()>>>,
}

impl DesktopBridge {
    /// 启动桌面端剪贴板监听与局域网/远程混合网络桥接，并自动注入 [`DesktopRuntime`] 的外部钩子。
    pub fn start(app: AppHandle, runtime: SharedDesktopRuntime) -> Arc<Self> {
        let initial_paused = runtime.is_paused().unwrap_or(false);
        let paused_flag = Arc::new(AtomicBool::new(initial_paused));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let clipboard_backend: Option<Arc<SystemClipboard>> =
            Some(Arc::new(SystemClipboard::new()));

        // 准备外部网络共享容器（支持运行期热读通道状态与广播成员变更）。
        let hybrid_slot: Arc<RwLock<Option<Arc<HybridTransport>>>> = Arc::new(RwLock::new(None));
        let relay_transport_slot: Arc<RwLock<Option<Arc<RelayTransport>>>> =
            Arc::new(RwLock::new(None));

        // 1. 构造并注入 ExternalHooks（写剪贴板、暂停同步、通道状态查询、成员变更广播）。
        let hooks = build_external_hooks(
            clipboard_backend.clone(),
            Arc::clone(&runtime),
            Arc::clone(&paused_flag),
            Arc::clone(&hybrid_slot),
            Arc::clone(&relay_transport_slot),
        );
        if let Err(err) = runtime.set_external_hooks(hooks) {
            warn!(error = %err, "注入桌面端外部钩子失败");
        }

        let mut tasks = Vec::new();

        // 2. 启动低功耗自适应剪贴板监听器（在 Tauri 异步运行时上下文内启动，防止主线程缺少 reactor）。
        let watcher = if let Some(backend) = clipboard_backend.clone() {
            let (watcher, mut event_rx) = tauri::async_runtime::block_on(async {
                ClipboardWatcher::start_with_pause_flag(
                    Arc::clone(&backend),
                    WatcherConfig::default(),
                    Arc::clone(&paused_flag),
                )
            });

            let rt_for_clip = Arc::clone(&runtime);
            let app_for_clip = app.clone();
            let hybrid_for_clip = Arc::clone(&hybrid_slot);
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
                            let input = LocalCaptureInput {
                                boot_id: evt.boot_id,
                                change_count: evt.change_count,
                                payload: evt.payload,
                                is_startup: evt.is_startup,
                                is_hidden_or_unsupported: evt.is_hidden_or_unsupported,
                            };
                            match rt_for_clip.ingest_external_capture(input) {
                                Ok(CaptureOutcome::Captured { outbound_task_count, .. }) => {
                                    emit_state_changed(&app_for_clip, &rt_for_clip);
                                    if outbound_task_count > 0 {
                                        trigger_flush_blocking(
                                            Arc::clone(&rt_for_clip),
                                            Arc::clone(&hybrid_for_clip),
                                        )
                                        .await;
                                    }
                                }
                                Ok(_) => {}
                                Err(err) => {
                                    warn!(error = %err, "接入本机剪贴板采集事件失败");
                                }
                            }
                        }
                    }
                }
            });
            tasks.push(clip_task);
            Some(watcher)
        } else {
            None
        };

        // 3. 后台启动局域网 TLS 1.3 节点、mDNS 发现与可选远程中转连接。
        let bridge = Arc::new(Self {
            shutdown_tx,
            watcher: std::sync::Mutex::new(watcher),
            lan_discovery: std::sync::Mutex::new(None),
            lan_node: std::sync::Mutex::new(None),
            relay_transport: Arc::clone(&relay_transport_slot),
            tasks: std::sync::Mutex::new(tasks),
        });

        let bridge_for_net = Arc::clone(&bridge);
        let rt_for_net = Arc::clone(&runtime);
        let app_for_net = app;
        let cb_for_net = clipboard_backend;
        let net_task = tauri::async_runtime::spawn(async move {
            run_network_supervisor(
                bridge_for_net,
                rt_for_net,
                app_for_net,
                cb_for_net,
                hybrid_slot,
                relay_transport_slot,
                shutdown_rx,
            )
            .await;
        });
        if let Ok(mut guard) = bridge.tasks.lock() {
            guard.push(net_task);
        }

        bridge
    }

    /// 优雅停止全部后台监听、网络协程与 mDNS 服务，防止退出残留任务或内存泄漏。
    pub async fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);

        let watcher = self.watcher.lock().ok().and_then(|mut g| g.take());
        if let Some(w) = watcher {
            w.stop().await;
        }

        if let Some(relay) = self.relay_transport.write().ok().and_then(|mut g| g.take()) {
            relay.disconnect_ws();
        }

        if let Some(discovery) = self.lan_discovery.lock().ok().and_then(|mut g| g.take()) {
            discovery.shutdown();
        }

        let lan_node = self.lan_node.lock().ok().and_then(|mut g| g.take());
        if let Some(node) = lan_node {
            node.shutdown().await;
        }

        let tasks: Vec<JoinHandle<()>> = self
            .tasks
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default();
        for task in tasks {
            let _ = task.await;
        }
        info!("桌面端剪贴板与网络桥接服务已全部优雅停止");
    }
}

/// 构造注入 [`DesktopRuntime`] 的真实剪贴板与网络钩子。
fn build_external_hooks(
    clipboard: Option<Arc<SystemClipboard>>,
    runtime: SharedDesktopRuntime,
    paused_flag: Arc<AtomicBool>,
    hybrid_slot: Arc<RwLock<Option<Arc<HybridTransport>>>>,
    relay_slot: Arc<RwLock<Option<Arc<RelayTransport>>>>,
) -> ExternalHooks {
    let clipboard_writer = clipboard.map(|cb| {
        let rt_for_write = Arc::clone(&runtime);
        let writer: crate::runtime::ClipboardWriterHook = Arc::new(move |_req, payload| {
            // 写回系统剪贴板前先登记自身回环抑制标记，防止监听器重复采集。
            let _ = rt_for_write.engine().record_self_write(payload);
            write_payload_to_clipboard(&cb, payload)
        });
        writer
    });

    let on_capture_paused_changed: crate::runtime::CaptureStateHook = Arc::new(move |paused| {
        paused_flag.store(paused, Ordering::Release);
    });

    let rt_for_status = Arc::clone(&runtime);
    let hybrid_for_status = Arc::clone(&hybrid_slot);
    let relay_for_status = Arc::clone(&relay_slot);
    let query_channel_status: crate::runtime::NetworkStatusHook = Arc::new(move || {
        let Ok(state) = rt_for_status.engine().active_group_state() else {
            return SyncChannelStatus::LocalOnly;
        };
        let Ok(self_mid) = rt_for_status.engine().self_membership_id() else {
            return SyncChannelStatus::LocalOnly;
        };
        let peers = state.peer_members(&self_mid);
        if peers.is_empty() {
            return SyncChannelStatus::LocalOnly;
        }

        if let Ok(guard) = hybrid_for_status.read() {
            if let Some(hybrid) = guard.as_ref() {
                if peers.iter().any(|p| {
                    hybrid.route_state_for(&p.membership_id) == Some(DeliveryRoute::LanDirect)
                }) {
                    return SyncChannelStatus::LanDirect;
                }
                if peers.iter().any(|p| {
                    hybrid.route_state_for(&p.membership_id) == Some(DeliveryRoute::RelayServer)
                }) {
                    return SyncChannelStatus::Relay;
                }
            }
        }

        if relay_for_status
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|_| ()))
            .is_some()
        {
            SyncChannelStatus::Relay
        } else {
            SyncChannelStatus::LanDirect
        }
    });

    let rt_for_bcast = Arc::clone(&runtime);
    let hybrid_for_bcast = Arc::clone(&hybrid_slot);
    let on_membership_broadcast: crate::runtime::MembershipBroadcastHook =
        Arc::new(move |group_id, records| {
            let Ok(state) = rt_for_bcast.engine().active_group_state() else {
                return;
            };
            let Ok(self_mid) = rt_for_bcast.engine().self_membership_id() else {
                return;
            };
            let targets: Vec<MembershipId> = state
                .peer_members(&self_mid)
                .into_iter()
                .map(|m| m.membership_id)
                .collect();
            if targets.is_empty() {
                return;
            }
            let hybrid_opt = hybrid_for_bcast.read().ok().and_then(|g| g.clone());
            if let Some(hybrid) = hybrid_opt {
                let recs = records.to_vec();
                tauri::async_runtime::spawn_blocking(move || {
                    let _ = hybrid.broadcast_membership(group_id, &targets, &recs);
                });
            }
        });

    ExternalHooks {
        clipboard_writer,
        on_capture_paused_changed: Some(on_capture_paused_changed),
        query_channel_status: Some(query_channel_status),
        on_membership_broadcast: Some(on_membership_broadcast),
        on_relay_config_changed: None,
    }
}

/// 将解密后的 [`ClipboardPayload`] 写入系统剪贴板（支持文本、链接与 PNG 图片）。
fn write_payload_to_clipboard(
    clipboard: &SystemClipboard,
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
            clipboard.write_image_rgba(&rgba).map_err(|e| e.to_string())
        }
    }
}

/// 在后台初始化并维护局域网 TLS 1.3、mDNS 发现与可选远程中转循环。
async fn run_network_supervisor(
    bridge: Arc<DesktopBridge>,
    runtime: SharedDesktopRuntime,
    app: AppHandle,
    clipboard: Option<Arc<SystemClipboard>>,
    hybrid_slot: Arc<RwLock<Option<Arc<HybridTransport>>>>,
    relay_slot: Arc<RwLock<Option<Arc<RelayTransport>>>>,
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
    let Ok(group_id) = runtime.engine().current_group_id() else {
        return;
    };

    let handle = tokio::runtime::Handle::current();

    // 1. 绑定局域网 TLS 1.3 监听节点（随机可用端口，不抢占固定端口）。
    let lan_handlers = build_lan_handlers(Arc::clone(&runtime), app.clone(), clipboard.clone());
    let lan_node = match LanNode::bind(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        Arc::clone(&keys),
        self_mid,
        lan_handlers,
    )
    .await
    {
        Ok(node) => Arc::new(node),
        Err(err) => {
            warn!(error = %err, "绑定局域网 TLS 监听节点失败，已降级");
            return;
        }
    };
    let listen_port = lan_node.local_addr().port();
    info!(port = listen_port, "局域网 TLS 1.3 同步监听已启动");

    if let Ok(mut guard) = bridge.lan_node.lock() {
        *guard = Some(Arc::clone(&lan_node));
    }

    // 同步当前已授权成员到局域网节点。
    sync_authorized_peers_to_lan(&runtime, &lan_node);

    // 2. 启动 mDNS 广播与发现（仅暴露 device_id 短指纹，不授予信任）。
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

    // 3. 若用户配置了自建远程中转服务端，则初始化 RelayTransport 并尝试建立 WS 在线通道。
    let relay_transport_opt = maybe_connect_relay(
        &runtime,
        Arc::clone(&keys),
        group_id,
        self_mid,
        app.clone(),
        clipboard.clone(),
        handle.clone(),
    )
    .await;

    if let Ok(mut guard) = relay_slot.write() {
        *guard = relay_transport_opt.clone();
    }

    let lan_transport: Arc<dyn Transport> =
        Arc::new(LanTransport::new(Arc::clone(&lan_node), handle.clone()));
    let relay_dyn: Option<Arc<dyn Transport>> = relay_transport_opt
        .as_ref()
        .map(|r| Arc::clone(r) as Arc<dyn Transport>);

    let hybrid = Arc::new(HybridTransport::new(Some(lan_transport), None, relay_dyn));
    if let Ok(mut guard) = hybrid_slot.write() {
        *guard = Some(Arc::clone(&hybrid));
    }

    // 4. 低频后台同步循环：同步已授权成员与 mDNS 候选地址、按需拉取离线补收并派发待发队列。
    let mut ticker = tokio::time::interval(Duration::from_secs(NET_SYNC_TICK_SECS));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = ticker.tick() => {
                sync_authorized_peers_to_lan(&runtime, &lan_node);
                if let Ok(guard) = bridge.lan_discovery.lock() {
                    if let Some(disc) = guard.as_ref() {
                        refresh_peer_addresses_from_mdns(&runtime, &lan_node, disc);
                    }
                }
                if !runtime.is_paused().unwrap_or(false) {
                    trigger_flush_blocking(Arc::clone(&runtime), Arc::clone(&hybrid_slot)).await;
                }
            }
        }
    }
}

/// 构造局域网入站回调处理器。
fn build_lan_handlers(
    runtime: SharedDesktopRuntime,
    app: AppHandle,
    clipboard: Option<Arc<SystemClipboard>>,
) -> LanHandlers {
    let rt_env = Arc::clone(&runtime);
    let app_env = app.clone();
    let cb_env = clipboard;
    let on_envelope = Arc::new(
        move |env: &zclip_protocol::delivery::EncryptedEnvelope, is_backfill: bool| {
            let decision = rt_env
                .receive_external_envelope(env, is_backfill)
                .map_err(|e| PeerDispatchError::SecurityBlocked(e.to_string()))?;
            if decision.should_auto_write {
                if let (Some(cb), Some(payload)) =
                    (cb_env.as_ref(), decision.auto_write_payload.as_ref())
                {
                    let _ = write_payload_to_clipboard(cb, payload);
                }
            }
            emit_state_changed(&app_env, &rt_env);
            Ok(decision.receipt)
        },
    );

    let rt_mem = Arc::clone(&runtime);
    let app_mem = app;
    let on_membership = Arc::new(
        move |_gid, records: &[zclip_protocol::membership::MembershipRecord]| match rt_mem
            .engine()
            .merge_membership_records(records)
        {
            Ok(_) => {
                emit_state_changed(&app_mem, &rt_mem);
                true
            }
            Err(err) => {
                warn!(error = %err, "合并局域网成员记录失败");
                false
            }
        },
    );

    LanHandlers {
        on_envelope,
        on_membership: Some(on_membership),
        on_cancel: None,
    }
}

/// 根据设置按需连接自建远程中转服务端并拉取离线补收事件。
async fn maybe_connect_relay(
    runtime: &SharedDesktopRuntime,
    keys: Arc<DeviceKeyMaterial>,
    group_id: zclip_protocol::types::GroupId,
    self_mid: MembershipId,
    app: AppHandle,
    clipboard: Option<Arc<SystemClipboard>>,
    handle: tokio::runtime::Handle,
) -> Option<Arc<RelayTransport>> {
    let settings = runtime.current_settings().ok()?;
    let base_url = settings.relay_server_url?.trim().to_string();
    let password = settings.relay_password?.trim().to_string();
    if base_url.is_empty() || password.is_empty() {
        return None;
    }

    let client = match RelayClient::new(
        RelayClientConfig {
            base_url,
            instance_password: password,
            request_timeout_ms: DEFAULT_RELAY_TIMEOUT_MS,
        },
        keys,
    ) {
        Ok(c) => Arc::new(c),
        Err(err) => {
            warn!(error = %err, "初始化远程中转客户端失败");
            return None;
        }
    };

    let transport = Arc::new(RelayTransport::new(Arc::clone(&client), handle));

    let rt_env = Arc::clone(runtime);
    let app_env = app.clone();
    let cb_env = clipboard;
    let handlers = RelayInboundHandlers {
        on_envelope: Arc::new(move |env, is_backfill| {
            let decision = rt_env
                .receive_external_envelope(env, is_backfill)
                .map_err(|e| PeerDispatchError::SecurityBlocked(e.to_string()))?;
            if decision.should_auto_write {
                if let (Some(cb), Some(payload)) =
                    (cb_env.as_ref(), decision.auto_write_payload.as_ref())
                {
                    let _ = write_payload_to_clipboard(cb, payload);
                }
            }
            emit_state_changed(&app_env, &rt_env);
            Ok(decision.receipt)
        }),
        on_membership: Some({
            let rt_m = Arc::clone(runtime);
            let app_m = app.clone();
            Arc::new(move |_gid, recs| {
                if rt_m.engine().merge_membership_records(recs).is_ok() {
                    emit_state_changed(&app_m, &rt_m);
                    true
                } else {
                    false
                }
            })
        }),
        on_cancel: None,
    };

    if let Err(err) = transport.connect_ws(group_id, self_mid, handlers).await {
        warn!(error = %err, "连接远程中转 WebSocket 失败，将在投递时按需重试");
    } else {
        info!("已连接远程密文中转 WebSocket 通道");
        // 上线后执行一次离线补收（严格标记 is_backfill = true，永久只入历史不覆盖剪贴板）。
        if let Ok((envelopes, _has_more)) = client.fetch_backfill(self_mid, 0, 50).await {
            for (_server_seq, env) in envelopes {
                if let Ok(decision) = runtime.receive_external_envelope(&env, true) {
                    let _ = client.submit_receipt(&decision.receipt).await;
                }
            }
            emit_state_changed(&app, runtime);
        }
    }

    Some(transport)
}

/// 将引擎当前有效平等成员列表同步至局域网节点（维持严格白名单身份认证）。
fn sync_authorized_peers_to_lan(runtime: &SharedDesktopRuntime, lan_node: &LanNode) {
    let Ok(self_mid) = runtime.engine().self_membership_id() else {
        return;
    };
    let Ok(state) = runtime.engine().active_group_state() else {
        return;
    };
    lan_node.set_self_membership_id(self_mid);
    for peer in state.peer_members(&self_mid) {
        lan_node.upsert_authorized_peer(peer.clone(), None);
    }
    for removed in &state.removed_memberships {
        lan_node.remove_authorized_peer(removed);
    }
}

/// 将 mDNS 发现到的候选局域网地址匹配到已授权成员（只匹配已获批公钥的短指纹，不建立新信任）。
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
            if let Some(addr) = found.addresses.first() {
                lan_node.update_peer_addr(peer.membership_id, *addr);
                debug!(
                    membership_id = %peer.membership_id,
                    addr = %addr,
                    "已根据 mDNS 更新已授权局域网对端地址"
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
