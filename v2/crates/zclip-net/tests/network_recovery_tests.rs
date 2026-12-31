//! Wave 1C 网络变化监控、系统休眠唤醒与全通道快路径恢复集成测试。
//!
//! 覆盖：
//! - `NetworkMonitor` 后台异步监控、多网卡连续抖动防抖合并、`trigger_manual` 与优雅停机；
//! - `HybridTransport::reset_all_probe_backoffs` 立即解除 LAN/P2P 冷却并坚守安全阻断绝不回退红线；
//! - `RelayTransport::trigger_reconnect_now` 立即打断长指数退避、重建疑似半开活跃连接并回调 `on_reconnected`；
//! - `P2pNode::invalidate_nat_cache` / `force_refresh_nat` 失效缓存、关闭旧 QUIC 连接并绕过 TTL 立即重探；
//! - `LanDiscovery::refresh_local_broadcast` 与 `HybridTransport::on_network_changed` 一站式编排联动。

use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::runtime::Handle;
use tokio_tungstenite::accept_async;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use zclip_core::{DeliveryRoute, FakeClock, PeerDispatchError, SendOutcome, Transport};
use zclip_crypto::auth::{EphemeralX25519Key, ServerIdentityKey};
use zclip_crypto::identity::DeviceKeyMaterial;
use zclip_crypto::random_bytes;
use zclip_crypto::signing::sign_canonical;
use zclip_protocol::delivery::{
    open_clipboard_envelope, seal_clipboard_envelope, ClipboardPayload, EncryptedEnvelope,
    ReceiptPhase, SignedCancel, SignedReceipt,
};
use zclip_protocol::membership::{evaluate_group_records, MemberInfo, MembershipRecord};
use zclip_protocol::relay::{
    AuthBeginRequest, AuthBeginResponse, AuthFinishRequest, AuthFinishResponse, NatKind,
    RelayWsFrame, ServerAuthChallengeTranscript, ServerCapabilities, PATH_AUTH_BEGIN,
    PATH_AUTH_FINISH, PATH_WS,
};
use zclip_protocol::types::{DeviceId, EventId, GroupId, MembershipId, Signature64};

use zclip_net::{
    decode_zcp1_reflect_response, encode_zcp1_reflect_response, HybridRouterConfig,
    HybridTransport, LanDiscovery, NetworkChangeEvent, NetworkChangeKind, NetworkMonitor,
    NetworkMonitorConfig, P2pHandlers, P2pNode, RelayClient, RelayClientConfig,
    RelayInboundHandlers, RelayTransport, ZCP1_MAGIC, ZCP1_TYPE_REFLECT_REQ,
};

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 统计调用次数并按配置返回可控结果的测试用模拟 `Transport`。
struct ScriptedTransport {
    outcome: Mutex<SendOutcome>,
    send_calls: AtomicUsize,
}

impl ScriptedTransport {
    fn new(outcome: SendOutcome) -> Self {
        Self {
            outcome: Mutex::new(outcome),
            send_calls: AtomicUsize::new(0),
        }
    }

    fn set_outcome(&self, outcome: SendOutcome) {
        *self.outcome.lock().unwrap() = outcome;
    }

    fn calls(&self) -> usize {
        self.send_calls.load(Ordering::Acquire)
    }
}

impl Transport for ScriptedTransport {
    fn send_envelope(
        &self,
        _target_membership_id: MembershipId,
        _envelope: &EncryptedEnvelope,
    ) -> SendOutcome {
        self.send_calls.fetch_add(1, Ordering::AcqRel);
        self.outcome.lock().unwrap().clone()
    }

    fn broadcast_membership(
        &self,
        _group_id: GroupId,
        targets: &[MembershipId],
        _records: &[MembershipRecord],
    ) -> usize {
        targets.len()
    }

    fn send_cancel(&self, _target_membership_id: MembershipId, _cancel: &SignedCancel) -> bool {
        true
    }
}

/// 构造包含源设备 A 与目标设备 B/C 的测试组、加密信封及合法签名回执。
struct RecoveryFixture {
    group_id: GroupId,
    keys_a: Arc<DeviceKeyMaterial>,
    keys_b: Arc<DeviceKeyMaterial>,
    mid_a: MembershipId,
    mid_b: MembershipId,
    mid_c: MembershipId,
    member_a: MemberInfo,
    member_b: MemberInfo,
    envelope: EncryptedEnvelope,
    receipt_b: SignedReceipt,
    receipt_c: SignedReceipt,
}

fn build_fixture(now_ms: u64) -> RecoveryFixture {
    let keys_a = Arc::new(DeviceKeyMaterial::generate());
    let keys_b = Arc::new(DeviceKeyMaterial::generate());
    let keys_c = DeviceKeyMaterial::generate();

    let g = MembershipRecord::create_genesis(&keys_a, "A", now_ms).unwrap();
    let s0 = evaluate_group_records(std::slice::from_ref(&g)).unwrap();
    let group_id = s0.group_id;
    let mid_a = *s0.active_members.keys().next().unwrap();

    let add_b = MembershipRecord::create_add(
        group_id,
        mid_a,
        &keys_a,
        &keys_b,
        "B",
        s0.next_deps(),
        now_ms,
    )
    .unwrap();
    let add_c = MembershipRecord::create_add(
        group_id,
        mid_a,
        &keys_a,
        &keys_c,
        "C",
        s0.next_deps(),
        now_ms,
    )
    .unwrap();
    let state = evaluate_group_records(&[g, add_b, add_c]).unwrap();
    let member_a = state.active_members.get(&mid_a).cloned().unwrap();
    let member_b = state
        .active_members
        .values()
        .find(|m| m.display_name == "B")
        .cloned()
        .unwrap();
    let member_c = state
        .active_members
        .values()
        .find(|m| m.display_name == "C")
        .cloned()
        .unwrap();

    let payload = ClipboardPayload::text("快路径恢复测试密文", true);
    let envelope = seal_clipboard_envelope(
        EventId::random(),
        group_id,
        mid_a,
        &keys_a,
        1,
        &[&member_b, &member_c],
        &payload,
        now_ms,
        60_000,
    )
    .unwrap();

    let receipt_b = SignedReceipt::sign_for_descriptor(
        &envelope.descriptor,
        member_b.membership_id,
        &keys_b,
        ReceiptPhase::Saved,
        now_ms + 1,
    )
    .unwrap();
    let receipt_c = SignedReceipt::sign_for_descriptor(
        &envelope.descriptor,
        member_c.membership_id,
        &keys_c,
        ReceiptPhase::Saved,
        now_ms + 1,
    )
    .unwrap();

    RecoveryFixture {
        group_id,
        keys_a,
        keys_b,
        mid_a,
        mid_b: member_b.membership_id,
        mid_c: member_c.membership_id,
        member_a,
        member_b,
        envelope,
        receipt_b,
        receipt_c,
    }
}

/// 读取简单 HTTP/1.1 请求（支持测试用模拟中转服务端）。
async fn read_http_request(
    stream: &mut tokio::net::TcpStream,
) -> Option<(String, String, Vec<u8>)> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };

    let head = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = head.lines();
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();
    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            }
        }
    }

    let mut body = buf[header_end..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);
    Some((method, path, body))
}

#[tokio::test]
async fn network_monitor_async_interface_change_debounce_manual_and_clean_shutdown() {
    let current_addrs = Arc::new(Mutex::new(vec![Ipv4Addr::new(192, 168, 1, 10)]));
    let probe_state = Arc::clone(&current_addrs);
    let probe = Arc::new(move || probe_state.lock().unwrap().clone());

    let monitor = NetworkMonitor::start_with_probe(
        NetworkMonitorConfig {
            poll_interval: Duration::from_millis(25),
            debounce_window: Duration::from_millis(120),
            wake_jump_threshold: Duration::from_secs(10),
        },
        probe,
    );
    let mut rx = monitor.subscribe();

    // 1. 网卡未变化时，静止态绝不发射虚假事件。
    assert!(
        tokio::time::timeout(Duration::from_millis(80), rx.recv())
            .await
            .is_err(),
        "网卡稳定时不应产生任何虚假变更事件"
    );

    // 2. 连续两次网卡抖动（间隔 40ms < 防抖窗口 120ms）必须合并为单次通知并携带最新排序去重地址。
    *current_addrs.lock().unwrap() = vec![Ipv4Addr::new(10, 0, 0, 5)];
    tokio::time::sleep(Duration::from_millis(45)).await;
    *current_addrs.lock().unwrap() = vec![
        Ipv4Addr::LOCALHOST,
        Ipv4Addr::new(10, 0, 0, 5),
        Ipv4Addr::new(192, 168, 50, 8),
        Ipv4Addr::new(192, 168, 50, 8),
    ];

    let first = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("防抖收敛后应收到合并事件")
        .unwrap();
    assert_eq!(first.kind, NetworkChangeKind::InterfacesChanged);
    assert_eq!(
        first.local_addrs,
        vec![Ipv4Addr::new(192, 168, 50, 8), Ipv4Addr::new(10, 0, 0, 5)]
    );

    // 确认没有拆分成第二条多余事件。
    assert!(
        tokio::time::timeout(Duration::from_millis(180), rx.recv())
            .await
            .is_err(),
        "防抖窗口内的连续抖动应严格合并为单次事件"
    );

    // 3. 手动触发应绕过防抖立即发出 Manual 事件。
    let manual_ret = monitor.trigger_manual();
    let manual_rx = tokio::time::timeout(Duration::from_millis(200), rx.recv())
        .await
        .expect("trigger_manual 应立即广播事件")
        .unwrap();
    assert_eq!(manual_ret.kind, NetworkChangeKind::Manual);
    assert_eq!(manual_rx.kind, NetworkChangeKind::Manual);
    assert_eq!(manual_rx.local_addrs, first.local_addrs);

    // 4. 优雅停止后修改网卡地址，后台任务已彻底退出不再发射事件。
    monitor.shutdown();
    *current_addrs.lock().unwrap() = vec![Ipv4Addr::new(172, 20, 10, 3)];
    assert!(
        tokio::time::timeout(Duration::from_millis(220), rx.recv())
            .await
            .is_err(),
        "shutdown 后后台监控任务必须已退出"
    );
}

#[test]
fn hybrid_transport_reset_all_probe_backoffs_restores_direct_immediately_and_preserves_security_redline(
) {
    let f = build_fixture(1_700_000_000_000);
    let clock = Arc::new(FakeClock::new(1_700_000_000_000));

    let lan = Arc::new(ScriptedTransport::new(SendOutcome::NetworkRetryable(
        "lan_unreachable".to_string(),
    )));
    let p2p = Arc::new(ScriptedTransport::new(SendOutcome::NetworkRetryable(
        "p2p_unreachable".to_string(),
    )));
    let relay = Arc::new(ScriptedTransport::new(SendOutcome::StagedOnServer));

    let router = HybridTransport::with_clock_and_config(
        Some(lan.clone()),
        Some(p2p.clone()),
        Some(relay.clone()),
        clock.clone(),
        HybridRouterConfig {
            initial_lan_probe_backoff_ms: 60_000,
            max_lan_probe_backoff_ms: 60_000,
        },
    )
    .with_p2p_probe_backoff(60_000, 60_000);

    // 1. 首次投递 B 与 C：LAN/P2P 均网络失败并进入 60s 长冷却，回退至中转暂存。
    assert_eq!(
        router.send_envelope(f.mid_b, &f.envelope),
        SendOutcome::StagedOnServer
    );
    assert_eq!(
        router.send_envelope(f.mid_c, &f.envelope),
        SendOutcome::StagedOnServer
    );
    assert_eq!(lan.calls(), 2);
    assert_eq!(p2p.calls(), 2);
    assert_eq!(relay.calls(), 2);

    // 仅前进 1 秒（远未到 60s 冷却）：再次发送 B 时跳过 LAN 与 P2P，直走中转。
    clock.advance_ms(1_000);
    assert_eq!(
        router.send_envelope(f.mid_b, &f.envelope),
        SendOutcome::StagedOnServer
    );
    assert_eq!(lan.calls(), 2, "冷却期内不应探测 LAN");
    assert_eq!(p2p.calls(), 2, "冷却期内不应探测 P2P");
    assert_eq!(relay.calls(), 3);

    // 2. 切网后调用 reset_all_probe_backoffs()：保留路由记录，但立即清零失败计数与冷却时间戳。
    router.reset_all_probe_backoffs();
    let detail_b = router
        .route_detail_for(&f.mid_b)
        .expect("应保留目标路由条目");
    assert_eq!(detail_b.route, DeliveryRoute::RelayServer);
    assert_eq!(detail_b.consecutive_lan_failures, 0);
    assert_eq!(detail_b.next_lan_probe_at_ms, 0);
    assert_eq!(detail_b.consecutive_p2p_failures, 0);
    assert_eq!(detail_b.next_p2p_probe_at_ms, 0);

    // 不推进时钟：LAN 恢复后，对 B 的下一次投递立刻探测 LAN 并无感回切 LanDirect！
    lan.set_outcome(SendOutcome::AcceptedByPeer {
        route: DeliveryRoute::LanDirect,
        receipt: f.receipt_b.clone(),
    });
    assert_eq!(
        router.send_envelope(f.mid_b, &f.envelope),
        SendOutcome::AcceptedByPeer {
            route: DeliveryRoute::LanDirect,
            receipt: f.receipt_b.clone(),
        }
    );
    assert_eq!(lan.calls(), 3, "reset 后必须绕过 60s 退避立即探测 LAN");
    assert_eq!(
        router.route_state_for(&f.mid_b),
        Some(DeliveryRoute::LanDirect)
    );

    // 3. 安全红线校验：reset_all_probe_backoffs 绝不可放松安全校验！
    //    若对 C 探测 LAN 返回 SecurityBlocked，必须原样阻断，严禁回退 P2P 或中转。
    lan.set_outcome(SendOutcome::SecurityBlocked(
        "peer_signature_mismatch".to_string(),
    ));
    let relay_before = relay.calls();
    let p2p_before = p2p.calls();
    assert_eq!(
        router.send_envelope(f.mid_c, &f.envelope),
        SendOutcome::SecurityBlocked("peer_signature_mismatch".to_string())
    );
    assert_eq!(p2p.calls(), p2p_before, "安全阻断严禁回退 P2P");
    assert_eq!(relay.calls(), relay_before, "安全阻断严禁回退中转");
    assert_eq!(f.receipt_c.phase, ReceiptPhase::Saved);
}

#[tokio::test]
async fn relay_transport_trigger_reconnect_now_interrupts_long_backoff_and_rebuilds_active_ws() {
    let f = build_fixture(now_unix_ms());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let ws_accepted = Arc::new(AtomicUsize::new(0));
    let reject_ws = Arc::new(AtomicBool::new(false));
    let ws_accepted_srv = Arc::clone(&ws_accepted);
    let reject_ws_srv = Arc::clone(&reject_ws);
    let server_key = Arc::new(ServerIdentityKey::generate());
    let server_key_srv = Arc::clone(&server_key);

    let srv_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let ws_cnt = Arc::clone(&ws_accepted_srv);
            let reject_flag = Arc::clone(&reject_ws_srv);
            let server_key = Arc::clone(&server_key_srv);
            tokio::spawn(async move {
                let mut peek_buf = [0u8; 512];
                let n = stream.peek(&mut peek_buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&peek_buf[..n]);
                if head.starts_with(&format!("GET {PATH_WS}")) {
                    if reject_flag.load(Ordering::Acquire) {
                        let _ = read_http_request(&mut stream).await;
                        let resp =
                            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = stream.write_all(resp.as_bytes()).await;
                        let _ = stream.shutdown().await;
                        return;
                    }
                    let seq = ws_cnt.fetch_add(1, Ordering::AcqRel) + 1;
                    let Ok(mut ws) = accept_async(stream).await else {
                        return;
                    };
                    // 读取 BindRoute 帧并回复 RouteBound，确保路由绑定握手完成。
                    if let Some(Ok(WsMessage::Binary(bytes))) = ws.next().await {
                        if let Ok(RelayWsFrame::BindRoute { membership_id, .. }) =
                            ciborium::from_reader::<RelayWsFrame, _>(bytes.as_slice())
                        {
                            let mut bound = Vec::new();
                            ciborium::into_writer(
                                &RelayWsFrame::RouteBound { membership_id },
                                &mut bound,
                            )
                            .unwrap();
                            let _ = ws.send(WsMessage::Binary(bound)).await;
                        }
                    }
                    if seq == 1 {
                        // 第 1 条连接立刻断开，同时开启拒绝模式让客户端进入超长退避休眠。
                        reject_flag.store(true, Ordering::Release);
                        let _ = ws.close(None).await;
                    } else {
                        // 后续连接保持在线，直到客户端主动断开或重建。
                        while let Some(Ok(msg)) = ws.next().await {
                            if matches!(msg, WsMessage::Close(_)) {
                                break;
                            }
                        }
                    }
                    return;
                }

                if let Some((method, path, body)) = read_http_request(&mut stream).await {
                    let mut out = Vec::new();
                    let (status, resp_body) = if method == "POST" && path == PATH_AUTH_BEGIN {
                        let req: AuthBeginRequest = ciborium::from_reader(body.as_slice()).unwrap();
                        let challenge_id = random_bytes::<16>();
                        let server_nonce = random_bytes::<32>();
                        let server_eph = EphemeralX25519Key::generate();
                        let server_eph_pub = server_eph.public_bytes();
                        let server_identity_pub = server_key.public_key_bytes();
                        let issued_at_ms = now_unix_ms();
                        let expires_at_ms = issued_at_ms + 60_000;
                        let server_transcript = ServerAuthChallengeTranscript {
                            protocol: req.protocol,
                            challenge_id,
                            client_nonce: req.client_nonce,
                            server_nonce,
                            client_eph_pub: req.client_eph_pub,
                            server_eph_pub,
                            device_id: DeviceId(req.identity.device_id),
                            server_identity_pub,
                            issued_at_ms,
                            expires_at_ms,
                        };
                        let server_sig = sign_canonical(
                            &server_key.signing_key(),
                            "auth-challenge",
                            "server",
                            &server_transcript,
                        )
                        .unwrap();
                        let resp = AuthBeginResponse {
                            challenge_id,
                            server_nonce,
                            server_eph_pub,
                            server_identity_pub,
                            issued_at_ms,
                            expires_at_ms,
                            server_signature: Signature64(server_sig),
                        };
                        ciborium::into_writer(&resp, &mut out).unwrap();
                        ("200 OK", out)
                    } else if method == "POST" && path == PATH_AUTH_FINISH {
                        let _req: AuthFinishRequest =
                            ciborium::from_reader(body.as_slice()).unwrap();
                        ciborium::into_writer(
                            &AuthFinishResponse {
                                session_token: random_bytes::<16>(),
                                expires_at_ms: now_unix_ms() + 3_600_000,
                                server_capabilities: ServerCapabilities {
                                    max_relay_file_bytes: 16 * 1024 * 1024,
                                    udp_stun_addr: None,
                                    auth_mode: "password".to_string(),
                                    device_enrolled: true,
                                },
                            },
                            &mut out,
                        )
                        .unwrap();
                        ("200 OK", out)
                    } else {
                        ("404 Not Found", Vec::new())
                    };
                    let header = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/cbor\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp_body.len()
                    );
                    let _ = stream.write_all(header.as_bytes()).await;
                    let _ = stream.write_all(&resp_body).await;
                    let _ = stream.flush().await;
                    let _ = stream.shutdown().await;
                }
            });
        }
    });

    let client = Arc::new(
        RelayClient::new(
            RelayClientConfig {
                request_timeout_ms: 5_000,
                ..RelayClientConfig::new(format!("http://{addr}"), "secret")
            },
            Arc::clone(&f.keys_a),
        )
        .unwrap(),
    );

    let reconnected_hits = Arc::new(AtomicUsize::new(0));
    let cb_hits = Arc::clone(&reconnected_hits);
    // 配置 30 秒超长退避，证明如果不打断退避测试根本不可能在 2 秒内完成！
    let transport = RelayTransport::new(Arc::clone(&client), Handle::current())
        .with_ws_reconnect_backoff(Duration::from_secs(30), Duration::from_secs(30))
        .with_on_reconnected(Arc::new(move || {
            cb_hits.fetch_add(1, Ordering::AcqRel);
        }));

    transport
        .connect_ws(f.group_id, f.mid_a, RelayInboundHandlers::default())
        .await
        .expect("首次 WS 连接应成功");

    // 等待第 1 条连接被服务端关闭、进入 30s 退避等待状态。
    let offline_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while transport.is_ws_connected() {
        assert!(
            tokio::time::Instant::now() < offline_deadline,
            "等待初始 WS 断开超时"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(reconnected_hits.load(Ordering::Acquire), 0);

    // 1. 恢复服务端，调用 trigger_reconnect_now() 必须立刻打断 30s 退避并触发 on_reconnected！
    reject_ws.store(false, Ordering::Release);
    let t_start = tokio::time::Instant::now();
    transport.trigger_reconnect_now();

    let reconnect_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while reconnected_hits.load(Ordering::Acquire) < 1 {
        assert!(
            tokio::time::Instant::now() < reconnect_deadline,
            "trigger_reconnect_now 必须在极短时间内打断 30s 退避并重连成功"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        t_start.elapsed() < Duration::from_secs(2),
        "快路径重连耗时不应等待 30s 退避"
    );
    assert!(transport.is_ws_connected());
    assert_eq!(ws_accepted.load(Ordering::Acquire), 2);

    // 2. 活跃 WS 会话中触发快路径重建（模拟疑似半开连接），且连续调用 2 次保持单飞！
    transport.trigger_reconnect_now();
    transport.trigger_reconnect_now();
    let rebuild_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while reconnected_hits.load(Ordering::Acquire) < 2 {
        assert!(
            tokio::time::Instant::now() < rebuild_deadline,
            "活跃 WS 收到 trigger_reconnect_now 后应主动重建并再次回调 on_reconnected"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(transport.is_ws_connected());
    assert_eq!(
        ws_accepted.load(Ordering::Acquire),
        3,
        "连续快速调用应保持单飞，仅重建 1 次新连接"
    );

    transport.disconnect_ws();
    srv_task.abort();
}

#[tokio::test]
async fn p2p_node_invalidate_nat_cache_and_force_refresh_nat_clears_connections_and_bypasses_ttl() {
    let f = build_fixture(now_unix_ms());

    // 启动本地 ZCP1 UDP 地址反射服务端，统计真实探测次数。
    let reflector = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let reflector_addr = reflector.local_addr().unwrap();
    let probe_count = Arc::new(AtomicUsize::new(0));
    let probe_count_srv = Arc::clone(&probe_count);
    let reflector_task = tokio::spawn(async move {
        let mut buf = [0u8; 256];
        while let Ok((len, src)) = reflector.recv_from(&mut buf).await {
            if len >= 21 && &buf[..4] == ZCP1_MAGIC && buf[4] == ZCP1_TYPE_REFLECT_REQ {
                let mut tx_id = [0u8; 16];
                tx_id.copy_from_slice(&buf[5..21]);
                probe_count_srv.fetch_add(1, Ordering::AcqRel);
                let resp = encode_zcp1_reflect_response(&tx_id, src);
                assert_eq!(decode_zcp1_reflect_response(&resp, &tx_id).unwrap(), src);
                let _ = reflector.send_to(&resp, src).await;
            }
        }
    });

    let node_a = Arc::new(
        P2pNode::bind(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&f.keys_a),
            f.mid_a,
            P2pHandlers::default(),
        )
        .await
        .unwrap(),
    );

    let b_keys = Arc::clone(&f.keys_b);
    let b_mid = f.mid_b;
    let a_pub = f.member_a.identity.signing_public_key;
    let node_b = Arc::new(
        P2pNode::bind(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&f.keys_b),
            f.mid_b,
            P2pHandlers {
                on_envelope: Arc::new(move |env, _| {
                    let _ = open_clipboard_envelope(env, &a_pub, b_mid, &b_keys, now_unix_ms())
                        .map_err(|e| PeerDispatchError::SecurityBlocked(e.to_string()))?;
                    SignedReceipt::sign_for_descriptor(
                        &env.descriptor,
                        b_mid,
                        &b_keys,
                        ReceiptPhase::Saved,
                        now_unix_ms(),
                    )
                    .map_err(|e| PeerDispatchError::SecurityBlocked(e.to_string()))
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap(),
    );

    node_a.upsert_authorized_peer(f.member_b.clone(), Some(node_b.local_addr()));
    node_b.upsert_authorized_peer(f.member_a.clone(), Some(node_a.local_addr()));

    // 1. 首次 NAT 探测并验证 300s TTL 内命中缓存不会重复探测。
    let first_nat = node_a
        .refresh_nat_if_stale(&[reflector_addr], Duration::from_secs(300))
        .await
        .expect("首次应触发 NAT 探测");
    assert_eq!(first_nat.probes_succeeded, 1);
    assert_eq!(first_nat.external_addr, Some(node_a.local_addr()));
    assert!(node_a
        .refresh_nat_if_stale(&[reflector_addr], Duration::from_secs(300))
        .await
        .is_none());
    let probes_after_first = probe_count.load(Ordering::Acquire);
    assert!(probes_after_first >= 1);

    // 2. 建立真实已鉴权 QUIC 连接，确认连接表中已缓存该连接。
    assert!(matches!(
        node_a.send_envelope(f.mid_b, &f.envelope).await,
        SendOutcome::AcceptedByPeer {
            route: DeliveryRoute::P2pDirect,
            ..
        }
    ));
    assert_eq!(node_a.diagnostics().connected_peers, vec![f.mid_b]);

    // 3. 调用 invalidate_nat_cache()：立即清空 NAT 缓存与旧 QUIC 连接，且保留授权白名单。
    node_a.invalidate_nat_cache();
    let diag_after_inv = node_a.diagnostics();
    assert_eq!(diag_after_inv.external_addr, None);
    assert_eq!(diag_after_inv.nat_kind, NatKind::Unknown);
    assert!(
        diag_after_inv.connected_peers.is_empty(),
        "invalidate_nat_cache 应清理旧 QUIC 连接"
    );

    // 缓存失效后，即使 TTL 仍为 300s，refresh_nat_if_stale 也应立即重探！
    let second_nat = node_a
        .refresh_nat_if_stale(&[reflector_addr], Duration::from_secs(300))
        .await
        .expect("缓存失效后应立即重探 NAT");
    assert_eq!(second_nat.probes_succeeded, 1);
    let probes_after_second = probe_count.load(Ordering::Acquire);
    assert!(probes_after_second > probes_after_first);

    // 4. 在 300s 缓存期内直接调用 force_refresh_nat()：绕过 TTL 立即重探并清理旧连接。
    let third_nat = node_a.force_refresh_nat(&[reflector_addr]).await;
    assert_eq!(third_nat.probes_succeeded, 1);
    assert_eq!(third_nat.external_addr, Some(node_a.local_addr()));
    assert!(probe_count.load(Ordering::Acquire) > probes_after_second);

    // 授权白名单完整保留，切网恢复后可重新建立 QUIC 通道并投递成功。
    assert!(matches!(
        node_a.send_envelope(f.mid_b, &f.envelope).await,
        SendOutcome::AcceptedByPeer {
            route: DeliveryRoute::P2pDirect,
            ..
        }
    ));

    node_a.shutdown().await;
    node_b.shutdown().await;
    reflector_task.abort();
}

#[tokio::test]
async fn hybrid_on_network_changed_and_lan_discovery_refresh_broadcast() {
    let f = build_fixture(now_unix_ms());
    let clock = Arc::new(FakeClock::new(1_700_000_000_000));

    let lan = Arc::new(ScriptedTransport::new(SendOutcome::NetworkRetryable(
        "lan_down".to_string(),
    )));
    let relay = Arc::new(ScriptedTransport::new(SendOutcome::StagedOnServer));
    let router = HybridTransport::with_clock_and_config(
        Some(lan.clone()),
        None,
        Some(relay),
        clock,
        HybridRouterConfig {
            initial_lan_probe_backoff_ms: 30_000,
            max_lan_probe_backoff_ms: 30_000,
        },
    );

    // 先触发局域网失败进入 30s 冷却。
    assert_eq!(
        router.send_envelope(f.mid_b, &f.envelope),
        SendOutcome::StagedOnServer
    );
    assert_eq!(
        router
            .route_detail_for(&f.mid_b)
            .unwrap()
            .consecutive_lan_failures,
        1
    );

    // 测试 LanDiscovery::refresh_local_broadcast() 在未广播与已广播两种状态下均正常返回。
    let discovery = LanDiscovery::new().expect("创建 LanDiscovery 应成功");
    discovery
        .refresh_local_broadcast()
        .expect("未开启广播时 refresh_local_broadcast 应幂等成功");
    let dev_id = DeviceId(f.keys_a.device_id());
    discovery
        .advertise(&dev_id, 49152)
        .expect("启动 mDNS 广播应成功");

    let p2p_node = P2pNode::bind(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&f.keys_a),
        f.mid_a,
        P2pHandlers::default(),
    )
    .await
    .unwrap();

    // 使用本地 ZCP1 反射填充 NAT 缓存，以便验证 on_network_changed 会联动失效。
    let reflector = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let reflector_addr = reflector.local_addr().unwrap();
    let r_task = tokio::spawn(async move {
        let mut buf = [0u8; 256];
        while let Ok((len, src)) = reflector.recv_from(&mut buf).await {
            if len >= 21 && &buf[..4] == ZCP1_MAGIC && buf[4] == ZCP1_TYPE_REFLECT_REQ {
                let mut tx_id = [0u8; 16];
                tx_id.copy_from_slice(&buf[5..21]);
                let resp = encode_zcp1_reflect_response(&tx_id, src);
                let _ = reflector.send_to(&resp, src).await;
            }
        }
    });
    let probed = p2p_node
        .probe_nat(&[reflector_addr], Duration::from_secs(2))
        .await;
    assert!(probed.external_addr.is_some());

    let event = NetworkChangeEvent {
        kind: NetworkChangeKind::SystemWake,
        detected_at_ms: now_unix_ms(),
        local_addrs: vec![Ipv4Addr::new(192, 168, 1, 99)],
    };

    // 一行编排调用：重置退避 + 刷新 mDNS 广播 + 失效 P2P NAT 缓存。
    router.on_network_changed(&event, Some(&discovery), Some(&p2p_node), None);

    assert_eq!(
        router
            .route_detail_for(&f.mid_b)
            .unwrap()
            .consecutive_lan_failures,
        0
    );
    assert_eq!(
        router
            .route_detail_for(&f.mid_b)
            .unwrap()
            .next_lan_probe_at_ms,
        0
    );
    assert_eq!(p2p_node.diagnostics().external_addr, None);

    // 紧接着 LAN 恢复，无需等待 30s 冷却即立刻探测成功回切 LanDirect。
    lan.set_outcome(SendOutcome::AcceptedByPeer {
        route: DeliveryRoute::LanDirect,
        receipt: f.receipt_b.clone(),
    });
    assert_eq!(
        router.send_envelope(f.mid_b, &f.envelope),
        SendOutcome::AcceptedByPeer {
            route: DeliveryRoute::LanDirect,
            receipt: f.receipt_b.clone(),
        }
    );

    discovery.shutdown();
    p2p_node.shutdown().await;
    r_task.abort();
}
