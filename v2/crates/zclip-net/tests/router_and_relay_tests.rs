//! `HybridTransport` 逐目标自动择路测试与 `RelayClient`/`RelayTransport` 本地回环协议测试。
//!
//! 覆盖：
//! - 局域网优先、局域网网络失败自动回退中转、中转暂存准确返回 `StagedOnServer`；
//! - **安全失败绝不回退红线**：局域网或 P2P 返回 `SecurityBlocked` 时严禁调用中转通道；
//! - 中转期间指数退避探测与局域网恢复后的无感回切 `LanDirect`；
//! - 逐目标路由状态彼此隔离；
//! - `RelayClient` 两步 Ed25519 认证、`/v1/events/stage` + `/v1/blobs/{digest}`、`/v1/backfill` 完整性校验、
//!   `/v1/receipts`、`/v1/cancel` 以及 `RelayTransport` WS 在线投递与目标离线转暂存闭环。

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::runtime::Handle;
use tokio_tungstenite::accept_async;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use zclip_core::{DeliveryRoute, FakeClock, SendOutcome, Transport};
use zclip_crypto::auth::{
    compute_extra_headers_digest, derive_relay_auth_keys, format_server_pubkey_short_fingerprint,
    hash_relay_credential, verify_credential_proof, verify_pairing_grant_proof,
    verify_request_pop_mac, EphemeralX25519Key, ServerIdentityKey,
};
use zclip_crypto::identity::DeviceKeyMaterial;
use zclip_crypto::signing::{sign_canonical, verify_canonical};
use zclip_crypto::{random_bytes, sha256};
use zclip_protocol::delivery::{
    seal_clipboard_envelope, CancelReason, ClipboardPayload, EncryptedEnvelope, ReceiptPhase,
    SignedCancel, SignedReceipt,
};
use zclip_protocol::membership::{evaluate_group_records, MemberInfo, MembershipRecord};
use zclip_protocol::relay::{
    AuthBeginRequest, AuthBeginResponse, AuthChallengeTranscript, AuthCredentialKind,
    AuthFinishRequest, AuthFinishResponse, BackfillEventItem, BackfillQueryRequest,
    BackfillQueryResponse, CancelAckResponse, PairingCreateRequest, PairingCreateResponse,
    PairingExchangeRequest, PairingExchangeResponse, PairingRelayItem, ReceiptAckResponse,
    RelayErrorEnvelope, RelayWsFrame, ServerAuthChallengeTranscript, ServerCapabilities,
    StageEventRequest, StageEventResponse, HEADER_EVENT_ID, HEADER_POP_MAC, HEADER_POP_TIMESTAMP,
    HEADER_SESSION_TOKEN, HEADER_TARGET_MEMBERSHIP, HEADER_UPLOAD_TOKEN, PATH_AUTH_BEGIN,
    PATH_AUTH_FINISH, PATH_BACKFILL_LIST, PATH_BLOBS_PREFIX, PATH_CANCEL, PATH_EVENTS_STAGE,
    PATH_PAIRING_CREATE, PATH_PAIRING_EXCHANGE, PATH_RECEIPTS, PATH_WS, POP_CLOCK_SKEW_WINDOW_MS,
};
use zclip_protocol::types::{
    DeviceId, EventId, GroupId, MembershipId, Signature64, PROTOCOL_VERSION,
};

use zclip_net::{
    invitee_run_relay_pairing, inviter_run_relay_pairing, open_relay_pairing_invite,
    HybridRouterConfig, HybridTransport, NetError, RelayClient, RelayClientConfig,
    RelayInboundHandlers, RelayInviteCode, RelayTransport, DEFAULT_RELAY_PAIRING_TTL_MS,
};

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

/// 构造包含源设备 A 与两个有效目标 B/C 的测试组、加密信封及合法签名回执。
struct RoutingFixture {
    group_id: GroupId,
    keys_a: Arc<DeviceKeyMaterial>,
    mid_a: MembershipId,
    mid_b: MembershipId,
    mid_c: MembershipId,
    envelope: EncryptedEnvelope,
    receipt_b: SignedReceipt,
    receipt_c: SignedReceipt,
}

fn build_routing_fixture(now_ms: u64) -> RoutingFixture {
    let keys_a = Arc::new(DeviceKeyMaterial::generate());
    let keys_b = DeviceKeyMaterial::generate();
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
    let peers: Vec<&MemberInfo> = state.peer_members(&mid_a);
    let member_b = peers
        .iter()
        .find(|m| m.display_name == "B")
        .copied()
        .unwrap();
    let member_c = peers
        .iter()
        .find(|m| m.display_name == "C")
        .copied()
        .unwrap();

    let payload = ClipboardPayload::text("混合路由测试正文", true);
    let envelope = seal_clipboard_envelope(
        EventId::random(),
        group_id,
        mid_a,
        &keys_a,
        1,
        &[member_b, member_c],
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
        now_ms + 10,
    )
    .unwrap();
    let receipt_c = SignedReceipt::sign_for_descriptor(
        &envelope.descriptor,
        member_c.membership_id,
        &keys_c,
        ReceiptPhase::Saved,
        now_ms + 10,
    )
    .unwrap();

    RoutingFixture {
        group_id,
        keys_a,
        mid_a,
        mid_b: member_b.membership_id,
        mid_c: member_c.membership_id,
        envelope,
        receipt_b,
        receipt_c,
    }
}

#[test]
fn hybrid_router_lan_priority_fallback_staging_and_backoff_recovery() {
    let clock = Arc::new(FakeClock::new(1_000));
    let f = build_routing_fixture(1_000);

    let lan = Arc::new(ScriptedTransport::new(SendOutcome::AcceptedByPeer {
        route: DeliveryRoute::LanDirect,
        receipt: f.receipt_b.clone(),
    }));
    let relay = Arc::new(ScriptedTransport::new(SendOutcome::StagedOnServer));

    let router = HybridTransport::with_clock_and_config(
        Some(lan.clone()),
        None,
        Some(relay.clone()),
        clock.clone(),
        HybridRouterConfig {
            initial_lan_probe_backoff_ms: 5_000,
            max_lan_probe_backoff_ms: 20_000,
        },
    );

    // 1. 局域网可用时严格优先走局域网，不触碰中转。
    let out1 = router.send_envelope(f.mid_b, &f.envelope);
    assert!(matches!(
        out1,
        SendOutcome::AcceptedByPeer {
            route: DeliveryRoute::LanDirect,
            ..
        }
    ));
    assert_eq!(
        router.route_state_for(&f.mid_b),
        Some(DeliveryRoute::LanDirect)
    );
    assert_eq!(lan.calls(), 1);
    assert_eq!(relay.calls(), 0);

    // 2. 局域网网络故障 -> 自动回退到中转，服务端暂存必须准确返回 StagedOnServer。
    lan.set_outcome(SendOutcome::NetworkRetryable("lan_timeout".to_string()));
    let out2 = router.send_envelope(f.mid_b, &f.envelope);
    assert_eq!(out2, SendOutcome::StagedOnServer);
    assert_eq!(
        router.route_state_for(&f.mid_b),
        Some(DeliveryRoute::RelayServer)
    );
    assert_eq!(lan.calls(), 2);
    assert_eq!(relay.calls(), 1);

    // 3. 在 5000ms 退避窗口内再次发送：直接走中转，不再频繁探测局域网。
    clock.advance_ms(3_000); // now = 4_000 < 6_000
    relay.set_outcome(SendOutcome::AcceptedByPeer {
        route: DeliveryRoute::RelayServer,
        receipt: f.receipt_b.clone(),
    });
    let out3 = router.send_envelope(f.mid_b, &f.envelope);
    assert!(matches!(
        out3,
        SendOutcome::AcceptedByPeer {
            route: DeliveryRoute::RelayServer,
            ..
        }
    ));
    assert_eq!(lan.calls(), 2, "退避期内不应重复探测局域网");
    assert_eq!(relay.calls(), 2);

    // 4. 超过 5000ms 退避时间点但局域网依然不可达 -> 低频探测一次，退避翻倍为 10000ms。
    clock.advance_ms(2_000); // now = 6_000 >= 6_000
    let out4 = router.send_envelope(f.mid_b, &f.envelope);
    assert!(matches!(
        out4,
        SendOutcome::AcceptedByPeer {
            route: DeliveryRoute::RelayServer,
            ..
        }
    ));
    assert_eq!(lan.calls(), 3, "到达首次退避时间后应探测一次局域网");
    assert_eq!(relay.calls(), 3);
    let detail = router.route_detail_for(&f.mid_b).unwrap();
    assert_eq!(detail.consecutive_lan_failures, 2);
    assert_eq!(detail.next_lan_probe_at_ms, 16_000);

    // 5. 翻倍后的退避期（now = 12_000 < 16_000）内仍不探测局域网。
    clock.advance_ms(6_000);
    let _ = router.send_envelope(f.mid_b, &f.envelope);
    assert_eq!(lan.calls(), 3);
    assert_eq!(relay.calls(), 4);

    // 6. 局域网恢复且到达探测时间（now = 16_000）-> 探测成功自动无感回切 LanDirect！
    lan.set_outcome(SendOutcome::AcceptedByPeer {
        route: DeliveryRoute::LanDirect,
        receipt: f.receipt_b.clone(),
    });
    clock.advance_ms(4_000); // now = 16_000
    let out6 = router.send_envelope(f.mid_b, &f.envelope);
    assert!(matches!(
        out6,
        SendOutcome::AcceptedByPeer {
            route: DeliveryRoute::LanDirect,
            ..
        }
    ));
    assert_eq!(
        router.route_state_for(&f.mid_b),
        Some(DeliveryRoute::LanDirect)
    );
    assert_eq!(lan.calls(), 4);
    assert_eq!(relay.calls(), 4, "回切局域网成功后不应再走中转");
    assert_eq!(
        router
            .route_detail_for(&f.mid_b)
            .unwrap()
            .consecutive_lan_failures,
        0
    );

    // 7. 验证逐目标路由完全隔离：目标 C 独立走局域网不受目标 B 历史影响。
    lan.set_outcome(SendOutcome::AcceptedByPeer {
        route: DeliveryRoute::LanDirect,
        receipt: f.receipt_c.clone(),
    });
    let out_c = router.send_envelope(f.mid_c, &f.envelope);
    assert!(matches!(
        out_c,
        SendOutcome::AcceptedByPeer {
            route: DeliveryRoute::LanDirect,
            ..
        }
    ));
    assert_eq!(
        router.route_state_for(&f.mid_c),
        Some(DeliveryRoute::LanDirect)
    );
}

#[test]
fn hybrid_router_security_blocked_never_falls_back_to_relay() {
    let clock = Arc::new(FakeClock::new(10_000));
    let f = build_routing_fixture(10_000);

    // 局域网返回安全阻断（例如对端签名校验失败或未授权身份），即使中转完全在线也绝不允许回退。
    let lan = Arc::new(ScriptedTransport::new(SendOutcome::SecurityBlocked(
        "lan_server_signature_invalid".to_string(),
    )));
    let relay = Arc::new(ScriptedTransport::new(SendOutcome::AcceptedByPeer {
        route: DeliveryRoute::RelayServer,
        receipt: f.receipt_b.clone(),
    }));

    let router = HybridTransport::with_clock_and_config(
        Some(lan.clone()),
        None,
        Some(relay.clone()),
        clock.clone(),
        HybridRouterConfig::default(),
    );

    let outcome = router.send_envelope(f.mid_b, &f.envelope);
    assert_eq!(
        outcome,
        SendOutcome::SecurityBlocked("lan_server_signature_invalid".to_string())
    );
    assert_eq!(lan.calls(), 1);
    assert_eq!(relay.calls(), 0, "安全阻断绝对禁止回退到远程中转通道");

    // 同样验证：局域网不可达时若 P2P 预留槽位返回 SecurityBlocked，也绝不能回退中转。
    let lan_down = Arc::new(ScriptedTransport::new(SendOutcome::NetworkRetryable(
        "lan_offline".to_string(),
    )));
    let p2p_blocked = Arc::new(ScriptedTransport::new(SendOutcome::SecurityBlocked(
        "p2p_identity_mismatch".to_string(),
    )));
    let relay_unused = Arc::new(ScriptedTransport::new(SendOutcome::StagedOnServer));

    let router2 = HybridTransport::with_clock_and_config(
        Some(lan_down),
        Some(p2p_blocked),
        Some(relay_unused.clone()),
        clock,
        HybridRouterConfig::default(),
    );
    let out2 = router2.send_envelope(f.mid_b, &f.envelope);
    assert_eq!(
        out2,
        SendOutcome::SecurityBlocked("p2p_identity_mismatch".to_string())
    );
    assert_eq!(relay_unused.calls(), 0, "P2P 安全阻断同样严禁回退中转");
}

/// 模拟服务端暂存的认证挑战上下文（含临时 X25519 派生密钥）。
struct PendingChallenge {
    begin: AuthBeginResponse,
    device_id: DeviceId,
    signing_public_key: [u8; 32],
    client_nonce: [u8; 16],
    client_eph_pub: [u8; 32],
    auth_proof_key: [u8; 32],
    session_mac_key: [u8; 32],
}

/// 模拟服务端已建立的活跃会话状态。
#[derive(Clone)]
struct MockSessionRecord {
    device_id: DeviceId,
    session_mac_key: [u8; 32],
}

/// 轻量级内存模拟远程中转服务端状态（严格校验 X25519 + 双向 Ed25519 + 零明文证明 + 全量 PoP HMAC）。
struct MockRelayServerState {
    server_key: ServerIdentityKey,
    /// 可选反代秘密子路径前缀（如 `"/zc-secret"`），模拟跳板机反代剥离前缀场景。
    path_prefix: String,
    expected_password: String,
    challenges: HashMap<[u8; 16], PendingChallenge>,
    sessions: HashMap<String, MockSessionRecord>,
    valid_session_hex: Option<String>,
    staged_items: Vec<BackfillEventItem>,
    blobs: HashMap<String, Vec<u8>>,
    pairing_secrets: HashMap<[u8; 16], [u8; 16]>,
    pairing_items: HashMap<[u8; 16], Vec<PairingRelayItem>>,
    receipts_submitted: usize,
    cancels_submitted: usize,
    ws_reply_receipt: Option<SignedReceipt>,
    auth_begin_calls: usize,
    auth_finish_calls: usize,
    raw_auth_bodies: Vec<Vec<u8>>,
    pop_verified_requests: usize,
    last_backfill_proof: Option<MembershipRecord>,
    ws_bind_proofs: Vec<Option<MembershipRecord>>,
    pairing_grant_auth_count: usize,
    /// 若设置，认证后接口直接返回该 HTTP 状态与错误信封（测试 `clock_skew` / `device_revoked` 等）。
    forced_auth_error: Option<(&'static str, RelayErrorEnvelope)>,
    /// 若设置，`/v1/auth/begin` 或 `/v1/auth/finish` 直接返回该错误。
    forced_handshake_error: Option<(&'static str, RelayErrorEnvelope)>,
}

impl Default for MockRelayServerState {
    fn default() -> Self {
        Self {
            server_key: ServerIdentityKey::generate(),
            path_prefix: String::new(),
            expected_password: String::new(),
            challenges: HashMap::new(),
            sessions: HashMap::new(),
            valid_session_hex: None,
            staged_items: Vec::new(),
            blobs: HashMap::new(),
            pairing_secrets: HashMap::new(),
            pairing_items: HashMap::new(),
            receipts_submitted: 0,
            cancels_submitted: 0,
            ws_reply_receipt: None,
            auth_begin_calls: 0,
            auth_finish_calls: 0,
            raw_auth_bodies: Vec::new(),
            pop_verified_requests: 0,
            last_backfill_proof: None,
            ws_bind_proofs: Vec::new(),
            pairing_grant_auth_count: 0,
            forced_auth_error: None,
            forced_handshake_error: None,
        }
    }
}

fn current_test_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn strip_mock_prefix<'a>(path: &'a str, prefix: &str) -> Option<&'a str> {
    if prefix.is_empty() {
        Some(path)
    } else {
        path.strip_prefix(prefix)
    }
}

/// 严格校验模拟服务端收到的 HTTP/WS 请求头：拒绝 `Origin`，校验会话令牌与 PoP HMAC-SHA256。
fn verify_mock_pop_request(
    guard: &mut MockRelayServerState,
    method: &str,
    canonical_path: &str,
    headers: &HashMap<String, String>,
    body_sha256: &[u8; 32],
) -> Result<MockSessionRecord, (&'static str, Vec<u8>)> {
    if headers.contains_key("origin") {
        let mut out = Vec::new();
        ciborium::into_writer(
            &RelayErrorEnvelope {
                code: "origin_forbidden".to_string(),
                retryable: false,
                message: "unexpected origin header".to_string(),
            },
            &mut out,
        )
        .unwrap();
        return Err(("403 Forbidden", out));
    }
    if let Some((status, ref env)) = guard.forced_auth_error {
        let mut out = Vec::new();
        ciborium::into_writer(env, &mut out).unwrap();
        return Err((status, out));
    }
    let Some(token_hex) = headers.get(HEADER_SESSION_TOKEN) else {
        return Err(("401 Unauthorized", Vec::new()));
    };
    let Some(sess) = guard.sessions.get(token_hex).cloned() else {
        return Err(("401 Unauthorized", Vec::new()));
    };
    let Some(ts_ms) = headers
        .get(HEADER_POP_TIMESTAMP)
        .and_then(|v| v.parse::<u64>().ok())
    else {
        return Err(("401 Unauthorized", Vec::new()));
    };
    let now_ms = current_test_unix_ms();
    if now_ms.abs_diff(ts_ms) > POP_CLOCK_SKEW_WINDOW_MS {
        let mut out = Vec::new();
        ciborium::into_writer(
            &RelayErrorEnvelope {
                code: "clock_skew".to_string(),
                retryable: false,
                message: "timestamp out of window".to_string(),
            },
            &mut out,
        )
        .unwrap();
        return Err(("401 Unauthorized", out));
    }
    let Some(mac_bytes) = headers
        .get(HEADER_POP_MAC)
        .and_then(|v| hex::decode(v).ok())
        .filter(|b| b.len() == 32)
    else {
        return Err(("401 Unauthorized", Vec::new()));
    };
    let mut mac = [0u8; 32];
    mac.copy_from_slice(&mac_bytes);
    let extra_digest = compute_extra_headers_digest(
        headers.get(HEADER_UPLOAD_TOKEN).map(String::as_str),
        headers.get(HEADER_TARGET_MEMBERSHIP).map(String::as_str),
        headers.get(HEADER_EVENT_ID).map(String::as_str),
    );
    if !verify_request_pop_mac(
        &sess.session_mac_key,
        method,
        canonical_path,
        ts_ms,
        body_sha256,
        &extra_digest,
        &mac,
    ) {
        return Err(("401 Unauthorized", Vec::new()));
    }
    guard.pop_verified_requests += 1;
    Ok(sess)
}

/// 解析原始 HTTP 头部文本，提取请求行方法、路径与小写请求头映射。
fn parse_raw_http_head(head_text: &str) -> Option<(String, String, HashMap<String, String>)> {
    let mut lines = head_text.lines();
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    Some((method, path, headers))
}

/// 启动一个仅监听 `127.0.0.1:0` 的轻量模拟 HTTP + WS 中转服务，用于端到端零信任协议闭环验证。
async fn start_mock_relay_server(
    state: Arc<Mutex<MockRelayServerState>>,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .expect("绑定模拟中转端口应成功");
    let addr = listener.local_addr().unwrap();

    let handle = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                // 先窥视首行判断是否为 WebSocket 升级请求。
                let mut peek_buf = vec![0u8; 4096];
                let Ok(n) = stream.peek(&mut peek_buf).await else {
                    return;
                };
                let head_str = String::from_utf8_lossy(&peek_buf[..n]).to_string();
                let prefix = st.lock().unwrap().path_prefix.clone();
                let expected_ws_prefix = format!("GET {prefix}{PATH_WS}");
                if head_str.starts_with(&expected_ws_prefix)
                    && head_str.to_ascii_lowercase().contains("upgrade: websocket")
                {
                    // 在升级前先严格校验 WS 握手请求的 PoP HMAC（使用规范路径 `/v1/ws`）。
                    if let Some((_, raw_path, ws_headers)) = parse_raw_http_head(&head_str) {
                        let pop_res = {
                            let mut guard = st.lock().unwrap();
                            let canonical = strip_mock_prefix(&raw_path, &guard.path_prefix)
                                .unwrap_or(&raw_path)
                                .to_string();
                            verify_mock_pop_request(
                                &mut guard,
                                "GET",
                                &canonical,
                                &ws_headers,
                                &sha256(&[]),
                            )
                        };
                        if let Err((status, err_body)) = pop_res {
                            let _ = stream.read(&mut peek_buf[..n]).await;
                            let hdr = format!(
                                "HTTP/1.1 {status}\r\nContent-Type: application/cbor\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                err_body.len()
                            );
                            let _ = stream.write_all(hdr.as_bytes()).await;
                            let _ = stream.write_all(&err_body).await;
                            let _ = stream.flush().await;
                            let _ = stream.shutdown().await;
                            return;
                        }
                    }

                    let Ok(mut ws) = accept_async(stream).await else {
                        return;
                    };
                    while let Some(Ok(msg)) = ws.next().await {
                        if let WsMessage::Binary(bytes) = msg {
                            let Ok(frame) =
                                ciborium::from_reader::<RelayWsFrame, _>(bytes.as_slice())
                            else {
                                break;
                            };
                            match frame {
                                RelayWsFrame::BindRoute {
                                    membership_id,
                                    membership_proof,
                                    ..
                                } => {
                                    st.lock().unwrap().ws_bind_proofs.push(membership_proof);
                                    let mut out = Vec::new();
                                    ciborium::into_writer(
                                        &RelayWsFrame::RouteBound { membership_id },
                                        &mut out,
                                    )
                                    .unwrap();
                                    let _ = ws.send(WsMessage::Binary(out)).await;
                                }
                                RelayWsFrame::DeliverEnvelope {
                                    target_membership_id,
                                    descriptor,
                                    ..
                                } => {
                                    let maybe_receipt = st.lock().unwrap().ws_reply_receipt.clone();
                                    let reply = match maybe_receipt {
                                        Some(receipt) => RelayWsFrame::Receipt {
                                            to_membership_id: descriptor.source_membership_id,
                                            receipt,
                                        },
                                        None => RelayWsFrame::TargetOffline {
                                            event_id: descriptor.event_id,
                                            target_membership_id,
                                        },
                                    };
                                    let mut out = Vec::new();
                                    ciborium::into_writer(&reply, &mut out).unwrap();
                                    let _ = ws.send(WsMessage::Binary(out)).await;
                                }
                                _ => {}
                            }
                        }
                    }
                    return;
                }

                // 简单 HTTP/1.1 单连接读取并处理 CBOR / 二进制请求。
                if let Some((method, path, headers, body)) = read_http_request(&mut stream).await {
                    let (status, resp_body) =
                        handle_mock_http(&st, &method, &path, &headers, &body);
                    let header = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/cbor\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp_body.len()
                    );
                    if stream.write_all(header.as_bytes()).await.is_ok()
                        && stream.write_all(&resp_body).await.is_ok()
                    {
                        let _ = stream.flush().await;
                        let _ = stream.shutdown().await;
                    }
                }
            });
        }
    });

    (addr, handle)
}

async fn read_http_request(
    stream: &mut tokio::net::TcpStream,
) -> Option<(String, String, HashMap<String, String>, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end;
    loop {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }
    let header_text = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let (method, path, headers) = parse_raw_http_head(&header_text)?;
    let content_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);

    let mut body = buf[header_end..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_len);
    Some((method, path, headers, body))
}

fn handle_mock_http(
    state: &Arc<Mutex<MockRelayServerState>>,
    method: &str,
    raw_path: &str,
    headers: &HashMap<String, String>,
    body: &[u8],
) -> (&'static str, Vec<u8>) {
    let mut guard = state.lock().unwrap();
    let mut out = Vec::new();

    let Some(path) = strip_mock_prefix(raw_path, &guard.path_prefix).map(str::to_string) else {
        return ("404 Not Found", Vec::new());
    };
    let path = path.as_str();

    if method == "POST" && path == PATH_AUTH_BEGIN {
        guard.auth_begin_calls += 1;
        guard.raw_auth_bodies.push(body.to_vec());
        if let Some((status, ref env)) = guard.forced_handshake_error {
            ciborium::into_writer(env, &mut out).unwrap();
            return (status, out);
        }
        let req: AuthBeginRequest = ciborium::from_reader(body).unwrap();
        if req.protocol != PROTOCOL_VERSION {
            return ("401 Unauthorized", Vec::new());
        }
        let challenge_id = random_bytes::<16>();
        let server_nonce = random_bytes::<32>();
        let server_eph = EphemeralX25519Key::generate();
        let server_eph_pub = server_eph.public_bytes();
        let server_identity_pub = guard.server_key.public_key_bytes();
        let issued_at_ms = current_test_unix_ms();
        let expires_at_ms = issued_at_ms + 60_000;
        let shared = server_eph.diffie_hellman(&req.client_eph_pub).unwrap();
        let auth_keys = derive_relay_auth_keys(
            &shared,
            &challenge_id,
            &req.client_nonce,
            &server_nonce,
            &req.client_eph_pub,
            &server_eph_pub,
            &req.identity.device_id,
            &server_identity_pub,
        )
        .unwrap();
        let server_transcript = ServerAuthChallengeTranscript {
            protocol: PROTOCOL_VERSION.to_string(),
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
            &guard.server_key.signing_key(),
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
        guard.challenges.insert(
            resp.challenge_id,
            PendingChallenge {
                begin: resp.clone(),
                device_id: DeviceId(req.identity.device_id),
                signing_public_key: req.identity.signing_public_key,
                client_nonce: req.client_nonce,
                client_eph_pub: req.client_eph_pub,
                auth_proof_key: auth_keys.auth_proof_key,
                session_mac_key: auth_keys.session_mac_key,
            },
        );
        ciborium::into_writer(&resp, &mut out).unwrap();
        return ("200 OK", out);
    }

    if method == "POST" && path == PATH_AUTH_FINISH {
        guard.auth_finish_calls += 1;
        guard.raw_auth_bodies.push(body.to_vec());
        let req: AuthFinishRequest = ciborium::from_reader(body).unwrap();
        let Some(PendingChallenge {
            begin,
            device_id: dev_id,
            signing_public_key: pub_key,
            client_nonce,
            client_eph_pub,
            auth_proof_key,
            session_mac_key,
        }) = guard.challenges.remove(&req.challenge_id)
        else {
            return ("401 Unauthorized", Vec::new());
        };
        let transcript = AuthChallengeTranscript {
            protocol: PROTOCOL_VERSION.to_string(),
            challenge_id: begin.challenge_id,
            server_nonce: begin.server_nonce,
            client_nonce,
            client_eph_pub,
            server_eph_pub: begin.server_eph_pub,
            device_id: dev_id,
            server_identity_pub: begin.server_identity_pub,
            issued_at_ms: begin.issued_at_ms,
            expires_at_ms: begin.expires_at_ms,
        };
        if verify_canonical(
            &pub_key,
            "auth-challenge",
            "device",
            &transcript,
            &req.signature.0,
        )
        .is_err()
        {
            return ("401 Unauthorized", Vec::new());
        }
        match (&req.credential_kind, req.credential_proof.as_deref()) {
            (AuthCredentialKind::PairingGrant { pairing_id }, Some(proof)) if proof.len() == 32 => {
                let Some(secret) = guard.pairing_secrets.get(pairing_id).copied() else {
                    return ("401 Unauthorized", Vec::new());
                };
                let mut arr = [0u8; 32];
                arr.copy_from_slice(proof);
                if !verify_pairing_grant_proof(&auth_proof_key, pairing_id, &secret, &arr) {
                    return ("401 Unauthorized", Vec::new());
                }
                guard.pairing_grant_auth_count += 1;
            }
            (AuthCredentialKind::SecretProof, Some(proof)) if proof.len() == 32 => {
                let expected_hash = hash_relay_credential(&guard.expected_password);
                let mut arr = [0u8; 32];
                arr.copy_from_slice(proof);
                if !verify_credential_proof(&auth_proof_key, &expected_hash, &arr) {
                    return ("401 Unauthorized", Vec::new());
                }
            }
            (AuthCredentialKind::None, None) if guard.expected_password.is_empty() => {}
            _ => return ("401 Unauthorized", Vec::new()),
        }
        let token = random_bytes::<16>();
        let token_hex = hex::encode(token);
        guard.valid_session_hex = Some(token_hex.clone());
        guard.sessions.insert(
            token_hex,
            MockSessionRecord {
                device_id: dev_id,
                session_mac_key,
            },
        );
        let resp = AuthFinishResponse {
            session_token: token,
            expires_at_ms: 4_000_000_000_000,
            server_capabilities: ServerCapabilities {
                max_relay_file_bytes: 32 * 1024 * 1024,
                udp_stun_addr: None,
                auth_mode: "allowlist".to_string(),
                device_enrolled: true,
            },
        };
        ciborium::into_writer(&resp, &mut out).unwrap();
        return ("200 OK", out);
    }

    // 除认证握手外，其余全部接口强制校验 PoP HMAC。
    let pop_body_sha256 =
        if let Some(digest_hex) = path.strip_prefix(&format!("{PATH_BLOBS_PREFIX}/")) {
            if method == "PUT" {
                let mut arr = [0u8; 32];
                if let Ok(decoded) = hex::decode(digest_hex) {
                    if decoded.len() == 32 {
                        arr.copy_from_slice(&decoded);
                    }
                }
                arr
            } else {
                sha256(&[])
            }
        } else if method == "GET" {
            sha256(&[])
        } else {
            sha256(body)
        };
    let sess = match verify_mock_pop_request(&mut guard, method, path, headers, &pop_body_sha256) {
        Ok(s) => s,
        Err(err) => return err,
    };

    if method == "POST" && path == PATH_EVENTS_STAGE {
        let req: StageEventRequest = ciborium::from_reader(body).unwrap();
        let digest_hex = req.descriptor.ciphertext_digest.to_hex();
        let already = guard.blobs.contains_key(&digest_hex);
        let seq = (guard.staged_items.len() + 1) as u64;
        guard.staged_items.push(BackfillEventItem {
            server_seq: seq,
            descriptor: req.descriptor.clone(),
            staging_expires_at_ms: req.descriptor.expires_at_ms,
        });
        let resp = StageEventResponse {
            upload_token: "mock-upload-token".to_string(),
            blob_already_present: already,
            staging_expires_at_ms: req.descriptor.expires_at_ms,
        };
        ciborium::into_writer(&resp, &mut out).unwrap();
        return ("200 OK", out);
    }

    if let Some(digest_hex) = path.strip_prefix(&format!("{PATH_BLOBS_PREFIX}/")) {
        if method == "PUT" {
            guard.blobs.insert(digest_hex.to_string(), body.to_vec());
            return ("204 No Content", Vec::new());
        }
        if method == "GET" {
            if let Some(blob) = guard.blobs.get(digest_hex) {
                return ("200 OK", blob.clone());
            }
            return ("404 Not Found", Vec::new());
        }
    }

    if method == "POST" && path == PATH_BACKFILL_LIST {
        let req: BackfillQueryRequest = ciborium::from_reader(body).unwrap();
        guard.last_backfill_proof = req.membership_proof;
        let items: Vec<BackfillEventItem> = guard
            .staged_items
            .iter()
            .filter(|i| {
                i.server_seq > req.after_seq
                    && i.descriptor.targets.contains(&req.target_membership_id)
            })
            .take(req.limit)
            .cloned()
            .collect();
        let resp = BackfillQueryResponse {
            items,
            has_more: false,
        };
        ciborium::into_writer(&resp, &mut out).unwrap();
        return ("200 OK", out);
    }

    if method == "POST" && path == PATH_RECEIPTS {
        let receipt: SignedReceipt = ciborium::from_reader(body).unwrap();
        guard.receipts_submitted += 1;
        let resp = ReceiptAckResponse {
            op_id: receipt.op_id,
            accepted: true,
        };
        ciborium::into_writer(&resp, &mut out).unwrap();
        return ("200 OK", out);
    }

    if method == "POST" && path == PATH_CANCEL {
        let cancel: SignedCancel = ciborium::from_reader(body).unwrap();
        guard.cancels_submitted += 1;
        let resp = CancelAckResponse {
            op_id: cancel.op_id,
            canceled_staged_tasks: 1,
        };
        ciborium::into_writer(&resp, &mut out).unwrap();
        return ("200 OK", out);
    }

    if method == "POST" && path == PATH_PAIRING_CREATE {
        let req: PairingCreateRequest = ciborium::from_reader(body).unwrap();
        let pairing_id = random_bytes::<16>();
        let pairing_secret = random_bytes::<16>();
        guard.pairing_secrets.insert(pairing_id, pairing_secret);
        guard.pairing_items.insert(pairing_id, Vec::new());
        let resp = PairingCreateResponse {
            pairing_id,
            pairing_secret,
            short_code: "654321".to_string(),
            expires_at_ms: current_test_unix_ms() + req.ttl_ms,
        };
        ciborium::into_writer(&resp, &mut out).unwrap();
        return ("200 OK", out);
    }

    if method == "POST" && path == PATH_PAIRING_EXCHANGE {
        let req: PairingExchangeRequest = ciborium::from_reader(body).unwrap();
        if guard.pairing_secrets.get(&req.pairing_id) != Some(&req.pairing_secret) {
            return ("403 Forbidden", Vec::new());
        }
        let list = guard.pairing_items.entry(req.pairing_id).or_default();
        if let Some(payload) = req.outbound_payload {
            let seq = (list.len() + 1) as u64;
            list.push(PairingRelayItem {
                seq,
                sender_device_id: sess.device_id,
                payload,
            });
        }
        let items: Vec<PairingRelayItem> = list
            .iter()
            .filter(|i| i.seq > req.after_seq)
            .cloned()
            .collect();
        ciborium::into_writer(&PairingExchangeResponse { items }, &mut out).unwrap();
        return ("200 OK", out);
    }

    ("404 Not Found", Vec::new())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_client_auth_stage_backfill_and_ws_transport_flow() {
    let f = build_routing_fixture(1_700_000_200_000);
    let server_state = Arc::new(Mutex::new(MockRelayServerState {
        expected_password: "instance-secret-pass".to_string(),
        ..Default::default()
    }));
    let (addr, server_task) = start_mock_relay_server(Arc::clone(&server_state)).await;

    let cfg = RelayClientConfig {
        request_timeout_ms: 5_000,
        ..RelayClientConfig::new(format!("http://{addr}"), "instance-secret-pass")
    };
    // 确认配置 Debug 输出绝不泄露实例密码。
    let debug_cfg = format!("{cfg:?}");
    assert!(!debug_cfg.contains("instance-secret-pass"));
    assert!(debug_cfg.contains("[REDACTED]"));

    let client = Arc::new(RelayClient::new(cfg, Arc::clone(&f.keys_a)).unwrap());

    // 1. 两步 Ed25519 挑战认证。
    let session = client.authenticate().await.expect("两步挑战认证应成功");
    assert_eq!(
        server_state.lock().unwrap().valid_session_hex.as_deref(),
        Some(session.token_hex().as_str())
    );

    // 2. RelayTransport 在线 WS 目标离线 -> 自动转 /v1/events/stage 并返回 StagedOnServer。
    let relay_transport = RelayTransport::new(Arc::clone(&client), Handle::current())
        .with_ws_receipt_wait(Duration::from_secs(2));
    relay_transport
        .connect_ws(
            f.group_id,
            f.mid_a,
            RelayInboundHandlers {
                on_envelope: Arc::new(|_, _| {
                    Err(zclip_core::PeerDispatchError::Retryable(
                        "unused".to_string(),
                    ))
                }),
                on_membership: None,
                on_cancel: None,
                on_p2p_signal: None,
            },
        )
        .await
        .expect("WS 连接与 BindRoute 应成功");

    let staged_outcome = relay_transport.send_envelope(f.mid_b, &f.envelope);
    assert_eq!(
        staged_outcome,
        SendOutcome::StagedOnServer,
        "目标不在线时中转暂存必须严格返回 StagedOnServer，绝不能冒充已送达"
    );

    // 3. 验证离线补收（/v1/backfill + /v1/blobs/{digest} 及 SHA-256 摘要校验）。
    let (items, has_more) = client
        .fetch_backfill(f.mid_b, 0, 10)
        .await
        .expect("离线补收应成功");
    assert!(!has_more);
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].1.descriptor, f.envelope.descriptor);
    assert_eq!(
        sha256(&items[0].1.ciphertext_body),
        f.envelope.descriptor.ciphertext_digest.0
    );

    // 4. 目标在线时 WS 返回签名回执 -> 准确返回 AcceptedByPeer(RelayServer, receipt)。
    server_state.lock().unwrap().ws_reply_receipt = Some(f.receipt_b.clone());
    let online_outcome = relay_transport.send_envelope(f.mid_b, &f.envelope);
    assert_eq!(
        online_outcome,
        SendOutcome::AcceptedByPeer {
            route: DeliveryRoute::RelayServer,
            receipt: f.receipt_b.clone(),
        }
    );

    // 5. 验证提交回执与精确取消指令。
    let r_ack = client
        .submit_receipt(&f.receipt_b)
        .await
        .expect("提交回执应成功");
    assert!(r_ack.accepted);

    let cancel = SignedCancel::sign(
        &f.envelope.descriptor,
        f.mid_b,
        CancelReason::SourceCancel,
        &f.keys_a,
        1_700_000_200_500,
    )
    .unwrap();
    let c_ack = client.submit_cancel(&cancel).await.expect("提交取消应成功");
    assert_eq!(c_ack.canceled_staged_tasks, 1);

    relay_transport.disconnect_ws();
    server_task.abort();
}

/// 统计各类方法调用次数的可控模拟传输，用于验证冷却退避、控制帧跳过与并发探测防惊群。
struct CountingTransport {
    outcome: Mutex<SendOutcome>,
    broadcast_ok: Mutex<bool>,
    cancel_ok: Mutex<bool>,
    delay: Duration,
    send_calls: AtomicUsize,
    broadcast_calls: AtomicUsize,
    cancel_calls: AtomicUsize,
}

impl CountingTransport {
    fn new(outcome: SendOutcome) -> Self {
        Self {
            outcome: Mutex::new(outcome),
            broadcast_ok: Mutex::new(false),
            cancel_ok: Mutex::new(false),
            delay: Duration::ZERO,
            send_calls: AtomicUsize::new(0),
            broadcast_calls: AtomicUsize::new(0),
            cancel_calls: AtomicUsize::new(0),
        }
    }

    fn with_delay(mut self, delay: Duration) -> Self {
        self.delay = delay;
        self
    }

    fn with_control_ok(self, ok: bool) -> Self {
        *self.broadcast_ok.lock().unwrap() = ok;
        *self.cancel_ok.lock().unwrap() = ok;
        self
    }
}

impl Transport for CountingTransport {
    fn send_envelope(
        &self,
        _target_membership_id: MembershipId,
        _envelope: &EncryptedEnvelope,
    ) -> SendOutcome {
        self.send_calls.fetch_add(1, Ordering::AcqRel);
        if !self.delay.is_zero() {
            std::thread::sleep(self.delay);
        }
        self.outcome.lock().unwrap().clone()
    }

    fn broadcast_membership(
        &self,
        _group_id: GroupId,
        targets: &[MembershipId],
        _records: &[MembershipRecord],
    ) -> usize {
        self.broadcast_calls.fetch_add(1, Ordering::AcqRel);
        if *self.broadcast_ok.lock().unwrap() {
            targets.len()
        } else {
            0
        }
    }

    fn send_cancel(&self, _target_membership_id: MembershipId, _cancel: &SignedCancel) -> bool {
        self.cancel_calls.fetch_add(1, Ordering::AcqRel);
        *self.cancel_ok.lock().unwrap()
    }
}

#[test]
fn hybrid_router_cooldown_without_relay_control_skip_and_probe_anti_thundering_herd() {
    let clock = Arc::new(FakeClock::new(10_000));
    let f = build_routing_fixture(10_000);

    // 1. 无中转（纯 LAN）模式下，LAN 失败后也必须严格遵守指数退避冷却，绝不每次硬撞超时！
    let lan_only = Arc::new(CountingTransport::new(SendOutcome::NetworkRetryable(
        "lan_timeout".to_string(),
    )));
    let router_no_relay = HybridTransport::with_clock_and_config(
        Some(lan_only.clone()),
        None,
        None,
        clock.clone(),
        HybridRouterConfig {
            initial_lan_probe_backoff_ms: 5_000,
            max_lan_probe_backoff_ms: 20_000,
        },
    );

    assert!(matches!(
        router_no_relay.send_envelope(f.mid_b, &f.envelope),
        SendOutcome::NetworkRetryable(_)
    ));
    assert_eq!(lan_only.send_calls.load(Ordering::Acquire), 1);

    // 冷却窗口内（t=12_000 < 15_000）再次发送：绝不能再次触碰 LAN！
    clock.advance_ms(2_000);
    assert!(matches!(
        router_no_relay.send_envelope(f.mid_b, &f.envelope),
        SendOutcome::NetworkRetryable(_)
    ));
    assert_eq!(
        lan_only.send_calls.load(Ordering::Acquire),
        1,
        "无中转场景下冷却期内绝不可重复硬撞 LAN"
    );

    // 2. broadcast_membership 与 send_cancel 必须遵守冷却退避状态，不串行硬等 LAN。
    let lan_down = Arc::new(CountingTransport::new(SendOutcome::NetworkRetryable(
        "lan_down".to_string(),
    )));
    let relay_ok =
        Arc::new(CountingTransport::new(SendOutcome::StagedOnServer).with_control_ok(true));
    let router_ctrl = HybridTransport::with_clock_and_config(
        Some(lan_down.clone()),
        None,
        Some(relay_ok.clone()),
        clock.clone(),
        HybridRouterConfig {
            initial_lan_probe_backoff_ms: 10_000,
            max_lan_probe_backoff_ms: 60_000,
        },
    );
    // 触发一次 LAN 失败进入 10s 冷却。
    assert_eq!(
        router_ctrl.send_envelope(f.mid_b, &f.envelope),
        SendOutcome::StagedOnServer
    );
    assert_eq!(lan_down.send_calls.load(Ordering::Acquire), 1);

    let cancel = SignedCancel::sign(
        &f.envelope.descriptor,
        f.mid_b,
        CancelReason::SourceCancel,
        &f.keys_a,
        12_100,
    )
    .unwrap();
    assert_eq!(
        router_ctrl.broadcast_membership(f.group_id, &[f.mid_b], &[]),
        1
    );
    assert!(router_ctrl.send_cancel(f.mid_b, &cancel));
    assert_eq!(
        lan_down.broadcast_calls.load(Ordering::Acquire),
        0,
        "LAN 处于冷却期时 broadcast_membership 不应串行硬等 LAN"
    );
    assert_eq!(
        lan_down.cancel_calls.load(Ordering::Acquire),
        0,
        "LAN 处于冷却期时 send_cancel 不应串行硬等 LAN"
    );
    assert_eq!(relay_ok.broadcast_calls.load(Ordering::Acquire), 1);
    assert_eq!(relay_ok.cancel_calls.load(Ordering::Acquire), 1);

    // 3. 探测窗口到期防并发惊群：4 个线程同时到达退避到期点，仅允许 1 个线程探测 LAN，失败计数仅 +1！
    let slow_lan = Arc::new(
        CountingTransport::new(SendOutcome::NetworkRetryable("slow_lan".to_string()))
            .with_delay(Duration::from_millis(80)),
    );
    let fast_relay = Arc::new(CountingTransport::new(SendOutcome::StagedOnServer));
    let router_herd = Arc::new(HybridTransport::with_clock_and_config(
        Some(slow_lan.clone()),
        None,
        Some(fast_relay.clone()),
        clock.clone(),
        HybridRouterConfig {
            initial_lan_probe_backoff_ms: 5_000,
            max_lan_probe_backoff_ms: 60_000,
        },
    ));
    // 先触发首次失败（consecutive_lan_failures = 1）。
    assert_eq!(
        router_herd.send_envelope(f.mid_b, &f.envelope),
        SendOutcome::StagedOnServer
    );
    assert_eq!(slow_lan.send_calls.load(Ordering::Acquire), 1);

    // 推进时钟到达探测到期点，4 个线程同时触发 send_envelope。
    clock.advance_ms(5_000);
    let barrier = Arc::new(std::sync::Barrier::new(4));
    let mut handles = Vec::new();
    for _ in 0..4 {
        let r = Arc::clone(&router_herd);
        let b = Arc::clone(&barrier);
        let env = f.envelope.clone();
        let target = f.mid_b;
        handles.push(std::thread::spawn(move || {
            b.wait();
            r.send_envelope(target, &env)
        }));
    }
    for h in handles {
        assert_eq!(h.join().unwrap(), SendOutcome::StagedOnServer);
    }

    assert_eq!(
        slow_lan.send_calls.load(Ordering::Acquire),
        2,
        "探测到期瞬间并发 4 线程仅允许 1 个线程探测 LAN（防惊群）"
    );
    assert_eq!(
        router_herd
            .route_detail_for(&f.mid_b)
            .unwrap()
            .consecutive_lan_failures,
        2,
        "单飞探测失败后连续失败计数只应 +1，绝不能并发叠加为 5"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_single_flight_auth_401_retry_ws_reconnect_and_error_non_collateral() {
    use zclip_protocol::relay::RelayErrorEnvelope;

    let f = build_routing_fixture(1_700_000_300_000);
    let auth_begin_calls = Arc::new(AtomicUsize::new(0));
    let upload_401_injected = Arc::new(AtomicUsize::new(0));
    let download_401_injected = Arc::new(AtomicUsize::new(0));
    let ws_401_injected = Arc::new(AtomicUsize::new(0));
    let ws_conn_count = Arc::new(AtomicUsize::new(0));

    let blobs = Arc::new(Mutex::new(HashMap::<String, Vec<u8>>::new()));
    let valid_token = Arc::new(Mutex::new(String::new()));
    let challenges = Arc::new(Mutex::new(HashMap::<[u8; 16], PendingChallenge>::new()));
    let srv_key = Arc::new(ServerIdentityKey::generate());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let auth_calls_srv = Arc::clone(&auth_begin_calls);
    let up_401_srv = Arc::clone(&upload_401_injected);
    let dl_401_srv = Arc::clone(&download_401_injected);
    let ws_401_srv = Arc::clone(&ws_401_injected);
    let ws_cnt_srv = Arc::clone(&ws_conn_count);
    let blobs_srv = Arc::clone(&blobs);
    let token_srv = Arc::clone(&valid_token);
    let challenges_srv = Arc::clone(&challenges);
    let srv_key_loop = Arc::clone(&srv_key);
    let receipt_srv = f.receipt_b.clone();

    let srv_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let auth_calls = Arc::clone(&auth_calls_srv);
            let up_401 = Arc::clone(&up_401_srv);
            let dl_401 = Arc::clone(&dl_401_srv);
            let ws_401 = Arc::clone(&ws_401_srv);
            let ws_cnt = Arc::clone(&ws_cnt_srv);
            let blobs = Arc::clone(&blobs_srv);
            let token_slot = Arc::clone(&token_srv);
            let challenges = Arc::clone(&challenges_srv);
            let srv_key_conn = Arc::clone(&srv_key_loop);
            let receipt_reply = receipt_srv.clone();

            tokio::spawn(async move {
                let mut peek = [0u8; 2048];
                let Ok(n) = stream.peek(&mut peek).await else {
                    return;
                };
                let head = String::from_utf8_lossy(&peek[..n]);
                if head.starts_with(&format!("GET {PATH_WS}"))
                    && head.to_ascii_lowercase().contains("upgrade: websocket")
                {
                    // 第 1 次 WS 握手故意返回 HTTP 401，验证 connect_ws 自动刷新令牌并重试！
                    if ws_401.fetch_add(1, Ordering::AcqRel) == 0 {
                        // Windows Winsock 在接收缓冲区存在未读字节时关闭套接字会发出 TCP RST (10054)，先消费已窥视请求头再回 401。
                        let _ = stream.read(&mut peek[..n]).await;
                        let _ = stream
                            .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                        let _ = stream.flush().await;
                        let _ = stream.shutdown().await;
                        return;
                    }

                    let conn_idx = ws_cnt.fetch_add(1, Ordering::AcqRel);
                    let Ok(mut ws) = accept_async(stream).await else {
                        return;
                    };
                    while let Some(Ok(msg)) = ws.next().await {
                        if let WsMessage::Binary(bytes) = msg {
                            let Ok(frame) =
                                ciborium::from_reader::<RelayWsFrame, _>(bytes.as_slice())
                            else {
                                break;
                            };
                            match frame {
                                RelayWsFrame::BindRoute { membership_id, .. } => {
                                    let mut out = Vec::new();
                                    ciborium::into_writer(
                                        &RelayWsFrame::RouteBound { membership_id },
                                        &mut out,
                                    )
                                    .unwrap();
                                    let _ = ws.send(WsMessage::Binary(out)).await;
                                    // 第 1 条真实 WS 绑定成功后 80ms 强制断开，触发客户端指数退避自动重连！
                                    if conn_idx == 0 {
                                        tokio::time::sleep(Duration::from_millis(80)).await;
                                        let _ = ws.close(None).await;
                                        break;
                                    }
                                }
                                RelayWsFrame::DeliverEnvelope { descriptor, .. } => {
                                    // 先推送一条无关的不可重试通用 Error 帧，验证绝不连坐误杀在途回执！
                                    let mut err_buf = Vec::new();
                                    ciborium::into_writer(
                                        &RelayWsFrame::Error(RelayErrorEnvelope {
                                            code: "unrelated_generic_error".to_string(),
                                            retryable: false,
                                            message: "ignore me".to_string(),
                                        }),
                                        &mut err_buf,
                                    )
                                    .unwrap();
                                    let _ = ws.send(WsMessage::Binary(err_buf)).await;

                                    tokio::time::sleep(Duration::from_millis(25)).await;
                                    let mut ok_buf = Vec::new();
                                    ciborium::into_writer(
                                        &RelayWsFrame::Receipt {
                                            to_membership_id: descriptor.source_membership_id,
                                            receipt: receipt_reply.clone(),
                                        },
                                        &mut ok_buf,
                                    )
                                    .unwrap();
                                    let _ = ws.send(WsMessage::Binary(ok_buf)).await;
                                }
                                _ => {}
                            }
                        }
                    }
                    return;
                }

                if let Some((method, path, _headers, body)) = read_http_request(&mut stream).await {
                    let mut out = Vec::new();
                    let (status, resp_body) = if method == "POST" && path == PATH_AUTH_BEGIN {
                        auth_calls.fetch_add(1, Ordering::AcqRel);
                        // 故意延迟 40ms 放大并发窗口，验证 8 并发 ensure_session 只触发 1 次认证。
                        tokio::time::sleep(Duration::from_millis(40)).await;
                        let req: AuthBeginRequest = ciborium::from_reader(body.as_slice()).unwrap();
                        let challenge_id = random_bytes::<16>();
                        let server_nonce = random_bytes::<32>();
                        let server_eph = EphemeralX25519Key::generate();
                        let server_eph_pub = server_eph.public_bytes();
                        let server_identity_pub = srv_key_conn.public_key_bytes();
                        let issued_at_ms = current_test_unix_ms();
                        let expires_at_ms = issued_at_ms + 60_000;
                        let shared = server_eph.diffie_hellman(&req.client_eph_pub).unwrap();
                        let auth_keys = derive_relay_auth_keys(
                            &shared,
                            &challenge_id,
                            &req.client_nonce,
                            &server_nonce,
                            &req.client_eph_pub,
                            &server_eph_pub,
                            &req.identity.device_id,
                            &server_identity_pub,
                        )
                        .unwrap();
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
                            &srv_key_conn.signing_key(),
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
                        challenges.lock().unwrap().insert(
                            resp.challenge_id,
                            PendingChallenge {
                                begin: resp.clone(),
                                device_id: DeviceId(req.identity.device_id),
                                signing_public_key: req.identity.signing_public_key,
                                client_nonce: req.client_nonce,
                                client_eph_pub: req.client_eph_pub,
                                auth_proof_key: auth_keys.auth_proof_key,
                                session_mac_key: auth_keys.session_mac_key,
                            },
                        );
                        ciborium::into_writer(&resp, &mut out).unwrap();
                        ("200 OK", out)
                    } else if method == "POST" && path == PATH_AUTH_FINISH {
                        let req: AuthFinishRequest =
                            ciborium::from_reader(body.as_slice()).unwrap();
                        let _ = challenges.lock().unwrap().remove(&req.challenge_id);
                        let tok = random_bytes::<16>();
                        *token_slot.lock().unwrap() = hex::encode(tok);
                        ciborium::into_writer(
                            &AuthFinishResponse {
                                session_token: tok,
                                expires_at_ms: 4_000_000_000_000,
                                server_capabilities: ServerCapabilities {
                                    max_relay_file_bytes: 32 * 1024 * 1024,
                                    udp_stun_addr: None,
                                    auth_mode: "password".to_string(),
                                    device_enrolled: true,
                                },
                            },
                            &mut out,
                        )
                        .unwrap();
                        ("200 OK", out)
                    } else if let Some(digest_hex) =
                        path.strip_prefix(&format!("{PATH_BLOBS_PREFIX}/"))
                    {
                        if method == "PUT" {
                            if up_401.fetch_add(1, Ordering::AcqRel) == 0 {
                                ("401 Unauthorized", Vec::new())
                            } else {
                                blobs.lock().unwrap().insert(digest_hex.to_string(), body);
                                ("204 No Content", Vec::new())
                            }
                        } else if method == "GET" {
                            if dl_401.fetch_add(1, Ordering::AcqRel) == 0 {
                                ("401 Unauthorized", Vec::new())
                            } else if let Some(b) = blobs.lock().unwrap().get(digest_hex) {
                                ("200 OK", b.clone())
                            } else {
                                ("404 Not Found", Vec::new())
                            }
                        } else {
                            ("405 Method Not Allowed", Vec::new())
                        }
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

    // 1. 8 个并发 ensure_session 必须单飞只触发 1 次认证！
    let mut futs = Vec::new();
    for _ in 0..8 {
        let c = Arc::clone(&client);
        futs.push(tokio::spawn(
            async move { c.ensure_session().await.unwrap() },
        ));
    }
    for fut in futs {
        let _ = fut.await.unwrap();
    }
    assert_eq!(
        auth_begin_calls.load(Ordering::Acquire),
        1,
        "并发 ensure_session 必须单飞去重，只认证 1 次"
    );

    // 2. upload_blob 与 download_file_chunk 遇到 401 自动刷新会话并重试成功！
    let blob_data = b"blob-payload-with-401-retry".to_vec();
    let blob_digest = zclip_protocol::types::Digest32(sha256(&blob_data));
    client
        .upload_blob(&blob_digest, "tok", &blob_data)
        .await
        .expect("upload_blob 遇 401 应自动刷新并成功");
    let got = client
        .download_file_chunk(f.mid_b, f.envelope.descriptor.event_id, blob_digest)
        .await
        .expect("download_file_chunk 遇 401 应自动刷新并成功");
    assert_eq!(got, blob_data);

    // 3. RelayTransport WS 未连时 broadcast_membership 返回 0；握手遇 401 自动刷新；断线自动重连触发回调；
    //    且重连后收到通用 Error 帧绝不连坐误杀在途 DeliverEnvelope！
    let reconnected_hits = Arc::new(AtomicUsize::new(0));
    let reconnected_cb_hits = Arc::clone(&reconnected_hits);
    let transport = RelayTransport::new(Arc::clone(&client), Handle::current())
        .with_ws_receipt_wait(Duration::from_secs(2))
        .with_ws_reconnect_backoff(Duration::from_millis(40), Duration::from_millis(200))
        .with_on_reconnected(Arc::new(move || {
            reconnected_cb_hits.fetch_add(1, Ordering::AcqRel);
        }));

    assert_eq!(
        transport.broadcast_membership(f.group_id, &[f.mid_b], &[]),
        0,
        "WS 未连接时 broadcast_membership 必须返回 0"
    );

    transport
        .connect_ws(f.group_id, f.mid_a, RelayInboundHandlers::default())
        .await
        .expect("WS 首次握手遇 401 应自动刷新并建链成功");

    // 等待第 1 条连接被服务端强制断开并由后台协程自动重连至第 2 条连接！
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while reconnected_hits.load(Ordering::Acquire) < 1 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "等待 WS 断线自动重连并触发 on_reconnected 回调超时"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(transport.is_ws_connected());
    assert!(ws_conn_count.load(Ordering::Acquire) >= 2);
    assert_eq!(
        transport.broadcast_membership(f.group_id, &[f.mid_b], &[]),
        1,
        "WS 在线时 broadcast_membership 应成功入队并返回目标数"
    );

    // 验证通用 Error 帧不会连坐误杀在途回执。
    let outcome = transport.send_envelope(f.mid_b, &f.envelope);
    assert_eq!(
        outcome,
        SendOutcome::AcceptedByPeer {
            route: DeliveryRoute::RelayServer,
            receipt: f.receipt_b.clone(),
        },
        "通用 Error 帧绝不可连坐取消无关在途投递"
    );

    transport.disconnect_ws();
    assert!(!transport.is_ws_connected());
    srv_task.abort();
}

/// 1. 验证 1-RTT X25519 + 双向 Ed25519 + 零明文证明 + 全量 PoP HMAC（含反代秘密子路径 `/zc-secret` 与成员归属证明透传）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn zero_trust_auth_pop_hmac_subpath_and_membership_proof_passthrough() {
    let f = build_routing_fixture(1_700_000_300_000);
    let secret_pass = "zc_enroll_super_secret_never_on_wire_987654";
    let server_state = Arc::new(Mutex::new(MockRelayServerState {
        path_prefix: "/zc-secret".to_string(),
        expected_password: secret_pass.to_string(),
        ..Default::default()
    }));
    let expected_server_fp = server_state.lock().unwrap().server_key.short_fingerprint();
    let (addr, server_task) = start_mock_relay_server(Arc::clone(&server_state)).await;

    let mut cfg = RelayClientConfig::new(format!("http://{addr}/zc-secret"), secret_pass);
    cfg.request_timeout_ms = 5_000;
    cfg.device_label = Some("MacBook-Pro".to_string());
    let client = Arc::new(RelayClient::new(cfg, Arc::clone(&f.keys_a)).unwrap());

    // 1) 执行 1-RTT 零信任握手，断言报文内绝不出现任何明文密码字节，且会话 Debug 严格脱敏。
    let session = client
        .authenticate()
        .await
        .expect("反代子路径零信任认证应成功");
    assert_eq!(session.server_fingerprint(), expected_server_fp);
    assert!(session.server_capabilities.device_enrolled);
    let sess_dbg = format!("{session:?}");
    assert!(sess_dbg.contains("[REDACTED]"));
    assert!(!sess_dbg.contains(&hex::encode(*session.session_mac_key)));
    assert!(!sess_dbg.contains(&session.token_hex()));

    {
        let guard = server_state.lock().unwrap();
        assert_eq!(guard.auth_begin_calls, 1);
        assert_eq!(guard.auth_finish_calls, 1);
        for raw in &guard.raw_auth_bodies {
            assert!(
                !raw.windows(secret_pass.len())
                    .any(|w| w == secret_pass.as_bytes()),
                "认证请求体严禁包含任何明文密码或注册码字节"
            );
        }
    }

    // 2) 全量请求经反代子路径 `/zc-secret/v1/...` 发出，服务端剥离前缀后用 `/v1/...` 验算 PoP 全部通过。
    let proof_record =
        MembershipRecord::create_genesis(&f.keys_a, "Mac-Proof", 1_700_000_300_000).unwrap();
    let transport = RelayTransport::new(Arc::clone(&client), Handle::current())
        .with_membership_proof(Some(proof_record.clone()))
        .with_ws_receipt_wait(Duration::from_secs(2));
    transport
        .connect_ws(f.group_id, f.mid_a, RelayInboundHandlers::default())
        .await
        .expect("带反代子路径的 WS PoP 握手与 BindRoute 应成功");

    // 验证 rebind_membership_with_proof 更新并发送最新 membership_proof。
    transport
        .rebind_membership_with_proof(f.group_id, f.mid_a, Some(proof_record.clone()))
        .await
        .expect("在线重新绑定路由应成功");
    tokio::time::sleep(Duration::from_millis(40)).await;

    // 触发离线暂存（POST /v1/events/stage + PUT /v1/blobs/{digest}）与带归属证明的补收（POST /v1/backfill + GET /v1/blobs/{digest}）。
    assert_eq!(
        transport.send_envelope(f.mid_b, &f.envelope),
        SendOutcome::StagedOnServer
    );
    let (items, _) = client
        .fetch_backfill_with_proof(f.mid_b, 0, 10, Some(proof_record.clone()))
        .await
        .expect("带 membership_proof 的离线补收与 PoP 下载应成功");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].1.descriptor, f.envelope.descriptor);

    {
        let guard = server_state.lock().unwrap();
        // WS 升级 + events/stage + upload_blob + backfill + download_blob 均通过 PoP 校验。
        assert!(guard.pop_verified_requests >= 5);
        assert_eq!(guard.last_backfill_proof.as_ref(), Some(&proof_record));
        assert!(guard.ws_bind_proofs.len() >= 2);
        assert_eq!(guard.ws_bind_proofs[0].as_ref(), Some(&proof_record));
        assert_eq!(guard.ws_bind_proofs[1].as_ref(), Some(&proof_record));
    }

    transport.disconnect_ws();
    server_task.abort();
}

/// 2. 验证服务端公钥 TOFU 观测回调与公钥指纹钉扎不匹配时在 `/v1/auth/finish` 之前立即阻断。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_identity_pinning_tofu_and_mismatch_blocks_before_auth_finish() {
    let f = build_routing_fixture(1_700_000_310_000);
    let server_state = Arc::new(Mutex::new(MockRelayServerState {
        expected_password: "pin-password".to_string(),
        ..Default::default()
    }));
    let real_server_pub = server_state.lock().unwrap().server_key.public_key_bytes();
    let (addr, server_task) = start_mock_relay_server(Arc::clone(&server_state)).await;

    // 1) 首次 TOFU：expected_server_pubkey 为 None，认证成功后触发一次 on_server_pubkey_observed 并钉扎公钥。
    let observed_list = Arc::new(Mutex::new(Vec::<[u8; 32]>::new()));
    let observed_cb = Arc::clone(&observed_list);
    let tofu_client = RelayClient::new(
        RelayClientConfig::new(format!("http://{addr}"), "pin-password"),
        Arc::clone(&f.keys_a),
    )
    .unwrap()
    .with_on_server_pubkey_observed(Arc::new(move |pk| {
        observed_cb.lock().unwrap().push(pk);
    }));

    assert_eq!(tofu_client.pinned_server_pubkey(), None);
    let s1 = tofu_client
        .authenticate()
        .await
        .expect("首次 TOFU 认证应成功");
    assert_eq!(s1.server_pubkey, real_server_pub);
    assert_eq!(tofu_client.pinned_server_pubkey(), Some(real_server_pub));
    assert_eq!(observed_list.lock().unwrap().as_slice(), &[real_server_pub]);

    // 再次认证同一服务端不会重复触发 TOFU 首次观测回调。
    let _ = tofu_client
        .authenticate()
        .await
        .expect("同服务端再次认证应成功");
    assert_eq!(observed_list.lock().unwrap().len(), 1);

    // 2) 预设错误服务端公钥：必须在验签后立即返回 ServerIdentityMismatch，且绝不发出 /v1/auth/finish！
    let finish_before = server_state.lock().unwrap().auth_finish_calls;
    let fake_key = ServerIdentityKey::generate();
    let fake_pub = fake_key.public_key_bytes();
    let mut mismatch_cfg = RelayClientConfig::new(format!("http://{addr}"), "pin-password");
    mismatch_cfg.expected_server_pubkey = Some(fake_pub);
    let mismatch_client = RelayClient::new(mismatch_cfg, Arc::clone(&f.keys_a)).unwrap();

    let err = mismatch_client
        .authenticate()
        .await
        .expect_err("服务端公钥不匹配必须立即阻断握手");
    assert!(err.is_security_blocked());
    match err {
        NetError::ServerIdentityMismatch {
            expected_fingerprint,
            actual_fingerprint,
        } => {
            assert_eq!(
                expected_fingerprint,
                format_server_pubkey_short_fingerprint(&fake_pub)
            );
            assert_eq!(
                actual_fingerprint,
                format_server_pubkey_short_fingerprint(&real_server_pub)
            );
        }
        other => panic!("期望 NetError::ServerIdentityMismatch，实际: {other:?}"),
    }
    assert_eq!(
        server_state.lock().unwrap().auth_finish_calls,
        finish_before,
        "公钥不匹配时严禁发送 /v1/auth/finish"
    );

    server_task.abort();
}

/// 3. 验证 `clock_skew` / `device_revoked` 映射为对应安全阻断错误，且绝不触发 401 自动重试。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_clock_skew_and_device_revoked_map_to_security_blocked_without_401_retry() {
    let f = build_routing_fixture(1_700_000_320_000);
    let server_state = Arc::new(Mutex::new(MockRelayServerState {
        expected_password: "sec-password".to_string(),
        ..Default::default()
    }));
    let (addr, server_task) = start_mock_relay_server(Arc::clone(&server_state)).await;

    let client = RelayClient::new(
        RelayClientConfig::new(format!("http://{addr}"), "sec-password"),
        Arc::clone(&f.keys_a),
    )
    .unwrap();
    let _ = client.authenticate().await.expect("初始认证应成功");
    let auth_calls_after_init = server_state.lock().unwrap().auth_begin_calls;

    // 1) 服务端返回 HTTP 401 + code="clock_skew" -> NetError::ClockSkew，绝不触发 401 刷新重试！
    server_state.lock().unwrap().forced_auth_error = Some((
        "401 Unauthorized",
        RelayErrorEnvelope {
            code: "clock_skew".to_string(),
            retryable: false,
            message: "clock offset 180s".to_string(),
        },
    ));
    let skew_err = client
        .list_backfill(f.mid_b, 0, 10)
        .await
        .expect_err("clock_skew 必须直接拒绝");
    assert!(matches!(skew_err, NetError::ClockSkew(_)));
    assert!(skew_err.is_security_blocked());
    assert_eq!(
        server_state.lock().unwrap().auth_begin_calls,
        auth_calls_after_init,
        "clock_skew 绝不可触发 401 重新认证重试"
    );

    // WS 升级遇到 clock_skew 同样直接返回 ClockSkew 且不重认证。
    let ws_skew_err = match client.connect_ws(f.group_id, f.mid_a).await {
        Ok(_) => panic!("WS 握手 clock_skew 必须直接拒绝"),
        Err(err) => err,
    };
    assert!(matches!(ws_skew_err, NetError::ClockSkew(_)));
    assert_eq!(
        server_state.lock().unwrap().auth_begin_calls,
        auth_calls_after_init
    );

    // 2) 服务端返回 HTTP 401 + code="device_revoked" -> NetError::DeviceRevoked，且不重认证。
    server_state.lock().unwrap().forced_auth_error = Some((
        "401 Unauthorized",
        RelayErrorEnvelope {
            code: "device_revoked".to_string(),
            retryable: false,
            message: "revoked by admin".to_string(),
        },
    ));
    let revoked_err = client
        .list_backfill(f.mid_b, 0, 10)
        .await
        .expect_err("device_revoked 必须直接拒绝");
    assert!(matches!(revoked_err, NetError::DeviceRevoked(_)));
    assert!(revoked_err.is_security_blocked());
    assert_eq!(
        server_state.lock().unwrap().auth_begin_calls,
        auth_calls_after_init,
        "device_revoked 绝不可触发 401 重新认证重试"
    );

    // 3) 首次认证握手遇到 403 + device_revoked 同样保留 DeviceRevoked（绝不包装成可重试 AuthFailed）。
    server_state.lock().unwrap().forced_auth_error = None;
    server_state.lock().unwrap().forced_handshake_error = Some((
        "403 Forbidden",
        RelayErrorEnvelope {
            code: "device_revoked".to_string(),
            retryable: false,
            message: "device is on revoke list".to_string(),
        },
    ));
    let handshake_revoked = client
        .authenticate()
        .await
        .expect_err("被吊销设备认证必须被阻断");
    assert!(matches!(handshake_revoked, NetError::DeviceRevoked(_)));
    assert!(handshake_revoked.is_security_blocked());

    server_task.abort();
}

/// 4. 验证 `RelayInviteCode` 携带 `server_identity_pub` 编解码往返、邀请码公钥钉扎校验与无密码 `PairingGrant` 自动准入。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_invite_code_server_identity_pub_roundtrip_and_pairing_grant_admission() {
    let now_ms = current_test_unix_ms();
    let keys_a = Arc::new(DeviceKeyMaterial::generate());
    let keys_b = Arc::new(DeviceKeyMaterial::generate());
    let g_a = MembershipRecord::create_genesis(&keys_a, "Inviter-A", now_ms).unwrap();
    let s0 = evaluate_group_records(std::slice::from_ref(&g_a)).unwrap();
    let gid = s0.group_id;
    let mid_a = *s0.active_members.keys().next().unwrap();

    let server_state = Arc::new(Mutex::new(MockRelayServerState {
        expected_password: "inviter-only-secret".to_string(),
        ..Default::default()
    }));
    let server_pub = server_state.lock().unwrap().server_key.public_key_bytes();
    let server_fp = server_state.lock().unwrap().server_key.short_fingerprint();
    let (addr, server_task) = start_mock_relay_server(Arc::clone(&server_state)).await;

    // 邀请方使用已有凭据创建跨网配对邀请码，自动携带 server_identity_pub。
    let inviter_client = Arc::new(
        RelayClient::new(
            RelayClientConfig::new(format!("http://{addr}"), "inviter-only-secret"),
            Arc::clone(&keys_a),
        )
        .unwrap(),
    );
    let invite = open_relay_pairing_invite(
        &inviter_client,
        gid,
        mid_a,
        &keys_a,
        DEFAULT_RELAY_PAIRING_TTL_MS,
    )
    .await
    .expect("创建跨网配对邀请码应成功");
    assert_eq!(invite.server_identity_pub, Some(server_pub));

    // 验证邀请码编解码往返及 Debug 展示短指纹且脱敏秘密。
    let encoded = invite.encode_string().unwrap();
    let decoded = RelayInviteCode::decode_string(&encoded).unwrap();
    assert_eq!(decoded, invite);
    let dbg_str = format!("{decoded:?}");
    assert!(dbg_str.contains(&server_fp));
    assert!(!dbg_str.contains(&hex::encode(decoded.pairing_secret)));
    assert!(!dbg_str.contains(&hex::encode(decoded.e2ee_key)));

    // 验证非法全零 server_identity_pub 被解码拦截。
    let mut bad_invite = invite.clone();
    bad_invite.server_identity_pub = Some([0u8; 32]);
    let bad_encoded = bad_invite.encode_string().unwrap();
    assert!(RelayInviteCode::decode_string(&bad_encoded)
        .unwrap_err()
        .is_security_blocked());

    // 验证被邀请方使用 to_invitee_relay_config（空密码 + PairingGrant）无密码无缝完成配对！
    let invitee_cfg = decoded.to_invitee_relay_config(Some("Invitee-B".to_string()), 5_000);
    assert!(invitee_cfg.instance_password.is_empty());
    assert_eq!(invitee_cfg.expected_server_pubkey, Some(server_pub));
    assert_eq!(
        invitee_cfg.pairing_grant,
        Some((decoded.pairing_id, decoded.pairing_secret))
    );
    let invitee_cfg_dbg = format!("{invitee_cfg:?}");
    assert!(invitee_cfg_dbg.contains("[REDACTED]"));
    assert!(!invitee_cfg_dbg.contains(&hex::encode(decoded.pairing_secret)));

    let invitee_client = Arc::new(RelayClient::new(invitee_cfg, Arc::clone(&keys_b)).unwrap());
    let records_a = Arc::new(Mutex::new(vec![g_a]));
    let records_cb = Arc::clone(&records_a);

    let (inv_out, inv_done) = tokio::try_join!(
        inviter_run_relay_pairing(
            &inviter_client,
            &invite,
            gid,
            mid_a,
            &keys_a,
            "Inviter-A",
            s0.next_deps(),
            Arc::new(move |rec, _| {
                let mut guard = records_cb.lock().unwrap();
                guard.push(rec);
                Ok(guard.clone())
            }),
            Duration::from_millis(20),
            Duration::from_secs(5),
        ),
        invitee_run_relay_pairing(
            &invitee_client,
            &decoded,
            &keys_b,
            "Invitee-B",
            Duration::from_millis(20),
            Duration::from_secs(5),
        ),
    )
    .expect("无密码 PairingGrant 跨网双签配对必须成功");

    assert_eq!(inv_out.verification_code, inv_done.verification_code);
    assert_eq!(server_state.lock().unwrap().pairing_grant_auth_count, 1);

    // 验证当邀请码中 server_identity_pub 与真实服务端不匹配时，即便 client 未预设 expected_server_pubkey 也会自动阻断！
    let mut tampered_invite = decoded.clone();
    tampered_invite.server_identity_pub = Some(ServerIdentityKey::generate().public_key_bytes());
    let unpinned_client = RelayClient::new(
        RelayClientConfig {
            base_url: format!("http://{addr}"),
            instance_password: String::new(),
            request_timeout_ms: 5_000,
            expected_server_pubkey: None,
            device_label: None,
            pairing_grant: Some((decoded.pairing_id, decoded.pairing_secret)),
        },
        Arc::clone(&keys_b),
    )
    .unwrap();
    let mismatch_err = invitee_run_relay_pairing(
        &unpinned_client,
        &tampered_invite,
        &keys_b,
        "Invitee-B",
        Duration::from_millis(20),
        Duration::from_secs(2),
    )
    .await
    .expect_err("邀请码服务端公钥与实际服务端不匹配必须立即阻断");
    assert!(matches!(
        mismatch_err,
        NetError::ServerIdentityMismatch { .. }
    ));

    server_task.abort();
}
