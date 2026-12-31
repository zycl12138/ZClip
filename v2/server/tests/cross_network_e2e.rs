//! 跨网全链路端到端集成测试：真实 `zclip-server` + 双机 `SyncEngine` + 真实加密 `SqliteStore`
//! + 真实 `LanNode` (TLS 1.3) + 真实 `RelayClient`/`RelayTransport` (HTTP/WS) + 真实 `HybridTransport`。
//!
//! 验证完整跨网络路径切换与安全语义：
//! 1. **局域网直连优先**：两台设备局域网可达时，经 TLS 1.3 直连发送并返回目标签名回执；
//! 2. **断局域网无感回退中转**：断开局域网连接后，自动回退真实自建 `zclip-server` WebSocket 实时加密中转；
//! 3. **目标离线暂存与上线补收**：目标断开 WS 离线后，中转返回 `StagedOnServer`（不冒充送达）；
//!    目标上线 `fetch_backfill` 补收密文并标记 `is_backfill = true`（永久仅入历史不覆盖剪贴板），
//!    提交目标签名回执后来源端推进为 `Delivered`；
//! 4. **局域网恢复自动回切**：恢复局域网连接且退避窗口到期后，自动切回 `LanDirect`；
//! 5. **全链路端到端密文红线**：服务端内存/SQLite 暂存表与 Blob 绝不包含剪贴板明文子串。

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::TcpListener;
use zclip_core::{
    CaptureOutcome, DeliveryRoute, FakeClock, LocalCaptureInput, PeerDispatchError, SyncEngine,
    Transport,
};
use zclip_crypto::auth::hash_relay_credential;
use zclip_crypto::identity::DeviceKeyMaterial;
use zclip_net::{
    invitee_run_relay_pairing, inviter_run_relay_pairing, open_relay_pairing_invite,
    HybridRouterConfig, HybridTransport, LanHandlers, LanNode, LanTransport, NetError, RelayClient,
    RelayClientConfig, RelayInboundHandlers, RelayTransport,
};
use zclip_protocol::delivery::ClipboardPayload;
use zclip_protocol::relay::ENROLLMENT_TOKEN_PREFIX;
use zclip_protocol::types::{DeviceId, PlatformKind};
use zclip_server::{build_router, ServerConfig, ServerState};
use zclip_storage::{OutboxStatus, SqliteStore};

/// 启动绑定在 `127.0.0.1:0` 随机端口的真实 `zclip-server` 实例，返回基础 URL、状态与停机通道。
async fn spawn_real_relay_server(
    config: ServerConfig,
) -> (String, Arc<ServerState>, tokio::sync::oneshot::Sender<()>) {
    let state = Arc::new(ServerState::new(config).expect("初始化真实服务端失败"));
    let router = build_router(Arc::clone(&state));
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("绑定随机端口失败");
    let addr = listener.local_addr().expect("读取监听地址失败");
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();

    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = rx.await;
        })
        .await;
    });

    (format!("http://{addr}"), state, tx)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_cross_network_lan_relay_staging_backfill_and_recovery_e2e() {
    let password = "zclip-e2e-secret-password";
    let (relay_url, server_state, server_shutdown) =
        spawn_real_relay_server(ServerConfig::for_test(password)).await;
    let handle = tokio::runtime::Handle::current();

    // 使用当前真实系统时间作为 FakeClock 起点，满足服务端 300s 请求/回执新鲜度窗口。
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let clock = Arc::new(FakeClock::new(now_ms));

    // 初始化两台桌面设备（Mac-A 与 Win-B），各自挂独立加密 SQLite + 真实身份私钥。
    let keys_a_path = std::env::temp_dir().join(format!(
        "zclip_xnet_a_{}.key",
        hex::encode(zclip_crypto::random_bytes::<6>())
    ));
    let keys_b_path = std::env::temp_dir().join(format!(
        "zclip_xnet_b_{}.key",
        hex::encode(zclip_crypto::random_bytes::<6>())
    ));

    let keys_a = DeviceKeyMaterial::load_or_create(&keys_a_path).unwrap();
    let keys_a_net = Arc::new(DeviceKeyMaterial::load_from_private_file(&keys_a_path).unwrap());
    let store_a = Arc::new(SqliteStore::open_in_memory(keys_a.storage_master_key()).unwrap());
    let engine_a = Arc::new(
        SyncEngine::init(
            keys_a,
            Arc::clone(&store_a),
            Arc::clone(&clock),
            PlatformKind::Macos,
            "Mac-A",
        )
        .unwrap(),
    );

    let keys_b = DeviceKeyMaterial::load_or_create(&keys_b_path).unwrap();
    let keys_b_net = Arc::new(DeviceKeyMaterial::load_from_private_file(&keys_b_path).unwrap());
    let store_b = Arc::new(SqliteStore::open_in_memory(keys_b.storage_master_key()).unwrap());
    let engine_b = Arc::new(
        SyncEngine::init(
            keys_b,
            Arc::clone(&store_b),
            Arc::clone(&clock),
            PlatformKind::Windows,
            "Win-B",
        )
        .unwrap(),
    );

    // 清理临时密钥文件（内存已加载）。
    let _ = std::fs::remove_file(&keys_a_path);
    let _ = std::fs::remove_file(&keys_b_path);

    // 双方完成无账号平等配对。
    let (_add_b, mid_b) = engine_a
        .invite_member(engine_b.key_material(), "Win-B")
        .unwrap();
    let mid_a = engine_a.self_membership_id().unwrap();
    let gid = engine_a.current_group_id().unwrap();
    engine_b
        .join_group_with_records(&engine_a.export_group_records().unwrap(), mid_b)
        .unwrap();

    let state_a = engine_a.active_group_state().unwrap();
    let state_b = engine_b.active_group_state().unwrap();
    let member_b = state_a.active_members.get(&mid_b).unwrap().clone();
    let member_a = state_b.active_members.get(&mid_a).unwrap().clone();

    // 记录 B 端是否触发了自动写入系统剪贴板。
    let b_auto_written = Arc::new(Mutex::new(Vec::<String>::new()));

    // 构造 B 端入站回调（同时用于局域网 TLS 节点与远程中转 WS）。
    let make_b_envelope_handler = |eng: Arc<SyncEngine<SqliteStore, FakeClock>>,
                                   log: Arc<Mutex<Vec<String>>>| {
        Arc::new(
            move |env: &zclip_protocol::delivery::EncryptedEnvelope, is_backfill: bool| {
                let decision = eng
                    .receive_envelope(env, is_backfill)
                    .map_err(|e| PeerDispatchError::SecurityBlocked(e.to_string()))?;
                if decision.should_auto_write {
                    if let Some(text) = decision
                        .auto_write_payload
                        .as_ref()
                        .and_then(|p| p.text.clone())
                    {
                        log.lock().unwrap().push(text);
                    }
                }
                Ok(decision.receipt)
            },
        )
    };

    // 1. 启动 A 与 B 的真实局域网 TLS 1.3 节点。
    let lan_a = Arc::new(
        LanNode::bind(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            Arc::clone(&keys_a_net),
            mid_a,
            LanHandlers {
                on_envelope: Arc::new(|_, _| {
                    Err(PeerDispatchError::Retryable("A 未期待入站".to_string()))
                }),
                on_membership: None,
                on_cancel: None,
                on_file_chunk_request: None,
            },
        )
        .await
        .unwrap(),
    );

    let lan_b = Arc::new(
        LanNode::bind(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            Arc::clone(&keys_b_net),
            mid_b,
            LanHandlers {
                on_envelope: make_b_envelope_handler(
                    Arc::clone(&engine_b),
                    Arc::clone(&b_auto_written),
                ),
                on_membership: None,
                on_cancel: None,
                on_file_chunk_request: None,
            },
        )
        .await
        .unwrap(),
    );

    lan_a.upsert_authorized_peer(member_b.clone(), Some(lan_b.local_addr()));
    lan_b.upsert_authorized_peer(member_a.clone(), Some(lan_a.local_addr()));

    // 2. 启动 A 与 B 连接至真实 `zclip-server` 的远程中转客户端与 WS 通道（含 TOFU 验签与成员归属证明）。
    let mut relay_cfg = RelayClientConfig::new(relay_url.clone(), password);
    relay_cfg.request_timeout_ms = 10_000;
    let observed_a = Arc::new(Mutex::new(None::<[u8; 32]>));
    let observed_a_cb = Arc::clone(&observed_a);
    let relay_client_a = Arc::new(
        RelayClient::new(relay_cfg.clone(), Arc::clone(&keys_a_net))
            .unwrap()
            .with_on_server_pubkey_observed(Arc::new(move |pk| {
                *observed_a_cb.lock().unwrap() = Some(pk);
            })),
    );
    let relay_client_b = Arc::new(RelayClient::new(relay_cfg, Arc::clone(&keys_b_net)).unwrap());

    let proof_a = engine_a.self_membership_record().unwrap();
    let proof_b = engine_b.self_membership_record().unwrap();

    let relay_transport_a = Arc::new(
        RelayTransport::new(Arc::clone(&relay_client_a), handle.clone())
            .with_ws_receipt_wait(Duration::from_secs(3))
            .with_membership_proof(Some(proof_a.clone())),
    );
    let relay_transport_b = Arc::new(
        RelayTransport::new(Arc::clone(&relay_client_b), handle.clone())
            .with_ws_receipt_wait(Duration::from_secs(3))
            .with_membership_proof(Some(proof_b.clone())),
    );

    relay_transport_a
        .connect_ws_with_proof(
            gid,
            mid_a,
            Some(proof_a),
            RelayInboundHandlers {
                on_envelope: Arc::new(|_, _| {
                    Err(PeerDispatchError::Retryable("A 未期待入站".to_string()))
                }),
                on_membership: None,
                on_cancel: None,
                on_p2p_signal: None,
            },
        )
        .await
        .expect("A 连接真实中转 WS 失败");

    assert_eq!(
        *observed_a.lock().unwrap(),
        Some(server_state.server_identity().public_key_bytes()),
        "首次连接应经 TOFU 回调锁定服务端真实公钥"
    );

    relay_transport_b
        .connect_ws_with_proof(
            gid,
            mid_b,
            Some(proof_b.clone()),
            RelayInboundHandlers {
                on_envelope: make_b_envelope_handler(
                    Arc::clone(&engine_b),
                    Arc::clone(&b_auto_written),
                ),
                on_membership: None,
                on_cancel: None,
                on_p2p_signal: None,
            },
        )
        .await
        .expect("B 连接真实中转 WS 失败");

    // 3. 构造 A 的逐目标自动择路器 HybridTransport（使用短退避 2s 方便测试自动回切）。
    let lan_transport_a: Arc<dyn Transport> =
        Arc::new(LanTransport::new(Arc::clone(&lan_a), handle.clone()));
    let clock_dyn: Arc<dyn zclip_core::Clock> = clock.clone();
    let hybrid_a = Arc::new(HybridTransport::with_clock_and_config(
        Some(lan_transport_a),
        None,
        Some(Arc::clone(&relay_transport_a) as Arc<dyn Transport>),
        clock_dyn,
        HybridRouterConfig {
            initial_lan_probe_backoff_ms: 2_000,
            max_lan_probe_backoff_ms: 4_000,
        },
    ));

    // ==================== 场景 1：局域网直连优先 ====================
    let msg_lan = "ZCLIP_E2E_SECRET_LAN_MSG_01";
    let ev_lan = match engine_a
        .ingest_local_capture(LocalCaptureInput {
            boot_id: "mac-e2e".into(),
            change_count: 1,
            payload: Some(ClipboardPayload::text(msg_lan, true)),
            is_startup: false,
            is_hidden_or_unsupported: false,
        })
        .unwrap()
    {
        CaptureOutcome::Captured { event_id, .. } => event_id,
        other => panic!("期望 Captured，实际 {other:?}"),
    };

    let rep1 = tokio::task::spawn_blocking({
        let eng = Arc::clone(&engine_a);
        let tr = Arc::clone(&hybrid_a);
        move || eng.flush_outbox(tr.as_ref(), 10).unwrap()
    })
    .await
    .unwrap();
    assert_eq!(rep1.delivered, 1);
    assert_eq!(
        hybrid_a.route_state_for(&mid_b),
        Some(DeliveryRoute::LanDirect)
    );
    assert_eq!(
        engine_a.list_outbox_for_event(&ev_lan).unwrap()[0].status,
        OutboxStatus::Delivered
    );
    assert_eq!(
        b_auto_written.lock().unwrap().as_slice(),
        &[msg_lan.to_string()]
    );

    // ==================== 场景 2：断局域网 -> 无感回退真实远程 WS 中转 ====================
    // 模拟跨网（将 A 记录的 B 局域网地址指向不可达本地端口）。
    lan_b.shutdown().await;

    clock.advance_ms(500);
    let msg_relay = "ZCLIP_E2E_SECRET_RELAY_WS_MSG_02";
    let ev_relay = match engine_a
        .ingest_local_capture(LocalCaptureInput {
            boot_id: "mac-e2e".into(),
            change_count: 2,
            payload: Some(ClipboardPayload::text(msg_relay, true)),
            is_startup: false,
            is_hidden_or_unsupported: false,
        })
        .unwrap()
    {
        CaptureOutcome::Captured { event_id, .. } => event_id,
        other => panic!("期望 Captured，实际 {other:?}"),
    };

    let rep2 = tokio::task::spawn_blocking({
        let eng = Arc::clone(&engine_a);
        let tr = Arc::clone(&hybrid_a);
        move || eng.flush_outbox(tr.as_ref(), 10).unwrap()
    })
    .await
    .unwrap();
    assert_eq!(rep2.delivered, 1);
    assert_eq!(
        hybrid_a.route_state_for(&mid_b),
        Some(DeliveryRoute::RelayServer)
    );
    assert_eq!(
        engine_a.list_outbox_for_event(&ev_relay).unwrap()[0].status,
        OutboxStatus::Delivered
    );
    assert_eq!(b_auto_written.lock().unwrap().len(), 2);
    assert_eq!(b_auto_written.lock().unwrap()[1], msg_relay);

    // ==================== 场景 3：B 离线 -> 真实服务端短期暂存 -> B 上线补收（不覆盖剪贴板） ====================
    relay_transport_b.disconnect_ws();
    // 等待服务端移除 B 的在线 WS 路由。
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(server_state.online_route_count(), 1);

    clock.advance_ms(500);
    let msg_staged = "ZCLIP_E2E_SECRET_STAGED_OFFLINE_MSG_03";
    let ev_staged = match engine_a
        .ingest_local_capture(LocalCaptureInput {
            boot_id: "mac-e2e".into(),
            change_count: 3,
            payload: Some(ClipboardPayload::text(msg_staged, true)),
            is_startup: false,
            is_hidden_or_unsupported: false,
        })
        .unwrap()
    {
        CaptureOutcome::Captured { event_id, .. } => event_id,
        other => panic!("期望 Captured，实际 {other:?}"),
    };

    let rep3 = tokio::task::spawn_blocking({
        let eng = Arc::clone(&engine_a);
        let tr = Arc::clone(&hybrid_a);
        move || eng.flush_outbox(tr.as_ref(), 10).unwrap()
    })
    .await
    .unwrap();
    assert_eq!(rep3.staged_on_server, 1);
    assert_eq!(rep3.delivered, 0);
    // 严格核验：服务端暂存只能是 StagedOnServer，绝不冒充 Delivered！
    assert_eq!(
        engine_a.list_outbox_for_event(&ev_staged).unwrap()[0].status,
        OutboxStatus::StagedOnServer
    );

    // B 重新上线执行离线补收：严禁触发自动覆写剪贴板（is_backfill = true）。
    let (backfill_envelopes, has_more) = relay_client_b
        .fetch_backfill_with_proof(mid_b, 0, 20, Some(proof_b))
        .await
        .expect("B 离线补收失败");
    assert!(!has_more);
    assert_eq!(backfill_envelopes.len(), 1);
    assert_eq!(backfill_envelopes[0].1.descriptor.event_id, ev_staged);

    // 校验服务端密文体中绝对不含明文子串。
    assert!(!backfill_envelopes[0]
        .1
        .ciphertext_body
        .windows(msg_staged.len())
        .any(|w| w == msg_staged.as_bytes()));

    let backfill_decision = engine_b
        .receive_envelope(&backfill_envelopes[0].1, true)
        .expect("B 接纳补收密文失败");
    assert!(!backfill_decision.should_auto_write);
    assert_eq!(b_auto_written.lock().unwrap().len(), 2); // 仍只有前 2 条实时写入！
    assert!(engine_b.get_history_entry(&ev_staged).unwrap().is_some());

    // B 向服务端提交签名回执，A 核验该目标回执后才正式推进为 Delivered。
    let ack = relay_client_b
        .submit_receipt(&backfill_decision.receipt)
        .await
        .expect("B 提交回执失败");
    assert!(ack.accepted);
    let final_status = engine_a
        .apply_receipt(&backfill_decision.receipt)
        .expect("A 核验目标回执失败");
    assert_eq!(final_status, OutboxStatus::Delivered);

    // ==================== 场景 4：局域网恢复且退避到期 -> 自动无感回切 LanDirect ====================
    let lan_b_recovered = Arc::new(
        LanNode::bind(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            Arc::clone(&keys_b_net),
            mid_b,
            LanHandlers {
                on_envelope: make_b_envelope_handler(
                    Arc::clone(&engine_b),
                    Arc::clone(&b_auto_written),
                ),
                on_membership: None,
                on_cancel: None,
                on_file_chunk_request: None,
            },
        )
        .await
        .unwrap(),
    );
    lan_b_recovered.upsert_authorized_peer(member_a, Some(lan_a.local_addr()));
    lan_a.update_peer_addr(mid_b, lan_b_recovered.local_addr());

    // 推进时钟超过 2 秒退避窗口，触发局域网探测恢复。
    clock.advance_ms(2_500);
    let msg_recovered = "ZCLIP_E2E_SECRET_LAN_RECOVERED_04";
    let ev_rec = match engine_a
        .ingest_local_capture(LocalCaptureInput {
            boot_id: "mac-e2e".into(),
            change_count: 4,
            payload: Some(ClipboardPayload::text(msg_recovered, true)),
            is_startup: false,
            is_hidden_or_unsupported: false,
        })
        .unwrap()
    {
        CaptureOutcome::Captured { event_id, .. } => event_id,
        other => panic!("期望 Captured，实际 {other:?}"),
    };

    let rep4 = tokio::task::spawn_blocking({
        let eng = Arc::clone(&engine_a);
        let tr = Arc::clone(&hybrid_a);
        move || eng.flush_outbox(tr.as_ref(), 10).unwrap()
    })
    .await
    .unwrap();
    assert_eq!(rep4.delivered, 1);
    assert_eq!(
        hybrid_a.route_state_for(&mid_b),
        Some(DeliveryRoute::LanDirect)
    );
    assert_eq!(
        engine_a.list_outbox_for_event(&ev_rec).unwrap()[0].status,
        OutboxStatus::Delivered
    );
    assert_eq!(b_auto_written.lock().unwrap().len(), 3);
    assert_eq!(b_auto_written.lock().unwrap()[2], msg_recovered);

    // 优雅回收全部资源。
    relay_transport_a.disconnect_ws();
    lan_a.shutdown().await;
    lan_b_recovered.shutdown().await;
    let _ = server_shutdown.send(());
}

/// 真实 `RelayClient` 与真实 `zclip-server`（纯 `allowlist` 零密码模式）全链路零信任联调测试：
/// 1. 一次性注册码入白名单（数据库仅存哈希）与 TOFU 公钥钉扎；
/// 2. 已入白名单设备纯 Ed25519 + X25519 + PoP 免密重连，且错误服务端公钥被立即阻断；
/// 3. 老设备通过 `zclip-relay://`（含服务端公钥与 `PairingGrant`）邀请新设备无密码自动准入并完成双签入组与实时密文同步；
/// 4. 服务端即时吊销设备后，被吊销设备立即收到 `DeviceRevoked` 并彻底断开，正常设备不受影响。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn zero_trust_allowlist_tofu_pairing_grant_and_instant_revoke_e2e() {
    let (relay_url, server_state, server_shutdown) =
        spawn_real_relay_server(ServerConfig::for_test_allowlist()).await;
    let handle = tokio::runtime::Handle::current();
    let expected_server_pub = server_state.server_identity().public_key_bytes();

    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let clock = Arc::new(FakeClock::new(now_ms));

    // 生成一次性注册码，仅把 SHA-256 哈希写入服务端 SQLite。
    let raw_enroll_token = format!(
        "{ENROLLMENT_TOKEN_PREFIX}{}",
        hex::encode(zclip_crypto::random_bytes::<24>())
    );
    server_state
        .storage
        .create_enrollment_token(
            "tok-e2e-01",
            hash_relay_credential(&raw_enroll_token),
            "Mac-Owner",
            1,
            now_ms + 15 * 60 * 1000,
            now_ms,
        )
        .expect("签发一次性注册码失败");

    // 准备设备 A 与设备 B 密钥及同步引擎。
    let keys_a_path = std::env::temp_dir().join(format!(
        "zclip_zt_a_{}.key",
        hex::encode(zclip_crypto::random_bytes::<6>())
    ));
    let keys_b_path = std::env::temp_dir().join(format!(
        "zclip_zt_b_{}.key",
        hex::encode(zclip_crypto::random_bytes::<6>())
    ));
    let keys_a = DeviceKeyMaterial::load_or_create(&keys_a_path).unwrap();
    let keys_a_net = Arc::new(DeviceKeyMaterial::load_from_private_file(&keys_a_path).unwrap());
    let keys_b = DeviceKeyMaterial::load_or_create(&keys_b_path).unwrap();
    let keys_b_net = Arc::new(DeviceKeyMaterial::load_from_private_file(&keys_b_path).unwrap());
    let _ = std::fs::remove_file(&keys_a_path);
    let _ = std::fs::remove_file(&keys_b_path);

    let store_a = Arc::new(SqliteStore::open_in_memory(keys_a.storage_master_key()).unwrap());
    let engine_a = Arc::new(
        SyncEngine::init(
            keys_a,
            Arc::clone(&store_a),
            Arc::clone(&clock),
            PlatformKind::Macos,
            "Mac-Owner",
        )
        .unwrap(),
    );
    let store_b = Arc::new(SqliteStore::open_in_memory(keys_b.storage_master_key()).unwrap());
    let engine_b = Arc::new(
        SyncEngine::init(
            keys_b,
            Arc::clone(&store_b),
            Arc::clone(&clock),
            PlatformKind::Windows,
            "Win-Invitee",
        )
        .unwrap(),
    );

    // 1. 设备 A 首次携带一次性注册码入白名单，并经 TOFU 回调拿到服务端长期公钥。
    let observed_pub = Arc::new(Mutex::new(None::<[u8; 32]>));
    let observed_pub_cb = Arc::clone(&observed_pub);
    let mut cfg_a_enroll = RelayClientConfig::new(relay_url.clone(), raw_enroll_token.clone());
    cfg_a_enroll.device_label = Some("Mac-Owner".to_string());
    let client_a_enroll = RelayClient::new(cfg_a_enroll, Arc::clone(&keys_a_net))
        .unwrap()
        .with_on_server_pubkey_observed(Arc::new(move |pk| {
            *observed_pub_cb.lock().unwrap() = Some(pk);
        }));
    let session_a1 = client_a_enroll
        .authenticate()
        .await
        .expect("设备 A 凭一次性注册码入白名单失败");
    assert_eq!(session_a1.server_pubkey, expected_server_pub);
    assert_eq!(session_a1.server_capabilities.auth_mode, "allowlist");
    assert!(session_a1.server_capabilities.device_enrolled);
    assert_eq!(*observed_pub.lock().unwrap(), Some(expected_server_pub));

    // 验证相同的一次性注册码绝不能被设备 B 复用。
    let cfg_b_replay = RelayClientConfig::new(relay_url.clone(), raw_enroll_token);
    let client_b_replay = RelayClient::new(cfg_b_replay, Arc::clone(&keys_b_net)).unwrap();
    let replay_err = client_b_replay
        .authenticate()
        .await
        .expect_err("已消耗的一次性注册码必须被拒绝");
    assert!(matches!(replay_err, NetError::AuthFailed(_)));

    // 2. 设备 A 丢弃注册码（密码完全留空）并钉扎服务端公钥后，纯 Ed25519 + X25519 免密重连成功。
    let mut cfg_a_passwordless = RelayClientConfig::new(relay_url.clone(), "");
    cfg_a_passwordless.expected_server_pubkey = Some(expected_server_pub);
    let client_a = Arc::new(RelayClient::new(cfg_a_passwordless, Arc::clone(&keys_a_net)).unwrap());
    let session_a2 = client_a
        .authenticate()
        .await
        .expect("已入白名单设备应支持完全免密重连");
    assert!(session_a2.server_capabilities.device_enrolled);

    // 验证错误服务端公钥立即触发 ServerIdentityMismatch 阻断。
    let mut cfg_wrong_pin = RelayClientConfig::new(relay_url.clone(), "");
    cfg_wrong_pin.expected_server_pubkey = Some([0x42; 32]);
    let client_wrong_pin = RelayClient::new(cfg_wrong_pin, Arc::clone(&keys_a_net)).unwrap();
    let pin_err = client_wrong_pin
        .authenticate()
        .await
        .expect_err("不匹配的服务端公钥必须被硬阻断");
    assert!(matches!(pin_err, NetError::ServerIdentityMismatch { .. }));
    assert!(pin_err.is_security_blocked());

    // 3. 设备 A 发起跨网配对邀请（自动内嵌服务端公钥），设备 B 无密码凭 PairingGrant 自动准入并双签入组。
    let gid = engine_a.current_group_id().unwrap();
    let mid_a = engine_a.self_membership_id().unwrap();
    let invite = open_relay_pairing_invite(&client_a, gid, mid_a, &keys_a_net, 120_000)
        .await
        .expect("打开跨网配对邀请失败");
    assert_eq!(invite.server_identity_pub, Some(expected_server_pub));

    let encoded_invite = invite.encode_string().unwrap();
    let decoded_invite = zclip_net::RelayInviteCode::decode_string(&encoded_invite).unwrap();
    assert_eq!(
        decoded_invite.server_identity_pub,
        Some(expected_server_pub)
    );

    let cfg_b_grant =
        decoded_invite.to_invitee_relay_config(Some("Win-Invitee".to_string()), 10_000);
    let client_b = Arc::new(RelayClient::new(cfg_b_grant, Arc::clone(&keys_b_net)).unwrap());

    let deps: Vec<_> = engine_a
        .export_group_records()
        .unwrap()
        .iter()
        .map(|r| r.unsigned_digest().unwrap())
        .collect();
    let eng_a_cb = Arc::clone(&engine_a);
    let on_accept = Arc::new(
        move |record: zclip_protocol::membership::MembershipRecord,
              _member: zclip_protocol::membership::MemberInfo| {
            eng_a_cb
                .merge_membership_records(&[record])
                .map_err(|e| e.to_string())?;
            eng_a_cb.export_group_records().map_err(|e| e.to_string())
        },
    );

    let inviter_task = tokio::spawn({
        let client_a = Arc::clone(&client_a);
        let keys_a_net = Arc::clone(&keys_a_net);
        let invite_clone = invite.clone();
        async move {
            inviter_run_relay_pairing(
                &client_a,
                &invite_clone,
                gid,
                mid_a,
                &keys_a_net,
                "Mac-Owner",
                deps,
                on_accept,
                Duration::from_millis(50),
                Duration::from_secs(10),
            )
            .await
        }
    });

    let invitee_outcome = invitee_run_relay_pairing(
        &client_b,
        &decoded_invite,
        &keys_b_net,
        "Win-Invitee",
        Duration::from_millis(50),
        Duration::from_secs(10),
    )
    .await
    .expect("设备 B 无密码凭 PairingGrant 配对入组失败");
    let inviter_outcome = inviter_task.await.unwrap().expect("邀请方配对收尾失败");
    assert_eq!(
        inviter_outcome.verification_code,
        invitee_outcome.verification_code
    );

    let mid_b = invitee_outcome.assigned_membership_id;
    engine_b
        .join_group_with_records(&invitee_outcome.group_records, mid_b)
        .expect("设备 B 落盘组记录失败");

    // 验证设备 B 现已进入白名单且可建立 WS 实时接收来自设备 A 的 E2EE 剪贴板。
    let proof_a = engine_a.self_membership_record().unwrap();
    let proof_b = engine_b.self_membership_record().unwrap();
    let rt_a = Arc::new(
        RelayTransport::new(Arc::clone(&client_a), handle.clone())
            .with_membership_proof(Some(proof_a.clone())),
    );
    let rt_b = Arc::new(
        RelayTransport::new(Arc::clone(&client_b), handle.clone())
            .with_membership_proof(Some(proof_b.clone())),
    );
    rt_a.connect_ws_with_proof(
        gid,
        mid_a,
        Some(proof_a),
        RelayInboundHandlers {
            on_envelope: Arc::new(|_, _| Err(PeerDispatchError::Retryable("unused".to_string()))),
            on_membership: None,
            on_cancel: None,
            on_p2p_signal: None,
        },
    )
    .await
    .expect("A 建立 WS 失败");
    let eng_b_in = Arc::clone(&engine_b);
    rt_b.connect_ws_with_proof(
        gid,
        mid_b,
        Some(proof_b.clone()),
        RelayInboundHandlers {
            on_envelope: Arc::new(move |env, is_backfill| {
                let d = eng_b_in
                    .receive_envelope(env, is_backfill)
                    .map_err(|e| PeerDispatchError::SecurityBlocked(e.to_string()))?;
                Ok(d.receipt)
            }),
            on_membership: None,
            on_cancel: None,
            on_p2p_signal: None,
        },
    )
    .await
    .expect("B 建立 WS 失败");

    let secret_msg = "ZCLIP_ZERO_TRUST_ALLOWLIST_SYNC_OK";
    let ev = match engine_a
        .ingest_local_capture(LocalCaptureInput {
            boot_id: "mac-zt".into(),
            change_count: 1,
            payload: Some(ClipboardPayload::text(secret_msg, true)),
            is_startup: false,
            is_hidden_or_unsupported: false,
        })
        .unwrap()
    {
        CaptureOutcome::Captured { event_id, .. } => event_id,
        other => panic!("期望 Captured，实际 {other:?}"),
    };
    let flush = tokio::task::spawn_blocking({
        let eng = Arc::clone(&engine_a);
        let tr = Arc::clone(&rt_a);
        move || eng.flush_outbox(tr.as_ref(), 10).unwrap()
    })
    .await
    .unwrap();
    assert_eq!(flush.delivered, 1);
    assert!(engine_b.get_history_entry(&ev).unwrap().is_some());

    // 4. 服务端管理员立即吊销设备 B：B 的后续所有请求必须立即收到 DeviceRevoked，A 保持正常。
    server_state
        .revoke_device_and_evict(DeviceId(keys_b_net.device_id()), now_ms + 1_000)
        .expect("吊销设备 B 失败");
    let revoked_err = client_b
        .fetch_backfill_with_proof(mid_b, 0, 10, Some(proof_b))
        .await
        .expect_err("被吊销设备 B 必须立即被阻断");
    assert!(matches!(revoked_err, NetError::DeviceRevoked(_)));
    assert!(revoked_err.is_security_blocked());

    // 设备 B 重新尝试认证同样被 DeviceRevoked 拦截。
    let reauth_err = client_b
        .authenticate()
        .await
        .expect_err("被吊销设备 B 不得重新认证");
    assert!(matches!(reauth_err, NetError::DeviceRevoked(_)));

    // 设备 A 不受影响，PoP 认证与查询继续正常。
    let a_resp = client_a
        .list_backfill_with_proof(
            mid_a,
            0,
            10,
            Some(engine_a.self_membership_record().unwrap()),
        )
        .await
        .expect("未吊销的设备 A 应继续正常访问");
    assert!(a_resp.items.is_empty());

    rt_a.disconnect_ws();
    rt_b.disconnect_ws();
    let _ = server_shutdown.send(());
}
