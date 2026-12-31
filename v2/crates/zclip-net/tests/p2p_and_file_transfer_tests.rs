//! STUN/NAT 探测、QUIC P2P 单端口复用双向打洞、LAN/P2P 流式文件分块传输、
//! 跨网端到端加密双签配对与三层自动择路集成测试。

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::runtime::Handle;
use tokio_tungstenite::accept_async;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use zclip_core::{DeliveryRoute, FakeClock, PeerDispatchError, SendOutcome, Transport};
use zclip_crypto::auth::{
    derive_relay_auth_keys, hash_relay_credential, verify_credential_proof, EphemeralX25519Key,
    ServerIdentityKey,
};
use zclip_crypto::identity::DeviceKeyMaterial;
use zclip_crypto::signing::{sign_canonical, verify_canonical};
use zclip_crypto::{random_bytes, sha256};
use zclip_protocol::delivery::{
    open_clipboard_envelope, seal_clipboard_envelope, ClipboardPayload, EncryptedEnvelope,
    ReceiptPhase, SignedCancel, SignedReceipt,
};
use zclip_protocol::membership::{evaluate_group_records, GroupState, MembershipRecord};
use zclip_protocol::relay::{
    AuthBeginRequest, AuthBeginResponse, AuthChallengeTranscript, AuthCredentialKind,
    AuthFinishRequest, AuthFinishResponse, NatKind, P2pCandidate, P2pCandidateKind, P2pSignalKind,
    P2pSignalPayload, PairingCreateRequest, PairingCreateResponse, PairingExchangeRequest,
    PairingExchangeResponse, PairingRelayItem, RelayWsFrame, ServerAuthChallengeTranscript,
    ServerCapabilities, StageFileChunkSpec, StageFileRequest, StageFileResponse,
    StageFileUploadTicket, PATH_AUTH_BEGIN, PATH_AUTH_FINISH, PATH_BLOBS_PREFIX, PATH_FILES_STAGE,
    PATH_PAIRING_CREATE, PATH_PAIRING_EXCHANGE, PATH_WS,
};
use zclip_protocol::types::{
    DeviceId, Digest32, EventId, GroupId, MembershipId, Signature64, PROTOCOL_VERSION,
};
use zclip_storage::EncryptedFileVault;

use zclip_net::{
    decode_stun_binding_response, encode_stun_binding_request, encode_stun_binding_response,
    encode_zcp1_reflect_response, file_chunk_handler_from_vault, invitee_run_relay_pairing,
    inviter_run_relay_pairing, is_stun_packet, is_zcp1_packet, open_relay_pairing_invite,
    probe_nat_on_socket, HybridRouterConfig, HybridTransport, LanHandlers, LanNode, P2pHandlers,
    P2pNode, P2pTransport, RelayClient, RelayClientConfig, RelayInboundHandlers, RelayInviteCode,
    RelayTransport, DEFAULT_RELAY_PAIRING_TTL_MS, ZCP1_TYPE_REFLECT_REQ,
};

/// 构造已通过双签建立同步组的 A/B 双设备测试夹具。
struct TwoPeerFixture {
    group_id: GroupId,
    keys_a: Arc<DeviceKeyMaterial>,
    mid_a: MembershipId,
    keys_b: Arc<DeviceKeyMaterial>,
    mid_b: MembershipId,
    state: GroupState,
}

fn build_two_peer_fixture(now_ms: u64) -> TwoPeerFixture {
    let keys_a = Arc::new(DeviceKeyMaterial::generate());
    let keys_b = Arc::new(DeviceKeyMaterial::generate());

    let g = MembershipRecord::create_genesis(&keys_a, "Peer-A", now_ms).unwrap();
    let s0 = evaluate_group_records(std::slice::from_ref(&g)).unwrap();
    let group_id = s0.group_id;
    let mid_a = *s0.active_members.keys().next().unwrap();

    let add_b = MembershipRecord::create_add(
        group_id,
        mid_a,
        &keys_a,
        &keys_b,
        "Peer-B",
        s0.next_deps(),
        now_ms + 10,
    )
    .unwrap();
    let state = evaluate_group_records(&[g, add_b]).unwrap();
    let mid_b = state
        .active_members
        .keys()
        .copied()
        .find(|m| *m != mid_a)
        .unwrap();

    TwoPeerFixture {
        group_id,
        keys_a,
        mid_a,
        keys_b,
        mid_b,
        state,
    }
}

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

/// 1. 测试真实 UDP 回环 STUN（RFC 5389 IPv4/IPv6）与 ZCP1 地址反射及 NAT 分类（Open/FullCone/Symmetric）。
#[tokio::test]
async fn stun_and_zcp1_loopback_probe_nat_classification() {
    let tx_id = random_bytes::<12>();
    let req = encode_stun_binding_request(&tx_id);
    let v6_target: SocketAddr = "[2001:db8:abcd::1]:61234".parse().unwrap();
    let resp_v6 = encode_stun_binding_response(&tx_id, v6_target);
    assert!(is_stun_packet(&req));
    assert_eq!(
        decode_stun_binding_response(&resp_v6, &tx_id).unwrap(),
        v6_target
    );

    // 启动两个模拟 STUN 端点：返回相同映射外网地址 -> FullCone；返回不同端口 -> Symmetric。
    let stun1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let stun1_addr = stun1.local_addr().unwrap();
    let stun2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let stun2_addr = stun2.local_addr().unwrap();
    let zcp_reflect = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let zcp_reflect_addr = zcp_reflect.local_addr().unwrap();

    let mapped_cone: SocketAddr = "203.0.113.10:52000".parse().unwrap();
    let mapped_sym: SocketAddr = "203.0.113.10:52999".parse().unwrap();

    let t1 = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, src)) = stun1.recv_from(&mut buf).await {
            if is_stun_packet(&buf[..n]) {
                let mut tid = [0u8; 12];
                tid.copy_from_slice(&buf[8..20]);
                let resp = encode_stun_binding_response(&tid, mapped_cone);
                let _ = stun1.send_to(&resp, src).await;
            }
        }
    });
    let t2 = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, src)) = stun2.recv_from(&mut buf).await {
            if is_stun_packet(&buf[..n]) {
                let mut tid = [0u8; 12];
                tid.copy_from_slice(&buf[8..20]);
                let resp = encode_stun_binding_response(&tid, mapped_sym);
                let _ = stun2.send_to(&resp, src).await;
            }
        }
    });
    let t3 = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, src)) = zcp_reflect.recv_from(&mut buf).await {
            // 仅响应 ZCP1\x03 反射探针（忽略普通 STUN 包以验证自动回退）。
            if is_zcp1_packet(&buf[..n]) && buf[4] == ZCP1_TYPE_REFLECT_REQ && n >= 21 {
                let mut nonce = [0u8; 16];
                nonce.copy_from_slice(&buf[5..21]);
                let resp = encode_zcp1_reflect_response(&nonce, mapped_cone);
                let _ = zcp_reflect.send_to(&resp, src).await;
            }
        }
    });

    // 1) STUN1 + ZCP1 反射返回完全相同的外网映射端口 -> FullCone。
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let res_cone = probe_nat_on_socket(
        &sock,
        &[stun1_addr, zcp_reflect_addr],
        Duration::from_millis(600),
    )
    .await;
    assert_eq!(res_cone.probes_succeeded, 2);
    assert_eq!(res_cone.external_addr, Some(mapped_cone));
    assert_eq!(res_cone.nat_kind, NatKind::FullCone);

    // 2) STUN1 与 STUN2 返回不同端口 -> Symmetric。
    let res_sym =
        probe_nat_on_socket(&sock, &[stun1_addr, stun2_addr], Duration::from_millis(600)).await;
    assert_eq!(res_sym.probes_succeeded, 2);
    assert_eq!(res_sym.nat_kind, NatKind::Symmetric);

    t1.abort();
    t2.abort();
    t3.abort();
}

/// 2. 真实本机 UDP 双节点同时打洞 + QUIC TLS 1.3 + 双向 Ed25519 鉴权 + P2pDirect 投递 + 未授权 SecurityBlocked。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p2p_quic_simultaneous_hole_punch_mutual_auth_delivery_and_security_block() {
    let now_ms = now_unix_ms();
    let f = build_two_peer_fixture(now_ms);
    let member_a = f.state.active_members[&f.mid_a].clone();
    let member_b = f.state.active_members[&f.mid_b].clone();

    let received_by_b: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let received_by_a: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let b_calls = Arc::new(AtomicUsize::new(0));

    let a_recv = Arc::clone(&received_by_a);
    let a_keys_cb = Arc::clone(&f.keys_a);
    let a_mid = f.mid_a;
    let b_pub_key = member_b.identity.signing_public_key;

    let node_a = Arc::new(
        P2pNode::bind(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&f.keys_a),
            f.mid_a,
            P2pHandlers {
                on_envelope: Arc::new(move |env, _| {
                    let payload =
                        open_clipboard_envelope(env, &b_pub_key, a_mid, &a_keys_cb, now_unix_ms())
                            .map_err(|e| PeerDispatchError::SecurityBlocked(e.to_string()))?;
                    if let Some(t) = payload.text {
                        a_recv.lock().unwrap().push(t);
                    }
                    SignedReceipt::sign_for_descriptor(
                        &env.descriptor,
                        a_mid,
                        &a_keys_cb,
                        ReceiptPhase::Saved,
                        now_unix_ms(),
                    )
                    .map_err(|e| PeerDispatchError::SecurityBlocked(e.to_string()))
                }),
                ..Default::default()
            },
        )
        .await
        .expect("P2pNode A 启动应成功"),
    );

    let b_recv = Arc::clone(&received_by_b);
    let b_keys_cb = Arc::clone(&f.keys_b);
    let b_mid = f.mid_b;
    let a_pub_key = member_a.identity.signing_public_key;
    let b_calls_cb = Arc::clone(&b_calls);

    let node_b = Arc::new(
        P2pNode::bind(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&f.keys_b),
            f.mid_b,
            P2pHandlers {
                on_envelope: Arc::new(move |env, _| {
                    b_calls_cb.fetch_add(1, Ordering::AcqRel);
                    let payload =
                        open_clipboard_envelope(env, &a_pub_key, b_mid, &b_keys_cb, now_unix_ms())
                            .map_err(|e| PeerDispatchError::SecurityBlocked(e.to_string()))?;
                    if let Some(t) = payload.text {
                        b_recv.lock().unwrap().push(t);
                    }
                    SignedReceipt::sign_for_descriptor(
                        &env.descriptor,
                        b_mid,
                        &b_keys_cb,
                        ReceiptPhase::Saved,
                        now_unix_ms(),
                    )
                    .map_err(|e| PeerDispatchError::SecurityBlocked(e.to_string()))
                }),
                ..Default::default()
            },
        )
        .await
        .expect("P2pNode B 启动应成功"),
    );

    // 双方仅注册授权身份（不预先填写对端 UDP 地址，完全通过签名信令与 ZCP1 双向打洞发现并打通）。
    node_a.set_authorized_peers(vec![member_b.clone()]);
    node_b.set_authorized_peers(vec![member_a.clone()]);

    // 内存信令转发桥模拟中转 WS 转发 P2pSignal（不触碰任何数据流）。
    let handle = Handle::current();
    let node_b_sig = Arc::clone(&node_b);
    let handle_a = handle.clone();
    node_a.set_signal_sender(Some(Arc::new(move |_target, from, sig| {
        let nb = Arc::clone(&node_b_sig);
        handle_a.spawn(async move {
            let _ = nb.handle_incoming_signal(from, sig).await;
        });
        true
    })));

    let node_a_sig = Arc::clone(&node_a);
    let handle_b = handle.clone();
    node_b.set_signal_sender(Some(Arc::new(move |_target, from, sig| {
        let na = Arc::clone(&node_a_sig);
        handle_b.spawn(async move {
            let _ = na.handle_incoming_signal(from, sig).await;
        });
        true
    })));

    // 1. 校验篡改候选地址的 P2pSignal 必须被验签拦截并返回 SecurityBlocked。
    let mut tampered_sig = P2pSignalPayload::sign(
        [0x77; 16],
        P2pSignalKind::Offer,
        &f.keys_a,
        f.mid_a,
        f.mid_b,
        NatKind::FullCone,
        vec![P2pCandidate {
            addr: node_a.local_addr().to_string(),
            kind: P2pCandidateKind::Host,
            priority: 100,
        }],
        [0x88; 16],
        now_unix_ms(),
    )
    .unwrap();
    tampered_sig.candidates[0].addr = "198.51.100.66:12345".to_string();
    let tamper_err = node_b
        .handle_incoming_signal(f.mid_a, tampered_sig)
        .await
        .unwrap_err();
    assert!(
        tamper_err.is_security_blocked(),
        "篡改候选地址的 P2P 信令必须被安全阻断"
    );

    // 2. 发起真实双节点同时打洞 + 同一单端口建立 QUIC TLS 1.3 + 双向 Ed25519 鉴权。
    let punched_addr = node_a
        .initiate_hole_punch(f.mid_b, Duration::from_secs(5))
        .await
        .expect("真实本机 UDP 双节点打洞与 QUIC 建链应成功");
    assert_eq!(punched_addr, node_b.local_addr());

    let diag_a = node_a.diagnostics();
    assert_eq!(diag_a.local_udp_addr, node_a.local_addr());
    assert!(diag_a.connected_peers.contains(&f.mid_b));
    assert!(diag_a.punch_attempts >= 1);
    assert_eq!(diag_a.punch_successes, 1);

    // 3. 通过 P2pTransport 端到端发送剪贴板密文（A -> B），验证 DeliveryRoute::P2pDirect 与签名回执！
    let p2p_transport_a = P2pTransport::new(Arc::clone(&node_a), handle.clone());
    let env_a_to_b = seal_clipboard_envelope(
        EventId::random(),
        f.group_id,
        f.mid_a,
        &f.keys_a,
        1,
        &[&member_b],
        &ClipboardPayload::text("QUIC P2P 穿透直连加密消息", true),
        now_unix_ms(),
        60_000,
    )
    .unwrap();

    let outcome = p2p_transport_a.send_envelope(f.mid_b, &env_a_to_b);
    let receipt = match outcome {
        SendOutcome::AcceptedByPeer { route, receipt } => {
            assert_eq!(route, DeliveryRoute::P2pDirect);
            receipt
        }
        other => panic!("期望 P2pDirect 投递成功，实际: {other:?}"),
    };
    receipt
        .verify_against(
            &env_a_to_b.descriptor,
            f.mid_b,
            &member_b.identity.signing_public_key,
            now_unix_ms() + 100,
        )
        .expect("P2P 目标端回执验签必须通过");
    assert_eq!(
        received_by_b.lock().unwrap().as_slice(),
        &["QUIC P2P 穿透直连加密消息".to_string()]
    );

    // 4. 反向 B -> A 直接复用同一条已鉴权 QUIC 连接发回消息！
    let env_b_to_a = seal_clipboard_envelope(
        EventId::random(),
        f.group_id,
        f.mid_b,
        &f.keys_b,
        1,
        &[&member_a],
        &ClipboardPayload::text("B 复用同一 QUIC 连接反向回传", true),
        now_unix_ms(),
        60_000,
    )
    .unwrap();
    let rev_outcome = node_b.send_envelope(f.mid_a, &env_b_to_a).await;
    assert!(matches!(
        rev_outcome,
        SendOutcome::AcceptedByPeer {
            route: DeliveryRoute::P2pDirect,
            ..
        }
    ));
    assert_eq!(
        received_by_a.lock().unwrap().as_slice(),
        &["B 复用同一 QUIC 连接反向回传".to_string()]
    );

    // 5. 安全红线测试：未授权第三方节点 C 尝试直接 QUIC 连接 B，以及冒充合法 A 的 membership_id -> 均必须返回 SecurityBlocked！
    let b_calls_before = b_calls.load(Ordering::Acquire);
    let keys_c = Arc::new(DeviceKeyMaterial::generate());
    let mid_c = MembershipId::random();
    let node_c = P2pNode::bind(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&keys_c),
        mid_c,
        P2pHandlers::default(),
    )
    .await
    .unwrap();
    node_c.upsert_authorized_peer(member_b.clone(), Some(node_b.local_addr()));

    let attack_env = seal_clipboard_envelope(
        EventId::random(),
        f.group_id,
        mid_c,
        &keys_c,
        1,
        &[&member_b],
        &ClipboardPayload::text("未授权 QUIC 攻击载荷", true),
        now_unix_ms(),
        60_000,
    )
    .unwrap();

    let out_unauth = node_c.send_envelope(f.mid_b, &attack_env).await;
    assert!(
        matches!(out_unauth, SendOutcome::SecurityBlocked(_)),
        "未授权 QUIC 节点必须返回 SecurityBlocked，实际: {out_unauth:?}"
    );

    // 冒充合法成员 A 的 membership_id 但持有错误私钥。
    node_c.set_self_membership_id(f.mid_a);
    let out_impersonate = node_c.send_envelope(f.mid_b, &attack_env).await;
    assert!(
        matches!(out_impersonate, SendOutcome::SecurityBlocked(_)),
        "冒充合法成员 ID 的 QUIC 节点必须返回 SecurityBlocked，实际: {out_impersonate:?}"
    );
    assert_eq!(
        b_calls.load(Ordering::Acquire),
        b_calls_before,
        "未授权连接绝不能触发目标业务回调"
    );

    node_a.shutdown().await;
    node_b.shutdown().await;
    node_c.shutdown().await;
}

/// 3. LAN TLS 1.3 与 QUIC P2P 流式文件分块拉取（真实 EncryptedFileVault）与密文篡改阻断测试。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lan_and_p2p_file_chunk_streaming_and_tamper_blocking() {
    let now_ms = now_unix_ms();
    let f = build_two_peer_fixture(now_ms);
    let member_a = f.state.active_members[&f.mid_a].clone();
    let member_b = f.state.active_members[&f.mid_b].clone();

    let tmp_root = std::env::temp_dir().join(format!(
        "zclip_net_chunk_test_{}",
        hex::encode(random_bytes::<6>())
    ));
    let src_dir = tmp_root.join("src");
    let vault_a_dir = tmp_root.join("vault_a");
    let vault_b_dir = tmp_root.join("vault_b");
    let out_dir = tmp_root.join("out");
    std::fs::create_dir_all(&src_dir).unwrap();

    // 生成一个跨多个 256 KiB 分块的测试文件（600 KiB -> 3 个分块）。
    let src_file = src_dir.join("report.bin");
    let original_bytes: Vec<u8> = (0..(600 * 1024)).map(|i| (i % 251) as u8).collect();
    std::fs::write(&src_file, &original_bytes).unwrap();

    let vault_a = Arc::new(EncryptedFileVault::open(&vault_a_dir).unwrap());
    let vault_b = Arc::new(EncryptedFileVault::open(&vault_b_dir).unwrap());
    let transfer_id = EventId::random();
    let sealed = vault_a
        .seal_files(transfer_id, &[src_file], 10 * 1024 * 1024)
        .unwrap();
    assert_eq!(sealed.manifest.files[0].chunks.len(), 3);

    // 1) LAN TLS 1.3 正常流式拉取前 2 块 + P2P QUIC 拉取第 3 块并完整还原校验明文一致。
    let lan_a = LanNode::bind(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&f.keys_a),
        f.mid_a,
        LanHandlers {
            on_file_chunk_request: Some(file_chunk_handler_from_vault(Arc::clone(&vault_a))),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let lan_b = LanNode::bind(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&f.keys_b),
        f.mid_b,
        LanHandlers::default(),
    )
    .await
    .unwrap();
    lan_a.upsert_authorized_peer(member_b.clone(), Some(lan_b.local_addr()));
    lan_b.upsert_authorized_peer(member_a.clone(), Some(lan_a.local_addr()));

    for chunk in &sealed.manifest.files[0].chunks[..2] {
        let ct = lan_b
            .fetch_file_chunk(
                f.mid_a,
                transfer_id,
                0,
                chunk.index,
                chunk.ciphertext_digest,
            )
            .await
            .expect("LAN 拉取加密分块应成功");
        vault_b.write_chunk(&chunk.ciphertext_digest, &ct).unwrap();
    }

    let p2p_a = P2pNode::bind(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&f.keys_a),
        f.mid_a,
        P2pHandlers {
            on_file_chunk_request: Some(file_chunk_handler_from_vault(Arc::clone(&vault_a))),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let p2p_b = P2pNode::bind(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&f.keys_b),
        f.mid_b,
        P2pHandlers::default(),
    )
    .await
    .unwrap();
    p2p_a.upsert_authorized_peer(member_b.clone(), Some(p2p_b.local_addr()));
    p2p_b.upsert_authorized_peer(member_a.clone(), Some(p2p_a.local_addr()));

    let chunk2 = &sealed.manifest.files[0].chunks[2];
    let ct2 = p2p_b
        .fetch_file_chunk(
            f.mid_a,
            transfer_id,
            0,
            chunk2.index,
            chunk2.ciphertext_digest,
        )
        .await
        .expect("P2P QUIC 拉取加密分块应成功");
    vault_b
        .write_chunk(&chunk2.ciphertext_digest, &ct2)
        .unwrap();

    assert!(vault_b.has_all_chunks(&sealed.manifest));
    let restored_paths = vault_b
        .materialize_files(&sealed.manifest, &out_dir)
        .expect("从密文仓流式还原文件应成功");
    assert_eq!(std::fs::read(&restored_paths[0]).unwrap(), original_bytes);

    // 2) 篡改密文阻断测试：模拟恶意节点返回被篡改的密文字节 -> LAN 与 P2P 均必须触发 SecurityBlocked！
    let evil_lan_a = LanNode::bind(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&f.keys_a),
        f.mid_a,
        LanHandlers {
            on_file_chunk_request: Some(Arc::new(|_, _, _, _| Ok(b"tampered-ciphertext".to_vec()))),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    evil_lan_a.upsert_authorized_peer(member_b.clone(), Some(lan_b.local_addr()));
    lan_b.update_peer_addr(f.mid_a, evil_lan_a.local_addr());

    let lan_tamper_err = lan_b
        .fetch_file_chunk(
            f.mid_a,
            transfer_id,
            0,
            chunk2.index,
            chunk2.ciphertext_digest,
        )
        .await
        .unwrap_err();
    assert!(
        lan_tamper_err.is_security_blocked(),
        "LAN 收到摘要不匹配的篡改分块必须触发 SecurityBlocked，实际: {lan_tamper_err:?}"
    );

    let evil_p2p_a = P2pNode::bind(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&f.keys_a),
        f.mid_a,
        P2pHandlers {
            on_file_chunk_request: Some(Arc::new(|_, _, _, _| Ok(b"tampered-p2p-chunk".to_vec()))),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    evil_p2p_a.upsert_authorized_peer(member_b.clone(), Some(p2p_b.local_addr()));
    let p2p_b_fresh = P2pNode::bind(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&f.keys_b),
        f.mid_b,
        P2pHandlers::default(),
    )
    .await
    .unwrap();
    p2p_b_fresh.upsert_authorized_peer(member_a.clone(), Some(evil_p2p_a.local_addr()));

    let p2p_tamper_err = p2p_b_fresh
        .fetch_file_chunk(
            f.mid_a,
            transfer_id,
            0,
            chunk2.index,
            chunk2.ciphertext_digest,
        )
        .await
        .unwrap_err();
    assert!(
        p2p_tamper_err.is_security_blocked(),
        "P2P 收到摘要不匹配的篡改分块必须触发 SecurityBlocked，实际: {p2p_tamper_err:?}"
    );

    lan_a.shutdown().await;
    evil_lan_a.shutdown().await;
    lan_b.shutdown().await;
    p2p_a.shutdown().await;
    evil_p2p_a.shutdown().await;
    p2p_b.shutdown().await;
    p2p_b_fresh.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp_root);
}

/// 模拟服务端认证挑战缓存项。
struct MockChallengeRecord {
    begin: AuthBeginResponse,
    device_id: DeviceId,
    signing_public_key: [u8; 32],
    client_nonce: [u8; 16],
    client_eph_pub: [u8; 32],
    auth_proof_key: [u8; 32],
}

/// 模拟支持跨网配对、分块文件暂存与 WS P2P 信令转发的轻量内存服务端状态。
struct ExtendedMockRelayState {
    server_key: ServerIdentityKey,
    password: String,
    challenges: HashMap<[u8; 16], MockChallengeRecord>,
    sessions: HashMap<String, DeviceId>,
    pairing_secrets: HashMap<[u8; 16], [u8; 16]>,
    pairing_items: HashMap<[u8; 16], Vec<PairingRelayItem>>,
    blobs: HashMap<String, Vec<u8>>,
    ws_p2p_signals_received: Vec<(MembershipId, MembershipId, P2pSignalKind)>,
}

impl Default for ExtendedMockRelayState {
    fn default() -> Self {
        Self {
            server_key: ServerIdentityKey::generate(),
            password: String::new(),
            challenges: HashMap::new(),
            sessions: HashMap::new(),
            pairing_secrets: HashMap::new(),
            pairing_items: HashMap::new(),
            blobs: HashMap::new(),
            ws_p2p_signals_received: Vec::new(),
        }
    }
}

async fn start_extended_mock_relay(
    state: Arc<Mutex<ExtendedMockRelayState>>,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();

    let handle = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let mut peek = [0u8; 1024];
                let Ok(n) = stream.peek(&mut peek).await else {
                    return;
                };
                let head = String::from_utf8_lossy(&peek[..n]);
                if head.starts_with(&format!("GET {PATH_WS}"))
                    && head.to_ascii_lowercase().contains("upgrade: websocket")
                {
                    let Ok(mut ws) = accept_async(stream).await else {
                        return;
                    };
                    while let Some(Ok(WsMessage::Binary(bytes))) = ws.next().await {
                        let Ok(frame) = ciborium::from_reader::<RelayWsFrame, _>(bytes.as_slice())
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
                            }
                            RelayWsFrame::P2pSignal {
                                target_membership_id,
                                from_membership_id,
                                signal,
                            } => {
                                st.lock().unwrap().ws_p2p_signals_received.push((
                                    target_membership_id,
                                    from_membership_id,
                                    signal.kind,
                                ));
                                // 原样回显给同一 WS 便于单测验证入站 on_p2p_signal 派发。
                                let mut out = Vec::new();
                                ciborium::into_writer(
                                    &RelayWsFrame::P2pSignal {
                                        target_membership_id,
                                        from_membership_id,
                                        signal,
                                    },
                                    &mut out,
                                )
                                .unwrap();
                                let _ = ws.send(WsMessage::Binary(out)).await;
                            }
                            _ => {}
                        }
                    }
                    return;
                }

                if let Some((method, path, headers, body)) = read_http(&mut stream).await {
                    let (status, resp_body) =
                        handle_extended_http(&st, &method, &path, &headers, &body);
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/cbor\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp_body.len()
                    );
                    if stream.write_all(resp.as_bytes()).await.is_ok()
                        && stream.write_all(&resp_body).await.is_ok()
                    {
                        let _ = stream.flush().await;
                        let _ = stream.shutdown().await;
                        // 等待对端读完响应关闭连接后再释放句柄，避免 Windows 环回提前发送 TCP RST。
                        let mut drain = [0u8; 64];
                        let _ = tokio::time::timeout(
                            Duration::from_millis(200),
                            stream.read(&mut drain),
                        )
                        .await;
                    }
                }
            });
        }
    });

    (addr, handle)
}

async fn read_http(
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
    let mut lines = header_text.lines();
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

fn handle_extended_http(
    state: &Arc<Mutex<ExtendedMockRelayState>>,
    method: &str,
    path: &str,
    headers: &HashMap<String, String>,
    body: &[u8],
) -> (&'static str, Vec<u8>) {
    let mut guard = state.lock().unwrap();
    let mut out = Vec::new();

    if method == "POST" && path == PATH_AUTH_BEGIN {
        let req: AuthBeginRequest = ciborium::from_reader(body).unwrap();
        if req.protocol != PROTOCOL_VERSION {
            return ("401 Unauthorized", Vec::new());
        }
        let challenge_id = random_bytes::<16>();
        let server_nonce = random_bytes::<32>();
        let server_eph = EphemeralX25519Key::generate();
        let server_eph_pub = server_eph.public_bytes();
        let server_identity_pub = guard.server_key.public_key_bytes();
        let issued_at_ms = now_unix_ms();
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
            MockChallengeRecord {
                begin: resp.clone(),
                device_id: DeviceId(req.identity.device_id),
                signing_public_key: req.identity.signing_public_key,
                client_nonce: req.client_nonce,
                client_eph_pub: req.client_eph_pub,
                auth_proof_key: auth_keys.auth_proof_key,
            },
        );
        ciborium::into_writer(&resp, &mut out).unwrap();
        return ("200 OK", out);
    }

    if method == "POST" && path == PATH_AUTH_FINISH {
        let req: AuthFinishRequest = ciborium::from_reader(body).unwrap();
        let Some(MockChallengeRecord {
            begin,
            device_id: dev_id,
            signing_public_key: pub_key,
            client_nonce,
            client_eph_pub,
            auth_proof_key,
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
        if !guard.password.is_empty() {
            let expected_hash = hash_relay_credential(&guard.password);
            let proof_ok = match (&req.credential_kind, req.credential_proof.as_deref()) {
                (AuthCredentialKind::SecretProof, Some(p)) if p.len() == 32 => {
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(p);
                    verify_credential_proof(&auth_proof_key, &expected_hash, &arr)
                }
                _ => false,
            };
            if !proof_ok {
                return ("401 Unauthorized", Vec::new());
            }
        }
        let token = random_bytes::<16>();
        guard.sessions.insert(hex::encode(token), dev_id);
        ciborium::into_writer(
            &AuthFinishResponse {
                session_token: token,
                expires_at_ms: now_unix_ms() + 3_600_000,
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
        return ("200 OK", out);
    }

    let sender_device_id = headers
        .get("x-zclip-session")
        .and_then(|tok| guard.sessions.get(tok).copied());
    let Some(sender_device_id) = sender_device_id else {
        return ("401 Unauthorized", Vec::new());
    };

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
            expires_at_ms: now_unix_ms() + req.ttl_ms,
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
                sender_device_id,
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

    if method == "POST" && path == PATH_FILES_STAGE {
        let req: StageFileRequest = ciborium::from_reader(body).unwrap();
        let tickets = req
            .chunks
            .iter()
            .map(|c| {
                let present = guard.blobs.contains_key(&c.digest.to_hex());
                StageFileUploadTicket {
                    digest: c.digest,
                    upload_token: if present {
                        String::new()
                    } else {
                        "file-chunk-token".to_string()
                    },
                    already_present: present,
                }
            })
            .collect();
        ciborium::into_writer(
            &StageFileResponse {
                tickets,
                staging_expires_at_ms: req.expires_at_ms,
            },
            &mut out,
        )
        .unwrap();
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

    ("404 Not Found", Vec::new())
}

/// 4. `RelayInviteCode` 编解码脱敏、端到端加密跨网双签配对往返、分块文件暂存下载与 WS P2P 信令测试。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_invite_code_e2ee_pairing_file_staging_and_ws_p2p_signal() {
    let state = Arc::new(Mutex::new(ExtendedMockRelayState {
        password: "relay-test-password".to_string(),
        ..Default::default()
    }));
    let (addr, server_task) = start_extended_mock_relay(Arc::clone(&state)).await;

    let keys_a = Arc::new(DeviceKeyMaterial::generate());
    let keys_b = Arc::new(DeviceKeyMaterial::generate());
    let now_ms = now_unix_ms();

    let g_a = MembershipRecord::create_genesis(&keys_a, "Inviter-Mac", now_ms).unwrap();
    let s0 = evaluate_group_records(std::slice::from_ref(&g_a)).unwrap();
    let gid = s0.group_id;
    let mid_a = *s0.active_members.keys().next().unwrap();
    let a_records = Arc::new(Mutex::new(vec![g_a]));

    let cfg = RelayClientConfig {
        request_timeout_ms: 5_000,
        ..RelayClientConfig::new(format!("http://{addr}"), "relay-test-password")
    };
    let client_a = Arc::new(RelayClient::new(cfg.clone(), Arc::clone(&keys_a)).unwrap());
    let client_b = Arc::new(RelayClient::new(cfg, Arc::clone(&keys_b)).unwrap());

    // 1) 生成跨网配对邀请码并验证编解码往返及 Debug 严格脱敏（含 pairing_secret 与 e2ee_key）。
    let invite =
        open_relay_pairing_invite(&client_a, gid, mid_a, &keys_a, DEFAULT_RELAY_PAIRING_TTL_MS)
            .await
            .expect("申请跨网配对引导会话应成功");
    let debug_str = format!("{invite:?}");
    assert!(debug_str.contains("[REDACTED]"));
    assert!(!debug_str.contains(&hex::encode(invite.pairing_secret)));
    assert!(!debug_str.contains(&hex::encode(invite.e2ee_key)));

    let encoded = invite.encode_string().unwrap();
    assert!(encoded.starts_with("zclip-relay://"));
    let decoded_invite = RelayInviteCode::decode_string(&encoded).unwrap();
    assert_eq!(decoded_invite, invite);

    // 2) 并发执行邀请方与被邀请方端到端加密跨网双签配对。
    let a_records_cb = Arc::clone(&a_records);
    let inviter_fut = inviter_run_relay_pairing(
        &client_a,
        &invite,
        gid,
        mid_a,
        &keys_a,
        "Inviter-Mac",
        s0.next_deps(),
        Arc::new(move |add_rec, _member| {
            let mut guard = a_records_cb.lock().unwrap();
            guard.push(add_rec);
            Ok(guard.clone())
        }),
        Duration::from_millis(30),
        Duration::from_secs(5),
    );
    let invitee_fut = invitee_run_relay_pairing(
        &client_b,
        &decoded_invite,
        &keys_b,
        "Invitee-Win",
        Duration::from_millis(30),
        Duration::from_secs(5),
    );

    let (inviter_out, invitee_out) =
        tokio::try_join!(inviter_fut, invitee_fut).expect("跨网端到端加密双签配对往返应成功");
    assert_eq!(inviter_out.verification_code, invitee_out.verification_code);
    assert_eq!(
        inviter_out.added_member.membership_id,
        invitee_out.assigned_membership_id
    );
    let final_state = evaluate_group_records(&invitee_out.group_records).unwrap();
    assert!(final_state.is_active(&mid_a));
    assert!(final_state.is_active(&invitee_out.assigned_membership_id));

    // 校验服务端引导信箱中绝无任何明文设备名称泄露（全部为端到端密文）。
    {
        let guard = state.lock().unwrap();
        let relayed = guard.pairing_items.get(&invite.pairing_id).unwrap();
        assert_eq!(
            relayed.len(),
            3,
            "应包含 Hello / Confirm / Accepted 三条密文帧"
        );
        for item in relayed {
            assert!(!item.payload.windows(11).any(|w| w == b"Inviter-Mac"));
            assert!(!item.payload.windows(11).any(|w| w == b"Invitee-Win"));
        }
    }

    // 3) 测试分块文件暂存、去重跳过上传与下载摘要校验（含篡改阻断）。
    let chunk_data = b"encrypted-file-chunk-payload-bytes".to_vec();
    let chunk_digest = Digest32(sha256(&chunk_data));
    let event_id = EventId::random();
    let stage_req = StageFileRequest::sign(
        event_id,
        gid,
        &keys_a,
        vec![invitee_out.assigned_membership_id],
        now_unix_ms() + 60_000,
        vec![StageFileChunkSpec {
            digest: chunk_digest,
            length: chunk_data.len() as u32,
        }],
    )
    .unwrap();
    let stage_resp1 = client_a.stage_file_chunks(&stage_req).await.unwrap();
    assert!(!stage_resp1.tickets[0].already_present);
    assert!(client_a
        .upload_file_chunk_if_needed(&stage_resp1.tickets[0], &chunk_data)
        .await
        .unwrap());

    // 再次登记同摘要分块应命中去重，跳过重复上传。
    let stage_resp2 = client_a.stage_file_chunks(&stage_req).await.unwrap();
    assert!(stage_resp2.tickets[0].already_present);
    assert!(!client_a
        .upload_file_chunk_if_needed(&stage_resp2.tickets[0], &chunk_data)
        .await
        .unwrap());

    let downloaded = client_b
        .download_file_chunk(invitee_out.assigned_membership_id, event_id, chunk_digest)
        .await
        .unwrap();
    assert_eq!(downloaded, chunk_data);

    // 服务端篡改 Blob 内容 -> 客户端必须阻断返回 SecurityBlocked。
    state
        .lock()
        .unwrap()
        .blobs
        .insert(chunk_digest.to_hex(), b"corrupted-by-relay".to_vec());
    let tamper_err = client_b
        .download_file_chunk(invitee_out.assigned_membership_id, event_id, chunk_digest)
        .await
        .unwrap_err();
    assert!(tamper_err.is_security_blocked());

    // 4) 验证 RelayTransport::is_ws_connected、send_p2p_signal 与 on_p2p_signal 入站派发。
    let transport_a = RelayTransport::new(Arc::clone(&client_a), Handle::current());
    assert!(!transport_a.is_ws_connected());

    let (sig_tx, sig_rx) = tokio::sync::oneshot::channel();
    let sig_tx_slot = Arc::new(Mutex::new(Some(sig_tx)));
    transport_a
        .connect_ws(
            gid,
            mid_a,
            RelayInboundHandlers {
                on_p2p_signal: Some(Arc::new(move |from, sig| {
                    if let Some(tx) = sig_tx_slot.lock().unwrap().take() {
                        let _ = tx.send((from, sig));
                    }
                })),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(transport_a.is_ws_connected());

    let sig = P2pSignalPayload::sign(
        [0x33; 16],
        P2pSignalKind::Offer,
        &keys_a,
        mid_a,
        invitee_out.assigned_membership_id,
        NatKind::FullCone,
        vec![],
        [0x44; 16],
        now_unix_ms(),
    )
    .unwrap();
    assert!(transport_a.send_p2p_signal(invitee_out.assigned_membership_id, mid_a, sig.clone()));

    let (got_from, got_sig) = tokio::time::timeout(Duration::from_secs(2), sig_rx)
        .await
        .expect("等待 WS P2P 信令回显超时")
        .unwrap();
    assert_eq!(got_from, mid_a);
    assert_eq!(got_sig, sig);

    transport_a.disconnect_ws();
    assert!(!transport_a.is_ws_connected());
    server_task.abort();
}

/// 测试用可控模拟传输实现。
struct MockTierTransport {
    outcome: Mutex<SendOutcome>,
    calls: AtomicUsize,
}

impl MockTierTransport {
    fn new(outcome: SendOutcome) -> Self {
        Self {
            outcome: Mutex::new(outcome),
            calls: AtomicUsize::new(0),
        }
    }

    fn set(&self, outcome: SendOutcome) {
        *self.outcome.lock().unwrap() = outcome;
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::Acquire)
    }
}

impl Transport for MockTierTransport {
    fn send_envelope(
        &self,
        _target_membership_id: MembershipId,
        _envelope: &EncryptedEnvelope,
    ) -> SendOutcome {
        self.calls.fetch_add(1, Ordering::AcqRel);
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

/// 5. 三层 `HybridTransport`（`LanDirect` -> `P2pDirect` -> `RelayServer` 独立退避、自动恢复、安全阻断绝不回退与 `all_route_states`）。
#[test]
fn hybrid_transport_three_tier_fallback_independent_p2p_backoff_recovery_and_security_redline() {
    let clock = Arc::new(FakeClock::new(10_000));
    let f = build_two_peer_fixture(10_000);
    let member_b = f.state.active_members[&f.mid_b].clone();
    let env = seal_clipboard_envelope(
        EventId::random(),
        f.group_id,
        f.mid_a,
        &f.keys_a,
        1,
        &[&member_b],
        &ClipboardPayload::text("三层路由测试", true),
        10_000,
        60_000,
    )
    .unwrap();
    let receipt = SignedReceipt::sign_for_descriptor(
        &env.descriptor,
        f.mid_b,
        &f.keys_b,
        ReceiptPhase::Saved,
        10_010,
    )
    .unwrap();

    let lan = Arc::new(MockTierTransport::new(SendOutcome::NetworkRetryable(
        "lan_unreachable".to_string(),
    )));
    let p2p = Arc::new(MockTierTransport::new(SendOutcome::AcceptedByPeer {
        route: DeliveryRoute::P2pDirect,
        receipt: receipt.clone(),
    }));
    let relay = Arc::new(MockTierTransport::new(SendOutcome::AcceptedByPeer {
        route: DeliveryRoute::RelayServer,
        receipt: receipt.clone(),
    }));

    let router = HybridTransport::with_clock_and_config(
        Some(lan.clone()),
        Some(p2p.clone()),
        Some(relay.clone()),
        clock.clone(),
        HybridRouterConfig {
            initial_lan_probe_backoff_ms: 10_000,
            max_lan_probe_backoff_ms: 40_000,
        },
    )
    .with_p2p_probe_backoff(3_000, 12_000);

    // 1. LAN 失败 -> 自动降级 P2pDirect，不触碰 Relay。
    let o1 = router.send_envelope(f.mid_b, &env);
    assert!(matches!(
        o1,
        SendOutcome::AcceptedByPeer {
            route: DeliveryRoute::P2pDirect,
            ..
        }
    ));
    assert_eq!(
        router.route_state_for(&f.mid_b),
        Some(DeliveryRoute::P2pDirect)
    );
    assert_eq!(lan.calls(), 1);
    assert_eq!(p2p.calls(), 1);
    assert_eq!(relay.calls(), 0);

    // 2. P2P 也出现网络故障 -> 降级 RelayServer 并记录独立 P2P 退避（3s）。
    p2p.set(SendOutcome::NetworkRetryable("p2p_timeout".to_string()));
    clock.advance_ms(1_000); // t = 11_000（LAN 仍在 20_000 退避内）
    let o2 = router.send_envelope(f.mid_b, &env);
    assert!(matches!(
        o2,
        SendOutcome::AcceptedByPeer {
            route: DeliveryRoute::RelayServer,
            ..
        }
    ));
    assert_eq!(lan.calls(), 1, "LAN 仍在退避期不应被探测");
    assert_eq!(p2p.calls(), 2);
    assert_eq!(relay.calls(), 1);
    assert_eq!(
        router.route_state_for(&f.mid_b),
        Some(DeliveryRoute::RelayServer)
    );

    // 3. 在 P2P 3s 退避窗口内（t = 12_500 < 14_000）直接走 Relay，不探测 LAN 也不探测 P2P。
    clock.advance_ms(1_500);
    let _ = router.send_envelope(f.mid_b, &env);
    assert_eq!(lan.calls(), 1);
    assert_eq!(p2p.calls(), 2);
    assert_eq!(relay.calls(), 2);

    // 4. P2P 独立退避到期（t = 14_000）而 LAN 仍在退避期（20_000）-> 探测 P2P 成功自动回切 P2pDirect！
    p2p.set(SendOutcome::AcceptedByPeer {
        route: DeliveryRoute::P2pDirect,
        receipt: receipt.clone(),
    });
    clock.advance_ms(1_500); // t = 14_000
    let o4 = router.send_envelope(f.mid_b, &env);
    assert!(matches!(
        o4,
        SendOutcome::AcceptedByPeer {
            route: DeliveryRoute::P2pDirect,
            ..
        }
    ));
    assert_eq!(lan.calls(), 1, "LAN 退避尚未到期");
    assert_eq!(p2p.calls(), 3);
    assert_eq!(relay.calls(), 2, "P2P 恢复后不应再走 Relay");

    let all_states = router.all_route_states();
    assert_eq!(all_states.len(), 1);
    assert_eq!(all_states[&f.mid_b].route, DeliveryRoute::P2pDirect);
    assert_eq!(all_states[&f.mid_b].consecutive_p2p_failures, 0);
    assert_eq!(all_states[&f.mid_b].consecutive_lan_failures, 1);

    // 5. LAN 退避到期（t = 20_000）且 LAN 恢复 -> 自动回切最高优先级 LanDirect！
    lan.set(SendOutcome::AcceptedByPeer {
        route: DeliveryRoute::LanDirect,
        receipt: receipt.clone(),
    });
    clock.advance_ms(6_000); // t = 20_000
    let o5 = router.send_envelope(f.mid_b, &env);
    assert!(matches!(
        o5,
        SendOutcome::AcceptedByPeer {
            route: DeliveryRoute::LanDirect,
            ..
        }
    ));
    assert_eq!(
        router.route_state_for(&f.mid_b),
        Some(DeliveryRoute::LanDirect)
    );
    assert_eq!(
        router.all_route_states()[&f.mid_b].consecutive_lan_failures,
        0
    );

    // 6. 安全红线：LAN 返回 SecurityBlocked 时绝不回退 P2P 或 Relay；P2P 返回 SecurityBlocked 时绝不回退 Relay。
    let p2p_before = p2p.calls();
    let relay_before = relay.calls();
    lan.set(SendOutcome::SecurityBlocked(
        "lan_auth_tampered".to_string(),
    ));
    assert_eq!(
        router.send_envelope(f.mid_b, &env),
        SendOutcome::SecurityBlocked("lan_auth_tampered".to_string())
    );
    assert_eq!(p2p.calls(), p2p_before, "LAN 安全阻断绝不能回退 P2P");
    assert_eq!(relay.calls(), relay_before, "LAN 安全阻断绝不能回退 Relay");

    lan.set(SendOutcome::NetworkRetryable("lan_down".to_string()));
    p2p.set(SendOutcome::SecurityBlocked(
        "p2p_auth_tampered".to_string(),
    ));
    assert_eq!(
        router.send_envelope(f.mid_b, &env),
        SendOutcome::SecurityBlocked("p2p_auth_tampered".to_string())
    );
    assert_eq!(relay.calls(), relay_before, "P2P 安全阻断绝不能回退 Relay");
}

/// 6. 跨网配对 SAS 人工确认拒绝、Confirm 随行返回 Accepted 竞态、瞬时 503 重试与损坏帧跳过测试。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_pairing_sas_reject_immediate_accepted_race_and_transient_retry() {
    use zclip_net::{inviter_run_relay_pairing_with_confirm, PairingSasConfirmCallback};

    let state = Arc::new(Mutex::new(ExtendedMockRelayState {
        password: "relay-test-password".to_string(),
        ..Default::default()
    }));
    let (addr, server_task) = start_extended_mock_relay(Arc::clone(&state)).await;

    let keys_a = Arc::new(DeviceKeyMaterial::generate());
    let keys_b = Arc::new(DeviceKeyMaterial::generate());
    let now_ms = now_unix_ms();

    let g_a = MembershipRecord::create_genesis(&keys_a, "Inviter-A", now_ms).unwrap();
    let s0 = evaluate_group_records(std::slice::from_ref(&g_a)).unwrap();
    let gid = s0.group_id;
    let mid_a = *s0.active_members.keys().next().unwrap();

    let cfg = RelayClientConfig {
        request_timeout_ms: 5_000,
        ..RelayClientConfig::new(format!("http://{addr}"), "relay-test-password")
    };
    let client_a = Arc::new(RelayClient::new(cfg.clone(), Arc::clone(&keys_a)).unwrap());
    let client_b = Arc::new(RelayClient::new(cfg, Arc::clone(&keys_b)).unwrap());

    // 1) SAS 人工确认返回 false：邀请方发送加密 Rejected，被邀请方收到安全拒绝且绝不入组。
    let invite_rej =
        open_relay_pairing_invite(&client_a, gid, mid_a, &keys_a, DEFAULT_RELAY_PAIRING_TTL_MS)
            .await
            .unwrap();
    let on_accepted_calls = Arc::new(AtomicUsize::new(0));
    let on_accepted_flag = Arc::clone(&on_accepted_calls);
    let deny_cb: PairingSasConfirmCallback = Arc::new(|prompt| {
        assert_eq!(prompt.verification_code.len(), 6);
        assert_eq!(prompt.peer_name, "Invitee-B");
        Box::pin(async { false })
    });

    let inviter_res = inviter_run_relay_pairing_with_confirm(
        &client_a,
        &invite_rej,
        gid,
        mid_a,
        &keys_a,
        "Inviter-A",
        s0.next_deps(),
        Some(deny_cb),
        Arc::new(move |_, _| {
            on_accepted_flag.fetch_add(1, Ordering::AcqRel);
            Ok(vec![])
        }),
        Duration::from_millis(20),
        Duration::from_secs(5),
    );
    let invitee_res = invitee_run_relay_pairing(
        &client_b,
        &invite_rej,
        &keys_b,
        "Invitee-B",
        Duration::from_millis(20),
        Duration::from_secs(5),
    );
    let (ra, rb) = tokio::join!(inviter_res, invitee_res);
    assert!(ra.is_err(), "用户拒绝 SAS 确认时邀请方必须返回错误");
    let rb_err = rb.unwrap_err();
    assert!(
        rb_err.is_security_blocked(),
        "被邀请方收到加密 Rejected 必须返回 SecurityBlocked，实际: {rb_err:?}"
    );
    assert_eq!(on_accepted_calls.load(Ordering::Acquire), 0);

    // 2) 信箱注入损坏/伪造密文帧（恶意中转试图注入假包）必须被安全跳过而不影响正常双签完成。
    let invite_ok =
        open_relay_pairing_invite(&client_a, gid, mid_a, &keys_a, DEFAULT_RELAY_PAIRING_TTL_MS)
            .await
            .unwrap();
    // 提前在信箱中注入一条无法用客户端带外 e2ee_key 解密的垃圾包。
    {
        let mut guard = state.lock().unwrap();
        let list = guard.pairing_items.entry(invite_ok.pairing_id).or_default();
        list.push(PairingRelayItem {
            seq: 1,
            sender_device_id: DeviceId([0xEE; 32]),
            payload: b"malicious-relay-forged-payload".to_vec(),
        });
    }

    let a_records = Arc::new(Mutex::new(vec![g_a]));
    let a_records_cb = Arc::clone(&a_records);
    let approve_cb: PairingSasConfirmCallback = Arc::new(|_prompt| Box::pin(async { true }));
    let (ok_a, ok_b) = tokio::try_join!(
        inviter_run_relay_pairing_with_confirm(
            &client_a,
            &invite_ok,
            gid,
            mid_a,
            &keys_a,
            "Inviter-A",
            s0.next_deps(),
            Some(approve_cb),
            Arc::new(move |add_rec, _| {
                let mut g = a_records_cb.lock().unwrap();
                g.push(add_rec);
                Ok(g.clone())
            }),
            Duration::from_millis(20),
            Duration::from_secs(5),
        ),
        invitee_run_relay_pairing(
            &client_b,
            &invite_ok,
            &keys_b,
            "Invitee-B",
            Duration::from_millis(20),
            Duration::from_secs(5),
        )
    )
    .expect("信箱存在单条坏包时应安全跳过并完成跨网双签配对");
    assert_eq!(ok_a.verification_code, ok_b.verification_code);

    // 3) 校验全零 e2ee_key 的非法邀请码在解码阶段即被安全拦截。
    let mut zero_key_invite = invite_ok.clone();
    zero_key_invite.e2ee_key = [0u8; 32];
    let zero_encoded = zero_key_invite.encode_string().unwrap();
    let zero_err = RelayInviteCode::decode_string(&zero_encoded).unwrap_err();
    assert!(zero_err.is_security_blocked());

    server_task.abort();
}

/// 7. 测试 `invitee_run_relay_pairing` 竞态修复：发 `Confirm` 随行返回 `Accepted` 必须立即接纳，
///    且轮询遇瞬时 503 网络错误时通过退避重试成功恢复。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_pairing_invitee_immediate_reply_race_and_transient_503_recovery() {
    use zclip_net::{
        create_pairing_hello, inviter_finalize_membership_add, inviter_verify_confirm_code,
    };

    let keys_a = Arc::new(DeviceKeyMaterial::generate());
    let keys_b = Arc::new(DeviceKeyMaterial::generate());
    let now_ms = now_unix_ms();

    let g_a = MembershipRecord::create_genesis(&keys_a, "Fast-Inviter", now_ms).unwrap();
    let s0 = evaluate_group_records(std::slice::from_ref(&g_a)).unwrap();
    let gid = s0.group_id;
    let mid_a = *s0.active_members.keys().next().unwrap();

    let pairing_id = random_bytes::<16>();
    let pairing_secret = random_bytes::<16>();
    let e2ee_key = random_bytes::<32>();

    // 用与客户端完全一致的派生算法预加密 Hello，并在 Confirm POST 时当场把 Accepted 塞进 reply_items 返回。
    let mut seed_input = Vec::new();
    seed_input.extend_from_slice(b"zclip/v2/relay-pairing-seed-e2ee\0");
    seed_input.extend_from_slice(&e2ee_key);
    seed_input.extend_from_slice(&pairing_id);
    seed_input.extend_from_slice(&pairing_secret);
    let seed = sha256(&seed_input);
    let cipher =
        zclip_crypto::e2ee::LocalStorageCipher::derive(&seed, "relay-pairing-channel").unwrap();
    let mut aad = Vec::new();
    aad.extend_from_slice(b"zclip/v2/relay-pairing-aad\0");
    aad.extend_from_slice(&pairing_id);
    aad.extend_from_slice(&keys_a.device_id());

    let hello = create_pairing_hello(gid, mid_a, &keys_a, "Fast-Inviter", s0.next_deps()).unwrap();
    let mut hello_plain = Vec::new();
    ciborium::into_writer(&hello, &mut hello_plain).unwrap();
    let hello_ct = cipher.encrypt(&hello_plain, &aad).unwrap();

    // 启动定制模拟服务：第 1 次 exchange 返回 503（验证瞬时退避重试），第 2 次返回 Hello，
    // 第 3 次收到 Confirm 时立刻签发 Accepted 并作为本次 Confirm 的 reply_items 随行返回（后续轮询不再返回）！
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let exchange_calls = Arc::new(AtomicUsize::new(0));
    let exchange_calls_srv = Arc::clone(&exchange_calls);
    let keys_a_srv = Arc::clone(&keys_a);
    let hello_srv = hello.clone();
    let g_a_srv = g_a.clone();
    let aad_srv = aad.clone();

    let srv_key = Arc::new(ServerIdentityKey::generate());
    let srv_key_task = Arc::clone(&srv_key);
    let srv_task = tokio::spawn(async move {
        let mut sessions = HashMap::<String, DeviceId>::new();
        let mut challenges = HashMap::<[u8; 16], MockChallengeRecord>::new();
        while let Ok((mut stream, _)) = listener.accept().await {
            let Some((method, path, _headers, body)) = read_http(&mut stream).await else {
                continue;
            };
            let mut out = Vec::new();
            let (status, resp_body) = if method == "POST" && path == PATH_AUTH_BEGIN {
                let req: AuthBeginRequest = ciborium::from_reader(body.as_slice()).unwrap();
                let challenge_id = random_bytes::<16>();
                let server_nonce = random_bytes::<32>();
                let server_eph = EphemeralX25519Key::generate();
                let server_eph_pub = server_eph.public_bytes();
                let server_identity_pub = srv_key_task.public_key_bytes();
                let issued_at_ms = now_unix_ms();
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
                    &srv_key_task.signing_key(),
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
                challenges.insert(
                    resp.challenge_id,
                    MockChallengeRecord {
                        begin: resp.clone(),
                        device_id: DeviceId(req.identity.device_id),
                        signing_public_key: req.identity.signing_public_key,
                        client_nonce: req.client_nonce,
                        client_eph_pub: req.client_eph_pub,
                        auth_proof_key: auth_keys.auth_proof_key,
                    },
                );
                ciborium::into_writer(&resp, &mut out).unwrap();
                ("200 OK", out)
            } else if method == "POST" && path == PATH_AUTH_FINISH {
                let req: AuthFinishRequest = ciborium::from_reader(body.as_slice()).unwrap();
                let _rec = challenges.remove(&req.challenge_id).unwrap();
                let tok = random_bytes::<16>();
                sessions.insert(hex::encode(tok), req.device_id);
                ciborium::into_writer(
                    &AuthFinishResponse {
                        session_token: tok,
                        expires_at_ms: now_unix_ms() + 3_600_000,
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
            } else if method == "POST" && path == PATH_PAIRING_EXCHANGE {
                let req: PairingExchangeRequest = ciborium::from_reader(body.as_slice()).unwrap();
                let n = exchange_calls_srv.fetch_add(1, Ordering::AcqRel);
                if n == 0 {
                    // 模拟首次轮询遭遇瞬时 503 抖动。
                    ("503 Service Unavailable", Vec::new())
                } else if req.outbound_payload.is_none() && req.after_seq == 0 {
                    let resp = PairingExchangeResponse {
                        items: vec![PairingRelayItem {
                            seq: 1,
                            sender_device_id: DeviceId(keys_a_srv.device_id()),
                            payload: hello_ct.clone(),
                        }],
                    };
                    ciborium::into_writer(&resp, &mut out).unwrap();
                    ("200 OK", out)
                } else if let Some(confirm_ct) = req.outbound_payload {
                    // 收到被邀请方 Confirm 时，立刻解密、双签并把 Accepted 直接塞进本次 reply_items！
                    let plain = cipher.decrypt(&confirm_ct, &aad_srv).unwrap();
                    let confirm: zclip_net::PairingMessage =
                        ciborium::from_reader(plain.as_slice()).unwrap();
                    let _ = inviter_verify_confirm_code(&hello_srv, &confirm).unwrap();
                    let accepted = inviter_finalize_membership_add(
                        &hello_srv,
                        &confirm,
                        &keys_a_srv,
                        std::slice::from_ref(&g_a_srv),
                    )
                    .unwrap();
                    let mut acc_plain = Vec::new();
                    ciborium::into_writer(&accepted, &mut acc_plain).unwrap();
                    let acc_ct = cipher.encrypt(&acc_plain, &aad_srv).unwrap();

                    let resp = PairingExchangeResponse {
                        items: vec![PairingRelayItem {
                            seq: 3,
                            sender_device_id: DeviceId(keys_a_srv.device_id()),
                            payload: acc_ct,
                        }],
                    };
                    ciborium::into_writer(&resp, &mut out).unwrap();
                    ("200 OK", out)
                } else {
                    // 后续轮询故意返回空：若客户端未处理 reply_items 就会卡死超时！
                    ciborium::into_writer(&PairingExchangeResponse { items: vec![] }, &mut out)
                        .unwrap();
                    ("200 OK", out)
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

    let client_b = RelayClient::new(
        RelayClientConfig {
            request_timeout_ms: 5_000,
            ..RelayClientConfig::new(format!("http://{addr}"), "pass")
        },
        Arc::clone(&keys_b),
    )
    .unwrap();
    let invite = RelayInviteCode {
        protocol: PROTOCOL_VERSION.to_string(),
        relay_url: format!("http://{addr}"),
        pairing_id,
        pairing_secret,
        e2ee_key,
        inviter_device_id: DeviceId(keys_a.device_id()),
        short_code: "123456".to_string(),
        expires_at_ms: now_unix_ms() + 60_000,
        server_identity_pub: Some(srv_key.public_key_bytes()),
    };

    let completed = invitee_run_relay_pairing(
        &client_b,
        &invite,
        &keys_b,
        "Invitee-Race",
        Duration::from_millis(20),
        Duration::from_secs(3),
    )
    .await
    .expect("瞬时 503 重试与 Confirm 随行返回 Accepted 竞态场景均必须成功");
    let st = evaluate_group_records(&completed.group_records).unwrap();
    assert!(st.is_active(&completed.assigned_membership_id));
    assert!(exchange_calls.load(Ordering::Acquire) >= 3);

    srv_task.abort();
}

/// 8. 测试 `P2pNode::refresh_nat_if_stale`、对称 NAT 打洞失败冷却退避与双边重连替换旧连接无泄漏。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p2p_refresh_nat_if_stale_symmetric_cooldown_and_connection_replacement() {
    let now_ms = now_unix_ms();
    let f = build_two_peer_fixture(now_ms);
    let member_a = f.state.active_members[&f.mid_a].clone();
    let member_b = f.state.active_members[&f.mid_b].clone();

    // 启动两个返回不同外网端口的模拟 STUN 端点，使节点 A 识别为 Symmetric NAT。
    let stun1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let stun1_addr = stun1.local_addr().unwrap();
    let stun2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let stun2_addr = stun2.local_addr().unwrap();

    let s1 = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, src)) = stun1.recv_from(&mut buf).await {
            if is_stun_packet(&buf[..n]) {
                let mut tid = [0u8; 12];
                tid.copy_from_slice(&buf[8..20]);
                let resp = encode_stun_binding_response(&tid, "203.0.113.1:50001".parse().unwrap());
                let _ = stun1.send_to(&resp, src).await;
            }
        }
    });
    let s2 = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, src)) = stun2.recv_from(&mut buf).await {
            if is_stun_packet(&buf[..n]) {
                let mut tid = [0u8; 12];
                tid.copy_from_slice(&buf[8..20]);
                let resp = encode_stun_binding_response(&tid, "203.0.113.1:50002".parse().unwrap());
                let _ = stun2.send_to(&resp, src).await;
            }
        }
    });

    let a_keys_cb = Arc::clone(&f.keys_a);
    let a_mid = f.mid_a;
    let b_pub_key = member_b.identity.signing_public_key;
    let node_a = Arc::new(
        P2pNode::bind(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&f.keys_a),
            f.mid_a,
            P2pHandlers {
                on_envelope: Arc::new(move |env, _| {
                    let _ =
                        open_clipboard_envelope(env, &b_pub_key, a_mid, &a_keys_cb, now_unix_ms())
                            .map_err(|e| PeerDispatchError::SecurityBlocked(e.to_string()))?;
                    SignedReceipt::sign_for_descriptor(
                        &env.descriptor,
                        a_mid,
                        &a_keys_cb,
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

    let b_keys_cb = Arc::clone(&f.keys_b);
    let b_mid = f.mid_b;
    let a_pub_key = member_a.identity.signing_public_key;
    let node_b = Arc::new(
        P2pNode::bind(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&f.keys_b),
            f.mid_b,
            P2pHandlers {
                on_envelope: Arc::new(move |env, _| {
                    let _ =
                        open_clipboard_envelope(env, &a_pub_key, b_mid, &b_keys_cb, now_unix_ms())
                            .map_err(|e| PeerDispatchError::SecurityBlocked(e.to_string()))?;
                    SignedReceipt::sign_for_descriptor(
                        &env.descriptor,
                        b_mid,
                        &b_keys_cb,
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

    // 1) refresh_nat_if_stale：首次执行探测 -> 60s 内再次调用跳过返回 None -> max_age=0 强制刷新。
    let probe1 = node_a
        .refresh_nat_if_stale(&[stun1_addr, stun2_addr], Duration::from_secs(60))
        .await
        .expect("首次应触发 NAT 探测");
    assert_eq!(probe1.nat_kind, NatKind::Symmetric);

    assert!(
        node_a
            .refresh_nat_if_stale(&[stun1_addr, stun2_addr], Duration::from_secs(60))
            .await
            .is_none(),
        "未超过 max_age 不应重复探测"
    );
    assert!(
        node_a
            .refresh_nat_if_stale(&[stun1_addr, stun2_addr], Duration::ZERO)
            .await
            .is_some(),
        "max_age=0 时应立即刷新 NAT"
    );

    // 2) 对称 NAT 打洞超时后立即进入冷却退避，二次调用立刻返回 p2p_symmetric_nat_cooldown 而不盲打。
    node_a.upsert_authorized_peer(member_b.clone(), Some(node_b.local_addr()));
    node_b.upsert_authorized_peer(member_a.clone(), Some(node_a.local_addr()));
    node_a.set_signal_sender(Some(Arc::new(|_, _, _| true)));

    let err1 = node_a
        .initiate_hole_punch(f.mid_b, Duration::from_millis(80))
        .await
        .unwrap_err();
    assert!(err1.to_string().contains("p2p_hole_punch_timeout"));

    let t0 = tokio::time::Instant::now();
    let err2 = node_a
        .initiate_hole_punch(f.mid_b, Duration::from_secs(3))
        .await
        .unwrap_err();
    assert!(
        err2.to_string().contains("p2p_symmetric_nat_cooldown"),
        "对称 NAT 冷却期内应立即返回冷却错误，实际: {err2}"
    );
    assert!(
        t0.elapsed() < Duration::from_millis(200),
        "冷却命中应瞬时返回，绝不盲打等待"
    );

    // 3) 双向同时建链覆盖缓存连接测试：A->B 建链后 B->A 反向也主动建链替换，双方通信正常且无泄漏。
    let env_ab = seal_clipboard_envelope(
        EventId::random(),
        f.group_id,
        f.mid_a,
        &f.keys_a,
        1,
        &[&member_b],
        &ClipboardPayload::text("连接 1", true),
        now_unix_ms(),
        60_000,
    )
    .unwrap();
    assert!(matches!(
        node_a.send_envelope(f.mid_b, &env_ab).await,
        SendOutcome::AcceptedByPeer {
            route: DeliveryRoute::P2pDirect,
            ..
        }
    ));

    // 启动第二个 B2 节点模拟对端重启换端口后重新主动连入 A，替换 A 上缓存的旧 B 连接。
    let node_b2 = Arc::new(
        P2pNode::bind(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&f.keys_b),
            f.mid_b,
            P2pHandlers {
                on_envelope: Arc::new({
                    let bk = Arc::clone(&f.keys_b);
                    let bm = f.mid_b;
                    let ap = member_a.identity.signing_public_key;
                    move |env, _| {
                        let _ = open_clipboard_envelope(env, &ap, bm, &bk, now_unix_ms())
                            .map_err(|e| PeerDispatchError::SecurityBlocked(e.to_string()))?;
                        SignedReceipt::sign_for_descriptor(
                            &env.descriptor,
                            bm,
                            &bk,
                            ReceiptPhase::Saved,
                            now_unix_ms(),
                        )
                        .map_err(|e| PeerDispatchError::SecurityBlocked(e.to_string()))
                    }
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap(),
    );
    node_b2.upsert_authorized_peer(member_a.clone(), Some(node_a.local_addr()));

    let env_b2_a = seal_clipboard_envelope(
        EventId::random(),
        f.group_id,
        f.mid_b,
        &f.keys_b,
        2,
        &[&member_a],
        &ClipboardPayload::text("新连接替换旧连接", true),
        now_unix_ms(),
        60_000,
    )
    .unwrap();
    assert!(matches!(
        node_b2.send_envelope(f.mid_a, &env_b2_a).await,
        SendOutcome::AcceptedByPeer {
            route: DeliveryRoute::P2pDirect,
            ..
        }
    ));

    // 给异步 CONNECTION_CLOSE 帧传递留出短暂时间后，旧节点 node_b 的 connected_peers 应已感知关闭并清空！
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(
        node_b.diagnostics().connected_peers.is_empty(),
        "被新连接覆盖替换的旧 QUIC 连接必须已被立即关闭，而非永久泄漏"
    );

    // 且 A 可通过新替换的双向连接正常给 B2 发消息。
    assert!(matches!(
        node_a.send_envelope(f.mid_b, &env_ab).await,
        SendOutcome::AcceptedByPeer {
            route: DeliveryRoute::P2pDirect,
            ..
        }
    ));

    node_a.shutdown().await;
    node_b.shutdown().await;
    node_b2.shutdown().await;
    s1.abort();
    s2.abort();
}
