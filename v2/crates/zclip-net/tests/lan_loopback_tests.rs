//! 局域网 6 位核对码配对与真实 TLS 1.3 + 双向 Ed25519 回环集成测试。
//!
//! 覆盖：
//! - 6 位核对码确定性一致性与双签 `MembershipAdd` 生成及组状态机验签；
//! - 两台真实 `LanNode`（绑定 `127.0.0.1:0`）完成 TLS 1.3 握手 + 双向 Ed25519 身份认证；
//! - 双向端到端加密文本与 PNG 图片（含 >64 KiB 大帧）传输与目标签名回执核验；
//! - 未授权第三方身份连接与冒充成员 ID 的错误私钥连接必须立即被安全阻断；
//! - 超出 34 MiB 帧长上限的畸形包必须在分配内存前被拒绝。

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tokio::runtime::Handle;
use zclip_core::{DeliveryRoute, PeerDispatchError, SendOutcome, Transport};
use zclip_crypto::identity::DeviceKeyMaterial;
use zclip_protocol::delivery::{
    open_clipboard_envelope, seal_clipboard_envelope, CancelReason, ClipboardPayload, ContentKind,
    ReceiptPhase, SignedCancel, SignedReceipt,
};
use zclip_protocol::membership::{evaluate_group_records, GroupState, MembershipRecord};
use zclip_protocol::types::{DeviceId, EventId, GroupId, MembershipId};

use zclip_net::{
    compute_verification_code, create_pairing_hello, invitee_prepare_confirm,
    invitee_verify_accepted, inviter_finalize_membership_add, inviter_verify_confirm_code,
    read_cbor_frame, LanHandlers, LanNode, LanTransport, NetError, PairingMessage,
    MAX_LAN_FRAME_BYTES,
};

/// 构造一套通过真实 6 位核对码配对流程建立的 A/B 双设备同步组上下文。
struct PairedTwoNodeFixture {
    group_id: GroupId,
    keys_a: Arc<DeviceKeyMaterial>,
    mid_a: MembershipId,
    keys_b: Arc<DeviceKeyMaterial>,
    mid_b: MembershipId,
    records: Vec<MembershipRecord>,
    state: GroupState,
    code_a: String,
    code_b: String,
}

/// 运行完整两设备配对流程并返回双签收敛后的组状态。
fn build_paired_two_nodes(now_ms: u64) -> PairedTwoNodeFixture {
    let keys_a = Arc::new(DeviceKeyMaterial::generate());
    let keys_b = Arc::new(DeviceKeyMaterial::generate());

    // 1. A 创建单机创世记录。
    let genesis =
        MembershipRecord::create_genesis(&keys_a, "MacBook-A", now_ms).expect("创建创世记录应成功");
    let state_a0 = evaluate_group_records(std::slice::from_ref(&genesis)).expect("创世求值应成功");
    let group_id = state_a0.group_id;
    let mid_a = *state_a0.active_members.keys().next().expect("应有创始成员");

    // 2. A 发起 Hello -> B 生成 Confirm 与 6 位核对码 -> A 校验 Confirm 与核对码一致。
    let hello = create_pairing_hello(group_id, mid_a, &keys_a, "MacBook-A", state_a0.next_deps())
        .expect("生成 Hello 应成功");
    let (confirm, code_b) = invitee_prepare_confirm(&hello, &keys_b, "Windows-B", now_ms + 100)
        .expect("生成 Confirm 应成功");
    let code_a = inviter_verify_confirm_code(&hello, &confirm).expect("邀请方校验 Confirm 应成功");
    assert_eq!(code_a, code_b, "双方独立计算的 6 位核对码必须严格一致");
    assert_eq!(code_a.len(), 6);
    assert!(code_a.chars().all(|c| c.is_ascii_digit()));

    let (session_id, proposed_mid_b) = match &confirm {
        PairingMessage::Confirm {
            session_id,
            membership_id,
            ..
        } => (*session_id, *membership_id),
        _ => unreachable!(),
    };

    // 3. 核对一致后 A 补签 inviter_signature 下发 Accepted，B 验证完整组历史。
    let accepted = inviter_finalize_membership_add(&hello, &confirm, &keys_a, &[genesis])
        .expect("邀请方补签应成功");
    let (_add_record, records) =
        invitee_verify_accepted(&accepted, &session_id, group_id, proposed_mid_b)
            .expect("被邀请方核验 Accepted 应成功");

    let state = evaluate_group_records(&records).expect("双签组记录求值应成功");
    assert!(state.is_active(&mid_a));
    assert!(state.is_active(&proposed_mid_b));

    PairedTwoNodeFixture {
        group_id,
        keys_a,
        mid_a,
        keys_b,
        mid_b: proposed_mid_b,
        records,
        state,
        code_a,
        code_b,
    }
}

#[test]
fn pairing_verification_code_determinism_and_tamper_rejection() {
    let fixture = build_paired_two_nodes(1_700_000_000_000);
    assert_eq!(fixture.code_a, fixture.code_b);

    let dev_a = DeviceId(fixture.keys_a.device_id());
    let dev_b = DeviceId(fixture.keys_b.device_id());
    let nonce1 = [0x11u8; 16];
    let nonce2 = [0x22u8; 16];
    let c1 = compute_verification_code(&dev_a, &dev_b, &nonce1);
    let c1_again = compute_verification_code(&dev_a, &dev_b, &nonce1);
    let c2 = compute_verification_code(&dev_a, &dev_b, &nonce2);
    assert_eq!(c1, c1_again, "相同输入必须生成完全相同的 6 位核对码");
    assert_ne!(c1, c2, "更换会话随机数后核对码应变化");

    // 篡改 Confirm 中的展示名称必须导致 subject_signature 验签失败并阻断。
    let hello = create_pairing_hello(
        fixture.group_id,
        fixture.mid_a,
        &fixture.keys_a,
        "MacBook-A",
        fixture.state.next_deps(),
    )
    .unwrap();
    let (mut confirm, _) =
        invitee_prepare_confirm(&hello, &fixture.keys_b, "Windows-B", 1_700_000_001_000).unwrap();
    if let PairingMessage::Confirm {
        invitee_display_name,
        ..
    } = &mut confirm
    {
        *invitee_display_name = "Tampered-Device".to_string();
    }
    let err = inviter_verify_confirm_code(&hello, &confirm).unwrap_err();
    assert!(err.is_security_blocked(), "篡改 Confirm 必须触发安全阻断");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lan_loopback_tls13_mutual_auth_e2ee_text_png_and_unauthorized_block() {
    let now_ms = 1_700_000_100_000u64;
    let fixture = build_paired_two_nodes(now_ms);
    let member_a = fixture.state.active_members[&fixture.mid_a].clone();
    let member_b = fixture.state.active_members[&fixture.mid_b].clone();

    let received_by_a: Arc<Mutex<Vec<ClipboardPayload>>> = Arc::new(Mutex::new(Vec::new()));
    let received_by_b: Arc<Mutex<Vec<ClipboardPayload>>> = Arc::new(Mutex::new(Vec::new()));
    let b_envelope_calls = Arc::new(AtomicUsize::new(0));
    let b_membership_calls = Arc::new(AtomicUsize::new(0));
    let b_cancel_calls = Arc::new(AtomicUsize::new(0));

    // 为节点 A 配置解密与签发回执回调。
    let a_recv_store = Arc::clone(&received_by_a);
    let a_keys_cb = Arc::clone(&fixture.keys_a);
    let a_mid = fixture.mid_a;
    let b_pub_signing = member_b.identity.signing_public_key;
    let handlers_a = LanHandlers {
        on_envelope: Arc::new(move |env, _is_backfill| {
            let payload =
                open_clipboard_envelope(env, &b_pub_signing, a_mid, &a_keys_cb, now_ms + 10)
                    .map_err(|e| PeerDispatchError::SecurityBlocked(e.to_string()))?;
            a_recv_store.lock().unwrap().push(payload);
            SignedReceipt::sign_for_descriptor(
                &env.descriptor,
                a_mid,
                &a_keys_cb,
                ReceiptPhase::Saved,
                now_ms + 15,
            )
            .map_err(|e| PeerDispatchError::SecurityBlocked(e.to_string()))
        }),
        on_membership: None,
        on_cancel: None,
        on_file_chunk_request: None,
    };

    // 为节点 B 配置解密、成员同步与取消指令回调。
    let b_recv_store = Arc::clone(&received_by_b);
    let b_keys_cb = Arc::clone(&fixture.keys_b);
    let b_mid = fixture.mid_b;
    let a_pub_signing = member_a.identity.signing_public_key;
    let b_calls = Arc::clone(&b_envelope_calls);
    let b_mem_calls = Arc::clone(&b_membership_calls);
    let b_can_calls = Arc::clone(&b_cancel_calls);
    let handlers_b = LanHandlers {
        on_envelope: Arc::new(move |env, _is_backfill| {
            b_calls.fetch_add(1, Ordering::AcqRel);
            let payload =
                open_clipboard_envelope(env, &a_pub_signing, b_mid, &b_keys_cb, now_ms + 10)
                    .map_err(|e| PeerDispatchError::SecurityBlocked(e.to_string()))?;
            b_recv_store.lock().unwrap().push(payload);
            SignedReceipt::sign_for_descriptor(
                &env.descriptor,
                b_mid,
                &b_keys_cb,
                ReceiptPhase::Saved,
                now_ms + 15,
            )
            .map_err(|e| PeerDispatchError::SecurityBlocked(e.to_string()))
        }),
        on_membership: Some(Arc::new(move |_gid, recs| {
            b_mem_calls.fetch_add(recs.len(), Ordering::AcqRel);
            true
        })),
        on_cancel: Some(Arc::new(move |_cancel| {
            b_can_calls.fetch_add(1, Ordering::AcqRel);
            true
        })),
        on_file_chunk_request: None,
    };

    let loopback_zero = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let node_a = Arc::new(
        LanNode::bind(
            loopback_zero,
            Arc::clone(&fixture.keys_a),
            fixture.mid_a,
            handlers_a,
        )
        .await
        .expect("节点 A 绑定回环端口应成功"),
    );
    let node_b = Arc::new(
        LanNode::bind(
            loopback_zero,
            Arc::clone(&fixture.keys_b),
            fixture.mid_b,
            handlers_b,
        )
        .await
        .expect("节点 B 绑定回环端口应成功"),
    );

    // 互相登记授权成员与回环地址。
    node_a.upsert_authorized_peer(member_b.clone(), Some(node_b.local_addr()));
    node_b.upsert_authorized_peer(member_a.clone(), Some(node_a.local_addr()));

    // 1. A -> B 通过同步 LanTransport 发送端到端加密文本并核验 B 签名的回执。
    let transport_a = LanTransport::new(Arc::clone(&node_a), Handle::current());
    let text_payload = ClipboardPayload::text("局域网端到端加密剪贴板测试消息", true);
    let env_a_to_b = seal_clipboard_envelope(
        EventId::random(),
        fixture.group_id,
        fixture.mid_a,
        &fixture.keys_a,
        1,
        &[&member_b],
        &text_payload,
        now_ms,
        60_000,
    )
    .expect("A 加密封装文本应成功");

    let outcome = transport_a.send_envelope(fixture.mid_b, &env_a_to_b);
    let receipt = match outcome {
        SendOutcome::AcceptedByPeer { route, receipt } => {
            assert_eq!(route, DeliveryRoute::LanDirect);
            receipt
        }
        other => panic!("期望局域网直连成功并收到签名回执，实际: {other:?}"),
    };
    receipt
        .verify_against(
            &env_a_to_b.descriptor,
            fixture.mid_b,
            &member_b.identity.signing_public_key,
            now_ms + 20,
        )
        .expect("目标端签名回执核验必须通过");
    assert_eq!(received_by_b.lock().unwrap().as_slice(), &[text_payload]);

    // 2. B -> A 发送端到端加密 PNG 图片（故意 > 64 KiB 以覆盖大载荷帧通道）并核验 A 的回执。
    let mut big_png = Vec::with_capacity(80 * 1024);
    big_png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    big_png.resize(80 * 1024, 0xAB);
    let png_payload = ClipboardPayload::image_png(big_png.clone(), 512, 256, true);
    let env_b_to_a = seal_clipboard_envelope(
        EventId::random(),
        fixture.group_id,
        fixture.mid_b,
        &fixture.keys_b,
        1,
        &[&member_a],
        &png_payload,
        now_ms,
        60_000,
    )
    .expect("B 加密封装 PNG 应成功");

    let outcome_b = node_b.send_envelope(fixture.mid_a, &env_b_to_a).await;
    let receipt_a = match outcome_b {
        SendOutcome::AcceptedByPeer { route, receipt } => {
            assert_eq!(route, DeliveryRoute::LanDirect);
            receipt
        }
        other => panic!("期望 B->A 局域网 PNG 投递成功，实际: {other:?}"),
    };
    receipt_a
        .verify_against(
            &env_b_to_a.descriptor,
            fixture.mid_a,
            &member_a.identity.signing_public_key,
            now_ms + 20,
        )
        .expect("A 签发的回执核验必须通过");
    {
        let a_got = received_by_a.lock().unwrap();
        assert_eq!(a_got.len(), 1);
        assert_eq!(a_got[0].kind, ContentKind::ImagePng);
        assert_eq!(a_got[0].image_png.as_deref(), Some(big_png.as_slice()));
    }

    // 3. 验证成员记录广播与取消指令走局域网通道。
    let synced_count =
        transport_a.broadcast_membership(fixture.group_id, &[fixture.mid_b], &fixture.records);
    assert_eq!(synced_count, 1);
    assert_eq!(
        b_membership_calls.load(Ordering::Acquire),
        fixture.records.len()
    );

    let cancel = SignedCancel::sign(
        &env_a_to_b.descriptor,
        fixture.mid_b,
        CancelReason::SourceCancel,
        &fixture.keys_a,
        now_ms + 30,
    )
    .unwrap();
    assert!(transport_a.send_cancel(fixture.mid_b, &cancel));
    assert_eq!(b_cancel_calls.load(Ordering::Acquire), 1);

    // 4. 安全红线测试：未授权第三方节点 C 尝试连接节点 B，必须在认证阶段立刻被阻断。
    let b_calls_before = b_envelope_calls.load(Ordering::Acquire);
    let keys_c = Arc::new(DeviceKeyMaterial::generate());
    let mid_c = MembershipId::random();
    let handlers_c = LanHandlers {
        on_envelope: Arc::new(|_, _| Err(PeerDispatchError::SecurityBlocked("unused".to_string()))),
        on_membership: None,
        on_cancel: None,
        on_file_chunk_request: None,
    };
    let node_c = LanNode::bind(loopback_zero, Arc::clone(&keys_c), mid_c, handlers_c)
        .await
        .expect("节点 C 启动应成功");
    // 攻击者 C 即使知道了 B 的公钥和局域网地址，也无法通过 B 的授权组检查。
    node_c.upsert_authorized_peer(member_b.clone(), Some(node_b.local_addr()));

    let forged_env = seal_clipboard_envelope(
        EventId::random(),
        fixture.group_id,
        mid_c,
        &keys_c,
        1,
        &[&member_b],
        &ClipboardPayload::text("未授权攻击载荷", true),
        now_ms,
        60_000,
    )
    .unwrap();

    let attacker_outcome = node_c.send_envelope(fixture.mid_b, &forged_env).await;
    assert!(
        matches!(attacker_outcome, SendOutcome::SecurityBlocked(_)),
        "未授权第三方 C 连接必须返回 SecurityBlocked，实际: {attacker_outcome:?}"
    );

    // 5. 进一步测试：攻击者 C 冒充合法成员 A 的 membership_id，但持有不同私钥 -> B 必须阻断。
    node_c.set_self_membership_id(fixture.mid_a);
    let impersonate_outcome = node_c.send_envelope(fixture.mid_b, &forged_env).await;
    assert!(
        matches!(impersonate_outcome, SendOutcome::SecurityBlocked(_)),
        "冒充合法 membership_id 但公钥不匹配必须返回 SecurityBlocked，实际: {impersonate_outcome:?}"
    );

    // 确认 B 的业务回调从未因攻击连接被触发。
    assert_eq!(
        b_envelope_calls.load(Ordering::Acquire),
        b_calls_before,
        "被安全阻断的连接绝不能触达业务处理回调"
    );

    node_a.shutdown().await;
    node_b.shutdown().await;
    node_c.shutdown().await;
}

#[tokio::test]
async fn oversized_frame_header_rejected_before_allocation() {
    // 构造声明长度为 MAX_LAN_FRAME_BYTES + 1 的畸形帧头，必须在分配缓冲区前立刻拒绝。
    let bad_len = (MAX_LAN_FRAME_BYTES as u32) + 1;
    let raw = bad_len.to_be_bytes();
    let mut cursor = std::io::Cursor::new(raw.as_slice());
    let err = read_cbor_frame::<_, zclip_protocol::wire::WireMessage>(&mut cursor)
        .await
        .unwrap_err();
    assert!(
        matches!(err, NetError::FrameTooLarge { .. }),
        "超 34 MiB 帧头必须返回 FrameTooLarge，实际: {err:?}"
    );
}

fn current_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

#[tokio::test]
async fn lan_tls_pairing_invite_join_rejects_bad_code_and_enables_sync() {
    use std::sync::Mutex;
    use zclip_net::{LanInviteCode, DEFAULT_PAIRING_INVITE_TTL_MS};
    use zclip_protocol::membership::{evaluate_group_records, MembershipRecord};

    let now_ms = current_unix_ms();
    let keys_a = Arc::new(DeviceKeyMaterial::generate());
    let keys_b = Arc::new(DeviceKeyMaterial::generate());

    // A 先创建单机创世组，B 拥有独立单机身份。
    let g_a = MembershipRecord::create_genesis(&keys_a, "Mac-A", now_ms).unwrap();
    let gid = g_a.group_id();
    let mid_a = match &g_a {
        MembershipRecord::Genesis(g) => g.membership_id,
        _ => unreachable!(),
    };
    let a_records = Arc::new(Mutex::new(vec![g_a]));

    let g_b = MembershipRecord::create_genesis(&keys_b, "Win-B", now_ms).unwrap();
    let mid_b_old = match &g_b {
        MembershipRecord::Genesis(g) => g.membership_id,
        _ => unreachable!(),
    };

    let b_received = Arc::new(Mutex::new(Vec::<String>::new()));
    let b_received_clone = Arc::clone(&b_received);
    let keys_b_for_rx = Arc::clone(&keys_b);
    let mid_b_slot = Arc::new(Mutex::new(mid_b_old));
    let mid_b_for_rx = Arc::clone(&mid_b_slot);
    let keys_a_pub = keys_a.public_identity().signing_public_key;

    let node_a = Arc::new(
        LanNode::bind(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&keys_a),
            mid_a,
            LanHandlers {
                on_envelope: Arc::new(|_, _| {
                    Err(PeerDispatchError::Retryable("A 不处理入站".into()))
                }),
                on_membership: None,
                on_cancel: None,
                on_file_chunk_request: None,
            },
        )
        .await
        .unwrap(),
    );

    let node_b = Arc::new(
        LanNode::bind(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&keys_b),
            mid_b_old,
            LanHandlers {
                on_envelope: Arc::new(move |env, _| {
                    let current_mid_b = *mid_b_for_rx.lock().unwrap();
                    let payload = open_clipboard_envelope(
                        env,
                        &keys_a_pub,
                        current_mid_b,
                        &keys_b_for_rx,
                        current_unix_ms(),
                    )
                    .map_err(|e| PeerDispatchError::SecurityBlocked(e.to_string()))?;
                    if let Some(t) = payload.text {
                        b_received_clone.lock().unwrap().push(t);
                    }
                    let receipt = SignedReceipt::sign_for_descriptor(
                        &env.descriptor,
                        current_mid_b,
                        &keys_b_for_rx,
                        ReceiptPhase::Saved,
                        current_unix_ms(),
                    )
                    .map_err(|e| PeerDispatchError::SecurityBlocked(e.to_string()))?;
                    Ok(receipt)
                }),
                on_membership: None,
                on_cancel: None,
                on_file_chunk_request: None,
            },
        )
        .await
        .unwrap(),
    );

    // 1. A 开放限时一次性局域网配对邀请窗口并生成紧凑邀请串。
    let a_records_cb = Arc::clone(&a_records);
    let state_a_init = evaluate_group_records(&a_records.lock().unwrap()).unwrap();
    let invite = node_a
        .open_pairing_invite(
            gid,
            "Mac-A",
            state_a_init.next_deps(),
            Some(vec![node_a.local_addr()]),
            DEFAULT_PAIRING_INVITE_TTL_MS,
            Arc::new(move |add_rec, _member_info, _addr| {
                let mut guard = a_records_cb.lock().unwrap();
                guard.push(add_rec);
                Ok(guard.clone())
            }),
        )
        .unwrap();
    let encoded_str = invite.encode_string().unwrap();
    let decoded_invite = LanInviteCode::decode_string(&encoded_str).unwrap();
    assert_eq!(decoded_invite.short_code, invite.short_code);

    // 2. 错误 6 位核对码必须被安全阻断且不消耗合法邀请。
    let mut bad_invite = decoded_invite.clone();
    bad_invite.short_code = if bad_invite.short_code == "000000" {
        "999999".to_string()
    } else {
        "000000".to_string()
    };
    let bad_err = node_b
        .pair_with_lan_invite(&bad_invite, "Win-B")
        .await
        .unwrap_err();
    assert!(bad_err.is_security_blocked());

    // 3. 正确邀请码完成真实 TLS 1.3 双签配对，返回新入组 ID 与全量成员记录。
    let paired = node_b
        .pair_with_lan_invite(&decoded_invite, "Win-B")
        .await
        .expect("正确局域网邀请码应配对成功");
    let group_state = evaluate_group_records(&paired.group_records).unwrap();
    assert!(group_state.is_active(&mid_a));
    assert!(group_state.is_active(&paired.assigned_membership_id));

    // 4. 一次性邀请消耗完毕后，再次使用同一邀请码必须被拒绝（防重放）。
    let replay_err = node_b
        .pair_with_lan_invite(&decoded_invite, "Win-B")
        .await
        .unwrap_err();
    assert!(replay_err.is_security_blocked());

    // 5. 配对完成后，B 更新本机入组 ID 和 A 白名单，A 直接经 TLS 1.3 给 B 加密发剪贴板立即送达！
    *mid_b_slot.lock().unwrap() = paired.assigned_membership_id;
    node_b.set_self_membership_id(paired.assigned_membership_id);
    let member_a = group_state.active_members.get(&mid_a).unwrap().clone();
    let member_b = group_state
        .active_members
        .get(&paired.assigned_membership_id)
        .unwrap()
        .clone();
    node_b.upsert_authorized_peer(member_a, Some(paired.inviter_addr));

    let env = seal_clipboard_envelope(
        EventId::random(),
        gid,
        mid_a,
        &keys_a,
        1,
        &[&member_b],
        &ClipboardPayload::text("配对后首条局域网加密同步", true),
        current_unix_ms(),
        60_000,
    )
    .unwrap();
    let outcome = node_a
        .send_envelope(paired.assigned_membership_id, &env)
        .await;
    assert!(matches!(
        outcome,
        SendOutcome::AcceptedByPeer {
            route: DeliveryRoute::LanDirect,
            ..
        }
    ));
    assert_eq!(
        b_received.lock().unwrap().as_slice(),
        &["配对后首条局域网加密同步".to_string()]
    );

    node_a.shutdown().await;
    node_b.shutdown().await;
}

#[tokio::test]
async fn pre_auth_frame_limit_rejects_oversized_before_allocation_and_on_tls_inbound() {
    use rustls::pki_types::ServerName;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpStream;
    use zclip_net::{read_cbor_frame_with_limit, LanTlsConfig, MAX_PRE_AUTH_FRAME_BYTES};

    // 1. 认证前帧读取器必须在内存分配前直接拒绝超过 64 KiB 的畸形帧头。
    let over_pre_auth = (MAX_PRE_AUTH_FRAME_BYTES as u32) + 1;
    let raw = over_pre_auth.to_be_bytes();
    let mut cursor = std::io::Cursor::new(raw.as_slice());
    let err = read_cbor_frame_with_limit::<_, zclip_protocol::wire::WireMessage>(
        &mut cursor,
        MAX_PRE_AUTH_FRAME_BYTES,
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err,
        NetError::FrameTooLarge {
            actual,
            max
        } if actual == MAX_PRE_AUTH_FRAME_BYTES + 1 && max == MAX_PRE_AUTH_FRAME_BYTES
    ));
    assert!(err.is_security_blocked());

    // 2. 真实 TLS 1.3 未认证客户端向 LanNode 发送 100 KiB 帧头（< 34 MiB 但 > 64 KiB），服务端必须立即断连拒绝。
    let keys = Arc::new(DeviceKeyMaterial::generate());
    let node = LanNode::bind(
        "127.0.0.1:0".parse().unwrap(),
        keys,
        MembershipId::random(),
        LanHandlers::default(),
    )
    .await
    .unwrap();

    let tls = LanTlsConfig::generate_ephemeral().unwrap();
    let tcp = TcpStream::connect(node.local_addr()).await.unwrap();
    let server_name = ServerName::try_from("zclip.local").unwrap().to_owned();
    let mut stream = tls.connector.connect(server_name, tcp).await.unwrap();

    let attack_len: u32 = 100 * 1024;
    stream.write_all(&attack_len.to_be_bytes()).await.unwrap();
    stream.flush().await.unwrap();

    // 服务端应在读完 4 字节帧头后立刻拒绝并关闭连接，客户端读下一帧必遇 EOF 或错误。
    let read_res = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        read_cbor_frame::<_, zclip_protocol::wire::WireMessage>(&mut stream),
    )
    .await
    .expect("服务端应立即拒绝超 64 KiB 未认证帧头而不是卡死");
    assert!(read_res.is_err());

    node.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lan_pairing_sas_confirm_callback_approve_reject_and_atomic_toctou_protection() {
    use std::sync::Mutex;
    use zclip_net::{
        PairingConfirmPrompt, PairingSasConfirmCallback, DEFAULT_PAIRING_INVITE_TTL_MS,
    };

    let now_ms = current_unix_ms();
    let keys_a = Arc::new(DeviceKeyMaterial::generate());
    let keys_b = Arc::new(DeviceKeyMaterial::generate());
    let keys_c = Arc::new(DeviceKeyMaterial::generate());

    let g_a = MembershipRecord::create_genesis(&keys_a, "Mac-A", now_ms).unwrap();
    let gid = g_a.group_id();
    let mid_a = match &g_a {
        MembershipRecord::Genesis(g) => g.membership_id,
        _ => unreachable!(),
    };
    let a_records = Arc::new(Mutex::new(vec![g_a]));

    let node_a = Arc::new(
        LanNode::bind(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&keys_a),
            mid_a,
            LanHandlers::default(),
        )
        .await
        .unwrap(),
    );
    let node_b = Arc::new(
        LanNode::bind(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&keys_b),
            MembershipId::random(),
            LanHandlers::default(),
        )
        .await
        .unwrap(),
    );
    let node_c = Arc::new(
        LanNode::bind(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&keys_c),
            MembershipId::random(),
            LanHandlers::default(),
        )
        .await
        .unwrap(),
    );

    // 1. 人工 SAS 确认回调返回 false 时：必须拒绝配对、通知被邀请方 Rejected 且不触发 on_accepted。
    let accept_called_when_rejected = Arc::new(AtomicUsize::new(0));
    let accept_flag = Arc::clone(&accept_called_when_rejected);
    let state0 = evaluate_group_records(&a_records.lock().unwrap()).unwrap();
    let reject_cb: PairingSasConfirmCallback = Arc::new(|_prompt| Box::pin(async { false }));
    let invite_reject = node_a
        .open_pairing_invite_with_confirm(
            gid,
            "Mac-A",
            state0.next_deps(),
            Some(vec![node_a.local_addr()]),
            DEFAULT_PAIRING_INVITE_TTL_MS,
            Some(reject_cb),
            Arc::new(move |_, _, _| {
                accept_flag.fetch_add(1, Ordering::AcqRel);
                Ok(vec![])
            }),
        )
        .unwrap();

    let reject_err = node_b
        .pair_with_lan_invite(&invite_reject, "Win-B")
        .await
        .unwrap_err();
    assert!(reject_err.is_security_blocked());
    assert_eq!(accept_called_when_rejected.load(Ordering::Acquire), 0);

    // 2. 并发 TOCTOU 防护：邀请方在 on_confirm 停留 150ms 模拟人工点击，两个被邀请方同时使用同一邀请码，
    //    必须恰好只有 1 个成功，另一个被原子预占立刻以 invite_already_in_use 拒绝！
    let seen_prompts: Arc<Mutex<Vec<PairingConfirmPrompt>>> = Arc::new(Mutex::new(Vec::new()));
    let prompts_cb = Arc::clone(&seen_prompts);
    let slow_approve_cb: PairingSasConfirmCallback = Arc::new(move |prompt| {
        prompts_cb.lock().unwrap().push(prompt);
        Box::pin(async {
            tokio::time::sleep(std::time::Duration::from_millis(150)).await;
            true
        })
    });
    let a_records_cb = Arc::clone(&a_records);
    let invite_race = node_a
        .open_pairing_invite_with_confirm(
            gid,
            "Mac-A",
            state0.next_deps(),
            Some(vec![node_a.local_addr()]),
            DEFAULT_PAIRING_INVITE_TTL_MS,
            Some(slow_approve_cb),
            Arc::new(move |add_rec, _, _| {
                let mut guard = a_records_cb.lock().unwrap();
                guard.push(add_rec);
                Ok(guard.clone())
            }),
        )
        .unwrap();

    let (res_b, res_c) = tokio::join!(
        node_b.pair_with_lan_invite(&invite_race, "Win-B"),
        node_c.pair_with_lan_invite(&invite_race, "Linux-C")
    );
    let successes = [res_b.is_ok(), res_c.is_ok()]
        .into_iter()
        .filter(|ok| *ok)
        .count();
    assert_eq!(
        successes, 1,
        "同一一次性邀请并发竞争时必须恰好只有 1 台设备成功"
    );
    let failed_err = res_b.err().or_else(|| res_c.err()).unwrap();
    assert!(
        failed_err.is_security_blocked(),
        "被并发预占拒绝的第二台设备必须收到安全阻断: {failed_err:?}"
    );

    {
        let prompts = seen_prompts.lock().unwrap();
        assert_eq!(prompts.len(), 1, "SAS 确认回调只能触发一次");
        assert_eq!(prompts[0].verification_code.len(), 6);
        assert!(prompts[0]
            .verification_code
            .chars()
            .all(|c| c.is_ascii_digit()));
        assert_eq!(prompts[0].peer_device_short_id.len(), 16);
    }

    node_a.shutdown().await;
    node_b.shutdown().await;
    node_c.shutdown().await;
}

#[test]
fn lan_multi_nic_filter_sort_and_current_thread_bridge_and_multi_addr_fallback() {
    use zclip_net::filter_and_sort_lan_addrs;

    // 1. 验证多网卡过滤（剔除链路本地 169.254/fe80、回环、虚拟 TUN 198.18 / 100.64）与私网 IPv4 优先排序。
    let raw: Vec<SocketAddr> = vec![
        "169.254.10.2:5000".parse().unwrap(),
        "[fe80::1]:5000".parse().unwrap(),
        "127.0.0.1:5000".parse().unwrap(),
        "198.18.0.1:5000".parse().unwrap(),
        "100.64.0.5:5000".parse().unwrap(),
        "172.16.8.20:5000".parse().unwrap(),
        "10.0.0.9:5000".parse().unwrap(),
        "192.168.1.88:5000".parse().unwrap(),
        "192.168.1.88:5000".parse().unwrap(),
    ];
    let sorted = filter_and_sort_lan_addrs(&raw);
    assert_eq!(
        sorted,
        vec![
            "192.168.1.88:5000".parse().unwrap(),
            "10.0.0.9:5000".parse().unwrap(),
            "172.16.8.20:5000".parse().unwrap(),
        ]
    );

    // 2. 验证多候选地址自动回退 + CurrentThread 运行时内调用同步 LanTransport 不 panic。
    let bg_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let now_ms = current_unix_ms();
    let fixture = build_paired_two_nodes(now_ms);
    let member_a = fixture.state.active_members[&fixture.mid_a].clone();
    let member_b = fixture.state.active_members[&fixture.mid_b].clone();

    let (node_a, node_b, dead_addr) = bg_rt.block_on(async {
        // 预先占用并立刻释放一个本地端口作为必达 ConnectionRefused 的失效首候选地址。
        let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        drop(dead_listener);

        let b_keys = Arc::clone(&fixture.keys_b);
        let b_mid = fixture.mid_b;
        let a_pub = member_a.identity.signing_public_key;
        let node_b = Arc::new(
            LanNode::bind(
                "127.0.0.1:0".parse().unwrap(),
                Arc::clone(&fixture.keys_b),
                fixture.mid_b,
                LanHandlers {
                    on_envelope: Arc::new(move |env, _| {
                        let _ = open_clipboard_envelope(env, &a_pub, b_mid, &b_keys, now_ms + 10)
                            .map_err(|e| PeerDispatchError::SecurityBlocked(e.to_string()))?;
                        SignedReceipt::sign_for_descriptor(
                            &env.descriptor,
                            b_mid,
                            &b_keys,
                            ReceiptPhase::Saved,
                            now_ms + 20,
                        )
                        .map_err(|e| PeerDispatchError::SecurityBlocked(e.to_string()))
                    }),
                    ..Default::default()
                },
            )
            .await
            .unwrap(),
        );
        let node_a = Arc::new(
            LanNode::bind(
                "127.0.0.1:0".parse().unwrap(),
                Arc::clone(&fixture.keys_a),
                fixture.mid_a,
                LanHandlers::default(),
            )
            .await
            .unwrap(),
        );
        node_b.upsert_authorized_peer(member_a.clone(), Some(node_a.local_addr()));
        node_a.upsert_authorized_peer(member_b.clone(), None);
        // 首位放不可达候选，第二位放真实节点 B 地址，验证自动回退连通。
        node_a.update_peer_addrs(fixture.mid_b, vec![dead_addr, node_b.local_addr()]);
        (node_a, node_b, dead_addr)
    });

    assert_ne!(dead_addr, node_b.local_addr());
    let transport_a = LanTransport::new(Arc::clone(&node_a), bg_rt.handle().clone());
    let env = seal_clipboard_envelope(
        EventId::random(),
        fixture.group_id,
        fixture.mid_a,
        &fixture.keys_a,
        1,
        &[&member_b],
        &ClipboardPayload::text("多地址回退与 CurrentThread 桥接测试", true),
        now_ms,
        60_000,
    )
    .unwrap();

    // 在独立的 CurrentThread 运行时内部同步调用 LanTransport::send_envelope，必须成功且不 panic！
    let ct_rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let outcome = ct_rt.block_on(async { transport_a.send_envelope(fixture.mid_b, &env) });
    assert!(
        matches!(
            outcome,
            SendOutcome::AcceptedByPeer {
                route: DeliveryRoute::LanDirect,
                ..
            }
        ),
        "多候选地址回退与 CurrentThread 桥接应成功投递，实际: {outcome:?}"
    );

    bg_rt.block_on(async {
        node_a.shutdown().await;
        node_b.shutdown().await;
    });
}
