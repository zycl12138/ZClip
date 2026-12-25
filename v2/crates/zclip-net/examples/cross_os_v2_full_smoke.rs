//! 跨操作系统 ZClip v2 全链路真机冒烟工具（macOS ARM64 ↔ Windows 11 x64 + 真实 `zclip-server`）。
//!
//! 真实验证以下全部核心能力（不依赖局域网配对或局域网直连）：
//! 1. 两侧对真实 `zclip-server` 内置 UDP STUN / `ZCP1` 端口执行公网/外网地址反射与 NAT 探测；
//! 2. 跨网端到端加密双签配对（`zclip-relay://...`，服务端零审批权且仅见密文）；
//! 3. 禁用局域网直连，仅靠经中转 WS 转发的 Ed25519 签名信令完成真实跨机 **QUIC P2P UDP 打洞**，
//!    并验证双向文本传输走 `DeliveryRoute::P2pDirect`；
//! 4. 通过真实 QUIC P2P 双向流完成 **16 MiB（64 × 256 KiB）流式分块加密文件传输**，
//!    校验整文件 SHA-256 与落盘文件字节完全一致；
//! 5. 模拟对称 NAT / 禁用 P2P，验证自动回退真实中转 WS + `/v1/files/stage` 完成 **4 MiB 文件按需下载**，
//!    同时验证超出服务端配额（52 MiB）的暂存请求被服务端拒绝（413 / `file_too_large`）；
//! 6. 两侧完整扫描加密 SQLite（含 WAL）与加密文件分块仓（`blobs/*.zcb`），验证严格零明文落盘。

use std::fs::{self, File};
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use zclip_core::{
    CaptureOutcome, DeliveryRoute, LocalCaptureInput, PeerDispatchError, SyncEngine, SystemClock,
    Transport,
};
use zclip_crypto::identity::DeviceKeyMaterial;
use zclip_crypto::sha256;
use zclip_net::{
    file_chunk_handler_from_vault, invitee_run_relay_pairing, inviter_run_relay_pairing,
    open_relay_pairing_invite, HybridRouterConfig, HybridTransport, P2pHandlers, P2pNode,
    P2pTransport, RelayClient, RelayClientConfig, RelayInboundHandlers, RelayInviteCode,
    RelayTransport, DEFAULT_RELAY_PAIRING_POLL_INTERVAL, DEFAULT_RELAY_PAIRING_TTL_MS,
};
use zclip_protocol::delivery::{ClipboardPayload, ContentKind, FileTransferManifest};
use zclip_protocol::relay::{StageFileChunkSpec, StageFileRequest};
use zclip_protocol::types::{
    DeviceId, Digest32, EventId, MembershipId, PlatformKind, DEFAULT_RELAY_MAX_FILE_BYTES,
    FILE_CHUNK_SIZE, MAX_DIRECT_FILE_BYTES,
};
use zclip_storage::{EncryptedFileVault, SqliteStore};

/// P2P 大文件真机测试明文哨兵（绝不可出现在任何磁盘密文库或分块中）。
const P2P_FILE_SENTINEL: &[u8] = b"ZCLIP_V2_CROSS_OS_P2P_16MIB_FILE_SENTINEL_NEVER_LEAK";
/// 中转按需文件真机测试明文哨兵。
const RELAY_FILE_SENTINEL: &[u8] = b"ZCLIP_V2_CROSS_OS_RELAY_4MIB_FILE_SENTINEL_NEVER_LEAK";
/// P2P 双向文本明文哨兵（macOS -> Windows）。
const P2P_TEXT_MAC_TO_WIN: &str = "ZCLIP_V2_CROSS_OS_P2P_TEXT_MAC_TO_WIN_SECRET";
/// P2P 双向文本明文哨兵（Windows -> macOS）。
const P2P_TEXT_WIN_TO_MAC: &str = "ZCLIP_V2_CROSS_OS_P2P_TEXT_WIN_TO_MAC_SECRET";

/// 检测当前操作系统对应的协议平台类型。
fn current_platform() -> PlatformKind {
    #[cfg(target_os = "macos")]
    {
        PlatformKind::Macos
    }
    #[cfg(target_os = "windows")]
    {
        PlatformKind::Windows
    }
    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    {
        PlatformKind::Linux
    }
}

/// 简单提取命令行 `--flag value` 参数。
fn arg_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

/// 生成带独特哨兵头部的指定字节数测试文件并返回其整文件 SHA-256 十六进制字符串。
fn generate_deterministic_test_file(path: &Path, total_bytes: usize, sentinel: &[u8]) -> String {
    let mut file = File::create(path).expect("创建测试文件失败");
    file.write_all(sentinel).expect("写入哨兵头失败");

    let mut remaining = total_bytes.saturating_sub(sentinel.len());
    let mut block = vec![0u8; 256 * 1024];
    let mut block_idx = 0u64;
    while remaining > 0 {
        let take = remaining.min(block.len());
        for (i, b) in block[..take].iter_mut().enumerate() {
            *b = ((block_idx.wrapping_mul(31).wrapping_add(i as u64)) & 0xFF) as u8;
        }
        file.write_all(&block[..take]).expect("写入测试文件块失败");
        remaining -= take;
        block_idx += 1;
    }
    file.sync_all().expect("刷盘测试文件失败");
    drop(file);

    let full = fs::read(path).expect("回读测试文件计算哈希失败");
    hex::encode(sha256(&full))
}

/// 递归扫描目录下所有文件（排除明文导出目录与源文件），断言绝不含任何敏感明文哨兵。
fn assert_dir_zero_plaintext(root: &Path, skip_dirs: &[&str], secrets: &[&[u8]]) -> usize {
    let mut scanned = 0usize;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if path.is_dir() {
                if !skip_dirs.iter().any(|s| *s == name) {
                    stack.push(path);
                }
                continue;
            }
            if !path.is_file() {
                continue;
            }
            let bytes = fs::read(&path).expect("读取数据文件失败");
            scanned += 1;
            for secret in secrets {
                assert!(
                    !bytes.windows(secret.len()).any(|w| w == *secret),
                    "安全红线违规：文件 {:?} 中检测到明文哨兵",
                    path
                );
            }
        }
    }
    scanned
}

/// 辅助将文件事件中所有分块打包为中转暂存请求并逐块上传。
#[allow(clippy::too_many_arguments)]
async fn stage_manifest_to_relay(
    client: &RelayClient,
    vault: &EncryptedFileVault,
    event_id: EventId,
    group_id: zclip_protocol::types::GroupId,
    source_device_id: DeviceId,
    target_mid: MembershipId,
    expires_at_ms: u64,
    manifest: &FileTransferManifest,
) -> usize {
    let mut specs = Vec::new();
    for file in &manifest.files {
        for chunk in &file.chunks {
            specs.push(StageFileChunkSpec {
                digest: chunk.ciphertext_digest,
                length: chunk.ciphertext_len,
            });
        }
    }
    let req = StageFileRequest {
        event_id,
        origin_group_id: group_id,
        source_device_id,
        targets: vec![target_mid],
        expires_at_ms,
        chunks: specs,
    };
    let resp = client
        .stage_file_chunks(&req)
        .await
        .expect("向中转暂存文件分块列表失败");
    let mut uploaded = 0usize;
    for ticket in &resp.tickets {
        let ct = vault
            .read_chunk(&ticket.digest)
            .expect("从本地密文仓读取加密分块失败");
        if client
            .upload_file_chunk_if_needed(ticket, &ct)
            .await
            .expect("上传加密文件分块至中转失败")
        {
            uploaded += 1;
        }
    }
    uploaded
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let role = arg_value(&args, "--role").expect("请传 --role inviter|joiner");
    let data_dir = PathBuf::from(arg_value(&args, "--data-dir").expect("请传 --data-dir"));
    let relay_url = arg_value(&args, "--relay").expect("请传 --relay http://...");
    let relay_password = arg_value(&args, "--password").expect("请传 --password");
    let stun_addr: SocketAddr = arg_value(&args, "--stun")
        .expect("请传 --stun <ip:port>")
        .parse()
        .expect("非法 --stun 地址");
    let udp_bind: SocketAddr = arg_value(&args, "--udp-bind")
        .unwrap_or_else(|| "0.0.0.0:0".to_string())
        .parse()
        .expect("非法 --udp-bind 地址");

    fs::create_dir_all(&data_dir).expect("创建数据目录失败");
    let key_path = data_dir.join("identity.key");
    let db_path = data_dir.join("zclip.sqlite");
    let blobs_dir = data_dir.join("blobs");

    let keys = DeviceKeyMaterial::load_or_create(&key_path).expect("初始化设备密钥失败");
    let keys_net = Arc::new(DeviceKeyMaterial::load_from_private_file(&key_path).unwrap());
    let store =
        Arc::new(SqliteStore::open(&db_path, keys.storage_master_key()).expect("打开加密库失败"));
    let vault = Arc::new(EncryptedFileVault::open(&blobs_dir).expect("打开密文分块仓失败"));
    let clock = Arc::new(SystemClock::new());
    let display_name = if role == "inviter" {
        "macOS-V2-Host"
    } else {
        "Windows11-V2-UTM"
    };
    let engine = Arc::new(
        SyncEngine::init(
            keys,
            Arc::clone(&store),
            Arc::clone(&clock),
            current_platform(),
            display_name,
        )
        .expect("初始化 SyncEngine 失败"),
    );

    let handle = tokio::runtime::Handle::current();
    let relay_client = Arc::new(
        RelayClient::new(
            RelayClientConfig {
                base_url: relay_url.clone(),
                instance_password: relay_password.clone(),
                request_timeout_ms: 20_000,
            },
            Arc::clone(&keys_net),
        )
        .expect("构造 RelayClient 失败"),
    );

    let rx_events = Arc::new(Mutex::new(Vec::<(EventId, ContentKind)>::new()));

    // 绑定单端口复用 QUIC P2P 节点并挂载密文分块响应处理器。
    let p2p_node = Arc::new(
        P2pNode::bind(
            udp_bind,
            Arc::clone(&keys_net),
            engine.self_membership_id().unwrap(),
            P2pHandlers {
                on_envelope: {
                    let eng = Arc::clone(&engine);
                    let log = Arc::clone(&rx_events);
                    Arc::new(move |env, is_backfill| {
                        let dec = eng
                            .receive_envelope(env, is_backfill)
                            .map_err(|e| PeerDispatchError::SecurityBlocked(e.to_string()))?;
                        if !dec.is_duplicate {
                            if let Some(entry) = eng.get_history_entry(&dec.event_id).ok().flatten()
                            {
                                log.lock().unwrap().push((dec.event_id, entry.kind));
                            }
                        }
                        Ok(dec.receipt)
                    })
                },
                on_membership: None,
                on_cancel: None,
                on_file_chunk_request: Some(file_chunk_handler_from_vault(Arc::clone(&vault))),
            },
        )
        .await
        .expect("绑定 P2pNode 失败"),
    );

    // 1. 两侧均向真实 zclip-server UDP STUN 端口执行反射探测。
    let nat_probe = p2p_node
        .probe_nat(&[stun_addr], Duration::from_secs(3))
        .await;
    assert!(
        nat_probe.probes_succeeded >= 1 && nat_probe.external_addr.is_some(),
        "真实 UDP STUN 探测失败: {nat_probe:?}"
    );
    println!(
        "{}_STUN_OK local={} external={:?} nat={:?}",
        role.to_uppercase(),
        p2p_node.local_addr(),
        nat_probe.external_addr,
        nat_probe.nat_kind
    );

    let relay_transport = Arc::new(
        RelayTransport::new(Arc::clone(&relay_client), handle.clone())
            .with_ws_receipt_wait(Duration::from_secs(8)),
    );

    // 互相接线：P2pNode 经 RelayTransport WS 发出签名信令。
    p2p_node.set_signal_sender(Some({
        let rt = Arc::clone(&relay_transport);
        Arc::new(move |target_mid, from_mid, signal| {
            rt.send_p2p_signal(target_mid, from_mid, signal)
        })
    }));

    if role == "inviter" {
        let invite_file = PathBuf::from(
            arg_value(&args, "--invite-out").expect("inviter 必须传 --invite-out <路径>"),
        );
        let src_dir = data_dir.join("plain_src");
        fs::create_dir_all(&src_dir).expect("创建测试源文件目录失败");

        // 2. 发起跨网端到端加密配对（zclip-relay://...，绝不走局域网配对）。
        let gid = engine.current_group_id().unwrap();
        let self_mid = engine.self_membership_id().unwrap();
        let state = engine.active_group_state().unwrap();
        let invite = open_relay_pairing_invite(
            &relay_client,
            gid,
            self_mid,
            &keys_net,
            DEFAULT_RELAY_PAIRING_TTL_MS,
        )
        .await
        .expect("创建跨网配对邀请失败");
        let invite_str = invite.encode_string().expect("编码跨网邀请码失败");
        fs::write(&invite_file, &invite_str).expect("写出邀请码文件失败");
        println!(
            "INVITER_RELAY_INVITE_READY short_code={}",
            invite.short_code
        );

        let eng_pair = Arc::clone(&engine);
        let outcome = inviter_run_relay_pairing(
            &relay_client,
            &invite,
            gid,
            self_mid,
            &keys_net,
            display_name,
            state.next_deps(),
            Arc::new(move |add_rec, _member_info| {
                eng_pair
                    .merge_membership_records(std::slice::from_ref(&add_rec))
                    .map_err(|e| e.to_string())?;
                eng_pair.export_group_records().map_err(|e| e.to_string())
            }),
            DEFAULT_RELAY_PAIRING_POLL_INTERVAL,
            Duration::from_secs(60),
        )
        .await
        .expect("邀请方跨网端到端加密配对失败");
        let win_mid = outcome.added_member.membership_id;
        println!(
            "INVITER_RELAY_PAIRED win_mid={win_mid} sas={}",
            outcome.verification_code
        );

        // 刷新已授权成员至 P2pNode，并连接中转 WS（开启 P2P 信令转发回调）。
        let updated_state = engine.active_group_state().unwrap();
        let peers: Vec<_> = updated_state
            .peer_members(&self_mid)
            .into_iter()
            .cloned()
            .collect();
        p2p_node.set_authorized_peers(peers);

        relay_transport
            .connect_ws(
                gid,
                self_mid,
                RelayInboundHandlers {
                    on_envelope: {
                        let eng = Arc::clone(&engine);
                        let log = Arc::clone(&rx_events);
                        Arc::new(move |env, is_backfill| {
                            let dec = eng
                                .receive_envelope(env, is_backfill)
                                .map_err(|e| PeerDispatchError::SecurityBlocked(e.to_string()))?;
                            if !dec.is_duplicate {
                                if let Some(entry) =
                                    eng.get_history_entry(&dec.event_id).ok().flatten()
                                {
                                    log.lock().unwrap().push((dec.event_id, entry.kind));
                                }
                            }
                            Ok(dec.receipt)
                        })
                    },
                    on_membership: None,
                    on_cancel: None,
                    on_p2p_signal: Some({
                        let p2p = Arc::clone(&p2p_node);
                        let h = handle.clone();
                        Arc::new(move |from_mid, sig| {
                            let p2p_clone = Arc::clone(&p2p);
                            h.spawn(async move {
                                let _ = p2p_clone.handle_incoming_signal(from_mid, sig).await;
                            });
                        })
                    }),
                },
            )
            .await
            .expect("macOS 连接中转 WS 失败");

        // 留出 1.2 秒让 Windows 11 完成切组并挂载 WS 路由与 P2P 信令监听。
        tokio::time::sleep(Duration::from_millis(1_200)).await;

        // 3. 发起真实跨机 QUIC P2P UDP 同时打洞（禁用局域网直连！）！
        let punched_addr = p2p_node
            .initiate_hole_punch(win_mid, Duration::from_secs(10))
            .await
            .expect("macOS ↔ Windows 11 真实跨机 QUIC P2P 打洞失败");
        let diag = p2p_node.diagnostics();
        println!(
            "INVITER_P2P_PUNCHED remote={punched_addr} connected={} attempts={} successes={}",
            diag.connected_peers.len(),
            diag.punch_attempts,
            diag.punch_successes
        );

        // 构造无 LAN 的 HybridTransport（仅 P2pDirect -> RelayServer），确保绝不走 LAN。
        let hybrid_p2p = Arc::new(HybridTransport::with_clock_and_config(
            None,
            Some(Arc::new(P2pTransport::new(
                Arc::clone(&p2p_node),
                handle.clone(),
            ))),
            Some(Arc::clone(&relay_transport) as Arc<dyn Transport>),
            Arc::clone(&clock) as Arc<dyn zclip_core::Clock>,
            HybridRouterConfig::default(),
        ));

        // 3a. 经 QUIC P2P 向 Windows 11 发送文本。
        let out_txt = engine
            .ingest_local_capture(LocalCaptureInput {
                boot_id: "mac-v2-smoke".into(),
                change_count: 1,
                payload: Some(ClipboardPayload::text(P2P_TEXT_MAC_TO_WIN, true)),
                is_startup: false,
                is_hidden_or_unsupported: false,
            })
            .unwrap();
        assert!(matches!(
            out_txt,
            CaptureOutcome::Captured {
                outbound_task_count: 1,
                ..
            }
        ));
        let rep_txt = tokio::task::spawn_blocking({
            let eng = Arc::clone(&engine);
            let tr = Arc::clone(&hybrid_p2p);
            move || eng.flush_outbox(tr.as_ref(), 10).unwrap()
        })
        .await
        .unwrap();
        assert_eq!(rep_txt.delivered, 1, "P2P 文本投递失败: {rep_txt:?}");
        assert_eq!(
            hybrid_p2p.route_state_for(&win_mid),
            Some(DeliveryRoute::P2pDirect),
            "文本路由必须走 P2pDirect"
        );
        println!("INVITER_P2P_TEXT_SENT route=P2pDirect");

        // 3b. 等待 Windows 11 反向通过同一条 QUIC P2P 连接发回文本！
        let deadline_win_txt = tokio::time::Instant::now() + Duration::from_secs(20);
        loop {
            let received = rx_events
                .lock()
                .unwrap()
                .iter()
                .any(|(_, k)| *k == ContentKind::Text);
            if received {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline_win_txt,
                "等待 Windows 11 反向 P2P 文本超时"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        println!("INVITER_P2P_TEXT_RECEIVED_FROM_WIN ok=true");

        // 4. 生成 16 MiB（64 × 256 KiB 分块）大文件，流式加密写入密文仓并经 P2P 发送清单！
        let p2p_file_path = src_dir.join("mac_to_win_16m.bin");
        let p2p_sha =
            generate_deterministic_test_file(&p2p_file_path, 16 * 1024 * 1024, P2P_FILE_SENTINEL);
        let p2p_transfer_id = EventId(zclip_crypto::random_bytes::<16>());
        let sealed_p2p = vault
            .seal_files(
                p2p_transfer_id,
                std::slice::from_ref(&p2p_file_path),
                MAX_DIRECT_FILE_BYTES,
            )
            .expect("流式加密 16 MiB 文件失败");
        assert_eq!(sealed_p2p.manifest.total_chunks(), 64);

        let p2p_file_payload = ClipboardPayload::files(sealed_p2p.manifest.clone(), None, true);
        let p2p_file_event_id = p2p_transfer_id;
        let _ = engine
            .publish_local_payload(p2p_file_event_id, p2p_file_payload)
            .expect("发布 P2P 文件清单事件失败");
        let rep_p2p_file = tokio::task::spawn_blocking({
            let eng = Arc::clone(&engine);
            let tr = Arc::clone(&hybrid_p2p);
            move || eng.flush_outbox(tr.as_ref(), 10).unwrap()
        })
        .await
        .unwrap();
        assert_eq!(rep_p2p_file.delivered, 1);
        assert_eq!(
            hybrid_p2p.route_state_for(&win_mid),
            Some(DeliveryRoute::P2pDirect)
        );
        println!(
            "INVITER_P2P_16MIB_MANIFEST_SENT event_id={p2p_file_event_id} chunks=64 sha256={p2p_sha}"
        );

        // 等待 Windows 11 经 QUIC P2P 拉取全部 64 块并校验完成后发回确认文本（"P2P_16M_ACK:<sha>"）。
        let deadline_p2p_ack = tokio::time::Instant::now() + Duration::from_secs(45);
        loop {
            let acked = {
                let ids: Vec<EventId> = rx_events
                    .lock()
                    .unwrap()
                    .iter()
                    .map(|(id, _)| *id)
                    .collect();
                ids.into_iter().any(|id| {
                    engine
                        .get_history_entry(&id)
                        .ok()
                        .flatten()
                        .and_then(|e| e.payload.text)
                        .is_some_and(|t| t == format!("P2P_16M_ACK:{p2p_sha}"))
                })
            };
            if acked {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline_p2p_ack,
                "等待 Windows 11 校验 16 MiB P2P 文件回执超时"
            );
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        println!("INVITER_P2P_16MIB_VERIFIED_BY_WIN sha256={p2p_sha}");

        // 5a. 模拟无法直连（仅 RelayServer）：流式加密 4 MiB 文件（16 分块）暂存至中转并发送清单！
        let relay_only = Arc::new(HybridTransport::with_clock_and_config(
            None,
            None,
            Some(Arc::clone(&relay_transport) as Arc<dyn Transport>),
            Arc::clone(&clock) as Arc<dyn zclip_core::Clock>,
            HybridRouterConfig::default(),
        ));
        let relay_file_path = src_dir.join("mac_to_win_relay_4m.bin");
        let relay_sha = generate_deterministic_test_file(
            &relay_file_path,
            4 * 1024 * 1024,
            RELAY_FILE_SENTINEL,
        );
        let relay_transfer_id = EventId(zclip_crypto::random_bytes::<16>());
        let sealed_relay = vault
            .seal_files(
                relay_transfer_id,
                std::slice::from_ref(&relay_file_path),
                DEFAULT_RELAY_MAX_FILE_BYTES,
            )
            .expect("流式加密 4 MiB 中转文件失败");
        assert_eq!(sealed_relay.manifest.total_chunks(), 16);

        let relay_file_payload = ClipboardPayload::files(sealed_relay.manifest.clone(), None, true);
        let relay_file_event_id = relay_transfer_id;
        let _ = engine
            .publish_local_payload(relay_file_event_id, relay_file_payload)
            .expect("发布中转文件清单事件失败");
        let relay_entry = engine
            .get_history_entry(&relay_file_event_id)
            .unwrap()
            .unwrap();

        let uploaded_chunks = stage_manifest_to_relay(
            &relay_client,
            &vault,
            relay_file_event_id,
            gid,
            DeviceId(keys_net.device_id()),
            win_mid,
            relay_entry.expires_at_ms,
            &sealed_relay.manifest,
        )
        .await;
        assert_eq!(uploaded_chunks, 16);

        let rep_relay_file = tokio::task::spawn_blocking({
            let eng = Arc::clone(&engine);
            let tr = Arc::clone(&relay_only);
            move || eng.flush_outbox(tr.as_ref(), 10).unwrap()
        })
        .await
        .unwrap();
        assert_eq!(rep_relay_file.delivered, 1);
        assert_eq!(
            relay_only.route_state_for(&win_mid),
            Some(DeliveryRoute::RelayServer)
        );
        println!(
            "INVITER_RELAY_4MIB_STAGED_AND_SENT event_id={relay_file_event_id} uploaded=16 sha256={relay_sha}"
        );

        // 5b. 验证服务端 50 MiB 中转文件上限保护：提交 52 MiB（208 分块）暂存请求必须被拒！
        let oversize_chunks: Vec<StageFileChunkSpec> = (0..208u32)
            .map(|i| {
                let mut raw = [0u8; 32];
                raw[..4].copy_from_slice(&i.to_be_bytes());
                StageFileChunkSpec {
                    digest: Digest32(raw),
                    length: (FILE_CHUNK_SIZE + 40) as u32,
                }
            })
            .collect();
        let oversize_req = StageFileRequest {
            event_id: EventId(zclip_crypto::random_bytes::<16>()),
            origin_group_id: gid,
            source_device_id: DeviceId(keys_net.device_id()),
            targets: vec![win_mid],
            expires_at_ms: relay_entry.expires_at_ms,
            chunks: oversize_chunks,
        };
        let oversize_res = relay_client.stage_file_chunks(&oversize_req).await;
        assert!(
            oversize_res.is_err(),
            "超出 50 MiB 配额的中转文件暂存请求必须被服务端拒绝！"
        );
        println!(
            "INVITER_RELAY_52MIB_QUOTA_REJECTED err={}",
            oversize_res.unwrap_err()
        );

        // 等待 Windows 11 按需下载 4 MiB 中转文件并校验通过发回确认文本（"RELAY_4M_ACK:<sha>"）。
        let deadline_relay_ack = tokio::time::Instant::now() + Duration::from_secs(45);
        loop {
            let acked = {
                let ids: Vec<EventId> = rx_events
                    .lock()
                    .unwrap()
                    .iter()
                    .map(|(id, _)| *id)
                    .collect();
                ids.into_iter().any(|id| {
                    engine
                        .get_history_entry(&id)
                        .ok()
                        .flatten()
                        .and_then(|e| e.payload.text)
                        .is_some_and(|t| t == format!("RELAY_4M_ACK:{relay_sha}"))
                })
            };
            if acked {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline_relay_ack,
                "等待 Windows 11 校验 4 MiB 中转文件回执超时"
            );
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        println!("INVITER_RELAY_4MIB_VERIFIED_BY_WIN sha256={relay_sha}");

        relay_transport.disconnect_ws();
        p2p_node.shutdown().await;
        drop(engine);
        drop(store);

        // 6. 扫描 macOS SQLite + WAL + blobs/*.zcb 确认零明文！
        let scanned = assert_dir_zero_plaintext(
            &data_dir,
            &["plain_src"],
            &[
                P2P_FILE_SENTINEL,
                RELAY_FILE_SENTINEL,
                P2P_TEXT_MAC_TO_WIN.as_bytes(),
                P2P_TEXT_WIN_TO_MAC.as_bytes(),
            ],
        );
        println!("INVITER_V2_FULL_SMOKE_PASSED scanned_files={scanned} zero_plaintext=true");
    } else if role == "joiner" {
        let raw_invite =
            arg_value(&args, "--invite").expect("joiner 必须传 --invite zclip-relay://...");
        let invite = RelayInviteCode::decode_string(&raw_invite).expect("解析跨网邀请码失败");
        let out_dir = data_dir.join("restored_out");
        fs::create_dir_all(&out_dir).expect("创建还原目录失败");

        // 2. 通过中转信箱执行跨网端到端加密双签入组（无需局域网）！
        let paired = invitee_run_relay_pairing(
            &relay_client,
            &invite,
            &keys_net,
            display_name,
            DEFAULT_RELAY_PAIRING_POLL_INTERVAL,
            Duration::from_secs(60),
        )
        .await
        .expect("Windows 11 跨网端到端加密配对失败");

        engine
            .join_group_with_records(&paired.group_records, paired.assigned_membership_id)
            .expect("Windows 11 切入同步组失败");

        let gid = engine.current_group_id().unwrap();
        let self_mid = engine.self_membership_id().unwrap();
        let state = engine.active_group_state().unwrap();
        let mac_mid = paired.inviter_membership_id;

        p2p_node.set_self_membership_id(self_mid);
        p2p_node.set_authorized_peers(state.peer_members(&self_mid).into_iter().cloned().collect());
        println!(
            "JOINER_RELAY_PAIRED self_mid={self_mid} mac_mid={mac_mid} sas={}",
            paired.verification_code
        );

        // 连接中转 WS 并挂载签名 P2P 打洞信令入站处理器！
        relay_transport
            .connect_ws(
                gid,
                self_mid,
                RelayInboundHandlers {
                    on_envelope: {
                        let eng = Arc::clone(&engine);
                        let log = Arc::clone(&rx_events);
                        Arc::new(move |env, is_backfill| {
                            let dec = eng
                                .receive_envelope(env, is_backfill)
                                .map_err(|e| PeerDispatchError::SecurityBlocked(e.to_string()))?;
                            if !dec.is_duplicate {
                                if let Some(entry) =
                                    eng.get_history_entry(&dec.event_id).ok().flatten()
                                {
                                    log.lock().unwrap().push((dec.event_id, entry.kind));
                                }
                            }
                            Ok(dec.receipt)
                        })
                    },
                    on_membership: None,
                    on_cancel: None,
                    on_p2p_signal: Some({
                        let p2p = Arc::clone(&p2p_node);
                        let h = handle.clone();
                        Arc::new(move |from_mid, sig| {
                            let p2p_clone = Arc::clone(&p2p);
                            h.spawn(async move {
                                let _ = p2p_clone.handle_incoming_signal(from_mid, sig).await;
                            });
                        })
                    }),
                },
            )
            .await
            .expect("Windows 11 连接中转 WS 失败");

        // 3a. 等待经 QUIC P2P 收到 macOS 发来的文本。
        let deadline_txt = tokio::time::Instant::now() + Duration::from_secs(30);
        loop {
            let got = {
                let ids: Vec<EventId> = rx_events
                    .lock()
                    .unwrap()
                    .iter()
                    .map(|(id, _)| *id)
                    .collect();
                ids.into_iter().any(|id| {
                    engine
                        .get_history_entry(&id)
                        .ok()
                        .flatten()
                        .and_then(|e| e.payload.text)
                        .is_some_and(|t| t == P2P_TEXT_MAC_TO_WIN)
                })
            };
            if got {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline_txt,
                "Windows 11 等待 macOS P2P 文本超时"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let diag = p2p_node.diagnostics();
        assert!(
            !diag.connected_peers.is_empty(),
            "Windows 11 应已与 macOS 建立真实 QUIC P2P 连接"
        );
        println!(
            "JOINER_P2P_TEXT_RECEIVED connected_peers={}",
            diag.connected_peers.len()
        );

        // 3b. Windows 11 反向经同一条 QUIC P2P 连接发送文本回 macOS！
        let p2p_only_tr = P2pTransport::new(Arc::clone(&p2p_node), handle.clone());
        let out_back = engine
            .ingest_local_capture(LocalCaptureInput {
                boot_id: "win11-v2-smoke".into(),
                change_count: 1,
                payload: Some(ClipboardPayload::text(P2P_TEXT_WIN_TO_MAC, true)),
                is_startup: false,
                is_hidden_or_unsupported: false,
            })
            .unwrap();
        assert!(matches!(
            out_back,
            CaptureOutcome::Captured {
                outbound_task_count: 1,
                ..
            }
        ));
        let rep_back = tokio::task::spawn_blocking({
            let eng = Arc::clone(&engine);
            let tr = p2p_only_tr.clone();
            move || eng.flush_outbox(&tr, 10).unwrap()
        })
        .await
        .unwrap();
        assert_eq!(rep_back.delivered, 1, "Windows 反向 P2P 文本投递失败");
        println!("JOINER_P2P_TEXT_SENT_BACK delivered=1");

        // 4. 等待收到 macOS 的 16 MiB 文件清单，经 QUIC P2P 逐块流式拉取全部 64 块并校验还原！
        let deadline_p2p_file = tokio::time::Instant::now() + Duration::from_secs(30);
        let p2p_file_ev = loop {
            let found = {
                let list = rx_events.lock().unwrap();
                list.iter()
                    .find(|(_, k)| *k == ContentKind::File)
                    .map(|(id, _)| *id)
            };
            if let Some(id) = found {
                break id;
            }
            assert!(
                tokio::time::Instant::now() < deadline_p2p_file,
                "Windows 11 等待 P2P 16 MiB 文件清单超时"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        let p2p_entry = engine.get_history_entry(&p2p_file_ev).unwrap().unwrap();
        let p2p_manifest = p2p_entry.payload.file_manifest.expect("缺少文件清单");
        assert_eq!(p2p_manifest.total_chunks(), 64);

        for (file_idx, file_meta) in p2p_manifest.files.iter().enumerate() {
            for chunk in &file_meta.chunks {
                let ct = p2p_node
                    .fetch_file_chunk(
                        mac_mid,
                        p2p_file_ev,
                        file_idx as u32,
                        chunk.index,
                        chunk.ciphertext_digest,
                    )
                    .await
                    .expect("经 QUIC P2P 拉取加密文件分块失败");
                vault
                    .write_chunk(&chunk.ciphertext_digest, &ct)
                    .expect("校验并落盘加密分块失败");
            }
        }
        let p2p_out_paths = vault
            .materialize_files(&p2p_manifest, &out_dir)
            .expect("流式解密还原 16 MiB P2P 文件失败");
        let p2p_restored_sha = hex::encode(sha256(&fs::read(&p2p_out_paths[0]).unwrap()));
        assert_eq!(p2p_restored_sha, p2p_manifest.files[0].sha256.to_hex());
        println!(
            "JOINER_P2P_16MIB_DOWNLOADED_AND_VERIFIED path={:?} sha256={p2p_restored_sha}",
            p2p_out_paths[0]
        );

        // 向 macOS 发回 16 MiB P2P 校验通过确认。
        let _ = engine
            .publish_local_payload(
                EventId(zclip_crypto::random_bytes::<16>()),
                ClipboardPayload::text(format!("P2P_16M_ACK:{p2p_restored_sha}"), true),
            )
            .unwrap();
        let _ = tokio::task::spawn_blocking({
            let eng = Arc::clone(&engine);
            let tr = p2p_only_tr.clone();
            move || eng.flush_outbox(&tr, 10).unwrap()
        })
        .await
        .unwrap();

        // 5. 等待收到 macOS 经中转 WS 发来的第 2 个文件事件（4 MiB），按需从服务端下载分块并校验！
        let deadline_relay_file = tokio::time::Instant::now() + Duration::from_secs(30);
        let relay_file_ev = loop {
            let found = {
                let list = rx_events.lock().unwrap();
                list.iter()
                    .find(|(id, k)| *k == ContentKind::File && *id != p2p_file_ev)
                    .map(|(id, _)| *id)
            };
            if let Some(id) = found {
                break id;
            }
            assert!(
                tokio::time::Instant::now() < deadline_relay_file,
                "Windows 11 等待中转 4 MiB 文件清单超时"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        let relay_entry = engine.get_history_entry(&relay_file_ev).unwrap().unwrap();
        let relay_manifest = relay_entry.payload.file_manifest.expect("缺少中转文件清单");
        assert_eq!(relay_manifest.total_chunks(), 16);

        for file_meta in &relay_manifest.files {
            for chunk in &file_meta.chunks {
                let ct = relay_client
                    .download_file_chunk(self_mid, relay_file_ev, chunk.ciphertext_digest)
                    .await
                    .expect("经中转按需下载加密文件分块失败");
                vault
                    .write_chunk(&chunk.ciphertext_digest, &ct)
                    .expect("校验并写入中转密文分块失败");
            }
        }
        let relay_out_paths = vault
            .materialize_files(&relay_manifest, &out_dir)
            .expect("流式解密还原 4 MiB 中转文件失败");
        let relay_restored_sha = hex::encode(sha256(&fs::read(&relay_out_paths[0]).unwrap()));
        assert_eq!(relay_restored_sha, relay_manifest.files[0].sha256.to_hex());
        println!(
            "JOINER_RELAY_4MIB_DOWNLOADED_AND_VERIFIED path={:?} sha256={relay_restored_sha}",
            relay_out_paths[0]
        );

        // 向 macOS 发回 4 MiB 中转校验通过确认。
        let _ = engine
            .publish_local_payload(
                EventId(zclip_crypto::random_bytes::<16>()),
                ClipboardPayload::text(format!("RELAY_4M_ACK:{relay_restored_sha}"), true),
            )
            .unwrap();
        let _ = tokio::task::spawn_blocking({
            let eng = Arc::clone(&engine);
            let tr = Arc::clone(&relay_transport);
            move || eng.flush_outbox(tr.as_ref(), 10).unwrap()
        })
        .await
        .unwrap();

        tokio::time::sleep(Duration::from_millis(600)).await;
        relay_transport.disconnect_ws();
        p2p_node.shutdown().await;
        drop(engine);
        drop(store);

        // 6. 扫描 Windows 11 加密 SQLite + WAL + blobs/*.zcb（排除用户明文还原目录）确认零明文！
        let scanned = assert_dir_zero_plaintext(
            &data_dir,
            &["restored_out"],
            &[
                P2P_FILE_SENTINEL,
                RELAY_FILE_SENTINEL,
                P2P_TEXT_MAC_TO_WIN.as_bytes(),
                P2P_TEXT_WIN_TO_MAC.as_bytes(),
            ],
        );
        println!("JOINER_V2_FULL_SMOKE_PASSED scanned_files={scanned} zero_plaintext=true");
    } else {
        panic!("未知 --role: {role}");
    }
}
