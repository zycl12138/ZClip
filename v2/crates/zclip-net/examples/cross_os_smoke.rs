//! 跨操作系统真机双机联调工具（支持 macOS ARM64 ↔ Windows 11 x64 真机实测）。
//!
//! 真实复用 `DeviceKeyMaterial` + 加密 `SqliteStore` + `SyncEngine` + `LanNode` (TLS 1.3)
//! + `RelayClient`/`RelayTransport` (HTTP/WS) + `HybridTransport`，验证跨平台真实网络下的：
//! 1. 局域网 TLS 1.3 限时邀请码双签配对；
//! 2. 双向端到端加密文本、链接与 160 KiB PNG 大图片直连同步与目标签名回执；
//! 3. 阻断局域网后自动切换真实自建 `zclip-server` WebSocket 实时加密中转；
//! 4. 对端离线落服务端短期暂存（`StagedOnServer`）与重新上线离线补收（永久不覆写剪贴板）；
//! 5. 两侧加密 SQLite 磁盘原始字节零明文校验。

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use zclip_core::{
    CaptureOutcome, DeliveryRoute, LocalCaptureInput, PeerDispatchError, SyncEngine, SystemClock,
    Transport,
};
use zclip_crypto::identity::DeviceKeyMaterial;
use zclip_net::{
    HybridRouterConfig, HybridTransport, LanHandlers, LanInviteCode, LanNode, LanTransport,
    RelayClient, RelayClientConfig, RelayInboundHandlers, RelayTransport,
    DEFAULT_PAIRING_INVITE_TTL_MS,
};
use zclip_protocol::delivery::{ClipboardPayload, ContentKind};
use zclip_protocol::types::{MembershipId, PlatformKind};
use zclip_storage::{OutboxStatus, SqliteStore};

/// 检测当前运行平台对应的协议枚举。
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

/// 扫描文件原始字节确认不包含任何给定敏感明文子串。
fn assert_file_zero_plaintext(path: &std::path::Path, secrets: &[&str]) {
    let bytes = std::fs::read(path).expect("读取加密数据库文件失败");
    for s in secrets {
        assert!(
            !bytes.windows(s.len()).any(|w| w == s.as_bytes()),
            "检测到安全红线违规：文件 {:?} 中包含明文子串 {}",
            path,
            s
        );
    }
}

/// 简单命令行参数解析。
fn arg_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let role = arg_value(&args, "--role").expect("请传 --role inviter|joiner");
    let data_dir = PathBuf::from(arg_value(&args, "--data-dir").expect("请传 --data-dir"));
    let relay_url = arg_value(&args, "--relay").expect("请传 --relay http://...");
    let relay_password = arg_value(&args, "--password").expect("请传 --password");

    std::fs::create_dir_all(&data_dir).expect("创建数据目录失败");
    let key_path = data_dir.join("identity.key");
    let db_path = data_dir.join("zclip.sqlite");

    let keys = DeviceKeyMaterial::load_or_create(&key_path).expect("初始化密钥失败");
    let keys_net = Arc::new(DeviceKeyMaterial::load_from_private_file(&key_path).unwrap());
    let store =
        Arc::new(SqliteStore::open(&db_path, keys.storage_master_key()).expect("初始化加密库失败"));
    let clock = Arc::new(SystemClock::new());
    let display_name = if role == "inviter" {
        "macOS-Host"
    } else {
        "Windows11-UTM"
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

    if role == "inviter" {
        let bind_addr: SocketAddr = arg_value(&args, "--bind")
            .unwrap_or_else(|| "0.0.0.0:19450".to_string())
            .parse()
            .expect("非法 --bind 地址");
        let advertise_addr: SocketAddr = arg_value(&args, "--advertise")
            .expect("inviter 必须指定 --advertise <宿主机对VM可达IP:PORT>")
            .parse()
            .expect("非法 --advertise 地址");
        let invite_file = PathBuf::from(
            arg_value(&args, "--invite-out").expect("inviter 必须指定 --invite-out <文件路径>"),
        );

        let received_from_win = Arc::new(Mutex::new(Vec::<(ContentKind, usize)>::new()));
        let rx_log = Arc::clone(&received_from_win);
        let eng_rx = Arc::clone(&engine);

        let lan_node = Arc::new(
            LanNode::bind(
                bind_addr,
                Arc::clone(&keys_net),
                engine.self_membership_id().unwrap(),
                LanHandlers {
                    on_envelope: Arc::new(move |env, is_backfill| {
                        let decision = eng_rx
                            .receive_envelope(env, is_backfill)
                            .map_err(|e| PeerDispatchError::SecurityBlocked(e.to_string()))?;
                        if !decision.is_duplicate {
                            if let Some(entry) =
                                eng_rx.get_history_entry(&decision.event_id).ok().flatten()
                            {
                                let size = entry
                                    .payload
                                    .image_png
                                    .as_ref()
                                    .map(|b| b.len())
                                    .or_else(|| entry.payload.text.as_ref().map(|t| t.len()))
                                    .unwrap_or(0);
                                rx_log.lock().unwrap().push((entry.kind, size));
                            }
                        }
                        Ok(decision.receipt)
                    }),
                    on_membership: None,
                    on_cancel: None,
                    on_file_chunk_request: None,
                },
            )
            .await
            .expect("macOS LanNode 绑定失败"),
        );

        let (paired_tx, paired_rx) =
            tokio::sync::oneshot::channel::<(MembershipId, Option<SocketAddr>)>();
        let paired_tx_slot = Arc::new(Mutex::new(Some(paired_tx)));
        let eng_pair = Arc::clone(&engine);

        let gid = engine.current_group_id().unwrap();
        let state = engine.active_group_state().unwrap();
        let invite = lan_node
            .open_pairing_invite(
                gid,
                display_name,
                state.next_deps(),
                Some(vec![advertise_addr]),
                DEFAULT_PAIRING_INVITE_TTL_MS,
                Arc::new(move |add_rec, member_info, peer_addr| {
                    eng_pair
                        .merge_membership_records(std::slice::from_ref(&add_rec))
                        .map_err(|e| e.to_string())?;
                    let full = eng_pair.export_group_records().map_err(|e| e.to_string())?;
                    if let Some(tx) = paired_tx_slot.lock().unwrap().take() {
                        let _ = tx.send((member_info.membership_id, peer_addr));
                    }
                    Ok(full)
                }),
            )
            .expect("开放局域网配对邀请失败");

        let invite_code_str = invite.encode_string().unwrap();
        std::fs::write(&invite_file, &invite_code_str).expect("写入邀请码文件失败");
        println!(
            "INVITER_READY short_code={} addr={}",
            invite.short_code, advertise_addr
        );

        // 1. 等待 Windows 11 完成真实 TLS 1.3 配对接入。
        let (win_mid, win_addr) = tokio::time::timeout(Duration::from_secs(60), paired_rx)
            .await
            .expect("等待 Windows 11 配对超时")
            .expect("配对通知通道中断");
        println!("INVITER_PAIRED win_mid={win_mid} win_addr={win_addr:?}");

        // 2. 启动 macOS 连接真实中转服务端。
        let relay_client = Arc::new(
            RelayClient::new(
                RelayClientConfig {
                    base_url: relay_url,
                    instance_password: relay_password,
                    request_timeout_ms: 15_000,
                },
                Arc::clone(&keys_net),
            )
            .unwrap(),
        );
        let relay_transport = Arc::new(
            RelayTransport::new(Arc::clone(&relay_client), handle.clone())
                .with_ws_receipt_wait(Duration::from_secs(5)),
        );
        let eng_ws = Arc::clone(&engine);
        let rx_log_ws = Arc::clone(&received_from_win);
        relay_transport
            .connect_ws(
                gid,
                engine.self_membership_id().unwrap(),
                RelayInboundHandlers {
                    on_envelope: Arc::new(move |env, is_backfill| {
                        let decision = eng_ws
                            .receive_envelope(env, is_backfill)
                            .map_err(|e| PeerDispatchError::SecurityBlocked(e.to_string()))?;
                        if !decision.is_duplicate {
                            if let Some(entry) =
                                eng_ws.get_history_entry(&decision.event_id).ok().flatten()
                            {
                                let size = entry
                                    .payload
                                    .image_png
                                    .as_ref()
                                    .map(|b| b.len())
                                    .or_else(|| entry.payload.text.as_ref().map(|t| t.len()))
                                    .unwrap_or(0);
                                rx_log_ws.lock().unwrap().push((entry.kind, size));
                            }
                        }
                        Ok(decision.receipt)
                    }),
                    on_membership: None,
                    on_cancel: None,
                    on_p2p_signal: None,
                },
            )
            .await
            .expect("macOS 连接中转 WS 失败");

        let hybrid = Arc::new(HybridTransport::with_clock_and_config(
            Some(Arc::new(LanTransport::new(
                Arc::clone(&lan_node),
                handle.clone(),
            ))),
            None,
            Some(Arc::clone(&relay_transport) as Arc<dyn Transport>),
            Arc::clone(&clock) as Arc<dyn zclip_core::Clock>,
            HybridRouterConfig {
                initial_lan_probe_backoff_ms: 60_000,
                max_lan_probe_backoff_ms: 60_000,
            },
        ));

        // 给 Windows 节点留出 500ms 切组并完成 WS 绑定。
        tokio::time::sleep(Duration::from_millis(800)).await;

        // 3. 局域网直连：macOS 向 Windows 11 发送文本 + 链接 + 160 KiB PNG 大图！
        let secret_lan_text = "CROSS_OS_SECRET_MAC_TO_WIN_LAN_TEXT";
        let secret_lan_link = "https://zclip.cross-os.example/lan-smoke";
        let png_bytes = vec![0x89u8; 160 * 1024];

        for (seq, payload) in [
            (1u64, ClipboardPayload::text(secret_lan_text, true)),
            (2u64, ClipboardPayload::link(secret_lan_link, true)),
            (
                3u64,
                ClipboardPayload::image_png(png_bytes, 1920, 1080, true),
            ),
        ] {
            let out = engine
                .ingest_local_capture(LocalCaptureInput {
                    boot_id: "mac-real-boot".into(),
                    change_count: seq,
                    payload: Some(payload),
                    is_startup: false,
                    is_hidden_or_unsupported: false,
                })
                .unwrap();
            assert!(matches!(
                out,
                CaptureOutcome::Captured {
                    outbound_task_count: 1,
                    ..
                }
            ));
        }

        let rep_lan = tokio::task::spawn_blocking({
            let eng = Arc::clone(&engine);
            let tr = Arc::clone(&hybrid);
            move || eng.flush_outbox(tr.as_ref(), 20).unwrap()
        })
        .await
        .unwrap();
        assert_eq!(
            rep_lan.delivered, 3,
            "macOS -> Windows 局域网 3 条必须全部验签送达: {rep_lan:?}"
        );
        assert_eq!(
            hybrid.route_state_for(&win_mid),
            Some(DeliveryRoute::LanDirect)
        );
        println!("INVITER_LAN_SENT delivered=3 route=LanDirect");

        // 4. 等待 Windows 11 反向通过局域网发回 2 条加密载荷（文本 + PNG）。
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        while received_from_win.lock().unwrap().len() < 2 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "等待 Windows 反向局域网消息超时"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        println!(
            "INVITER_LAN_RECEIVED_FROM_WIN count={}",
            received_from_win.lock().unwrap().len()
        );

        // 5. 模拟跨网（让 macOS 侧把 Windows 局域网地址指向不可达端口），验证自动回退远程 WS 中转！
        lan_node.update_peer_addr(win_mid, "127.0.0.1:1".parse().unwrap());
        let secret_relay_text = "CROSS_OS_SECRET_MAC_TO_WIN_RELAY_WS";
        let ev_relay = match engine
            .ingest_local_capture(LocalCaptureInput {
                boot_id: "mac-real-boot".into(),
                change_count: 4,
                payload: Some(ClipboardPayload::text(secret_relay_text, true)),
                is_startup: false,
                is_hidden_or_unsupported: false,
            })
            .unwrap()
        {
            CaptureOutcome::Captured { event_id, .. } => event_id,
            other => panic!("意外采集结果: {other:?}"),
        };
        let rep_relay = tokio::task::spawn_blocking({
            let eng = Arc::clone(&engine);
            let tr = Arc::clone(&hybrid);
            move || eng.flush_outbox(tr.as_ref(), 20).unwrap()
        })
        .await
        .unwrap();
        assert_eq!(
            rep_relay.delivered, 1,
            "跨网远程 WS 中转必须验签送达: {rep_relay:?}"
        );
        assert_eq!(
            hybrid.route_state_for(&win_mid),
            Some(DeliveryRoute::RelayServer)
        );
        assert_eq!(
            engine.list_outbox_for_event(&ev_relay).unwrap()[0].status,
            OutboxStatus::Delivered
        );
        println!("INVITER_RELAY_WS_SENT delivered=1 route=RelayServer");

        // 6. 等待 Windows 11 断开 WS 模拟离线后，发送离线暂存消息并等待 Windows 上线补收。
        tokio::time::sleep(Duration::from_secs(2)).await;
        let secret_offline_text = "CROSS_OS_SECRET_OFFLINE_BACKFILL_MSG";
        let ev_offline = match engine
            .ingest_local_capture(LocalCaptureInput {
                boot_id: "mac-real-boot".into(),
                change_count: 5,
                payload: Some(ClipboardPayload::text(secret_offline_text, true)),
                is_startup: false,
                is_hidden_or_unsupported: false,
            })
            .unwrap()
        {
            CaptureOutcome::Captured { event_id, .. } => event_id,
            other => panic!("意外采集结果: {other:?}"),
        };
        let rep_offline = tokio::task::spawn_blocking({
            let eng = Arc::clone(&engine);
            let tr = Arc::clone(&hybrid);
            move || eng.flush_outbox(tr.as_ref(), 20).unwrap()
        })
        .await
        .unwrap();
        assert_eq!(
            rep_offline.staged_on_server, 1,
            "Windows 离线时必须落服务端暂存而非送达: {rep_offline:?}"
        );
        assert_eq!(
            engine.list_outbox_for_event(&ev_offline).unwrap()[0].status,
            OutboxStatus::StagedOnServer
        );
        println!("INVITER_OFFLINE_STAGED status=StagedOnServer");

        // 等待 Windows 完成补收后收尾并扫描 macOS 加密数据库零明文。
        tokio::time::sleep(Duration::from_secs(4)).await;
        relay_transport.disconnect_ws();
        lan_node.shutdown().await;
        drop(engine);
        drop(store);

        assert_file_zero_plaintext(
            &db_path,
            &[
                secret_lan_text,
                secret_lan_link,
                secret_relay_text,
                secret_offline_text,
            ],
        );
        println!("INVITER_ALL_PASSED zero_plaintext_verified=true");
    } else if role == "joiner" {
        let raw_invite =
            arg_value(&args, "--invite").expect("joiner 必须传 --invite zclip-lan://...");
        let invite = LanInviteCode::decode_string(&raw_invite).expect("解析邀请码失败");

        let rx_log = Arc::new(Mutex::new(Vec::<(ContentKind, usize, bool)>::new()));
        let rx_log_lan = Arc::clone(&rx_log);
        let eng_lan = Arc::clone(&engine);

        let lan_node = Arc::new(
            LanNode::bind(
                "0.0.0.0:0".parse().unwrap(),
                Arc::clone(&keys_net),
                engine.self_membership_id().unwrap(),
                LanHandlers {
                    on_envelope: Arc::new(move |env, is_backfill| {
                        let decision = eng_lan
                            .receive_envelope(env, is_backfill)
                            .map_err(|e| PeerDispatchError::SecurityBlocked(e.to_string()))?;
                        if !decision.is_duplicate {
                            if let Some(entry) =
                                eng_lan.get_history_entry(&decision.event_id).ok().flatten()
                            {
                                let size = entry
                                    .payload
                                    .image_png
                                    .as_ref()
                                    .map(|b| b.len())
                                    .or_else(|| entry.payload.text.as_ref().map(|t| t.len()))
                                    .unwrap_or(0);
                                rx_log_lan.lock().unwrap().push((
                                    entry.kind,
                                    size,
                                    decision.should_auto_write,
                                ));
                            }
                        }
                        Ok(decision.receipt)
                    }),
                    on_membership: None,
                    on_cancel: None,
                    on_file_chunk_request: None,
                },
            )
            .await
            .expect("Windows LanNode 绑定失败"),
        );

        // 1. 通过真实跨机 TLS 1.3 完成双签配对入组。
        let paired = lan_node
            .pair_with_lan_invite(&invite, display_name)
            .await
            .expect("Windows 11 局域网 TLS 1.3 配对失败");
        engine
            .join_group_with_records(&paired.group_records, paired.assigned_membership_id)
            .expect("Windows 切入同步组失败");

        let gid = engine.current_group_id().unwrap();
        let self_mid = engine.self_membership_id().unwrap();
        let state = engine.active_group_state().unwrap();
        lan_node.set_self_membership_id(self_mid);
        for peer in state.peer_members(&self_mid) {
            lan_node.upsert_authorized_peer(peer.clone(), Some(paired.inviter_addr));
        }
        println!(
            "JOINER_PAIRED self_mid={self_mid} inviter_addr={}",
            paired.inviter_addr
        );

        // 2. 连接宿主机上的真实 zclip-server WS。
        let relay_client = Arc::new(
            RelayClient::new(
                RelayClientConfig {
                    base_url: relay_url,
                    instance_password: relay_password,
                    request_timeout_ms: 15_000,
                },
                Arc::clone(&keys_net),
            )
            .unwrap(),
        );
        let relay_transport = Arc::new(
            RelayTransport::new(Arc::clone(&relay_client), handle.clone())
                .with_ws_receipt_wait(Duration::from_secs(5)),
        );
        let rx_log_ws = Arc::clone(&rx_log);
        let eng_ws = Arc::clone(&engine);
        relay_transport
            .connect_ws(
                gid,
                self_mid,
                RelayInboundHandlers {
                    on_envelope: Arc::new(move |env, is_backfill| {
                        let decision = eng_ws
                            .receive_envelope(env, is_backfill)
                            .map_err(|e| PeerDispatchError::SecurityBlocked(e.to_string()))?;
                        if !decision.is_duplicate {
                            if let Some(entry) =
                                eng_ws.get_history_entry(&decision.event_id).ok().flatten()
                            {
                                let size = entry
                                    .payload
                                    .image_png
                                    .as_ref()
                                    .map(|b| b.len())
                                    .or_else(|| entry.payload.text.as_ref().map(|t| t.len()))
                                    .unwrap_or(0);
                                rx_log_ws.lock().unwrap().push((
                                    entry.kind,
                                    size,
                                    decision.should_auto_write,
                                ));
                            }
                        }
                        Ok(decision.receipt)
                    }),
                    on_membership: None,
                    on_cancel: None,
                    on_p2p_signal: None,
                },
            )
            .await
            .expect("Windows 连接远程中转 WS 失败");

        // 3. 等待收到 macOS 局域网发来的 3 条消息（文本、链接、160 KiB PNG），且全部允许自动写剪贴板。
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        while rx_log.lock().unwrap().len() < 3 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "等待 macOS 局域网 3 条消息超时"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(rx_log.lock().unwrap().iter().all(|(_, _, auto)| *auto));
        println!("JOINER_LAN_RECEIVED count=3 all_auto_write=true");

        // 4. 反向：Windows 11 通过真实局域网 TLS 1.3 给 macOS 发 1 条文本 + 1 张 140 KiB PNG！
        let win_secret_text = "CROSS_OS_SECRET_WIN_TO_MAC_LAN_TEXT";
        let win_png = vec![0x89u8; 140 * 1024];
        for (seq, payload) in [
            (1u64, ClipboardPayload::text(win_secret_text, true)),
            (2u64, ClipboardPayload::image_png(win_png, 1280, 720, true)),
        ] {
            let out = engine
                .ingest_local_capture(LocalCaptureInput {
                    boot_id: "win11-utm-boot".into(),
                    change_count: seq,
                    payload: Some(payload),
                    is_startup: false,
                    is_hidden_or_unsupported: false,
                })
                .unwrap();
            assert!(matches!(
                out,
                CaptureOutcome::Captured {
                    outbound_task_count: 1,
                    ..
                }
            ));
        }
        let lan_tr = LanTransport::new(Arc::clone(&lan_node), handle.clone());
        let rep_back = tokio::task::spawn_blocking({
            let eng = Arc::clone(&engine);
            move || eng.flush_outbox(&lan_tr, 10).unwrap()
        })
        .await
        .unwrap();
        assert_eq!(
            rep_back.delivered, 2,
            "Windows -> macOS 局域网反向 2 条必须全部送达: {rep_back:?}"
        );
        println!("JOINER_LAN_SENT_TO_MAC delivered=2");

        // 5. 等待收到 macOS 经远程 WS 中转发来的第 4 条消息。
        let deadline2 = tokio::time::Instant::now() + Duration::from_secs(20);
        while rx_log.lock().unwrap().len() < 4 {
            assert!(
                tokio::time::Instant::now() < deadline2,
                "等待 macOS 经中转 WS 第 4 条消息超时"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        println!("JOINER_RELAY_WS_RECEIVED count=4");

        // 6. 断开 WS 模拟离线 3 秒，再重新上线执行离线补收，验证永久不自动覆写剪贴板！
        relay_transport.disconnect_ws();
        tokio::time::sleep(Duration::from_secs(3)).await;

        let mut backfilled_count = 0usize;
        for _ in 0..10 {
            let (items, _) = relay_client
                .fetch_backfill(self_mid, 0, 20)
                .await
                .expect("Windows 离线补收拉取失败");
            if !items.is_empty() {
                for (_seq, env) in items {
                    let dec = engine
                        .receive_envelope(&env, true)
                        .expect("接纳补收密文失败");
                    assert!(!dec.should_auto_write, "离线补收绝不能触发自动写入剪贴板");
                    relay_client
                        .submit_receipt(&dec.receipt)
                        .await
                        .expect("提交补收回执失败");
                    backfilled_count += 1;
                }
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        assert_eq!(backfilled_count, 1, "必须成功补收 1 条离线暂存事件");
        println!("JOINER_OFFLINE_BACKFILL count=1 should_auto_write=false");

        lan_node.shutdown().await;
        drop(engine);
        drop(store);

        assert_file_zero_plaintext(
            &db_path,
            &[
                "CROSS_OS_SECRET_MAC_TO_WIN_LAN_TEXT",
                "CROSS_OS_SECRET_MAC_TO_WIN_RELAY_WS",
                "CROSS_OS_SECRET_OFFLINE_BACKFILL_MSG",
                win_secret_text,
            ],
        );
        println!("JOINER_ALL_PASSED zero_plaintext_verified=true");
    } else {
        panic!("未知 --role: {role}");
    }
}
