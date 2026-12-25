//! `SyncEngine` 与加密 `SqliteStore` 端到端集成回归测试。
//!
//! 全程使用 `SqliteStore::open_in_memory` 与 `MemoryTransport`（零磁盘库、零网络端口），
//! 验证密码层、协议层、应用层加密 SQLite 存储层与同步核心引擎的完整协同闭环。

use std::sync::{Arc, Mutex};

use zclip_core::{
    CaptureOutcome, CopyWriterFn, FakeClock, LocalCaptureInput, MemoryPeerEndpoint,
    MemoryTransport, PeerDispatchError, SerialCopyQueue, SyncEngine, TargetRoutePolicy,
};
use zclip_crypto::identity::DeviceKeyMaterial;
use zclip_protocol::delivery::{ClipboardPayload, ContentKind};
use zclip_protocol::types::{PlatformKind, DEFAULT_REALTIME_WINDOW_MS};
use zclip_storage::{HistoryQuery, OutboxStatus, SqliteStore, Store};

/// 构造挂载到内存总线的接收端回调，将入站密文信封直接交给目标 `SyncEngine`。
fn make_peer_endpoint<S: Store + 'static>(
    engine: Arc<SyncEngine<S, FakeClock>>,
    auto_written_log: Arc<Mutex<Vec<ClipboardPayload>>>,
) -> MemoryPeerEndpoint {
    MemoryPeerEndpoint {
        on_envelope: Arc::new(move |env, is_backfill| {
            let decision = engine
                .receive_envelope(env, is_backfill)
                .map_err(|e| PeerDispatchError::SecurityBlocked(e.to_string()))?;
            if decision.should_auto_write {
                if let Some(payload) = decision.auto_write_payload {
                    auto_written_log.lock().unwrap().push(payload);
                }
            }
            Ok(decision.receipt)
        }),
        on_membership: None,
        on_cancel: None,
    }
}

#[tokio::test]
async fn sqlite_backed_two_device_e2ee_sync_search_copy_queue_and_restart_recovery() {
    let clock = Arc::new(FakeClock::new(1_735_100_000_000));

    // 两台桌面设备均挂载真实应用层加密 SQLite（内存模式）。
    let keys_a = DeviceKeyMaterial::generate();
    let store_a = Arc::new(
        SqliteStore::open_in_memory(keys_a.storage_master_key()).expect("A 加密库初始化失败"),
    );
    let engine_a = Arc::new(
        SyncEngine::init(
            keys_a,
            Arc::clone(&store_a),
            Arc::clone(&clock),
            PlatformKind::Macos,
            "Mac-A",
        )
        .expect("A 引擎初始化失败"),
    );

    let keys_b = DeviceKeyMaterial::generate();
    let store_b = Arc::new(
        SqliteStore::open_in_memory(keys_b.storage_master_key()).expect("B 加密库初始化失败"),
    );
    let engine_b = Arc::new(
        SyncEngine::init(
            keys_b,
            Arc::clone(&store_b),
            Arc::clone(&clock),
            PlatformKind::Windows,
            "Win-B",
        )
        .expect("B 引擎初始化失败"),
    );

    // 1. 无账号平等配对：A 邀请 B，B 验证全量签名记录并加入 A 的同步组。
    let (_add_b, mid_b) = engine_a
        .invite_member(engine_b.key_material(), "Win-B")
        .expect("邀请 B 失败");
    let group_records = engine_a.export_group_records().expect("导出成员记录失败");
    engine_b
        .join_group_with_records(&group_records, mid_b)
        .expect("B 加入同步组失败");

    // 2. 挂载内存总线，记录 B 端触发实时自动写入的载荷。
    let transport = MemoryTransport::new();
    let b_auto_written = Arc::new(Mutex::new(Vec::<ClipboardPayload>::new()));
    transport.register_endpoint(
        mid_b,
        make_peer_endpoint(Arc::clone(&engine_b), Arc::clone(&b_auto_written)),
    );

    // 3. A 依次采集文本、链接与 >128 KiB PNG 大图片并投递到 B。
    let cap_text = engine_a
        .ingest_local_capture(LocalCaptureInput {
            boot_id: "mac-boot-1".to_string(),
            change_count: 1,
            payload: Some(ClipboardPayload::text(
                "Rust 重构 ZClip 第一条加密文本",
                true,
            )),
            is_startup: false,
            is_hidden_or_unsupported: false,
        })
        .expect("A 采集文本失败");
    let event_text = match cap_text {
        CaptureOutcome::Captured {
            event_id,
            outbound_task_count,
        } => {
            assert_eq!(outbound_task_count, 1);
            event_id
        }
        other => panic!("期望 Captured，实际 {other:?}"),
    };

    clock.advance_ms(500);
    let cap_link = engine_a
        .ingest_local_capture(LocalCaptureInput {
            boot_id: "mac-boot-1".to_string(),
            change_count: 2,
            payload: Some(ClipboardPayload::link(
                "https://zclip.example/rust-v2",
                true,
            )),
            is_startup: false,
            is_hidden_or_unsupported: false,
        })
        .expect("A 采集链接失败");
    let event_link = match cap_link {
        CaptureOutcome::Captured { event_id, .. } => event_id,
        other => panic!("期望 Captured，实际 {other:?}"),
    };

    clock.advance_ms(500);
    let large_png = vec![0x89u8; 160 * 1024];
    let cap_img = engine_a
        .ingest_local_capture(LocalCaptureInput {
            boot_id: "mac-boot-1".to_string(),
            change_count: 3,
            payload: Some(ClipboardPayload::image_png(
                large_png.clone(),
                1920,
                1080,
                true,
            )),
            is_startup: false,
            is_hidden_or_unsupported: false,
        })
        .expect("A 采集大图片失败");
    let event_img = match cap_img {
        CaptureOutcome::Captured { event_id, .. } => event_id,
        other => panic!("期望 Captured，实际 {other:?}"),
    };

    // 推进 1 秒（仍在 5 秒实时窗口内）执行派发。
    clock.advance_ms(1_000);
    let report = engine_a
        .flush_outbox(&transport, 20)
        .expect("A 派发出站任务失败");
    assert_eq!(report.attempted, 3);
    assert_eq!(report.delivered, 3);
    assert_eq!(report.invalid_receipts, 0);
    assert_eq!(b_auto_written.lock().unwrap().len(), 3);

    // 验证 A 侧 3 条事件的出站状态全部经 B 签名回执推进为 Delivered。
    for eid in [event_text, event_link, event_img] {
        let tasks = engine_a.list_outbox_for_event(&eid).unwrap();
        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].status, OutboxStatus::Delivered);
    }

    // 4. 验证 B 端加密 SQLite 的密文下推关键字搜索与游标分页。
    let search_hit = engine_b
        .query_history(&HistoryQuery {
            kind: Some(ContentKind::Text),
            keyword: Some("rust".to_string()),
            pinned_only: false,
            cursor: None,
            limit: 10,
        })
        .expect("B 关键字搜索失败");
    assert_eq!(search_hit.items.len(), 1);
    assert_eq!(search_hit.items[0].event_id, event_text);

    let page1 = engine_b
        .query_history(&HistoryQuery {
            kind: None,
            keyword: None,
            pinned_only: false,
            cursor: None,
            limit: 2,
        })
        .expect("B 第一页查询失败");
    assert_eq!(page1.items.len(), 2);
    assert!(page1.next_cursor.is_some());

    let page2 = engine_b
        .query_history(&HistoryQuery {
            kind: None,
            keyword: None,
            pinned_only: false,
            cursor: page1.next_cursor,
            limit: 2,
        })
        .expect("B 第二页查询失败");
    assert_eq!(page2.items.len(), 1);
    assert!(page2.next_cursor.is_none());

    // 5. 验证 SerialCopyQueue 直接从加密 SQLite 按需解密读取 >128KiB 大图片并串行写入。
    let copied_bytes = Arc::new(Mutex::new(Vec::<usize>::new()));
    let copied_clone = Arc::clone(&copied_bytes);
    let writer: CopyWriterFn = Arc::new(move |_req, payload| {
        copied_clone
            .lock()
            .unwrap()
            .push(payload.image_png.as_ref().map_or(0, Vec::len));
        Ok(())
    });
    let queue = SerialCopyQueue::with_default_capacity(Arc::clone(&store_b), writer);
    let ticket = queue.enqueue(event_img, 1).expect("大图片入队复制失败");
    let copy_outcome = ticket.wait().await.expect("等待复制结果失败");
    assert!(copy_outcome.result.is_ok());
    assert_eq!(*copied_bytes.lock().unwrap(), vec![large_png.len()]);
    queue.shutdown().await;

    // 6. 模拟 B 重启：提取原密钥与加密 SQLite 重新构造 SyncEngine。
    drop(transport);
    let b_arc = Arc::try_unwrap(engine_b)
        .ok()
        .expect("B 引擎此时应仅剩单一引用");
    let (keys_b_reopen, store_b_reopen, clock_reopen) = b_arc.into_parts();
    let engine_b_restarted = SyncEngine::init(
        keys_b_reopen,
        store_b_reopen,
        clock_reopen,
        PlatformKind::Windows,
        "Win-B",
    )
    .expect("B 重启恢复失败");

    // A 重新投递旧事件密文包 -> B 重启后依靠 SQLite 中的 replay_guard 幂等返回原回执且不重复写入。
    let blob = store_a
        .get_event_blob(&event_text)
        .unwrap()
        .expect("A 密文包应存在");
    let replay_envelope = zclip_protocol::delivery::EncryptedEnvelope {
        descriptor: blob.descriptor,
        ciphertext_body: blob.ciphertext_body,
    };
    clock.advance_ms(DEFAULT_REALTIME_WINDOW_MS + 1_000);
    let dup = engine_b_restarted
        .receive_envelope(&replay_envelope, false)
        .expect("合法重传应幂等通过");
    assert!(dup.is_duplicate);
    assert!(!dup.should_auto_write);

    // 7. 清空 B 本机历史后，成员关系与防重放记录在加密 SQLite 中必须完好保留。
    let cleared = engine_b_restarted.clear_history().expect("清空历史失败");
    assert_eq!(cleared, 3);
    assert_eq!(
        engine_b_restarted
            .active_group_state()
            .unwrap()
            .active_members
            .len(),
        2
    );
    let dup_after_clear = engine_b_restarted
        .receive_envelope(&replay_envelope, false)
        .expect("清空历史后防重放表仍应识别重传");
    assert!(dup_after_clear.is_duplicate);
}

#[test]
fn sqlite_backed_revocation_and_rejoin_isolation() {
    let clock = Arc::new(FakeClock::new(1_735_200_000_000));
    let keys_a = DeviceKeyMaterial::generate();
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

    let keys_b = DeviceKeyMaterial::generate();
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

    // 首轮入组 b1。
    let (_, mid_b1) = engine_a
        .invite_member(engine_b.key_material(), "Win-B")
        .unwrap();
    engine_b
        .join_group_with_records(&engine_a.export_group_records().unwrap(), mid_b1)
        .unwrap();

    // B 离线时，A 产生一条待发任务。
    let transport = MemoryTransport::new();
    transport.set_policy(mid_b1, TargetRoutePolicy::Offline);
    let old_event = match engine_a
        .ingest_local_capture(LocalCaptureInput {
            boot_id: "boot-1".to_string(),
            change_count: 1,
            payload: Some(ClipboardPayload::text("仅发给 b1 的旧消息", true)),
            is_startup: false,
            is_hidden_or_unsupported: false,
        })
        .unwrap()
    {
        CaptureOutcome::Captured { event_id, .. } => event_id,
        other => panic!("期望 Captured，实际 {other:?}"),
    };
    let flush_offline = engine_a.flush_outbox(&transport, 10).unwrap();
    assert_eq!(flush_offline.retryable_failed, 1);

    // A 移除 b1：SQLite 批量撤销 b1 的活跃待发任务。
    let (_rem, merge_outcome) = engine_a.remove_member(mid_b1).unwrap();
    assert_eq!(merge_outcome.revoked_outbox_tasks, 1);
    let old_tasks = engine_a.list_outbox_for_event(&old_event).unwrap();
    assert_eq!(old_tasks[0].status, OutboxStatus::Revoked);

    // 重新配对 B 生成新入组标识 b2：b2 不继承 b1 的旧任务，只能收到重新入组后的新事件。
    clock.advance_ms(2_000);
    let (_, mid_b2) = engine_a
        .invite_member(engine_b.key_material(), "Win-B")
        .unwrap();
    assert_ne!(mid_b1, mid_b2);
    engine_b
        .join_group_with_records(&engine_a.export_group_records().unwrap(), mid_b2)
        .unwrap();

    let b_auto_written = Arc::new(Mutex::new(Vec::new()));
    transport.register_endpoint(
        mid_b2,
        make_peer_endpoint(Arc::clone(&engine_b), Arc::clone(&b_auto_written)),
    );

    let new_event = match engine_a
        .ingest_local_capture(LocalCaptureInput {
            boot_id: "boot-1".to_string(),
            change_count: 2,
            payload: Some(ClipboardPayload::text("发给 b2 的新消息", true)),
            is_startup: false,
            is_hidden_or_unsupported: false,
        })
        .unwrap()
    {
        CaptureOutcome::Captured { event_id, .. } => event_id,
        other => panic!("期望 Captured，实际 {other:?}"),
    };

    let flush_new = engine_a.flush_outbox(&transport, 10).unwrap();
    assert_eq!(flush_new.attempted, 1);
    assert_eq!(flush_new.delivered, 1);

    // B 端历史中只应有 b2 期间的新事件，绝不能出现 b1 时期的旧事件。
    assert!(engine_b.get_history_entry(&old_event).unwrap().is_none());
    assert!(engine_b.get_history_entry(&new_event).unwrap().is_some());
}
