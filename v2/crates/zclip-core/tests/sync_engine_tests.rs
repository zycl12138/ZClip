//! `SyncEngine` 纯内存多设备安全与同步全场景单元测试。
//!
//! 全部用例基于 `MemoryStore` + `FakeClock` + `MemoryTransport`，零磁盘、零数据库、零真实端口。

use std::sync::{Arc, Mutex};

use zclip_core::{
    CaptureOutcome, Clock, CoreError, DeliveryRoute, FakeClock, InboundDecision, LocalCaptureInput,
    MemoryPeerEndpoint, MemoryTransport, PeerDispatchError, SyncEngine, TargetRoutePolicy,
    Transport,
};
use zclip_crypto::identity::DeviceKeyMaterial;
use zclip_protocol::delivery::{ClipboardPayload, ReceiptPhase, SignedReceipt};
use zclip_protocol::membership::MembershipRecord;
use zclip_protocol::types::{
    MembershipId, PlatformKind, DEFAULT_REALTIME_WINDOW_MS, MAX_EVENT_TTL_MS,
};
use zclip_storage::{ClipboardCheckpoint, HistoryQuery, MemoryStore, OutboxStatus, Store};

type TestEngine = SyncEngine<MemoryStore, FakeClock>;

/// 构造单个纯内存测试设备节点。
fn new_device(
    clock: Arc<FakeClock>,
    platform: PlatformKind,
    name: &str,
) -> (Arc<TestEngine>, Arc<MemoryStore>) {
    let store = Arc::new(MemoryStore::new());
    let keys = DeviceKeyMaterial::generate();
    let engine = Arc::new(
        SyncEngine::init(keys, Arc::clone(&store), clock, platform, name)
            .expect("设备初始化应成功"),
    );
    (engine, store)
}

/// 将指定同步引擎挂载到纯内存模拟总线，并收集其全部入站决策用于测试断言。
fn attach_device(
    transport: &MemoryTransport,
    engine: &Arc<TestEngine>,
) -> Arc<Mutex<Vec<InboundDecision>>> {
    let decisions = Arc::new(Mutex::new(Vec::new()));
    let mid = engine.self_membership_id().expect("应存在本机入组标识");

    let eng_env = Arc::clone(engine);
    let dec_env = Arc::clone(&decisions);
    let eng_mem = Arc::clone(engine);

    transport.register_endpoint(
        mid,
        MemoryPeerEndpoint {
            on_envelope: Arc::new(move |envelope, is_backfill| {
                match eng_env.receive_envelope(envelope, is_backfill) {
                    Ok(decision) => {
                        let receipt = decision.receipt.clone();
                        dec_env.lock().unwrap().push(decision);
                        Ok(receipt)
                    }
                    Err(CoreError::SecurityBlocked(reason)) => {
                        Err(PeerDispatchError::SecurityBlocked(reason))
                    }
                    Err(err) => Err(PeerDispatchError::Retryable(err.to_string())),
                }
            }),
            on_membership: Some(Arc::new(move |_gid, records| {
                eng_mem.merge_membership_records(records).is_ok()
            })),
            on_cancel: Some(Arc::new(|_cancel| true)),
        },
    );
    decisions
}

/// 构造标准文本本地采集输入。
fn text_capture(
    boot_id: &str,
    change_count: u64,
    text: &str,
    is_startup: bool,
) -> LocalCaptureInput {
    LocalCaptureInput {
        boot_id: boot_id.to_string(),
        change_count,
        payload: Some(ClipboardPayload::text(text, true)),
        is_startup,
        is_hidden_or_unsupported: false,
    }
}

/// 组建 A(macOS) / B(Windows) / C(Android 或自定义平台) 三设备平等同步组。
fn setup_three_device_group(
    clock: &Arc<FakeClock>,
    c_platform: PlatformKind,
) -> (
    Arc<TestEngine>,
    Arc<TestEngine>,
    Arc<TestEngine>,
    MembershipId,
    MembershipId,
    MembershipId,
) {
    let (a, _) = new_device(Arc::clone(clock), PlatformKind::Macos, "Mac-A");
    let (b, _) = new_device(Arc::clone(clock), PlatformKind::Windows, "Win-B");
    let (c, _) = new_device(Arc::clone(clock), c_platform, "Device-C");

    // A 邀请 B 加入。
    let (_add_b, mid_b) = a
        .invite_member(b.key_material(), "Win-B")
        .expect("A 邀请 B 应成功");
    let records_ab = a.export_group_records().unwrap();
    b.join_group_with_records(&records_ab, mid_b)
        .expect("B 加入组应成功");

    // B 以平等成员身份邀请 C 加入（无唯一管理员设备）。
    let (add_c1, mid_c1) = b
        .invite_member(c.key_material(), "Device-C")
        .expect("B 邀请 C 应成功");
    let records_abc = b.export_group_records().unwrap();
    c.join_group_with_records(&records_abc, mid_c1)
        .expect("C 加入组应成功");
    a.merge_membership_records(&[add_c1])
        .expect("A 合并 C 入组记录应成功");

    let mid_a = a.self_membership_id().unwrap();
    (a, b, c, mid_a, mid_b, mid_c1)
}

#[test]
fn first_launch_standalone_and_restart_restores_state() {
    let clock = Arc::new(FakeClock::new(1_000_000));
    let store = Arc::new(MemoryStore::new());
    let keys = DeviceKeyMaterial::generate();

    // 首次启动无需建组或配置服务器，单机立即可采集与查询历史。
    let engine = SyncEngine::init(
        keys,
        Arc::clone(&store),
        Arc::clone(&clock),
        PlatformKind::Macos,
        "Solo-Mac",
    )
    .expect("首次启动初始化应成功");

    let original_gid = engine.current_group_id().unwrap();
    let original_mid = engine.self_membership_id().unwrap();
    assert_eq!(engine.active_group_state().unwrap().active_members.len(), 1);

    let outcome = engine
        .ingest_local_capture(text_capture("boot-1", 1, "单机首条剪贴板", false))
        .unwrap();
    let CaptureOutcome::Captured {
        event_id,
        outbound_task_count,
    } = outcome
    else {
        panic!("应成功采集单机事件");
    };
    assert_eq!(outbound_task_count, 0);

    // 模拟进程重启：保留同一 store 与设备密钥，重新初始化引擎。
    let (keys, store, clock) = engine.into_parts();
    clock.advance_ms(30_000);
    let restarted = SyncEngine::init(
        keys,
        Arc::clone(&store),
        Arc::clone(&clock),
        PlatformKind::Macos,
        "Solo-Mac",
    )
    .expect("重启恢复引擎应成功");

    assert_eq!(restarted.current_group_id().unwrap(), original_gid);
    assert_eq!(restarted.self_membership_id().unwrap(), original_mid);
    assert_eq!(restarted.current_meta().unwrap().next_source_seq, 2);

    // 历史完整保留且可按需解密读取。
    let entry = restarted
        .get_history_entry(&event_id)
        .unwrap()
        .expect("重启后应保留既有历史");
    assert_eq!(entry.payload.text.as_deref(), Some("单机首条剪贴板"));
}

#[test]
fn dedup_by_checkpoint_not_content_and_suppress_hidden_or_unsupported() {
    let clock = Arc::new(FakeClock::new(2_000_000));
    let store = Arc::new(MemoryStore::new());
    let keys = DeviceKeyMaterial::generate();
    let engine = SyncEngine::init(
        keys,
        Arc::clone(&store),
        Arc::clone(&clock),
        PlatformKind::Macos,
        "Mac-Dedup",
    )
    .unwrap();

    // 1. 首次采集 (boot-1, 10)。
    let first = engine
        .ingest_local_capture(text_capture("boot-1", 10, "重复正文", false))
        .unwrap();
    let CaptureOutcome::Captured {
        event_id: first_id, ..
    } = first
    else {
        panic!("首次采集应成功");
    };

    // 2. 跨重启再次遇到相同的 (boot-1, 10) -> 跳过，不重复入库。
    let (keys, store, clock) = engine.into_parts();
    let engine = SyncEngine::init(keys, store, clock, PlatformKind::Macos, "Mac-Dedup").unwrap();
    let dup = engine
        .ingest_local_capture(text_capture("boot-1", 10, "重复正文", false))
        .unwrap();
    assert_eq!(dup, CaptureOutcome::IgnoredDuplicateCheckpoint);

    // 3. 完全相同正文但 change_count 变化 -> 必须作为全新事件接纳（严禁按正文去重）。
    let second = engine
        .ingest_local_capture(text_capture("boot-1", 11, "重复正文", false))
        .unwrap();
    let CaptureOutcome::Captured {
        event_id: second_id,
        ..
    } = second
    else {
        panic!("新操作代次即使正文相同也必须生成新事件");
    };
    assert_ne!(first_id, second_id);

    // 4. 隐藏敏感项与不支持类型 -> 直接抑制，不入历史。
    let hidden = engine
        .ingest_local_capture(LocalCaptureInput {
            boot_id: "boot-1".to_string(),
            change_count: 12,
            payload: Some(ClipboardPayload::text("secret-password", true)),
            is_startup: false,
            is_hidden_or_unsupported: true,
        })
        .unwrap();
    assert_eq!(hidden, CaptureOutcome::SuppressedHiddenOrUnsupported);

    let unsupported = engine
        .ingest_local_capture(LocalCaptureInput {
            boot_id: "boot-1".to_string(),
            change_count: 13,
            payload: None,
            is_startup: false,
            is_hidden_or_unsupported: false,
        })
        .unwrap();
    assert_eq!(unsupported, CaptureOutcome::SuppressedHiddenOrUnsupported);

    let page = engine.query_history(&HistoryQuery::default()).unwrap();
    assert_eq!(page.items.len(), 2);
}

#[test]
fn self_write_suppresses_echo_loop_without_blocking_subsequent_user_copy() {
    let clock = Arc::new(FakeClock::new(3_000_000));
    let (a, b, _c, _mid_a, mid_b, _mid_c) = setup_three_device_group(&clock, PlatformKind::Android);

    let transport = MemoryTransport::new();
    let b_decisions = attach_device(&transport, &b);

    // A 复制一条实时文本并派发给 B（桌面端，5 秒内自动写入）。
    a.ingest_local_capture(text_capture("boot-a", 1, "来自 A 的实时文本", false))
        .unwrap();
    let report = a.flush_outbox(&transport, 16).unwrap();
    assert_eq!(report.delivered, 1);

    {
        let decisions = b_decisions.lock().unwrap();
        assert_eq!(decisions.len(), 1);
        assert!(decisions[0].should_auto_write);
    }

    // B 系统剪贴板监听立即回调上报相同正文 -> 必须抑制回环，不产生历史也不回发。
    let echo = b
        .ingest_local_capture(text_capture("boot-b", 100, "来自 A 的实时文本", false))
        .unwrap();
    assert_eq!(echo, CaptureOutcome::SuppressedSelfWrite);
    assert_eq!(
        b.query_history(&HistoryQuery::default())
            .unwrap()
            .items
            .len(),
        1
    );

    // 紧接着用户在 B 上再次手动复制相同文本（change_count 递增）-> 守卫已一次性消费，应正常接纳。
    let user_copy = b
        .ingest_local_capture(text_capture("boot-b", 101, "来自 A 的实时文本", false))
        .unwrap();
    assert!(matches!(
        user_copy,
        CaptureOutcome::Captured {
            outbound_task_count: 2,
            ..
        }
    ));

    // 同时验证显式 record_self_write 对图片载荷也能正确抑制回环。
    let img_payload =
        ClipboardPayload::image_png(vec![0x89, 0x50, 0x4E, 0x47, 1, 2, 3], 64, 64, true);
    b.record_self_write(&img_payload).unwrap();
    let img_echo = b
        .ingest_local_capture(LocalCaptureInput {
            boot_id: "boot-b".to_string(),
            change_count: 102,
            payload: Some(ClipboardPayload::image_png(
                vec![0x89, 0x50, 0x4E, 0x47, 1, 2, 3],
                64,
                64,
                false,
            )),
            is_startup: false,
            is_hidden_or_unsupported: false,
        })
        .unwrap();
    assert_eq!(img_echo, CaptureOutcome::SuppressedSelfWrite);
    let _ = mid_b;
}

#[test]
fn pause_and_resume_semantics_allow_membership_updates_and_never_backfill_paused_clipboard() {
    let clock = Arc::new(FakeClock::new(4_000_000));
    let (a, b, c, _mid_a, _mid_b, mid_c) = setup_three_device_group(&clock, PlatformKind::Android);
    let transport = MemoryTransport::new();
    attach_device(&transport, &b);
    attach_device(&transport, &c);

    // 暂停前先制造一条待发事件（先不 flush）。
    let CaptureOutcome::Captured {
        event_id: pre_pause_event,
        ..
    } = a
        .ingest_local_capture(text_capture("boot-a", 1, "暂停前待发", false))
        .unwrap()
    else {
        panic!("暂停前采集应成功");
    };

    // 暂停同步。
    a.set_paused(true, None).unwrap();
    assert!(a.is_paused().unwrap());

    // 暂停期间：本机采集直接忽略，出站派发也不发送正文。
    assert_eq!(
        a.ingest_local_capture(text_capture("boot-a", 2, "暂停期间复制", false))
            .unwrap(),
        CaptureOutcome::IgnoredPaused
    );
    assert_eq!(a.flush_outbox(&transport, 16).unwrap().attempted, 0);

    // 暂停期间依然允许合并成员安全记录：B 移除 C 后，A 在暂停态合并仍须立即终止 C 的待发任务。
    let (rem_c, _) = b.remove_member(mid_c).unwrap();
    let merge = a.merge_membership_records(&[rem_c]).unwrap();
    assert_eq!(merge.newly_removed_targets, vec![mid_c]);
    assert_eq!(merge.revoked_outbox_tasks, 1);

    let tasks = a.list_outbox_for_event(&pre_pause_event).unwrap();
    let c_task = tasks
        .iter()
        .find(|t| t.target_membership_id == mid_c)
        .unwrap();
    assert_eq!(c_task.status, OutboxStatus::Revoked);

    // 恢复同步时建立新基线 (boot-a, 5)：暂停期间遗留的 change_count=5 绝不补采。
    a.set_paused(
        false,
        Some(ClipboardCheckpoint {
            boot_id: "boot-a".to_string(),
            change_count: 5,
        }),
    )
    .unwrap();
    assert_eq!(
        a.ingest_local_capture(text_capture("boot-a", 5, "暂停期间最后内容", false))
            .unwrap(),
        CaptureOutcome::IgnoredDuplicateCheckpoint
    );

    // 恢复后新的 change_count=6 正常采集，且目标只有存续成员 B（不再包含已移除的 C）。
    let after_resume = a
        .ingest_local_capture(text_capture("boot-a", 6, "恢复后新内容", false))
        .unwrap();
    assert!(matches!(
        after_resume,
        CaptureOutcome::Captured {
            outbound_task_count: 1,
            ..
        }
    ));
}

#[test]
fn startup_capture_and_offline_backfill_never_auto_write() {
    let clock = Arc::new(FakeClock::new(5_000_000));
    let (a, b, _c, _mid_a, mid_b, _mid_c) = setup_three_device_group(&clock, PlatformKind::Android);
    let transport = MemoryTransport::new();
    let b_decisions = attach_device(&transport, &b);

    // 1. 启动采集（即使输入时标记 realtime_eligible = true，引擎也必须强制置为 false）。
    let CaptureOutcome::Captured {
        event_id: startup_event,
        ..
    } = a
        .ingest_local_capture(text_capture("boot-a", 1, "启动时剪贴板旧内容", true))
        .unwrap()
    else {
        panic!("启动采集应成功");
    };
    a.flush_outbox(&transport, 16).unwrap();

    {
        let decisions = b_decisions.lock().unwrap();
        assert_eq!(decisions.len(), 1);
        assert_eq!(decisions[0].event_id, startup_event);
        assert!(
            !decisions[0].should_auto_write,
            "启动采集绝不能触发自动写入"
        );
    }
    let b_startup_entry = b.get_history_entry(&startup_event).unwrap().unwrap();
    assert!(!b_startup_entry.payload.realtime_eligible);

    // 2. 离线补收：即使在 5 秒窗口内到达桌面端，is_backfill = true 也必须永久禁止自动写入。
    transport.set_policy(mid_b, TargetRoutePolicy::StageOnRelay);
    let CaptureOutcome::Captured {
        event_id: backfill_1,
        ..
    } = a
        .ingest_local_capture(text_capture("boot-a", 2, "离线期间第一条", false))
        .unwrap()
    else {
        panic!("采集应成功");
    };
    clock.advance_ms(500);
    let CaptureOutcome::Captured {
        event_id: backfill_2,
        ..
    } = a
        .ingest_local_capture(text_capture("boot-a", 3, "离线期间第二条", false))
        .unwrap()
    else {
        panic!("采集应成功");
    };
    let staged_report = a.flush_outbox(&transport, 16).unwrap();
    assert_eq!(staged_report.staged_on_server, 2);
    assert_eq!(transport.staged_count(&mid_b), 2);

    // 以逆序（乱序）作为离线补收投递给 B。
    let replay_results = transport.replay_staged_as_backfill(mid_b, true);
    assert_eq!(replay_results.len(), 2);
    assert!(replay_results.iter().all(Result::is_ok));

    let decisions = b_decisions.lock().unwrap();
    assert_eq!(decisions.len(), 3);
    assert!(
        !decisions[1].should_auto_write,
        "离线补收绝不能触发自动写入"
    );
    assert!(
        !decisions[2].should_auto_write,
        "离线补收绝不能触发自动写入"
    );
    assert!(
        b.get_history_entry(&backfill_1)
            .unwrap()
            .unwrap()
            .is_backfill
    );
    assert!(
        b.get_history_entry(&backfill_2)
            .unwrap()
            .unwrap()
            .is_backfill
    );
}

#[test]
fn realtime_auto_write_window_platform_and_newer_local_op_guards() {
    let clock = Arc::new(FakeClock::new(6_000_000));
    let (a, b_desktop, c_mobile, _mid_a, mid_b, mid_c) =
        setup_three_device_group(&clock, PlatformKind::Ios);

    // 1. 恰好在 5 秒窗口边界（delta == 5000ms）：桌面端允许自动写入，移动端永远仅入历史。
    let CaptureOutcome::Captured { event_id: e_5s, .. } = a
        .ingest_local_capture(text_capture("boot-a", 1, "5秒边界内容", false))
        .unwrap()
    else {
        panic!("采集应成功");
    };
    let blob_5s = a.store().get_event_blob(&e_5s).unwrap().unwrap();
    let env_5s = zclip_protocol::delivery::EncryptedEnvelope {
        descriptor: blob_5s.descriptor,
        ciphertext_body: blob_5s.ciphertext_body,
    };

    clock.advance_ms(DEFAULT_REALTIME_WINDOW_MS);
    let b_dec_5s = b_desktop.receive_envelope(&env_5s, false).unwrap();
    assert!(b_dec_5s.should_auto_write, "桌面端 5000ms 内应自动写入");
    assert!(b_dec_5s.written_receipt.is_some());

    let c_dec_5s = c_mobile.receive_envelope(&env_5s, false).unwrap();
    assert!(!c_dec_5s.should_auto_write, "移动端永远禁止自动写入");
    assert!(c_dec_5s.written_receipt.is_none());

    // 2. 超过 5 秒边界（delta == 5001ms）：桌面端仅入历史，不自动写入。
    let CaptureOutcome::Captured {
        event_id: e_5001, ..
    } = a
        .ingest_local_capture(text_capture("boot-a", 2, "超时1毫秒", false))
        .unwrap()
    else {
        panic!("采集应成功");
    };
    let blob_5001 = a.store().get_event_blob(&e_5001).unwrap().unwrap();
    let env_5001 = zclip_protocol::delivery::EncryptedEnvelope {
        descriptor: blob_5001.descriptor,
        ciphertext_body: blob_5001.ciphertext_body,
    };

    clock.advance_ms(DEFAULT_REALTIME_WINDOW_MS + 1);
    let b_dec_late = b_desktop.receive_envelope(&env_5001, false).unwrap();
    assert!(!b_dec_late.should_auto_write, "超过 5 秒只能进入历史");

    // 3. 本机已有更新操作（desc.created_at_ms < meta.last_local_op_ms）：即使在 5 秒内也不覆盖剪贴板。
    let CaptureOutcome::Captured {
        event_id: e_older, ..
    } = a
        .ingest_local_capture(text_capture("boot-a", 3, "远端稍早事件", false))
        .unwrap()
    else {
        panic!("采集应成功");
    };
    let blob_older = a.store().get_event_blob(&e_older).unwrap().unwrap();
    let env_older = zclip_protocol::delivery::EncryptedEnvelope {
        descriptor: blob_older.descriptor,
        ciphertext_body: blob_older.ciphertext_body,
    };

    // 1 秒后 B 本机执行了更新的复制操作。
    clock.advance_ms(1_000);
    b_desktop
        .ingest_local_capture(text_capture("boot-b", 1, "B 本机更新操作", false))
        .unwrap();

    // 紧接着 A 的稍早事件到达 B（距创建仅 1 秒，但早于 B 的 last_local_op_ms）。
    let b_dec_older = b_desktop.receive_envelope(&env_older, false).unwrap();
    assert!(
        !b_dec_older.should_auto_write,
        "本机已有更新操作时绝不能覆盖剪贴板"
    );
    assert!(b_desktop.get_history_entry(&e_older).unwrap().is_some());
    let _ = (mid_b, mid_c);
}

#[test]
fn multi_device_e2ee_sync_receipt_idempotency_staged_and_expiry() {
    let clock = Arc::new(FakeClock::new(7_000_000));
    let (a, b, c, _mid_a, mid_b, mid_c) = setup_three_device_group(&clock, PlatformKind::Android);

    let transport = MemoryTransport::new();
    let b_decisions = attach_device(&transport, &b);
    let _c_decisions = attach_device(&transport, &c);

    // B 模拟网络重复投递 3 次，C 模拟中转服务端暂存。
    transport.set_policy(mid_b, TargetRoutePolicy::Online(DeliveryRoute::LanDirect));
    transport.set_duplicate_delivery_count(mid_b, 3);
    transport.set_policy(mid_c, TargetRoutePolicy::StageOnRelay);

    let CaptureOutcome::Captured {
        event_id,
        outbound_task_count,
    } = a
        .ingest_local_capture(text_capture("boot-a", 1, "多设备端到端同步正文", false))
        .unwrap()
    else {
        panic!("采集应成功");
    };
    assert_eq!(outbound_task_count, 2);

    // 派发出站：B 送达并校验回执，C 仅 StagedOnServer 绝不冒充 Delivered。
    let report = a.flush_outbox(&transport, 16).unwrap();
    assert_eq!(report.delivered, 1);
    assert_eq!(report.staged_on_server, 1);

    let tasks = a.list_outbox_for_event(&event_id).unwrap();
    let b_task = tasks
        .iter()
        .find(|t| t.target_membership_id == mid_b)
        .unwrap();
    let c_task = tasks
        .iter()
        .find(|t| t.target_membership_id == mid_c)
        .unwrap();
    assert_eq!(b_task.status, OutboxStatus::Delivered);
    assert_eq!(c_task.status, OutboxStatus::StagedOnServer);

    // B 被重复投递 3 次，但只新增 1 条历史，且后两次幂等返回完全相同的原回执、不二次自动写入。
    assert_eq!(
        b.query_history(&HistoryQuery::default())
            .unwrap()
            .items
            .len(),
        1
    );
    {
        let decs = b_decisions.lock().unwrap();
        assert_eq!(decs.len(), 3);
        assert!(!decs[0].is_duplicate);
        assert!(decs[0].should_auto_write);
        assert!(decs[1].is_duplicate);
        assert!(!decs[1].should_auto_write);
        assert_eq!(decs[1].receipt, decs[0].receipt);
        assert!(decs[2].is_duplicate);
        assert_eq!(decs[2].receipt, decs[0].receipt);

        // 把 B 的 Written 回执提交给 A，状态进一步单调推进至 WrittenOnTarget。
        let written = decs[0].written_receipt.as_ref().unwrap();
        assert_eq!(
            a.apply_receipt(written).unwrap(),
            OutboxStatus::WrittenOnTarget
        );
        // 再次提交早先的 Saved 回执不会回退 WrittenOnTarget。
        assert_eq!(
            a.apply_receipt(&decs[0].receipt).unwrap(),
            OutboxStatus::WrittenOnTarget
        );
    }

    // C 上线后补收暂存信封，并向 A 回传真实签名回执 -> C 任务推进至 Delivered。
    let staged_receipts = transport.replay_staged_as_backfill(mid_c, false);
    assert_eq!(staged_receipts.len(), 1);
    let c_receipt = staged_receipts[0].as_ref().expect("C 补收应成功");
    assert_eq!(a.apply_receipt(c_receipt).unwrap(), OutboxStatus::Delivered);

    // 手动发送仅发给指定子集 B，不发给 C。
    let manual_event = a
        .send_manual(ClipboardPayload::text("定向发给 B", false), Some(&[mid_b]))
        .unwrap();
    let manual_tasks = a.list_outbox_for_event(&manual_event).unwrap();
    assert_eq!(manual_tasks.len(), 1);
    assert_eq!(manual_tasks[0].target_membership_id, mid_b);

    // 推进时钟超出事件绝对有效期（7 天 + 1ms）-> flush_outbox 必须标记 Expired 而不再发送。
    clock.advance_ms(MAX_EVENT_TTL_MS + 1);
    let exp_report = a.flush_outbox(&transport, 16).unwrap();
    assert_eq!(exp_report.expired, 1);
    let manual_tasks_after = a.list_outbox_for_event(&manual_event).unwrap();
    assert_eq!(manual_tasks_after[0].status, OutboxStatus::Expired);
}

#[test]
fn security_blocking_matrix_rejects_tampering_replay_unauthorized_wrong_group_and_forged_receipts()
{
    let clock = Arc::new(FakeClock::new(8_000_000));
    let (a, b, c, _mid_a, mid_b, mid_c1) = setup_three_device_group(&clock, PlatformKind::Android);

    // A 准备一条合法加密事件。
    let CaptureOutcome::Captured { event_id: e1, .. } = a
        .ingest_local_capture(text_capture("boot-a", 1, "敏感机密内容", false))
        .unwrap()
    else {
        panic!("采集应成功");
    };
    let blob_e1 = a.store().get_event_blob(&e1).unwrap().unwrap();
    let valid_env = zclip_protocol::delivery::EncryptedEnvelope {
        descriptor: blob_e1.descriptor.clone(),
        ciphertext_body: blob_e1.ciphertext_body.clone(),
    };

    // 1. 密文篡改阻断：通过传输层篡改密文，接收端阻断且 A 侧任务标为 BlockedSecurity 停止重试。
    let transport = MemoryTransport::new();
    attach_device(&transport, &b);
    transport.set_envelope_mutator(
        mid_b,
        Some(Arc::new(|_target, mut env| {
            let last = env.ciphertext_body.len() - 1;
            env.ciphertext_body[last] ^= 0xFF;
            env
        })),
    );
    transport.set_policy(mid_c1, TargetRoutePolicy::Offline);
    let report = a.flush_outbox(&transport, 16).unwrap();
    assert_eq!(report.security_blocked, 1);
    assert_eq!(report.retryable_failed, 1);
    let tasks = a.list_outbox_for_event(&e1).unwrap();
    assert_eq!(
        tasks
            .iter()
            .find(|t| t.target_membership_id == mid_b)
            .unwrap()
            .status,
        OutboxStatus::BlockedSecurity
    );

    // 2. AAD / 描述符字段篡改阻断。
    let mut aad_tampered = valid_env.clone();
    aad_tampered.descriptor.source_seq += 99;
    let err = b.receive_envelope(&aad_tampered, false).unwrap_err();
    assert!(matches!(err, CoreError::SecurityBlocked(_)));

    // 3. 合法投递给 B 后，再构造同 event_id 但不同密文摘要的恶意重放 -> 必须阻断。
    let b_ok = b.receive_envelope(&valid_env, false).unwrap();
    assert!(!b_ok.is_duplicate);
    let mut conflicting_replay = valid_env.clone();
    conflicting_replay.ciphertext_body[0] ^= 0x01;
    let err = b.receive_envelope(&conflicting_replay, false).unwrap_err();
    assert!(matches!(err, CoreError::SecurityBlocked(_)));

    // 4. 错组/未授权外部设备阻断。
    let (outsider, _) = new_device(Arc::clone(&clock), PlatformKind::Macos, "Outsider");
    let err = outsider.receive_envelope(&valid_env, false).unwrap_err();
    assert!(matches!(err, CoreError::SecurityBlocked(_)));

    // 5. 伪造签名回执绝不推进 C 的任务状态。
    let mut forged_receipt = SignedReceipt::sign_for_descriptor(
        &blob_e1.descriptor,
        mid_c1,
        c.key_material(),
        ReceiptPhase::Saved,
        clock.now_ms(),
    )
    .unwrap();
    forged_receipt.signature.0[0] ^= 0xAA;
    let err = a.apply_receipt(&forged_receipt).unwrap_err();
    assert!(matches!(err, CoreError::SecurityBlocked(_)));

    // 经 flush_outbox 收到被中间人篡改的回执，同样不推进为 Delivered。
    let transport2 = MemoryTransport::new();
    attach_device(&transport2, &c);
    transport2.set_receipt_mutator(
        mid_c1,
        Some(Arc::new(|_target, mut r| {
            r.signature.0[1] ^= 0x55;
            r
        })),
    );
    let report2 = a.flush_outbox(&transport2, 16).unwrap();
    assert_eq!(report2.invalid_receipts, 1);
    assert_eq!(report2.delivered, 0);
    let c_task = a
        .list_outbox_for_event(&e1)
        .unwrap()
        .into_iter()
        .find(|t| t.target_membership_id == mid_c1)
        .unwrap();
    assert_eq!(c_task.status, OutboxStatus::Pending);

    // 6. 错绑 c1 -> c2 回执验证：C 重新配对拿到 c2 后，用 c1/c2 交叉签发回执必须阻断。
    let (add_c2, mid_c2) = b.invite_member(c.key_material(), "Device-C-v2").unwrap();
    a.merge_membership_records(&[add_c2]).unwrap();
    let cross_bound_receipt = SignedReceipt::sign_for_descriptor(
        &blob_e1.descriptor,
        mid_c2,
        c.key_material(),
        ReceiptPhase::Saved,
        clock.now_ms(),
    )
    .unwrap();
    let err = a.apply_receipt(&cross_bound_receipt).unwrap_err();
    assert!(matches!(err, CoreError::SecurityBlocked(_)));
}

#[test]
fn member_revocation_rejoin_new_membership_id_and_quarantine_approval() {
    let clock = Arc::new(FakeClock::new(9_000_000));
    let (a, b, c, mid_a, mid_b, mid_c1) = setup_three_device_group(&clock, PlatformKind::Android);

    // 1. A 复制旧事件 E1（包含目标 B 与 c1），暂不派发。
    let CaptureOutcome::Captured { event_id: e1, .. } = a
        .ingest_local_capture(text_capture("boot-a", 1, "撤销前旧事件 E1", false))
        .unwrap()
    else {
        panic!("采集 E1 应成功");
    };

    // 2. A 移除 c1 -> c1 的待发任务立刻变 Revoked，而 B 的待发任务保持 Pending。
    let (rem_c1, remove_outcome) = a.remove_member(mid_c1).unwrap();
    assert_eq!(remove_outcome.newly_removed_targets, vec![mid_c1]);
    assert_eq!(remove_outcome.revoked_outbox_tasks, 1);

    // 验证通过 Transport 广播成员变更与发送精确取消指令的闭环。
    let sync_bus = MemoryTransport::new();
    attach_device(&sync_bus, &b);
    let broadcast_ok = sync_bus.broadcast_membership(
        a.current_group_id().unwrap(),
        &[mid_b],
        std::slice::from_ref(&rem_c1),
    );
    assert_eq!(broadcast_ok, 1);
    let cancel_cmd = a
        .cancel_outbox_task(e1, mid_c1, Some(&sync_bus))
        .expect("源端签发精确取消应成功");
    assert_eq!(cancel_cmd.target_membership_id, mid_c1);
    assert_eq!(sync_bus.recorded_cancels(&mid_c1).len(), 1);

    let e1_tasks = a.list_outbox_for_event(&e1).unwrap();
    assert_eq!(
        e1_tasks
            .iter()
            .find(|t| t.target_membership_id == mid_c1)
            .unwrap()
            .status,
        OutboxStatus::Revoked
    );
    assert_eq!(
        e1_tasks
            .iter()
            .find(|t| t.target_membership_id == mid_b)
            .unwrap()
            .status,
        OutboxStatus::Pending
    );

    // 3. B 已通过广播同步删除记录，重新邀请同一设备 C 配对获得全新入组标识 c2。
    let (add_c2, mid_c2) = b
        .invite_member(c.key_material(), "Device-C-Rejoined")
        .unwrap();
    assert_ne!(mid_c1, mid_c2);

    let full_records = b.export_group_records().unwrap();
    c.join_group_with_records(&full_records, mid_c2).unwrap();
    a.merge_membership_records(&[add_c2]).unwrap();

    // 验证：c2 不继承 c1 的旧任务 E1，且 E1 收件人列表绝不事后扩大。
    let e1_tasks_after = a.list_outbox_for_event(&e1).unwrap();
    assert!(e1_tasks_after
        .iter()
        .all(|t| t.target_membership_id != mid_c2));
    let e1_blob = a.store().get_event_blob(&e1).unwrap().unwrap();
    let e1_env = zclip_protocol::delivery::EncryptedEnvelope {
        descriptor: e1_blob.descriptor.clone(),
        ciphertext_body: e1_blob.ciphertext_body.clone(),
    };
    assert!(matches!(
        c.receive_envelope(&e1_env, false),
        Err(CoreError::SecurityBlocked(_))
    ));
    // 即使 c1 迟到发来回执，A 也必须拒绝。
    let late_c1_receipt = SignedReceipt::sign_for_descriptor(
        &e1_blob.descriptor,
        mid_c1,
        c.key_material(),
        ReceiptPhase::Saved,
        clock.now_ms(),
    )
    .unwrap();
    assert!(matches!(
        a.apply_receipt(&late_c1_receipt),
        Err(CoreError::SecurityBlocked(_))
    ));

    // 4. 新事件 E2 正常只发往 B 与 c2 并送达确认。
    let CaptureOutcome::Captured { event_id: e2, .. } = a
        .ingest_local_capture(text_capture("boot-a", 2, "重新入组后的新事件 E2", false))
        .unwrap()
    else {
        panic!("采集 E2 应成功");
    };
    let transport = MemoryTransport::new();
    attach_device(&transport, &b);
    attach_device(&transport, &c);
    let report = a.flush_outbox(&transport, 32).unwrap();
    // E1->B + E2->B + E2->c2 共 3 个活跃任务送达，E1->c1 已 Revoked 不再派发。
    assert_eq!(report.delivered, 3);
    let e2_tasks = a.list_outbox_for_event(&e2).unwrap();
    assert_eq!(e2_tasks.len(), 2);
    assert!(e2_tasks.iter().all(|t| t.status == OutboxStatus::Delivered));

    // 5. 并发移除 + 邀请隔离转正：A 移除 B 的同时 B 邀请 D -> D 先被隔离，A 补充认可后 D 转正。
    let (d, _) = new_device(Arc::clone(&clock), PlatformKind::Linux, "Linux-D");
    let (add_d, mid_d) = b.invite_member(d.key_material(), "Linux-D").unwrap();
    let (_rem_b, _) = a.remove_member(mid_b).unwrap();
    a.merge_membership_records(&[add_d]).unwrap();

    let state_before_appr = a.active_group_state().unwrap();
    assert!(state_before_appr.is_active(&mid_a));
    assert!(!state_before_appr.is_active(&mid_b));
    assert!(!state_before_appr.is_active(&mid_d));
    assert!(state_before_appr.quarantined_adds.contains_key(&mid_d));

    let (_appr, _) = a.approve_quarantined_member(mid_d).unwrap();
    let state_after_appr = a.active_group_state().unwrap();
    assert!(state_after_appr.is_active(&mid_d));
}

#[test]
fn self_exit_and_self_removal_reset_to_standalone_while_preserving_all_local_history() {
    let clock = Arc::new(FakeClock::new(10_000_000));
    let (a, b, c, _mid_a, mid_b, mid_c) = setup_three_device_group(&clock, PlatformKind::Android);

    // --- 场景 A：本机主动退组 ---
    let old_gid_b = b.current_group_id().unwrap();
    let CaptureOutcome::Captured {
        event_id: b_local_1,
        outbound_task_count,
    } = b
        .ingest_local_capture(text_capture("boot-b", 1, "B 退组前本地历史", false))
        .unwrap()
    else {
        panic!("采集应成功");
    };
    assert_eq!(outbound_task_count, 2);

    let (exit_b, exit_outcome) = b.exit_group().unwrap();
    assert!(exit_outcome.self_reset_to_standalone);
    assert_eq!(exit_outcome.revoked_outbox_tasks, 2);
    assert_ne!(exit_outcome.current_group_id, old_gid_b);
    assert_eq!(b.active_group_state().unwrap().active_members.len(), 1);

    // 旧组待发任务全部变为 Revoked，既有本地历史 100% 保留。
    let b_old_tasks = b.list_outbox_for_event(&b_local_1).unwrap();
    assert!(b_old_tasks
        .iter()
        .all(|t| t.status == OutboxStatus::Revoked));
    assert_eq!(
        b.get_history_entry(&b_local_1)
            .unwrap()
            .unwrap()
            .payload
            .text
            .as_deref(),
        Some("B 退组前本地历史")
    );

    // --- 场景 B：本机被其他成员移除 ---
    let old_gid_c = c.current_group_id().unwrap();
    let CaptureOutcome::Captured {
        event_id: c_local_1,
        ..
    } = c
        .ingest_local_capture(text_capture("boot-c", 1, "C 被移除前本地历史", false))
        .unwrap()
    else {
        panic!("采集应成功");
    };

    // A 同步 B 的退出并移除 C，再将移除记录交给 C 合并。
    a.merge_membership_records(&[exit_b]).unwrap();
    let (rem_c, _) = a.remove_member(mid_c).unwrap();
    assert!(matches!(rem_c, MembershipRecord::Remove(_)));

    let c_merge = c.merge_membership_records(&[rem_c]).unwrap();
    assert!(c_merge.self_reset_to_standalone);
    assert_ne!(c_merge.current_group_id, old_gid_c);
    assert_eq!(c.active_group_state().unwrap().active_members.len(), 1);
    assert!(c
        .list_outbox_for_event(&c_local_1)
        .unwrap()
        .iter()
        .all(|t| t.status == OutboxStatus::Revoked));

    // C 的本地历史 100% 完整保留，且可立刻继续单机采集。
    assert_eq!(
        c.get_history_entry(&c_local_1)
            .unwrap()
            .unwrap()
            .payload
            .text
            .as_deref(),
        Some("C 被移除前本地历史")
    );
    let solo_after = c
        .ingest_local_capture(text_capture("boot-c", 2, "回到单机后的新复制", false))
        .unwrap();
    assert!(matches!(
        solo_after,
        CaptureOutcome::Captured {
            outbound_task_count: 0,
            ..
        }
    ));
    let _ = mid_b;
}
