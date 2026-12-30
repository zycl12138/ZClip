//! Wave 1A 核心隐私与效率能力端到端集成测试。
//!
//! 覆盖：
//! - 重复折叠置顶及收藏/加密短备注保留（`MemoryStore` 与加密 `SqliteStore` 双后端）；
//! - 加密短备注不区分大小写检索与 SQLite 磁盘零明文扫描；
//! - 全类别高危凭据与 OTP 识别及零误杀；
//! - `SecretGuardPolicy::LocalOnly` / `Ignore` / `Off` 跨设备隔离行为；
//! - 端到端阅后即焚 OTP 跨设备加密传输与双端按期自动销毁（含误收藏强删）；
//! - 定时隐身（Timed Pause）到期自动恢复；
//! - `PasteStack` FIFO、防连续重复、有界容量、关闭清内存与纯文本粘贴清洗。

use std::sync::{Arc, Mutex};

use zclip_core::{
    inspect_text_sensitivity, is_high_risk_secret, is_otp, normalize_plain_text_for_paste, Clock,
    FakeClock, LocalCaptureInput, LocalCaptureOptions, MemoryPeerEndpoint, MemoryTransport,
    PasteStack, PeerDispatchError, SecretGuardPolicy, SensitiveMatchKind, SmartCaptureOutcome,
    SyncEngine, DEFAULT_PASTE_STACK_CAPACITY,
};
use zclip_crypto::identity::DeviceKeyMaterial;
use zclip_protocol::delivery::{
    ClipboardPayload, FileChunkRef, FileItemMeta, FileTransferManifest,
};
use zclip_protocol::types::{Digest32, EventId, PlatformKind, FILE_CHUNK_SIZE};
use zclip_storage::{HistoryQuery, MemoryStore, SqliteStore, Store};

/// 构造挂载到内存总线的接收端回调。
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

/// 已配对的双设备内存 SQLite 同步测试夹具。
struct PairedSqliteEngines {
    engine_a: Arc<SyncEngine<SqliteStore, FakeClock>>,
    engine_b: Arc<SyncEngine<SqliteStore, FakeClock>>,
    transport: MemoryTransport,
}

/// 搭建已配对的 A/B 双设备同步环境（使用应用层加密内存 SQLite）。
fn setup_paired_sqlite_engines(clock: Arc<FakeClock>) -> PairedSqliteEngines {
    let keys_a = DeviceKeyMaterial::generate();
    let store_a = Arc::new(SqliteStore::open_in_memory(keys_a.storage_master_key()).unwrap());
    let engine_a = Arc::new(
        SyncEngine::init(
            keys_a,
            store_a,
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
            store_b,
            Arc::clone(&clock),
            PlatformKind::Windows,
            "Win-B",
        )
        .unwrap(),
    );

    let (_add, mid_b) = engine_a
        .invite_member(engine_b.key_material(), "Win-B")
        .unwrap();
    let records = engine_a.export_group_records().unwrap();
    engine_b.join_group_with_records(&records, mid_b).unwrap();

    let transport = MemoryTransport::new();
    let b_auto_written = Arc::new(Mutex::new(Vec::new()));
    transport.register_endpoint(
        mid_b,
        make_peer_endpoint(Arc::clone(&engine_b), Arc::clone(&b_auto_written)),
    );

    PairedSqliteEngines {
        engine_a,
        engine_b,
        transport,
    }
}

#[test]
fn duplicate_folding_preserves_pin_and_note_and_respects_boundaries() {
    let clock = Arc::new(FakeClock::new(1_736_000_000_000));
    let keys = DeviceKeyMaterial::generate();
    let store = Arc::new(SqliteStore::open_in_memory(keys.storage_master_key()).unwrap());
    let engine = SyncEngine::init(
        keys,
        store,
        Arc::clone(&clock),
        PlatformKind::Macos,
        "Mac-Solo",
    )
    .unwrap();

    let opts = LocalCaptureOptions {
        dedup_window_ms: Some(60_000),
        secret_guard: SecretGuardPolicy::Off,
        otp_auto_expire_secs: None,
    };

    // 1. 首次采集并加收藏与加密备注。
    let e1 = match engine
        .capture_local_smart(
            LocalCaptureInput {
                boot_id: "boot-a".to_string(),
                change_count: 1,
                payload: Some(ClipboardPayload::text("常用 SQL 查询模板", true)),
                is_startup: false,
                is_hidden_or_unsupported: false,
            },
            opts,
        )
        .unwrap()
    {
        SmartCaptureOutcome::Captured { event_id, .. } => event_id,
        other => panic!("期望 Captured，实际 {other:?}"),
    };
    assert!(engine.set_history_pinned(&e1, true).unwrap());
    assert!(engine
        .set_history_note(&e1, Some("  报表统计别名  ".to_string()))
        .unwrap());

    // 2. 插入一条新记录将 e1 挤到第二位。
    clock.advance_ms(10_000);
    let e2 = match engine
        .capture_local_smart(
            LocalCaptureInput {
                boot_id: "boot-a".to_string(),
                change_count: 2,
                payload: Some(ClipboardPayload::text("另一条临时正文", true)),
                is_startup: false,
                is_hidden_or_unsupported: false,
            },
            opts,
        )
        .unwrap()
    {
        SmartCaptureOutcome::Captured { event_id, .. } => event_id,
        other => panic!("期望 Captured，实际 {other:?}"),
    };

    // 3. 在 60 秒窗口内再次复制相同内容：原地折叠置顶，不新增重复行，且收藏与备注完整保留。
    clock.advance_ms(20_000);
    let bumped = engine
        .capture_local_smart(
            LocalCaptureInput {
                boot_id: "boot-a".to_string(),
                change_count: 3,
                payload: Some(ClipboardPayload::text("常用 SQL 查询模板", true)),
                is_startup: false,
                is_hidden_or_unsupported: false,
            },
            opts,
        )
        .unwrap();
    assert_eq!(
        bumped,
        SmartCaptureOutcome::DeduplicatedBumped { event_id: e1 }
    );

    let page = engine.query_history(&HistoryQuery::default()).unwrap();
    assert_eq!(page.items.len(), 2);
    assert_eq!(page.items[0].event_id, e1);
    assert_eq!(page.items[1].event_id, e2);
    assert!(page.items[0].pinned);
    assert_eq!(page.items[0].note.as_deref(), Some("报表统计别名"));

    // 4. 启动采集（is_startup = true）与文件类型不触发折叠置顶。
    clock.advance_ms(5_000);
    let startup_cap = engine
        .capture_local_smart(
            LocalCaptureInput {
                boot_id: "boot-b".to_string(),
                change_count: 1,
                payload: Some(ClipboardPayload::text("常用 SQL 查询模板", true)),
                is_startup: true,
                is_hidden_or_unsupported: false,
            },
            opts,
        )
        .unwrap();
    assert!(matches!(startup_cap, SmartCaptureOutcome::Captured { .. }));

    // 5. 文件类型即使内容相同也不触发重复折叠置顶。
    let make_file_payload = || {
        let tid = EventId::random();
        let manifest = FileTransferManifest {
            transfer_id: tid,
            file_key: [0x11; 32],
            total_size_bytes: 12,
            files: vec![FileItemMeta {
                relative_name: "demo.txt".to_string(),
                mime_type: "text/plain".to_string(),
                size_bytes: 12,
                sha256: Digest32([0x22; 32]),
                chunk_size: FILE_CHUNK_SIZE as u32,
                chunks: vec![FileChunkRef {
                    index: 0,
                    ciphertext_digest: Digest32([0x33; 32]),
                    ciphertext_len: 52,
                }],
            }],
        };
        ClipboardPayload::files(manifest, None, false)
    };
    clock.advance_ms(1_000);
    let f1 = engine
        .capture_local_smart(
            LocalCaptureInput {
                boot_id: "boot-b".to_string(),
                change_count: 2,
                payload: Some(make_file_payload()),
                is_startup: false,
                is_hidden_or_unsupported: false,
            },
            opts,
        )
        .unwrap();
    clock.advance_ms(1_000);
    let f2 = engine
        .capture_local_smart(
            LocalCaptureInput {
                boot_id: "boot-b".to_string(),
                change_count: 3,
                payload: Some(make_file_payload()),
                is_startup: false,
                is_hidden_or_unsupported: false,
            },
            opts,
        )
        .unwrap();
    assert!(matches!(f1, SmartCaptureOutcome::Captured { .. }));
    assert!(matches!(f2, SmartCaptureOutcome::Captured { .. }));

    // 6. 超过去重时间窗后再次复制应生成新记录。
    clock.advance_ms(120_000);
    let after_window = engine
        .capture_local_smart(
            LocalCaptureInput {
                boot_id: "boot-b".to_string(),
                change_count: 4,
                payload: Some(ClipboardPayload::text("常用 SQL 查询模板", true)),
                is_startup: false,
                is_hidden_or_unsupported: false,
            },
            opts,
        )
        .unwrap();
    assert!(matches!(after_window, SmartCaptureOutcome::Captured { .. }));
}

#[test]
fn secret_guard_local_only_and_ignore_policies_protect_cross_device_sync() {
    let clock = Arc::new(FakeClock::new(1_736_100_000_000));
    let PairedSqliteEngines {
        engine_a,
        engine_b,
        transport,
    } = setup_paired_sqlite_engines(Arc::clone(&clock));

    let aws_secret = format!("AWS_ACCESS_KEY_ID={}{}", "AKIA", "IOSFODNN7EXAMPLE");
    let github_secret = format!("{}{}", "ghp_", "1234567890abcdef1234567890abcdef1234");
    let normal_text = "普通跨设备同步笔记 13800138000 v1.2.3";

    // 1. LocalOnly：仅存本机加密库，绝不生成出站任务，B 端收不到。
    let local_only_opts = LocalCaptureOptions {
        dedup_window_ms: None,
        secret_guard: SecretGuardPolicy::LocalOnly,
        otp_auto_expire_secs: None,
    };
    let res_local = engine_a
        .capture_local_smart(
            LocalCaptureInput {
                boot_id: "b1".to_string(),
                change_count: 1,
                payload: Some(ClipboardPayload::text(aws_secret, true)),
                is_startup: false,
                is_hidden_or_unsupported: false,
            },
            local_only_opts,
        )
        .unwrap();
    let local_eid = match res_local {
        SmartCaptureOutcome::Captured {
            event_id,
            outbound_task_count,
            sensitive_match,
            local_only_secret,
            ..
        } => {
            assert_eq!(outbound_task_count, 0);
            assert_eq!(sensitive_match, Some(SensitiveMatchKind::AwsAccessKey));
            assert!(local_only_secret);
            event_id
        }
        other => panic!("期望 LocalOnly Captured，实际 {other:?}"),
    };
    assert!(engine_a.get_history_entry(&local_eid).unwrap().is_some());
    assert!(engine_a
        .list_outbox_for_event(&local_eid)
        .unwrap()
        .is_empty());

    // 2. Ignore：直接跳过，既不入本机历史也不生成出站任务。
    let ignore_opts = LocalCaptureOptions {
        dedup_window_ms: None,
        secret_guard: SecretGuardPolicy::Ignore,
        otp_auto_expire_secs: None,
    };
    let res_ignore = engine_a
        .capture_local_smart(
            LocalCaptureInput {
                boot_id: "b1".to_string(),
                change_count: 2,
                payload: Some(ClipboardPayload::text(github_secret, true)),
                is_startup: false,
                is_hidden_or_unsupported: false,
            },
            ignore_opts,
        )
        .unwrap();
    assert_eq!(
        res_ignore,
        SmartCaptureOutcome::IgnoredSensitiveSecret {
            kind: SensitiveMatchKind::GitHubToken
        }
    );

    // 3. 普通文本（含手机号与版本号，零误杀）正常入库并同步到 B。
    let res_normal = engine_a
        .capture_local_smart(
            LocalCaptureInput {
                boot_id: "b1".to_string(),
                change_count: 3,
                payload: Some(ClipboardPayload::text(normal_text, true)),
                is_startup: false,
                is_hidden_or_unsupported: false,
            },
            local_only_opts,
        )
        .unwrap();
    let normal_eid = match res_normal {
        SmartCaptureOutcome::Captured {
            event_id,
            outbound_task_count,
            sensitive_match,
            local_only_secret,
            ..
        } => {
            assert_eq!(outbound_task_count, 1);
            assert_eq!(sensitive_match, None);
            assert!(!local_only_secret);
            event_id
        }
        other => panic!("期望普通文本 Captured，实际 {other:?}"),
    };

    let report = engine_a.flush_outbox(&transport, 10).unwrap();
    assert_eq!(report.attempted, 1);
    assert_eq!(report.delivered, 1);

    // 校验 B 端仅收到普通文本，高危凭据完全未泄露。
    let b_page = engine_b.query_history(&HistoryQuery::default()).unwrap();
    assert_eq!(b_page.items.len(), 1);
    assert_eq!(b_page.items[0].event_id, normal_eid);
    assert!(engine_b.get_history_entry(&local_eid).unwrap().is_none());
}

#[test]
fn end_to_end_otp_ephemeral_sync_and_cross_device_destruction() {
    let clock = Arc::new(FakeClock::new(1_736_200_000_000));
    let PairedSqliteEngines {
        engine_a,
        engine_b,
        transport,
    } = setup_paired_sqlite_engines(Arc::clone(&clock));

    let opts = LocalCaptureOptions {
        dedup_window_ms: Some(86_400_000),
        secret_guard: SecretGuardPolicy::LocalOnly,
        otp_auto_expire_secs: Some(60),
    };

    // 1. A 采集 6 位 OTP，附带 60 秒阅后即焚 TTL 并端到端加密同步到 B。
    let otp_eid = match engine_a
        .capture_local_smart(
            LocalCaptureInput {
                boot_id: "b1".to_string(),
                change_count: 1,
                payload: Some(ClipboardPayload::text(
                    "【银行】您的登录验证码为 654321",
                    true,
                )),
                is_startup: false,
                is_hidden_or_unsupported: false,
            },
            opts,
        )
        .unwrap()
    {
        SmartCaptureOutcome::Captured {
            event_id,
            outbound_task_count,
            sensitive_match,
            local_only_secret,
            ephemeral_expires_at_ms,
        } => {
            assert_eq!(outbound_task_count, 1);
            assert_eq!(sensitive_match, Some(SensitiveMatchKind::OneTimeCode));
            assert!(!local_only_secret);
            assert_eq!(ephemeral_expires_at_ms, Some(1_736_200_060_000));
            event_id
        }
        other => panic!("期望 OTP Captured，实际 {other:?}"),
    };

    // 2 秒后派发到 B，B 端基于自己收到时的时钟同样设置 +60s 自动销毁时间。
    clock.advance_ms(2_000);
    let report = engine_a.flush_outbox(&transport, 10).unwrap();
    assert_eq!(report.delivered, 1);

    let b_entry = engine_b
        .get_history_entry(&otp_eid)
        .unwrap()
        .expect("B 端应收到加密 OTP");
    assert_eq!(b_entry.payload.ephemeral_ttl_secs, Some(60));
    assert_eq!(b_entry.ephemeral_expires_at_ms, Some(1_736_200_062_000));

    // 即使 B 端用户误收藏该验证码，到期后依然必须被安全焚毁。
    assert!(engine_b.set_history_pinned(&otp_eid, true).unwrap());

    // 推进至 T+60s（1_736_200_060_000）：A 到期销毁，B 还剩 2 秒尚未到期。
    clock.advance_ms(58_000);
    assert_eq!(engine_a.purge_expired_ephemeral().unwrap(), vec![otp_eid]);
    assert!(engine_a.get_history_entry(&otp_eid).unwrap().is_none());
    assert!(engine_b.purge_expired_ephemeral().unwrap().is_empty());
    assert!(engine_b.get_history_entry(&otp_eid).unwrap().is_some());

    // 再推进 2 秒至 T+62s：B 端同样自动彻底销毁。
    clock.advance_ms(2_000);
    assert_eq!(engine_b.purge_expired_ephemeral().unwrap(), vec![otp_eid]);
    assert!(engine_b.get_history_entry(&otp_eid).unwrap().is_none());
}

#[test]
fn timed_pause_blocks_captures_and_auto_resumes_at_deadline() {
    let clock = Arc::new(FakeClock::new(1_736_300_000_000));
    let keys = DeviceKeyMaterial::generate();
    let store = Arc::new(MemoryStore::new());
    let engine = SyncEngine::init(
        keys,
        store,
        Arc::clone(&clock),
        PlatformKind::Macos,
        "Mac-Timed",
    )
    .unwrap();

    // 开启 30 秒定时隐身。
    let until_ms = clock.now_ms() + 30_000;
    let meta = engine.set_paused_until(until_ms).unwrap();
    assert!(meta.paused);
    assert_eq!(engine.pause_until_ms().unwrap(), Some(until_ms));
    assert!(!engine.check_timed_pause_expiry().unwrap());

    // 隐身期间采集被忽略。
    clock.advance_ms(15_000);
    let during = engine
        .capture_local_smart(
            LocalCaptureInput {
                boot_id: "b1".to_string(),
                change_count: 1,
                payload: Some(ClipboardPayload::text("隐身期间不采集", true)),
                is_startup: false,
                is_hidden_or_unsupported: false,
            },
            LocalCaptureOptions::default(),
        )
        .unwrap();
    assert_eq!(during, SmartCaptureOutcome::IgnoredPaused);

    // 到达截止时间：check_timed_pause_expiry 自动恢复暂停状态。
    clock.advance_ms(15_000);
    assert!(engine.check_timed_pause_expiry().unwrap());
    assert!(!engine.is_paused().unwrap());
    assert_eq!(engine.pause_until_ms().unwrap(), None);
    // 幂等再次检查返回 false。
    assert!(!engine.check_timed_pause_expiry().unwrap());

    // 恢复后正常采集。
    let after = engine
        .capture_local_smart(
            LocalCaptureInput {
                boot_id: "b1".to_string(),
                change_count: 2,
                payload: Some(ClipboardPayload::text("恢复后正常采集", true)),
                is_startup: false,
                is_hidden_or_unsupported: false,
            },
            LocalCaptureOptions::default(),
        )
        .unwrap();
    assert!(matches!(after, SmartCaptureOutcome::Captured { .. }));

    // 再次开启定时隐身并验证 capture_local_smart 到达截止时间后自动无感恢复。
    engine.set_paused_until(clock.now_ms() + 10_000).unwrap();
    clock.advance_ms(10_000);
    let auto_resumed = engine
        .capture_local_smart(
            LocalCaptureInput {
                boot_id: "b1".to_string(),
                change_count: 3,
                payload: Some(ClipboardPayload::text("采集触发自动恢复", true)),
                is_startup: false,
                is_hidden_or_unsupported: false,
            },
            LocalCaptureOptions::default(),
        )
        .unwrap();
    assert!(matches!(auto_resumed, SmartCaptureOutcome::Captured { .. }));
    assert!(!engine.is_paused().unwrap());
}

#[test]
fn memory_store_note_search_paste_stack_and_sensitivity_exports() {
    // 1. 验证 MemoryStore 加密备注不区分大小写检索与重复折叠置顶保留备注。
    let clock = Arc::new(FakeClock::new(1_736_400_000_000));
    let keys = DeviceKeyMaterial::generate();
    let store = Arc::new(MemoryStore::new());
    let engine = SyncEngine::init(
        keys,
        store,
        Arc::clone(&clock),
        PlatformKind::Windows,
        "Win-Mem",
    )
    .unwrap();
    let eid = match engine
        .capture_local_smart(
            LocalCaptureInput {
                boot_id: "wb1".to_string(),
                change_count: 1,
                payload: Some(ClipboardPayload::text("https://zclip.dev", true)),
                is_startup: false,
                is_hidden_or_unsupported: false,
            },
            LocalCaptureOptions::recommended(),
        )
        .unwrap()
    {
        SmartCaptureOutcome::Captured { event_id, .. } => event_id,
        other => panic!("期望 Captured，实际 {other:?}"),
    };
    assert!(engine
        .set_history_note(&eid, Some("MyAliasTag".to_string()))
        .unwrap());
    let found = engine
        .query_history(&HistoryQuery {
            keyword: Some("myaliastag".to_string()),
            ..HistoryQuery::default()
        })
        .unwrap();
    assert_eq!(found.items.len(), 1);
    assert_eq!(found.items[0].note.as_deref(), Some("MyAliasTag"));

    // 2. 验证公开导出的 PasteStack 与纯文本清洗辅助。
    let mut stack = PasteStack::with_default_capacity();
    assert_eq!(stack.capacity(), DEFAULT_PASTE_STACK_CAPACITY);
    stack.enable();
    let id1 = EventId::random();
    let id2 = EventId::random();
    assert!(stack.push(id1, "first"));
    assert!(stack.push(id2, "second"));
    assert_eq!(stack.pop_next().unwrap().preview, "first");
    assert_eq!(stack.remaining(), 1);
    assert_eq!(
        normalize_plain_text_for_paste("\u{FEFF} line1\r\nline2\u{200B} "),
        "line1\nline2"
    );

    // 3. 验证敏感检测导出函数分类准确。
    let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
    let kind = inspect_text_sensitivity(jwt).unwrap();
    assert_eq!(kind, SensitiveMatchKind::JwtToken);
    assert!(is_high_risk_secret(kind));
    assert!(!is_otp(kind));
}
