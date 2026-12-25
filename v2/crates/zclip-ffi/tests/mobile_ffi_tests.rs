//! `zclip-ffi` 移动端共享内核门面、低内存分享扩展与安全 C ABI 综合集成测试。
//!
//! 所有用例均使用独立临时目录（经 [`TempDirGuard`] 在测试结束时自动清理），
//! 绝不依赖外部网络端口、系统钥匙串或固定本机路径。

use std::ffi::{c_char, CStr, CString};
use std::fs;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use serde_json::Value;
use zclip_core::{
    LocalCaptureInput, MemoryPeerEndpoint, MemoryTransport, PeerDispatchError, SyncEngine,
    SystemClock,
};
use zclip_crypto::identity::DeviceKeyMaterial;
use zclip_crypto::random_bytes;
use zclip_ffi::c_api::{
    zclip_mobile_device_summary_json, zclip_mobile_free, zclip_mobile_get_detail_json,
    zclip_mobile_open, zclip_mobile_query_history_json, zclip_mobile_send_text_json,
    zclip_share_enqueue_text_json, zclip_string_free,
};
use zclip_ffi::{MobileCore, MobilePlatform, ShareExtensionBridge};
use zclip_protocol::delivery::{ClipboardPayload, ContentKind, EncryptedEnvelope};
use zclip_protocol::types::{EventId, PlatformKind};
use zclip_storage::{OutboxStatus, SqliteStore, Store};

/// 独立临时测试目录守卫，离开作用域时自动清理全部临时文件。
struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    /// 创建带随机后缀的唯一临时测试目录。
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "zclip_ffi_{prefix}_{}",
            hex::encode(random_bytes::<8>())
        ));
        fs::create_dir_all(&dir).expect("创建临时测试目录失败");
        Self { path: dir }
    }

    /// 返回临时目录路径引用。
    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// 读取 C ABI 返回的堆分配 JSON 字符串并立刻调用 `zclip_string_free` 释放，解析为 JSON 对象。
unsafe fn take_and_parse_c_json(ptr: *mut c_char) -> Value {
    assert!(!ptr.is_null(), "C ABI JSON 返回指针不应为空");
    let raw = CStr::from_ptr(ptr)
        .to_str()
        .expect("C ABI 返回内容必须是合法 UTF-8")
        .to_owned();
    zclip_string_free(ptr);
    serde_json::from_str(&raw).expect("C ABI 返回内容必须是合法 JSON")
}

/// 验证单机启动、主动发送文本/链接/PNG、加密分页查询、按需解密详情、暂停、清理与退组。
#[test]
fn mobile_core_standalone_send_query_detail_and_lifecycle() {
    let tmp = TempDirGuard::new("standalone");
    let mobile = MobileCore::open(tmp.path(), MobilePlatform::Ios, "iPhone-测试机")
        .expect("打开移动端内核失败");

    // 1. 强校验移动端平台不支持自动覆写系统剪贴板。
    assert_eq!(mobile.platform(), MobilePlatform::Ios);
    assert!(!mobile.platform().into_platform_kind().supports_auto_write());

    let summary = mobile.device_summary().expect("获取设备摘要失败");
    assert!(summary.device_id_masked.contains("..."));
    assert_ne!(
        summary.device_id_masked,
        mobile.engine().device_id().to_hex(),
        "设备摘要必须脱敏"
    );
    assert_eq!(summary.active_member_count, 1);
    assert!(!summary.paused);
    assert_eq!(summary.pending_outbox_count, 0);

    // 2. 单机主动发送文本、链接与 PNG 图片。
    let text_id = mobile
        .send_text("ZClip 移动端加密纯文本测试".to_string())
        .expect("发送文本失败");
    let link_id = mobile
        .send_link("https://zclip.local/mobile-v2".to_string())
        .expect("发送链接失败");
    let sample_png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 42, 99];
    let img_id = mobile
        .send_image_png(sample_png.clone(), 640, 480)
        .expect("发送 PNG 失败");

    // 3. 分页查询（每页 2 条，连续翻两页覆盖 3 条记录且无遗漏）。
    let page1 = mobile
        .query_history(None, None, None, 2)
        .expect("查询第一页历史失败");
    assert_eq!(page1.items.len(), 2);
    assert!(page1.next_cursor.is_some());

    let page2 = mobile
        .query_history(None, None, page1.next_cursor, 2)
        .expect("查询第二页历史失败");
    assert_eq!(page2.items.len(), 1);
    assert!(page2.next_cursor.is_none());

    // 按类型和关键字下推检索。
    let link_hits = mobile
        .query_history(
            Some(ContentKind::Link),
            Some("mobile-v2".to_string()),
            None,
            10,
        )
        .expect("按链接关键字搜索失败");
    assert_eq!(link_hits.items.len(), 1);
    assert_eq!(link_hits.items[0].event_id, link_id);

    // 4. 按需解密详情并验证原文与 Base64 PNG 字节 100% 还原。
    let text_detail = mobile
        .get_history_detail(text_id)
        .expect("读取文本详情失败")
        .expect("应存在文本记录");
    assert_eq!(text_detail.kind, ContentKind::Text);
    assert_eq!(
        text_detail.text.as_deref(),
        Some("ZClip 移动端加密纯文本测试")
    );
    assert!(text_detail.image_png_base64.is_none());

    let img_detail = mobile
        .get_history_detail(img_id)
        .expect("读取图片详情失败")
        .expect("应存在图片记录");
    assert_eq!(img_detail.kind, ContentKind::ImagePng);
    assert_eq!(img_detail.image_width, Some(640));
    assert_eq!(img_detail.image_height, Some(480));
    let decoded_png = BASE64_STANDARD
        .decode(img_detail.image_png_base64.expect("图片详情应含 Base64"))
        .expect("Base64 解码失败");
    assert_eq!(decoded_png, sample_png);

    // 5. 暂停同步后禁止发送，恢复后重新允许发送。
    assert!(mobile.set_paused(true).expect("开启暂停失败"));
    assert!(mobile.send_text("暂停态禁止发送".to_string()).is_err());
    assert!(!mobile.set_paused(false).expect("关闭暂停失败"));

    // 6. 单条删除、清空历史与主动退组（保留退组前残留历史并切到新创世组）。
    assert!(mobile.delete_history(link_id).expect("删除单条历史失败"));
    assert!(mobile
        .get_history_detail(link_id)
        .expect("查询已删记录失败")
        .is_none());

    let cleared = mobile.clear_history().expect("清空历史失败");
    assert_eq!(cleared, 2);

    let keep_id = mobile
        .send_text("退组后依然保留的本地记录".to_string())
        .expect("退组前写入失败");
    let old_group = summary.current_group_id_hex;
    let exit_outcome = mobile.exit_group().expect("退组失败");
    assert!(exit_outcome.self_reset_to_standalone);
    assert_ne!(exit_outcome.current_group_id.to_hex(), old_group);
    assert!(mobile
        .get_history_detail(keep_id)
        .expect("退组后查询历史失败")
        .is_some());
}

/// 验证手机端接收桌面端实时加密信封后，强制 `should_auto_write == false`（绝不自动覆写手机剪贴板）。
#[test]
fn mobile_core_inbound_realtime_envelope_never_auto_writes_clipboard() {
    let mobile_dir = TempDirGuard::new("inbound_mobile");
    let mobile = MobileCore::open(mobile_dir.path(), MobilePlatform::Android, "Android-Phone")
        .expect("初始化移动端失败");

    // 构造一台桌面端设备，并将移动端邀请加入同一平等同步组。
    let desktop_keys = DeviceKeyMaterial::generate();
    let desktop_store = Arc::new(
        SqliteStore::open_in_memory(desktop_keys.storage_master_key()).expect("桌面加密库失败"),
    );
    let desktop_engine = SyncEngine::init(
        desktop_keys,
        Arc::clone(&desktop_store),
        Arc::new(SystemClock::new()),
        PlatformKind::Macos,
        "MacBook-Pro",
    )
    .expect("初始化桌面引擎失败");

    let (_add_rec, mobile_mid) = desktop_engine
        .invite_member(mobile.engine().key_material(), "Android-Phone")
        .expect("桌面邀请移动端失败");
    let group_records = desktop_engine
        .export_group_records()
        .expect("导出成员记录失败");
    mobile
        .engine()
        .join_group_with_records(&group_records, mobile_mid)
        .expect("移动端入组失败");

    // 桌面端采集一条具备实时自动写入资格的新文本，并取出共享端到端加密信封。
    let capture = desktop_engine
        .ingest_local_capture(LocalCaptureInput {
            boot_id: "mac-boot-realtime".to_string(),
            change_count: 1,
            payload: Some(ClipboardPayload::text(
                "桌面端实时同步到手机的敏感文本",
                true,
            )),
            is_startup: false,
            is_hidden_or_unsupported: false,
        })
        .expect("桌面端采集失败");
    let event_id = match capture {
        zclip_core::CaptureOutcome::Captured { event_id, .. } => event_id,
        other => panic!("期望 Captured，实际 {other:?}"),
    };
    let blob = desktop_store
        .get_event_blob(&event_id)
        .expect("读取加密包失败")
        .expect("应存在端到端加密载荷包");
    let envelope = EncryptedEnvelope {
        descriptor: blob.descriptor,
        ciphertext_body: blob.ciphertext_body,
    };

    // 移动端接收实时入站加密信封：必须安全落盘并签发 Saved 回执，但绝不触发自动写入剪贴板！
    let decision = mobile
        .receive_inbound_envelope(&envelope, false)
        .expect("移动端接收入站信封失败");
    assert_eq!(decision.event_id, event_id);
    assert!(!decision.is_duplicate);
    assert!(
        !decision.should_auto_write,
        "移动端首版严禁自动覆写系统剪贴板"
    );
    assert!(decision.auto_write_payload.is_none());
    assert!(decision.written_receipt.is_none());

    // 验证移动端可通过按需解密查看该记录（供用户手动点击复制）。
    let detail = mobile
        .get_history_detail(event_id)
        .expect("读取入站详情失败")
        .expect("移动端应已保存该入站记录");
    assert_eq!(
        detail.text.as_deref(),
        Some("桌面端实时同步到手机的敏感文本")
    );
    assert!(!detail.is_local);

    // 验证相同信封合法重传时幂等返回原回执，仍不触发自动写入。
    let dup_decision = mobile
        .receive_inbound_envelope(&envelope, false)
        .expect("合法重传应幂等成功");
    assert!(dup_decision.is_duplicate);
    assert!(!dup_decision.should_auto_write);
    assert_eq!(dup_decision.receipt, decision.receipt);
}

/// 验证 `ShareExtensionBridge` 与主应用共享容器协同：
/// 分享扩展在独立短生命周期调用中加密入队文本与图片后立刻释放，
/// 主应用随后打开同一共享目录验证历史与 `outbox` 完整无损并能接续完成端到端投递。
#[test]
fn share_extension_and_main_app_shared_container_collaboration() {
    let shared_container = TempDirGuard::new("app_group_shared");

    // 1. 准备一台桌面端对端设备。
    let desktop_keys = DeviceKeyMaterial::generate();
    let desktop_store = Arc::new(
        SqliteStore::open_in_memory(desktop_keys.storage_master_key()).expect("桌面加密库失败"),
    );
    let desktop_engine = Arc::new(
        SyncEngine::init(
            desktop_keys,
            Arc::clone(&desktop_store),
            Arc::new(SystemClock::new()),
            PlatformKind::Macos,
            "Mac-Office",
        )
        .expect("初始化桌面引擎失败"),
    );

    // 2. iOS 主应用首次打开共享容器并与桌面端完成平等配对，随后模拟主应用退出释放全部句柄。
    let desktop_mid = {
        let main_app = MobileCore::open(
            shared_container.path(),
            MobilePlatform::Ios,
            "iPhone-主应用",
        )
        .expect("主应用首次打开失败");
        let (_add_desktop, d_mid) = main_app
            .engine()
            .invite_member(desktop_engine.key_material(), "Mac-Office")
            .expect("邀请桌面端失败");
        let records = main_app
            .engine()
            .export_group_records()
            .expect("导出成员记录失败");
        desktop_engine
            .join_group_with_records(&records, d_mid)
            .expect("桌面端入组失败");
        assert_eq!(main_app.pending_outbox_count().expect("统计待发失败"), 0);
        d_mid
    };

    // 3. 模拟 iOS Share Extension 独立极低内存短生命周期调用：分别加密入队文本、链接与 PNG 图片。
    let text_receipt = ShareExtensionBridge::enqueue_shared_text(
        shared_container.path(),
        MobilePlatform::Ios,
        "iPhone-ShareExt",
        "来自 iOS Share Extension 的加密分享文本".to_string(),
    )
    .expect("分享扩展入队文本失败");
    assert_eq!(text_receipt.queued_targets, 1);

    let link_receipt = ShareExtensionBridge::enqueue_shared_link(
        shared_container.path(),
        MobilePlatform::Ios,
        "iPhone-ShareExt",
        "https://zclip.example/shared-from-ios".to_string(),
    )
    .expect("分享扩展入队链接失败");
    assert_eq!(link_receipt.queued_targets, 1);

    let shared_png = vec![0x89u8; 40 * 1024];
    let img_receipt = ShareExtensionBridge::enqueue_shared_image_png(
        shared_container.path(),
        MobilePlatform::Ios,
        "iPhone-ShareExt",
        shared_png.clone(),
        1280,
        720,
    )
    .expect("分享扩展入队图片失败");
    assert_eq!(img_receipt.queued_targets, 1);

    // 4. 主应用重新唤醒并打开同一共享容器，检查历史与 outbox 完整无损。
    let resumed_app = MobileCore::open(
        shared_container.path(),
        MobilePlatform::Ios,
        "iPhone-主应用",
    )
    .expect("主应用重启打开共享容器失败");
    assert_eq!(
        resumed_app
            .pending_outbox_count()
            .expect("统计待发任务失败"),
        3,
        "主应用应立即发现分享扩展遗留的 3 个待发任务"
    );

    let history = resumed_app
        .query_history(None, None, None, 10)
        .expect("主应用查询历史失败");
    assert_eq!(history.items.len(), 3);

    let img_event_id = EventId::from_hex(&img_receipt.event_id_hex).expect("事件 ID 应合法");
    let img_detail = resumed_app
        .get_history_detail(img_event_id)
        .expect("主应用读取共享图片详情失败")
        .expect("应存在分享扩展写入的图片记录");
    let restored_png = BASE64_STANDARD
        .decode(img_detail.image_png_base64.expect("图片详情应含 Base64"))
        .expect("还原 PNG Base64 失败");
    assert_eq!(restored_png, shared_png);

    // 5. 接续投递：主应用通过传输层把分享扩展加密入队的 3 条事件送达桌面端，验证全链路 E2EE 闭环。
    let transport = MemoryTransport::new();
    let desktop_received = Arc::new(Mutex::new(Vec::<EventId>::new()));
    let desktop_received_clone = Arc::clone(&desktop_received);
    let desktop_for_cb = Arc::clone(&desktop_engine);
    transport.register_endpoint(
        desktop_mid,
        MemoryPeerEndpoint {
            on_envelope: Arc::new(move |env, is_backfill| {
                let decision = desktop_for_cb
                    .receive_envelope(env, is_backfill)
                    .map_err(|e| PeerDispatchError::SecurityBlocked(e.to_string()))?;
                desktop_received_clone
                    .lock()
                    .unwrap()
                    .push(decision.event_id);
                Ok(decision.receipt)
            }),
            on_membership: None,
            on_cancel: None,
        },
    );

    let flush_report = resumed_app
        .engine()
        .flush_outbox(&transport, 10)
        .expect("主应用接续投递分享队列失败");
    assert_eq!(flush_report.attempted, 3);
    assert_eq!(flush_report.delivered, 3);
    assert_eq!(flush_report.invalid_receipts, 0);
    assert_eq!(desktop_received.lock().unwrap().len(), 3);
    assert_eq!(
        resumed_app.pending_outbox_count().expect("投递后统计失败"),
        0
    );

    // 确认分享扩展写入的事件在出站表中全部推进为 Delivered，且桌面端已完整解密落盘。
    for hex_id in [
        &text_receipt.event_id_hex,
        &link_receipt.event_id_hex,
        &img_receipt.event_id_hex,
    ] {
        let eid = EventId::from_hex(hex_id).expect("合法十六进制事件 ID");
        let tasks = resumed_app
            .engine()
            .list_outbox_for_event(&eid)
            .expect("查询出站任务失败");
        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].status, OutboxStatus::Delivered);
        assert!(desktop_engine
            .get_history_entry(&eid)
            .expect("桌面端读取记录失败")
            .is_some());
    }
}

/// 验证 `c_api` 真实 `extern "C"` 空指针安全防护及 `open -> send_text -> query_history -> get_detail -> share_enqueue -> free` 全链路往返。
#[test]
fn c_api_null_pointer_guard_and_full_roundtrip() {
    let tmp = TempDirGuard::new("c_api_roundtrip");
    let dir_c = CString::new(tmp.path().to_str().expect("路径应为合法 UTF-8")).unwrap();
    let name_c = CString::new("Android-C-ABI").unwrap();
    let bad_event_c = CString::new("not-a-valid-hex").unwrap();

    unsafe {
        // 1. 空指针与非法参数安全拒绝（不得崩溃或触发 UB）。
        assert!(zclip_mobile_open(ptr::null(), 1, name_c.as_ptr()).is_null());
        assert!(zclip_mobile_open(dir_c.as_ptr(), 99, name_c.as_ptr()).is_null());
        assert!(zclip_mobile_open(dir_c.as_ptr(), 1, ptr::null()).is_null());
        zclip_mobile_free(ptr::null_mut());
        zclip_string_free(ptr::null_mut());

        let err_summary = take_and_parse_c_json(zclip_mobile_device_summary_json(ptr::null_mut()));
        assert_eq!(err_summary["ok"], Value::Bool(false));
        assert!(err_summary["error"].as_str().is_some_and(|s| !s.is_empty()));

        let err_send =
            take_and_parse_c_json(zclip_mobile_send_text_json(ptr::null_mut(), ptr::null()));
        assert_eq!(err_send["ok"], Value::Bool(false));

        let err_query = take_and_parse_c_json(zclip_mobile_query_history_json(
            ptr::null_mut(),
            ptr::null(),
        ));
        assert_eq!(err_query["ok"], Value::Bool(false));

        let err_detail = take_and_parse_c_json(zclip_mobile_get_detail_json(
            ptr::null_mut(),
            bad_event_c.as_ptr(),
        ));
        assert_eq!(err_detail["ok"], Value::Bool(false));

        let err_share = take_and_parse_c_json(zclip_share_enqueue_text_json(
            ptr::null(),
            2,
            name_c.as_ptr(),
            ptr::null(),
        ));
        assert_eq!(err_share["ok"], Value::Bool(false));

        // 2. 真实全链路往返：open -> summary -> send_text -> query_history -> get_detail -> share_enqueue -> free。
        let handle = zclip_mobile_open(dir_c.as_ptr(), 1, name_c.as_ptr());
        assert!(!handle.is_null(), "正常参数打开句柄不应返回空指针");

        let summary_json = take_and_parse_c_json(zclip_mobile_device_summary_json(handle));
        assert_eq!(summary_json["ok"], Value::Bool(true));
        assert_eq!(summary_json["data"]["platform"], "android");
        assert_eq!(summary_json["data"]["active_member_count"], 1);

        let text_c = CString::new("通过 C ABI 发送的端到端加密文本").unwrap();
        let send_json = take_and_parse_c_json(zclip_mobile_send_text_json(handle, text_c.as_ptr()));
        assert_eq!(send_json["ok"], Value::Bool(true));
        let sent_event_id = send_json["data"]["event_id_hex"]
            .as_str()
            .expect("应返回 event_id_hex")
            .to_owned();
        assert_eq!(sent_event_id.len(), 32);

        // 查询默认分页（传 null 查询条件）。
        let page_default =
            take_and_parse_c_json(zclip_mobile_query_history_json(handle, ptr::null()));
        assert_eq!(page_default["ok"], Value::Bool(true));
        assert_eq!(page_default["data"]["items"].as_array().unwrap().len(), 1);
        assert_eq!(
            page_default["data"]["items"][0]["event_id_hex"],
            sent_event_id
        );

        // 带 JSON 条件过滤查询。
        let query_c = CString::new(r#"{"kind":"text","keyword":"C ABI","limit":10}"#).unwrap();
        let page_filtered =
            take_and_parse_c_json(zclip_mobile_query_history_json(handle, query_c.as_ptr()));
        assert_eq!(page_filtered["ok"], Value::Bool(true));
        assert_eq!(page_filtered["data"]["items"].as_array().unwrap().len(), 1);

        // 按需获取完整详情。
        let event_id_c = CString::new(sent_event_id.clone()).unwrap();
        let detail_json =
            take_and_parse_c_json(zclip_mobile_get_detail_json(handle, event_id_c.as_ptr()));
        assert_eq!(detail_json["ok"], Value::Bool(true));
        assert_eq!(
            detail_json["data"]["text"],
            "通过 C ABI 发送的端到端加密文本"
        );

        // 非法 event_id_hex 应返回结构化错误 JSON。
        let bad_detail_json =
            take_and_parse_c_json(zclip_mobile_get_detail_json(handle, bad_event_c.as_ptr()));
        assert_eq!(bad_detail_json["ok"], Value::Bool(false));

        // 通过 C ABI 分享扩展入口向同一共享目录加密入队第二条文本。
        let share_name_c = CString::new("Android-Share").unwrap();
        let share_text_c = CString::new("通过 C ABI Share 入口写入的加密文本").unwrap();
        let share_json = take_and_parse_c_json(zclip_share_enqueue_text_json(
            dir_c.as_ptr(),
            1,
            share_name_c.as_ptr(),
            share_text_c.as_ptr(),
        ));
        assert_eq!(share_json["ok"], Value::Bool(true));
        let share_event_id = share_json["data"]["event_id_hex"]
            .as_str()
            .expect("分享入队应返回 event_id_hex")
            .to_owned();
        assert_eq!(share_json["data"]["queued_targets"], 0);

        // 主应用句柄立刻能查到共享目录中新增的 2 条历史记录并解密出分享扩展写入的文本。
        let page_after_share =
            take_and_parse_c_json(zclip_mobile_query_history_json(handle, ptr::null()));
        assert_eq!(page_after_share["ok"], Value::Bool(true));
        assert_eq!(
            page_after_share["data"]["items"].as_array().unwrap().len(),
            2
        );

        let share_event_c = CString::new(share_event_id).unwrap();
        let share_detail =
            take_and_parse_c_json(zclip_mobile_get_detail_json(handle, share_event_c.as_ptr()));
        assert_eq!(share_detail["ok"], Value::Bool(true));
        assert_eq!(
            share_detail["data"]["text"],
            "通过 C ABI Share 入口写入的加密文本"
        );

        // 验证 C ABI 游标分页翻页（limit = 1 翻两页）与非法 JSON 输入脱敏不回显敏感正文。
        let page1_q = CString::new(r#"{"limit":1}"#).unwrap();
        let c_page1 =
            take_and_parse_c_json(zclip_mobile_query_history_json(handle, page1_q.as_ptr()));
        assert_eq!(c_page1["ok"], Value::Bool(true));
        assert_eq!(c_page1["data"]["items"].as_array().unwrap().len(), 1);
        let next_cursor = &c_page1["data"]["next_cursor"];
        assert!(!next_cursor.is_null(), "第 1 页应返回下一页游标");

        let page2_req = serde_json::json!({
            "limit": 1,
            "cursor": next_cursor,
        });
        let page2_q = CString::new(page2_req.to_string()).unwrap();
        let c_page2 =
            take_and_parse_c_json(zclip_mobile_query_history_json(handle, page2_q.as_ptr()));
        assert_eq!(c_page2["ok"], Value::Bool(true));
        assert_eq!(c_page2["data"]["items"].as_array().unwrap().len(), 1);
        assert!(c_page2["data"]["next_cursor"].is_null());
        assert_ne!(
            c_page1["data"]["items"][0]["event_id_hex"],
            c_page2["data"]["items"][0]["event_id_hex"]
        );

        let secret_bad_json = CString::new("{SENSITIVE_SECRET_TOKEN_XYZ").unwrap();
        let bad_query_resp = take_and_parse_c_json(zclip_mobile_query_history_json(
            handle,
            secret_bad_json.as_ptr(),
        ));
        assert_eq!(bad_query_resp["ok"], Value::Bool(false));
        let err_msg = bad_query_resp["error"].as_str().unwrap_or_default();
        assert!(
            !err_msg.contains("SENSITIVE_SECRET_TOKEN_XYZ"),
            "错误信封严禁回显非法输入明文"
        );

        zclip_mobile_free(handle);
    }
}

/// 验证参数校验、暂停态共享扩展拒收以及磁盘加密库不留明文片段。
#[test]
fn mobile_validation_paused_share_rejection_and_zero_plaintext_on_disk() {
    let tmp = TempDirGuard::new("validation_and_cipher");
    let mobile = MobileCore::open(tmp.path(), MobilePlatform::Android, "Android-Guard")
        .expect("初始化移动端内核失败");

    // 1. 非法入参应被明确拒绝。
    assert!(mobile.send_text(String::new()).is_err());
    assert!(mobile.send_link("   ".to_string()).is_err());
    assert!(mobile.send_image_png(Vec::new(), 100, 100).is_err());
    assert!(mobile.send_image_png(vec![1, 2, 3], 0, 100).is_err());
    assert!(MobilePlatform::from_code(0).is_err());

    // 2. 写入一条带独特标记的文本后，检查磁盘 store.sqlite 文件中绝不包含该明文。
    let secret_marker = "ZCLIP_MOBILE_E2EE_SECRET_MARKER_987654321";
    mobile
        .send_text(secret_marker.to_string())
        .expect("发送加密文本失败");
    let db_bytes = fs::read(tmp.path().join("store.sqlite")).expect("读取加密数据库文件失败");
    assert!(
        !db_bytes
            .windows(secret_marker.len())
            .any(|w| w == secret_marker.as_bytes()),
        "加密 SQLite 文件中严禁出现剪贴板明文"
    );

    // 3. 主应用开启暂停后，独立的分享扩展调用也必须遵守暂停态拒绝写入。
    assert!(mobile.set_paused(true).expect("开启暂停失败"));
    let paused_err = ShareExtensionBridge::enqueue_shared_text(
        tmp.path(),
        MobilePlatform::Android,
        "Android-Share",
        "PAUSED_SECRET_SHOULD_NOT_LEAK".to_string(),
    )
    .expect_err("暂停状态下分享扩展应拒绝入队");
    assert!(
        !paused_err
            .to_string()
            .contains("PAUSED_SECRET_SHOULD_NOT_LEAK"),
        "错误信息不得泄露明文"
    );
}
