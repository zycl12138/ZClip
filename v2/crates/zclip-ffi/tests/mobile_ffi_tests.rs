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

/// 验证全部新增 C ABI：链接/图片/多块文件加解密还原、`pinned_only` 与文件摘要字段、
/// 收藏/删除/清空/裁剪 GC、暂停、成员查询/审批/移除/退组及分享扩展链接入队。
#[test]
fn c_api_rich_media_files_management_and_members_roundtrip() {
    use zclip_ffi::c_api::{
        zclip_mobile_approve_member_json, zclip_mobile_clear_history_json,
        zclip_mobile_configure_relay_json, zclip_mobile_delete_history_json,
        zclip_mobile_exit_group_json, zclip_mobile_list_members_json,
        zclip_mobile_materialize_file_json, zclip_mobile_prune_history_json,
        zclip_mobile_remove_member_json, zclip_mobile_send_files_json,
        zclip_mobile_send_image_png_json, zclip_mobile_send_link_json,
        zclip_mobile_set_history_pinned_json, zclip_mobile_set_paused_json,
        zclip_share_enqueue_link_json,
    };
    use zclip_protocol::membership::MembershipRecord;

    let tmp = TempDirGuard::new("c_api_full_suite");
    let data_dir = tmp.path().join("mobile_data");
    let src_file = tmp.path().join("mobile_report.bin");
    let out_dir = tmp.path().join("restored_out");
    let file_payload: Vec<u8> = (0..(310 * 1024)).map(|i| ((i * 13) % 256) as u8).collect();
    fs::write(&src_file, &file_payload).unwrap();

    let dir_c = CString::new(data_dir.to_str().unwrap()).unwrap();
    let name_c = CString::new("iPhone-Full-ABI").unwrap();
    let out_c = CString::new(out_dir.to_str().unwrap()).unwrap();

    unsafe {
        // 1. 新增 C ABI 空指针防护核验。
        assert_eq!(
            take_and_parse_c_json(zclip_mobile_send_link_json(ptr::null_mut(), ptr::null()))["ok"],
            Value::Bool(false)
        );
        assert_eq!(
            take_and_parse_c_json(zclip_mobile_send_image_png_json(
                ptr::null_mut(),
                ptr::null(),
                0,
                0,
                0
            ))["ok"],
            Value::Bool(false)
        );
        assert_eq!(
            take_and_parse_c_json(zclip_mobile_send_files_json(ptr::null_mut(), ptr::null()))["ok"],
            Value::Bool(false)
        );
        assert_eq!(
            take_and_parse_c_json(zclip_mobile_list_members_json(ptr::null_mut()))["ok"],
            Value::Bool(false)
        );

        let handle = zclip_mobile_open(dir_c.as_ptr(), 2, name_c.as_ptr());
        assert!(!handle.is_null());

        // 2. 发送链接、PNG 图片与多块文件。
        let link_c = CString::new("https://zclip.example/mobile-abi").unwrap();
        let link_resp = take_and_parse_c_json(zclip_mobile_send_link_json(handle, link_c.as_ptr()));
        assert_eq!(link_resp["ok"], Value::Bool(true));
        let link_id = link_resp["data"]["event_id_hex"]
            .as_str()
            .unwrap()
            .to_owned();

        let png_bytes = vec![0x89u8, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 1, 2, 3, 4];
        let img_resp = take_and_parse_c_json(zclip_mobile_send_image_png_json(
            handle,
            png_bytes.as_ptr(),
            png_bytes.len(),
            32,
            32,
        ));
        assert_eq!(img_resp["ok"], Value::Bool(true));

        let paths_json = serde_json::to_string(&vec![src_file.to_str().unwrap()]).unwrap();
        let paths_c = CString::new(paths_json).unwrap();
        let file_resp =
            take_and_parse_c_json(zclip_mobile_send_files_json(handle, paths_c.as_ptr()));
        assert_eq!(file_resp["ok"], Value::Bool(true));
        assert_eq!(file_resp["data"]["file_count"], 1);
        assert_eq!(file_resp["data"]["chunk_count"], 2);
        let file_id = file_resp["data"]["event_id_hex"]
            .as_str()
            .unwrap()
            .to_owned();

        // 3. 验证 query_history 暴露 pinned / file_count / total_file_bytes / primary_file_name / files_ready_locally。
        let file_q = CString::new(r#"{"kind":"file","limit":10}"#).unwrap();
        let file_page =
            take_and_parse_c_json(zclip_mobile_query_history_json(handle, file_q.as_ptr()));
        assert_eq!(file_page["ok"], Value::Bool(true));
        let f_item = &file_page["data"]["items"][0];
        assert_eq!(f_item["event_id_hex"], file_id);
        assert_eq!(f_item["pinned"], Value::Bool(false));
        assert_eq!(f_item["file_count"], 1);
        assert_eq!(f_item["total_file_bytes"], file_payload.len() as u64);
        assert_eq!(f_item["primary_file_name"], "mobile_report.bin");
        assert_eq!(f_item["files_ready_locally"], Value::Bool(true));

        // 4. 校验 materialize_file 逐字节还原文件。
        let file_id_c = CString::new(file_id.clone()).unwrap();
        let mat_resp = take_and_parse_c_json(zclip_mobile_materialize_file_json(
            handle,
            file_id_c.as_ptr(),
            out_c.as_ptr(),
        ));
        assert_eq!(mat_resp["ok"], Value::Bool(true));
        assert_eq!(mat_resp["data"]["downloaded_chunks"], 0);
        let restored_path = mat_resp["data"]["paths"][0].as_str().unwrap();
        assert_eq!(fs::read(restored_path).unwrap(), file_payload);

        // 5. 验证收藏置顶与 pinned_only 查询。
        let link_id_c = CString::new(link_id.clone()).unwrap();
        let pin_resp = take_and_parse_c_json(zclip_mobile_set_history_pinned_json(
            handle,
            link_id_c.as_ptr(),
            1,
        ));
        assert_eq!(pin_resp["ok"], Value::Bool(true));
        assert_eq!(pin_resp["data"]["updated"], Value::Bool(true));

        let pinned_q = CString::new(r#"{"pinned_only":true,"limit":10}"#).unwrap();
        let pinned_page =
            take_and_parse_c_json(zclip_mobile_query_history_json(handle, pinned_q.as_ptr()));
        assert_eq!(pinned_page["ok"], Value::Bool(true));
        assert_eq!(pinned_page["data"]["items"].as_array().unwrap().len(), 1);
        assert_eq!(pinned_page["data"]["items"][0]["event_id_hex"], link_id);
        assert_eq!(pinned_page["data"]["items"][0]["pinned"], Value::Bool(true));

        // 6. 验证 prune_history 保留收藏项、删除未收藏文件并回收全部孤立分块。
        let prune_resp = take_and_parse_c_json(zclip_mobile_prune_history_json(handle, 0, -1));
        assert_eq!(prune_resp["ok"], Value::Bool(true));
        assert_eq!(prune_resp["data"]["pruned_count"], 2);
        assert_eq!(prune_resp["data"]["reclaimed_chunks"], 2);
        assert_eq!(prune_resp["data"]["file_vault_bytes"], 0);

        // 7. 验证分享扩展链接入队、单条删除、清空（保留收藏 vs 清空全部）与暂停态切换。
        let share_url_c = CString::new("https://zclip.example/safari-share").unwrap();
        let share_link_resp = take_and_parse_c_json(zclip_share_enqueue_link_json(
            dir_c.as_ptr(),
            2,
            name_c.as_ptr(),
            share_url_c.as_ptr(),
        ));
        assert_eq!(share_link_resp["ok"], Value::Bool(true));
        let share_link_id = share_link_resp["data"]["event_id_hex"]
            .as_str()
            .unwrap()
            .to_owned();
        let share_link_id_c = CString::new(share_link_id).unwrap();
        let del_resp = take_and_parse_c_json(zclip_mobile_delete_history_json(
            handle,
            share_link_id_c.as_ptr(),
        ));
        assert_eq!(del_resp["ok"], Value::Bool(true));
        assert_eq!(del_resp["data"]["updated"], Value::Bool(true));

        let clear_keep = take_and_parse_c_json(zclip_mobile_clear_history_json(handle, 1));
        assert_eq!(clear_keep["ok"], Value::Bool(true));
        assert_eq!(clear_keep["data"]["kept_pinned"], Value::Bool(true));
        let clear_all = take_and_parse_c_json(zclip_mobile_clear_history_json(handle, 0));
        assert_eq!(clear_all["ok"], Value::Bool(true));
        assert_eq!(clear_all["data"]["cleared_count"], 1);

        let pause_on = take_and_parse_c_json(zclip_mobile_set_paused_json(handle, 1));
        assert_eq!(pause_on["data"]["paused"], Value::Bool(true));
        let pause_off = take_and_parse_c_json(zclip_mobile_set_paused_json(handle, 0));
        assert_eq!(pause_off["data"]["paused"], Value::Bool(false));

        // 8. 验证中转配置加密持久化（磁盘不含明文密码）与清空配置。
        let relay_url_c = CString::new("https://relay.mobile.invalid:8787").unwrap();
        let relay_pw_c = CString::new("MOBILE_SECRET_RELAY_PW_778899").unwrap();
        let cfg_on = take_and_parse_c_json(zclip_mobile_configure_relay_json(
            handle,
            relay_url_c.as_ptr(),
            relay_pw_c.as_ptr(),
        ));
        assert_eq!(cfg_on["ok"], Value::Bool(true));
        assert_eq!(cfg_on["data"]["relay_configured"], Value::Bool(true));
        let relay_file = fs::read(data_dir.join("mobile_relay.cbor")).unwrap();
        assert!(
            !relay_file
                .windows(b"MOBILE_SECRET_RELAY_PW_778899".len())
                .any(|w| w == b"MOBILE_SECRET_RELAY_PW_778899"),
            "移动端加密中转配置文件严禁包含明文密码"
        );
        let cfg_off = take_and_parse_c_json(zclip_mobile_configure_relay_json(
            handle,
            ptr::null(),
            ptr::null(),
        ));
        assert_eq!(cfg_off["ok"], Value::Bool(true));
        assert_eq!(cfg_off["data"]["relay_configured"], Value::Bool(false));

        // 9. 验证成员列表、移除、并发隔离审批与退组重置。
        let members_resp = take_and_parse_c_json(zclip_mobile_list_members_json(handle));
        assert_eq!(members_resp["ok"], Value::Bool(true));
        assert_eq!(
            members_resp["data"]["active_members"]
                .as_array()
                .unwrap()
                .len(),
            1
        );

        zclip_mobile_free(handle);
    }

    // 构造多设备并发隔离场景并通过 C ABI 验证 remove_member / approve_member / exit_group。
    let core = MobileCore::open(&data_dir, MobilePlatform::Ios, "iPhone-Full-ABI").unwrap();
    let b_keys = DeviceKeyMaterial::generate();
    let c_keys = DeviceKeyMaterial::generate();
    let (_add_b, b_mid) = core.engine().invite_member(&b_keys, "Peer-B").unwrap();
    let group_id = core.engine().current_group_id().unwrap();
    let pre_deps = core.engine().active_group_state().unwrap().next_deps();
    let concurrent_add_c = MembershipRecord::create_add(
        group_id,
        b_mid,
        &b_keys,
        &c_keys,
        "Peer-C",
        pre_deps,
        1_700_000_009_000,
    )
    .unwrap();
    let c_mid = match &concurrent_add_c {
        MembershipRecord::Add(a) => a.membership_id,
        _ => unreachable!(),
    };
    drop(core);

    unsafe {
        let handle = zclip_mobile_open(dir_c.as_ptr(), 2, name_c.as_ptr());
        let b_mid_c = CString::new(b_mid.to_hex()).unwrap();
        let rem_resp =
            take_and_parse_c_json(zclip_mobile_remove_member_json(handle, b_mid_c.as_ptr()));
        assert_eq!(rem_resp["ok"], Value::Bool(true));
        assert_eq!(rem_resp["data"]["active_member_count"], 1);
        zclip_mobile_free(handle);
    }

    // 合入并发 C 的 Add 使其进入隔离态，再经 C ABI 审批通过并退组。
    let core2 = MobileCore::open(&data_dir, MobilePlatform::Ios, "iPhone-Full-ABI").unwrap();
    core2
        .engine()
        .merge_membership_records(std::slice::from_ref(&concurrent_add_c))
        .unwrap();
    drop(core2);

    unsafe {
        let handle = zclip_mobile_open(dir_c.as_ptr(), 2, name_c.as_ptr());
        let c_mid_c = CString::new(c_mid.to_hex()).unwrap();
        let app_resp =
            take_and_parse_c_json(zclip_mobile_approve_member_json(handle, c_mid_c.as_ptr()));
        assert_eq!(app_resp["ok"], Value::Bool(true));
        assert_eq!(app_resp["data"]["active_member_count"], 2);
        assert_eq!(app_resp["data"]["quarantined_member_count"], 0);

        let exit_resp = take_and_parse_c_json(zclip_mobile_exit_group_json(handle));
        assert_eq!(exit_resp["ok"], Value::Bool(true));
        assert_eq!(
            exit_resp["data"]["self_reset_to_standalone"],
            Value::Bool(true)
        );
        zclip_mobile_free(handle);
    }
}

/// 面向同步 C ABI 集成测试的独立后台零信任模拟中转服务（完整实现 X25519 + 双向 Ed25519 + PoP MAC + allowlist / PairingGrant）。
struct ThreadedZeroTrustMockRelay {
    url: String,
    server_pubkey: [u8; 32],
    backfill_with_proof_count: Arc<std::sync::atomic::AtomicUsize>,
    stop_tx: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl ThreadedZeroTrustMockRelay {
    /// 启动后台零信任模拟中转；`password = None` 时运行于纯 `allowlist` 零密码模式。
    fn start(password: Option<&str>, enroll_tokens: &[&str]) -> Self {
        use std::collections::{HashMap, HashSet};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use zclip_crypto::auth::{
            compute_extra_headers_digest, derive_relay_auth_keys, hash_relay_credential,
            verify_credential_proof, verify_pairing_grant_proof, verify_request_pop_mac,
            EphemeralX25519Key, ServerIdentityKey,
        };
        use zclip_crypto::sha256;
        use zclip_crypto::signing::{sign_canonical, verify_canonical};
        use zclip_protocol::delivery::DeliveryDescriptor;
        use zclip_protocol::relay::{
            AuthBeginRequest, AuthBeginResponse, AuthChallengeTranscript, AuthCredentialKind,
            AuthFinishRequest, AuthFinishResponse, BackfillEventItem, BackfillQueryRequest,
            BackfillQueryResponse, PairingCreateRequest, PairingCreateResponse,
            PairingExchangeRequest, PairingExchangeResponse, PairingRelayItem, ReceiptAckResponse,
            RelayErrorEnvelope, ServerAuthChallengeTranscript, ServerCapabilities,
            StageEventRequest, StageEventResponse, StageFileRequest, StageFileResponse,
            StageFileUploadTicket, PATH_AUTH_BEGIN, PATH_AUTH_FINISH, PATH_BACKFILL_LIST,
            PATH_BLOBS_PREFIX, PATH_EVENTS_STAGE, PATH_FILES_STAGE, PATH_PAIRING_CREATE,
            PATH_PAIRING_EXCHANGE, PATH_RECEIPTS,
        };
        use zclip_protocol::types::{
            DeviceId, Digest32, MembershipId, Signature64, PROTOCOL_VERSION,
        };

        struct PendingChallenge {
            device_id: DeviceId,
            signing_pub: [u8; 32],
            transcript: AuthChallengeTranscript,
            auth_proof_key: [u8; 32],
            session_mac_key: [u8; 32],
        }

        struct MockState {
            server_identity: ServerIdentityKey,
            allowlist_mode: bool,
            password_hash: Option<[u8; 32]>,
            enroll_token_hashes: HashSet<[u8; 32]>,
            enrolled_devices: HashSet<DeviceId>,
            challenges: HashMap<[u8; 16], PendingChallenge>,
            sessions: HashMap<String, (DeviceId, [u8; 32])>,
            pairings: HashMap<[u8; 16], ([u8; 16], Vec<PairingRelayItem>)>,
            blobs: HashMap<Digest32, Vec<u8>>,
            events: Vec<(u64, Vec<MembershipId>, DeliveryDescriptor)>,
            next_seq: u64,
        }

        fn dec<T: serde::de::DeserializeOwned>(b: &[u8]) -> T {
            ciborium::from_reader(b).unwrap()
        }
        fn enc<T: serde::Serialize>(v: &T) -> Vec<u8> {
            let mut out = Vec::new();
            ciborium::into_writer(v, &mut out).unwrap();
            out
        }

        let server_identity = ServerIdentityKey::generate();
        let server_pubkey = server_identity.public_key_bytes();
        let allowlist_mode = password.is_none();
        let password_hash = password.map(hash_relay_credential);
        let enroll_token_hashes: HashSet<[u8; 32]> = enroll_tokens
            .iter()
            .map(|t| hash_relay_credential(t))
            .collect();
        let backfill_with_proof_count = Arc::new(AtomicUsize::new(0));
        let proof_counter = Arc::clone(&backfill_with_proof_count);

        let (addr_tx, addr_rx) = std::sync::mpsc::channel::<std::net::SocketAddr>();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();

        let thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let state = Arc::new(Mutex::new(MockState {
                    server_identity,
                    allowlist_mode,
                    password_hash,
                    enroll_token_hashes,
                    enrolled_devices: HashSet::new(),
                    challenges: HashMap::new(),
                    sessions: HashMap::new(),
                    pairings: HashMap::new(),
                    blobs: HashMap::new(),
                    events: Vec::new(),
                    next_seq: 0,
                }));
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                addr_tx.send(listener.local_addr().unwrap()).unwrap();
                tokio::pin!(stop_rx);
                loop {
                    tokio::select! {
                        _ = &mut stop_rx => break,
                        Ok((mut sock, _)) = listener.accept() => {
                            let st = Arc::clone(&state);
                            let pc = Arc::clone(&proof_counter);
                            tokio::spawn(async move {
                                let mut raw = Vec::new();
                                let mut buf = [0u8; 4096];
                                let header_end = loop {
                                    let n = match sock.read(&mut buf).await {
                                        Ok(0) | Err(_) => return,
                                        Ok(n) => n,
                                    };
                                    raw.extend_from_slice(&buf[..n]);
                                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                                        break pos + 4;
                                    }
                                };
                                let head = String::from_utf8_lossy(&raw[..header_end]).to_string();
                                let mut lines = head.lines();
                                let first = lines.next().unwrap_or_default();
                                let mut parts = first.split_whitespace();
                                let method = parts.next().unwrap_or_default().to_string();
                                let path = parts.next().unwrap_or_default().to_string();

                                let mut clen = 0usize;
                                let mut tok = String::new();
                                let mut pop_ts: Option<u64> = None;
                                let mut pop_mac = String::new();
                                let mut upload_tok: Option<String> = None;
                                let mut target_mid: Option<String> = None;
                                let mut event_id_hdr: Option<String> = None;
                                for l in lines {
                                    if let Some((k, v)) = l.split_once(':') {
                                        let v = v.trim();
                                        if k.eq_ignore_ascii_case("content-length") {
                                            clen = v.parse().unwrap_or(0);
                                        } else if k.eq_ignore_ascii_case("x-zclip-session") {
                                            tok = v.to_string();
                                        } else if k.eq_ignore_ascii_case("x-zclip-ts") {
                                            pop_ts = v.parse().ok();
                                        } else if k.eq_ignore_ascii_case("x-zclip-mac") {
                                            pop_mac = v.to_string();
                                        } else if k.eq_ignore_ascii_case("x-zclip-upload-token") {
                                            upload_tok = Some(v.to_string());
                                        } else if k.eq_ignore_ascii_case("x-zclip-target-membership") {
                                            target_mid = Some(v.to_string());
                                        } else if k.eq_ignore_ascii_case("x-zclip-event-id") {
                                            event_id_hdr = Some(v.to_string());
                                        }
                                    }
                                }
                                while raw.len() < header_end + clen {
                                    let n = match sock.read(&mut buf).await {
                                        Ok(0) | Err(_) => return,
                                        Ok(n) => n,
                                    };
                                    raw.extend_from_slice(&buf[..n]);
                                }
                                let body = &raw[header_end..header_end + clen];

                                let verify_pop = |g: &MockState| -> Option<DeviceId> {
                                    let (dev, mac_key) = g.sessions.get(&tok)?;
                                    let ts = pop_ts?;
                                    let mac_bytes = hex::decode(&pop_mac).ok()?;
                                    let mac_arr: [u8; 32] = mac_bytes.try_into().ok()?;
                                    let body_sha = sha256(body);
                                    let extra = compute_extra_headers_digest(
                                        upload_tok.as_deref(),
                                        target_mid.as_deref(),
                                        event_id_hdr.as_deref(),
                                    );
                                    if verify_request_pop_mac(
                                        mac_key, &method, &path, ts, &body_sha, &extra, &mac_arr,
                                    ) {
                                        Some(*dev)
                                    } else {
                                        None
                                    }
                                };

                                let (status, resp_body) = if method == "POST" && path == PATH_AUTH_BEGIN {
                                    let req: AuthBeginRequest = dec(body);
                                    let cid = random_bytes::<16>();
                                    let snonce = random_bytes::<32>();
                                    let server_eph = EphemeralX25519Key::generate();
                                    let server_eph_pub = server_eph.public_bytes();
                                    let dev = DeviceId(req.identity.device_id);
                                    let now = 1_700_000_000_000u64;
                                    let exp = 4_102_444_800_000u64;

                                    let mut g = st.lock().unwrap();
                                    let server_pub = g.server_identity.public_key_bytes();
                                    let shared = server_eph.diffie_hellman(&req.client_eph_pub).unwrap();
                                    let keys = derive_relay_auth_keys(
                                        &shared,
                                        &cid,
                                        &req.client_nonce,
                                        &snonce,
                                        &req.client_eph_pub,
                                        &server_eph_pub,
                                        &dev.0,
                                        &server_pub,
                                    )
                                    .unwrap();
                                    let server_tx = ServerAuthChallengeTranscript {
                                        protocol: PROTOCOL_VERSION.to_string(),
                                        challenge_id: cid,
                                        client_nonce: req.client_nonce,
                                        server_nonce: snonce,
                                        client_eph_pub: req.client_eph_pub,
                                        server_eph_pub,
                                        device_id: dev,
                                        server_identity_pub: server_pub,
                                        issued_at_ms: now,
                                        expires_at_ms: exp,
                                    };
                                    let sig = sign_canonical(
                                        &g.server_identity.signing_key(),
                                        "auth-challenge",
                                        "server",
                                        &server_tx,
                                    )
                                    .unwrap();
                                    let client_tx = AuthChallengeTranscript {
                                        protocol: PROTOCOL_VERSION.to_string(),
                                        challenge_id: cid,
                                        server_nonce: snonce,
                                        client_nonce: req.client_nonce,
                                        client_eph_pub: req.client_eph_pub,
                                        server_eph_pub,
                                        device_id: dev,
                                        server_identity_pub: server_pub,
                                        issued_at_ms: now,
                                        expires_at_ms: exp,
                                    };
                                    g.challenges.insert(
                                        cid,
                                        PendingChallenge {
                                            device_id: dev,
                                            signing_pub: req.identity.signing_public_key,
                                            transcript: client_tx,
                                            auth_proof_key: keys.auth_proof_key,
                                            session_mac_key: keys.session_mac_key,
                                        },
                                    );
                                    ("200 OK", enc(&AuthBeginResponse {
                                        challenge_id: cid,
                                        server_nonce: snonce,
                                        server_eph_pub,
                                        server_identity_pub: server_pub,
                                        issued_at_ms: now,
                                        expires_at_ms: exp,
                                        server_signature: Signature64(sig),
                                    }))
                                } else if method == "POST" && path == PATH_AUTH_FINISH {
                                    let req: AuthFinishRequest = dec(body);
                                    let mut g = st.lock().unwrap();
                                    let Some(ch) = g.challenges.remove(&req.challenge_id) else {
                                        return;
                                    };
                                    assert!(verify_canonical(
                                        &ch.signing_pub,
                                        "auth-challenge",
                                        "device",
                                        &ch.transcript,
                                        &req.signature.0
                                    )
                                    .is_ok());
                                    let mut authorized = false;
                                    if g.allowlist_mode {
                                        if g.enrolled_devices.contains(&ch.device_id) {
                                            authorized = true;
                                        } else {
                                            match req.credential_kind {
                                                AuthCredentialKind::SecretProof => {
                                                    if let Some(pv) = req.credential_proof.as_ref() {
                                                        if let Ok(pa) = <[u8; 32]>::try_from(pv.as_slice()) {
                                                            let matched = g
                                                                .enroll_token_hashes
                                                                .iter()
                                                                .copied()
                                                                .find(|h| {
                                                                    verify_credential_proof(
                                                                        &ch.auth_proof_key,
                                                                        h,
                                                                        &pa,
                                                                    )
                                                                });
                                                            if let Some(h) = matched {
                                                                g.enroll_token_hashes.remove(&h);
                                                                g.enrolled_devices.insert(ch.device_id);
                                                                authorized = true;
                                                            }
                                                        }
                                                    }
                                                }
                                                AuthCredentialKind::PairingGrant { pairing_id } => {
                                                    if let (Some(pv), Some((psec, _))) = (
                                                        req.credential_proof.as_ref(),
                                                        g.pairings.get(&pairing_id),
                                                    ) {
                                                        if let Ok(pa) = <[u8; 32]>::try_from(pv.as_slice()) {
                                                            if verify_pairing_grant_proof(
                                                                &ch.auth_proof_key,
                                                                &pairing_id,
                                                                psec,
                                                                &pa,
                                                            ) {
                                                                g.enrolled_devices.insert(ch.device_id);
                                                                authorized = true;
                                                            }
                                                        }
                                                    }
                                                }
                                                AuthCredentialKind::None => {}
                                            }
                                        }
                                    } else if let (Some(pw_hash), Some(pv)) =
                                        (g.password_hash, req.credential_proof.as_ref())
                                    {
                                        if let Ok(pa) = <[u8; 32]>::try_from(pv.as_slice()) {
                                            authorized =
                                                verify_credential_proof(&ch.auth_proof_key, &pw_hash, &pa);
                                        }
                                    }

                                    if !authorized {
                                        ("401 Unauthorized", enc(&RelayErrorEnvelope {
                                            code: "auth_failed".to_string(),
                                            retryable: false,
                                            message: "unauthorized".to_string(),
                                        }))
                                    } else {
                                        let s = random_bytes::<16>();
                                        g.sessions.insert(hex::encode(s), (ch.device_id, ch.session_mac_key));
                                        ("200 OK", enc(&AuthFinishResponse {
                                            session_token: s,
                                            expires_at_ms: 4_102_444_800_000,
                                            server_capabilities: ServerCapabilities {
                                                max_relay_file_bytes: 50 * 1024 * 1024,
                                                udp_stun_addr: None,
                                                auth_mode: if g.allowlist_mode {
                                                    "allowlist".to_string()
                                                } else {
                                                    "password".to_string()
                                                },
                                                device_enrolled: g.enrolled_devices.contains(&ch.device_id),
                                            },
                                        }))
                                    }
                                } else if method == "POST" && path == PATH_PAIRING_CREATE {
                                    let _req: PairingCreateRequest = dec(body);
                                    let mut g = st.lock().unwrap();
                                    assert!(verify_pop(&g).is_some());
                                    let pid = random_bytes::<16>();
                                    let psec = random_bytes::<16>();
                                    g.pairings.insert(pid, (psec, Vec::new()));
                                    ("200 OK", enc(&PairingCreateResponse {
                                        pairing_id: pid,
                                        pairing_secret: psec,
                                        short_code: "654321".to_string(),
                                        expires_at_ms: 4_102_444_800_000,
                                    }))
                                } else if method == "POST" && path == PATH_PAIRING_EXCHANGE {
                                    let req: PairingExchangeRequest = dec(body);
                                    let mut g = st.lock().unwrap();
                                    let sender = verify_pop(&g).expect("PoP MAC 校验必须通过");
                                    let (_psec, items) = g.pairings.get_mut(&req.pairing_id).unwrap();
                                    if let Some(payload) = req.outbound_payload {
                                        let seq = (items.len() as u64) + 1;
                                        items.push(PairingRelayItem { seq, sender_device_id: sender, payload });
                                    }
                                    let out: Vec<PairingRelayItem> = items
                                        .iter()
                                        .filter(|i| i.seq > req.after_seq && i.sender_device_id != sender)
                                        .cloned()
                                        .collect();
                                    ("200 OK", enc(&PairingExchangeResponse { items: out }))
                                } else if method == "POST" && path == PATH_FILES_STAGE {
                                    let req: StageFileRequest = dec(body);
                                    let g = st.lock().unwrap();
                                    assert!(verify_pop(&g).is_some());
                                    let tickets = req
                                        .chunks
                                        .into_iter()
                                        .map(|c| StageFileUploadTicket {
                                            digest: c.digest,
                                            upload_token: hex::encode(random_bytes::<8>()),
                                            already_present: g.blobs.contains_key(&c.digest),
                                        })
                                        .collect();
                                    ("200 OK", enc(&StageFileResponse {
                                        tickets,
                                        staging_expires_at_ms: req.expires_at_ms,
                                    }))
                                } else if method == "POST" && path == PATH_EVENTS_STAGE {
                                    let req: StageEventRequest = dec(body);
                                    let mut g = st.lock().unwrap();
                                    assert!(verify_pop(&g).is_some());
                                    g.next_seq += 1;
                                    let seq = g.next_seq;
                                    let present = g.blobs.contains_key(&req.descriptor.ciphertext_digest);
                                    let exp = req.descriptor.expires_at_ms;
                                    g.events.push((seq, req.stage_targets, req.descriptor));
                                    ("200 OK", enc(&StageEventResponse {
                                        upload_token: hex::encode(random_bytes::<8>()),
                                        blob_already_present: present,
                                        staging_expires_at_ms: exp,
                                    }))
                                } else if let Some(h) = path.strip_prefix(&format!("{PATH_BLOBS_PREFIX}/")) {
                                    let d = Digest32::from_hex(h).unwrap();
                                    let mut g = st.lock().unwrap();
                                    assert!(verify_pop(&g).is_some());
                                    if method == "PUT" {
                                        g.blobs.insert(d, body.to_vec());
                                        ("200 OK", Vec::new())
                                    } else {
                                        match g.blobs.get(&d).cloned() {
                                            Some(b) => ("200 OK", b),
                                            None => ("404 Not Found", Vec::new()),
                                        }
                                    }
                                } else if method == "POST" && path == PATH_BACKFILL_LIST {
                                    let req: BackfillQueryRequest = dec(body);
                                    let g = st.lock().unwrap();
                                    assert!(verify_pop(&g).is_some());
                                    if req.membership_proof.is_some() {
                                        pc.fetch_add(1, Ordering::Relaxed);
                                    }
                                    let items: Vec<BackfillEventItem> = g
                                        .events
                                        .iter()
                                        .filter(|(seq, targets, _)| {
                                            *seq > req.after_seq && targets.contains(&req.target_membership_id)
                                        })
                                        .take(req.limit)
                                        .map(|(seq, _, desc)| BackfillEventItem {
                                            server_seq: *seq,
                                            descriptor: desc.clone(),
                                            staging_expires_at_ms: desc.expires_at_ms,
                                        })
                                        .collect();
                                    ("200 OK", enc(&BackfillQueryResponse { items, has_more: false }))
                                } else if method == "POST" && path == PATH_RECEIPTS {
                                    let receipt: zclip_protocol::delivery::SignedReceipt = dec(body);
                                    let g = st.lock().unwrap();
                                    assert!(verify_pop(&g).is_some());
                                    ("200 OK", enc(&ReceiptAckResponse {
                                        op_id: receipt.op_id,
                                        accepted: true,
                                    }))
                                } else {
                                    ("404 Not Found", Vec::new())
                                };

                                let hdr = format!(
                                    "HTTP/1.1 {status}\r\nContent-Type: application/cbor\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    resp_body.len()
                                );
                                let _ = sock.write_all(hdr.as_bytes()).await;
                                let _ = sock.write_all(&resp_body).await;
                            });
                        }
                    }
                }
            });
        });

        let addr = addr_rx.recv().unwrap();
        Self {
            url: format!("http://{addr}"),
            server_pubkey,
            backfill_with_proof_count,
            stop_tx: Some(stop_tx),
            thread: Some(thread),
        }
    }
}

impl Drop for ThreadedZeroTrustMockRelay {
    fn drop(&mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// 验证双端 `MobileCore` 经本地零信任模拟中转完成跨网 `zclip-relay://` 双签配对、
/// 文件分块预上传、`sync_now` 离线补收与按需从中转下载还原全链路闭环（全程 C ABI 调用）。
#[test]
fn c_api_two_mobile_devices_relay_pairing_sync_and_file_download() {
    use zclip_ffi::c_api::{
        zclip_mobile_complete_relay_pairing_invite_json, zclip_mobile_configure_relay_json,
        zclip_mobile_create_relay_pairing_invite_json, zclip_mobile_join_pairing_code_json,
        zclip_mobile_materialize_file_json, zclip_mobile_send_files_json,
        zclip_mobile_sync_now_json,
    };

    let relay = ThreadedZeroTrustMockRelay::start(Some("FFI_RELAY_PW"), &[]);
    let relay_url = relay.url.clone();
    let tmp = TempDirGuard::new("c_api_two_mobile_relay");
    let dir_a = tmp.path().join("ios_a");
    let dir_b = tmp.path().join("android_b");
    let src_file = tmp.path().join("mobile_photo_archive.bin");
    let restore_dir = tmp.path().join("b_restored");
    let raw_file: Vec<u8> = (0..(290 * 1024)).map(|i| ((i * 19) % 256) as u8).collect();
    fs::write(&src_file, &raw_file).unwrap();

    let dir_a_c = CString::new(dir_a.to_str().unwrap()).unwrap();
    let dir_b_c = CString::new(dir_b.to_str().unwrap()).unwrap();
    let name_a_c = CString::new("iPhone-A").unwrap();
    let name_b_c = CString::new("Pixel-B").unwrap();
    let url_c = CString::new(relay_url).unwrap();
    let pw_c = CString::new("FFI_RELAY_PW").unwrap();

    unsafe {
        let handle_a = zclip_mobile_open(dir_a_c.as_ptr(), 2, name_a_c.as_ptr());
        let handle_b = zclip_mobile_open(dir_b_c.as_ptr(), 1, name_b_c.as_ptr());
        assert!(!handle_a.is_null() && !handle_b.is_null());

        // 1. 设备 A 配置中转并申请跨网配对邀请码。
        let cfg_a = take_and_parse_c_json(zclip_mobile_configure_relay_json(
            handle_a,
            url_c.as_ptr(),
            pw_c.as_ptr(),
        ));
        assert_eq!(cfg_a["ok"], Value::Bool(true));

        let invite_resp =
            take_and_parse_c_json(zclip_mobile_create_relay_pairing_invite_json(handle_a, 30));
        assert_eq!(invite_resp["ok"], Value::Bool(true));
        let invite_code = invite_resp["data"]["invite_code"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(invite_code.starts_with("zclip-relay://"));

        // 2. 并发完成双签跨网配对（A 侧完成邀请握手，B 侧凭邀请码与密码入组）。
        let handle_a_addr = handle_a as usize;
        let inviter_thread = std::thread::spawn(move || {
            let ptr_a = handle_a_addr as *mut zclip_ffi::c_api::ZClipMobileHandle;
            take_and_parse_c_json(zclip_mobile_complete_relay_pairing_invite_json(ptr_a, 15))
        });

        let code_c = CString::new(invite_code).unwrap();
        let join_resp = take_and_parse_c_json(zclip_mobile_join_pairing_code_json(
            handle_b,
            code_c.as_ptr(),
            pw_c.as_ptr(),
        ));
        let inviter_done = inviter_thread.join().unwrap();

        assert_eq!(inviter_done["ok"], Value::Bool(true));
        assert_eq!(inviter_done["data"]["active_member_count"], 2);
        assert_eq!(join_resp["ok"], Value::Bool(true));
        assert_eq!(join_resp["data"]["active_member_count"], 2);
        assert_eq!(
            inviter_done["data"]["group_id_hex"],
            join_resp["data"]["group_id_hex"]
        );

        // 3. 设备 A 发送文本与 290 KiB 多块文件并执行 sync_now 上送中转。
        let text_c = CString::new("移动端跨设备中转同步端到端密文").unwrap();
        let send_text_resp =
            take_and_parse_c_json(zclip_mobile_send_text_json(handle_a, text_c.as_ptr()));
        assert_eq!(send_text_resp["ok"], Value::Bool(true));

        let paths_json = serde_json::to_string(&vec![src_file.to_str().unwrap()]).unwrap();
        let paths_c = CString::new(paths_json).unwrap();
        let send_file_resp =
            take_and_parse_c_json(zclip_mobile_send_files_json(handle_a, paths_c.as_ptr()));
        assert_eq!(send_file_resp["ok"], Value::Bool(true));
        assert_eq!(
            send_file_resp["data"]["uploaded_to_relay"],
            Value::Bool(true)
        );
        let file_event_id = send_file_resp["data"]["event_id_hex"]
            .as_str()
            .unwrap()
            .to_owned();

        let sync_a = take_and_parse_c_json(zclip_mobile_sync_now_json(handle_a));
        assert_eq!(sync_a["ok"], Value::Bool(true));
        assert_eq!(sync_a["data"]["staged_on_server"], 2);

        // 4. 设备 B 执行 sync_now 离线补收（不自动覆写剪贴板），此时文件尚未本地就绪。
        let sync_b = take_and_parse_c_json(zclip_mobile_sync_now_json(handle_b));
        assert_eq!(sync_b["ok"], Value::Bool(true));
        assert_eq!(sync_b["data"]["backfilled"], 2);
        assert_eq!(sync_b["data"]["security_blocked"], 0);
        assert!(
            relay
                .backfill_with_proof_count
                .load(std::sync::atomic::Ordering::Relaxed)
                >= 1,
            "移动端 sync_now 补收必须附带成员归属证明"
        );

        let file_q = CString::new(r#"{"kind":"file","limit":10}"#).unwrap();
        let b_files_before =
            take_and_parse_c_json(zclip_mobile_query_history_json(handle_b, file_q.as_ptr()));
        assert_eq!(
            b_files_before["data"]["items"][0]["files_ready_locally"],
            Value::Bool(false)
        );

        // 5. 设备 B 调用 materialize_file 自动从中转按需下载分块、核验摘要并逐字节还原文件。
        let fid_c = CString::new(file_event_id).unwrap();
        let out_c = CString::new(restore_dir.to_str().unwrap()).unwrap();
        let mat_b = take_and_parse_c_json(zclip_mobile_materialize_file_json(
            handle_b,
            fid_c.as_ptr(),
            out_c.as_ptr(),
        ));
        assert_eq!(mat_b["ok"], Value::Bool(true));
        assert_eq!(mat_b["data"]["downloaded_chunks"], 2);
        let restored_path = mat_b["data"]["paths"][0].as_str().unwrap();
        assert_eq!(fs::read(restored_path).unwrap(), raw_file);

        // 还原后本地分块已全部就绪。
        let b_files_after =
            take_and_parse_c_json(zclip_mobile_query_history_json(handle_b, file_q.as_ptr()));
        assert_eq!(
            b_files_after["data"]["items"][0]["files_ready_locally"],
            Value::Bool(true)
        );

        zclip_mobile_free(handle_a);
        zclip_mobile_free(handle_b);
    }
}

/// 验证移动端快捷指令 / 快捷磁贴专用入口 `quick_push_text_and_sync` 与
/// `quick_pull_latest_for_explicit_copy`：
/// 1. 覆盖空/空白入参拒绝、文本与链接自动识别、跳过较新文件记录精准返回最新非文件记录；
/// 2. 校验 `explicit_user_action == true`、自定义 `Debug` 隐藏明文与磁盘加密库零明文；
/// 3. 校验对应 C ABI（`zclip_mobile_quick_push_text_json` / `zclip_mobile_quick_pull_latest_json`）
///    的空指针防护与完整 JSON 往返。
#[test]
fn quick_push_and_pull_rust_api_c_abi_and_zero_plaintext() {
    use zclip_ffi::c_api::{
        zclip_mobile_quick_pull_latest_json, zclip_mobile_quick_push_text_json,
    };

    let tmp = TempDirGuard::new("quick_actions_standalone");
    let data_dir = tmp.path().join("mobile_quick");
    let sample_file = tmp.path().join("latest_attachment.txt");
    fs::write(&sample_file, b"attachment payload bytes").unwrap();

    // 1. Rust API 单机验证：空历史返回 None，空白入参被拒绝。
    let core = MobileCore::open(&data_dir, MobilePlatform::Ios, "iPhone-Shortcuts").unwrap();
    assert!(core
        .quick_pull_latest_for_explicit_copy(false)
        .unwrap()
        .is_none());
    assert!(core.quick_push_text_and_sync("").is_err());
    assert!(core.quick_push_text_and_sync("   \n\t ").is_err());

    // 2. 推送带独特标记的纯文本与链接，并随后发送一条更新的文件记录。
    let secret_text = "ZCLIP_QUICK_PUSH_SECRET_MARKER_20261230";
    let text_report = core.quick_push_text_and_sync(secret_text).unwrap();
    assert_eq!(text_report.kind, ContentKind::Text);
    assert_eq!(text_report.queued_targets, 0);
    assert!(!text_report.synced);

    let link_url = "https://relay.zclip.example/quick-shortcut";
    let link_report = core.quick_push_text_and_sync(link_url).unwrap();
    assert_eq!(link_report.kind, ContentKind::Link);
    assert_eq!(link_report.queued_targets, 0);

    // 写入一条更新的文件记录，验证 quick_pull 自动跳过文件并返回最新非文件记录（链接）。
    let _file_report = core.send_files(&[sample_file]).unwrap();

    let pulled = core
        .quick_pull_latest_for_explicit_copy(false)
        .unwrap()
        .expect("应跳过文件记录并返回最新链接记录");
    assert_eq!(pulled.event_id_hex, link_report.event_id_hex);
    assert_eq!(pulled.kind, ContentKind::Link);
    assert_eq!(pulled.text.as_deref(), Some(link_url));
    assert!(
        pulled.explicit_user_action,
        "快捷拉取必须显式标记 explicit_user_action = true"
    );
    assert!(!pulled.synced_before_pull);
    assert_eq!(pulled.backfilled_count, 0);

    // 校验 Debug 脱敏，不泄露任何明文正文。
    let debug_str = format!("{pulled:?}");
    assert!(
        !debug_str.contains(link_url),
        "MobileQuickPullResult 的 Debug 输出严禁泄露正文"
    );

    // 校验磁盘 store.sqlite 不包含任何明文片段。
    let db_bytes = fs::read(data_dir.join("store.sqlite")).unwrap();
    assert!(
        !db_bytes
            .windows(secret_text.len())
            .any(|w| w == secret_text.as_bytes()),
        "加密 SQLite 磁盘文件严禁出现 quick_push 明文"
    );
    assert!(
        !db_bytes
            .windows(link_url.len())
            .any(|w| w == link_url.as_bytes()),
        "加密 SQLite 磁盘文件严禁出现 quick_push 链接明文"
    );

    // 暂停态下禁止 quick_push，但仍允许显式读取本地已有记录。
    assert!(core.set_paused(true).unwrap());
    assert!(core.quick_push_text_and_sync("paused").is_err());
    assert!(core
        .quick_pull_latest_for_explicit_copy(false)
        .unwrap()
        .is_some());
    assert!(!core.set_paused(false).unwrap());
    drop(core);

    // 3. C ABI 空指针防护与 JSON 往返验证。
    let dir_c = CString::new(data_dir.to_str().unwrap()).unwrap();
    let name_c = CString::new("Android-QuickTile").unwrap();
    unsafe {
        let null_push = take_and_parse_c_json(zclip_mobile_quick_push_text_json(
            ptr::null_mut(),
            ptr::null(),
        ));
        assert_eq!(null_push["ok"], Value::Bool(false));

        let null_pull =
            take_and_parse_c_json(zclip_mobile_quick_pull_latest_json(ptr::null_mut(), 1));
        assert_eq!(null_pull["ok"], Value::Bool(false));

        let handle = zclip_mobile_open(dir_c.as_ptr(), 1, name_c.as_ptr());
        assert!(!handle.is_null());

        let null_text_push =
            take_and_parse_c_json(zclip_mobile_quick_push_text_json(handle, ptr::null()));
        assert_eq!(null_text_push["ok"], Value::Bool(false));

        let c_secret = "ZCLIP_C_ABI_QUICK_TILE_SECRET_42";
        let text_c = CString::new(c_secret).unwrap();
        let push_resp =
            take_and_parse_c_json(zclip_mobile_quick_push_text_json(handle, text_c.as_ptr()));
        assert_eq!(push_resp["ok"], Value::Bool(true));
        assert_eq!(push_resp["data"]["kind"], "text");
        assert!(
            !push_resp.to_string().contains(c_secret),
            "quick_push 响应 JSON 严禁回显剪贴板明文"
        );
        let pushed_id = push_resp["data"]["event_id_hex"]
            .as_str()
            .unwrap()
            .to_owned();

        let pull_resp = take_and_parse_c_json(zclip_mobile_quick_pull_latest_json(handle, 0));
        assert_eq!(pull_resp["ok"], Value::Bool(true));
        assert_eq!(pull_resp["data"]["event_id_hex"], pushed_id);
        assert_eq!(pull_resp["data"]["kind"], "text");
        assert_eq!(pull_resp["data"]["text"], c_secret);
        assert_eq!(pull_resp["data"]["explicit_user_action"], Value::Bool(true));
        assert_eq!(pull_resp["data"]["synced_before_pull"], Value::Bool(false));

        zclip_mobile_free(handle);
    }

    let db_bytes_after = fs::read(data_dir.join("store.sqlite")).unwrap();
    assert!(
        !db_bytes_after
            .windows("ZCLIP_C_ABI_QUICK_TILE_SECRET_42".len())
            .any(|w| w == b"ZCLIP_C_ABI_QUICK_TILE_SECRET_42"),
        "C ABI 写入后加密 SQLite 磁盘文件严禁留存明文"
    );
}

/// 验证跨设备场景下设备 A 通过 `zclip_mobile_quick_push_text_json` 一键加密推送并快速上送中转，
/// 设备 B 通过 `zclip_mobile_quick_pull_latest_json(handle, 1)` 轻量补收并按显式用户动作解密获取最新正文。
#[test]
fn quick_push_and_pull_cross_device_relay_roundtrip() {
    use zclip_ffi::c_api::{
        zclip_mobile_configure_relay_json, zclip_mobile_quick_pull_latest_json,
        zclip_mobile_quick_push_text_json,
    };

    let relay = ThreadedZeroTrustMockRelay::start(Some("QUICK_RELAY_PW"), &[]);
    let relay_url = relay.url.clone();
    let tmp = TempDirGuard::new("quick_cross_device_relay");
    let dir_a = tmp.path().join("ios_sender");
    let dir_b = tmp.path().join("android_receiver");

    // 先完成 A/B 组内平等配对。
    {
        let core_a = MobileCore::open(&dir_a, MobilePlatform::Ios, "iPhone-Sender").unwrap();
        let core_b = MobileCore::open(&dir_b, MobilePlatform::Android, "Pixel-Receiver").unwrap();
        let (_add_b, b_mid) = core_a
            .engine()
            .invite_member(core_b.engine().key_material(), "Pixel-Receiver")
            .unwrap();
        let records = core_a.engine().export_group_records().unwrap();
        core_b
            .engine()
            .join_group_with_records(&records, b_mid)
            .unwrap();
    }

    let dir_a_c = CString::new(dir_a.to_str().unwrap()).unwrap();
    let dir_b_c = CString::new(dir_b.to_str().unwrap()).unwrap();
    let name_a_c = CString::new("iPhone-Sender").unwrap();
    let name_b_c = CString::new("Pixel-Receiver").unwrap();
    let url_c = CString::new(relay_url).unwrap();
    let pw_c = CString::new("QUICK_RELAY_PW").unwrap();

    unsafe {
        let handle_a = zclip_mobile_open(dir_a_c.as_ptr(), 2, name_a_c.as_ptr());
        let handle_b = zclip_mobile_open(dir_b_c.as_ptr(), 1, name_b_c.as_ptr());
        assert!(!handle_a.is_null() && !handle_b.is_null());

        assert_eq!(
            take_and_parse_c_json(zclip_mobile_configure_relay_json(
                handle_a,
                url_c.as_ptr(),
                pw_c.as_ptr()
            ))["ok"],
            Value::Bool(true)
        );
        assert_eq!(
            take_and_parse_c_json(zclip_mobile_configure_relay_json(
                handle_b,
                url_c.as_ptr(),
                pw_c.as_ptr()
            ))["ok"],
            Value::Bool(true)
        );

        // 设备 A 通过 iOS 快捷指令入口一键推送并立即快速出站同步至中转。
        let cross_secret = "CROSS_DEVICE_SHORTCUT_TO_TILE_SECRET_9988";
        let text_c = CString::new(cross_secret).unwrap();
        let push_a =
            take_and_parse_c_json(zclip_mobile_quick_push_text_json(handle_a, text_c.as_ptr()));
        assert_eq!(push_a["ok"], Value::Bool(true));
        assert_eq!(push_a["data"]["queued_targets"], 1);
        assert_eq!(push_a["data"]["synced"], Value::Bool(true));
        assert_eq!(push_a["data"]["staged_on_server"], 1);
        let pushed_id = push_a["data"]["event_id_hex"].as_str().unwrap().to_owned();

        // 设备 B 通过 Android 快捷磁贴入口（sync_first = 1）补收并显式解密获取最新一条记录。
        let pull_b = take_and_parse_c_json(zclip_mobile_quick_pull_latest_json(handle_b, 1));
        assert_eq!(pull_b["ok"], Value::Bool(true));
        assert_eq!(pull_b["data"]["event_id_hex"], pushed_id);
        assert_eq!(pull_b["data"]["text"], cross_secret);
        assert_eq!(pull_b["data"]["explicit_user_action"], Value::Bool(true));
        assert_eq!(pull_b["data"]["synced_before_pull"], Value::Bool(true));
        assert_eq!(pull_b["data"]["backfilled_count"], 1);
        assert_eq!(pull_b["data"]["is_local"], Value::Bool(false));
        assert!(
            relay
                .backfill_with_proof_count
                .load(std::sync::atomic::Ordering::Relaxed)
                >= 1,
            "移动端快捷补收必须携带成员归属证明"
        );

        zclip_mobile_free(handle_a);
        zclip_mobile_free(handle_b);
    }

    // 校验接收端磁盘 store.sqlite 同样零明文。
    let db_b_bytes = fs::read(dir_b.join("store.sqlite")).unwrap();
    assert!(
        !db_b_bytes
            .windows("CROSS_DEVICE_SHORTCUT_TO_TILE_SECRET_9988".len())
            .any(|w| w == b"CROSS_DEVICE_SHORTCUT_TO_TILE_SECRET_9988"),
        "接收端加密 SQLite 磁盘文件严禁留存明文"
    );
}

/// 验证移动端在公网零信任 `allowlist` 模式下的全链路安全闭环：
/// 1. 一次性注册码入白名单 + TOFU 自动锁定服务端 Ed25519 公钥并加密落盘（重启仍保留指纹）；
/// 2. 清空注册码后支持纯 Ed25519 免密发邀请，新移动端无密码凭 `PairingGrant` 自动准入并继承钉扎服务端公钥；
/// 3. 免密跨设备端到端同步（附带成员归属证明，永不自动覆写剪贴板）；
/// 4. 显式钉扎错误服务端公钥后立即硬阻断（返回安全错误 JSON，绝不静默放行）。
#[test]
fn c_api_mobile_allowlist_tofu_pairing_grant_and_wrong_pubkey_hard_block() {
    use zclip_crypto::auth::{format_server_pubkey_short_fingerprint, ServerIdentityKey};
    use zclip_ffi::c_api::{
        zclip_mobile_complete_relay_pairing_invite_json, zclip_mobile_configure_relay_json,
        zclip_mobile_configure_relay_pinned_json, zclip_mobile_create_relay_pairing_invite_json,
        zclip_mobile_join_pairing_code_json, zclip_mobile_sync_now_json,
    };

    let enroll_token = format!(
        "{}{}",
        zclip_protocol::relay::ENROLLMENT_TOKEN_PREFIX,
        hex::encode(random_bytes::<16>())
    );
    let relay = ThreadedZeroTrustMockRelay::start(None, &[enroll_token.as_str()]);
    let expected_fp = format_server_pubkey_short_fingerprint(&relay.server_pubkey);

    let tmp = TempDirGuard::new("c_api_mobile_zero_trust");
    let dir_a = tmp.path().join("ios_owner");
    let dir_b = tmp.path().join("android_invitee");

    let dir_a_c = CString::new(dir_a.to_str().unwrap()).unwrap();
    let dir_b_c = CString::new(dir_b.to_str().unwrap()).unwrap();
    let name_a_c = CString::new("iPhone-Owner").unwrap();
    let name_b_c = CString::new("Pixel-Invitee").unwrap();
    let url_c = CString::new(relay.url.clone()).unwrap();
    let token_c = CString::new(enroll_token.clone()).unwrap();

    unsafe {
        let handle_a = zclip_mobile_open(dir_a_c.as_ptr(), 2, name_a_c.as_ptr());
        assert!(!handle_a.is_null());

        // 1. 设备 A 使用一次性注册码配置中转并首次 sync_now：自动完成入白名单 + TOFU 锁定服务端指纹并持久化。
        let cfg_enroll = take_and_parse_c_json(zclip_mobile_configure_relay_json(
            handle_a,
            url_c.as_ptr(),
            token_c.as_ptr(),
        ));
        assert_eq!(cfg_enroll["ok"], Value::Bool(true));
        assert!(cfg_enroll["data"]["relay_server_fingerprint"].is_null());

        let sync_enroll = take_and_parse_c_json(zclip_mobile_sync_now_json(handle_a));
        assert_eq!(sync_enroll["ok"], Value::Bool(true));

        let summary_a = take_and_parse_c_json(zclip_mobile_device_summary_json(handle_a));
        assert_eq!(summary_a["ok"], Value::Bool(true));
        assert_eq!(
            summary_a["data"]["relay_server_fingerprint"],
            Value::String(expected_fp.clone()),
            "首次连接后应经 TOFU 自动锁定并暴露服务端短指纹"
        );

        // 验证磁盘加密配置文件绝不留存注册码明文。
        let relay_blob = fs::read(dir_a.join("mobile_relay.cbor")).unwrap();
        assert!(
            !relay_blob
                .windows(enroll_token.len())
                .any(|w| w == enroll_token.as_bytes()),
            "加密 mobile_relay.cbor 严禁留存一次性注册码明文"
        );
        zclip_mobile_free(handle_a);

        // 2. 重启重新打开设备 A，验证 TOFU 公钥持久化生效，随后清空注册码切为纯免密模式（保留同 URL 已锁定公钥）。
        let handle_a = zclip_mobile_open(dir_a_c.as_ptr(), 2, name_a_c.as_ptr());
        assert!(!handle_a.is_null());
        let summary_reopened = take_and_parse_c_json(zclip_mobile_device_summary_json(handle_a));
        assert_eq!(
            summary_reopened["data"]["relay_server_fingerprint"],
            Value::String(expected_fp.clone())
        );

        let cfg_pwless = take_and_parse_c_json(zclip_mobile_configure_relay_json(
            handle_a,
            url_c.as_ptr(),
            ptr::null(),
        ));
        assert_eq!(cfg_pwless["ok"], Value::Bool(true));
        assert_eq!(cfg_pwless["data"]["relay_configured"], Value::Bool(true));
        assert_eq!(
            cfg_pwless["data"]["relay_server_fingerprint"],
            Value::String(expected_fp.clone()),
            "清空密码保留相同 URL 时必须延续既有服务端公钥钉扎"
        );

        // 3. 设备 A 免密生成跨网邀请码，设备 B 传 NULL 密码凭 PairingGrant 自动准入并自动持久化服务端公钥。
        let invite_resp =
            take_and_parse_c_json(zclip_mobile_create_relay_pairing_invite_json(handle_a, 30));
        assert_eq!(invite_resp["ok"], Value::Bool(true));
        let invite_code = invite_resp["data"]["invite_code"]
            .as_str()
            .unwrap()
            .to_owned();

        let handle_b = zclip_mobile_open(dir_b_c.as_ptr(), 1, name_b_c.as_ptr());
        assert!(!handle_b.is_null());

        let handle_a_addr = handle_a as usize;
        let inviter_thread = std::thread::spawn(move || {
            let ptr_a = handle_a_addr as *mut zclip_ffi::c_api::ZClipMobileHandle;
            take_and_parse_c_json(zclip_mobile_complete_relay_pairing_invite_json(ptr_a, 15))
        });

        let code_c = CString::new(invite_code).unwrap();
        let join_resp = take_and_parse_c_json(zclip_mobile_join_pairing_code_json(
            handle_b,
            code_c.as_ptr(),
            ptr::null(),
        ));
        let inviter_done = inviter_thread.join().unwrap();
        assert_eq!(inviter_done["ok"], Value::Bool(true));
        assert_eq!(join_resp["ok"], Value::Bool(true));
        assert_eq!(join_resp["data"]["active_member_count"], 2);

        let summary_b = take_and_parse_c_json(zclip_mobile_device_summary_json(handle_b));
        assert_eq!(summary_b["data"]["relay_configured"], Value::Bool(true));
        assert_eq!(
            summary_b["data"]["relay_server_fingerprint"],
            Value::String(expected_fp.clone()),
            "跨网配对后被邀请方应自动持久化邀请码携带的服务端公钥"
        );

        // 4. 设备 A 免密发送加密文本并上送，设备 B 免密补收（验证成员归属证明已传递且无自动写入）。
        let msg_c = CString::new("MOBILE_ALLOWLIST_PASSWORDLESS_E2EE_OK").unwrap();
        let send_a = take_and_parse_c_json(zclip_mobile_send_text_json(handle_a, msg_c.as_ptr()));
        assert_eq!(send_a["ok"], Value::Bool(true));
        let sync_a = take_and_parse_c_json(zclip_mobile_sync_now_json(handle_a));
        assert_eq!(sync_a["ok"], Value::Bool(true));
        assert_eq!(sync_a["data"]["staged_on_server"], 1);

        let sync_b = take_and_parse_c_json(zclip_mobile_sync_now_json(handle_b));
        assert_eq!(sync_b["ok"], Value::Bool(true));
        assert_eq!(sync_b["data"]["backfilled"], 1);
        assert!(
            relay
                .backfill_with_proof_count
                .load(std::sync::atomic::Ordering::Relaxed)
                >= 1
        );

        // 5. 校验非法公钥字符串被拒绝，且钉扎错误服务端公钥后 sync_now 必须硬阻断。
        let bad_hex_c = CString::new("not-valid-hex").unwrap();
        let bad_pin_resp = take_and_parse_c_json(zclip_mobile_configure_relay_pinned_json(
            handle_b,
            url_c.as_ptr(),
            ptr::null(),
            bad_hex_c.as_ptr(),
        ));
        assert_eq!(bad_pin_resp["ok"], Value::Bool(false));

        let wrong_server = ServerIdentityKey::generate();
        let wrong_hex_c = CString::new(wrong_server.public_key_hex()).unwrap();
        let wrong_fp = format_server_pubkey_short_fingerprint(&wrong_server.public_key_bytes());
        let set_wrong_pin = take_and_parse_c_json(zclip_mobile_configure_relay_pinned_json(
            handle_b,
            url_c.as_ptr(),
            ptr::null(),
            wrong_hex_c.as_ptr(),
        ));
        assert_eq!(set_wrong_pin["ok"], Value::Bool(true));
        assert_eq!(
            set_wrong_pin["data"]["relay_server_fingerprint"],
            Value::String(wrong_fp)
        );

        let blocked_sync = take_and_parse_c_json(zclip_mobile_sync_now_json(handle_b));
        assert_eq!(
            blocked_sync["ok"],
            Value::Bool(false),
            "错误服务端公钥必须触发硬阻断，绝不能静默成功"
        );
        let err_text = blocked_sync["error"].as_str().unwrap_or_default();
        assert!(
            err_text.contains("指纹不匹配") || err_text.contains("网络同步错误"),
            "错误信封应清晰提示服务端指纹不匹配: {err_text}"
        );

        zclip_mobile_free(handle_a);
        zclip_mobile_free(handle_b);
    }
}
