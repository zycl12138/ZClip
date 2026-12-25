//! `zclip-clipboard` 全量模拟测试（仅使用 `MockClipboardBackend`，绝不读写本机真实剪贴板）。

use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use tokio::time::timeout;
use zclip_clipboard::{
    classify_and_normalize, decode_png_to_rgba, encode_rgba_to_png, is_valid_http_link,
    ClipboardBackend, ClipboardSnapshot, ClipboardWatcher, MockClipboardBackend, RawRgbaImage,
    WatcherConfig,
};
use zclip_protocol::delivery::{ClipboardPayload, ContentKind};

/// 构造一张指定宽高的测试 RGBA8 纯色/渐变图像。
fn sample_rgba(width: u32, height: u32) -> RawRgbaImage {
    let mut bytes = Vec::with_capacity((width * height * 4) as usize);
    for y in 0..height {
        for x in 0..width {
            bytes.push((x % 256) as u8);
            bytes.push((y % 256) as u8);
            bytes.push(((x + y) % 256) as u8);
            bytes.push(255);
        }
    }
    RawRgbaImage {
        width,
        height,
        bytes,
    }
}

#[test]
fn classify_text_and_startup_realtime_flag() {
    let snap = ClipboardSnapshot {
        change_count: 1,
        text: Some("你好 ZClip 剪贴板".to_string()),
        image_rgba: None,
        is_concealed: false,
    };

    // 正常采集具备实时自动写入资格。
    let normal = classify_and_normalize(snap.clone(), false).expect("普通文本应被标准化");
    assert_eq!(normal.kind, ContentKind::Text);
    assert_eq!(normal.text.as_deref(), Some("你好 ZClip 剪贴板"));
    assert!(normal.realtime_eligible);

    // 启动采集强制 realtime_eligible = false。
    let startup = classify_and_normalize(snap, true).expect("启动采集文本应入历史");
    assert_eq!(startup.kind, ContentKind::Text);
    assert!(!startup.realtime_eligible);
}

#[test]
fn classify_valid_and_invalid_http_links() {
    // 合法 HTTP / HTTPS 链接（允许首尾空白，必须含非空主机名）。
    let valid_cases = [
        "https://example.com",
        "http://localhost:8080/path?q=1#top",
        "  https://sub.domain.org/a/b  ",
        "http://127.0.0.1:9000",
    ];
    for raw in valid_cases {
        let snap = ClipboardSnapshot {
            change_count: 2,
            text: Some(raw.to_string()),
            image_rgba: None,
            is_concealed: false,
        };
        let payload = classify_and_normalize(snap, false).expect("合法链接应成功分类");
        assert_eq!(payload.kind, ContentKind::Link, "应判定为链接: {raw}");
        assert_eq!(payload.text.as_deref(), Some(raw.trim()));
        assert!(payload.realtime_eligible);
    }

    // 空主机名、非 HTTP(S) 协议、多行内容必须退回普通文本，与既有平台语义一致。
    let non_link_cases = [
        "https://",
        "http://",
        "https:///only-path",
        "ftp://example.com/file.bin",
        "mailto:user@example.com",
        "https://example.com\n第二行说明",
        "https://example.com 附带描述",
        "just plain text",
    ];
    for raw in non_link_cases {
        assert!(!is_valid_http_link(raw.trim()), "不应判定为链接: {raw}");
        let snap = ClipboardSnapshot {
            change_count: 3,
            text: Some(raw.to_string()),
            image_rgba: None,
            is_concealed: false,
        };
        let payload = classify_and_normalize(snap, false).expect("非法链接应降级为普通文本");
        assert_eq!(payload.kind, ContentKind::Text, "应按普通文本处理: {raw}");
        assert_eq!(payload.text.as_deref(), Some(raw));
    }
}

#[test]
fn suppress_concealed_and_empty_snapshots() {
    // 密码管理器隐藏项（含文本或图片）均必须抑制。
    let concealed_text = ClipboardSnapshot {
        change_count: 4,
        text: Some("super-secret-password".to_string()),
        image_rgba: None,
        is_concealed: true,
    };
    assert!(classify_and_normalize(concealed_text, false).is_none());

    let concealed_img = ClipboardSnapshot {
        change_count: 5,
        text: None,
        image_rgba: Some(sample_rgba(4, 4)),
        is_concealed: true,
    };
    assert!(classify_and_normalize(concealed_img, false).is_none());

    // 空内容与纯空白字符串必须抑制。
    for text in [None, Some(String::new()), Some("   \n\t  ".to_string())] {
        let empty = ClipboardSnapshot {
            change_count: 6,
            text,
            image_rgba: None,
            is_concealed: false,
        };
        assert!(classify_and_normalize(empty, false).is_none());
    }
}

#[test]
fn rgba_png_roundtrip_and_invalid_dimension_guard() {
    let img = sample_rgba(8, 6);
    let snap = ClipboardSnapshot {
        change_count: 7,
        text: Some("同步存在文本时图片优先".to_string()),
        image_rgba: Some(img.clone()),
        is_concealed: false,
    };

    let payload = classify_and_normalize(snap, false).expect("合法 RGBA 图片应转为 PNG 载荷");
    assert_eq!(payload.kind, ContentKind::ImagePng);
    assert_eq!(payload.image_width, Some(8));
    assert_eq!(payload.image_height, Some(6));
    assert!(payload.realtime_eligible);

    let png_bytes = payload.image_png.as_deref().expect("应包含 PNG 字节");
    // 校验 PNG 魔数头。
    assert_eq!(&png_bytes[..8], b"\x89PNG\r\n\x1a\n");

    let decoded = decode_png_to_rgba(png_bytes).expect("PNG 应无损解码回 RGBA");
    assert_eq!(decoded, img);

    // 验证通过 MockClipboardBackend 写回载荷能正确还原文本与 RGBA 图片。
    let mock = MockClipboardBackend::new("boot-test-1");
    mock.write_payload(&payload)
        .expect("图片载荷应能成功写回 mock 剪贴板");
    assert_eq!(mock.written_images(), vec![img]);

    let text_payload = ClipboardPayload::text("写回文本", true);
    mock.write_payload(&text_payload)
        .expect("文本载荷应能成功写回 mock 剪贴板");
    assert_eq!(mock.written_texts(), vec!["写回文本".to_string()]);

    // 非法尺寸或长度不匹配的图像必须被拦截，不得崩溃或生成损坏载荷。
    let bad_zero = RawRgbaImage {
        width: 0,
        height: 4,
        bytes: Vec::new(),
    };
    assert!(encode_rgba_to_png(&bad_zero).is_err());

    let bad_len = RawRgbaImage {
        width: 4,
        height: 4,
        bytes: vec![0u8; 10],
    };
    assert!(encode_rgba_to_png(&bad_len).is_err());
    assert!(classify_and_normalize(
        ClipboardSnapshot {
            change_count: 8,
            text: None,
            image_rgba: Some(bad_len),
            is_concealed: false,
        },
        false
    )
    .is_none());
}

#[test]
fn debug_format_never_leaks_clipboard_plaintext() {
    let secret = "TOP_SECRET_CLIPBOARD_TOKEN_987654";
    let snap = ClipboardSnapshot {
        change_count: 9,
        text: Some(secret.to_string()),
        image_rgba: None,
        is_concealed: false,
    };
    let rendered = format!("{snap:?}");
    assert!(!rendered.contains(secret), "Debug 输出严禁泄露剪贴板明文");
}

#[tokio::test]
async fn watcher_startup_realtime_pause_zero_reads_and_graceful_stop() {
    let mock = Arc::new(MockClipboardBackend::new("boot-watcher-1"));
    mock.simulate_copy_text("启动前已存在的剪贴板内容");

    let config = WatcherConfig {
        active_interval_ms: 20,
        max_idle_interval_ms: 60,
        idle_step_ms: 20,
        idle_ticks_before_backoff: 2,
        channel_capacity: 16,
        emit_startup_snapshot: true,
    };

    let (watcher, mut rx) = ClipboardWatcher::start(Arc::clone(&mock), config);

    // 1. 启动采集事件必须标记 is_startup=true 且 realtime_eligible=false。
    let first = timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("等待启动事件超时")
        .expect("事件通道不应提前关闭");
    assert!(first.is_startup);
    assert_eq!(first.boot_id, "boot-watcher-1");
    let first_payload = first.payload.expect("启动快照应包含文本载荷");
    assert!(!first_payload.realtime_eligible);
    assert_eq!(
        first_payload.text.as_deref(),
        Some("启动前已存在的剪贴板内容")
    );

    // 2. 运行期新复制内容必须标记 is_startup=false 且 realtime_eligible=true。
    mock.simulate_copy_text("https://zclip.example/docs");
    let second = timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("等待运行期复制事件超时")
        .expect("事件通道不应提前关闭");
    assert!(!second.is_startup);
    let second_payload = second.payload.expect("运行期链接应被标准化");
    assert_eq!(second_payload.kind, ContentKind::Link);
    assert!(second_payload.realtime_eligible);

    // 3. 暂停期间必须零读取剪贴板后端。
    watcher.pause();
    assert!(watcher.is_paused());
    // 等待当前可能处于飞行中的一次 tick 结束，然后清零计数器并在多个周期内断言读取次数严格为 0。
    tokio::time::sleep(Duration::from_millis(50)).await;
    mock.reset_read_count();
    mock.simulate_copy_text("暂停期间复制的私密内容绝不能读取或补采");
    tokio::time::sleep(Duration::from_millis(160)).await;
    assert_eq!(
        mock.read_count(),
        0,
        "暂停期间绝不允许调用剪贴板 read_snapshot"
    );

    // 4. 恢复监听后只更新基线，不补采暂停期间复制的内容；之后的新复制才会上报。
    watcher.resume();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        rx.try_recv().is_err(),
        "暂停恢复不应补采暂停期间复制的隐私内容"
    );

    mock.simulate_copy_text("恢复后的全新复制");
    let third = timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("等待恢复后新复制事件超时")
        .expect("事件通道不应提前关闭");
    assert!(!third.is_startup);
    assert_eq!(
        third.payload.as_ref().and_then(|p| p.text.as_deref()),
        Some("恢复后的全新复制")
    );

    // 5. 优雅停止必须立即退出后台任务并关闭事件通道（零泄漏）。
    watcher.stop().await;
    assert!(
        timeout(Duration::from_secs(1), rx.recv())
            .await
            .expect("停止后通道应关闭")
            .is_none(),
        "停止监听器后事件通道应关闭"
    );
}

#[tokio::test]
async fn watcher_started_paused_performs_zero_reads() {
    let mock = Arc::new(MockClipboardBackend::new("boot-paused-start"));
    mock.simulate_copy_text("初始内容");
    let paused = Arc::new(AtomicBool::new(true));

    let config = WatcherConfig {
        active_interval_ms: 15,
        max_idle_interval_ms: 45,
        idle_step_ms: 15,
        idle_ticks_before_backoff: 1,
        channel_capacity: 8,
        emit_startup_snapshot: true,
    };

    let (watcher, _rx) =
        ClipboardWatcher::start_with_pause_flag(Arc::clone(&mock), config, Arc::clone(&paused));
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(mock.read_count(), 0, "以暂停态启动期间读取次数必须为 0");
    watcher.stop().await;
}
