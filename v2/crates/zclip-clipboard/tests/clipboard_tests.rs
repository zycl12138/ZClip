//! `zclip-clipboard` 全量模拟测试（仅使用 `MockClipboardBackend`，绝不读写本机真实剪贴板）。

use std::io::Cursor;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use image::{DynamicImage, ImageFormat, Rgba, RgbaImage};
use tokio::time::timeout;
use zclip_clipboard::{
    classify_and_normalize, decode_png_to_rgba, encode_image_bytes_to_png, encode_rgba_to_png,
    is_app_excluded, is_valid_http_link, ClipboardBackend, ClipboardError, ClipboardSnapshot,
    ClipboardWatchEvent, ClipboardWatcher, MockClipboardBackend, RawRgbaImage, WatcherConfig,
    DEFAULT_EXCLUDED_APPS, MAX_CLIPBOARD_PNG_BYTES,
};
use zclip_protocol::delivery::{ClipboardPayload, ContentKind};

/// 构造一张指定宽高的测试 RGBA8 渐变图像。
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

/// 生成指定格式的测试图像字节（用于验证 PNG / JPEG / BMP / GIF / WebP 多格式解码）。
fn encode_sample_image(width: u32, height: u32, format: ImageFormat) -> Vec<u8> {
    let mut img = RgbaImage::new(width, height);
    for y in 0..height {
        for x in 0..width {
            img.put_pixel(
                x,
                y,
                Rgba([(x * 23 % 256) as u8, (y * 41 % 256) as u8, 128, 255]),
            );
        }
    }
    let dyn_img = match format {
        // JPEG 不支持透明通道，先转为 RGB8 编码。
        ImageFormat::Jpeg => DynamicImage::ImageRgba8(img).to_rgb8().into(),
        _ => DynamicImage::ImageRgba8(img),
    };
    let mut out = Cursor::new(Vec::new());
    dyn_img
        .write_to(&mut out, format)
        .expect("构造测试图片字节失败");
    out.into_inner()
}

/// 构造一个宣称超大宽高的畸形 BMP 文件头（用于验证解码前即拒绝压缩/尺寸炸弹）。
fn forged_oversized_bmp_header(width: i32, height: i32) -> Vec<u8> {
    let mut buf = vec![0u8; 54];
    // BMP 文件头魔数 "BM"
    buf[0] = b'B';
    buf[1] = b'M';
    // 文件总长度（54 字节头）
    buf[2..6].copy_from_slice(&54u32.to_le_bytes());
    // 像素偏移量
    buf[10..14].copy_from_slice(&54u32.to_le_bytes());
    // BITMAPINFOHEADER 长度 40 字节
    buf[14..18].copy_from_slice(&40u32.to_le_bytes());
    // 宣称超大宽高
    buf[18..22].copy_from_slice(&width.to_le_bytes());
    buf[22..26].copy_from_slice(&height.to_le_bytes());
    // 色彩平面数 = 1，色深 = 24bpp
    buf[26..28].copy_from_slice(&1u16.to_le_bytes());
    buf[28..30].copy_from_slice(&24u16.to_le_bytes());
    buf
}

#[test]
fn classify_text_and_startup_realtime_flag() {
    let snap = ClipboardSnapshot {
        change_count: 1,
        text: Some("你好 ZClip 剪贴板".to_string()),
        ..Default::default()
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
            ..Default::default()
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
            ..Default::default()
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
        is_concealed: true,
        ..Default::default()
    };
    assert!(classify_and_normalize(concealed_text, false).is_none());

    let concealed_img = ClipboardSnapshot {
        change_count: 5,
        image_rgba: Some(sample_rgba(4, 4)),
        is_concealed: true,
        ..Default::default()
    };
    assert!(classify_and_normalize(concealed_img, false).is_none());

    // 空内容与纯空白字符串必须抑制。
    for text in [None, Some(String::new()), Some("   \n\t  ".to_string())] {
        let empty = ClipboardSnapshot {
            change_count: 6,
            text,
            ..Default::default()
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
        ..Default::default()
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
            image_rgba: Some(bad_len),
            ..Default::default()
        },
        false
    )
    .is_none());
}

#[test]
fn multi_format_image_bytes_normalize_and_reject_oversized_or_malformed() {
    // 1. 验证 JPEG / BMP / PNG / GIF / WebP 均可解码并统一标准化为标准 PNG。
    for (name, fmt) in [
        ("PNG", ImageFormat::Png),
        ("JPEG", ImageFormat::Jpeg),
        ("BMP", ImageFormat::Bmp),
        ("GIF", ImageFormat::Gif),
        ("WebP", ImageFormat::WebP),
    ] {
        let raw = encode_sample_image(12, 9, fmt);
        let (png_bytes, width, height) = encode_image_bytes_to_png(&raw)
            .unwrap_or_else(|e| panic!("{name} 格式应成功标准化为 PNG: {e}"));
        assert_eq!(width, 12, "{name} 宽度应一致");
        assert_eq!(height, 9, "{name} 高度应一致");
        assert_eq!(
            &png_bytes[..8],
            b"\x89PNG\r\n\x1a\n",
            "{name} 输出应为合法 PNG"
        );
        let rgba = decode_png_to_rgba(&png_bytes).expect("标准化后的 PNG 应可无损解码回 RGBA");
        assert_eq!((rgba.width, rgba.height), (12, 9));
    }

    // 2. 空数据与畸形随机字节必须拒绝。
    assert!(matches!(
        encode_image_bytes_to_png(&[]),
        Err(ClipboardError::ImageCodec(_))
    ));
    assert!(matches!(
        encode_image_bytes_to_png(b"not-a-valid-image-payload"),
        Err(ClipboardError::ImageCodec(_))
    ));

    // 3. 宣称超大宽高（40000x40000）的畸形 BMP 头必须在完整解码前被直接拦截。
    let huge_bmp = forged_oversized_bmp_header(40_000, 40_000);
    assert!(
        matches!(
            encode_image_bytes_to_png(&huge_bmp),
            Err(ClipboardError::InvalidImageDimensions { .. })
        ),
        "超单边尺寸上限的畸形图像必须拒绝"
    );

    // 4. 虽单边未超 32768 但总像素超 1 亿（20000x20000 = 4 亿像素）的畸形头也必须拦截。
    let huge_pixels_bmp = forged_oversized_bmp_header(20_000, 20_000);
    assert!(
        matches!(
            encode_image_bytes_to_png(&huge_pixels_bmp),
            Err(ClipboardError::InvalidImageDimensions { .. })
        ),
        "超总像素上限的畸形图像必须拒绝"
    );

    // 5. 超过 32 MiB 硬体积上限的输入必须返回 PayloadTooLarge。
    let oversized = vec![0u8; MAX_CLIPBOARD_PNG_BYTES + 1];
    assert!(matches!(
        encode_image_bytes_to_png(&oversized),
        Err(ClipboardError::PayloadTooLarge { .. })
    ));
}

#[test]
fn app_blacklist_matching_and_default_password_managers() {
    let defaults: Vec<String> = DEFAULT_EXCLUDED_APPS
        .iter()
        .map(|s| (*s).to_string())
        .collect();

    // 默认密码管理器列表覆盖常见桌面密码工具，不区分大小写子串匹配。
    assert!(is_app_excluded(
        Some("1Password (com.1password.1password)"),
        &defaults
    ));
    assert!(is_app_excluded(Some("Bitwarden.exe"), &defaults));
    assert!(is_app_excluded(Some("KeePassXC"), &defaults));
    assert!(is_app_excluded(
        Some("Keychain Access (com.apple.keychainaccess)"),
        &defaults
    ));
    assert!(is_app_excluded(Some("Proton Pass Desktop"), &defaults));

    // 普通应用与未知来源不应被误拦截。
    assert!(!is_app_excluded(
        Some("Safari (com.apple.Safari)"),
        &defaults
    ));
    assert!(!is_app_excluded(Some("notepad.exe"), &defaults));
    assert!(!is_app_excluded(None, &defaults));
    assert!(!is_app_excluded(Some("   "), &defaults));

    // 黑名单中的空白条目必须被忽略，防止误伤全部应用。
    let with_empty = vec![
        "".to_string(),
        "   ".to_string(),
        "MySecretVault".to_string(),
    ];
    assert!(!is_app_excluded(Some("Code.exe"), &with_empty));
    assert!(is_app_excluded(Some("mysecretvault-app"), &with_empty));
}

#[test]
fn debug_format_never_leaks_clipboard_plaintext_or_file_paths() {
    let secret = "TOP_SECRET_CLIPBOARD_TOKEN_987654";
    let secret_path = "/Users/private/top_secret_salary_2026.pdf";
    let snap = ClipboardSnapshot {
        change_count: 9,
        text: Some(secret.to_string()),
        image_rgba: None,
        file_paths: vec![PathBuf::from(secret_path)],
        source_app: Some("Finder (com.apple.finder)".to_string()),
        is_concealed: false,
    };
    let rendered_snap = format!("{snap:?}");
    assert!(
        !rendered_snap.contains(secret),
        "ClipboardSnapshot Debug 输出严禁泄露剪贴板明文"
    );
    assert!(
        !rendered_snap.contains(secret_path),
        "ClipboardSnapshot Debug 输出严禁泄露完整文件路径"
    );
    assert!(rendered_snap.contains("file_count: 1"));
    assert!(rendered_snap.contains("Finder"));

    let evt = ClipboardWatchEvent {
        boot_id: "boot-debug".to_string(),
        change_count: 10,
        payload: Some(ClipboardPayload::text(secret, true)),
        file_paths: vec![PathBuf::from(secret_path)],
        is_startup: false,
        is_hidden_or_unsupported: false,
    };
    let rendered_evt = format!("{evt:?}");
    assert!(
        !rendered_evt.contains(secret),
        "ClipboardWatchEvent Debug 输出严禁泄露剪贴板明文"
    );
    assert!(
        !rendered_evt.contains(secret_path),
        "ClipboardWatchEvent Debug 输出严禁泄露完整文件路径"
    );
    assert!(rendered_evt.contains("file_count: 1"));
}

#[tokio::test]
async fn watcher_fast_change_count_skips_read_snapshot_when_unchanged() {
    let mock = Arc::new(MockClipboardBackend::new("boot-fast-path"));
    mock.simulate_copy_text("初始快路径内容");

    let config = WatcherConfig {
        active_interval_ms: 15,
        max_idle_interval_ms: 45,
        idle_step_ms: 15,
        idle_ticks_before_backoff: 2,
        channel_capacity: 16,
        emit_startup_snapshot: true,
        ..Default::default()
    };

    let (watcher, mut rx) = ClipboardWatcher::start(Arc::clone(&mock), config);

    // 1. 启动采集执行一次读取。
    let first = timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("等待启动事件超时")
        .expect("事件通道不应提前关闭");
    assert_eq!(first.change_count, 1);

    // 2. 清零计数后在多个空闲周期内等待：fast_change_count 持续探测，但 read_snapshot 必须严格为 0 次。
    mock.reset_read_count();
    mock.reset_fast_check_count();
    tokio::time::sleep(Duration::from_millis(140)).await;
    assert!(
        mock.fast_check_count() >= 2,
        "空闲周期应调用 fast_change_count 快路径探测"
    );
    assert_eq!(
        mock.read_count(),
        0,
        "原生序号未变化时绝不允许调用 read_snapshot"
    );

    // 3. 序号递增后仅触发一次 read_snapshot 并准确上报新内容。
    mock.simulate_copy_text("序号变化后的新内容");
    let second = timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("等待新事件超时")
        .expect("事件通道不应提前关闭");
    assert_eq!(
        second.payload.as_ref().and_then(|p| p.text.as_deref()),
        Some("序号变化后的新内容")
    );
    assert_eq!(mock.read_count(), 1, "单次变化应仅调用一次 read_snapshot");

    watcher.stop().await;
}

#[tokio::test]
async fn watcher_suppresses_concealed_and_hot_reloaded_excluded_apps() {
    let mock = Arc::new(MockClipboardBackend::new("boot-filter-1"));

    let config = WatcherConfig {
        active_interval_ms: 15,
        max_idle_interval_ms: 45,
        idle_step_ms: 15,
        idle_ticks_before_backoff: 2,
        channel_capacity: 16,
        emit_startup_snapshot: false,
        ..Default::default()
    };

    let (watcher, mut rx) = ClipboardWatcher::start(Arc::clone(&mock), config);
    // 等待启动基线建立。
    tokio::time::sleep(Duration::from_millis(40)).await;

    // 1. 系统标记隐藏项（is_concealed = true）必须被静默抑制，payload 为空且标记 hidden。
    mock.simulate_copy_concealed("password-from-system-concealed");
    let concealed_evt = timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("等待隐藏抑制事件超时")
        .expect("通道不应关闭");
    assert!(concealed_evt.payload.is_none());
    assert!(concealed_evt.file_paths.is_empty());
    assert!(concealed_evt.is_hidden_or_unsupported);

    // 2. 默认黑名单中的密码管理器（如 1Password）必须被静默抑制。
    mock.simulate_copy_text_from_app("otp-123456", "1Password (com.1password.1password)");
    let blocked_default_evt = timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("等待默认黑名单抑制事件超时")
        .expect("通道不应关闭");
    assert!(blocked_default_evt.payload.is_none());
    assert!(blocked_default_evt.is_hidden_or_unsupported);

    // 3. 普通自定义应用当前未被排除，应正常采集。
    mock.simulate_copy_text_from_app("普通笔记文本", "PrivateNotes (com.example.privatenotes)");
    let allowed_evt = timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("等待放行事件超时")
        .expect("通道不应关闭");
    assert!(!allowed_evt.is_hidden_or_unsupported);
    assert_eq!(
        allowed_evt.payload.as_ref().and_then(|p| p.text.as_deref()),
        Some("普通笔记文本")
    );

    // 4. 热更新黑名单加入 `privatenotes` 后，再次从该应用复制文本与文件均立即被抑制。
    watcher.update_excluded_apps(vec!["privatenotes".to_string()]);
    assert_eq!(watcher.excluded_apps(), vec!["privatenotes".to_string()]);

    mock.simulate_copy_text_from_app(
        "热更新后的私密笔记",
        "PrivateNotes (com.example.privatenotes)",
    );
    let hot_blocked_text = timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("等待热更新文本抑制事件超时")
        .expect("通道不应关闭");
    assert!(hot_blocked_text.payload.is_none());
    assert!(hot_blocked_text.is_hidden_or_unsupported);

    mock.simulate_copy_files_from_app(
        vec![PathBuf::from("/tmp/secret.key")],
        "PrivateNotes (com.example.privatenotes)",
    );
    let hot_blocked_files = timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("等待热更新文件抑制事件超时")
        .expect("通道不应关闭");
    assert!(hot_blocked_files.file_paths.is_empty());
    assert!(hot_blocked_files.is_hidden_or_unsupported);

    // 5. 热更新清空黑名单后，同应用恢复正常采集。
    watcher.update_excluded_apps(Vec::new());
    mock.simulate_copy_text_from_app(
        "解除拦截后的文本",
        "PrivateNotes (com.example.privatenotes)",
    );
    let unblocked_evt = timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("等待解除拦截事件超时")
        .expect("通道不应关闭");
    assert!(!unblocked_evt.is_hidden_or_unsupported);
    assert_eq!(
        unblocked_evt
            .payload
            .as_ref()
            .and_then(|p| p.text.as_deref()),
        Some("解除拦截后的文本")
    );

    watcher.stop().await;
}

#[tokio::test]
async fn watcher_file_capture_and_write_files_roundtrip() {
    let mock = Arc::new(MockClipboardBackend::new("boot-files-1"));
    let expected_paths = vec![
        PathBuf::from("/tmp/zclip-report.pdf"),
        PathBuf::from("/tmp/zclip-photo.jpg"),
    ];

    // 1. 验证 MockClipboardBackend::write_files 空列表拦截与成功写入递增 change_count。
    assert!(matches!(
        mock.write_files(&[]),
        Err(ClipboardError::InvalidPayload(_))
    ));

    let config = WatcherConfig {
        active_interval_ms: 15,
        max_idle_interval_ms: 45,
        idle_step_ms: 15,
        idle_ticks_before_backoff: 2,
        channel_capacity: 16,
        emit_startup_snapshot: false,
        ..Default::default()
    };

    let (watcher, mut rx) = ClipboardWatcher::start(Arc::clone(&mock), config);
    tokio::time::sleep(Duration::from_millis(40)).await;

    // 2. 模拟用户复制多个文件，验证监听器携带 file_paths 上报且不标记为不支持。
    mock.simulate_copy_files(expected_paths.clone());
    let captured = timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("等待文件复制事件超时")
        .expect("事件通道不应提前关闭");
    assert!(!captured.is_startup);
    assert!(!captured.is_hidden_or_unsupported);
    assert!(captured.payload.is_none());
    assert_eq!(captured.file_paths, expected_paths);

    // 3. 验证通过 write_files 写回文件列表会记录历史、递增序号并可被重新读取。
    let restored_paths = vec![PathBuf::from("/tmp/restored-archive.zip")];
    mock.write_files(&restored_paths)
        .expect("write_files 应成功写入文件列表");
    assert_eq!(mock.written_files(), vec![restored_paths.clone()]);

    let written_evt = timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("等待 write_files 后变更事件超时")
        .expect("事件通道不应提前关闭");
    assert_eq!(written_evt.file_paths, restored_paths);
    assert!(!written_evt.is_hidden_or_unsupported);

    watcher.stop().await;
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
        ..Default::default()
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
        ..Default::default()
    };

    let (watcher, _rx) =
        ClipboardWatcher::start_with_pause_flag(Arc::clone(&mock), config, Arc::clone(&paused));
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(mock.read_count(), 0, "以暂停态启动期间读取次数必须为 0");
    watcher.stop().await;
}
