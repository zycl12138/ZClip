//! `zclip-cli` 端到端集成与命令行测试套件。
//!
//! 约束与覆盖范围：
//! - 零外部服务依赖，所有测试均使用带 `Drop` 自动清理的独立临时数据目录；
//! - 覆盖真实 `zclip` 二进制子进程调用与 `CliApp` 异步接口：
//!   1. `status` / `send-text`（纯文本、链接自动识别、stdin `-`）/ `history`（筛选、搜索、JSON）/ `get`（完整 ID、唯一前缀、PNG 导出）；
//!   2. `send-file`（> 512 KiB 多分块文件）-> `get --out` 逐字节还原校验 + 密文仓与数据库零明文扫描；
//!   3. `pin` / `unpin` / `delete` / `clear`（默认保留收藏 vs `--all`）/ `prune`（验证同步回收孤立密文分块）；
//!   4. `pause` / `resume` / `members` / `remove` / `approve` / `exit-group`；
//!   5. 真实局域网回环 TLS 1.3 `pair-invite` <-> `pair-join` 双签配对与 `sync` 优雅退出；
//!   6. 中转配置脱敏检查（确保日志与 `Debug` 绝不泄露中转密码）。

use std::fs;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use tokio::sync::oneshot;
use zclip_cli::app::{
    CliApp, CliConfig, HistoryItemView, MembersReport, RelayConfig, StatusReport,
};
use zclip_crypto::identity::DeviceKeyMaterial;
use zclip_crypto::random_bytes;
use zclip_protocol::delivery::{ClipboardPayload, ContentKind};
use zclip_protocol::membership::MembershipRecord;
use zclip_protocol::types::EventId;

/// 独立临时测试目录守卫，离开作用域时自动清理全部测试文件。
struct TempDirGuard(PathBuf);

impl TempDirGuard {
    /// 创建带随机后缀的独立临时目录。
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "zclip_cli_e2e_{label}_{}",
            hex::encode(random_bytes::<6>())
        ));
        fs::create_dir_all(&dir).expect("创建测试临时目录应成功");
        Self(dir)
    }

    /// 返回目录路径引用。
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// 调用已编译的 `zclip` 命令行二进制（隔离环境变量并指定独立 `--data-dir`，支持跨机测试通过 `ZCLIP_TEST_BIN` 指定路径）。
fn run_zclip(data_dir: &Path, args: &[&str], stdin_data: Option<&[u8]>) -> Output {
    let bin =
        std::env::var("ZCLIP_TEST_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_zclip").to_string());
    let mut cmd = Command::new(bin);
    cmd.env_remove("ZCLIP_DATA_DIR")
        .env_remove("ZCLIP_RELAY_URL")
        .env_remove("ZCLIP_RELAY_PASSWORD")
        .arg("--data-dir")
        .arg(data_dir)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }

    let mut child = cmd.spawn().expect("启动 zclip 二进制应成功");
    if let Some(bytes) = stdin_data {
        let mut stdin = child.stdin.take().expect("获取子进程 stdin 应成功");
        stdin.write_all(bytes).expect("写入子进程 stdin 应成功");
    }
    child
        .wait_with_output()
        .expect("等待 zclip 子进程退出应成功")
}

/// 断言子进程执行成功并返回 UTF-8 标准输出。
fn assert_ok_stdout(output: &Output) -> String {
    assert!(
        output.status.success(),
        "命令应成功退出，stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout.clone()).expect("stdout 应为合法 UTF-8")
}

/// 递归扫描目录下全部普通文件，断言不包含给定敏感明文字节片段。
fn assert_dir_contains_no_plaintext(dir: &Path, marker: &[u8]) {
    if !dir.exists() {
        return;
    }
    for entry in fs::read_dir(dir).expect("遍历目录应成功").flatten() {
        let path = entry.path();
        if path.is_dir() {
            assert_dir_contains_no_plaintext(&path, marker);
        } else if path.is_file() {
            let raw = fs::read(&path).expect("读取磁盘文件应成功");
            assert!(
                !raw.windows(marker.len()).any(|w| w == marker),
                "磁盘文件 {} 绝不能包含敏感明文片段",
                path.display()
            );
        }
    }
}

/// 验证 `status`、`send-text`（纯文本/链接/stdin）、`history`（筛选/搜索/JSON）与 `get`（完整 ID 与前缀匹配）。
#[test]
fn cli_status_send_text_history_and_get_prefix() {
    let tmp = TempDirGuard::new("text_history_get");
    let data_dir = tmp.path().join("data");

    // 1. 冷启动 status --json。
    let out = run_zclip(&data_dir, &["status", "--json"], None);
    let initial: StatusReport =
        serde_json::from_str(&assert_ok_stdout(&out)).expect("status JSON 应合法");
    assert_eq!(initial.active_member_count, 1);
    assert_eq!(initial.quarantined_member_count, 0);
    assert_eq!(initial.history_count, 0);
    assert_eq!(initial.file_vault_bytes, 0);
    assert!(!initial.paused);

    // 2. 发送纯文本、HTTP 链接与通过 `-` 从 stdin 读入的文本。
    let text_secret = "ZCLIP_CLI_TEXT_SECRET_ALPHA_2026";
    let link_url = "https://zclip.example.org/v2/cli";
    let stdin_text = "来自标准输入的多行正文\n第二行测试内容";

    assert_ok_stdout(&run_zclip(&data_dir, &["send-text", text_secret], None));
    assert_ok_stdout(&run_zclip(&data_dir, &["send-text", link_url], None));
    assert_ok_stdout(&run_zclip(
        &data_dir,
        &["send-text", "-"],
        Some(stdin_text.as_bytes()),
    ));

    // 确认 SQLite 磁盘文件零明文泄露。
    assert_dir_contains_no_plaintext(&data_dir, text_secret.as_bytes());
    assert_dir_contains_no_plaintext(&data_dir, link_url.as_bytes());

    // 3. history --json 检查总数与自动识别类型。
    let all_json = assert_ok_stdout(&run_zclip(
        &data_dir,
        &["history", "--limit", "10", "--json"],
        None,
    ));
    let items: Vec<HistoryItemView> = serde_json::from_str(&all_json).expect("history JSON 应合法");
    assert_eq!(items.len(), 3);

    // 按 --kind link 筛选。
    let link_json = assert_ok_stdout(&run_zclip(
        &data_dir,
        &["history", "--kind", "link", "--json"],
        None,
    ));
    let link_items: Vec<HistoryItemView> =
        serde_json::from_str(&link_json).expect("link history JSON 应合法");
    assert_eq!(link_items.len(), 1);
    assert_eq!(link_items[0].kind, ContentKind::Link);
    let link_id = link_items[0].event_id.clone();

    // 按 --search 大小写无关关键字搜索。
    let search_json = assert_ok_stdout(&run_zclip(
        &data_dir,
        &["history", "--search", "secret_alpha", "--json"],
        None,
    ));
    let search_items: Vec<HistoryItemView> =
        serde_json::from_str(&search_json).expect("search history JSON 应合法");
    assert_eq!(search_items.len(), 1);
    assert_eq!(search_items[0].kind, ContentKind::Text);
    let text_id = search_items[0].event_id.clone();

    // 4. get 支持完整 ID 与短前缀精确输出原文（管道模式无额外换行污染）。
    let full_got = assert_ok_stdout(&run_zclip(&data_dir, &["get", &link_id], None));
    assert_eq!(full_got, link_url);

    let prefix = &text_id[..8];
    let prefix_got = assert_ok_stdout(&run_zclip(&data_dir, &["get", prefix], None));
    assert_eq!(prefix_got, text_secret);

    let stdin_item = items
        .iter()
        .find(|i| i.event_id != link_id && i.event_id != text_id)
        .expect("应存在 stdin 写入条目");
    let stdin_got = assert_ok_stdout(&run_zclip(
        &data_dir,
        &["get", &stdin_item.event_id[..10]],
        None,
    ));
    assert_eq!(stdin_got, stdin_text);

    // status 历史计数应更新为 3。
    let after: StatusReport = serde_json::from_str(&assert_ok_stdout(&run_zclip(
        &data_dir,
        &["status", "--json"],
        None,
    )))
    .expect("status JSON 应合法");
    assert_eq!(after.history_count, 3);
}

/// 验证 >512 KiB 多分块文件发送、密文仓零明文落盘与 `get --out` 逐字节无损还原。
#[test]
fn cli_send_file_multichunk_zero_plaintext_and_materialize() {
    let tmp = TempDirGuard::new("file_vault");
    let data_dir = tmp.path().join("data");
    let src_dir = tmp.path().join("src");
    let out_dir = tmp.path().join("restored");
    fs::create_dir_all(&src_dir).expect("创建源文件目录应成功");

    // 构造 640 KiB（3 个 256 KiB 分块）含明显敏感特征码的测试文件。
    let marker = b"ZCLIP_FILE_CHUNK_CONFIDENTIAL_PAYLOAD_9876543210";
    let mut payload = Vec::with_capacity(640 * 1024);
    while payload.len() < 640 * 1024 {
        payload.extend_from_slice(marker);
    }
    let src_file = src_dir.join("归档报文.bin");
    fs::write(&src_file, &payload).expect("写入源测试文件应成功");

    let send_out = assert_ok_stdout(&run_zclip(
        &data_dir,
        &["send-file", src_file.to_str().unwrap()],
        None,
    ));
    assert!(
        send_out.contains("3 个分块"),
        "输出应包含分块摘要: {send_out}"
    );

    // 核查 status 报告的密文仓磁盘占用大于 640 KiB。
    let status: StatusReport = serde_json::from_str(&assert_ok_stdout(&run_zclip(
        &data_dir,
        &["status", "--json"],
        None,
    )))
    .expect("status JSON 应合法");
    assert_eq!(status.history_count, 1);
    assert!(
        status.file_vault_bytes > 640 * 1024,
        "密文仓磁盘占用应大于源文件大小"
    );

    // 扫描 blobs/ 密文仓与整个数据目录，确保零明文落盘。
    assert_dir_contains_no_plaintext(&data_dir.join("blobs"), marker);
    assert_dir_contains_no_plaintext(&data_dir, marker);

    // 通过 history --kind file 取得事件 ID，并用短前缀执行 get --out 还原。
    let hist_json = assert_ok_stdout(&run_zclip(
        &data_dir,
        &["history", "--kind", "file", "--json"],
        None,
    ));
    let items: Vec<HistoryItemView> =
        serde_json::from_str(&hist_json).expect("history JSON 应合法");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].file_count, 1);
    assert_eq!(items[0].total_file_bytes, payload.len() as u64);

    let event_prefix = &items[0].event_id[..10];
    let get_out = assert_ok_stdout(&run_zclip(
        &data_dir,
        &["get", event_prefix, "--out", out_dir.to_str().unwrap()],
        None,
    ));
    assert!(
        get_out.contains("归档报文.bin"),
        "输出应列出还原路径: {get_out}"
    );

    let restored_file = out_dir.join("归档报文.bin");
    assert_eq!(
        fs::read(&restored_file).expect("读取还原文件应成功"),
        payload,
        "流式解密还原文件内容必须与源文件逐字节一致"
    );
}

/// 验证 `pin` / `unpin` / `clear`（默认保留收藏 vs `--all`）/ `prune`（含孤立密文分块 GC）。
#[test]
fn cli_pin_unpin_clear_and_prune_gc() {
    let tmp = TempDirGuard::new("pin_clear_prune");
    let data_dir = tmp.path().join("data");
    let src_file = tmp.path().join("large_blob.dat");
    fs::write(&src_file, vec![0x5Au8; 600 * 1024]).expect("创建测试文件应成功");

    // 写入 2 条文本 + 1 条大文件。
    assert_ok_stdout(&run_zclip(
        &data_dir,
        &["send-text", "第一条普通文本"],
        None,
    ));
    assert_ok_stdout(&run_zclip(
        &data_dir,
        &["send-text", "第二条待收藏文本"],
        None,
    ));
    assert_ok_stdout(&run_zclip(
        &data_dir,
        &["send-file", src_file.to_str().unwrap()],
        None,
    ));

    let items: Vec<HistoryItemView> = serde_json::from_str(&assert_ok_stdout(&run_zclip(
        &data_dir,
        &["history", "--json"],
        None,
    )))
    .expect("history JSON 应合法");
    assert_eq!(items.len(), 3);

    let pinned_target = items
        .iter()
        .find(|i| i.preview_summary.contains("待收藏"))
        .expect("应找到待收藏条目");

    // 1. 收藏该条目并验证 --pinned 筛选仅命中 1 条。
    assert_ok_stdout(&run_zclip(
        &data_dir,
        &["pin", &pinned_target.event_id[..10]],
        None,
    ));
    let pinned_only: Vec<HistoryItemView> = serde_json::from_str(&assert_ok_stdout(&run_zclip(
        &data_dir,
        &["history", "--pinned", "--json"],
        None,
    )))
    .expect("pinned history JSON 应合法");
    assert_eq!(pinned_only.len(), 1);
    assert!(pinned_only[0].pinned);
    assert_eq!(pinned_only[0].event_id, pinned_target.event_id);

    // 2. prune --max-items 0 应删除全部未收藏条目（含文件条目）并自动回收全部 3 个密文分块。
    let prune_out = assert_ok_stdout(&run_zclip(&data_dir, &["prune", "--max-items", "0"], None));
    assert!(
        prune_out.contains("释放 2 条历史") && prune_out.contains("回收 3 个孤立密文分块"),
        "prune 输出应反映释放条数与回收分块数: {prune_out}"
    );

    let after_prune: StatusReport = serde_json::from_str(&assert_ok_stdout(&run_zclip(
        &data_dir,
        &["status", "--json"],
        None,
    )))
    .expect("status JSON 应合法");
    assert_eq!(after_prune.history_count, 1, "收藏项在 prune 后应完整保留");
    assert_eq!(
        after_prune.file_vault_bytes, 0,
        "孤立密文分块应全部回收归零"
    );

    // 3. 再新增一条普通文本，测试默认 clear 保留收藏项。
    assert_ok_stdout(&run_zclip(&data_dir, &["send-text", "临时文本条目"], None));
    assert_ok_stdout(&run_zclip(&data_dir, &["clear"], None));
    let after_clear: Vec<HistoryItemView> = serde_json::from_str(&assert_ok_stdout(&run_zclip(
        &data_dir,
        &["history", "--json"],
        None,
    )))
    .expect("history JSON 应合法");
    assert_eq!(after_clear.len(), 1);
    assert_eq!(after_clear[0].event_id, pinned_target.event_id);

    // 4. 验证 delete 按短前缀删除单条历史。
    let deletable_out = assert_ok_stdout(&run_zclip(
        &data_dir,
        &["send-text", "待单条删除文本"],
        None,
    ));
    assert!(deletable_out.contains("已入库"));
    let before_del: Vec<HistoryItemView> = serde_json::from_str(&assert_ok_stdout(&run_zclip(
        &data_dir,
        &["history", "--search", "待单条删除", "--json"],
        None,
    )))
    .expect("history JSON 应合法");
    assert_eq!(before_del.len(), 1);
    assert_ok_stdout(&run_zclip(
        &data_dir,
        &["delete", &before_del[0].event_id[..10]],
        None,
    ));
    let after_del: Vec<HistoryItemView> = serde_json::from_str(&assert_ok_stdout(&run_zclip(
        &data_dir,
        &["history", "--search", "待单条删除", "--json"],
        None,
    )))
    .expect("history JSON 应合法");
    assert!(after_del.is_empty());

    // 5. 取消收藏后再次重新收藏，验证 clear --all 连同收藏项一并清空。
    assert_ok_stdout(&run_zclip(
        &data_dir,
        &["unpin", &pinned_target.event_id[..10]],
        None,
    ));
    let none_pinned: Vec<HistoryItemView> = serde_json::from_str(&assert_ok_stdout(&run_zclip(
        &data_dir,
        &["history", "--pinned", "--json"],
        None,
    )))
    .expect("pinned history JSON 应合法");
    assert!(none_pinned.is_empty());

    assert_ok_stdout(&run_zclip(
        &data_dir,
        &["pin", &pinned_target.event_id],
        None,
    ));
    assert_ok_stdout(&run_zclip(&data_dir, &["clear", "--all"], None));
    let empty: Vec<HistoryItemView> = serde_json::from_str(&assert_ok_stdout(&run_zclip(
        &data_dir,
        &["history", "--json"],
        None,
    )))
    .expect("history JSON 应合法");
    assert!(empty.is_empty());
}

/// 验证 `pause` / `resume` / `members` / `exit-group` 及退组保留历史不变量。
#[test]
fn cli_pause_resume_members_and_exit_group() {
    let tmp = TempDirGuard::new("pause_members_exit");
    let data_dir = tmp.path().join("data");

    assert_ok_stdout(&run_zclip(
        &data_dir,
        &["send-text", "退组后必须保留的历史"],
        None,
    ));

    // 1. 暂停同步后禁止发送文本。
    assert_ok_stdout(&run_zclip(&data_dir, &["pause"], None));
    let status_paused: StatusReport = serde_json::from_str(&assert_ok_stdout(&run_zclip(
        &data_dir,
        &["status", "--json"],
        None,
    )))
    .expect("status JSON 应合法");
    assert!(status_paused.paused);

    let failed_send = run_zclip(&data_dir, &["send-text", "暂停期间不允许写入"], None);
    assert!(
        !failed_send.status.success(),
        "暂停状态下 send-text 必须返回失败"
    );

    // 2. 恢复同步后允许正常发送。
    assert_ok_stdout(&run_zclip(&data_dir, &["resume"], None));
    assert_ok_stdout(&run_zclip(
        &data_dir,
        &["send-text", "恢复同步后写入"],
        None,
    ));

    // 3. members --json 与 exit-group 退组重置单机组（历史完整保留）。
    let before_members: MembersReport = serde_json::from_str(&assert_ok_stdout(&run_zclip(
        &data_dir,
        &["members", "--json"],
        None,
    )))
    .expect("members JSON 应合法");
    assert_eq!(before_members.active_members.len(), 1);
    assert!(before_members.active_members[0].is_self);

    assert_ok_stdout(&run_zclip(&data_dir, &["exit-group"], None));

    let after_members: MembersReport = serde_json::from_str(&assert_ok_stdout(&run_zclip(
        &data_dir,
        &["members", "--json"],
        None,
    )))
    .expect("members JSON 应合法");
    assert_ne!(
        before_members.self_membership_id,
        after_members.self_membership_id
    );
    assert_ne!(before_members.group_short_id, after_members.group_short_id);

    let after_status: StatusReport = serde_json::from_str(&assert_ok_stdout(&run_zclip(
        &data_dir,
        &["status", "--json"],
        None,
    )))
    .expect("status JSON 应合法");
    assert_eq!(
        after_status.history_count, 2,
        "退组后本地历史必须 100% 保留"
    );
}

/// 验证真实局域网回环 TLS 1.3 `pair-invite` <-> `pair-join`、`remove`、`approve`、图片导出与中转脱敏。
#[tokio::test]
async fn app_lan_pairing_member_management_image_export_and_redaction() {
    let tmp = TempDirGuard::new("lan_pair_and_mgmt");
    let inviter_dir = tmp.path().join("inviter");
    let invitee_dir = tmp.path().join("invitee");
    let export_dir = tmp.path().join("img_export");

    let inviter = CliApp::open(CliConfig {
        data_dir: inviter_dir,
        relay: Some(RelayConfig {
            url: "https://relay.example.invalid".to_string(),
            password: "SUPER_SECRET_RELAY_PW_NEVER_LOG".to_string(),
        }),
        device_name: Some("CLI-Inviter".to_string()),
    })
    .expect("初始化邀请方 CliApp 应成功");
    let invitee = CliApp::open(CliConfig {
        data_dir: invitee_dir,
        relay: None,
        device_name: Some("CLI-Invitee".to_string()),
    })
    .expect("初始化被邀请方 CliApp 应成功");

    // 校验 RelayConfig Debug 严格脱敏，绝不泄露密码。
    let debug_str = format!(
        "{:?}",
        RelayConfig {
            url: "https://relay.example.invalid".to_string(),
            password: "SUPER_SECRET_RELAY_PW_NEVER_LOG".to_string(),
        }
    );
    assert!(!debug_str.contains("SUPER_SECRET_RELAY_PW_NEVER_LOG"));
    assert!(debug_str.contains("[REDACTED]"));

    // 1. 真实局域网回环 TLS 1.3 双签配对。
    let (code_tx, code_rx) = oneshot::channel::<String>();
    let code_tx_slot = std::sync::Mutex::new(Some(code_tx));
    let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

    let invite_fut = inviter.pair_invite(
        15,
        loopback,
        move |info| {
            assert_eq!(info.short_code.len(), 6);
            if let Some(tx) = code_tx_slot.lock().unwrap().take() {
                let _ = tx.send(info.invite_code.clone());
            }
        },
        std::future::pending::<()>(),
    );
    let join_fut = async {
        let code = code_rx.await.expect("应收到局域网配对邀请码");
        invitee.pair_join(&code, loopback).await
    };

    let (inviter_res, invitee_res) = tokio::join!(invite_fut, join_fut);
    let inviter_done = inviter_res.expect("邀请方应成功完成配对");
    let invitee_done = invitee_res.expect("被邀请方应成功加入同步组");
    assert_eq!(inviter_done.active_member_count, 2);
    assert_eq!(invitee_done.active_member_count, 2);
    assert_eq!(inviter_done.group_short_id, invitee_done.group_short_id);
    assert_eq!(
        inviter_done.peer_membership_id,
        invitee_done.assigned_membership_id
    );

    // 2. 验证并发冲突隔离成员的 `approve` 流程：
    //    在被移除前并发由 invitee 邀请设备 C，但 inviter 抢先移除 invitee（deps 未包含 C 的 Add），
    //    随后合并 C 的 Add 触发安全隔离，再由 inviter 执行 approve 转正。
    let inviter_members_before = inviter.list_members().expect("读取成员列表应成功");
    assert_eq!(inviter_members_before.active_members.len(), 2);

    let c_keys = DeviceKeyMaterial::generate();
    let group_id = inviter.engine().current_group_id().unwrap();
    let invitee_mid = invitee.engine().self_membership_id().unwrap();
    let pre_remove_deps = inviter.engine().active_group_state().unwrap().next_deps();
    let concurrent_add_c = MembershipRecord::create_add(
        group_id,
        invitee_mid,
        invitee.engine().key_material(),
        &c_keys,
        "CLI-Device-C",
        pre_remove_deps,
        1_700_000_001_000,
    )
    .expect("构造并发 Add 记录应成功");
    let c_mid = match &concurrent_add_c {
        MembershipRecord::Add(a) => a.membership_id,
        _ => unreachable!(),
    };

    // inviter 移除 invitee（支持短前缀解析），然后合并并发到达的 C 的 Add。
    let removed = inviter
        .remove_member(&invitee_mid.to_hex()[..10])
        .await
        .expect("移除 invitee 应成功");
    assert_eq!(removed.active_member_count, 1);

    inviter
        .engine()
        .merge_membership_records(std::slice::from_ref(&concurrent_add_c))
        .expect("合并并发邀请记录应进入隔离列表");

    let with_quarantined = inviter.list_members().expect("读取含隔离成员列表应成功");
    assert_eq!(with_quarantined.quarantined_members.len(), 1);
    assert_eq!(
        with_quarantined.quarantined_members[0].membership_id,
        c_mid.to_hex()
    );

    // inviter 审批隔离成员 C 转正（支持前缀）。
    let approved = inviter
        .approve_member(&c_mid.to_hex()[..10])
        .await
        .expect("审批隔离成员应成功");
    assert_eq!(approved.active_member_count, 2);
    assert_eq!(approved.quarantined_member_count, 0);

    // 3. 验证 PNG 图片历史记录可通过 get_item 导出到 --out 目录。
    let png_bytes = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00];
    let img_event_id = EventId::random();
    inviter
        .engine()
        .publish_local_payload(
            img_event_id,
            ClipboardPayload::image_png(png_bytes.clone(), 16, 16, false),
        )
        .expect("写入图片历史应成功");
    let got_img = inviter
        .get_item(&img_event_id.to_hex()[..10], &export_dir)
        .await
        .expect("导出图片应成功");
    match got_img {
        zclip_cli::app::GetItemOutcome::ImageExported {
            path,
            width,
            height,
            bytes,
            ..
        } => {
            assert_eq!(width, 16);
            assert_eq!(height, 16);
            assert_eq!(bytes, png_bytes.len());
            assert_eq!(fs::read(path).expect("读取导出 PNG 应成功"), png_bytes);
        }
        other => panic!("期望 ImageExported，实际: {other:?}"),
    }

    // 4. 验证 `sync_watch` 收到关闭信号后优雅退出不泄漏。
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let watch_task = tokio::spawn(async move {
        invitee
            .sync_watch(1, async {
                let _ = stop_rx.await;
            })
            .await
    });
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    let _ = stop_tx.send(());
    let watch_report = watch_task
        .await
        .expect("sync_watch 协程应正常结束")
        .expect("sync_watch 应优雅退出");
    assert_eq!(watch_report.security_blocked, 0);
}

/// 验证 CLI 未配置环境变量时自动只读解密桌面端 `settings.cbor` 并复用中转与 P2P 配置。
#[test]
fn cli_auto_loads_desktop_encrypted_settings_cbor() {
    use serde::Serialize;
    use zclip_cli::settings_reader::{
        DESKTOP_SETTINGS_AAD, DESKTOP_SETTINGS_FILE, DESKTOP_SETTINGS_PURPOSE,
    };
    use zclip_crypto::canonical::to_canonical_cbor;
    use zclip_crypto::e2ee::LocalStorageCipher;

    #[derive(Serialize)]
    struct FakeDesktopSettings {
        version: u64,
        device_name: String,
        relay_server_url: Option<String>,
        relay_password: Option<String>,
        p2p_enabled: bool,
        stun_servers: Vec<String>,
    }

    let tmp = TempDirGuard::new("desktop_settings_reuse");
    let data_dir = tmp.path().join("shared_data");
    fs::create_dir_all(&data_dir).unwrap();

    // 先生成同一份设备身份密钥，模拟桌面端写入加密 settings.cbor。
    let keys = DeviceKeyMaterial::load_or_create(&data_dir.join("identity.key")).unwrap();
    let cipher =
        LocalStorageCipher::derive(keys.storage_master_key(), DESKTOP_SETTINGS_PURPOSE).unwrap();
    let mock_settings = FakeDesktopSettings {
        version: 1,
        device_name: "Desktop-Shared".to_string(),
        relay_server_url: Some("https://relay.desktop.example:8787".to_string()),
        relay_password: Some("DESKTOP_ENCRYPTED_PW_SECRET".to_string()),
        p2p_enabled: false,
        stun_servers: vec!["stun.custom.example:3478".to_string()],
    };
    let enc = cipher
        .encrypt(
            &to_canonical_cbor(&mock_settings).unwrap(),
            DESKTOP_SETTINGS_AAD,
        )
        .unwrap();
    fs::write(data_dir.join(DESKTOP_SETTINGS_FILE), enc).unwrap();

    // 1. 不显式传 relay 时自动只读加载 settings.cbor。
    let app = CliApp::open(CliConfig::with_data_dir(&data_dir)).expect("打开 CliApp 应成功");
    let status = app.status().expect("status 应成功");
    assert!(status.relay_configured, "应自动复用桌面端加密中转配置");
    let relay = app.relay_config().expect("应加载到中转配置");
    assert_eq!(relay.url, "https://relay.desktop.example:8787");
    assert_eq!(relay.password, "DESKTOP_ENCRYPTED_PW_SECRET");
    assert!(!app.p2p_enabled());
    assert_eq!(
        app.stun_servers(),
        &["stun.custom.example:3478".to_string()]
    );

    // 2. 显式传入 relay（对应环境变量）优先覆盖桌面端 settings.cbor。
    let override_app = CliApp::open(CliConfig {
        data_dir: data_dir.clone(),
        relay: Some(RelayConfig {
            url: "https://relay.env.override".to_string(),
            password: "ENV_OVERRIDE_PW".to_string(),
        }),
        device_name: None,
    })
    .expect("显式覆盖中转打开应成功");
    assert_eq!(
        override_app.relay_config().unwrap().url,
        "https://relay.env.override"
    );
}

/// 验证 `delete` 与 `clear` 同步回收孤立加密文件分块并清理 `event_blobs`。
#[tokio::test]
async fn cli_delete_and_clear_reclaim_orphaned_file_chunks() {
    let tmp = TempDirGuard::new("delete_clear_gc");
    let data_dir = tmp.path().join("data");
    let file_a = tmp.path().join("chunk_a.bin");
    let file_b = tmp.path().join("chunk_b.bin");
    fs::write(&file_a, vec![0x11u8; 320 * 1024]).unwrap();
    fs::write(&file_b, vec![0x22u8; 320 * 1024]).unwrap();

    let app = CliApp::open(CliConfig::with_data_dir(&data_dir)).unwrap();
    let rep_a = app.send_files(&[file_a], false).await.unwrap();
    let rep_b = app.send_files(&[file_b], false).await.unwrap();

    let usage_both = app.status().unwrap().file_vault_bytes;
    assert!(usage_both > 640 * 1024);

    // 删除文件 A 后，孤立密文分块应被立即回收一半左右。
    app.delete_item(&rep_a.event_id[..10]).unwrap();
    let usage_after_delete = app.status().unwrap().file_vault_bytes;
    assert!(
        usage_after_delete < usage_both && usage_after_delete > 0,
        "delete 后应立即回收文件 A 的孤立密文分块: before={usage_both}, after={usage_after_delete}"
    );

    // 收藏文件 B，默认 clear 保留文件 B 的分块，clear --all 后应彻底归零。
    app.set_pinned(&rep_b.event_id, true).unwrap();
    app.clear_history(false).unwrap();
    assert_eq!(app.status().unwrap().file_vault_bytes, usage_after_delete);

    app.clear_history(true).unwrap();
    assert_eq!(
        app.status().unwrap().file_vault_bytes,
        0,
        "clear --all 后密文仓占用应归零"
    );
}

/// 验证局域网跨设备文件分块拉取还原与 `remove_member` / `exit_group` 成员变更主动广播。
#[tokio::test]
async fn cli_lan_file_chunk_fetch_and_membership_broadcast() {
    use std::sync::Arc;
    use zclip_core::PeerDispatchError;
    use zclip_net::{file_chunk_handler_from_vault, LanHandlers, LanNode};
    use zclip_storage::{EncryptedFileVault, Store};

    let tmp = TempDirGuard::new("lan_file_and_broadcast");
    let a = CliApp::open(CliConfig {
        data_dir: tmp.path().join("dev_a"),
        relay: None,
        device_name: Some("CLI-A".to_string()),
    })
    .unwrap();
    let b = CliApp::open(CliConfig {
        data_dir: tmp.path().join("dev_b"),
        relay: None,
        device_name: Some("CLI-B".to_string()),
    })
    .unwrap();

    // 1. A 与 B 完成真实局域网回环双签配对。
    let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let (tx, rx) = oneshot::channel::<String>();
    let tx_slot = std::sync::Mutex::new(Some(tx));
    let (a_res, b_res) = tokio::join!(
        a.pair_invite(
            15,
            loopback,
            move |info| {
                if let Some(s) = tx_slot.lock().unwrap().take() {
                    let _ = s.send(info.invite_code.clone());
                }
            },
            std::future::pending::<()>(),
        ),
        async {
            let code = rx.await.unwrap();
            b.pair_join(&code, loopback).await
        }
    );
    a_res.unwrap();
    b_res.unwrap();

    // 2. A 流式加密发送 600 KiB 文件，将元数据信封投递给 B（此时 B 本地 blobs/ 为空）。
    let src_file = tmp.path().join("cross_device.dat");
    let raw_bytes: Vec<u8> = (0..(600 * 1024)).map(|i| (i % 251) as u8).collect();
    fs::write(&src_file, &raw_bytes).unwrap();
    let sent = a.send_files(&[src_file], false).await.unwrap();
    let sent_eid = EventId::from_hex(&sent.event_id).unwrap();

    let blob = a
        .engine()
        .store()
        .get_event_blob(&sent_eid)
        .unwrap()
        .expect("A 应已生成共享加密事件包");
    let env = zclip_protocol::delivery::EncryptedEnvelope {
        descriptor: blob.descriptor,
        ciphertext_body: blob.ciphertext_body,
    };
    b.engine()
        .receive_envelope(&env, false)
        .expect("B 应接收加密文件元数据信封");
    assert_eq!(
        b.status().unwrap().file_vault_bytes,
        0,
        "此时 B 本地尚未持有分块"
    );

    // 3. 在 A 侧挂载 file_chunk_handler_from_vault 启动局域网 TLS 监听，B 调用 get_item 自动拉取分块并校验还原。
    let a_keys =
        Arc::new(DeviceKeyMaterial::load_or_create(&a.data_dir().join("identity.key")).unwrap());
    let a_vault = Arc::new(EncryptedFileVault::open(a.data_dir().join("blobs")).unwrap());
    let a_mid = a.engine().self_membership_id().unwrap();
    let a_eng = Arc::clone(a.engine());
    let a_lan = LanNode::bind(
        loopback,
        a_keys,
        a_mid,
        LanHandlers {
            on_envelope: Arc::new(move |e, bf| {
                a_eng
                    .receive_envelope(e, bf)
                    .map(|d| d.receipt)
                    .map_err(|err| PeerDispatchError::SecurityBlocked(err.to_string()))
            }),
            on_membership: None,
            on_cancel: None,
            on_file_chunk_request: Some(file_chunk_handler_from_vault(a_vault)),
        },
    )
    .await
    .unwrap();
    for peer in a
        .engine()
        .active_group_state()
        .unwrap()
        .peer_members(&a_mid)
    {
        a_lan.upsert_authorized_peer(peer.clone(), None);
    }

    let out_dir = tmp.path().join("b_restored");
    let outcome = b
        .get_item_with_peer_addr(&sent.event_id[..12], &out_dir, Some(a_lan.local_addr()))
        .await
        .expect("B 应通过局域网 TLS 自动拉取分块并还原文件");
    match outcome {
        zclip_cli::app::GetItemOutcome::FilesRestored {
            paths,
            total_size_bytes,
            ..
        } => {
            assert_eq!(total_size_bytes, raw_bytes.len() as u64);
            assert_eq!(paths.len(), 1);
            assert_eq!(fs::read(&paths[0]).unwrap(), raw_bytes);
        }
        other => panic!("期望 FilesRestored，实际 {other:?}"),
    }
    a_lan.shutdown().await;

    // 4. 在 B 侧监听成员变更广播，A 执行 remove_member_with_peer_addrs，验证 B 收到签名移除并自动重置单机组。
    let b_keys =
        Arc::new(DeviceKeyMaterial::load_or_create(&b.data_dir().join("identity.key")).unwrap());
    let b_mid = b.engine().self_membership_id().unwrap();
    let b_group_before = b.engine().current_group_id().unwrap();
    let b_eng_env = Arc::clone(b.engine());
    let b_eng_mem = Arc::clone(b.engine());
    let b_lan = LanNode::bind(
        loopback,
        b_keys,
        b_mid,
        LanHandlers {
            on_envelope: Arc::new(move |e, bf| {
                b_eng_env
                    .receive_envelope(e, bf)
                    .map(|d| d.receipt)
                    .map_err(|err| PeerDispatchError::SecurityBlocked(err.to_string()))
            }),
            on_membership: Some(Arc::new(move |_gid, recs| {
                b_eng_mem.merge_membership_records(recs).is_ok()
            })),
            on_cancel: None,
            on_file_chunk_request: None,
        },
    )
    .await
    .unwrap();
    for peer in b
        .engine()
        .active_group_state()
        .unwrap()
        .peer_members(&b_mid)
    {
        b_lan.upsert_authorized_peer(peer.clone(), None);
    }

    let remove_rep = a
        .remove_member_with_peer_addrs(&b_mid.to_hex(), &[(b_mid, b_lan.local_addr())])
        .await
        .expect("移除 B 并广播记录应成功");
    assert_eq!(remove_rep.broadcast_notified, 1, "应成功向 B 广播移除记录");
    assert_ne!(
        b.engine().current_group_id().unwrap(),
        b_group_before,
        "B 收到被移除签名记录后应自动重置为独立单机组"
    );
    b_lan.shutdown().await;

    // 5. 再将 A 与 C 配对，验证 A 执行 exit_group_with_peer_addrs 时主动将退组记录广播给原组成员 C。
    let c = CliApp::open(CliConfig {
        data_dir: tmp.path().join("dev_c"),
        relay: None,
        device_name: Some("CLI-C".to_string()),
    })
    .unwrap();
    let (tx2, rx2) = oneshot::channel::<String>();
    let tx2_slot = std::sync::Mutex::new(Some(tx2));
    let (a2, c2) = tokio::join!(
        a.pair_invite(
            15,
            loopback,
            move |info| {
                if let Some(s) = tx2_slot.lock().unwrap().take() {
                    let _ = s.send(info.invite_code.clone());
                }
            },
            std::future::pending::<()>(),
        ),
        async {
            let code = rx2.await.unwrap();
            c.pair_join(&code, loopback).await
        }
    );
    a2.unwrap();
    c2.unwrap();
    assert_eq!(c.list_members().unwrap().active_members.len(), 2);

    let c_keys =
        Arc::new(DeviceKeyMaterial::load_or_create(&c.data_dir().join("identity.key")).unwrap());
    let c_mid = c.engine().self_membership_id().unwrap();
    let c_eng_env = Arc::clone(c.engine());
    let c_eng_mem = Arc::clone(c.engine());
    let c_lan = LanNode::bind(
        loopback,
        c_keys,
        c_mid,
        LanHandlers {
            on_envelope: Arc::new(move |e, bf| {
                c_eng_env
                    .receive_envelope(e, bf)
                    .map(|d| d.receipt)
                    .map_err(|err| PeerDispatchError::SecurityBlocked(err.to_string()))
            }),
            on_membership: Some(Arc::new(move |_gid, recs| {
                c_eng_mem.merge_membership_records(recs).is_ok()
            })),
            on_cancel: None,
            on_file_chunk_request: None,
        },
    )
    .await
    .unwrap();
    for peer in c
        .engine()
        .active_group_state()
        .unwrap()
        .peer_members(&c_mid)
    {
        c_lan.upsert_authorized_peer(peer.clone(), None);
    }

    let exit_rep = a
        .exit_group_with_peer_addrs(&[(c_mid, c_lan.local_addr())])
        .await
        .expect("A 退组并广播应成功");
    assert_eq!(exit_rep.broadcast_notified, 1);
    assert_eq!(
        c.list_members().unwrap().active_members.len(),
        1,
        "C 收到 A 的签名退组记录后应将 A 从活跃成员中移除"
    );
    c_lan.shutdown().await;
}

/// 验证经中转 `zclip-relay://` 跨网双签配对、`send_files` 自动签名上传分块、离线补收与 `get_item` 自动从中转下载还原闭环。
#[tokio::test]
async fn cli_relay_pairing_and_file_upload_download_roundtrip() {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use zclip_protocol::relay::{
        AuthBeginRequest, AuthBeginResponse, AuthFinishRequest, AuthFinishResponse,
        BackfillEventItem, BackfillQueryRequest, BackfillQueryResponse, PairingCreateRequest,
        PairingCreateResponse, PairingExchangeRequest, PairingExchangeResponse, PairingRelayItem,
        ReceiptAckResponse, StageEventRequest, StageEventResponse, StageFileRequest,
        StageFileResponse, StageFileUploadTicket, PATH_AUTH_BEGIN, PATH_AUTH_FINISH,
        PATH_BACKFILL_LIST, PATH_BLOBS_PREFIX, PATH_EVENTS_STAGE, PATH_FILES_STAGE,
        PATH_PAIRING_CREATE, PATH_PAIRING_EXCHANGE, PATH_RECEIPTS,
    };
    use zclip_protocol::types::{DeviceId, Digest32, MembershipId};

    /// 内存模拟中转状态（仅用于无外部依赖的端到端 CLI 集成测试）。
    #[derive(Default)]
    struct MockRelayState {
        challenges: HashMap<[u8; 16], DeviceId>,
        sessions: HashMap<String, DeviceId>,
        pairings: HashMap<[u8; 16], ([u8; 16], Vec<PairingRelayItem>)>,
        blobs: HashMap<Digest32, Vec<u8>>,
        staged_events: Vec<(
            u64,
            Vec<MembershipId>,
            zclip_protocol::delivery::DeliveryDescriptor,
        )>,
        staged_file_requests: usize,
        next_seq: u64,
    }

    /// 辅助将 CBOR 请求体解码为指定类型（与服务端 `ciborium::from_reader` 保持一致）。
    fn decode_cbor<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> T {
        ciborium::from_reader(bytes).expect("解码 CBOR 请求体应成功")
    }

    /// 辅助将响应体编码为 CBOR 字节。
    fn encode_cbor<T: serde::Serialize>(val: &T) -> Vec<u8> {
        let mut out = Vec::new();
        ciborium::into_writer(val, &mut out).expect("编码 CBOR 响应体应成功");
        out
    }

    let state = Arc::new(Mutex::new(MockRelayState::default()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_state = Arc::clone(&state);

    let server_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let st = Arc::clone(&server_state);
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

                let mut content_len: usize = 0;
                let mut session_tok = String::new();
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse().unwrap_or(0);
                        } else if k.eq_ignore_ascii_case("x-zclip-session") {
                            session_tok = v.trim().to_string();
                        }
                    }
                }
                while raw.len() < header_end + content_len {
                    let n = match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    raw.extend_from_slice(&buf[..n]);
                }
                let body = &raw[header_end..header_end + content_len];

                let (status, resp_body) = if method == "POST" && path == PATH_AUTH_BEGIN {
                    let req: AuthBeginRequest = decode_cbor(body);
                    assert_eq!(req.instance_password, "TEST_RELAY_PW");
                    let cid = random_bytes::<16>();
                    let snonce = random_bytes::<32>();
                    st.lock()
                        .unwrap()
                        .challenges
                        .insert(cid, DeviceId(req.identity.device_id));
                    let resp = AuthBeginResponse {
                        challenge_id: cid,
                        server_nonce: snonce,
                        issued_at_ms: 1_700_000_000_000,
                        expires_at_ms: 4_102_444_800_000,
                    };
                    ("200 OK", encode_cbor(&resp))
                } else if method == "POST" && path == PATH_AUTH_FINISH {
                    let req: AuthFinishRequest = decode_cbor(body);
                    let tok = random_bytes::<16>();
                    let dev = st
                        .lock()
                        .unwrap()
                        .challenges
                        .remove(&req.challenge_id)
                        .unwrap();
                    st.lock().unwrap().sessions.insert(hex::encode(tok), dev);
                    let resp = AuthFinishResponse {
                        session_token: tok,
                        expires_at_ms: 4_102_444_800_000,
                    };
                    ("200 OK", encode_cbor(&resp))
                } else if method == "POST" && path == PATH_PAIRING_CREATE {
                    let _req: PairingCreateRequest = decode_cbor(body);
                    let pid = random_bytes::<16>();
                    let psec = random_bytes::<16>();
                    st.lock().unwrap().pairings.insert(pid, (psec, Vec::new()));
                    let resp = PairingCreateResponse {
                        pairing_id: pid,
                        pairing_secret: psec,
                        short_code: "123456".to_string(),
                        expires_at_ms: 4_102_444_800_000,
                    };
                    ("200 OK", encode_cbor(&resp))
                } else if method == "POST" && path == PATH_PAIRING_EXCHANGE {
                    let req: PairingExchangeRequest = decode_cbor(body);
                    let mut guard = st.lock().unwrap();
                    let sender = *guard.sessions.get(&session_tok).unwrap();
                    let (_sec, items) = guard.pairings.get_mut(&req.pairing_id).unwrap();
                    if let Some(payload) = req.outbound_payload {
                        let seq = (items.len() as u64) + 1;
                        items.push(PairingRelayItem {
                            seq,
                            sender_device_id: sender,
                            payload,
                        });
                    }
                    let out: Vec<PairingRelayItem> = items
                        .iter()
                        .filter(|i| i.seq > req.after_seq && i.sender_device_id != sender)
                        .cloned()
                        .collect();
                    let resp = PairingExchangeResponse { items: out };
                    ("200 OK", encode_cbor(&resp))
                } else if method == "POST" && path == PATH_FILES_STAGE {
                    let req: StageFileRequest = decode_cbor(body);
                    let mut guard = st.lock().unwrap();
                    guard.staged_file_requests += 1;
                    let tickets = req
                        .chunks
                        .into_iter()
                        .map(|c| {
                            let present = guard.blobs.contains_key(&c.digest);
                            StageFileUploadTicket {
                                digest: c.digest,
                                upload_token: hex::encode(random_bytes::<8>()),
                                already_present: present,
                            }
                        })
                        .collect();
                    let resp = StageFileResponse {
                        tickets,
                        staging_expires_at_ms: req.expires_at_ms,
                    };
                    ("200 OK", encode_cbor(&resp))
                } else if method == "POST" && path == PATH_EVENTS_STAGE {
                    let req: StageEventRequest = decode_cbor(body);
                    let mut guard = st.lock().unwrap();
                    guard.next_seq += 1;
                    let seq = guard.next_seq;
                    let present = guard.blobs.contains_key(&req.descriptor.ciphertext_digest);
                    let exp = req.descriptor.expires_at_ms;
                    guard
                        .staged_events
                        .push((seq, req.stage_targets, req.descriptor));
                    let resp = StageEventResponse {
                        upload_token: hex::encode(random_bytes::<8>()),
                        blob_already_present: present,
                        staging_expires_at_ms: exp,
                    };
                    ("200 OK", encode_cbor(&resp))
                } else if let Some(hex_digest) = path.strip_prefix(&format!("{PATH_BLOBS_PREFIX}/"))
                {
                    let digest = Digest32::from_hex(hex_digest).unwrap();
                    if method == "PUT" {
                        st.lock().unwrap().blobs.insert(digest, body.to_vec());
                        ("200 OK", Vec::new())
                    } else if method == "GET" {
                        match st.lock().unwrap().blobs.get(&digest).cloned() {
                            Some(bytes) => ("200 OK", bytes),
                            None => ("404 Not Found", Vec::new()),
                        }
                    } else {
                        ("405 Method Not Allowed", Vec::new())
                    }
                } else if method == "POST" && path == PATH_BACKFILL_LIST {
                    let req: BackfillQueryRequest = decode_cbor(body);
                    let guard = st.lock().unwrap();
                    let items: Vec<BackfillEventItem> = guard
                        .staged_events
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
                    let resp = BackfillQueryResponse {
                        items,
                        has_more: false,
                    };
                    ("200 OK", encode_cbor(&resp))
                } else if method == "POST" && path == PATH_RECEIPTS {
                    let receipt: zclip_protocol::delivery::SignedReceipt = decode_cbor(body);
                    let resp = ReceiptAckResponse {
                        op_id: receipt.op_id,
                        accepted: true,
                    };
                    ("200 OK", encode_cbor(&resp))
                } else {
                    ("404 Not Found", Vec::new())
                };

                let header = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/cbor\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp_body.len()
                );
                let _ = sock.write_all(header.as_bytes()).await;
                let _ = sock.write_all(&resp_body).await;
            });
        }
    });

    let relay_url = format!("http://{addr}");
    let tmp = TempDirGuard::new("relay_pair_and_file");
    let inviter = CliApp::open(CliConfig {
        data_dir: tmp.path().join("inviter"),
        relay: Some(RelayConfig {
            url: relay_url.clone(),
            password: "TEST_RELAY_PW".to_string(),
        }),
        device_name: Some("Relay-Inviter".to_string()),
    })
    .unwrap();
    let invitee = CliApp::open(CliConfig {
        data_dir: tmp.path().join("invitee"),
        relay: Some(RelayConfig {
            url: relay_url,
            password: "TEST_RELAY_PW".to_string(),
        }),
        device_name: Some("Relay-Invitee".to_string()),
    })
    .unwrap();

    // 1. 经中转执行 zclip-relay:// 跨网双签配对。
    let (code_tx, code_rx) = oneshot::channel::<String>();
    let code_tx_slot = std::sync::Mutex::new(Some(code_tx));
    let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let (inv_res, join_res) = tokio::join!(
        inviter.pair_invite_relay(
            15,
            move |info| {
                assert!(info.invite_code.starts_with("zclip-relay://"));
                if let Some(tx) = code_tx_slot.lock().unwrap().take() {
                    let _ = tx.send(info.invite_code.clone());
                }
            },
            std::future::pending::<()>(),
        ),
        async {
            let code = code_rx.await.unwrap();
            invitee
                .pair_join_with_relay_password(&code, loopback, Some("TEST_RELAY_PW"))
                .await
        }
    );
    let inv_done = inv_res.expect("跨网邀请方配对应成功");
    let join_done = join_res.expect("跨网被邀请方入组应成功");
    assert_eq!(inv_done.active_member_count, 2);
    assert_eq!(join_done.active_member_count, 2);
    assert_eq!(inv_done.group_short_id, join_done.group_short_id);

    // 2. 邀请方发送 300 KiB（2 分块）文件，验证自动调用 stage_signed_file_chunks + 上传分块 + 派发元数据信封。
    let src_file = tmp.path().join("relay_doc.bin");
    let payload: Vec<u8> = (0..(300 * 1024)).map(|i| ((i * 7) % 256) as u8).collect();
    fs::write(&src_file, &payload).unwrap();
    let sent = inviter
        .send_files(&[src_file], false)
        .await
        .expect("经中转发送文件应成功");
    assert_eq!(sent.chunk_count, 2);
    assert_eq!(state.lock().unwrap().staged_file_requests, 1);

    // 3. 被邀请方执行 sync_once 离线补收元数据信封，随后调用 get_item 自动从中转下载全部分块并校验还原。
    let synced = invitee.sync_once().await.expect("被邀请方补收应成功");
    assert_eq!(synced.backfilled, 1);

    let restore_dir = tmp.path().join("relay_restored");
    let got = invitee
        .get_item(&sent.event_id[..12], &restore_dir)
        .await
        .expect("get_item 应自动从中转下载加密分块并校验还原");
    match got {
        zclip_cli::app::GetItemOutcome::FilesRestored {
            paths,
            total_size_bytes,
            ..
        } => {
            assert_eq!(total_size_bytes, payload.len() as u64);
            assert_eq!(paths.len(), 1);
            assert_eq!(fs::read(&paths[0]).unwrap(), payload);
        }
        other => panic!("期望 FilesRestored，实际 {other:?}"),
    }

    server_task.abort();
}
