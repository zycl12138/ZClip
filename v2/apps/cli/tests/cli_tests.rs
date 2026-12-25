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
