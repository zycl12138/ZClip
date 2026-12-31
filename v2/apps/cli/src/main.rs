//! ZClip v2 极致轻量化命令行客户端主入口。
//!
//! 特点：
//! - 零 `clap` 等重型参数解析依赖，手写简洁清晰的子命令解析器，保持 Release 二进制体积极小；
//! - 支持与桌面端共享加密数据目录（`--data-dir` / `ZCLIP_DATA_DIR`）；
//! - 日志严格输出到 `stderr` 且默认静默，确保 `stdout` 纯净适配管道与 `--json` 脚本集成；
//! - 优雅响应 `Ctrl+C` 中断信号并释放网络/监听资源。

use std::env;
use std::io::{self, IsTerminal, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;

use tracing_subscriber::EnvFilter;
use zclip_cli::app::{
    format_bytes, load_relay_from_env, load_relay_pubkey_from_env, parse_relay_pubkey_arg,
    resolve_default_data_dir, CliApp, CliConfig, CliError, CliResult, GetItemOutcome,
    HistoryListOptions, RelayConfig, DEFAULT_PAIR_TIMEOUT_SECS, DEFAULT_SYNC_INTERVAL_SECS,
    RELAY_PASSWORD_ENV_KEY,
};
use zclip_protocol::delivery::ContentKind;

/// 全局与子命令解析后的结构化命令对象。
#[derive(Debug, PartialEq, Eq)]
struct ParsedInvocation {
    /// 可选显式数据目录覆盖（优先级高于 `ZCLIP_DATA_DIR`）。
    data_dir: Option<PathBuf>,
    /// 可选显式远程中转地址覆盖（优先级高于 `ZCLIP_RELAY_URL` 与桌面端 `settings.cbor`）。
    relay_url: Option<String>,
    /// 可选显式远程中转连接密码或一次性注册码覆盖（可省略以使用白名单免密）。
    relay_password: Option<String>,
    /// 可选显式远程中转服务端 Ed25519 钉扎公钥（优先级高于 `ZCLIP_RELAY_PUBKEY`）。
    relay_pubkey: Option<[u8; 32]>,
    /// 解析后的具体子命令。
    command: Command,
}

/// 支持的全部 CLI 子命令枚举。
#[derive(Debug, PartialEq, Eq)]
enum Command {
    /// 打印帮助文案。
    Help,
    /// 打印版本号。
    Version,
    /// 查看运行态总览。
    Status { json: bool },
    /// 发送纯文本或自动识别的链接（`-` 表示从标准输入读取）。
    SendText {
        text_or_stdin: String,
        dispatch: bool,
    },
    /// 流式分块加密发送一个或多个文件。
    SendFile { paths: Vec<PathBuf>, dispatch: bool },
    /// 分页查询历史摘要。
    History {
        limit: usize,
        kind: Option<ContentKind>,
        pinned: bool,
        search: Option<String>,
        json: bool,
    },
    /// 按完整 ID 或唯一前缀获取正文/导出图片/还原文件。
    Get {
        id_or_prefix: String,
        out_dir: PathBuf,
    },
    /// 收藏置顶指定历史。
    Pin { id_or_prefix: String },
    /// 取消收藏指定历史。
    Unpin { id_or_prefix: String },
    /// 删除单条历史记录。
    Delete { id_or_prefix: String },
    /// 清空历史（默认保留收藏，`--all` 全部清空）。
    Clear { all: bool },
    /// 清理超限/过期未收藏历史并回收孤立密文分块。
    Prune {
        max_items: Option<usize>,
        max_days: Option<u64>,
    },
    /// 列出当前同步组活跃成员与待审批隔离成员。
    Members { json: bool },
    /// 审批通过处于隔离态的待确认成员。
    Approve { membership_id: String },
    /// 移除指定同步组成员。
    Remove { membership_id: String },
    /// 主动退组并重置为全新单机创世组。
    ExitGroup,
    /// 暂停同步。
    Pause,
    /// 恢复同步。
    Resume,
    /// 生成一次性局域网（`zclip-lan://`）或跨网中转（`zclip-relay://`）配对邀请码并等待对端加入。
    PairInvite { relay: bool, timeout_secs: u64 },
    /// 自动识别局域网或跨网邀请码完成双签配对入组。
    PairJoin {
        invite_code: String,
        relay_password: Option<String>,
    },
    /// 执行一次同步或启动无头持续同步守护。
    Sync { watch: bool, interval_secs: u64 },
}

/// 命令行工具主入口：初始化异步运行时并按结果返回标准退出码。
#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> ExitCode {
    init_stderr_tracing();

    let raw_args: Vec<String> = env::args().skip(1).collect();
    match run_cli(raw_args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let _ = writeln!(io::stderr(), "错误: {err}");
            ExitCode::FAILURE
        }
    }
}

/// 初始化仅输出至 `stderr` 的轻量日志订阅器（默认仅输出 `error`，不污染 `stdout`）。
fn init_stderr_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("error"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(io::stderr)
        .without_time()
        .try_init();
}

/// 执行参数解析与具体子命令分发。
async fn run_cli(raw_args: Vec<String>) -> CliResult<()> {
    let invocation = parse_args(&raw_args)?;

    match invocation.command {
        Command::Help => {
            print_help();
            return Ok(());
        }
        Command::Version => {
            println!("zclip {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        _ => {}
    }

    // 合并命令行全局参数与环境变量：命令行优先级最高，其次环境变量，未传 URL 时回退桌面端 settings.cbor。
    let env_pubkey = load_relay_pubkey_from_env()?;
    let effective_pubkey = invocation.relay_pubkey.or(env_pubkey);
    let env_password = std::env::var(RELAY_PASSWORD_ENV_KEY)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let explicit_relay = if let Some(url) = invocation.relay_url.clone() {
        Some(RelayConfig {
            url,
            password: invocation
                .relay_password
                .clone()
                .or_else(|| env_password.clone())
                .unwrap_or_default(),
            server_pubkey: effective_pubkey,
        })
    } else {
        load_relay_from_env()?.map(|mut cfg| {
            if let Some(pw) = invocation.relay_password.clone() {
                cfg.password = pw;
            }
            if let Some(pk) = invocation.relay_pubkey {
                cfg.server_pubkey = Some(pk);
            }
            cfg
        })
    };

    let config = CliConfig {
        data_dir: invocation.data_dir.unwrap_or_else(resolve_default_data_dir),
        relay: explicit_relay,
        device_name: None,
    };
    let mut app = CliApp::open(config)?;
    // 若中转配置来自桌面端 settings.cbor，允许命令行/环境变量覆盖密码或钉扎公钥。
    if invocation.relay_url.is_none() {
        app.apply_relay_overrides(invocation.relay_password.clone(), effective_pubkey);
    }

    match invocation.command {
        Command::Help | Command::Version => unreachable!(),
        Command::Status { json } => {
            let report = app.status()?;
            if json {
                print_json(&report)?;
            } else {
                println!("设备名称: {}", report.device_name);
                println!("设备短码: {}", report.device_short_id);
                println!("同步组短码: {}", report.group_short_id);
                println!(
                    "成员数量: 活跃 {} / 待审批 {}",
                    report.active_member_count, report.quarantined_member_count
                );
                println!("历史条数: {}", report.history_count);
                println!(
                    "文件密文仓: {} ({} B)",
                    format_bytes(report.file_vault_bytes),
                    report.file_vault_bytes
                );
                println!(
                    "同步状态: {}",
                    if report.paused {
                        "已暂停"
                    } else {
                        "运行中"
                    }
                );
                println!(
                    "远程中转: {}",
                    if report.relay_configured {
                        "已配置"
                    } else {
                        "未配置"
                    }
                );
                if let Some(fp) = report.relay_server_fingerprint.as_deref() {
                    println!("中转指纹: {fp}");
                }
            }
        }
        Command::SendText {
            text_or_stdin,
            dispatch,
        } => {
            let content = if text_or_stdin == "-" {
                let mut buf = String::new();
                io::stdin()
                    .read_to_string(&mut buf)
                    .map_err(|e| CliError::Io(format!("读取标准输入失败: {e}")))?;
                buf
            } else {
                text_or_stdin
            };
            let report = app.send_text(content, dispatch).await?;
            println!(
                "已入库 {}: {} (出站任务: {})",
                kind_label(report.kind),
                report.event_id,
                report.outbound_tasks
            );
            if let Some(sync) = report.dispatch {
                println!(
                    "即时派发: 已送达 {} / 中转暂存 {} / 待重试 {}",
                    sync.delivered, sync.staged_on_server, sync.retryable_failed
                );
            }
        }
        Command::SendFile { paths, dispatch } => {
            let report = app.send_files(&paths, dispatch).await?;
            println!(
                "已加密文件事件: {} | {} | {} 个分块 | 出站任务: {}",
                report.event_id, report.summary, report.chunk_count, report.outbound_tasks
            );
            if let Some(sync) = report.dispatch {
                println!(
                    "即时派发: 已送达 {} / 中转暂存 {} / 待重试 {}",
                    sync.delivered, sync.staged_on_server, sync.retryable_failed
                );
            }
        }
        Command::History {
            limit,
            kind,
            pinned,
            search,
            json,
        } => {
            let items = app.list_history(HistoryListOptions {
                limit,
                kind,
                pinned_only: pinned,
                search,
            })?;
            if json {
                print_json(&items)?;
            } else if items.is_empty() {
                println!("暂无匹配的历史记录");
            } else {
                for item in items {
                    let pin_mark = if item.pinned { "[★]" } else { "   " };
                    let preview = single_line_preview(&item.preview_summary);
                    println!(
                        "{} {} {:<5} {} | {}",
                        item.short_id,
                        pin_mark,
                        kind_tag(item.kind),
                        item.source_device_short_id,
                        preview
                    );
                }
            }
        }
        Command::Get {
            id_or_prefix,
            out_dir,
        } => {
            let outcome = app.get_item(&id_or_prefix, &out_dir).await?;
            match outcome {
                GetItemOutcome::Text { text, .. } => {
                    let mut stdout = io::stdout().lock();
                    stdout
                        .write_all(text.as_bytes())
                        .map_err(|e| CliError::Io(format!("写入标准输出失败: {e}")))?;
                    // 终端交互模式补充换行，管道/重定向模式保持逐字节无损正文。
                    if io::stdout().is_terminal() && !text.ends_with('\n') {
                        stdout
                            .write_all(b"\n")
                            .map_err(|e| CliError::Io(format!("写入标准输出失败: {e}")))?;
                    }
                    stdout
                        .flush()
                        .map_err(|e| CliError::Io(format!("刷新标准输出失败: {e}")))?;
                }
                GetItemOutcome::ImageExported {
                    path,
                    width,
                    height,
                    bytes,
                    ..
                } => {
                    println!(
                        "已导出图片: {} ({}x{}, {})",
                        path.display(),
                        width,
                        height,
                        format_bytes(bytes as u64)
                    );
                }
                GetItemOutcome::FilesRestored {
                    paths,
                    total_size_bytes,
                    ..
                } => {
                    println!(
                        "已校验并还原 {} 个文件 ({}):",
                        paths.len(),
                        format_bytes(total_size_bytes)
                    );
                    for path in paths {
                        println!("{}", path.display());
                    }
                }
            }
        }
        Command::Pin { id_or_prefix } => {
            let event_id = app.set_pinned(&id_or_prefix, true)?;
            println!("已收藏历史记录: {}", event_id.to_hex());
        }
        Command::Unpin { id_or_prefix } => {
            let event_id = app.set_pinned(&id_or_prefix, false)?;
            println!("已取消收藏: {}", event_id.to_hex());
        }
        Command::Delete { id_or_prefix } => {
            let event_id = app.delete_item(&id_or_prefix)?;
            println!("已删除历史记录: {}", event_id.to_hex());
        }
        Command::Clear { all } => {
            let report = app.clear_history(all)?;
            if report.kept_pinned {
                println!(
                    "已清空 {} 条未收藏历史（收藏项已保留）",
                    report.cleared_count
                );
            } else {
                println!("已清空全部 {} 条历史记录（含收藏项）", report.cleared_count);
            }
        }
        Command::Prune {
            max_items,
            max_days,
        } => {
            let report = app.prune_history(max_items, max_days)?;
            println!(
                "清理完成: 释放 {} 条历史，回收 {} 个孤立密文分块，当前文件缓存 {}",
                report.pruned_count,
                report.reclaimed_chunks,
                format_bytes(report.file_vault_bytes)
            );
        }
        Command::Members { json } => {
            let report = app.list_members()?;
            if json {
                print_json(&report)?;
            } else {
                println!("当前同步组: {}", report.group_short_id);
                println!("活跃成员 ({}):", report.active_members.len());
                for m in &report.active_members {
                    let self_tag = if m.is_self { " (本机)" } else { "" };
                    println!(
                        "  {}  {}  {}{}",
                        m.membership_id, m.device_short_id, m.display_name, self_tag
                    );
                }
                if !report.quarantined_members.is_empty() {
                    println!("待审批隔离成员 ({}):", report.quarantined_members.len());
                    for q in &report.quarantined_members {
                        println!(
                            "  {}  {}  {} (邀请人: {})",
                            q.membership_id,
                            q.device_short_id,
                            q.display_name,
                            q.inviter_membership_id
                        );
                    }
                }
            }
        }
        Command::Approve { membership_id } => {
            let report = app.approve_member(&membership_id).await?;
            println!(
                "已批准成员 {} 加入同步组（当前活跃 {} / 待审批 {}，广播通知 {} 台设备）",
                report.target_membership_id,
                report.active_member_count,
                report.quarantined_member_count,
                report.broadcast_notified
            );
        }
        Command::Remove { membership_id } => {
            let report = app.remove_member(&membership_id).await?;
            println!(
                "已移除成员 {}（终止 {} 条待发任务，当前活跃 {}，广播通知 {} 台设备）",
                report.target_membership_id,
                report.revoked_outbox_tasks,
                report.active_member_count,
                report.broadcast_notified
            );
        }
        Command::ExitGroup => {
            let report = app.exit_group().await?;
            println!(
                "已退出同步组 {} 并重置为单机创世组 {}（终止 {} 条旧组待发任务，广播通知 {} 台原组成员，本机历史完整保留）",
                report.old_group_short_id,
                report.new_group_short_id,
                report.revoked_outbox_tasks,
                report.broadcast_notified
            );
        }
        Command::Pause => {
            let _ = app.set_paused(true)?;
            println!("已暂停同步");
        }
        Command::Resume => {
            let _ = app.set_paused(false)?;
            println!("已恢复同步");
        }
        Command::PairInvite {
            relay,
            timeout_secs,
        } => {
            let completed = if relay {
                app.pair_invite_relay(
                    timeout_secs,
                    |info| {
                        println!("跨网配对邀请码: {}", info.invite_code);
                        println!("6 位核对码: {}", info.short_code);
                        println!("中转地址: {}", info.addrs.join(", "));
                        println!("等待对端执行 zclip pair-join（超时 {timeout_secs} 秒，按 Ctrl+C 取消）...");
                        let _ = io::stdout().flush();
                    },
                    wait_ctrl_c(),
                )
                .await?
            } else {
                let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
                app.pair_invite(
                    timeout_secs,
                    bind_addr,
                    |info| {
                        println!("局域网配对邀请码: {}", info.invite_code);
                        println!("6 位核对码: {}", info.short_code);
                        println!("监听地址: {}", info.addrs.join(", "));
                        println!("等待对端执行 zclip pair-join（超时 {timeout_secs} 秒，按 Ctrl+C 取消）...");
                        let _ = io::stdout().flush();
                    },
                    wait_ctrl_c(),
                )
                .await?
            };
            println!(
                "配对成功: {} ({}) 已加入同步组 {}（当前活跃成员 {}）",
                completed.peer_display_name,
                completed.peer_device_short_id,
                completed.group_short_id,
                completed.active_member_count
            );
        }
        Command::PairJoin {
            invite_code,
            relay_password,
        } => {
            let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
            let effective_pw = relay_password
                .as_deref()
                .or(invocation.relay_password.as_deref());
            let completed = app
                .pair_join_with_relay_password(&invite_code, bind_addr, effective_pw)
                .await?;
            println!(
                "已成功加入同步组 {}（本机入组标识: {}，当前活跃成员 {}，终止旧组待发 {} 条）",
                completed.group_short_id,
                completed.assigned_membership_id,
                completed.active_member_count,
                completed.revoked_old_group_tasks
            );
        }
        Command::Sync {
            watch,
            interval_secs,
        } => {
            if watch {
                println!(
                    "已启动 ZClip 无头同步守护（轮询间隔 {} 秒，按 Ctrl+C 优雅退出）...",
                    interval_secs.max(1)
                );
                let _ = io::stdout().flush();
                let report = app.sync_watch(interval_secs, wait_ctrl_c()).await?;
                println!(
                    "同步守护已退出: 送达 {} / 中转暂存 {} / 离线补收 {} / 安全阻断 {}",
                    report.delivered,
                    report.staged_on_server,
                    report.backfilled,
                    report.security_blocked
                );
            } else {
                let report = app.sync_once().await?;
                println!(
                    "同步完成: 尝试 {} / 送达 {} / 中转暂存 {} / 待重试 {} / 离线补收 {} / 安全阻断 {}",
                    report.attempted,
                    report.delivered,
                    report.staged_on_server,
                    report.retryable_failed,
                    report.backfilled,
                    report.security_blocked
                );
            }
        }
    }

    Ok(())
}

/// 等待跨平台 `Ctrl+C` 中断信号（支持 macOS / Linux / Windows）。
async fn wait_ctrl_c() {
    let _ = tokio::signal::ctrl_c().await;
}

/// 以美化 JSON 格式序列化输出到标准输出。
fn print_json<T: serde::Serialize>(value: &T) -> CliResult<()> {
    let text = serde_json::to_string_pretty(value)
        .map_err(|e| CliError::Io(format!("JSON 序列化失败: {e}")))?;
    println!("{text}");
    Ok(())
}

/// 将多行摘要压缩为单行便于终端列表展示。
fn single_line_preview(raw: &str) -> String {
    raw.replace(['\r', '\n'], " ")
}

/// 返回内容类型的中文标签。
fn kind_label(kind: ContentKind) -> &'static str {
    match kind {
        ContentKind::Text => "文本",
        ContentKind::Link => "链接",
        ContentKind::ImagePng => "图片",
        ContentKind::File => "文件",
    }
}

/// 返回内容类型的紧凑英文列表标记。
fn kind_tag(kind: ContentKind) -> &'static str {
    match kind {
        ContentKind::Text => "text",
        ContentKind::Link => "link",
        ContentKind::ImagePng => "image",
        ContentKind::File => "file",
    }
}

/// 解析内容类型筛选参数（支持 `text` / `link` / `image` / `image_png` / `file`）。
fn parse_content_kind(raw: &str) -> CliResult<ContentKind> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "text" => Ok(ContentKind::Text),
        "link" => Ok(ContentKind::Link),
        "image" | "image_png" | "png" => Ok(ContentKind::ImagePng),
        "file" => Ok(ContentKind::File),
        other => Err(CliError::InvalidArgument(format!(
            "不支持的内容类型 '{other}'，可选值: text | link | image | file"
        ))),
    }
}

/// 解析完整命令行参数数组（支持全局 `--data-dir`、`--relay-url`、`--relay-password`、`--relay-pubkey` 写在子命令之前或之后）。
fn parse_args(args: &[String]) -> CliResult<ParsedInvocation> {
    if args.is_empty() {
        return Ok(ParsedInvocation {
            data_dir: None,
            relay_url: None,
            relay_password: None,
            relay_pubkey: None,
            command: Command::Help,
        });
    }

    // 先抽取所有非 `--` 之后的全局选项，同时保留子命令位置与其余参数。
    let mut data_dir: Option<PathBuf> = None;
    let mut relay_url: Option<String> = None;
    let mut relay_password: Option<String> = None;
    let mut relay_pubkey: Option<[u8; 32]> = None;
    let mut remaining: Vec<String> = Vec::with_capacity(args.len());
    let mut i = 0usize;
    let mut after_double_dash = false;
    while i < args.len() {
        let arg = &args[i];
        if !after_double_dash && arg == "--" {
            after_double_dash = true;
            remaining.push(arg.clone());
            i += 1;
            continue;
        }
        if !after_double_dash {
            if let Some(val) = consume_option_value(args, &mut i, "--data-dir")? {
                if val.is_empty() {
                    return Err(CliError::InvalidArgument(
                        "--data-dir 目录路径不能为空".to_string(),
                    ));
                }
                data_dir = Some(PathBuf::from(val));
                continue;
            }
            if let Some(val) = consume_option_value(args, &mut i, "--relay-url")? {
                let trimmed = val.trim();
                if trimmed.is_empty() {
                    return Err(CliError::InvalidArgument(
                        "--relay-url 中转地址不能为空".to_string(),
                    ));
                }
                relay_url = Some(trimmed.to_string());
                continue;
            }
            if let Some(val) = consume_option_value(args, &mut i, "--relay-pubkey")? {
                relay_pubkey = Some(parse_relay_pubkey_arg(&val, "--relay-pubkey")?);
                continue;
            }
            // 若已在 `pair-join` 子命令后，保留 `--relay-password` 交由 `parse_pair_join` 解析以保持兼容性。
            let in_pair_join = remaining.first().map(String::as_str) == Some("pair-join");
            if !in_pair_join {
                if let Some(val) = consume_option_value(args, &mut i, "--relay-password")? {
                    relay_password = Some(val.trim().to_string());
                    continue;
                }
            }
        }
        remaining.push(arg.clone());
        i += 1;
    }

    if remaining.is_empty() {
        return Ok(ParsedInvocation {
            data_dir,
            relay_url,
            relay_password,
            relay_pubkey,
            command: Command::Help,
        });
    }

    let sub = remaining[0].as_str();
    let tail = &remaining[1..];

    // 任意子命令后紧跟 -h / --help 时直接展示帮助。
    if tail
        .iter()
        .take_while(|a| a.as_str() != "--")
        .any(|a| a == "-h" || a == "--help")
    {
        return Ok(ParsedInvocation {
            data_dir,
            relay_url,
            relay_password,
            relay_pubkey,
            command: Command::Help,
        });
    }

    let command = match sub {
        "-h" | "--help" | "help" => Command::Help,
        "-V" | "--version" | "version" => Command::Version,
        "status" => parse_status(tail)?,
        "send-text" => parse_send_text(tail)?,
        "send-file" => parse_send_file(tail)?,
        "history" => parse_history(tail)?,
        "get" => parse_get(tail)?,
        "pin" => Command::Pin {
            id_or_prefix: parse_single_positional("pin", "event_id_or_prefix", tail)?,
        },
        "unpin" => Command::Unpin {
            id_or_prefix: parse_single_positional("unpin", "event_id_or_prefix", tail)?,
        },
        "delete" => Command::Delete {
            id_or_prefix: parse_single_positional("delete", "event_id_or_prefix", tail)?,
        },
        "clear" => parse_clear(tail)?,
        "prune" => parse_prune(tail)?,
        "members" => parse_members(tail)?,
        "approve" => Command::Approve {
            membership_id: parse_single_positional("approve", "membership_id", tail)?,
        },
        "remove" => Command::Remove {
            membership_id: parse_single_positional("remove", "membership_id", tail)?,
        },
        "exit-group" => {
            ensure_no_extra_args("exit-group", tail)?;
            Command::ExitGroup
        }
        "pause" => {
            ensure_no_extra_args("pause", tail)?;
            Command::Pause
        }
        "resume" => {
            ensure_no_extra_args("resume", tail)?;
            Command::Resume
        }
        "pair-invite" => parse_pair_invite(tail)?,
        "pair-join" => parse_pair_join(tail)?,
        "sync" => parse_sync(tail)?,
        other => {
            return Err(CliError::InvalidArgument(format!(
                "未知子命令 '{other}'，运行 `zclip --help` 查看全部可用命令"
            )));
        }
    };

    Ok(ParsedInvocation {
        data_dir,
        relay_url,
        relay_password,
        relay_pubkey,
        command,
    })
}

/// 解析 `status [--json]` 参数。
fn parse_status(args: &[String]) -> CliResult<Command> {
    let mut json = false;
    for arg in args {
        match arg.as_str() {
            "--json" => json = true,
            other => {
                return Err(CliError::InvalidArgument(format!(
                    "status 不支持参数 '{other}'"
                )));
            }
        }
    }
    Ok(Command::Status { json })
}

/// 解析 `send-text <text | -> [--dispatch]` 参数。
fn parse_send_text(args: &[String]) -> CliResult<Command> {
    let mut dispatch = false;
    let mut positional: Option<String> = None;
    let mut after_dd = false;

    for arg in args {
        if !after_dd && arg == "--" {
            after_dd = true;
            continue;
        }
        if !after_dd && arg == "--dispatch" {
            dispatch = true;
            continue;
        }
        if !after_dd && arg.starts_with("--") {
            return Err(CliError::InvalidArgument(format!(
                "send-text 不支持选项 '{arg}'"
            )));
        }
        if positional.is_some() {
            return Err(CliError::InvalidArgument(
                "send-text 仅接受一个文本参数（含空格请加引号，或传 `-` 从 stdin 读取）"
                    .to_string(),
            ));
        }
        positional = Some(arg.clone());
    }

    let text_or_stdin = positional.ok_or_else(|| {
        CliError::InvalidArgument(
            "send-text 缺少文本参数，用法: zclip send-text <text | ->".to_string(),
        )
    })?;
    Ok(Command::SendText {
        text_or_stdin,
        dispatch,
    })
}

/// 解析 `send-file <path1> [path2 ...] [--dispatch]` 参数。
fn parse_send_file(args: &[String]) -> CliResult<Command> {
    let mut dispatch = false;
    let mut paths = Vec::new();
    let mut after_dd = false;

    for arg in args {
        if !after_dd && arg == "--" {
            after_dd = true;
            continue;
        }
        if !after_dd && arg == "--dispatch" {
            dispatch = true;
            continue;
        }
        if !after_dd && arg.starts_with("--") {
            return Err(CliError::InvalidArgument(format!(
                "send-file 不支持选项 '{arg}'"
            )));
        }
        paths.push(PathBuf::from(arg));
    }

    if paths.is_empty() {
        return Err(CliError::InvalidArgument(
            "send-file 至少需要一个文件路径，用法: zclip send-file <path1> [path2 ...]".to_string(),
        ));
    }
    Ok(Command::SendFile { paths, dispatch })
}

/// 解析 `history [--limit N] [--kind ...] [--pinned] [--search kw] [--json]` 参数。
fn parse_history(args: &[String]) -> CliResult<Command> {
    let mut limit = 20usize;
    let mut kind = None;
    let mut pinned = false;
    let mut search = None;
    let mut json = false;
    let mut i = 0usize;

    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--pinned" {
            pinned = true;
            i += 1;
        } else if arg == "--json" {
            json = true;
            i += 1;
        } else if let Some(val) = consume_option_value(args, &mut i, "--limit")? {
            limit = val.parse::<usize>().map_err(|_| {
                CliError::InvalidArgument(format!("--limit 必须为正整数，收到 '{val}'"))
            })?;
            if limit == 0 {
                return Err(CliError::InvalidArgument("--limit 必须大于 0".to_string()));
            }
        } else if let Some(val) = consume_option_value(args, &mut i, "--kind")? {
            kind = Some(parse_content_kind(&val)?);
        } else if let Some(val) = consume_option_value(args, &mut i, "--search")? {
            search = Some(val);
        } else {
            return Err(CliError::InvalidArgument(format!(
                "history 不支持参数 '{arg}'"
            )));
        }
    }

    Ok(Command::History {
        limit,
        kind,
        pinned,
        search,
        json,
    })
}

/// 解析 `get <event_id_or_prefix> [--out <dir>]` 参数。
fn parse_get(args: &[String]) -> CliResult<Command> {
    let mut id_or_prefix: Option<String> = None;
    let mut out_dir = PathBuf::from(".");
    let mut i = 0usize;

    while i < args.len() {
        if let Some(val) = consume_option_value(args, &mut i, "--out")? {
            out_dir = PathBuf::from(val);
            continue;
        }
        let arg = &args[i];
        if arg.starts_with('-') {
            return Err(CliError::InvalidArgument(format!("get 不支持选项 '{arg}'")));
        }
        if id_or_prefix.is_some() {
            return Err(CliError::InvalidArgument(
                "get 仅接受单个事件 ID 或前缀".to_string(),
            ));
        }
        id_or_prefix = Some(arg.clone());
        i += 1;
    }

    let id = id_or_prefix.ok_or_else(|| {
        CliError::InvalidArgument(
            "get 缺少事件 ID 或前缀，用法: zclip get <event_id_or_prefix> [--out <dir>]"
                .to_string(),
        )
    })?;
    Ok(Command::Get {
        id_or_prefix: id,
        out_dir,
    })
}

/// 解析 `clear [--all]` 参数。
fn parse_clear(args: &[String]) -> CliResult<Command> {
    let mut all = false;
    for arg in args {
        match arg.as_str() {
            "--all" => all = true,
            other => {
                return Err(CliError::InvalidArgument(format!(
                    "clear 不支持参数 '{other}'"
                )));
            }
        }
    }
    Ok(Command::Clear { all })
}

/// 解析 `prune [--max-items N] [--max-days D]` 参数。
fn parse_prune(args: &[String]) -> CliResult<Command> {
    let mut max_items = None;
    let mut max_days = None;
    let mut i = 0usize;

    while i < args.len() {
        if let Some(val) = consume_option_value(args, &mut i, "--max-items")? {
            let parsed = val.parse::<usize>().map_err(|_| {
                CliError::InvalidArgument(format!("--max-items 必须为非负整数，收到 '{val}'"))
            })?;
            max_items = Some(parsed);
        } else if let Some(val) = consume_option_value(args, &mut i, "--max-days")? {
            let parsed = val.parse::<u64>().map_err(|_| {
                CliError::InvalidArgument(format!("--max-days 必须为非负整数，收到 '{val}'"))
            })?;
            max_days = Some(parsed);
        } else {
            return Err(CliError::InvalidArgument(format!(
                "prune 不支持参数 '{}'",
                args[i]
            )));
        }
    }

    Ok(Command::Prune {
        max_items,
        max_days,
    })
}

/// 解析 `members [--json]` 参数。
fn parse_members(args: &[String]) -> CliResult<Command> {
    let mut json = false;
    for arg in args {
        match arg.as_str() {
            "--json" => json = true,
            other => {
                return Err(CliError::InvalidArgument(format!(
                    "members 不支持参数 '{other}'"
                )));
            }
        }
    }
    Ok(Command::Members { json })
}

/// 解析 `pair-invite [--relay] [--timeout-secs N]` 参数。
fn parse_pair_invite(args: &[String]) -> CliResult<Command> {
    let mut relay = false;
    let mut timeout_secs = DEFAULT_PAIR_TIMEOUT_SECS;
    let mut i = 0usize;
    while i < args.len() {
        if args[i] == "--relay" {
            relay = true;
            i += 1;
        } else if let Some(val) = consume_option_value(args, &mut i, "--timeout-secs")? {
            timeout_secs = val.parse::<u64>().map_err(|_| {
                CliError::InvalidArgument(format!("--timeout-secs 必须为正整数，收到 '{val}'"))
            })?;
            if timeout_secs == 0 {
                return Err(CliError::InvalidArgument(
                    "--timeout-secs 必须大于 0".to_string(),
                ));
            }
        } else {
            return Err(CliError::InvalidArgument(format!(
                "pair-invite 不支持参数 '{}'",
                args[i]
            )));
        }
    }
    Ok(Command::PairInvite {
        relay,
        timeout_secs,
    })
}

/// 解析 `pair-join <zclip-lan://... | zclip-relay://...> [--relay-password <pw>]` 参数。
fn parse_pair_join(args: &[String]) -> CliResult<Command> {
    let mut invite_code: Option<String> = None;
    let mut relay_password: Option<String> = None;
    let mut i = 0usize;

    while i < args.len() {
        if let Some(val) = consume_option_value(args, &mut i, "--relay-password")? {
            if val.trim().is_empty() {
                return Err(CliError::InvalidArgument(
                    "--relay-password 不能为空".to_string(),
                ));
            }
            relay_password = Some(val);
            continue;
        }
        let arg = &args[i];
        if arg.starts_with('-') {
            return Err(CliError::InvalidArgument(format!(
                "pair-join 不支持选项 '{arg}'"
            )));
        }
        if invite_code.is_some() {
            return Err(CliError::InvalidArgument(
                "pair-join 仅接受单个配对邀请码".to_string(),
            ));
        }
        invite_code = Some(arg.clone());
        i += 1;
    }

    let code = invite_code.ok_or_else(|| {
        CliError::InvalidArgument(
            "pair-join 缺少邀请码，用法: zclip pair-join <zclip-lan://... | zclip-relay://...> [--relay-password <pw>]"
                .to_string(),
        )
    })?;
    Ok(Command::PairJoin {
        invite_code: code,
        relay_password,
    })
}

/// 解析 `sync [--watch] [--interval-secs N]` 参数。
fn parse_sync(args: &[String]) -> CliResult<Command> {
    let mut watch = false;
    let mut interval_secs = DEFAULT_SYNC_INTERVAL_SECS;
    let mut i = 0usize;

    while i < args.len() {
        if args[i] == "--watch" {
            watch = true;
            i += 1;
        } else if let Some(val) = consume_option_value(args, &mut i, "--interval-secs")? {
            interval_secs = val.parse::<u64>().map_err(|_| {
                CliError::InvalidArgument(format!("--interval-secs 必须为正整数，收到 '{val}'"))
            })?;
            if interval_secs == 0 {
                return Err(CliError::InvalidArgument(
                    "--interval-secs 必须大于 0".to_string(),
                ));
            }
        } else {
            return Err(CliError::InvalidArgument(format!(
                "sync 不支持参数 '{}'",
                args[i]
            )));
        }
    }

    Ok(Command::Sync {
        watch,
        interval_secs,
    })
}

/// 解析仅包含单个必填位置参数的子命令。
fn parse_single_positional(cmd: &str, placeholder: &str, args: &[String]) -> CliResult<String> {
    if args.len() != 1 || args[0].starts_with('-') {
        return Err(CliError::InvalidArgument(format!(
            "用法: zclip {cmd} <{placeholder}>"
        )));
    }
    Ok(args[0].clone())
}

/// 校验无参数子命令未传入多余参数。
fn ensure_no_extra_args(cmd: &str, args: &[String]) -> CliResult<()> {
    if !args.is_empty() {
        return Err(CliError::InvalidArgument(format!(
            "{cmd} 不接受额外参数: {}",
            args.join(" ")
        )));
    }
    Ok(())
}

/// 消费形如 `--opt value` 或 `--opt=value` 的长选项值。
fn consume_option_value(
    args: &[String],
    index: &mut usize,
    opt: &str,
) -> CliResult<Option<String>> {
    let cur = &args[*index];
    if cur == opt {
        let val = args
            .get(*index + 1)
            .ok_or_else(|| CliError::InvalidArgument(format!("{opt} 缺少参数值")))?;
        *index += 2;
        return Ok(Some(val.clone()));
    }
    if let Some(rest) = cur.strip_prefix(opt) {
        if let Some(val) = rest.strip_prefix('=') {
            *index += 1;
            return Ok(Some(val.to_string()));
        }
    }
    Ok(None)
}

/// 输出完整的中文命令行帮助说明。
fn print_help() {
    println!(
        "\
ZClip v2 极致轻量化端到端加密命令行客户端 ({version})

用法:
  zclip [--data-dir <path>] [--relay-url <url>] [--relay-password <pw>] [--relay-pubkey <64hex>] <子命令> [选项]

环境变量:
  ZCLIP_DATA_DIR         覆盖默认共享数据目录 (默认: dirs::data_local_dir()/ZClip/v2)
  ZCLIP_RELAY_URL        自建远程密文中转服务地址 (支持仅设地址实现白名单免密连接；未设置时自动复用桌面端 settings.cbor)
  ZCLIP_RELAY_PASSWORD   可选远程中转实例密码或一次性注册码 (严禁记录日志，已入白名单设备可留空)
  ZCLIP_RELAY_PUBKEY     可选远程中转服务端 64 位十六进制 Ed25519 钉扎公钥 (未匹配时硬阻断防假冒中转)

与桌面端共用数据目录说明:
  - CLI 在写操作期间使用 data_dir/.zclip-cli.lock 排他文件锁串行化并发 CLI 实例；
  - 若本机同时运行 ZClip 桌面端并共用同一目录，只读查询（status / history / members）可安全并发执行；
  - 建议不要在与运行中桌面端共用目录时同时启动 `zclip sync --watch` 或频繁并发写入，以免产生重复 WS 会话或 SQLite 锁竞争。

核心子命令:
  status [--json]                                  查看设备、同步组、历史与缓存占用
  send-text <text | -> [--dispatch]                发送文本或自动识别链接 (- 读取 stdin)
  send-file <path1> [path2 ...] [--dispatch]       流式分块加密发送文件 (≤ 500 MiB；≤ 50 MiB 自动上传中转)
  history [--limit N] [--kind text|link|image|file]
          [--pinned] [--search kw] [--json]        筛选与搜索加密历史轻量摘要
  get <event_id_or_prefix> [--out <dir>]           输出正文、导出图片或按 LAN/P2P/中转 拉取并还原文件
  pin <event_id_or_prefix>                         收藏置顶指定历史记录
  unpin <event_id_or_prefix>                       取消收藏指定历史记录
  delete <event_id_or_prefix>                      删除单条历史记录并回收孤立密文分块
  clear [--all]                                    清空历史 (默认保留收藏，--all 全部清空并回收孤立分块)
  prune [--max-items N] [--max-days D]             清理超限/过期未收藏历史并回收孤立密文分块
  members [--json]                                 列出当前同步组活跃成员与待审批隔离成员
  approve <membership_id>                          审批通过并发冲突隔离成员并广播给对端
  remove <membership_id>                           移除指定成员、终止待发任务并广播移除记录
  exit-group                                       退组、广播退组记录并重置为全新单机创世组 (保留历史)
  pause                                            暂停同步
  resume                                           恢复同步
  pair-invite [--relay] [--timeout-secs N]         生成局域网或跨网 (--relay) 一次性配对邀请码
  pair-join <zclip-lan://... | zclip-relay://...>
            [--relay-password <pw>]                自动识别局域网或跨网邀请码完成双签配对入组
  sync [--watch] [--interval-secs N]               单次同步刷新或启动无头三层同步守护 (LAN+P2P+Relay)",
        version = env!("CARGO_PKG_VERSION")
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 验证全局 `--data-dir` 写在子命令前后均可正确解析。
    #[test]
    fn parse_global_data_dir_before_and_after_subcommand() {
        let a = parse_args(&[
            "--data-dir".into(),
            "/tmp/z1".into(),
            "status".into(),
            "--json".into(),
        ])
        .unwrap();
        assert_eq!(a.data_dir, Some(PathBuf::from("/tmp/z1")));
        assert_eq!(a.command, Command::Status { json: true });

        let b = parse_args(&[
            "history".into(),
            "--limit=15".into(),
            "--kind".into(),
            "link".into(),
            "--pinned".into(),
            "--data-dir=/tmp/z2".into(),
        ])
        .unwrap();
        assert_eq!(b.data_dir, Some(PathBuf::from("/tmp/z2")));
        assert_eq!(
            b.command,
            Command::History {
                limit: 15,
                kind: Some(ContentKind::Link),
                pinned: true,
                search: None,
                json: false,
            }
        );
    }

    /// 验证 `send-text` 对 `-` 与 `--` 转义参数均能正确解析。
    #[test]
    fn parse_send_text_stdin_and_double_dash() {
        let stdin_cmd = parse_args(&["send-text".into(), "-".into()]).unwrap();
        assert_eq!(
            stdin_cmd.command,
            Command::SendText {
                text_or_stdin: "-".into(),
                dispatch: false,
            }
        );

        let dash_text =
            parse_args(&["send-text".into(), "--".into(), "--literal-flag".into()]).unwrap();
        assert_eq!(
            dash_text.command,
            Command::SendText {
                text_or_stdin: "--literal-flag".into(),
                dispatch: false,
            }
        );
    }

    /// 验证 `pair-invite --relay` 与 `pair-join --relay-password` 参数解析。
    #[test]
    fn parse_pair_invite_relay_and_pair_join_password() {
        let inv = parse_args(&[
            "pair-invite".into(),
            "--relay".into(),
            "--timeout-secs".into(),
            "90".into(),
        ])
        .unwrap();
        assert_eq!(
            inv.command,
            Command::PairInvite {
                relay: true,
                timeout_secs: 90,
            }
        );

        let join = parse_args(&[
            "pair-join".into(),
            "zclip-relay://abc123".into(),
            "--relay-password".into(),
            "my-pw".into(),
        ])
        .unwrap();
        assert_eq!(
            join.command,
            Command::PairJoin {
                invite_code: "zclip-relay://abc123".into(),
                relay_password: Some("my-pw".into()),
            }
        );
    }

    /// 验证全局 `--relay-url`、`--relay-pubkey`（合法解析与非法拒绝）以及免密白名单调用方式。
    #[test]
    fn parse_global_relay_url_and_pubkey_validation() {
        let server_id = zclip_crypto::auth::ServerIdentityKey::generate();
        let pub_hex = server_id.public_key_hex();
        let pub_bytes = server_id.public_key_bytes();

        let parsed = parse_args(&[
            "--relay-url".into(),
            "https://relay.example.com".into(),
            "--relay-pubkey".into(),
            pub_hex,
            "sync".into(),
        ])
        .unwrap();
        assert_eq!(
            parsed.relay_url.as_deref(),
            Some("https://relay.example.com")
        );
        assert_eq!(parsed.relay_password, None);
        assert_eq!(parsed.relay_pubkey, Some(pub_bytes));
        assert_eq!(
            parsed.command,
            Command::Sync {
                watch: false,
                interval_secs: DEFAULT_SYNC_INTERVAL_SECS,
            }
        );

        let bad = parse_args(&["--relay-pubkey=deadbeef".into(), "status".into()])
            .expect_err("非法长度的 --relay-pubkey 必须返回中文参数错误");
        assert!(matches!(bad, CliError::InvalidArgument(_)));
        assert!(bad.to_string().contains("64 位十六进制"));
    }
}
