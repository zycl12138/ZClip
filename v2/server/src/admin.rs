//! 本地离线管理 CLI 模块（`zclip-server admin ...`）。
//!
//! 严守公网零管理面原则：不暴露任何公网管理 HTTP 接口，仅允许在本机终端或
//! `docker exec zclip-server zclip-server admin ...` 中直接读写 `ZCLIP_SERVER_DATA_DIR`
//! 下的服务端身份密钥与 SQLite 白名单/注册码表。

use std::env;
use std::path::{Path, PathBuf};

use zclip_crypto::auth::{hash_relay_credential, parse_server_pubkey_hex, ServerIdentityKey};
use zclip_crypto::identity::derive_device_id;
use zclip_crypto::{random_bytes, Zeroizing};
use zclip_protocol::relay::ENROLLMENT_TOKEN_PREFIX;
use zclip_protocol::types::DeviceId;

use crate::config::ServerConfig;
use crate::state::current_time_ms;
use crate::storage::RelayStorage;

/// 默认注册码有效期（15 分钟，单位毫秒）。
const DEFAULT_TOKEN_TTL_MS: u64 = 15 * 60 * 1000;
/// 允许设置的最大注册码有效期（365 天，单位毫秒）。
const MAX_TOKEN_TTL_MS: u64 = 365 * 24 * 60 * 60 * 1000;

/// 生成的离线一次性/限时注册码结果（明文仅打印一次，严禁写入数据库或日志）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedEnrollmentToken {
    /// 注册码唯一记录标识。
    pub token_id: String,
    /// 注册码明文（格式 `zc_enroll_<48位十六进制>`，192 bit 熵）。
    pub plaintext_token: String,
    /// 过期时间戳（Unix 毫秒）。
    pub expires_at_ms: u64,
    /// 允许最大使用次数。
    pub max_uses: u32,
    /// 备注标签。
    pub label: String,
}

/// 解析并执行 `zclip-server admin ...` 子命令，返回标准输出文本或中文错误信息。
pub fn run_admin_cli(args: &[String]) -> Result<String, String> {
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
        return Ok(admin_usage_text().to_string());
    }

    let data_dir = resolve_data_dir(args)?;
    let filtered: Vec<String> = strip_data_dir_flag(args)?;
    let Some(subcmd) = filtered.first().map(String::as_str) else {
        return Ok(admin_usage_text().to_string());
    };

    match subcmd {
        "info" => exec_admin_info(&data_dir),
        "token" => {
            let Some(action) = filtered.get(1).map(String::as_str) else {
                return Err("缺少子命令，用法: zclip-server admin token create [--ttl 15m] [--uses 1] [--label \"我的设备\"]".to_string());
            };
            if action != "create" {
                return Err(format!("不支持的 token 子命令 '{action}'，仅支持 create"));
            }
            let (ttl_ms, max_uses, label) = parse_token_create_flags(&filtered[2..])?;
            let generated = create_enrollment_token_in_dir(
                &data_dir,
                &label,
                max_uses,
                ttl_ms,
                current_time_ms(),
            )?;
            Ok(format!(
                "已创建一次性/限时设备注册码（数据库仅存哈希，请立即安全复制，关闭后无法再次查看明文）：\n\
                 注册码:   {}\n\
                 记录 ID:  {}\n\
                 可用次数: {}\n\
                 有效期至: {} (Unix ms)\n\
                 备注标签: {}\n",
                generated.plaintext_token,
                generated.token_id,
                generated.max_uses,
                generated.expires_at_ms,
                if generated.label.is_empty() {
                    "-"
                } else {
                    &generated.label
                }
            ))
        }
        "devices" => exec_admin_devices(&data_dir),
        "approve" => {
            let Some(dev_hex) = filtered.get(1) else {
                return Err("缺少 <device_id_hex>，用法: zclip-server admin approve <device_id_hex> [--pubkey <64hex>] [--label \"...\"]".to_string());
            };
            let (pubkey, label) = parse_approve_flags(&filtered[2..])?;
            exec_admin_approve(&data_dir, dev_hex, pubkey.as_deref(), &label)
        }
        "revoke" => {
            let Some(dev_hex) = filtered.get(1) else {
                return Err(
                    "缺少 <device_id_hex>，用法: zclip-server admin revoke <device_id_hex>"
                        .to_string(),
                );
            };
            exec_admin_revoke(&data_dir, dev_hex)
        }
        other => Err(format!(
            "未知管理子命令 '{other}'。\n\n{}",
            admin_usage_text()
        )),
    }
}

/// 在指定持久化目录中创建一条仅落库哈希的设备注册码，并返回一次性明文供终端打印。
pub fn create_enrollment_token_in_dir(
    data_dir: &Path,
    label: &str,
    max_uses: u32,
    ttl_ms: u64,
    now_ms: u64,
) -> Result<GeneratedEnrollmentToken, String> {
    if max_uses == 0 {
        return Err("--uses 必须大于 0".to_string());
    }
    if ttl_ms == 0 || ttl_ms > MAX_TOKEN_TTL_MS {
        return Err("--ttl 必须在 1s..=365d 范围内".to_string());
    }

    let storage = open_storage_for_dir(data_dir)?;
    let token_id = hex::encode(random_bytes::<8>());
    let secret_hex = Zeroizing::new(hex::encode(random_bytes::<24>()));
    let plaintext = Zeroizing::new(format!("{ENROLLMENT_TOKEN_PREFIX}{}", *secret_hex));
    let token_hash = hash_relay_credential(&plaintext);
    let expires_at_ms = now_ms.saturating_add(ttl_ms);

    storage
        .create_enrollment_token(
            &token_id,
            token_hash,
            label,
            max_uses,
            expires_at_ms,
            now_ms,
        )
        .map_err(|e| format!("写入注册码哈希到 SQLite 失败: {e}"))?;

    Ok(GeneratedEnrollmentToken {
        token_id,
        plaintext_token: plaintext.to_string(),
        expires_at_ms,
        max_uses,
        label: label.trim().to_string(),
    })
}

/// 解析类似 `30s`、`15m`、`24h`、`7d` 的时长字符串为毫秒数。
pub fn parse_duration_ms(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    if trimmed.len() < 2 {
        return Err(format!("非法时长 '{raw}'，示例: 30s / 15m / 2h / 7d"));
    }
    let (num_part, unit_part) = trimmed.split_at(trimmed.len() - 1);
    let value: u64 = num_part
        .parse()
        .map_err(|_| format!("非法时长数值 '{raw}'，示例: 30s / 15m / 2h / 7d"))?;
    if value == 0 {
        return Err("时长必须大于 0".to_string());
    }
    let multiplier: u64 = match unit_part {
        "s" | "S" => 1_000,
        "m" | "M" => 60 * 1_000,
        "h" | "H" => 60 * 60 * 1_000,
        "d" | "D" => 24 * 60 * 60 * 1_000,
        _ => {
            return Err(format!(
                "不支持的时长单位 '{unit_part}'，仅支持 s / m / h / d"
            ));
        }
    };
    value
        .checked_mul(multiplier)
        .ok_or_else(|| "时长数值溢出".to_string())
}

/// 执行 `admin info`：加载或首次创建服务端身份密钥并展示公钥、短指纹与数据目录。
fn exec_admin_info(data_dir: &Path) -> Result<String, String> {
    let key_path = data_dir.join("server_identity.key");
    let key = ServerIdentityKey::load_or_create(&key_path)
        .map_err(|e| format!("加载或创建服务端身份密钥失败: {e}"))?;
    Ok(format!(
        "数据目录:       {}\n\
         服务端公钥:     {}\n\
         公钥短指纹:     {}\n",
        data_dir.display(),
        key.public_key_hex(),
        key.short_fingerprint()
    ))
}

/// 执行 `admin devices`：以整洁表格列出全部白名单与已吊销设备。
fn exec_admin_devices(data_dir: &Path) -> Result<String, String> {
    let storage = open_storage_for_dir(data_dir)?;
    let devices = storage
        .list_allowed_devices()
        .map_err(|e| format!("查询设备白名单失败: {e}"))?;

    if devices.is_empty() {
        return Ok("当前暂无已登记设备记录。\n".to_string());
    }

    let mut out = String::new();
    out.push_str(&format!(
        "{:<64}  {:<8}  {:<16}  {:<15}  {:<15}\n",
        "DEVICE_ID", "STATUS", "LABEL", "CREATED_AT_MS", "LAST_SEEN_MS"
    ));
    out.push_str(&"-".repeat(126));
    out.push('\n');
    for dev in devices {
        let label = if dev.label.is_empty() {
            "-"
        } else {
            &dev.label
        };
        out.push_str(&format!(
            "{:<64}  {:<8}  {:<16}  {:<15}  {:<15}\n",
            dev.device_id.to_hex(),
            dev.status.as_str(),
            label,
            dev.created_at_ms,
            dev.last_seen_at_ms,
        ));
    }
    Ok(out)
}

/// 执行 `admin approve <device_id_hex> [--pubkey <64hex>] [--label "..."]`。
fn exec_admin_approve(
    data_dir: &Path,
    device_id_hex: &str,
    pubkey_hex: Option<&str>,
    label: &str,
) -> Result<String, String> {
    let device_id = DeviceId::from_hex(device_id_hex.trim())
        .ok_or_else(|| format!("非法 device_id 十六进制格式（需 64 字符）: '{device_id_hex}'"))?;

    let signing_pubkey = match pubkey_hex {
        Some(hex_str) => {
            let pk = parse_server_pubkey_hex(hex_str)
                .map_err(|e| format!("非法 --pubkey Ed25519 公钥: {e}"))?;
            if derive_device_id(&pk) != device_id.0 {
                return Err(
                    "提供的 --pubkey 派生的 device_id 与参数 <device_id_hex> 不匹配".to_string(),
                );
            }
            pk
        }
        None => [0u8; 32],
    };

    let storage = open_storage_for_dir(data_dir)?;
    let now_ms = current_time_ms();
    storage
        .upsert_allowed_device(device_id, signing_pubkey, label, now_ms)
        .map_err(|e| format!("批准设备失败: {e}"))?;

    Ok(format!(
        "已批准设备 {}（状态: active，若此前被吊销已解除吊销）。\n",
        device_id.to_hex()
    ))
}

/// 执行 `admin revoke <device_id_hex>`：将设备标记为 `revoked`。
fn exec_admin_revoke(data_dir: &Path, device_id_hex: &str) -> Result<String, String> {
    let device_id = DeviceId::from_hex(device_id_hex.trim())
        .ok_or_else(|| format!("非法 device_id 十六进制格式（需 64 字符）: '{device_id_hex}'"))?;
    let storage = open_storage_for_dir(data_dir)?;
    let existed = storage
        .revoke_device(device_id, current_time_ms())
        .map_err(|e| format!("吊销设备失败: {e}"))?;

    if existed {
        Ok(format!(
            "已吊销设备 {}（正在运行的服务端将在 ≤ 2 秒内自动断开其全部会话与 WebSocket 连接）。\n",
            device_id.to_hex()
        ))
    } else {
        Ok(format!(
            "已为设备 {} 写入吊销阻断记录（此前不在白名单，正在运行的服务端将在 ≤ 2 秒内生效）。\n",
            device_id.to_hex()
        ))
    }
}

/// 打开指定数据目录对应的 SQLite 存储实例（离线 CLI 无需启动 HTTP 服务或密码校验）。
fn open_storage_for_dir(data_dir: &Path) -> Result<RelayStorage, String> {
    let mut cfg = ServerConfig::for_test_allowlist();
    cfg.data_dir = Some(data_dir.to_path_buf());
    RelayStorage::open(&cfg)
        .map_err(|e| format!("打开持久化存储目录 {} 失败: {e}", data_dir.display()))
}

/// 优先读取命令行 `--data-dir <path>`，否则回退读取 `ZCLIP_SERVER_DATA_DIR` 环境变量。
fn resolve_data_dir(args: &[String]) -> Result<PathBuf, String> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--data-dir" {
            let val = iter
                .next()
                .ok_or_else(|| "--data-dir 缺少路径参数".to_string())?;
            if val.trim().is_empty() {
                return Err("--data-dir 不能为空".to_string());
            }
            return Ok(PathBuf::from(val.trim()));
        }
    }
    match env::var("ZCLIP_SERVER_DATA_DIR") {
        Ok(val) if !val.trim().is_empty() => Ok(PathBuf::from(val.trim())),
        _ => Err(
            "未配置持久化目录，请设置环境变量 ZCLIP_SERVER_DATA_DIR 或传入 --data-dir <目录>"
                .to_string(),
        ),
    }
}

/// 从参数列表中剥离 `--data-dir <path>` 便于后续子命令位置解析。
fn strip_data_dir_flag(args: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::with_capacity(args.len());
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--data-dir" {
            if i + 1 >= args.len() {
                return Err("--data-dir 缺少路径参数".to_string());
            }
            i += 2;
        } else {
            out.push(args[i].clone());
            i += 1;
        }
    }
    Ok(out)
}

/// 解析 `admin token create` 的 `--ttl`、`--uses` 与 `--label` 选项。
fn parse_token_create_flags(args: &[String]) -> Result<(u64, u32, String), String> {
    let mut ttl_ms = DEFAULT_TOKEN_TTL_MS;
    let mut max_uses = 1u32;
    let mut label = String::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--ttl" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "--ttl 缺少参数，示例: --ttl 15m".to_string())?;
                ttl_ms = parse_duration_ms(val)?;
                i += 2;
            }
            "--uses" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "--uses 缺少正整数参数".to_string())?;
                max_uses = val
                    .trim()
                    .parse::<u32>()
                    .map_err(|_| format!("--uses 非法整数 '{val}'"))?;
                if max_uses == 0 {
                    return Err("--uses 必须大于 0".to_string());
                }
                i += 2;
            }
            "--label" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "--label 缺少备注文本参数".to_string())?;
                label = val.trim().chars().take(64).collect();
                i += 2;
            }
            other => {
                return Err(format!("未知参数 '{other}'"));
            }
        }
    }
    Ok((ttl_ms, max_uses, label))
}

/// 解析 `admin approve` 的 `--pubkey` 与 `--label` 选项。
fn parse_approve_flags(args: &[String]) -> Result<(Option<String>, String), String> {
    let mut pubkey: Option<String> = None;
    let mut label = String::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--pubkey" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "--pubkey 缺少 64 字符十六进制公钥参数".to_string())?;
                pubkey = Some(val.trim().to_string());
                i += 2;
            }
            "--label" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "--label 缺少备注文本参数".to_string())?;
                label = val.trim().chars().take(64).collect();
                i += 2;
            }
            other => {
                return Err(format!("未知参数 '{other}'"));
            }
        }
    }
    Ok((pubkey, label))
}

/// 返回本地离线管理 CLI 用法说明文本。
fn admin_usage_text() -> &'static str {
    "ZClip 服务端本地离线管理 CLI（需设置 ZCLIP_SERVER_DATA_DIR 或传入 --data-dir <目录>）：\n\
     \n\
       zclip-server admin info\n\
           显示服务端 Ed25519 长期公钥、短指纹与数据目录\n\
       zclip-server admin token create [--ttl 15m] [--uses 1] [--label \"我的设备\"]\n\
           签发一次性/限时设备注册码（数据库仅存哈希，明文仅打印一次）\n\
       zclip-server admin devices\n\
           列出全部已授权与已吊销设备\n\
       zclip-server admin approve <device_id_hex> [--pubkey <64hex>] [--label \"...\"]\n\
           手动批准设备或解除已吊销状态\n\
       zclip-server admin revoke <device_id_hex>\n\
           吊销设备（运行中服务端 ≤ 2 秒内自动踢出并阻断后续请求）\n"
}

#[cfg(test)]
mod tests {
    use std::fs;
    use zclip_crypto::identity::DeviceKeyMaterial;

    use super::*;

    #[test]
    fn duration_parser_supports_all_units() {
        assert_eq!(parse_duration_ms("30s").unwrap(), 30_000);
        assert_eq!(parse_duration_ms("15m").unwrap(), 15 * 60 * 1000);
        assert_eq!(parse_duration_ms("2h").unwrap(), 2 * 60 * 60 * 1000);
        assert_eq!(parse_duration_ms("7d").unwrap(), 7 * 24 * 60 * 60 * 1000);
        assert!(parse_duration_ms("0m").is_err());
        assert!(parse_duration_ms("15w").is_err());
        assert!(parse_duration_ms("abc").is_err());
    }

    #[test]
    fn admin_cli_full_lifecycle_without_plaintext_in_db() {
        let dir = std::env::temp_dir().join(format!(
            "zclip-admin-cli-test-{}",
            hex::encode(random_bytes::<6>())
        ));
        fs::create_dir_all(&dir).unwrap();
        let dir_str = dir.to_string_lossy().to_string();

        // 1. admin info 创建并输出服务端公钥与指纹。
        let info_out =
            run_admin_cli(&["info".into(), "--data-dir".into(), dir_str.clone()]).unwrap();
        assert!(info_out.contains("服务端公钥:"));
        assert!(info_out.contains("公钥短指纹:"));

        // 2. admin token create 生成 zc_enroll_ 注册码且 SQLite 文件不含其明文。
        let tok_out = run_admin_cli(&[
            "token".into(),
            "create".into(),
            "--ttl".into(),
            "10m".into(),
            "--uses".into(),
            "1".into(),
            "--label".into(),
            "测试电脑".into(),
            "--data-dir".into(),
            dir_str.clone(),
        ])
        .unwrap();
        let token_line = tok_out.lines().find(|l| l.starts_with("注册码:")).unwrap();
        let plaintext_tok = token_line.split_whitespace().nth(1).unwrap();
        assert!(plaintext_tok.starts_with(ENROLLMENT_TOKEN_PREFIX));
        assert_eq!(plaintext_tok.len(), ENROLLMENT_TOKEN_PREFIX.len() + 48);

        let db_bytes = fs::read(dir.join("zclip-server.db")).unwrap();
        assert!(
            !db_bytes
                .windows(plaintext_tok.len())
                .any(|w| w == plaintext_tok.as_bytes()),
            "SQLite 数据库中严禁出现注册码明文"
        );

        // 3. admin approve + admin devices + admin revoke。
        let dev = DeviceKeyMaterial::generate();
        let dev_hex = DeviceId(dev.device_id()).to_hex();
        let pub_hex = hex::encode(dev.public_identity().signing_public_key);

        let approve_out = run_admin_cli(&[
            "approve".into(),
            dev_hex.clone(),
            "--pubkey".into(),
            pub_hex,
            "--label".into(),
            "主力Mac".into(),
            "--data-dir".into(),
            dir_str.clone(),
        ])
        .unwrap();
        assert!(approve_out.contains("已批准设备"));

        let list_out =
            run_admin_cli(&["devices".into(), "--data-dir".into(), dir_str.clone()]).unwrap();
        assert!(list_out.contains(&dev_hex));
        assert!(list_out.contains("active"));
        assert!(list_out.contains("主力Mac"));

        let revoke_out = run_admin_cli(&[
            "revoke".into(),
            dev_hex.clone(),
            "--data-dir".into(),
            dir_str.clone(),
        ])
        .unwrap();
        assert!(revoke_out.contains("已吊销设备"));

        let list_after = run_admin_cli(&["devices".into(), "--data-dir".into(), dir_str]).unwrap();
        assert!(list_after.contains("revoked"));

        let _ = fs::remove_dir_all(&dir);
    }
}
