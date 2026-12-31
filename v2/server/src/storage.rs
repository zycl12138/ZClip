//! 服务端元数据 SQLite 与密文 Blob 引用存储模块。
//!
//! 维护业务必需的六张表：`blobs`、`staged_tasks`、`staged_file_chunks`、`membership_owners`、
//! `allowed_devices`（设备准入白名单与吊销状态）与 `enrollment_tokens`（仅存哈希的一次性注册码）：
//! - 内存模式（`data_dir == None`）：使用内存 SQLite，密文字节直接存入 `blobs.data`；
//! - 磁盘模式（`data_dir == Some(dir)`）：SQLite 位于 `dir/zclip-server.db`，
//!   密文字节通过临时文件流式落盘并原子重命名至 `dir/blobs/<digest_hex>.bin`，绝不将 32 MiB 密文缓存在 RAM；
//! - 严格按唯一密文 `digest` 计费，不按投递目标数量重复计费；
//! - 超配额时明确返回 `StorageError::QuotaFull`，绝不静默删除任何未过期任务；
//! - 磁盘 `.bin` 文件的写入、原子提交、完整性自愈与孤儿删除均在持锁临界区内完成，消除并发竞态。

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::{
    params, params_from_iter, Connection, OptionalExtension, ToSql, TransactionBehavior,
};
use thiserror::Error;
use zclip_crypto::canonical::from_canonical_cbor;
use zclip_crypto::{random_bytes, sha256};
use zclip_protocol::delivery::DeliveryDescriptor;
use zclip_protocol::relay::{BackfillEventItem, StageFileChunkSpec};
use zclip_protocol::types::{DeviceId, Digest32, EventId, GroupId, MembershipId};

use crate::config::ServerConfig;

/// 暂存任务状态：待目标补收。
const TASK_STATUS_PENDING: i64 = 0;
/// 暂存任务状态：目标已回执确认完成。
const TASK_STATUS_COMPLETED: i64 = 1;
/// 暂存任务状态：已被精确取消。
const TASK_STATUS_CANCELED: i64 = 2;
/// SQLite `IN (...)` 批量查询单批最大参数数（安全低于 SQLite 默认上限，彻底消除 N+1 查询）。
const SQL_IN_BATCH_SIZE: usize = 400;
/// 遗留流式上传临时文件清理阈值（10 分钟）。
const STALE_TEMP_BLOB_MAX_AGE: Duration = Duration::from_secs(10 * 60);

/// 持久化白名单设备的准入状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceAllowStatus {
    /// 已授权可接入。
    Active,
    /// 已被管理员吊销，禁止接入与继续使用已有会话。
    Revoked,
}

impl DeviceAllowStatus {
    /// 转为数据库存储字符串。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Revoked => "revoked",
        }
    }

    /// 从数据库字符串解析设备状态。
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "active" => Some(Self::Active),
            "revoked" => Some(Self::Revoked),
            _ => None,
        }
    }
}

/// 持久化设备白名单记录（`allowed_devices` 表行）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowedDeviceRecord {
    /// 设备标识（32 字节）。
    pub device_id: DeviceId,
    /// 设备 Ed25519 签名公钥（32 字节；仅按设备 ID 预先批准时尚未连接可能为全零占位）。
    pub signing_public_key: [u8; 32],
    /// 管理员或设备备注名称。
    pub label: String,
    /// 设备状态（`active` / `revoked`）。
    pub status: DeviceAllowStatus,
    /// 首次加入白名单时间（Unix 毫秒）。
    pub created_at_ms: u64,
    /// 最近认证活跃时间（Unix 毫秒）。
    pub last_seen_at_ms: u64,
    /// 吊销时间（Unix 毫秒，活跃设备为 `None`）。
    pub revoked_at_ms: Option<u64>,
}

/// 存储层错误类型。
#[derive(Debug, Error)]
pub enum StorageError {
    /// 超过组数、单组事件数或密文容量配额（对应 HTTP 507）。
    #[error("服务端暂存配额已满: {0}")]
    QuotaFull(String),

    /// 同 `event_id` 累计文件加密分块总大小超过服务端单文件上限（对应 HTTP 413）。
    #[error("文件分块累计大小 {total_bytes} 字节超出服务端上限 {max_bytes} 字节")]
    FileTooLarge {
        /// 累计加密分块总大小（字节）。
        total_bytes: u64,
        /// 服务端配置上限（字节）。
        max_bytes: u64,
    },

    /// 同 `event_id` 跨不同来源设备或不同同步组的非法覆盖/越权追加（对应 HTTP 403）。
    #[error("事件归属冲突: {0}")]
    EventOwnershipConflict(String),

    /// 对应暂存任务已被取消或过期清理，拒绝写入孤儿密文（对应 HTTP 410）。
    #[error("关联暂存任务已取消或过期，拒绝写入孤儿密文")]
    TaskNotActive,

    /// 密文体不存在或尚未上传。
    #[error("密文 Blob 不存在")]
    BlobNotFound,

    /// 摘要长度元数据冲突。
    #[error("密文摘要与声明长度不一致")]
    DigestLengthConflict,

    /// 数据库访问错误。
    #[error("SQLite 存储错误: {0}")]
    Sqlite(#[from] rusqlite::Error),

    /// 磁盘文件读写错误。
    #[error("密文文件存储错误: {0}")]
    Io(#[from] std::io::Error),

    /// 描述符解码错误。
    #[error("暂存描述符解析失败: {0}")]
    CorruptDescriptor(String),
}

/// 暂存写入结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StageOutcome {
    /// 该摘要对应的完整密文是否已在服务端存在（已存在则客户端可免重复上传）。
    pub blob_already_present: bool,
    /// 本次生效的暂存截止时间（Unix 毫秒）。
    pub staging_expires_at_ms: u64,
}

/// 跨网文件分块暂存写入结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StageFileOutcome {
    /// 与请求分块顺序一一对应，标记服务端是否已持有该密文分块（存在时免重复上传）。
    pub chunk_already_present: Vec<bool>,
    /// 本次生效的暂存截止时间（Unix 毫秒）。
    pub staging_expires_at_ms: u64,
}

/// 过期数据清理统计。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StorageCleanupStats {
    /// 删除的过期或已终结暂存任务数。
    pub removed_staged_tasks: usize,
    /// 删除的过期跨网文件分块暂存记录数。
    pub removed_staged_file_chunks: usize,
    /// 回收的孤儿密文 Blob 数。
    pub removed_orphan_blobs: usize,
    /// 清理的过期注册码条数。
    pub removed_expired_enrollment_tokens: usize,
    /// 清理的超时遗留 `.tmp-*` 临时文件数。
    pub removed_stale_temp_blobs: usize,
}

/// 存储层配额约束快照。
#[derive(Debug, Clone, Copy)]
struct QuotaLimits {
    max_groups: usize,
    max_staged_events_per_group: usize,
    staging_retention_ms: u64,
    max_group_blob_bytes: u64,
    max_instance_blob_bytes: u64,
    max_relay_file_bytes: u64,
}

/// 服务端 SQLite 与密文 Blob 存储句柄。
pub struct RelayStorage {
    conn: Mutex<Connection>,
    blob_dir: Option<PathBuf>,
    quotas: QuotaLimits,
}

impl RelayStorage {
    /// 按服务端配置初始化存储层（支持零磁盘内存模式与目录持久化模式）。
    pub fn open(config: &ServerConfig) -> Result<Self, StorageError> {
        let (conn, blob_dir) = match &config.data_dir {
            None => (Connection::open_in_memory()?, None),
            Some(dir) => {
                fs::create_dir_all(dir)?;
                let blobs = dir.join("blobs");
                fs::create_dir_all(&blobs)?;
                let db_path = dir.join("zclip-server.db");
                let conn = Connection::open(db_path)?;
                conn.pragma_update(None, "journal_mode", "WAL")?;
                conn.pragma_update(None, "synchronous", "NORMAL")?;
                conn.pragma_update(None, "busy_timeout", 5000i64)?;
                (conn, Some(blobs))
            }
        };

        // 限制 SQLite 页缓存体积，确保轻量运行与极低内存占用。
        conn.pragma_update(None, "temp_store", "MEMORY")?;
        conn.pragma_update(None, "cache_size", -4000i64)?;

        init_schema(&conn)?;

        Ok(Self {
            conn: Mutex::new(conn),
            blob_dir,
            quotas: QuotaLimits {
                max_groups: config.max_groups,
                max_staged_events_per_group: config.max_staged_events_per_group,
                staging_retention_ms: config.staging_retention_ms,
                max_group_blob_bytes: config.max_group_blob_bytes,
                max_instance_blob_bytes: config.max_instance_blob_bytes,
                max_relay_file_bytes: config.max_relay_file_bytes,
            },
        })
    }

    /// 查询指定设备的白名单/吊销记录。
    pub fn get_device_record(
        &self,
        device_id: DeviceId,
    ) -> Result<Option<AllowedDeviceRecord>, StorageError> {
        let conn = lock_unpoisoned(&self.conn);
        let row = conn
            .query_row(
                "SELECT device_id, signing_public_key, label, status, created_at_ms, last_seen_at_ms, revoked_at_ms
                 FROM allowed_devices
                 WHERE device_id = ?1",
                params![device_id.as_bytes().as_slice()],
                parse_allowed_device_row,
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some(parsed) => Ok(Some(parsed?)),
        }
    }

    /// 列出全部已登记设备（按创建时间倒序排列，供 `admin devices` 展示）。
    pub fn list_allowed_devices(&self) -> Result<Vec<AllowedDeviceRecord>, StorageError> {
        let conn = lock_unpoisoned(&self.conn);
        let mut stmt = conn.prepare(
            "SELECT device_id, signing_public_key, label, status, created_at_ms, last_seen_at_ms, revoked_at_ms
             FROM allowed_devices
             ORDER BY created_at_ms DESC",
        )?;
        let rows = stmt.query_map([], parse_allowed_device_row)?;
        let mut out = Vec::new();
        for row_res in rows {
            out.push(row_res??);
        }
        Ok(out)
    }

    /// 新增或更新白名单设备为活跃状态（清除 `revoked_at_ms`）；
    /// 自动准入路径须先核验设备非 `revoked`，显式 `admin approve` 可直接调用以重新激活设备。
    pub fn upsert_allowed_device(
        &self,
        device_id: DeviceId,
        signing_public_key: [u8; 32],
        label: &str,
        now_ms: u64,
    ) -> Result<(), StorageError> {
        let conn = lock_unpoisoned(&self.conn);
        let now_i64 = clamp_i64(now_ms);
        let has_nonzero_key = signing_public_key != [0u8; 32];
        let trimmed_label = label.trim();
        conn.execute(
            "INSERT INTO allowed_devices (
                device_id,
                signing_public_key,
                label,
                status,
                created_at_ms,
                last_seen_at_ms,
                revoked_at_ms
             ) VALUES (?1, ?2, ?3, 'active', ?4, ?4, NULL)
             ON CONFLICT(device_id) DO UPDATE SET
                signing_public_key = CASE WHEN ?5 THEN excluded.signing_public_key ELSE allowed_devices.signing_public_key END,
                label = CASE WHEN ?6 != '' THEN ?6 ELSE allowed_devices.label END,
                status = 'active',
                last_seen_at_ms = excluded.last_seen_at_ms,
                revoked_at_ms = NULL",
            params![
                device_id.as_bytes().as_slice(),
                signing_public_key.as_slice(),
                trimmed_label,
                now_i64,
                has_nonzero_key,
                trimmed_label,
            ],
        )?;
        Ok(())
    }

    /// 刷新已授权设备的最近活跃时间戳。
    pub fn touch_device_last_seen(
        &self,
        device_id: DeviceId,
        now_ms: u64,
    ) -> Result<(), StorageError> {
        let conn = lock_unpoisoned(&self.conn);
        conn.execute(
            "UPDATE allowed_devices SET last_seen_at_ms = ?1 WHERE device_id = ?2",
            params![clamp_i64(now_ms), device_id.as_bytes().as_slice()],
        )?;
        Ok(())
    }

    /// 刷新已授权设备最近活跃时间，并在其持久化公钥为全零占位时补齐真实 Ed25519 公钥。
    pub fn touch_device_and_sync_key(
        &self,
        device_id: DeviceId,
        signing_public_key: [u8; 32],
        now_ms: u64,
    ) -> Result<(), StorageError> {
        let conn = lock_unpoisoned(&self.conn);
        conn.execute(
            "UPDATE allowed_devices
             SET last_seen_at_ms = ?1,
                 signing_public_key = CASE WHEN signing_public_key = ?2 THEN ?3 ELSE signing_public_key END
             WHERE device_id = ?4",
            params![
                clamp_i64(now_ms),
                [0u8; 32].as_slice(),
                signing_public_key.as_slice(),
                device_id.as_bytes().as_slice(),
            ],
        )?;
        Ok(())
    }

    /// 将指定设备标记为 `revoked`（若此前未在白名单中则写入一条 `revoked` 占位记录确保永不通过）。
    ///
    /// 返回值表示该设备此前是否已存在白名单记录。
    pub fn revoke_device(&self, device_id: DeviceId, now_ms: u64) -> Result<bool, StorageError> {
        let mut conn = lock_unpoisoned(&self.conn);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now_i64 = clamp_i64(now_ms);
        let dev_bytes = device_id.as_bytes().as_slice();

        let updated = tx.execute(
            "UPDATE allowed_devices
             SET status = 'revoked', revoked_at_ms = ?1
             WHERE device_id = ?2",
            params![now_i64, dev_bytes],
        )?;

        if updated == 0 {
            tx.execute(
                "INSERT INTO allowed_devices (
                    device_id,
                    signing_public_key,
                    label,
                    status,
                    created_at_ms,
                    last_seen_at_ms,
                    revoked_at_ms
                 ) VALUES (?1, ?2, '', 'revoked', ?3, ?3, ?3)",
                params![dev_bytes, [0u8; 32].as_slice(), now_i64],
            )?;
        }

        tx.commit()?;
        Ok(updated > 0)
    }

    /// 查询全部已吊销设备的 `DeviceId` 列表（供运行时 ≤ 2 秒同步跨进程 CLI 吊销状态）。
    pub fn list_revoked_device_ids(&self) -> Result<Vec<DeviceId>, StorageError> {
        let conn = lock_unpoisoned(&self.conn);
        let mut stmt =
            conn.prepare("SELECT device_id FROM allowed_devices WHERE status = 'revoked'")?;
        let rows = stmt.query_map([], |row| row.get::<_, Vec<u8>>(0))?;
        let mut out = Vec::new();
        for row_res in rows {
            if let Ok(arr) = <[u8; 32]>::try_from(row_res?) {
                out.push(DeviceId(arr));
            }
        }
        Ok(out)
    }

    /// 持久化一条仅含摘要（严禁明文）的限时/限次设备注册码记录。
    pub fn create_enrollment_token(
        &self,
        token_id: &str,
        token_hash: [u8; 32],
        label: &str,
        max_uses: u32,
        expires_at_ms: u64,
        now_ms: u64,
    ) -> Result<(), StorageError> {
        let conn = lock_unpoisoned(&self.conn);
        conn.execute(
            "INSERT INTO enrollment_tokens (
                token_id,
                token_hash,
                label,
                max_uses,
                used_count,
                expires_at_ms,
                created_at_ms
             ) VALUES (?1, ?2, ?3, ?4, 0, ?5, ?6)",
            params![
                token_id,
                token_hash.as_slice(),
                label.trim(),
                i64::from(max_uses),
                clamp_i64(expires_at_ms),
                clamp_i64(now_ms),
            ],
        )?;
        Ok(())
    }

    /// 列出所有未过期且仍有剩余次数的注册码 `(token_id, token_hash, label)`。
    pub fn list_active_enrollment_token_hashes(
        &self,
        now_ms: u64,
    ) -> Result<Vec<(String, [u8; 32], String)>, StorageError> {
        let conn = lock_unpoisoned(&self.conn);
        let mut stmt = conn.prepare(
            "SELECT token_id, token_hash, label
             FROM enrollment_tokens
             WHERE used_count < max_uses AND expires_at_ms > ?1",
        )?;
        let rows = stmt.query_map(params![clamp_i64(now_ms)], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for row_res in rows {
            let (token_id, hash_raw, label) = row_res?;
            if let Ok(arr) = <[u8; 32]>::try_from(hash_raw) {
                out.push((token_id, arr, label));
            }
        }
        Ok(out)
    }

    /// 在单条短写事务内原子核销注册码并将设备写入白名单，彻底杜绝并发重放超用与吊销设备复活。
    pub fn consume_enrollment_token_and_enroll_device(
        &self,
        token_id: &str,
        device_id: DeviceId,
        signing_public_key: [u8; 32],
        label: &str,
        now_ms: u64,
    ) -> Result<bool, StorageError> {
        let mut conn = lock_unpoisoned(&self.conn);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now_i64 = clamp_i64(now_ms);
        let dev_bytes = device_id.as_bytes().as_slice();

        // 若该设备已被明确吊销，绝不消耗注册码也绝不重新激活。
        let existing_status: Option<String> = tx
            .query_row(
                "SELECT status FROM allowed_devices WHERE device_id = ?1",
                params![dev_bytes],
                |row| row.get(0),
            )
            .optional()?;
        if existing_status.as_deref() == Some("revoked") {
            tx.commit()?;
            return Ok(false);
        }

        let affected = tx.execute(
            "UPDATE enrollment_tokens
             SET used_count = used_count + 1
             WHERE token_id = ?1 AND used_count < max_uses AND expires_at_ms > ?2",
            params![token_id, now_i64],
        )?;
        if affected != 1 {
            tx.commit()?;
            return Ok(false);
        }

        let trimmed_label = label.trim();
        tx.execute(
            "INSERT INTO allowed_devices (
                device_id,
                signing_public_key,
                label,
                status,
                created_at_ms,
                last_seen_at_ms,
                revoked_at_ms
             ) VALUES (?1, ?2, ?3, 'active', ?4, ?4, NULL)
             ON CONFLICT(device_id) DO UPDATE SET
                signing_public_key = excluded.signing_public_key,
                label = CASE WHEN ?3 != '' THEN ?3 ELSE allowed_devices.label END,
                status = 'active',
                last_seen_at_ms = excluded.last_seen_at_ms,
                revoked_at_ms = NULL",
            params![
                dev_bytes,
                signing_public_key.as_slice(),
                trimmed_label,
                now_i64,
            ],
        )?;

        tx.commit()?;
        Ok(true)
    }

    /// 清理所有已过期的设备注册码记录。
    pub fn purge_expired_enrollment_tokens(&self, now_ms: u64) -> Result<usize, StorageError> {
        let conn = lock_unpoisoned(&self.conn);
        let removed = conn.execute(
            "DELETE FROM enrollment_tokens WHERE expires_at_ms <= ?1",
            params![clamp_i64(now_ms)],
        )?;
        Ok(removed)
    }

    /// 磁盘持久化模式下生成一条位于 `<data_dir>/blobs/.tmp-<hex>` 的唯一流式临时文件路径；
    /// 纯内存模式返回 `None`。
    pub fn create_temp_blob_path(&self) -> Option<PathBuf> {
        let dir = self.blob_dir.as_ref()?;
        Some(dir.join(format!(".tmp-{}", hex::encode(random_bytes::<12>()))))
    }

    /// 在持锁临界区内复核活跃引用后，将已通过流式长度与 SHA-256 校验的临时文件原子重命名为最终密文文件。
    ///
    /// 若关联任务已被取消或过期，立即删除临时文件并返回 `Ok(false)`，绝不残留孤儿密文。
    pub fn commit_temp_blob_if_referenced(
        &self,
        digest: Digest32,
        temp_path: &Path,
        byte_len: usize,
    ) -> Result<bool, StorageError> {
        let conn = lock_unpoisoned(&self.conn);
        let now_i64 = clamp_i64(current_unix_ms());
        if !has_active_blob_reference_conn(&conn, &digest, now_i64)? {
            let _ = fs::remove_file(temp_path);
            return Ok(false);
        }

        let Some(dir) = self.blob_dir.as_deref() else {
            let _ = fs::remove_file(temp_path);
            return Err(StorageError::Io(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "纯内存模式不支持磁盘临时文件提交",
            )));
        };

        let final_path = blob_file_path(dir, &digest);
        let already_complete = final_path
            .metadata()
            .is_ok_and(|meta| meta.is_file() && meta.len() == byte_len as u64);

        if already_complete {
            let _ = fs::remove_file(temp_path);
        } else {
            // Windows 目标文件若已存在（如历史损坏截断文件），rename 前先安全移除。
            if final_path.exists() {
                let _ = fs::remove_file(&final_path);
            }
            if let Err(err) = fs::rename(temp_path, &final_path) {
                let _ = fs::remove_file(temp_path);
                return Err(StorageError::Io(err));
            }
        }

        conn.execute(
            "UPDATE blobs SET length = ?1 WHERE digest = ?2",
            params![clamp_i64(byte_len as u64), digest.as_bytes().as_slice()],
        )?;
        Ok(true)
    }

    /// 清理 `<data_dir>/blobs/` 目录下超过指定时长的遗留 `.tmp-*` 临时文件。
    pub fn purge_stale_temp_blobs(&self, max_age: Duration) -> usize {
        let Some(dir) = self.blob_dir.as_deref() else {
            return 0;
        };
        let Ok(entries) = fs::read_dir(dir) else {
            return 0;
        };
        let mut removed = 0usize;
        for entry in entries.flatten() {
            let file_name = entry.file_name();
            let Some(name_str) = file_name.to_str() else {
                continue;
            };
            if !name_str.starts_with(".tmp-") {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let is_stale = meta
                .modified()
                .ok()
                .and_then(|mtime| SystemTime::now().duration_since(mtime).ok())
                .is_some_and(|age| age >= max_age);
            if is_stale && fs::remove_file(entry.path()).is_ok() {
                removed += 1;
            }
        }
        removed
    }

    /// 登记或查询 `(group_id, membership_id) -> owner_device_id` 持久化归属绑定。
    ///
    /// 首次出现时写入绑定关系并返回传入值；已存在时返回持久化记录中的真实 `(group_id, owner_device_id)`。
    pub fn claim_or_verify_membership_owner(
        &self,
        group_id: GroupId,
        membership_id: MembershipId,
        device_id: DeviceId,
        now_ms: u64,
    ) -> Result<(GroupId, DeviceId), StorageError> {
        let mut conn = lock_unpoisoned(&self.conn);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mid_bytes = membership_id.as_bytes().as_slice();
        let now_i64 = clamp_i64(now_ms);

        let existing: Option<(Vec<u8>, Vec<u8>)> = tx
            .query_row(
                "SELECT group_id, owner_device_id FROM membership_owners WHERE membership_id = ?1",
                params![mid_bytes],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;

        if let Some((gid_raw, owner_raw)) = existing {
            let stored_group = <[u8; 16]>::try_from(gid_raw)
                .map(GroupId)
                .map_err(|_| StorageError::CorruptDescriptor("损坏的 group_id 归属记录".into()))?;
            let stored_owner = <[u8; 32]>::try_from(owner_raw).map(DeviceId).map_err(|_| {
                StorageError::CorruptDescriptor("损坏的 owner_device_id 归属记录".into())
            })?;

            if stored_group == group_id && stored_owner == device_id {
                tx.execute(
                    "UPDATE membership_owners SET updated_at_ms = ?1 WHERE membership_id = ?2",
                    params![now_i64, mid_bytes],
                )?;
            }
            tx.commit()?;
            return Ok((stored_group, stored_owner));
        }

        tx.execute(
            "INSERT INTO membership_owners (membership_id, group_id, owner_device_id, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                mid_bytes,
                group_id.as_bytes().as_slice(),
                device_id.as_bytes().as_slice(),
                now_i64,
            ],
        )?;
        tx.commit()?;
        Ok((group_id, device_id))
    }

    /// 查询指定 `membership_id` 的持久化设备归属（未绑定时返回 `Ok(None)`）。
    pub fn find_membership_owner(
        &self,
        membership_id: MembershipId,
    ) -> Result<Option<(GroupId, DeviceId)>, StorageError> {
        let conn = lock_unpoisoned(&self.conn);
        let row: Option<(Vec<u8>, Vec<u8>)> = conn
            .query_row(
                "SELECT group_id, owner_device_id FROM membership_owners WHERE membership_id = ?1",
                params![membership_id.as_bytes().as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;

        match row {
            None => Ok(None),
            Some((gid_raw, owner_raw)) => {
                let stored_group = <[u8; 16]>::try_from(gid_raw).map(GroupId).map_err(|_| {
                    StorageError::CorruptDescriptor("损坏的 group_id 归属记录".into())
                })?;
                let stored_owner = <[u8; 32]>::try_from(owner_raw).map(DeviceId).map_err(|_| {
                    StorageError::CorruptDescriptor("损坏的 owner_device_id 归属记录".into())
                })?;
                Ok(Some((stored_group, stored_owner)))
            }
        }
    }

    /// 登记离线密文暂存任务并严格执行四项配额检查。
    ///
    /// 事务仅包含轻量元数据查询与写入，不涉及任何网络或大文件 IO。
    #[allow(clippy::too_many_arguments)]
    pub fn stage_event(
        &self,
        descriptor: &DeliveryDescriptor,
        descriptor_cbor: &[u8],
        stage_targets: &[MembershipId],
        staging_expires_at_ms: u64,
        now_ms: u64,
    ) -> Result<StageOutcome, StorageError> {
        let mut conn = lock_unpoisoned(&self.conn);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let group_bytes = descriptor.origin_group_id.as_bytes().as_slice();
        let event_bytes = descriptor.event_id.as_bytes().as_slice();
        let source_bytes = descriptor.source_membership_id.as_bytes().as_slice();
        let digest_bytes = descriptor.ciphertext_digest.as_bytes().as_slice();
        let now_i64 = clamp_i64(now_ms);
        let capped_expires_ms =
            staging_expires_at_ms.min(now_ms.saturating_add(self.quotas.staging_retention_ms));
        let expires_i64 = clamp_i64(capped_expires_ms);

        // 1 & 2. 核对活跃同步组数与单组暂存事件数上限（统一统计 staged_tasks 与 staged_file_chunks）。
        check_group_and_event_quotas(&tx, &self.quotas, group_bytes, event_bytes, now_i64)?;

        // 3. 核对单组与实例唯一密文容量配额（按唯一 digest 计费，多目标不重复计费）。
        let existing_blob_meta: Option<(i64, bool)> = tx
            .query_row(
                "SELECT length, data IS NOT NULL FROM blobs WHERE digest = ?1",
                params![digest_bytes],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;

        if let Some((existing_len, _)) = existing_blob_meta {
            if existing_len as u64 != descriptor.ciphertext_length {
                return Err(StorageError::DigestLengthConflict);
            }
        }

        let digest_counted_in_group: bool = tx.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM staged_tasks
                WHERE group_id = ?1 AND ciphertext_digest = ?2
                  AND status = ?3 AND staging_expires_at_ms > ?4
            ) OR EXISTS(
                SELECT 1 FROM staged_file_chunks
                WHERE group_id = ?1 AND digest = ?2
                  AND expires_at_ms > ?4
            )",
            params![group_bytes, digest_bytes, TASK_STATUS_PENDING, now_i64],
            |row| row.get(0),
        )?;

        if !digest_counted_in_group {
            let group_used_bytes = query_group_active_blob_bytes(&tx, group_bytes, now_i64)?;
            let projected_group = group_used_bytes.saturating_add(descriptor.ciphertext_length);
            if projected_group > self.quotas.max_group_blob_bytes {
                return Err(StorageError::QuotaFull(format!(
                    "单组密文容量超过上限 {} 字节",
                    self.quotas.max_group_blob_bytes
                )));
            }
        }

        let digest_counted_in_instance: bool = tx.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM staged_tasks
                WHERE ciphertext_digest = ?1 AND status = ?2 AND staging_expires_at_ms > ?3
            ) OR EXISTS(
                SELECT 1 FROM staged_file_chunks
                WHERE digest = ?1 AND expires_at_ms > ?3
            )",
            params![digest_bytes, TASK_STATUS_PENDING, now_i64],
            |row| row.get(0),
        )?;

        if !digest_counted_in_instance {
            let instance_used_bytes = query_instance_active_blob_bytes(&tx, now_i64)?;
            let projected_instance =
                instance_used_bytes.saturating_add(descriptor.ciphertext_length);
            if projected_instance > self.quotas.max_instance_blob_bytes {
                return Err(StorageError::QuotaFull(format!(
                    "实例总密文容量超过上限 {} 字节",
                    self.quotas.max_instance_blob_bytes
                )));
            }
        }

        // 4. 登记密文元数据记录（保留已有密文内容不覆盖）。
        tx.execute(
            "INSERT OR IGNORE INTO blobs (digest, length, group_id, data)
             VALUES (?1, ?2, ?3, NULL)",
            params![
                digest_bytes,
                clamp_i64(descriptor.ciphertext_length),
                group_bytes
            ],
        )?;

        // 5. 逐目标幂等写入暂存任务。
        {
            let mut stmt = tx.prepare(
                "INSERT OR IGNORE INTO staged_tasks (
                    event_id,
                    group_id,
                    source_membership_id,
                    target_membership_id,
                    descriptor_cbor,
                    ciphertext_digest,
                    staging_expires_at_ms,
                    status
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?;
            for target in stage_targets {
                stmt.execute(params![
                    event_bytes,
                    group_bytes,
                    source_bytes,
                    target.as_bytes().as_slice(),
                    descriptor_cbor,
                    digest_bytes,
                    expires_i64,
                    TASK_STATUS_PENDING,
                ])?;
            }
        }

        tx.commit()?;

        let blob_already_present = match &self.blob_dir {
            None => existing_blob_meta.is_some_and(|(_, has_data)| has_data),
            Some(dir) => blob_file_path(dir, &descriptor.ciphertext_digest)
                .metadata()
                .is_ok_and(|meta| meta.is_file() && meta.len() == descriptor.ciphertext_length),
        };

        Ok(StageOutcome {
            blob_already_present,
            staging_expires_at_ms: capped_expires_ms,
        })
    }

    /// 批量登记跨网文件加密分块的授权暂存记录并严格执行归属、累计上限与四项存储配额校验。
    ///
    /// 使用分批 `IN (...)` 预查询替代 N+1 查询，并确保同 `event_id` 不可被其他设备/组覆盖或绕过 50 MiB 上限。
    #[allow(clippy::too_many_arguments)]
    pub fn stage_file_chunks(
        &self,
        event_id: EventId,
        group_id: GroupId,
        source_device_id: DeviceId,
        targets: &[MembershipId],
        chunks: &[StageFileChunkSpec],
        staging_expires_at_ms: u64,
        now_ms: u64,
    ) -> Result<StageFileOutcome, StorageError> {
        // 先按摘要去重并检查同一请求内是否存在同摘要不同长度的冲突。
        let mut unique_chunks: Vec<(Digest32, u32)> = Vec::with_capacity(chunks.len());
        let mut seen_lengths: HashMap<Digest32, u32> = HashMap::with_capacity(chunks.len());
        for chunk in chunks {
            if let Some(&prev_len) = seen_lengths.get(&chunk.digest) {
                if prev_len != chunk.length {
                    return Err(StorageError::DigestLengthConflict);
                }
            } else {
                seen_lengths.insert(chunk.digest, chunk.length);
                unique_chunks.push((chunk.digest, chunk.length));
            }
        }

        let retention_cap_ms = now_ms.saturating_add(self.quotas.staging_retention_ms);
        let capped_expires_ms = staging_expires_at_ms.min(retention_cap_ms);

        let mem_present: HashMap<Digest32, bool> = {
            let mut conn = lock_unpoisoned(&self.conn);
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

            let group_bytes = group_id.as_bytes().as_slice();
            let event_bytes = event_id.as_bytes().as_slice();
            let source_dev_bytes = source_device_id.as_bytes().as_slice();
            let now_i64 = clamp_i64(now_ms);
            let expires_i64 = clamp_i64(capped_expires_ms);
            let retention_cap_i64 = clamp_i64(retention_cap_ms);

            // 1. 校验同 event_id 归属一致性：禁止跨 source_device_id 或跨 group_id 越权覆盖/追加/续期。
            let existing_owner: Option<(Vec<u8>, Vec<u8>)> = tx
                .query_row(
                    "SELECT group_id, source_device_id FROM staged_file_chunks
                     WHERE event_id = ?1 LIMIT 1",
                    params![event_bytes],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            if let Some((existing_group, existing_source)) = existing_owner {
                if existing_group.as_slice() != group_bytes
                    || existing_source.as_slice() != source_dev_bytes
                {
                    return Err(StorageError::EventOwnershipConflict(
                        "该 event_id 已归属其他来源设备或同步组，拒绝覆盖或追加".to_string(),
                    ));
                }
            }

            // 若 staged_tasks 中已有该 event_id 的待补收任务，同样校验其 group_id 一致。
            let existing_task_group: Option<Vec<u8>> = tx
                .query_row(
                    "SELECT group_id FROM staged_tasks
                     WHERE event_id = ?1 AND status = ?2 AND staging_expires_at_ms > ?3
                     LIMIT 1",
                    params![event_bytes, TASK_STATUS_PENDING, now_i64],
                    |row| row.get(0),
                )
                .optional()?;
            if let Some(task_group) = existing_task_group {
                if task_group.as_slice() != group_bytes {
                    return Err(StorageError::EventOwnershipConflict(
                        "该 event_id 所属同步组与已有暂存任务不一致".to_string(),
                    ));
                }
            }

            // 2. 校验同 event_id 累计加密分块总大小（已有活跃分块 + 本次新增去重后）不得超过 max_relay_file_bytes。
            let existing_event_chunks = query_existing_event_chunks(&tx, event_bytes, now_i64)?;
            let mut cumulative_bytes: u64 = 0;
            for (&digest, &len) in &existing_event_chunks {
                if let Some(&req_len) = seen_lengths.get(&digest) {
                    if u64::from(req_len) != len {
                        return Err(StorageError::DigestLengthConflict);
                    }
                }
                cumulative_bytes = cumulative_bytes.saturating_add(len);
            }
            for &(digest, length) in &unique_chunks {
                if !existing_event_chunks.contains_key(&digest) {
                    cumulative_bytes = cumulative_bytes.saturating_add(u64::from(length));
                }
            }
            if cumulative_bytes > self.quotas.max_relay_file_bytes {
                return Err(StorageError::FileTooLarge {
                    total_bytes: cumulative_bytes,
                    max_bytes: self.quotas.max_relay_file_bytes,
                });
            }

            // 3. 核对活跃同步组数与单组活跃暂存事件数配额（堵住通过 /v1/files/stage 无限建假组/假事件）。
            check_group_and_event_quotas(&tx, &self.quotas, group_bytes, event_bytes, now_i64)?;

            // 4. 批量查询已存在 blobs 及组/实例活跃引用集合，彻底避免 N+1 SELECT。
            let existing_blobs = batch_query_blobs(&tx, &unique_chunks)?;
            let in_group_digests =
                batch_query_active_group_digests(&tx, group_bytes, now_i64, &unique_chunks)?;
            let in_instance_digests =
                batch_query_active_instance_digests(&tx, now_i64, &unique_chunks)?;

            let mut additional_group_bytes: u64 = 0;
            let mut additional_instance_bytes: u64 = 0;
            let mut mem_present = HashMap::with_capacity(unique_chunks.len());

            for &(digest, length) in &unique_chunks {
                if let Some(&(existing_len, has_data)) = existing_blobs.get(&digest) {
                    if existing_len != u64::from(length) {
                        return Err(StorageError::DigestLengthConflict);
                    }
                    mem_present.insert(digest, has_data);
                } else {
                    mem_present.insert(digest, false);
                }

                if !in_group_digests.contains(&digest) {
                    additional_group_bytes =
                        additional_group_bytes.saturating_add(u64::from(length));
                }
                if !in_instance_digests.contains(&digest) {
                    additional_instance_bytes =
                        additional_instance_bytes.saturating_add(u64::from(length));
                }
            }

            if additional_group_bytes > 0 {
                let group_used_bytes = query_group_active_blob_bytes(&tx, group_bytes, now_i64)?;
                if group_used_bytes.saturating_add(additional_group_bytes)
                    > self.quotas.max_group_blob_bytes
                {
                    return Err(StorageError::QuotaFull(format!(
                        "单组密文容量超过上限 {} 字节",
                        self.quotas.max_group_blob_bytes
                    )));
                }
            }
            if additional_instance_bytes > 0 {
                let instance_used_bytes = query_instance_active_blob_bytes(&tx, now_i64)?;
                if instance_used_bytes.saturating_add(additional_instance_bytes)
                    > self.quotas.max_instance_blob_bytes
                {
                    return Err(StorageError::QuotaFull(format!(
                        "实例总密文容量超过上限 {} 字节",
                        self.quotas.max_instance_blob_bytes
                    )));
                }
            }

            // 5. 批量登记所有唯一分块的密文元数据记录（保留已有密文不覆盖）。
            {
                let mut blob_stmt = tx.prepare(
                    "INSERT OR IGNORE INTO blobs (digest, length, group_id, data)
                     VALUES (?1, ?2, ?3, NULL)",
                )?;
                for &(digest, length) in &unique_chunks {
                    blob_stmt.execute(params![
                        digest.as_bytes().as_slice(),
                        i64::from(length),
                        group_bytes,
                    ])?;
                }
            }

            // 6. 逐目标 × 逐分块幂等写入下载授权记录；仅允许原 source_device_id 续期且受 staging_retention_ms 封顶。
            {
                let mut chunk_stmt = tx.prepare(
                    "INSERT INTO staged_file_chunks (
                        target_membership_id,
                        event_id,
                        digest,
                        group_id,
                        source_device_id,
                        chunk_length,
                        expires_at_ms
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                    ON CONFLICT(target_membership_id, event_id, digest)
                    DO UPDATE SET expires_at_ms = MIN(?8, MAX(expires_at_ms, excluded.expires_at_ms))
                    WHERE source_device_id = excluded.source_device_id
                      AND group_id = excluded.group_id",
                )?;
                for target in targets {
                    let target_bytes = target.as_bytes().as_slice();
                    for &(digest, length) in &unique_chunks {
                        chunk_stmt.execute(params![
                            target_bytes,
                            event_bytes,
                            digest.as_bytes().as_slice(),
                            group_bytes,
                            source_dev_bytes,
                            i64::from(length),
                            expires_i64,
                            retention_cap_i64,
                        ])?;
                    }
                }
            }

            tx.commit()?;
            mem_present
        };

        // 磁盘存在性探测（调用方已运行在 spawn_blocking 线程池内）。
        let chunk_already_present = match &self.blob_dir {
            None => chunks
                .iter()
                .map(|c| mem_present.get(&c.digest).copied().unwrap_or(false))
                .collect(),
            Some(dir) => {
                let mut disk_cache: HashMap<Digest32, bool> =
                    HashMap::with_capacity(unique_chunks.len());
                for &(digest, length) in &unique_chunks {
                    let exists = blob_file_path(dir, &digest)
                        .metadata()
                        .is_ok_and(|meta| meta.is_file() && meta.len() == u64::from(length));
                    disk_cache.insert(digest, exists);
                }
                chunks
                    .iter()
                    .map(|c| disk_cache.get(&c.digest).copied().unwrap_or(false))
                    .collect()
            }
        };

        Ok(StageFileOutcome {
            chunk_already_present,
            staging_expires_at_ms: capped_expires_ms,
        })
    }

    /// 检查指定摘要在 `staged_tasks` 或 `staged_file_chunks` 中是否仍有未过期的活跃引用。
    pub fn has_active_blob_reference(
        &self,
        digest: &Digest32,
        now_ms: u64,
    ) -> Result<bool, StorageError> {
        let conn = lock_unpoisoned(&self.conn);
        has_active_blob_reference_conn(&conn, digest, clamp_i64(now_ms))
    }

    /// 原子核验该密文摘要仍有活跃引用后再落盘写入（防止任务取消后残留孤儿密文）。
    pub fn put_blob_if_referenced(
        &self,
        digest: &Digest32,
        group_id: GroupId,
        body: &[u8],
        now_ms: u64,
    ) -> Result<(), StorageError> {
        let conn = lock_unpoisoned(&self.conn);
        if !has_active_blob_reference_conn(&conn, digest, clamp_i64(now_ms))? {
            return Err(StorageError::TaskNotActive);
        }
        write_blob_locked(&conn, self.blob_dir.as_deref(), digest, group_id, body)
    }

    /// 写入已通过摘要与长度校验的密文 Blob（磁盘模式下持锁自检已有文件完整性，损坏则覆盖重写）。
    pub fn put_blob(
        &self,
        digest: &Digest32,
        group_id: GroupId,
        body: &[u8],
    ) -> Result<(), StorageError> {
        let conn = lock_unpoisoned(&self.conn);
        write_blob_locked(&conn, self.blob_dir.as_deref(), digest, group_id, body)
    }

    /// 按精确 `target_membership_id` 与游标 `after_seq` 分页查询待补收任务。
    ///
    /// 严格隔离不同入组 ID（新入组 `c2` 绝不可见旧 ID `c1` 的任何任务）；
    /// 当 `after_seq > i64::MAX` 时直接返回空页，杜绝整型回绕。
    pub fn query_backfill(
        &self,
        target_membership_id: MembershipId,
        after_seq: u64,
        limit: usize,
        now_ms: u64,
    ) -> Result<(Vec<BackfillEventItem>, bool), StorageError> {
        if after_seq > i64::MAX as u64 {
            return Ok((Vec::new(), false));
        }

        let conn = lock_unpoisoned(&self.conn);
        let fetch_limit = clamp_i64((limit.saturating_add(1)) as u64);
        let mut stmt = conn.prepare(
            "SELECT server_seq, descriptor_cbor, staging_expires_at_ms
             FROM staged_tasks
             WHERE target_membership_id = ?1
               AND server_seq > ?2
               AND status = ?3
               AND staging_expires_at_ms > ?4
             ORDER BY server_seq ASC
             LIMIT ?5",
        )?;

        let rows = stmt.query_map(
            params![
                target_membership_id.as_bytes().as_slice(),
                after_seq as i64,
                TASK_STATUS_PENDING,
                clamp_i64(now_ms),
                fetch_limit,
            ],
            |row| {
                let server_seq: i64 = row.get(0)?;
                let descriptor_cbor: Vec<u8> = row.get(1)?;
                let staging_expires_at_ms: i64 = row.get(2)?;
                Ok((
                    server_seq.max(0) as u64,
                    descriptor_cbor,
                    staging_expires_at_ms.max(0) as u64,
                ))
            },
        )?;

        let mut items = Vec::with_capacity(limit.min(100));
        let mut has_more = false;
        for row_res in rows {
            let (server_seq, descriptor_cbor, staging_expires_at_ms) = row_res?;
            if items.len() == limit {
                has_more = true;
                break;
            }
            let descriptor: DeliveryDescriptor = from_canonical_cbor(&descriptor_cbor)
                .map_err(|e| StorageError::CorruptDescriptor(e.to_string()))?;
            items.push(BackfillEventItem {
                server_seq,
                descriptor,
                staging_expires_at_ms,
            });
        }

        Ok((items, has_more))
    }

    /// 核验指定 `target_membership_id` 是否拥有下载 `(event_id, digest)` 密文的有效权限。
    ///
    /// 同时覆盖普通剪贴板离线任务（`staged_tasks`）与跨网文件加密分块（`staged_file_chunks`），
    /// 严禁任何未授权目标越权下载密文或文件分块。
    pub fn verify_blob_download_access(
        &self,
        target_membership_id: MembershipId,
        event_id: EventId,
        digest: Digest32,
        now_ms: u64,
    ) -> Result<bool, StorageError> {
        let conn = lock_unpoisoned(&self.conn);
        let allowed: bool = conn.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM staged_tasks
                WHERE event_id = ?1
                  AND target_membership_id = ?2
                  AND ciphertext_digest = ?3
                  AND status = ?4
                  AND staging_expires_at_ms > ?5
            ) OR EXISTS(
                SELECT 1 FROM staged_file_chunks
                WHERE event_id = ?1
                  AND target_membership_id = ?2
                  AND digest = ?3
                  AND expires_at_ms > ?5
            )",
            params![
                event_id.as_bytes().as_slice(),
                target_membership_id.as_bytes().as_slice(),
                digest.as_bytes().as_slice(),
                TASK_STATUS_PENDING,
                clamp_i64(now_ms),
            ],
            |row| row.get(0),
        )?;
        Ok(allowed)
    }

    /// 读取已落盘或内存中的密文 Blob 原始字节。
    pub fn get_blob(&self, digest: &Digest32) -> Result<Vec<u8>, StorageError> {
        let conn = lock_unpoisoned(&self.conn);
        if let Some(dir) = &self.blob_dir {
            let path = blob_file_path(dir, digest);
            match fs::read(&path) {
                Ok(bytes) => return Ok(bytes),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    return Err(StorageError::BlobNotFound);
                }
                Err(err) => return Err(StorageError::Io(err)),
            }
        }

        let data: Option<Option<Vec<u8>>> = conn
            .query_row(
                "SELECT data FROM blobs WHERE digest = ?1",
                params![digest.as_bytes().as_slice()],
                |row| row.get(0),
            )
            .optional()?;

        match data {
            Some(Some(bytes)) => Ok(bytes),
            _ => Err(StorageError::BlobNotFound),
        }
    }

    /// 查找指定精确暂存任务的原始投递描述符（供回执或取消指令核验来源绑定）。
    pub fn find_staged_descriptor(
        &self,
        event_id: EventId,
        target_membership_id: MembershipId,
    ) -> Result<Option<DeliveryDescriptor>, StorageError> {
        let conn = lock_unpoisoned(&self.conn);
        let raw: Option<Vec<u8>> = conn
            .query_row(
                "SELECT descriptor_cbor FROM staged_tasks
                 WHERE event_id = ?1 AND target_membership_id = ?2 AND status = ?3",
                params![
                    event_id.as_bytes().as_slice(),
                    target_membership_id.as_bytes().as_slice(),
                    TASK_STATUS_PENDING,
                ],
                |row| row.get(0),
            )
            .optional()?;

        match raw {
            None => Ok(None),
            Some(cbor) => {
                let descriptor = from_canonical_cbor(&cbor)
                    .map_err(|e| StorageError::CorruptDescriptor(e.to_string()))?;
                Ok(Some(descriptor))
            }
        }
    }

    /// 查找指定 `(event_id, target_membership_id)` 在 `staged_file_chunks` 中的归属组与来源设备。
    pub fn find_staged_file_owner(
        &self,
        event_id: EventId,
        target_membership_id: MembershipId,
    ) -> Result<Option<(GroupId, DeviceId)>, StorageError> {
        let conn = lock_unpoisoned(&self.conn);
        let row: Option<(Vec<u8>, Vec<u8>)> = conn
            .query_row(
                "SELECT group_id, source_device_id FROM staged_file_chunks
                 WHERE event_id = ?1 AND target_membership_id = ?2 LIMIT 1",
                params![
                    event_id.as_bytes().as_slice(),
                    target_membership_id.as_bytes().as_slice(),
                ],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;

        match row {
            None => Ok(None),
            Some((gid_raw, dev_raw)) => {
                let Ok(gid) = <[u8; 16]>::try_from(gid_raw).map(GroupId) else {
                    return Ok(None);
                };
                let Ok(dev) = <[u8; 32]>::try_from(dev_raw).map(DeviceId) else {
                    return Ok(None);
                };
                Ok(Some((gid, dev)))
            }
        }
    }

    /// 将对应目标的暂存事件任务标记为已完成并回收事件密文孤儿；
    /// 保留关联的 `staged_file_chunks` 授权，确保接收端收到文件清单回执后仍可按需点击下载大文件分块（直至取消或过期）。
    pub fn complete_staged_task(
        &self,
        event_id: EventId,
        target_membership_id: MembershipId,
    ) -> Result<usize, StorageError> {
        self.transition_task_status(event_id, target_membership_id, TASK_STATUS_COMPLETED, false)
    }

    /// 精确终止指定 `(event_id, target_membership_id)` 的暂存任务，同步撤销其文件分块授权并回收孤儿密文。
    pub fn cancel_staged_task(
        &self,
        event_id: EventId,
        target_membership_id: MembershipId,
    ) -> Result<usize, StorageError> {
        self.transition_task_status(event_id, target_membership_id, TASK_STATUS_CANCELED, true)
    }

    /// 更新单条待补收任务状态；仅在显式取消/撤销时删除对应 `staged_file_chunks` 授权，并在持锁期间回收孤儿密文。
    fn transition_task_status(
        &self,
        event_id: EventId,
        target_membership_id: MembershipId,
        new_status: i64,
        revoke_file_chunks: bool,
    ) -> Result<usize, StorageError> {
        let mut conn = lock_unpoisoned(&self.conn);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let event_bytes = event_id.as_bytes().as_slice();
        let target_bytes = target_membership_id.as_bytes().as_slice();

        let task_digest: Option<Digest32> = tx
            .query_row(
                "SELECT ciphertext_digest FROM staged_tasks
                 WHERE event_id = ?1 AND target_membership_id = ?2 AND status = ?3",
                params![event_bytes, target_bytes, TASK_STATUS_PENDING],
                |row| {
                    let raw: Vec<u8> = row.get(0)?;
                    Ok(raw)
                },
            )
            .optional()?
            .and_then(|raw| <[u8; 32]>::try_from(raw).ok().map(Digest32));

        let updated_tasks = if task_digest.is_some() {
            tx.execute(
                "UPDATE staged_tasks SET status = ?1
                 WHERE event_id = ?2 AND target_membership_id = ?3 AND status = ?4",
                params![new_status, event_bytes, target_bytes, TASK_STATUS_PENDING],
            )?
        } else {
            0
        };

        // 仅在取消/撤销成员（revoke_file_chunks == true）时同步删除文件分块授权；
        // 正常回执仅代表对端已签收元数据清单，不得误删用户稍后按需点击下载的大文件分块。
        let (chunk_digests, deleted_chunks) = if revoke_file_chunks {
            let digests: Vec<Digest32> = {
                let mut stmt = tx.prepare(
                    "SELECT digest FROM staged_file_chunks
                     WHERE target_membership_id = ?1 AND event_id = ?2",
                )?;
                let rows = stmt.query_map(params![target_bytes, event_bytes], |row| {
                    let raw: Vec<u8> = row.get(0)?;
                    Ok(raw)
                })?;
                let mut out = Vec::new();
                for row_res in rows {
                    if let Ok(arr) = row_res?.try_into() {
                        out.push(Digest32(arr));
                    }
                }
                out
            };

            let deleted = if !digests.is_empty() {
                tx.execute(
                    "DELETE FROM staged_file_chunks
                     WHERE target_membership_id = ?1 AND event_id = ?2",
                    params![target_bytes, event_bytes],
                )?
            } else {
                0
            };
            (digests, deleted)
        } else {
            (Vec::new(), 0)
        };

        if updated_tasks == 0 && deleted_chunks == 0 {
            tx.commit()?;
            return Ok(0);
        }

        // 汇总所有受影响密文摘要，检查是否已无任何活跃表引用，若是则立即删除 blobs 记录与磁盘文件。
        let mut candidate_digests = HashSet::with_capacity(chunk_digests.len() + 1);
        if let Some(d) = task_digest {
            candidate_digests.insert(d);
        }
        for d in chunk_digests {
            candidate_digests.insert(d);
        }

        let mut orphan_digests = Vec::new();
        {
            let mut ref_stmt = tx.prepare(
                "SELECT EXISTS(
                    SELECT 1 FROM staged_tasks
                    WHERE ciphertext_digest = ?1 AND status = ?2
                ) OR EXISTS(
                    SELECT 1 FROM staged_file_chunks
                    WHERE digest = ?1
                )",
            )?;
            let mut del_stmt = tx.prepare("DELETE FROM blobs WHERE digest = ?1")?;

            for digest in candidate_digests {
                let digest_bytes = digest.as_bytes().as_slice();
                let still_referenced: bool = ref_stmt
                    .query_row(params![digest_bytes, TASK_STATUS_PENDING], |row| row.get(0))?;
                if !still_referenced {
                    del_stmt.execute(params![digest_bytes])?;
                    orphan_digests.push(digest);
                }
            }
        }

        tx.commit()?;

        // 必须在持有 self.conn 互斥锁期间删除磁盘 .bin 文件，防止与并发 put_blob 竞态误删新密文。
        if let Some(dir) = &self.blob_dir {
            for digest in &orphan_digests {
                remove_blob_file_if_exists(dir, digest);
            }
        }

        Ok(if updated_tasks > 0 {
            updated_tasks
        } else {
            usize::from(deleted_chunks > 0)
        })
    }

    /// 清理所有已过期或已终结的暂存任务与过期文件分块授权，并在持锁期间回收孤儿密文 Blob。
    pub fn cleanup_expired(&self, now_ms: u64) -> Result<StorageCleanupStats, StorageError> {
        let mut conn = lock_unpoisoned(&self.conn);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now_i64 = clamp_i64(now_ms);

        let removed_tasks = tx.execute(
            "DELETE FROM staged_tasks
             WHERE staging_expires_at_ms <= ?1 OR status != ?2",
            params![now_i64, TASK_STATUS_PENDING],
        )?;

        let removed_file_chunks = tx.execute(
            "DELETE FROM staged_file_chunks
             WHERE expires_at_ms <= ?1",
            params![now_i64],
        )?;

        let removed_expired_enrollment_tokens = tx.execute(
            "DELETE FROM enrollment_tokens
             WHERE expires_at_ms <= ?1",
            params![now_i64],
        )?;

        let orphan_digests: Vec<Digest32> = {
            let mut stmt = tx.prepare(
                "SELECT digest FROM blobs
                 WHERE NOT EXISTS (
                     SELECT 1 FROM staged_tasks t
                     WHERE t.ciphertext_digest = blobs.digest AND t.status = ?1
                 ) AND NOT EXISTS (
                     SELECT 1 FROM staged_file_chunks f
                     WHERE f.digest = blobs.digest
                 )",
            )?;
            let rows = stmt.query_map(params![TASK_STATUS_PENDING], |row| {
                let raw: Vec<u8> = row.get(0)?;
                Ok(raw)
            })?;
            let mut out = Vec::new();
            for r in rows {
                if let Ok(arr) = r?.try_into() {
                    out.push(Digest32(arr));
                }
            }
            out
        };

        if !orphan_digests.is_empty() {
            tx.execute(
                "DELETE FROM blobs
                 WHERE NOT EXISTS (
                     SELECT 1 FROM staged_tasks t
                     WHERE t.ciphertext_digest = blobs.digest AND t.status = ?1
                 ) AND NOT EXISTS (
                     SELECT 1 FROM staged_file_chunks f
                     WHERE f.digest = blobs.digest
                 )",
                params![TASK_STATUS_PENDING],
            )?;
        }

        tx.commit()?;

        // 持锁期间删除孤儿磁盘文件，杜绝与并发 put_blob 竞态误删活跃密文。
        if let Some(dir) = &self.blob_dir {
            for digest in &orphan_digests {
                remove_blob_file_if_exists(dir, digest);
            }
        }
        drop(conn);

        let removed_stale_temp_blobs = self.purge_stale_temp_blobs(STALE_TEMP_BLOB_MAX_AGE);

        Ok(StorageCleanupStats {
            removed_staged_tasks: removed_tasks,
            removed_staged_file_chunks: removed_file_chunks,
            removed_orphan_blobs: orphan_digests.len(),
            removed_expired_enrollment_tokens,
            removed_stale_temp_blobs,
        })
    }

    /// 统计当前有效的待补收暂存任务总数（用于 `/healthz` 健康指标）。
    pub fn pending_task_count(&self, now_ms: u64) -> Result<usize, StorageError> {
        let conn = lock_unpoisoned(&self.conn);
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM staged_tasks
             WHERE status = ?1 AND staging_expires_at_ms > ?2",
            params![TASK_STATUS_PENDING, clamp_i64(now_ms)],
            |row| row.get(0),
        )?;
        Ok(count.max(0) as usize)
    }

    /// 统计当前 `blobs` 表记录数（用于单元测试核验孤儿清理）。
    pub fn blob_count(&self) -> Result<usize, StorageError> {
        let conn = lock_unpoisoned(&self.conn);
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM blobs", [], |row| row.get(0))?;
        Ok(count.max(0) as usize)
    }
}

/// 统一校验活跃同步组数量上限与单组活跃暂存事件数上限（同时覆盖 `staged_tasks` 与 `staged_file_chunks`）。
fn check_group_and_event_quotas(
    tx: &rusqlite::Transaction<'_>,
    quotas: &QuotaLimits,
    group_bytes: &[u8],
    event_bytes: &[u8],
    now_i64: i64,
) -> Result<(), StorageError> {
    let group_already_active: bool = tx.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM staged_tasks
            WHERE group_id = ?1 AND status = ?2 AND staging_expires_at_ms > ?3
        ) OR EXISTS(
            SELECT 1 FROM staged_file_chunks
            WHERE group_id = ?1 AND expires_at_ms > ?3
        )",
        params![group_bytes, TASK_STATUS_PENDING, now_i64],
        |row| row.get(0),
    )?;
    if !group_already_active {
        let active_groups: i64 = tx.query_row(
            "SELECT COUNT(*) FROM (
                SELECT group_id FROM staged_tasks
                WHERE status = ?1 AND staging_expires_at_ms > ?2
                UNION
                SELECT group_id FROM staged_file_chunks
                WHERE expires_at_ms > ?2
            )",
            params![TASK_STATUS_PENDING, now_i64],
            |row| row.get(0),
        )?;
        if active_groups as usize >= quotas.max_groups {
            return Err(StorageError::QuotaFull(format!(
                "活跃同步组数已达上限 {}",
                quotas.max_groups
            )));
        }
    }

    let event_already_staged: bool = tx.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM staged_tasks
            WHERE group_id = ?1 AND event_id = ?2 AND status = ?3 AND staging_expires_at_ms > ?4
        ) OR EXISTS(
            SELECT 1 FROM staged_file_chunks
            WHERE group_id = ?1 AND event_id = ?2 AND expires_at_ms > ?4
        )",
        params![group_bytes, event_bytes, TASK_STATUS_PENDING, now_i64],
        |row| row.get(0),
    )?;
    if !event_already_staged {
        let staged_events: i64 = tx.query_row(
            "SELECT COUNT(*) FROM (
                SELECT event_id FROM staged_tasks
                WHERE group_id = ?1 AND status = ?2 AND staging_expires_at_ms > ?3
                UNION
                SELECT event_id FROM staged_file_chunks
                WHERE group_id = ?1 AND expires_at_ms > ?3
            )",
            params![group_bytes, TASK_STATUS_PENDING, now_i64],
            |row| row.get(0),
        )?;
        if staged_events as usize >= quotas.max_staged_events_per_group {
            return Err(StorageError::QuotaFull(format!(
                "单组暂存事件数已达上限 {}",
                quotas.max_staged_events_per_group
            )));
        }
    }

    Ok(())
}

/// 查询指定 `event_id` 当前全部未过期的唯一分块及其声明长度（用于累计单文件大小校验）。
fn query_existing_event_chunks(
    tx: &rusqlite::Transaction<'_>,
    event_bytes: &[u8],
    now_i64: i64,
) -> Result<HashMap<Digest32, u64>, rusqlite::Error> {
    let mut stmt = tx.prepare(
        "SELECT DISTINCT digest, chunk_length FROM staged_file_chunks
         WHERE event_id = ?1 AND expires_at_ms > ?2",
    )?;
    let rows = stmt.query_map(params![event_bytes, now_i64], |row| {
        let raw: Vec<u8> = row.get(0)?;
        let len: i64 = row.get(1)?;
        Ok((raw, len))
    })?;
    let mut map = HashMap::new();
    for row_res in rows {
        let (raw, len) = row_res?;
        if let Ok(arr) = <[u8; 32]>::try_from(raw) {
            map.insert(Digest32(arr), len.max(0) as u64);
        }
    }
    Ok(map)
}

/// 分批查询 `blobs` 表中已存在的密文长度与内存字节标志，避免 N+1 查询。
fn batch_query_blobs(
    tx: &rusqlite::Transaction<'_>,
    unique_chunks: &[(Digest32, u32)],
) -> Result<HashMap<Digest32, (u64, bool)>, rusqlite::Error> {
    let mut result = HashMap::with_capacity(unique_chunks.len());
    for batch in unique_chunks.chunks(SQL_IN_BATCH_SIZE) {
        let placeholders = sql_placeholders(1, batch.len());
        let sql = format!(
            "SELECT digest, length, data IS NOT NULL FROM blobs WHERE digest IN ({placeholders})"
        );
        let mut stmt = tx.prepare(&sql)?;
        let param_refs: Vec<&dyn ToSql> = batch
            .iter()
            .map(|(d, _)| d.as_bytes() as &dyn ToSql)
            .collect();
        let rows = stmt.query_map(params_from_iter(param_refs), |row| {
            let raw: Vec<u8> = row.get(0)?;
            let len: i64 = row.get(1)?;
            let has_data: bool = row.get(2)?;
            Ok((raw, len, has_data))
        })?;
        for row_res in rows {
            let (raw, len, has_data) = row_res?;
            if let Ok(arr) = <[u8; 32]>::try_from(raw) {
                result.insert(Digest32(arr), (len.max(0) as u64, has_data));
            }
        }
    }
    Ok(result)
}

/// 分批查询给定摘要集合中已计入当前同步组活跃容量的摘要集合。
fn batch_query_active_group_digests(
    tx: &rusqlite::Transaction<'_>,
    group_bytes: &[u8],
    now_i64: i64,
    unique_chunks: &[(Digest32, u32)],
) -> Result<HashSet<Digest32>, rusqlite::Error> {
    let mut result = HashSet::new();
    for batch in unique_chunks.chunks(SQL_IN_BATCH_SIZE) {
        let placeholders = sql_placeholders(4, batch.len());
        let sql = format!(
            "SELECT ciphertext_digest FROM staged_tasks
             WHERE group_id = ?1 AND status = ?2 AND staging_expires_at_ms > ?3
               AND ciphertext_digest IN ({placeholders})
             UNION
             SELECT digest FROM staged_file_chunks
             WHERE group_id = ?1 AND expires_at_ms > ?3
               AND digest IN ({placeholders})"
        );
        let mut stmt = tx.prepare(&sql)?;
        let mut param_refs: Vec<&dyn ToSql> = Vec::with_capacity(3 + batch.len());
        param_refs.push(&group_bytes);
        param_refs.push(&TASK_STATUS_PENDING);
        param_refs.push(&now_i64);
        for (d, _) in batch {
            param_refs.push(d.as_bytes());
        }
        let rows = stmt.query_map(params_from_iter(param_refs), |row| {
            let raw: Vec<u8> = row.get(0)?;
            Ok(raw)
        })?;
        for row_res in rows {
            if let Ok(arr) = <[u8; 32]>::try_from(row_res?) {
                result.insert(Digest32(arr));
            }
        }
    }
    Ok(result)
}

/// 分批查询给定摘要集合中已计入全实例活跃容量的摘要集合。
fn batch_query_active_instance_digests(
    tx: &rusqlite::Transaction<'_>,
    now_i64: i64,
    unique_chunks: &[(Digest32, u32)],
) -> Result<HashSet<Digest32>, rusqlite::Error> {
    let mut result = HashSet::new();
    for batch in unique_chunks.chunks(SQL_IN_BATCH_SIZE) {
        let placeholders = sql_placeholders(3, batch.len());
        let sql = format!(
            "SELECT ciphertext_digest FROM staged_tasks
             WHERE status = ?1 AND staging_expires_at_ms > ?2
               AND ciphertext_digest IN ({placeholders})
             UNION
             SELECT digest FROM staged_file_chunks
             WHERE expires_at_ms > ?2
               AND digest IN ({placeholders})"
        );
        let mut stmt = tx.prepare(&sql)?;
        let mut param_refs: Vec<&dyn ToSql> = Vec::with_capacity(2 + batch.len());
        param_refs.push(&TASK_STATUS_PENDING);
        param_refs.push(&now_i64);
        for (d, _) in batch {
            param_refs.push(d.as_bytes());
        }
        let rows = stmt.query_map(params_from_iter(param_refs), |row| {
            let raw: Vec<u8> = row.get(0)?;
            Ok(raw)
        })?;
        for row_res in rows {
            if let Ok(arr) = <[u8; 32]>::try_from(row_res?) {
                result.insert(Digest32(arr));
            }
        }
    }
    Ok(result)
}

/// 生成编号 SQL 参数占位符列表（例如 `?4,?5,?6`）。
fn sql_placeholders(start_index: usize, count: usize) -> String {
    let mut out = String::with_capacity(count * 4);
    for i in 0..count {
        if i > 0 {
            out.push(',');
        }
        out.push('?');
        out.push_str(&(start_index + i).to_string());
    }
    out
}

/// 在持锁连接上检查指定密文摘要是否仍被未过期任务或文件分块引用。
fn has_active_blob_reference_conn(
    conn: &Connection,
    digest: &Digest32,
    now_i64: i64,
) -> Result<bool, StorageError> {
    let active: bool = conn.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM staged_tasks
            WHERE ciphertext_digest = ?1
              AND status = ?2
              AND staging_expires_at_ms > ?3
        ) OR EXISTS(
            SELECT 1 FROM staged_file_chunks
            WHERE digest = ?1
              AND expires_at_ms > ?3
        )",
        params![digest.as_bytes().as_slice(), TASK_STATUS_PENDING, now_i64],
        |row| row.get(0),
    )?;
    Ok(active)
}

/// 在持锁临界区内落盘或写入内存密文；若磁盘已存在同名 `.bin` 文件，校验长度与 SHA-256 完整性，损坏则覆盖重写。
fn write_blob_locked(
    conn: &Connection,
    blob_dir: Option<&Path>,
    digest: &Digest32,
    group_id: GroupId,
    body: &[u8],
) -> Result<(), StorageError> {
    if let Some(dir) = blob_dir {
        let final_path = blob_file_path(dir, digest);
        let intact_on_disk = if final_path.is_file() {
            match fs::read(&final_path) {
                Ok(existing) => existing.len() == body.len() && sha256(&existing) == digest.0,
                Err(_) => false,
            }
        } else {
            false
        };
        if !intact_on_disk {
            write_blob_file_atomic(dir, &final_path, body)?;
        }
        conn.execute(
            "INSERT INTO blobs (digest, length, group_id, data)
             VALUES (?1, ?2, ?3, NULL)
             ON CONFLICT(digest) DO UPDATE SET length = excluded.length",
            params![
                digest.as_bytes().as_slice(),
                clamp_i64(body.len() as u64),
                group_id.as_bytes().as_slice(),
            ],
        )?;
        return Ok(());
    }

    conn.execute(
        "INSERT INTO blobs (digest, length, group_id, data)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(digest) DO UPDATE SET data = excluded.data, length = excluded.length",
        params![
            digest.as_bytes().as_slice(),
            clamp_i64(body.len() as u64),
            group_id.as_bytes().as_slice(),
            body,
        ],
    )?;
    Ok(())
}

/// 统计指定同步组当前活跃引用的唯一密文总字节数（合并 `staged_tasks` 与 `staged_file_chunks` 去重）。
fn query_group_active_blob_bytes(
    tx: &rusqlite::Transaction<'_>,
    group_bytes: &[u8],
    now_i64: i64,
) -> Result<u64, rusqlite::Error> {
    let used: i64 = tx.query_row(
        "SELECT COALESCE(SUM(b.length), 0)
         FROM blobs b
         WHERE EXISTS (
             SELECT 1 FROM staged_tasks t
             WHERE t.group_id = ?1
               AND t.ciphertext_digest = b.digest
               AND t.status = ?2
               AND t.staging_expires_at_ms > ?3
         ) OR EXISTS (
             SELECT 1 FROM staged_file_chunks f
             WHERE f.group_id = ?1
               AND f.digest = b.digest
               AND f.expires_at_ms > ?3
         )",
        params![group_bytes, TASK_STATUS_PENDING, now_i64],
        |row| row.get(0),
    )?;
    Ok(used.max(0) as u64)
}

/// 统计全实例当前活跃引用的唯一密文总字节数（合并 `staged_tasks` 与 `staged_file_chunks` 去重）。
fn query_instance_active_blob_bytes(
    tx: &rusqlite::Transaction<'_>,
    now_i64: i64,
) -> Result<u64, rusqlite::Error> {
    let used: i64 = tx.query_row(
        "SELECT COALESCE(SUM(b.length), 0)
         FROM blobs b
         WHERE EXISTS (
             SELECT 1 FROM staged_tasks t
             WHERE t.ciphertext_digest = b.digest
               AND t.status = ?1
               AND t.staging_expires_at_ms > ?2
         ) OR EXISTS (
             SELECT 1 FROM staged_file_chunks f
             WHERE f.digest = b.digest
               AND f.expires_at_ms > ?2
         )",
        params![TASK_STATUS_PENDING, now_i64],
        |row| row.get(0),
    )?;
    Ok(used.max(0) as u64)
}

/// 初始化业务必需的表结构、索引及存量库兼容迁移。
fn init_schema(conn: &Connection) -> Result<(), rusqlite::Error> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS blobs (
            digest BLOB PRIMARY KEY,
            length INTEGER NOT NULL,
            group_id BLOB NOT NULL,
            data BLOB
        );
        CREATE INDEX IF NOT EXISTS idx_blobs_group ON blobs(group_id);

        CREATE TABLE IF NOT EXISTS staged_tasks (
            server_seq INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id BLOB NOT NULL,
            group_id BLOB NOT NULL,
            source_membership_id BLOB NOT NULL,
            target_membership_id BLOB NOT NULL,
            descriptor_cbor BLOB NOT NULL,
            ciphertext_digest BLOB NOT NULL,
            staging_expires_at_ms INTEGER NOT NULL,
            status INTEGER NOT NULL,
            UNIQUE(event_id, target_membership_id)
        );
        CREATE INDEX IF NOT EXISTS idx_staged_target_seq
            ON staged_tasks(target_membership_id, status, server_seq);
        CREATE INDEX IF NOT EXISTS idx_staged_group_status
            ON staged_tasks(group_id, status);
        CREATE INDEX IF NOT EXISTS idx_staged_digest
            ON staged_tasks(ciphertext_digest);
        CREATE INDEX IF NOT EXISTS idx_staged_expires
            ON staged_tasks(staging_expires_at_ms);

        CREATE TABLE IF NOT EXISTS staged_file_chunks (
            target_membership_id BLOB NOT NULL,
            event_id BLOB NOT NULL,
            digest BLOB NOT NULL,
            group_id BLOB NOT NULL,
            source_device_id BLOB NOT NULL DEFAULT X'',
            chunk_length INTEGER NOT NULL,
            expires_at_ms INTEGER NOT NULL,
            PRIMARY KEY (target_membership_id, event_id, digest)
        );
        CREATE INDEX IF NOT EXISTS idx_staged_file_chunks_expires
            ON staged_file_chunks(expires_at_ms);
        CREATE INDEX IF NOT EXISTS idx_staged_file_chunks_digest
            ON staged_file_chunks(digest);
        CREATE INDEX IF NOT EXISTS idx_staged_file_chunks_group
            ON staged_file_chunks(group_id, expires_at_ms);
        CREATE INDEX IF NOT EXISTS idx_staged_file_chunks_event
            ON staged_file_chunks(event_id);
        CREATE INDEX IF NOT EXISTS idx_staged_file_chunks_group_event
            ON staged_file_chunks(group_id, event_id, expires_at_ms);

        CREATE TABLE IF NOT EXISTS membership_owners (
            membership_id BLOB PRIMARY KEY,
            group_id BLOB NOT NULL,
            owner_device_id BLOB NOT NULL,
            updated_at_ms INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_membership_owners_group
            ON membership_owners(group_id, membership_id);

        CREATE TABLE IF NOT EXISTS allowed_devices (
            device_id BLOB PRIMARY KEY,
            signing_public_key BLOB NOT NULL,
            label TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL,
            created_at_ms INTEGER NOT NULL,
            last_seen_at_ms INTEGER NOT NULL,
            revoked_at_ms INTEGER
        );
        CREATE INDEX IF NOT EXISTS idx_allowed_devices_status
            ON allowed_devices(status);

        CREATE TABLE IF NOT EXISTS enrollment_tokens (
            token_id TEXT PRIMARY KEY,
            token_hash BLOB NOT NULL UNIQUE,
            label TEXT NOT NULL DEFAULT '',
            max_uses INTEGER NOT NULL,
            used_count INTEGER NOT NULL,
            expires_at_ms INTEGER NOT NULL,
            created_at_ms INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_enrollment_tokens_expires
            ON enrollment_tokens(expires_at_ms);",
    )?;

    // 兼容旧版本已落盘数据库：若 staged_file_chunks 缺少 source_device_id 列则安全补齐。
    let has_source_device_col: bool = {
        let mut stmt = conn.prepare("PRAGMA table_info(staged_file_chunks)")?;
        let names = stmt.query_map([], |row| row.get::<_, String>(1))?;
        let mut found = false;
        for name_res in names {
            if name_res? == "source_device_id" {
                found = true;
                break;
            }
        }
        found
    };
    if !has_source_device_col {
        conn.execute(
            "ALTER TABLE staged_file_chunks ADD COLUMN source_device_id BLOB NOT NULL DEFAULT X''",
            [],
        )?;
    }

    Ok(())
}

/// 解析 `allowed_devices` 单行查询结果。
fn parse_allowed_device_row(
    row: &rusqlite::Row<'_>,
) -> Result<Result<AllowedDeviceRecord, StorageError>, rusqlite::Error> {
    let dev_raw: Vec<u8> = row.get(0)?;
    let pub_raw: Vec<u8> = row.get(1)?;
    let label: String = row.get(2)?;
    let status_str: String = row.get(3)?;
    let created_at_ms: i64 = row.get(4)?;
    let last_seen_at_ms: i64 = row.get(5)?;
    let revoked_at_ms: Option<i64> = row.get(6)?;

    let parsed = (|| -> Result<AllowedDeviceRecord, StorageError> {
        let device_id = <[u8; 32]>::try_from(dev_raw).map(DeviceId).map_err(|_| {
            StorageError::CorruptDescriptor("损坏的 allowed_devices.device_id".into())
        })?;
        let signing_public_key = <[u8; 32]>::try_from(pub_raw).map_err(|_| {
            StorageError::CorruptDescriptor("损坏的 allowed_devices.signing_public_key".into())
        })?;
        let status = DeviceAllowStatus::parse(&status_str).ok_or_else(|| {
            StorageError::CorruptDescriptor(format!("未知设备状态: {status_str}"))
        })?;
        Ok(AllowedDeviceRecord {
            device_id,
            signing_public_key,
            label,
            status,
            created_at_ms: created_at_ms.max(0) as u64,
            last_seen_at_ms: last_seen_at_ms.max(0) as u64,
            revoked_at_ms: revoked_at_ms.map(|v| v.max(0) as u64),
        })
    })();
    Ok(parsed)
}

/// 获取当前系统 Unix 毫秒时间戳。
fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 安全获取互斥锁（锁中毒时自动恢复内部连接句柄，避免级联崩溃）。
fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// 将无符号 64 位整数安全钳位为 SQLite `i64`，防止高位溢出回绕为负数。
fn clamp_i64(value: u64) -> i64 {
    value.min(i64::MAX as u64) as i64
}

/// 计算密文文件在磁盘目录中的路径：`blobs/<digest_hex>.bin`。
fn blob_file_path(blob_dir: &Path, digest: &Digest32) -> PathBuf {
    blob_dir.join(format!("{}.bin", digest.to_hex()))
}

/// 原子写入密文文件，避免并发读写或中途崩溃留下损坏半截文件。
fn write_blob_file_atomic(
    blob_dir: &Path,
    final_path: &Path,
    body: &[u8],
) -> Result<(), std::io::Error> {
    let tmp_name = format!(".blob.tmp.{}", hex::encode(random_bytes::<8>()));
    let tmp_path = blob_dir.join(tmp_name);
    let write_res = (|| -> Result<(), std::io::Error> {
        let mut file = fs::File::create(&tmp_path)?;
        file.write_all(body)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp_path, final_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

/// 静默删除不再引用的磁盘密文文件。
fn remove_blob_file_if_exists(blob_dir: &Path, digest: &Digest32) {
    let path = blob_file_path(blob_dir, digest);
    let _ = fs::remove_file(path);
}

#[cfg(test)]
mod tests {
    use zclip_crypto::canonical::to_canonical_cbor;
    use zclip_crypto::identity::DeviceKeyMaterial;
    use zclip_protocol::delivery::{seal_clipboard_envelope, ClipboardPayload};
    use zclip_protocol::membership::MemberInfo;

    use super::*;

    fn make_member(keys: &DeviceKeyMaterial, membership_id: MembershipId) -> MemberInfo {
        MemberInfo {
            membership_id,
            identity: keys.public_identity(),
            display_name: "test-device".to_string(),
            record_digest: Digest32::random(),
        }
    }

    #[test]
    fn unique_ciphertext_billing_and_quota_enforcement() {
        let mut cfg = ServerConfig::for_test("pwd");
        cfg.max_group_blob_bytes = 512;
        cfg.max_instance_blob_bytes = 1024;
        let storage = RelayStorage::open(&cfg).unwrap();

        let src_keys = DeviceKeyMaterial::generate();
        let t1_keys = DeviceKeyMaterial::generate();
        let t2_keys = DeviceKeyMaterial::generate();
        let group_id = GroupId::random();
        let src_m = MembershipId::random();
        let t1_m = MembershipId::random();
        let t2_m = MembershipId::random();

        let m1 = make_member(&t1_keys, t1_m);
        let m2 = make_member(&t2_keys, t2_m);

        // 构造单条约 300B 密文，投递给两个目标；应只按唯一密文计一次费用。
        let payload = ClipboardPayload::text("A".repeat(260), true);
        let env1 = seal_clipboard_envelope(
            EventId::random(),
            group_id,
            src_m,
            &src_keys,
            1,
            &[&m1, &m2],
            &payload,
            10_000,
            60_000,
        )
        .unwrap();
        let cbor1 = to_canonical_cbor(&env1.descriptor).unwrap();
        assert!(env1.descriptor.ciphertext_length > 260 && env1.descriptor.ciphertext_length < 400);

        let res1 = storage
            .stage_event(&env1.descriptor, &cbor1, &[t1_m, t2_m], 70_000, 10_000)
            .unwrap();
        assert!(!res1.blob_already_present);
        storage
            .put_blob(
                &env1.descriptor.ciphertext_digest,
                group_id,
                &env1.ciphertext_body,
            )
            .unwrap();

        // 第二条同样大小事件将超出 512B 单组配额，必须返回 QuotaFull 且不删第一条任务。
        let env2 = seal_clipboard_envelope(
            EventId::random(),
            group_id,
            src_m,
            &src_keys,
            2,
            &[&m1],
            &payload,
            10_100,
            60_000,
        )
        .unwrap();
        let cbor2 = to_canonical_cbor(&env2.descriptor).unwrap();
        let err = storage
            .stage_event(&env2.descriptor, &cbor2, &[t1_m], 70_100, 10_100)
            .unwrap_err();
        assert!(matches!(err, StorageError::QuotaFull(_)));

        // 原有第一条任务仍完整保留。
        let (items, has_more) = storage.query_backfill(t1_m, 0, 10, 10_200).unwrap();
        assert_eq!(items.len(), 1);
        assert!(!has_more);
        assert_eq!(items[0].descriptor.event_id, env1.descriptor.event_id);

        // after_seq 超过 i64::MAX 时直接返回空页，绝不回绕返回旧记录。
        let (overflow_items, overflow_more) = storage
            .query_backfill(t1_m, (i64::MAX as u64) + 1, 10, 10_200)
            .unwrap();
        assert!(overflow_items.is_empty());
        assert!(!overflow_more);
    }

    #[test]
    fn cleanup_reclaims_expired_tasks_and_orphan_blobs() {
        let cfg = ServerConfig::for_test("pwd");
        let storage = RelayStorage::open(&cfg).unwrap();

        let src_keys = DeviceKeyMaterial::generate();
        let t_keys = DeviceKeyMaterial::generate();
        let group_id = GroupId::random();
        let src_m = MembershipId::random();
        let t_m = MembershipId::random();
        let m = make_member(&t_keys, t_m);

        let env = seal_clipboard_envelope(
            EventId::random(),
            group_id,
            src_m,
            &src_keys,
            1,
            &[&m],
            &ClipboardPayload::text("ephemeral", true),
            1_000,
            5_000,
        )
        .unwrap();
        let cbor = to_canonical_cbor(&env.descriptor).unwrap();
        storage
            .stage_event(&env.descriptor, &cbor, &[t_m], 6_000, 1_000)
            .unwrap();
        storage
            .put_blob(
                &env.descriptor.ciphertext_digest,
                group_id,
                &env.ciphertext_body,
            )
            .unwrap();

        assert_eq!(storage.pending_task_count(2_000).unwrap(), 1);
        assert_eq!(storage.blob_count().unwrap(), 1);

        let stats = storage.cleanup_expired(7_000).unwrap();
        assert_eq!(stats.removed_staged_tasks, 1);
        assert_eq!(stats.removed_staged_file_chunks, 0);
        assert_eq!(stats.removed_orphan_blobs, 1);
        assert_eq!(storage.blob_count().unwrap(), 0);
        assert!(matches!(
            storage.get_blob(&env.descriptor.ciphertext_digest),
            Err(StorageError::BlobNotFound)
        ));
    }

    #[test]
    fn staged_file_chunks_access_control_quota_ownership_and_cancel_cleanup() {
        let mut cfg = ServerConfig::for_test("pwd");
        cfg.max_groups = 1;
        cfg.max_staged_events_per_group = 1;
        cfg.max_group_blob_bytes = 256;
        cfg.max_instance_blob_bytes = 512;
        cfg.max_relay_file_bytes = 230;
        let storage = RelayStorage::open(&cfg).unwrap();

        let group_id = GroupId::random();
        let other_group = GroupId::random();
        let event_id = EventId::random();
        let src_dev = DeviceId([0x01; 32]);
        let other_dev = DeviceId([0x02; 32]);
        let bob = MembershipId::random();
        let eve = MembershipId::random();
        let c1_bytes = vec![0x11u8; 100];
        let c2_bytes = vec![0x22u8; 120];
        let d1 = Digest32(sha256(&c1_bytes));
        let d2 = Digest32(sha256(&c2_bytes));

        let chunks = vec![
            StageFileChunkSpec {
                digest: d1,
                length: c1_bytes.len() as u32,
            },
            StageFileChunkSpec {
                digest: d2,
                length: c2_bytes.len() as u32,
            },
        ];

        // 首次登记两个分块（共 220B <= 230B 且 <= 256B），均尚未上传。
        let out = storage
            .stage_file_chunks(event_id, group_id, src_dev, &[bob], &chunks, 5_000, 1_000)
            .unwrap();
        assert_eq!(out.chunk_already_present, vec![false, false]);

        storage.put_blob(&d1, group_id, &c1_bytes).unwrap();
        storage.put_blob(&d2, group_id, &c2_bytes).unwrap();

        // 仅授权目标 bob 可下载，越权目标 eve 必须被拒绝。
        assert!(storage
            .verify_blob_download_access(bob, event_id, d1, 2_000)
            .unwrap());
        assert!(!storage
            .verify_blob_download_access(eve, event_id, d1, 2_000)
            .unwrap());

        // 非原来源设备尝试向同一 event_id 覆盖/续期必须被拒绝。
        let conflict = storage
            .stage_file_chunks(event_id, group_id, other_dev, &[bob], &chunks, 9_000, 2_000)
            .unwrap_err();
        assert!(matches!(conflict, StorageError::EventOwnershipConflict(_)));

        // 同一 event_id 拆分二次请求追加新分块导致累计 220 + 20 = 240 > 230 必须返回 FileTooLarge。
        let d3 = Digest32([0x33u8; 32]);
        let too_large = storage
            .stage_file_chunks(
                event_id,
                group_id,
                src_dev,
                &[bob],
                &[StageFileChunkSpec {
                    digest: d3,
                    length: 20,
                }],
                5_000,
                2_000,
            )
            .unwrap_err();
        assert!(matches!(too_large, StorageError::FileTooLarge { .. }));

        // 通过 /v1/files/stage 建第二个假组触发 max_groups=1 配额拦截。
        let group_full = storage
            .stage_file_chunks(
                EventId::random(),
                other_group,
                src_dev,
                &[bob],
                &[StageFileChunkSpec {
                    digest: Digest32([0x44; 32]),
                    length: 10,
                }],
                5_000,
                2_000,
            )
            .unwrap_err();
        assert!(matches!(group_full, StorageError::QuotaFull(_)));

        // 同组登记第二个新事件触发 max_staged_events_per_group=1 配额拦截。
        let event_full = storage
            .stage_file_chunks(
                EventId::random(),
                group_id,
                src_dev,
                &[bob],
                &[StageFileChunkSpec {
                    digest: Digest32([0x55; 32]),
                    length: 10,
                }],
                5_000,
                2_000,
            )
            .unwrap_err();
        assert!(matches!(event_full, StorageError::QuotaFull(_)));

        // 取消 bob 的任务后，staged_file_chunks 同步删除且孤儿密文立即回收。
        let canceled = storage.cancel_staged_task(event_id, bob).unwrap();
        assert_eq!(canceled, 1);
        assert!(!storage
            .verify_blob_download_access(bob, event_id, d1, 2_000)
            .unwrap());
        assert_eq!(storage.blob_count().unwrap(), 0);
        assert!(matches!(
            storage.put_blob_if_referenced(&d1, group_id, &c1_bytes, 2_000),
            Err(StorageError::TaskNotActive)
        ));
    }

    #[test]
    fn put_blob_repairs_corrupted_disk_file() {
        let dir = std::env::temp_dir().join(format!(
            "zclip-blob-integrity-{}",
            hex::encode(random_bytes::<6>())
        ));
        let mut cfg = ServerConfig::for_test("pwd");
        cfg.data_dir = Some(dir.clone());
        let storage = RelayStorage::open(&cfg).unwrap();

        let body = b"valid-encrypted-blob-payload".to_vec();
        let digest = Digest32(sha256(&body));
        let gid = GroupId::random();

        // 预先在磁盘写入一个同路径损坏文件，再调用 put_blob，应检测到校验不通过并覆盖重写。
        let path = dir.join("blobs").join(format!("{}.bin", digest.to_hex()));
        fs::write(&path, b"corrupted-garbage-bytes-0000").unwrap();

        storage.put_blob(&digest, gid, &body).unwrap();
        assert_eq!(storage.get_blob(&digest).unwrap(), body);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn allowed_devices_and_enrollment_tokens_atomic_consumption() {
        let cfg = ServerConfig::for_test_allowlist();
        let storage = RelayStorage::open(&cfg).unwrap();

        let dev1 = DeviceKeyMaterial::generate();
        let dev2 = DeviceKeyMaterial::generate();
        let dev1_id = DeviceId(dev1.device_id());
        let dev2_id = DeviceId(dev2.device_id());
        let token_hash = zclip_crypto::auth::hash_relay_credential("zc_enroll_unit_test_secret");

        storage
            .create_enrollment_token("tok-1", token_hash, "我的笔记本", 1, 10_000, 1_000)
            .unwrap();
        let active = storage.list_active_enrollment_token_hashes(2_000).unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].0, "tok-1");
        assert_eq!(active[0].1, token_hash);

        // 首次核销成功并自动写入白名单。
        let ok1 = storage
            .consume_enrollment_token_and_enroll_device(
                "tok-1",
                dev1_id,
                dev1.public_identity().signing_public_key,
                "MacBook",
                2_000,
            )
            .unwrap();
        assert!(ok1);
        assert!(storage
            .list_active_enrollment_token_hashes(2_000)
            .unwrap()
            .is_empty());

        // 二次使用相同一次性注册码必须被原子拒绝。
        let ok2 = storage
            .consume_enrollment_token_and_enroll_device(
                "tok-1",
                dev2_id,
                dev2.public_identity().signing_public_key,
                "WinPC",
                2_001,
            )
            .unwrap();
        assert!(!ok2);

        let rec = storage.get_device_record(dev1_id).unwrap().unwrap();
        assert_eq!(rec.status, DeviceAllowStatus::Active);
        assert_eq!(rec.label, "MacBook");

        // 吊销设备后立即出现在已吊销列表，且不能再通过新注册码自动复活。
        assert!(storage.revoke_device(dev1_id, 3_000).unwrap());
        assert_eq!(storage.list_revoked_device_ids().unwrap(), vec![dev1_id]);

        let token2_hash = zclip_crypto::auth::hash_relay_credential("zc_enroll_second_secret");
        storage
            .create_enrollment_token("tok-2", token2_hash, "二次码", 1, 20_000, 3_000)
            .unwrap();
        let reactivated = storage
            .consume_enrollment_token_and_enroll_device(
                "tok-2",
                dev1_id,
                dev1.public_identity().signing_public_key,
                "MacBook",
                3_500,
            )
            .unwrap();
        assert!(!reactivated);
        // 过期注册码清理。
        assert_eq!(storage.purge_expired_enrollment_tokens(25_000).unwrap(), 2);
    }

    #[test]
    fn streaming_temp_blob_commit_and_stale_cleanup() {
        let dir = std::env::temp_dir().join(format!(
            "zclip-temp-blob-test-{}",
            hex::encode(random_bytes::<6>())
        ));
        let mut cfg = ServerConfig::for_test_allowlist();
        cfg.data_dir = Some(dir.clone());
        let storage = RelayStorage::open(&cfg).unwrap();

        let src_keys = DeviceKeyMaterial::generate();
        let bob_keys = DeviceKeyMaterial::generate();
        let group_id = GroupId::random();
        let src_m = MembershipId::random();
        let bob_m = MembershipId::random();
        let m_bob = make_member(&bob_keys, bob_m);

        let now = current_unix_ms();
        let env = seal_clipboard_envelope(
            EventId::random(),
            group_id,
            src_m,
            &src_keys,
            1,
            &[&m_bob],
            &ClipboardPayload::text("stream-to-disk-blob", true),
            now,
            60_000,
        )
        .unwrap();
        let cbor = to_canonical_cbor(&env.descriptor).unwrap();
        storage
            .stage_event(&env.descriptor, &cbor, &[bob_m], now + 60_000, now)
            .unwrap();

        let tmp = storage.create_temp_blob_path().unwrap();
        fs::write(&tmp, &env.ciphertext_body).unwrap();
        let committed = storage
            .commit_temp_blob_if_referenced(
                env.descriptor.ciphertext_digest,
                &tmp,
                env.ciphertext_body.len(),
            )
            .unwrap();
        assert!(committed);
        assert!(!tmp.exists());
        assert_eq!(
            storage.get_blob(&env.descriptor.ciphertext_digest).unwrap(),
            env.ciphertext_body
        );

        // 未引用的摘要提交返回 false 并删除临时文件。
        let orphan_tmp = storage.create_temp_blob_path().unwrap();
        fs::write(&orphan_tmp, b"orphan").unwrap();
        let committed_orphan = storage
            .commit_temp_blob_if_referenced(Digest32::random(), &orphan_tmp, 6)
            .unwrap();
        assert!(!committed_orphan);
        assert!(!orphan_tmp.exists());

        // 零时长阈值测试遗留 .tmp-* 清理。
        let stale = storage.create_temp_blob_path().unwrap();
        fs::write(&stale, b"stale").unwrap();
        assert_eq!(storage.purge_stale_temp_blobs(Duration::ZERO), 1);
        assert!(!stale.exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
