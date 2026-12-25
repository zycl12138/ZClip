//! 服务端元数据 SQLite 与密文 Blob 引用存储模块。
//!
//! 仅建立业务必需的三张表：`blobs`、`staged_tasks` 与 `staged_file_chunks`：
//! - 内存模式（`data_dir == None`）：使用内存 SQLite，密文字节直接存入 `blobs.data`；
//! - 磁盘模式（`data_dir == Some(dir)`）：SQLite 位于 `dir/zclip-server.db`，
//!   密文字节原子落盘至 `dir/blobs/<digest_hex>.bin`，`blobs.data` 列恒为空；
//! - 严格按唯一密文 `digest` 计费，不按投递目标数量重复计费；
//! - 超配额时明确返回 `StorageError::QuotaFull`，绝不静默删除任何未过期任务。

use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use thiserror::Error;
use zclip_crypto::canonical::from_canonical_cbor;
use zclip_crypto::random_bytes;
use zclip_protocol::delivery::DeliveryDescriptor;
use zclip_protocol::relay::{BackfillEventItem, StageFileChunkSpec};
use zclip_protocol::types::{Digest32, EventId, GroupId, MembershipId};

use crate::config::ServerConfig;

/// 暂存任务状态：待目标补收。
const TASK_STATUS_PENDING: i64 = 0;
/// 暂存任务状态：目标已回执确认完成。
const TASK_STATUS_COMPLETED: i64 = 1;
/// 暂存任务状态：已被精确取消。
const TASK_STATUS_CANCELED: i64 = 2;

/// 存储层错误类型。
#[derive(Debug, Error)]
pub enum StorageError {
    /// 超过组数、单组事件数或密文容量配额（对应 HTTP 507）。
    #[error("服务端暂存配额已满: {0}")]
    QuotaFull(String),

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
}

/// 存储层配额约束快照。
#[derive(Debug, Clone, Copy)]
struct QuotaLimits {
    max_groups: usize,
    max_staged_events_per_group: usize,
    max_group_blob_bytes: u64,
    max_instance_blob_bytes: u64,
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
                max_group_blob_bytes: config.max_group_blob_bytes,
                max_instance_blob_bytes: config.max_instance_blob_bytes,
            },
        })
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
        let mut conn = self.conn.lock().expect("SQLite 连接互斥锁被污染");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let group_bytes = descriptor.origin_group_id.as_bytes().as_slice();
        let event_bytes = descriptor.event_id.as_bytes().as_slice();
        let source_bytes = descriptor.source_membership_id.as_bytes().as_slice();
        let digest_bytes = descriptor.ciphertext_digest.as_bytes().as_slice();
        let now_i64 = now_ms as i64;

        // 1. 核对活跃同步组数量上限（仅统计未过期且待补收的组）。
        let group_already_active: bool = tx.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM staged_tasks
                WHERE group_id = ?1 AND status = ?2 AND staging_expires_at_ms > ?3
            )",
            params![group_bytes, TASK_STATUS_PENDING, now_i64],
            |row| row.get(0),
        )?;
        if !group_already_active {
            let active_groups: i64 = tx.query_row(
                "SELECT COUNT(DISTINCT group_id) FROM staged_tasks
                 WHERE status = ?1 AND staging_expires_at_ms > ?2",
                params![TASK_STATUS_PENDING, now_i64],
                |row| row.get(0),
            )?;
            if active_groups as usize >= self.quotas.max_groups {
                return Err(StorageError::QuotaFull(format!(
                    "活跃同步组数已达上限 {}",
                    self.quotas.max_groups
                )));
            }
        }

        // 2. 核对单组活跃暂存事件数上限（按唯一 event_id 统计）。
        let event_already_staged: bool = tx.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM staged_tasks
                WHERE group_id = ?1 AND event_id = ?2 AND status = ?3 AND staging_expires_at_ms > ?4
            )",
            params![group_bytes, event_bytes, TASK_STATUS_PENDING, now_i64],
            |row| row.get(0),
        )?;
        if !event_already_staged {
            let staged_events: i64 = tx.query_row(
                "SELECT COUNT(DISTINCT event_id) FROM staged_tasks
                 WHERE group_id = ?1 AND status = ?2 AND staging_expires_at_ms > ?3",
                params![group_bytes, TASK_STATUS_PENDING, now_i64],
                |row| row.get(0),
            )?;
            if staged_events as usize >= self.quotas.max_staged_events_per_group {
                return Err(StorageError::QuotaFull(format!(
                    "单组暂存事件数已达上限 {}",
                    self.quotas.max_staged_events_per_group
                )));
            }
        }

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
                descriptor.ciphertext_length as i64,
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
                    staging_expires_at_ms as i64,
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
            staging_expires_at_ms,
        })
    }

    /// 批量登记跨网文件加密分块的授权暂存记录并严格校验单组与实例唯一密文配额。
    ///
    /// 事务内仅执行元数据校验与索引登记，不持有锁执行任何磁盘文件 IO。
    pub fn stage_file_chunks(
        &self,
        event_id: EventId,
        group_id: GroupId,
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

        let mem_present: HashMap<Digest32, bool> = {
            let mut conn = self.conn.lock().expect("SQLite 连接互斥锁被污染");
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

            let group_bytes = group_id.as_bytes().as_slice();
            let event_bytes = event_id.as_bytes().as_slice();
            let now_i64 = now_ms as i64;

            let group_used_bytes = query_group_active_blob_bytes(&tx, group_bytes, now_i64)?;
            let instance_used_bytes = query_instance_active_blob_bytes(&tx, now_i64)?;

            let mut additional_group_bytes: u64 = 0;
            let mut additional_instance_bytes: u64 = 0;
            let mut mem_present = HashMap::with_capacity(unique_chunks.len());

            {
                let mut blob_meta_stmt =
                    tx.prepare("SELECT length, data IS NOT NULL FROM blobs WHERE digest = ?1")?;
                let mut in_group_stmt = tx.prepare(
                    "SELECT EXISTS(
                        SELECT 1 FROM staged_tasks
                        WHERE group_id = ?1 AND ciphertext_digest = ?2
                          AND status = ?3 AND staging_expires_at_ms > ?4
                    ) OR EXISTS(
                        SELECT 1 FROM staged_file_chunks
                        WHERE group_id = ?1 AND digest = ?2
                          AND expires_at_ms > ?4
                    )",
                )?;
                let mut in_instance_stmt = tx.prepare(
                    "SELECT EXISTS(
                        SELECT 1 FROM staged_tasks
                        WHERE ciphertext_digest = ?1 AND status = ?2 AND staging_expires_at_ms > ?3
                    ) OR EXISTS(
                        SELECT 1 FROM staged_file_chunks
                        WHERE digest = ?1 AND expires_at_ms > ?3
                    )",
                )?;

                for &(digest, length) in &unique_chunks {
                    let digest_bytes = digest.as_bytes().as_slice();
                    let existing: Option<(i64, bool)> = blob_meta_stmt
                        .query_row(params![digest_bytes], |row| Ok((row.get(0)?, row.get(1)?)))
                        .optional()?;

                    if let Some((existing_len, has_data)) = existing {
                        if existing_len as u64 != u64::from(length) {
                            return Err(StorageError::DigestLengthConflict);
                        }
                        mem_present.insert(digest, has_data);
                    } else {
                        mem_present.insert(digest, false);
                    }

                    let counted_group: bool = in_group_stmt.query_row(
                        params![group_bytes, digest_bytes, TASK_STATUS_PENDING, now_i64],
                        |row| row.get(0),
                    )?;
                    if !counted_group {
                        additional_group_bytes =
                            additional_group_bytes.saturating_add(u64::from(length));
                    }

                    let counted_instance: bool = in_instance_stmt
                        .query_row(params![digest_bytes, TASK_STATUS_PENDING, now_i64], |row| {
                            row.get(0)
                        })?;
                    if !counted_instance {
                        additional_instance_bytes =
                            additional_instance_bytes.saturating_add(u64::from(length));
                    }
                }
            }

            if group_used_bytes.saturating_add(additional_group_bytes)
                > self.quotas.max_group_blob_bytes
            {
                return Err(StorageError::QuotaFull(format!(
                    "单组密文容量超过上限 {} 字节",
                    self.quotas.max_group_blob_bytes
                )));
            }
            if instance_used_bytes.saturating_add(additional_instance_bytes)
                > self.quotas.max_instance_blob_bytes
            {
                return Err(StorageError::QuotaFull(format!(
                    "实例总密文容量超过上限 {} 字节",
                    self.quotas.max_instance_blob_bytes
                )));
            }

            // 1. 登记所有唯一分块的密文元数据记录（保留已有密文不覆盖）。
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

            // 2. 逐目标 × 逐分块幂等写入下载授权记录。
            {
                let mut chunk_stmt = tx.prepare(
                    "INSERT INTO staged_file_chunks (
                        target_membership_id,
                        event_id,
                        digest,
                        group_id,
                        chunk_length,
                        expires_at_ms
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                    ON CONFLICT(target_membership_id, event_id, digest)
                    DO UPDATE SET expires_at_ms = MAX(expires_at_ms, excluded.expires_at_ms)",
                )?;
                let expires_i64 = staging_expires_at_ms as i64;
                for target in targets {
                    let target_bytes = target.as_bytes().as_slice();
                    for &(digest, length) in &unique_chunks {
                        chunk_stmt.execute(params![
                            target_bytes,
                            event_bytes,
                            digest.as_bytes().as_slice(),
                            group_bytes,
                            i64::from(length),
                            expires_i64,
                        ])?;
                    }
                }
            }

            tx.commit()?;
            mem_present
        };

        // 在释放数据库锁后再检查磁盘密文文件存在性，避免持锁执行文件元数据 IO。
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
            staging_expires_at_ms,
        })
    }

    /// 写入已通过摘要与长度校验的密文 Blob。
    pub fn put_blob(
        &self,
        digest: &Digest32,
        group_id: GroupId,
        body: &[u8],
    ) -> Result<(), StorageError> {
        // 磁盘模式下先原子写文件，再短事务更新元数据，避免持锁期间执行文件 IO。
        if let Some(dir) = &self.blob_dir {
            let final_path = blob_file_path(dir, digest);
            if !final_path.is_file() {
                write_blob_file_atomic(dir, &final_path, body)?;
            }
            let conn = self.conn.lock().expect("SQLite 连接互斥锁被污染");
            conn.execute(
                "INSERT INTO blobs (digest, length, group_id, data)
                 VALUES (?1, ?2, ?3, NULL)
                 ON CONFLICT(digest) DO UPDATE SET length = excluded.length",
                params![
                    digest.as_bytes().as_slice(),
                    body.len() as i64,
                    group_id.as_bytes().as_slice(),
                ],
            )?;
            return Ok(());
        }

        let conn = self.conn.lock().expect("SQLite 连接互斥锁被污染");
        conn.execute(
            "INSERT INTO blobs (digest, length, group_id, data)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(digest) DO UPDATE SET data = excluded.data, length = excluded.length",
            params![
                digest.as_bytes().as_slice(),
                body.len() as i64,
                group_id.as_bytes().as_slice(),
                body,
            ],
        )?;
        Ok(())
    }

    /// 按精确 `target_membership_id` 与游标 `after_seq` 分页查询待补收任务。
    ///
    /// 严格隔离不同入组 ID（新入组 `c2` 绝不可见旧 ID `c1` 的任何任务）。
    pub fn query_backfill(
        &self,
        target_membership_id: MembershipId,
        after_seq: u64,
        limit: usize,
        now_ms: u64,
    ) -> Result<(Vec<BackfillEventItem>, bool), StorageError> {
        let conn = self.conn.lock().expect("SQLite 连接互斥锁被污染");
        let fetch_limit = (limit.saturating_add(1)) as i64;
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
                now_ms as i64,
                fetch_limit,
            ],
            |row| {
                let server_seq: i64 = row.get(0)?;
                let descriptor_cbor: Vec<u8> = row.get(1)?;
                let staging_expires_at_ms: i64 = row.get(2)?;
                Ok((
                    server_seq as u64,
                    descriptor_cbor,
                    staging_expires_at_ms as u64,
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
        let conn = self.conn.lock().expect("SQLite 连接互斥锁被污染");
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
                now_ms as i64,
            ],
            |row| row.get(0),
        )?;
        Ok(allowed)
    }

    /// 读取已落盘或内存中的密文 Blob 原始字节。
    pub fn get_blob(&self, digest: &Digest32) -> Result<Vec<u8>, StorageError> {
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

        let conn = self.conn.lock().expect("SQLite 连接互斥锁被污染");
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
        let conn = self.conn.lock().expect("SQLite 连接互斥锁被污染");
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

    /// 将对应目标的暂存任务标记为已完成，并在无剩余待补收引用时立即回收孤儿密文。
    pub fn complete_staged_task(
        &self,
        event_id: EventId,
        target_membership_id: MembershipId,
    ) -> Result<usize, StorageError> {
        self.transition_task_status(event_id, target_membership_id, TASK_STATUS_COMPLETED)
    }

    /// 精确终止指定 `(event_id, target_membership_id)` 的暂存任务并尝试回收无引用密文。
    pub fn cancel_staged_task(
        &self,
        event_id: EventId,
        target_membership_id: MembershipId,
    ) -> Result<usize, StorageError> {
        self.transition_task_status(event_id, target_membership_id, TASK_STATUS_CANCELED)
    }

    /// 更新单条待补收任务状态并按需清理孤儿密文。
    fn transition_task_status(
        &self,
        event_id: EventId,
        target_membership_id: MembershipId,
        new_status: i64,
    ) -> Result<usize, StorageError> {
        let orphan_digest = {
            let mut conn = self.conn.lock().expect("SQLite 连接互斥锁被污染");
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

            let digest_bytes: Option<Vec<u8>> = tx
                .query_row(
                    "SELECT ciphertext_digest FROM staged_tasks
                     WHERE event_id = ?1 AND target_membership_id = ?2 AND status = ?3",
                    params![
                        event_id.as_bytes().as_slice(),
                        target_membership_id.as_bytes().as_slice(),
                        TASK_STATUS_PENDING,
                    ],
                    |row| row.get(0),
                )
                .optional()?;

            let Some(digest_bytes) = digest_bytes else {
                tx.commit()?;
                return Ok(0);
            };

            let updated = tx.execute(
                "UPDATE staged_tasks SET status = ?1
                 WHERE event_id = ?2 AND target_membership_id = ?3 AND status = ?4",
                params![
                    new_status,
                    event_id.as_bytes().as_slice(),
                    target_membership_id.as_bytes().as_slice(),
                    TASK_STATUS_PENDING,
                ],
            )?;

            // 检查是否仍有其他待补收任务或跨网文件分块授权引用该密文，若无则直接移除孤儿元数据。
            let still_referenced: bool = tx.query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM staged_tasks
                    WHERE ciphertext_digest = ?1 AND status = ?2
                ) OR EXISTS(
                    SELECT 1 FROM staged_file_chunks
                    WHERE digest = ?1
                )",
                params![&digest_bytes, TASK_STATUS_PENDING],
                |row| row.get(0),
            )?;

            let orphan = if !still_referenced {
                tx.execute(
                    "DELETE FROM blobs WHERE digest = ?1",
                    params![&digest_bytes],
                )?;
                digest_bytes.try_into().ok().map(Digest32)
            } else {
                None
            };

            tx.commit()?;
            (updated, orphan)
        };

        if let (Some(dir), Some(digest)) = (&self.blob_dir, orphan_digest.1) {
            remove_blob_file_if_exists(dir, &digest);
        }

        Ok(orphan_digest.0)
    }

    /// 清理所有已过期或已终结的暂存任务与过期文件分块授权，并回收无引用的孤儿密文 Blob。
    pub fn cleanup_expired(&self, now_ms: u64) -> Result<StorageCleanupStats, StorageError> {
        let (removed_tasks, removed_file_chunks, orphan_digests) = {
            let mut conn = self.conn.lock().expect("SQLite 连接互斥锁被污染");
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let now_i64 = now_ms as i64;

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
            (removed_tasks, removed_file_chunks, orphan_digests)
        };

        if let Some(dir) = &self.blob_dir {
            for digest in &orphan_digests {
                remove_blob_file_if_exists(dir, digest);
            }
        }

        Ok(StorageCleanupStats {
            removed_staged_tasks: removed_tasks,
            removed_staged_file_chunks: removed_file_chunks,
            removed_orphan_blobs: orphan_digests.len(),
        })
    }

    /// 统计当前有效的待补收暂存任务总数（用于 `/healthz` 健康指标）。
    pub fn pending_task_count(&self, now_ms: u64) -> Result<usize, StorageError> {
        let conn = self.conn.lock().expect("SQLite 连接互斥锁被污染");
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM staged_tasks
             WHERE status = ?1 AND staging_expires_at_ms > ?2",
            params![TASK_STATUS_PENDING, now_ms as i64],
            |row| row.get(0),
        )?;
        Ok(count.max(0) as usize)
    }

    /// 统计当前 `blobs` 表记录数（用于单元测试核验孤儿清理）。
    pub fn blob_count(&self) -> Result<usize, StorageError> {
        let conn = self.conn.lock().expect("SQLite 连接互斥锁被污染");
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM blobs", [], |row| row.get(0))?;
        Ok(count.max(0) as usize)
    }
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

/// 初始化业务必需的 `blobs`、`staged_tasks` 与 `staged_file_chunks` 表结构及高频查询索引。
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
            chunk_length INTEGER NOT NULL,
            expires_at_ms INTEGER NOT NULL,
            PRIMARY KEY (target_membership_id, event_id, digest)
        );
        CREATE INDEX IF NOT EXISTS idx_staged_file_chunks_expires
            ON staged_file_chunks(expires_at_ms);
        CREATE INDEX IF NOT EXISTS idx_staged_file_chunks_digest
            ON staged_file_chunks(digest);
        CREATE INDEX IF NOT EXISTS idx_staged_file_chunks_group
            ON staged_file_chunks(group_id, expires_at_ms);",
    )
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
    fn staged_file_chunks_access_control_quota_and_cleanup() {
        let mut cfg = ServerConfig::for_test("pwd");
        cfg.max_group_blob_bytes = 256;
        cfg.max_instance_blob_bytes = 512;
        let storage = RelayStorage::open(&cfg).unwrap();

        let group_id = GroupId::random();
        let event_id = EventId::random();
        let bob = MembershipId::random();
        let eve = MembershipId::random();
        let c1_bytes = vec![0x11u8; 100];
        let c2_bytes = vec![0x22u8; 120];
        let d1 = Digest32(zclip_crypto::sha256(&c1_bytes));
        let d2 = Digest32(zclip_crypto::sha256(&c2_bytes));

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

        // 首次登记两个分块（共 220B <= 256B），均尚未上传。
        let out = storage
            .stage_file_chunks(event_id, group_id, &[bob], &chunks, 5_000, 1_000)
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

        // 重复登记已有分块时 already_present 应为 true 且不重复扣减配额。
        let out2 = storage
            .stage_file_chunks(event_id, group_id, &[bob], &chunks, 5_000, 2_000)
            .unwrap();
        assert_eq!(out2.chunk_already_present, vec![true, true]);

        // 再登记额外 60B 新分块将超出 256B 单组配额，返回 QuotaFull。
        let d3 = Digest32([0x33u8; 32]);
        let err = storage
            .stage_file_chunks(
                EventId::random(),
                group_id,
                &[bob],
                &[StageFileChunkSpec {
                    digest: d3,
                    length: 60,
                }],
                5_000,
                2_000,
            )
            .unwrap_err();
        assert!(matches!(err, StorageError::QuotaFull(_)));

        // 过期后清理应回收文件分块授权记录与孤儿密文 Blob。
        let stats = storage.cleanup_expired(6_000).unwrap();
        assert_eq!(stats.removed_staged_file_chunks, 2);
        assert_eq!(stats.removed_orphan_blobs, 2);
        assert_eq!(storage.blob_count().unwrap(), 0);
    }
}
