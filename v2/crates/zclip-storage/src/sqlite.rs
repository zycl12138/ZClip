//! 基于 `rusqlite` 的应用层端到端加密 SQLite 存储实现。
//!
//! 设计与安全约束：
//! - 落盘零明文：所有业务载荷、运行期元数据、成员签名记录、防重放回执与脱敏错误信息均经
//!   `LocalStorageCipher` 加密后存入 `BLOB` 列，严禁建明文列或明文倒排索引；
//! - 跨行防替换：每行密文均绑定包含「表名 + 主键字节」的 AAD，任意跨行/跨表密文拷贝都会在解密时报错阻断；
//! - 大载荷无损支持：`HistoryEntry` 与 `EventBlobRecord` 采用「规范 CBOR 小头 + 长度前缀原始字节」帧编码，
//!   彻底绕过规范 CBOR 64 KiB 控制面限制，支持高清 PNG 图片与大密文包，且历史列表扫描不拷贝图片大字节；
//! - 短事务与低占用：全部序列化与加密计算在获取数据库连接锁和开启事务前完成，事务内仅执行快速批量 SQL；
//!   历史检索按 `(created_at_ms DESC, event_id DESC)` 游标分批流式解密，凑满 `limit + 1` 即停止，绝不全表加载。

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Mutex;

use rusqlite::{params, params_from_iter, Connection, OptionalExtension, ToSql};
use serde::{Deserialize, Serialize};
use zclip_crypto::canonical::{from_canonical_cbor, to_canonical_cbor};
use zclip_crypto::e2ee::LocalStorageCipher;
use zclip_protocol::delivery::{
    format_file_manifest_label, ClipboardPayload, ContentKind, DeliveryDescriptor,
    FileTransferManifest,
};
use zclip_protocol::membership::MembershipRecord;
use zclip_protocol::types::{DeviceId, Digest32, EventId, GroupId, MembershipId, OperationId};

use crate::traits::{
    normalize_history_note, DeviceRuntimeMeta, EventBlobRecord, HistoryCursor, HistoryEntry,
    HistoryPage, HistoryQuery, HistorySummary, OutboxStatus, OutboxTask, ReplayEntry, Store,
    StoreError, StoreResult,
};

/// 历史游标流式扫描的单批行数上限，兼顾 SQLite 读取吞吐与内存峰值控制。
const HISTORY_SCAN_BATCH_SIZE: usize = 64;

/// 成员批量存在性查询的单次 `IN (...)` 绑定参数上限（低于 SQLite 默认参数上限）。
const MEMBER_LOOKUP_CHUNK_SIZE: usize = 500;

/// 历史记录本地二进制帧版本号（v1 不含文件清单，v2 兼容扩展可选文件传输清单）。
const HISTORY_FRAME_V1: u8 = 0x01;
/// 历史记录扩展本地二进制帧版本号（附带可选文件清单）。
const HISTORY_FRAME_V2: u8 = 0x02;

/// 历史记录头加密二进制帧版本号（独立存于 `history.header_blob`，使列表查询完全不读大图正文）。
const HISTORY_HEADER_FRAME_V1: u8 = 0x01;

/// 历史头中允许保留用于免读正文检索的最大文本字符数（4096 字符，控制头体积轻量）。
const MAX_HEADER_SEARCH_SNIPPET_CHARS: usize = 4096;

/// 共享密文包本地二进制帧版本号。
const EVENT_BLOB_FRAME_V1: u8 = 0x01;

/// SQLite 建表与索引初始化脚本（仅建业务必须表，不含任何明文正文列或明文索引）。
const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS meta (
    id INTEGER PRIMARY KEY CHECK(id = 1),
    encrypted_blob BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS members (
    group_id BLOB NOT NULL,
    op_id BLOB NOT NULL,
    encrypted_blob BLOB NOT NULL,
    PRIMARY KEY (group_id, op_id)
);

CREATE TABLE IF NOT EXISTS history (
    event_id BLOB PRIMARY KEY,
    created_at_ms INTEGER NOT NULL,
    content_kind INTEGER NOT NULL,
    pinned INTEGER NOT NULL DEFAULT 0,
    ephemeral_expires_at_ms INTEGER,
    content_hash BLOB,
    header_blob BLOB,
    encrypted_blob BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_history_order
    ON history (created_at_ms DESC, event_id DESC);
CREATE INDEX IF NOT EXISTS idx_history_kind_order
    ON history (content_kind, created_at_ms DESC, event_id DESC);
CREATE INDEX IF NOT EXISTS idx_history_pinned_order
    ON history (pinned, created_at_ms DESC, event_id DESC);
CREATE INDEX IF NOT EXISTS idx_history_pinned_kind_order
    ON history (pinned DESC, content_kind, created_at_ms DESC, event_id DESC);

CREATE TABLE IF NOT EXISTS event_blobs (
    event_id BLOB PRIMARY KEY,
    encrypted_blob BLOB NOT NULL,
    file_digests_blob BLOB
);

CREATE TABLE IF NOT EXISTS outbox (
    event_id BLOB NOT NULL,
    target_membership_id BLOB NOT NULL,
    origin_group_id BLOB NOT NULL,
    status INTEGER NOT NULL,
    created_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    retry_count INTEGER NOT NULL,
    encrypted_error BLOB,
    PRIMARY KEY (event_id, target_membership_id)
);
CREATE INDEX IF NOT EXISTS idx_outbox_active
    ON outbox (status, expires_at_ms, created_at_ms);
CREATE INDEX IF NOT EXISTS idx_outbox_status_updated
    ON outbox (status, updated_at_ms, created_at_ms);
CREATE INDEX IF NOT EXISTS idx_outbox_target
    ON outbox (target_membership_id, status);
CREATE INDEX IF NOT EXISTS idx_outbox_group
    ON outbox (origin_group_id, status);

CREATE TABLE IF NOT EXISTS replay_guard (
    source_membership_id BLOB NOT NULL,
    event_id BLOB NOT NULL,
    expires_at_ms INTEGER NOT NULL DEFAULT 0,
    encrypted_blob BLOB NOT NULL,
    PRIMARY KEY (source_membership_id, event_id)
);
CREATE INDEX IF NOT EXISTS idx_replay_expires
    ON replay_guard (expires_at_ms);
"#;

/// 按表用途隔离派生的本地加密器集合（销毁时随 `LocalStorageCipher` 自动清零子密钥）。
struct TableCiphers {
    /// `meta` 表加密器。
    meta: LocalStorageCipher,
    /// `members` 表加密器。
    members: LocalStorageCipher,
    /// `history` 表加密器。
    history: LocalStorageCipher,
    /// `event_blobs` 表加密器。
    blobs: LocalStorageCipher,
    /// `outbox` 表加密器（用于保护脱敏错误原因）。
    outbox: LocalStorageCipher,
    /// `replay_guard` 表加密器。
    replay: LocalStorageCipher,
}

impl TableCiphers {
    /// 从设备本地存储主密钥按表用途派生 6 个独立子密钥加密器。
    fn derive(storage_master_key: &[u8; 32]) -> StoreResult<Self> {
        Ok(Self {
            meta: LocalStorageCipher::derive(storage_master_key, "meta")?,
            members: LocalStorageCipher::derive(storage_master_key, "members")?,
            history: LocalStorageCipher::derive(storage_master_key, "history")?,
            blobs: LocalStorageCipher::derive(storage_master_key, "blobs")?,
            outbox: LocalStorageCipher::derive(storage_master_key, "outbox")?,
            replay: LocalStorageCipher::derive(storage_master_key, "replay")?,
        })
    }
}

/// 基于应用层端到端加密的 SQLite 持久化存储句柄。
///
/// 内部使用 `Mutex<rusqlite::Connection>` 保障跨线程 `Send + Sync` 访问安全，
/// 所有加解密均在锁外完成，锁内仅执行短事务与快速 SQL 操作。
pub struct SqliteStore {
    conn: Mutex<Connection>,
    ciphers: TableCiphers,
}

impl SqliteStore {
    /// 打开或创建磁盘 SQLite 加密存储数据库。
    ///
    /// 自动开启外键检查、忙等待超时、WAL 日志模式与 `NORMAL` 同步策略，并初始化必要表结构。
    pub fn open(path: impl AsRef<Path>, storage_master_key: &[u8; 32]) -> StoreResult<Self> {
        let conn = Connection::open(path.as_ref())?;
        Self::init(conn, storage_master_key, true)
    }

    /// 创建纯内存 SQLite 加密存储数据库（用于零磁盘依赖的单元测试）。
    pub fn open_in_memory(storage_master_key: &[u8; 32]) -> StoreResult<Self> {
        let conn = Connection::open_in_memory()?;
        Self::init(conn, storage_master_key, false)
    }

    /// 初始化连接 PRAGMA、表结构与按表派生的本地加密器。
    fn init(conn: Connection, storage_master_key: &[u8; 32], is_file: bool) -> StoreResult<Self> {
        let ciphers = TableCiphers::derive(storage_master_key)?;
        // 统一开启外键约束与 5 秒忙等待超时，防止短并发写入误报 SQLITE_BUSY。
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.pragma_update(None, "busy_timeout", 5000i64)?;
        if is_file {
            // 文件数据库启用 WAL 与 NORMAL 同步策略，兼顾崩溃一致性与低写放大。
            conn.pragma_update(None, "journal_mode", "WAL")?;
            conn.pragma_update(None, "synchronous", "NORMAL")?;
        }
        conn.execute_batch(SCHEMA_SQL)?;
        // 兼容升级已存在旧库：幂等补充 pinned、header_blob、file_digests_blob、expires_at_ms 与复合索引。
        ensure_schema_migrations(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
            ciphers,
        })
    }

    /// 获取底层数据库连接互斥锁，锁中毒时返回损坏错误。
    fn lock_conn(&self) -> StoreResult<std::sync::MutexGuard<'_, Connection>> {
        self.conn
            .lock()
            .map_err(|_| StoreError::Corrupted("SQLite 连接锁中毒".to_string()))
    }

    /// 序列化并加密运行期元数据。
    fn encrypt_meta(&self, meta: &DeviceRuntimeMeta) -> StoreResult<Vec<u8>> {
        let plain = to_canonical_cbor(meta)?;
        Ok(self.ciphers.meta.encrypt(&plain, meta_aad())?)
    }

    /// 解密并反序列化运行期元数据。
    fn decrypt_meta(&self, blob: &[u8]) -> StoreResult<DeviceRuntimeMeta> {
        let plain = self.ciphers.meta.decrypt(blob, meta_aad())?;
        Ok(from_canonical_cbor(&plain)?)
    }

    /// 序列化并加密单条不可变成员记录。
    fn encrypt_member(&self, record: &MembershipRecord) -> StoreResult<Vec<u8>> {
        let plain = to_canonical_cbor(record)?;
        let aad = member_aad(&record.group_id(), &record.op_id());
        Ok(self.ciphers.members.encrypt(&plain, &aad)?)
    }

    /// 解密并反序列化单条成员记录，同时核对密文内标识与主键列一致。
    fn decrypt_member(
        &self,
        group_id: &GroupId,
        op_id: &OperationId,
        blob: &[u8],
    ) -> StoreResult<MembershipRecord> {
        let aad = member_aad(group_id, op_id);
        let plain = self.ciphers.members.decrypt(blob, &aad)?;
        let record: MembershipRecord = from_canonical_cbor(&plain)?;
        if record.group_id() != *group_id || record.op_id() != *op_id {
            return Err(StoreError::Corrupted(
                "成员记录密文内容与主键列不匹配".to_string(),
            ));
        }
        Ok(record)
    }

    /// 将历史记录编码为无 64 KiB 限制的二进制帧并加密（零大图拷贝，支持外部规范化备注）。
    fn encrypt_history_with_meta(
        &self,
        entry: &HistoryEntry,
        normalized_note: Option<&str>,
    ) -> StoreResult<Vec<u8>> {
        let plain = encode_history_frame(entry, normalized_note)?;
        let aad = history_aad(&entry.event_id);
        Ok(self.ciphers.history.encrypt(&plain, &aad)?)
    }

    /// 将历史记录的轻量头部摘要（含加密备注与 `file_chunk_digests`）独立加密存入 `history.header_blob`。
    fn encrypt_history_header_with_note(
        &self,
        entry: &HistoryEntry,
        normalized_note: Option<&str>,
    ) -> StoreResult<Vec<u8>> {
        let mut summary = entry.to_summary();
        summary.note = normalized_note.map(str::to_string);
        let search_snippet = match entry.kind {
            ContentKind::Text | ContentKind::Link => entry.payload.text.as_deref().and_then(|t| {
                if t.chars().count() > 160 {
                    Some(t.chars().take(MAX_HEADER_SEARCH_SNIPPET_CHARS).collect())
                } else {
                    None
                }
            }),
            ContentKind::ImagePng | ContentKind::File => None,
        };
        let header_blob = HistoryHeaderBlob {
            summary,
            search_snippet,
        };
        let mut plain = Vec::with_capacity(256);
        plain.push(HISTORY_HEADER_FRAME_V1);
        ciborium::into_writer(&header_blob, &mut plain)
            .map_err(|e| StoreError::Corrupted(format!("序列化历史头摘要失败: {e}")))?;
        let aad = history_header_aad(&entry.event_id);
        Ok(self.ciphers.history.encrypt(&plain, &aad)?)
    }

    /// 解密 `history.header_blob` 轻量头部摘要（完全不触碰大图正文 `encrypted_blob`）。
    fn decrypt_history_header(
        &self,
        event_id: &EventId,
        header_blob: &[u8],
    ) -> StoreResult<HistoryHeaderBlob> {
        let aad = history_header_aad(event_id);
        let plain = self.ciphers.history.decrypt(header_blob, &aad)?;
        let (&version, rest) = plain
            .split_first()
            .ok_or_else(|| StoreError::Corrupted("历史头摘要帧为空".to_string()))?;
        if version != HISTORY_HEADER_FRAME_V1 {
            return Err(StoreError::Corrupted(format!(
                "不支持的历史头摘要帧版本: {version}"
            )));
        }
        let mut cursor = std::io::Cursor::new(rest);
        let parsed: HistoryHeaderBlob = ciborium::from_reader(&mut cursor)
            .map_err(|e| StoreError::Corrupted(format!("反序列化历史头摘要失败: {e}")))?;
        if cursor.position() as usize != rest.len() {
            return Err(StoreError::Corrupted(
                "历史头摘要帧存在未消费尾部字节".to_string(),
            ));
        }
        if parsed.summary.event_id != *event_id {
            return Err(StoreError::Corrupted(
                "历史头摘要 event_id 与主键列不匹配".to_string(),
            ));
        }
        Ok(parsed)
    }

    /// 加密活跃出站文件事件关联的分块摘要列表（独立存于 `event_blobs.file_digests_blob`）。
    fn encrypt_blob_file_digests(
        &self,
        event_id: &EventId,
        digests: &[Digest32],
    ) -> StoreResult<Option<Vec<u8>>> {
        if digests.is_empty() {
            return Ok(None);
        }
        let mut plain = Vec::with_capacity(digests.len() * 32);
        for d in digests {
            plain.extend_from_slice(d.as_bytes());
        }
        let aad = event_blob_digests_aad(event_id);
        Ok(Some(self.ciphers.blobs.encrypt(&plain, &aad)?))
    }

    /// 解密活跃出站文件事件关联的分块摘要列表。
    fn decrypt_blob_file_digests(
        &self,
        event_id: &EventId,
        blob: &[u8],
    ) -> StoreResult<Vec<Digest32>> {
        let aad = event_blob_digests_aad(event_id);
        let plain = self.ciphers.blobs.decrypt(blob, &aad)?;
        if plain.len() % 32 != 0 {
            return Err(StoreError::Corrupted(
                "活跃出站文件分块摘要列字节长度异常".to_string(),
            ));
        }
        let mut out = Vec::with_capacity(plain.len() / 32);
        for chunk in plain.chunks_exact(32) {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(chunk);
            out.push(Digest32(arr));
        }
        Ok(out)
    }

    /// 解密并还原完整历史记录（包含图片大载荷）。
    fn decrypt_history_full(&self, event_id: &EventId, blob: &[u8]) -> StoreResult<HistoryEntry> {
        let aad = history_aad(event_id);
        let plain = self.ciphers.history.decrypt(blob, &aad)?;
        let entry = decode_history_frame(&plain)?;
        if entry.event_id != *event_id {
            return Err(StoreError::Corrupted(
                "历史记录密文 event_id 与主键列不匹配".to_string(),
            ));
        }
        Ok(entry)
    }

    /// 将共享加密载荷包编码为无 64 KiB 限制的二进制帧并加密。
    fn encrypt_event_blob(&self, record: &EventBlobRecord) -> StoreResult<Vec<u8>> {
        let plain = encode_event_blob_frame(record)?;
        let aad = event_blob_aad(&record.event_id);
        Ok(self.ciphers.blobs.encrypt(&plain, &aad)?)
    }

    /// 解密并还原共享加密载荷包。
    fn decrypt_event_blob(&self, event_id: &EventId, blob: &[u8]) -> StoreResult<EventBlobRecord> {
        let aad = event_blob_aad(event_id);
        let plain = self.ciphers.blobs.decrypt(blob, &aad)?;
        let record = decode_event_blob_frame(&plain)?;
        if record.event_id != *event_id {
            return Err(StoreError::Corrupted(
                "共享载荷包密文 event_id 与主键列不匹配".to_string(),
            ));
        }
        Ok(record)
    }

    /// 加密出站任务可选脱敏错误原因（绑定精确任务主键 AAD）。
    fn encrypt_outbox_error(
        &self,
        event_id: &EventId,
        target_membership_id: &MembershipId,
        last_error: Option<&str>,
    ) -> StoreResult<Option<Vec<u8>>> {
        match last_error {
            Some(err_text) => {
                let aad = outbox_aad(event_id, target_membership_id);
                Ok(Some(
                    self.ciphers.outbox.encrypt(err_text.as_bytes(), &aad)?,
                ))
            }
            None => Ok(None),
        }
    }

    /// 解密出站任务可选脱敏错误原因。
    fn decrypt_outbox_error(
        &self,
        event_id: &EventId,
        target_membership_id: &MembershipId,
        encrypted: Option<&[u8]>,
    ) -> StoreResult<Option<String>> {
        match encrypted {
            Some(blob) => {
                let aad = outbox_aad(event_id, target_membership_id);
                let plain = self.ciphers.outbox.decrypt(blob, &aad)?;
                let text = String::from_utf8(plain).map_err(|_| {
                    StoreError::Corrupted("出站任务错误原因不是合法 UTF-8".to_string())
                })?;
                Ok(Some(text))
            }
            None => Ok(None),
        }
    }

    /// 序列化并加密防重放记录。
    fn encrypt_replay(&self, replay: &ReplayEntry) -> StoreResult<Vec<u8>> {
        let plain = to_canonical_cbor(replay)?;
        let aad = replay_aad(&replay.source_membership_id, &replay.event_id);
        Ok(self.ciphers.replay.encrypt(&plain, &aad)?)
    }

    /// 解密并还原防重放记录，校验主键一致性。
    fn decrypt_replay(
        &self,
        source_membership_id: &MembershipId,
        event_id: &EventId,
        blob: &[u8],
    ) -> StoreResult<ReplayEntry> {
        let aad = replay_aad(source_membership_id, event_id);
        let plain = self.ciphers.replay.decrypt(blob, &aad)?;
        let entry: ReplayEntry = from_canonical_cbor(&plain)?;
        if entry.source_membership_id != *source_membership_id || entry.event_id != *event_id {
            return Err(StoreError::Corrupted(
                "防重放密文主键与表主键列不匹配".to_string(),
            ));
        }
        Ok(entry)
    }

    /// 将原始出站任务数据库行解码并解密为领域结构 `OutboxTask`。
    fn decode_outbox_rows(&self, rows: Vec<RawOutboxRow>) -> StoreResult<Vec<OutboxTask>> {
        let mut tasks = Vec::with_capacity(rows.len());
        for row in rows {
            let status = OutboxStatus::from_code(row.status_code).ok_or_else(|| {
                StoreError::Corrupted(format!("未知出站任务状态码: {}", row.status_code))
            })?;
            let last_error = self.decrypt_outbox_error(
                &row.event_id,
                &row.target_membership_id,
                row.encrypted_error.as_deref(),
            )?;
            tasks.push(OutboxTask {
                event_id: row.event_id,
                target_membership_id: row.target_membership_id,
                origin_group_id: row.origin_group_id,
                status,
                created_at_ms: i64_to_u64(row.created_at_ms, "outbox.created_at_ms")?,
                expires_at_ms: i64_to_u64(row.expires_at_ms, "outbox.expires_at_ms")?,
                updated_at_ms: i64_to_u64(row.updated_at_ms, "outbox.updated_at_ms")?,
                retry_count: u32::try_from(row.retry_count)
                    .map_err(|_| StoreError::Corrupted("outbox.retry_count 越界".to_string()))?,
                last_error,
            });
        }
        Ok(tasks)
    }

    /// 按游标条件从 `history` 表分批读取轻量头部行（仅读 `header_blob`，绝不触碰重型 `encrypted_blob`）。
    fn fetch_history_batch(
        &self,
        kind: Option<ContentKind>,
        pinned_only: bool,
        cursor: Option<HistoryCursor>,
        batch_size: usize,
    ) -> StoreResult<Vec<RawHistoryRow>> {
        let limit_i64 = u64_to_i64(batch_size as u64, "history.batch_size")?;
        let conn = self.lock_conn()?;
        let mut rows_out = Vec::with_capacity(batch_size);

        if pinned_only {
            match (kind, cursor) {
                (Some(k), Some(c)) => {
                    let mut stmt = conn.prepare_cached(
                        "SELECT event_id, created_at_ms, content_kind, pinned, header_blob \
                         FROM history \
                         WHERE pinned = 1 AND content_kind = ?1 AND (created_at_ms, event_id) < (?2, ?3) \
                         ORDER BY created_at_ms DESC, event_id DESC \
                         LIMIT ?4",
                    )?;
                    let mut rows = stmt.query(params![
                        k.as_code(),
                        u64_to_i64(c.created_at_ms, "cursor.created_at_ms")?,
                        c.event_id.as_bytes().as_slice(),
                        limit_i64
                    ])?;
                    while let Some(row) = rows.next()? {
                        rows_out.push(read_raw_history_row(row)?);
                    }
                }
                (Some(k), None) => {
                    let mut stmt = conn.prepare_cached(
                        "SELECT event_id, created_at_ms, content_kind, pinned, header_blob \
                         FROM history \
                         WHERE pinned = 1 AND content_kind = ?1 \
                         ORDER BY created_at_ms DESC, event_id DESC \
                         LIMIT ?2",
                    )?;
                    let mut rows = stmt.query(params![k.as_code(), limit_i64])?;
                    while let Some(row) = rows.next()? {
                        rows_out.push(read_raw_history_row(row)?);
                    }
                }
                (None, Some(c)) => {
                    let mut stmt = conn.prepare_cached(
                        "SELECT event_id, created_at_ms, content_kind, pinned, header_blob \
                         FROM history \
                         WHERE pinned = 1 AND (created_at_ms, event_id) < (?1, ?2) \
                         ORDER BY created_at_ms DESC, event_id DESC \
                         LIMIT ?3",
                    )?;
                    let mut rows = stmt.query(params![
                        u64_to_i64(c.created_at_ms, "cursor.created_at_ms")?,
                        c.event_id.as_bytes().as_slice(),
                        limit_i64
                    ])?;
                    while let Some(row) = rows.next()? {
                        rows_out.push(read_raw_history_row(row)?);
                    }
                }
                (None, None) => {
                    let mut stmt = conn.prepare_cached(
                        "SELECT event_id, created_at_ms, content_kind, pinned, header_blob \
                         FROM history \
                         WHERE pinned = 1 \
                         ORDER BY created_at_ms DESC, event_id DESC \
                         LIMIT ?1",
                    )?;
                    let mut rows = stmt.query(params![limit_i64])?;
                    while let Some(row) = rows.next()? {
                        rows_out.push(read_raw_history_row(row)?);
                    }
                }
            }
            return Ok(rows_out);
        }

        match (kind, cursor) {
            (Some(k), Some(c)) => {
                let mut stmt = conn.prepare_cached(
                    "SELECT event_id, created_at_ms, content_kind, pinned, header_blob \
                     FROM history \
                     WHERE content_kind = ?1 AND (created_at_ms, event_id) < (?2, ?3) \
                     ORDER BY created_at_ms DESC, event_id DESC \
                     LIMIT ?4",
                )?;
                let mut rows = stmt.query(params![
                    k.as_code(),
                    u64_to_i64(c.created_at_ms, "cursor.created_at_ms")?,
                    c.event_id.as_bytes().as_slice(),
                    limit_i64
                ])?;
                while let Some(row) = rows.next()? {
                    rows_out.push(read_raw_history_row(row)?);
                }
            }
            (Some(k), None) => {
                let mut stmt = conn.prepare_cached(
                    "SELECT event_id, created_at_ms, content_kind, pinned, header_blob \
                     FROM history \
                     WHERE content_kind = ?1 \
                     ORDER BY created_at_ms DESC, event_id DESC \
                     LIMIT ?2",
                )?;
                let mut rows = stmt.query(params![k.as_code(), limit_i64])?;
                while let Some(row) = rows.next()? {
                    rows_out.push(read_raw_history_row(row)?);
                }
            }
            (None, Some(c)) => {
                let mut stmt = conn.prepare_cached(
                    "SELECT event_id, created_at_ms, content_kind, pinned, header_blob \
                     FROM history \
                     WHERE (created_at_ms, event_id) < (?1, ?2) \
                     ORDER BY created_at_ms DESC, event_id DESC \
                     LIMIT ?3",
                )?;
                let mut rows = stmt.query(params![
                    u64_to_i64(c.created_at_ms, "cursor.created_at_ms")?,
                    c.event_id.as_bytes().as_slice(),
                    limit_i64
                ])?;
                while let Some(row) = rows.next()? {
                    rows_out.push(read_raw_history_row(row)?);
                }
            }
            (None, None) => {
                let mut stmt = conn.prepare_cached(
                    "SELECT event_id, created_at_ms, content_kind, pinned, header_blob \
                     FROM history \
                     ORDER BY created_at_ms DESC, event_id DESC \
                     LIMIT ?1",
                )?;
                let mut rows = stmt.query(params![limit_i64])?;
                while let Some(row) = rows.next()? {
                    rows_out.push(read_raw_history_row(row)?);
                }
            }
        }

        Ok(rows_out)
    }

    /// 兼容旧表无 `header_blob` 历史行：按单个主键回退读取 `encrypted_blob` 解析摘要。
    fn load_legacy_history_blob(&self, event_id: &EventId) -> StoreResult<Vec<u8>> {
        let conn = self.lock_conn()?;
        let mut stmt =
            conn.prepare_cached("SELECT encrypted_blob FROM history WHERE event_id = ?1")?;
        stmt.query_row(params![event_id.as_bytes().as_slice()], |row| {
            row.get::<_, Vec<u8>>(0)
        })
        .optional()?
        .ok_or_else(|| StoreError::Corrupted("历史记录正文不存在".to_string()))
    }
}

impl Store for SqliteStore {
    fn load_meta(&self) -> StoreResult<Option<DeviceRuntimeMeta>> {
        let encrypted = {
            let conn = self.lock_conn()?;
            let mut stmt = conn.prepare_cached("SELECT encrypted_blob FROM meta WHERE id = 1")?;
            stmt.query_row([], |row| row.get::<_, Vec<u8>>(0))
                .optional()?
        };
        match encrypted {
            Some(blob) => Ok(Some(self.decrypt_meta(&blob)?)),
            None => Ok(None),
        }
    }

    fn save_meta(&self, meta: &DeviceRuntimeMeta) -> StoreResult<()> {
        // 先在锁外完成规范序列化与加密，缩短持锁时间。
        let encrypted = self.encrypt_meta(meta)?;
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare_cached(
            "INSERT INTO meta (id, encrypted_blob) VALUES (1, ?1) \
             ON CONFLICT(id) DO UPDATE SET encrypted_blob = excluded.encrypted_blob",
        )?;
        stmt.execute(params![encrypted])?;
        Ok(())
    }

    fn list_membership_records(&self, group_id: &GroupId) -> StoreResult<Vec<MembershipRecord>> {
        let raw_rows: Vec<(OperationId, Vec<u8>)> = {
            let conn = self.lock_conn()?;
            let mut stmt = conn.prepare_cached(
                "SELECT op_id, encrypted_blob FROM members WHERE group_id = ?1 ORDER BY op_id ASC",
            )?;
            let mut rows = stmt.query(params![group_id.as_bytes().as_slice()])?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                let op_bytes: Vec<u8> = row.get(0)?;
                let op_id = OperationId(bytes_to_fixed::<16>(&op_bytes, "members.op_id")?);
                let blob: Vec<u8> = row.get(1)?;
                out.push((op_id, blob));
            }
            out
        };

        let mut records = Vec::with_capacity(raw_rows.len());
        for (op_id, blob) in raw_rows {
            records.push(self.decrypt_member(group_id, &op_id, &blob)?);
        }
        Ok(records)
    }

    fn append_membership_records(&self, records: &[MembershipRecord]) -> StoreResult<usize> {
        if records.is_empty() {
            return Ok(0);
        }

        // 1. 事务外先完成同批输入去重、冲突检查与密文预加密，避免在事务内执行加密计算。
        let mut deduped: BTreeMap<(GroupId, OperationId), (&MembershipRecord, Vec<u8>)> =
            BTreeMap::new();
        let mut ops_by_group: BTreeMap<GroupId, Vec<OperationId>> = BTreeMap::new();

        for rec in records {
            let key = (rec.group_id(), rec.op_id());
            if let Some((prev, _)) = deduped.get(&key) {
                if *prev != rec {
                    return Err(StoreError::Corrupted(format!(
                        "成员记录 op_id {} 批内内容冲突",
                        rec.op_id()
                    )));
                }
                continue;
            }
            let encrypted = self.encrypt_member(rec)?;
            deduped.insert(key, (rec, encrypted));
            ops_by_group.entry(key.0).or_default().push(key.1);
        }

        // 2. 开启单短事务：先按组批量查询已有 op_id 并校验内容一致，再批量写入新增记录。
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        let mut existing_keys: BTreeSet<(GroupId, OperationId)> = BTreeSet::new();

        for (group_id, op_ids) in &ops_by_group {
            for chunk in op_ids.chunks(MEMBER_LOOKUP_CHUNK_SIZE) {
                let existing_rows = query_existing_members_batch(&tx, group_id, chunk)?;
                for (op_id, existing_blob) in existing_rows {
                    let existing_rec = self.decrypt_member(group_id, &op_id, &existing_blob)?;
                    if let Some((incoming_rec, _)) = deduped.get(&(*group_id, op_id)) {
                        if existing_rec != **incoming_rec {
                            // 返回错误触发 tx 自动回滚，阻断同 op_id 篡改污染。
                            return Err(StoreError::Corrupted(format!(
                                "成员记录 op_id {} 内容冲突",
                                op_id
                            )));
                        }
                    }
                    existing_keys.insert((*group_id, op_id));
                }
            }
        }

        let mut inserted = 0usize;
        {
            let mut insert_stmt = tx.prepare_cached(
                "INSERT INTO members (group_id, op_id, encrypted_blob) VALUES (?1, ?2, ?3)",
            )?;
            for ((group_id, op_id), (_, encrypted_blob)) in &deduped {
                if existing_keys.contains(&(*group_id, *op_id)) {
                    continue;
                }
                insert_stmt.execute(params![
                    group_id.as_bytes().as_slice(),
                    op_id.as_bytes().as_slice(),
                    encrypted_blob.as_slice()
                ])?;
                inserted += 1;
            }
        }

        tx.commit()?;
        Ok(inserted)
    }

    fn save_outbound_event_atomic(
        &self,
        meta: &DeviceRuntimeMeta,
        entry: &HistoryEntry,
        blob: Option<&EventBlobRecord>,
        tasks: &[OutboxTask],
    ) -> StoreResult<()> {
        // 事务前完成全部序列化、加密与整数边界校验，事务内仅做快速写入。
        let normalized_note = normalize_history_note(entry.note.clone());
        let content_hash = entry.effective_content_hash();
        let meta_blob = self.encrypt_meta(meta)?;
        let history_header_blob =
            self.encrypt_history_header_with_note(entry, normalized_note.as_deref())?;
        let history_blob = self.encrypt_history_with_meta(entry, normalized_note.as_deref())?;
        let history_created_at = u64_to_i64(entry.created_at_ms, "history.created_at_ms")?;
        let history_ephemeral_exp = entry
            .ephemeral_expires_at_ms
            .map(|v| u64_to_i64(v, "history.ephemeral_expires_at_ms"))
            .transpose()?;
        let history_kind = entry.kind.as_code();
        let entry_file_digests: Vec<Digest32> = entry
            .payload
            .file_manifest
            .as_ref()
            .map(|m| {
                m.files
                    .iter()
                    .flat_map(|f| f.chunks.iter().map(|c| c.ciphertext_digest))
                    .collect()
            })
            .unwrap_or_default();
        let encrypted_event_blob = match blob {
            Some(b) => {
                let blob_bytes = self.encrypt_event_blob(b)?;
                let digests_blob =
                    self.encrypt_blob_file_digests(&b.event_id, &entry_file_digests)?;
                Some((b.event_id, blob_bytes, digests_blob))
            }
            None => None,
        };

        let mut prepared_tasks = Vec::with_capacity(tasks.len());
        for task in tasks {
            prepared_tasks.push(PreparedOutboxRow {
                event_id: task.event_id,
                target_membership_id: task.target_membership_id,
                origin_group_id: task.origin_group_id,
                status_code: task.status.as_code(),
                created_at_ms: u64_to_i64(task.created_at_ms, "outbox.created_at_ms")?,
                expires_at_ms: u64_to_i64(task.expires_at_ms, "outbox.expires_at_ms")?,
                updated_at_ms: u64_to_i64(task.updated_at_ms, "outbox.updated_at_ms")?,
                retry_count: i64::from(task.retry_count),
                encrypted_error: self.encrypt_outbox_error(
                    &task.event_id,
                    &task.target_membership_id,
                    task.last_error.as_deref(),
                )?,
            });
        }

        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;

        {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO meta (id, encrypted_blob) VALUES (1, ?1) \
                 ON CONFLICT(id) DO UPDATE SET encrypted_blob = excluded.encrypted_blob",
            )?;
            stmt.execute(params![meta_blob])?;
        }

        {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO history ( \
                     event_id, created_at_ms, content_kind, pinned, \
                     ephemeral_expires_at_ms, content_hash, header_blob, encrypted_blob \
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
                 ON CONFLICT(event_id) DO UPDATE SET \
                     created_at_ms = excluded.created_at_ms, \
                     content_kind = excluded.content_kind, \
                     pinned = excluded.pinned, \
                     ephemeral_expires_at_ms = excluded.ephemeral_expires_at_ms, \
                     content_hash = excluded.content_hash, \
                     header_blob = excluded.header_blob, \
                     encrypted_blob = excluded.encrypted_blob",
            )?;
            stmt.execute(params![
                entry.event_id.as_bytes().as_slice(),
                history_created_at,
                history_kind,
                i64::from(entry.pinned),
                history_ephemeral_exp,
                content_hash.as_bytes().as_slice(),
                history_header_blob,
                history_blob
            ])?;
        }

        if let Some((blob_event_id, blob_bytes, digests_blob)) = encrypted_event_blob {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO event_blobs (event_id, encrypted_blob, file_digests_blob) VALUES (?1, ?2, ?3) \
                 ON CONFLICT(event_id) DO UPDATE SET \
                     encrypted_blob = excluded.encrypted_blob, \
                     file_digests_blob = excluded.file_digests_blob",
            )?;
            stmt.execute(params![
                blob_event_id.as_bytes().as_slice(),
                blob_bytes,
                digests_blob.as_deref()
            ])?;
        }

        if !prepared_tasks.is_empty() {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO outbox ( \
                     event_id, target_membership_id, origin_group_id, status, \
                     created_at_ms, expires_at_ms, updated_at_ms, retry_count, encrypted_error \
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) \
                 ON CONFLICT(event_id, target_membership_id) DO UPDATE SET \
                     origin_group_id = excluded.origin_group_id, \
                     status = excluded.status, \
                     created_at_ms = excluded.created_at_ms, \
                     expires_at_ms = excluded.expires_at_ms, \
                     updated_at_ms = excluded.updated_at_ms, \
                     retry_count = excluded.retry_count, \
                     encrypted_error = excluded.encrypted_error",
            )?;
            for row in &prepared_tasks {
                stmt.execute(params![
                    row.event_id.as_bytes().as_slice(),
                    row.target_membership_id.as_bytes().as_slice(),
                    row.origin_group_id.as_bytes().as_slice(),
                    row.status_code,
                    row.created_at_ms,
                    row.expires_at_ms,
                    row.updated_at_ms,
                    row.retry_count,
                    row.encrypted_error.as_deref()
                ])?;
            }
        }

        tx.commit()?;
        Ok(())
    }

    fn save_inbound_event_atomic(
        &self,
        entry: &HistoryEntry,
        replay: &ReplayEntry,
    ) -> StoreResult<()> {
        // 事务前完成加密序列化，缩短事务耗时。
        let normalized_note = normalize_history_note(entry.note.clone());
        let content_hash = entry.effective_content_hash();
        let history_header_blob =
            self.encrypt_history_header_with_note(entry, normalized_note.as_deref())?;
        let history_blob = self.encrypt_history_with_meta(entry, normalized_note.as_deref())?;
        let history_created_at = u64_to_i64(entry.created_at_ms, "history.created_at_ms")?;
        let history_ephemeral_exp = entry
            .ephemeral_expires_at_ms
            .map(|v| u64_to_i64(v, "history.ephemeral_expires_at_ms"))
            .transpose()?;
        let history_kind = entry.kind.as_code();
        let replay_expires_at = u64_to_i64(entry.expires_at_ms, "replay_guard.expires_at_ms")?;
        let replay_blob = self.encrypt_replay(replay)?;

        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;

        {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO history ( \
                     event_id, created_at_ms, content_kind, pinned, \
                     ephemeral_expires_at_ms, content_hash, header_blob, encrypted_blob \
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
                 ON CONFLICT(event_id) DO UPDATE SET \
                     created_at_ms = excluded.created_at_ms, \
                     content_kind = excluded.content_kind, \
                     pinned = excluded.pinned, \
                     ephemeral_expires_at_ms = excluded.ephemeral_expires_at_ms, \
                     content_hash = excluded.content_hash, \
                     header_blob = excluded.header_blob, \
                     encrypted_blob = excluded.encrypted_blob",
            )?;
            stmt.execute(params![
                entry.event_id.as_bytes().as_slice(),
                history_created_at,
                history_kind,
                i64::from(entry.pinned),
                history_ephemeral_exp,
                content_hash.as_bytes().as_slice(),
                history_header_blob,
                history_blob
            ])?;
        }

        {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO replay_guard (source_membership_id, event_id, expires_at_ms, encrypted_blob) \
                 VALUES (?1, ?2, ?3, ?4) \
                 ON CONFLICT(source_membership_id, event_id) DO UPDATE SET \
                     expires_at_ms = excluded.expires_at_ms, \
                     encrypted_blob = excluded.encrypted_blob",
            )?;
            stmt.execute(params![
                replay.source_membership_id.as_bytes().as_slice(),
                replay.event_id.as_bytes().as_slice(),
                replay_expires_at,
                replay_blob
            ])?;
        }

        tx.commit()?;
        Ok(())
    }

    fn query_history(&self, query: &HistoryQuery) -> StoreResult<HistoryPage> {
        let limit = query.limit.clamp(1, 200);
        let keyword_lower = query
            .keyword
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_lowercase);

        // 无关键字过滤时无需多读无用密文行；有关键字过滤时按固定批次 64 行游标流式解密。
        let batch_size = if keyword_lower.is_none() {
            (limit + 1).min(HISTORY_SCAN_BATCH_SIZE)
        } else {
            HISTORY_SCAN_BATCH_SIZE
        };

        let mut scan_cursor = query.cursor;
        let mut matched = Vec::with_capacity(limit + 1);

        loop {
            let batch =
                self.fetch_history_batch(query.kind, query.pinned_only, scan_cursor, batch_size)?;
            if batch.is_empty() {
                break;
            }
            let fetched_len = batch.len();

            for row in batch {
                // 每处理完一行更新续扫游标，保证跨批严格按 (created_at_ms DESC, event_id DESC) 前进。
                scan_cursor = Some(HistoryCursor {
                    created_at_ms: row.created_at_ms,
                    event_id: row.event_id,
                });

                // 优先仅解密轻量 header_blob（完全不碰重型 encrypted_blob）；仅旧库迁移空值时回退读正文。
                let (mut summary, search_text_opt) = match row.header_blob.as_deref() {
                    Some(hdr_blob) => {
                        let hdr = self.decrypt_history_header(&row.event_id, hdr_blob)?;
                        (hdr.summary, hdr.search_snippet)
                    }
                    None => {
                        let legacy_blob = self.load_legacy_history_blob(&row.event_id)?;
                        let aad = history_aad(&row.event_id);
                        let plain = self.ciphers.history.decrypt(&legacy_blob, &aad)?;
                        let view = decode_history_frame_for_summary(&plain)?;
                        (view.summary, view.text.map(str::to_string))
                    }
                };
                summary.pinned = row.pinned;
                if summary.event_id != row.event_id
                    || summary.created_at_ms != row.created_at_ms
                    || summary.kind != row.content_kind
                {
                    return Err(StoreError::Corrupted(
                        "历史密文元数据与索引列不一致".to_string(),
                    ));
                }

                if let Some(ref kw) = keyword_lower {
                    let text_match = search_text_opt
                        .as_deref()
                        .map(|t| t.to_lowercase().contains(kw))
                        .unwrap_or(false);
                    let summary_match = summary.preview_summary.to_lowercase().contains(kw);
                    let note_match = summary
                        .note
                        .as_deref()
                        .map(|n| n.to_lowercase().contains(kw))
                        .unwrap_or(false);
                    if !text_match && !summary_match && !note_match {
                        continue;
                    }
                }

                matched.push(summary);
                if matched.len() > limit {
                    break;
                }
            }

            if matched.len() > limit || fetched_len < batch_size {
                break;
            }
        }

        let has_more = matched.len() > limit;
        if has_more {
            matched.truncate(limit);
        }
        let next_cursor = if has_more {
            matched.last().map(|last| HistoryCursor {
                created_at_ms: last.created_at_ms,
                event_id: last.event_id,
            })
        } else {
            None
        };

        Ok(HistoryPage {
            items: matched,
            next_cursor,
        })
    }

    fn get_history_entry(&self, event_id: &EventId) -> StoreResult<Option<HistoryEntry>> {
        let encrypted = {
            let conn = self.lock_conn()?;
            let mut stmt = conn
                .prepare_cached("SELECT pinned, encrypted_blob FROM history WHERE event_id = ?1")?;
            stmt.query_row(params![event_id.as_bytes().as_slice()], |row| {
                Ok((row.get::<_, i64>(0)? != 0, row.get::<_, Vec<u8>>(1)?))
            })
            .optional()?
        };
        match encrypted {
            Some((pinned, blob)) => {
                let mut entry = self.decrypt_history_full(event_id, &blob)?;
                entry.pinned = pinned;
                Ok(Some(entry))
            }
            None => Ok(None),
        }
    }

    fn delete_history(&self, event_id: &EventId) -> StoreResult<bool> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare_cached("DELETE FROM history WHERE event_id = ?1")?;
        let affected = stmt.execute(params![event_id.as_bytes().as_slice()])?;
        Ok(affected > 0)
    }

    fn clear_history(&self) -> StoreResult<usize> {
        self.clear_history_with_options(false)
    }

    fn set_history_pinned(&self, event_id: &EventId, pinned: bool) -> StoreResult<bool> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare_cached("UPDATE history SET pinned = ?1 WHERE event_id = ?2")?;
        let affected = stmt.execute(params![i64::from(pinned), event_id.as_bytes().as_slice()])?;
        Ok(affected > 0)
    }

    fn set_history_note(&self, event_id: &EventId, note: Option<String>) -> StoreResult<bool> {
        let normalized = normalize_history_note(note);
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;

        let found: Option<(bool, Vec<u8>)> = {
            let mut stmt = tx
                .prepare_cached("SELECT pinned, encrypted_blob FROM history WHERE event_id = ?1")?;
            stmt.query_row(params![event_id.as_bytes().as_slice()], |row| {
                Ok((row.get::<_, i64>(0)? != 0, row.get::<_, Vec<u8>>(1)?))
            })
            .optional()?
        };

        let Some((pinned, encrypted_blob)) = found else {
            return Ok(false);
        };

        // 备注仅存入加密头与加密正文帧，严禁建立明文备注列。
        let mut entry = self.decrypt_history_full(event_id, &encrypted_blob)?;
        entry.pinned = pinned;
        entry.note = normalized;
        let new_header_blob =
            self.encrypt_history_header_with_note(&entry, entry.note.as_deref())?;
        let new_encrypted_blob = self.encrypt_history_with_meta(&entry, entry.note.as_deref())?;

        {
            let mut stmt = tx.prepare_cached(
                "UPDATE history SET header_blob = ?1, encrypted_blob = ?2 WHERE event_id = ?3",
            )?;
            stmt.execute(params![
                new_header_blob,
                new_encrypted_blob,
                event_id.as_bytes().as_slice()
            ])?;
        }
        tx.commit()?;
        Ok(true)
    }

    fn bump_recent_duplicate(
        &self,
        content_hash: &Digest32,
        new_created_at_ms: u64,
        dedup_window_ms: u64,
    ) -> StoreResult<Option<HistorySummary>> {
        let cutoff = new_created_at_ms.saturating_sub(dedup_window_ms);
        let cutoff_i64 = u64_to_i64(cutoff, "history.dedup_cutoff")?;
        let new_ts_i64 = u64_to_i64(new_created_at_ms, "history.new_created_at_ms")?;

        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;

        // 走 idx_history_content_hash_order 局部索引快速定位最近一条非阅后即焚匹配项。
        let found: Option<(EventId, bool, Vec<u8>)> = {
            let mut stmt = tx.prepare_cached(
                "SELECT event_id, pinned, encrypted_blob \
                 FROM history \
                 WHERE content_hash = ?1 \
                   AND ephemeral_expires_at_ms IS NULL \
                   AND created_at_ms >= ?2 \
                   AND created_at_ms <= ?3 \
                 ORDER BY created_at_ms DESC, event_id DESC \
                 LIMIT 1",
            )?;
            stmt.query_row(
                params![content_hash.as_bytes().as_slice(), cutoff_i64, new_ts_i64],
                |row| {
                    let eid_bytes: Vec<u8> = row.get(0)?;
                    let pinned = row.get::<_, i64>(1)? != 0;
                    let blob: Vec<u8> = row.get(2)?;
                    Ok((eid_bytes, pinned, blob))
                },
            )
            .optional()?
            .map(|(eid_bytes, pinned, blob)| -> StoreResult<_> {
                let eid = EventId(bytes_to_fixed::<16>(&eid_bytes, "history.event_id")?);
                Ok((eid, pinned, blob))
            })
            .transpose()?
        };

        let Some((event_id, pinned, encrypted_blob)) = found else {
            return Ok(None);
        };

        // 单次短事务内原地刷新 created_at_ms，保留 pinned 与加密 note，并同步重加密头与正文帧。
        let mut entry = self.decrypt_history_full(&event_id, &encrypted_blob)?;
        entry.pinned = pinned;
        entry.created_at_ms = new_created_at_ms;
        let new_header_blob =
            self.encrypt_history_header_with_note(&entry, entry.note.as_deref())?;
        let new_encrypted_blob = self.encrypt_history_with_meta(&entry, entry.note.as_deref())?;

        {
            let mut stmt = tx.prepare_cached(
                "UPDATE history \
                 SET created_at_ms = ?1, header_blob = ?2, encrypted_blob = ?3 \
                 WHERE event_id = ?4",
            )?;
            stmt.execute(params![
                new_ts_i64,
                new_header_blob,
                new_encrypted_blob,
                event_id.as_bytes().as_slice()
            ])?;
        }
        tx.commit()?;
        Ok(Some(entry.to_summary()))
    }

    fn purge_expired_ephemeral(&self, now_ms: u64) -> StoreResult<Vec<EventId>> {
        let now_i64 = u64_to_i64(now_ms, "history.ephemeral_now_ms")?;
        let conn = self.lock_conn()?;
        // 走 idx_history_ephemeral_expires 索引单条 SQL 彻底删除到期阅后即焚记录（哪怕被收藏亦销毁）。
        let mut stmt = conn.prepare_cached(
            "DELETE FROM history \
             WHERE ephemeral_expires_at_ms IS NOT NULL AND ephemeral_expires_at_ms <= ?1 \
             RETURNING event_id",
        )?;
        let mut rows = stmt.query(params![now_i64])?;
        let mut removed = Vec::new();
        while let Some(row) = rows.next()? {
            let bytes: Vec<u8> = row.get(0)?;
            removed.push(EventId(bytes_to_fixed::<16>(&bytes, "history.event_id")?));
        }
        Ok(removed)
    }

    fn clear_history_with_options(&self, keep_pinned: bool) -> StoreResult<usize> {
        // 仅清空 history 表，严禁触碰 members、replay_guard、outbox、event_blobs 与 meta。
        let conn = self.lock_conn()?;
        let affected = if keep_pinned {
            let mut stmt = conn.prepare_cached("DELETE FROM history WHERE pinned = 0")?;
            stmt.execute([])?
        } else {
            let mut stmt = conn.prepare_cached("DELETE FROM history")?;
            stmt.execute([])?
        };
        Ok(affected)
    }

    fn prune_history(
        &self,
        max_items: Option<usize>,
        max_age_ms: Option<u64>,
        now_ms: u64,
    ) -> StoreResult<Vec<EventId>> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        let mut removed_set: BTreeSet<EventId> = BTreeSet::new();

        if let Some(age_ms) = max_age_ms {
            let cutoff = u64_to_i64(now_ms.saturating_sub(age_ms), "history.prune_cutoff")?;
            let mut stmt = tx.prepare_cached(
                "DELETE FROM history WHERE pinned = 0 AND created_at_ms < ?1 RETURNING event_id",
            )?;
            let mut rows = stmt.query(params![cutoff])?;
            while let Some(row) = rows.next()? {
                let bytes: Vec<u8> = row.get(0)?;
                removed_set.insert(EventId(bytes_to_fixed::<16>(&bytes, "history.event_id")?));
            }
        }

        if let Some(limit) = max_items {
            let limit_i64 = u64_to_i64(limit as u64, "history.prune_limit")?;
            // 单条批量 SQL 淘汰超额未收藏历史，禁止在循环中逐条 DELETE。
            let mut stmt = tx.prepare_cached(
                "DELETE FROM history \
                 WHERE event_id IN ( \
                     SELECT event_id FROM history \
                     WHERE pinned = 0 \
                     ORDER BY created_at_ms DESC, event_id DESC \
                     LIMIT -1 OFFSET ?1 \
                 ) \
                 RETURNING event_id",
            )?;
            let mut rows = stmt.query(params![limit_i64])?;
            while let Some(row) = rows.next()? {
                let bytes: Vec<u8> = row.get(0)?;
                removed_set.insert(EventId(bytes_to_fixed::<16>(&bytes, "history.event_id")?));
            }
        }

        tx.commit()?;
        Ok(removed_set.into_iter().collect())
    }

    fn prune_unpinned_files_for_budget(&self, max_bytes: u64) -> StoreResult<Vec<EventId>> {
        // 仅读取未收藏文件条目的轻量 header_blob，按最新优先累加大小并批量淘汰超预算旧条目。
        let rows: Vec<(EventId, Option<Vec<u8>>)> = {
            let conn = self.lock_conn()?;
            let mut stmt = conn.prepare_cached(
                "SELECT event_id, header_blob \
                 FROM history \
                 WHERE pinned = 0 AND content_kind = ?1 \
                 ORDER BY created_at_ms DESC, event_id DESC",
            )?;
            let mut q = stmt.query(params![ContentKind::File.as_code()])?;
            let mut out = Vec::new();
            while let Some(row) = q.next()? {
                let bytes: Vec<u8> = row.get(0)?;
                let eid = EventId(bytes_to_fixed::<16>(&bytes, "history.event_id")?);
                let hdr: Option<Vec<u8>> = row.get(1)?;
                out.push((eid, hdr));
            }
            out
        };

        let mut used = 0u64;
        let mut to_evict = Vec::new();
        for (eid, hdr_opt) in rows {
            let total_file_bytes = match hdr_opt.as_deref() {
                Some(hdr_blob) => {
                    self.decrypt_history_header(&eid, hdr_blob)?
                        .summary
                        .total_file_bytes
                }
                None => {
                    let legacy = self.load_legacy_history_blob(&eid)?;
                    let entry = self.decrypt_history_full(&eid, &legacy)?;
                    entry
                        .payload
                        .file_manifest
                        .as_ref()
                        .map_or(0, |m| m.total_size_bytes)
                }
            };
            if used.saturating_add(total_file_bytes) <= max_bytes {
                used = used.saturating_add(total_file_bytes);
            } else {
                to_evict.push(eid);
            }
        }

        if to_evict.is_empty() {
            return Ok(Vec::new());
        }

        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        for chunk in to_evict.chunks(MEMBER_LOOKUP_CHUNK_SIZE) {
            let placeholders = std::iter::repeat("?")
                .take(chunk.len())
                .collect::<Vec<_>>()
                .join(", ");
            let sql =
                format!("DELETE FROM history WHERE pinned = 0 AND event_id IN ({placeholders})");
            let slices: Vec<&[u8]> = chunk.iter().map(|id| id.as_bytes().as_slice()).collect();
            let bind: Vec<&dyn ToSql> = slices.iter().map(|s| s as &dyn ToSql).collect();
            tx.execute(&sql, params_from_iter(bind))?;
        }
        tx.commit()?;
        Ok(to_evict)
    }

    fn list_referenced_file_digests(&self) -> StoreResult<BTreeSet<Digest32>> {
        // 1. 收集 history 表中全部文件条目的加密分块摘要（优先读轻量 header_blob，损坏不静默吞错）。
        let history_rows: Vec<(EventId, Option<Vec<u8>>)> = {
            let conn = self.lock_conn()?;
            let mut stmt = conn.prepare_cached(
                "SELECT event_id, header_blob FROM history WHERE content_kind = ?1",
            )?;
            let mut out = Vec::new();
            let mut q = stmt.query(params![ContentKind::File.as_code()])?;
            while let Some(row) = q.next()? {
                let bytes: Vec<u8> = row.get(0)?;
                let eid = EventId(bytes_to_fixed::<16>(&bytes, "history.event_id")?);
                let hdr: Option<Vec<u8>> = row.get(1)?;
                out.push((eid, hdr));
            }
            out
        };

        // 2. 同时收集仍存在活跃出站任务的事件关联分块摘要，防止刚发送即删本地历史导致对端拉块失败。
        let active_outbox_rows: Vec<(EventId, Vec<u8>)> = {
            let conn = self.lock_conn()?;
            let mut stmt = conn.prepare_cached(
                "SELECT eb.event_id, eb.file_digests_blob \
                 FROM event_blobs eb \
                 WHERE eb.file_digests_blob IS NOT NULL \
                   AND EXISTS ( \
                       SELECT 1 FROM outbox o \
                       WHERE o.event_id = eb.event_id AND o.status IN (?1, ?2) \
                   )",
            )?;
            let mut out = Vec::new();
            let mut q = stmt.query(params![
                OutboxStatus::Pending.as_code(),
                OutboxStatus::StagedOnServer.as_code()
            ])?;
            while let Some(row) = q.next()? {
                let bytes: Vec<u8> = row.get(0)?;
                let eid = EventId(bytes_to_fixed::<16>(&bytes, "event_blobs.event_id")?);
                let digests_blob: Vec<u8> = row.get(1)?;
                out.push((eid, digests_blob));
            }
            out
        };

        let mut digests = BTreeSet::new();
        for (eid, hdr_opt) in history_rows {
            match hdr_opt.as_deref() {
                Some(hdr_blob) => {
                    let hdr = self.decrypt_history_header(&eid, hdr_blob)?;
                    digests.extend(hdr.summary.file_chunk_digests);
                }
                None => {
                    let legacy = self.load_legacy_history_blob(&eid)?;
                    let entry = self.decrypt_history_full(&eid, &legacy)?;
                    if let Some(ref manifest) = entry.payload.file_manifest {
                        for file in &manifest.files {
                            for chunk in &file.chunks {
                                digests.insert(chunk.ciphertext_digest);
                            }
                        }
                    }
                }
            }
        }
        for (eid, digests_blob) in active_outbox_rows {
            let active_digests = self.decrypt_blob_file_digests(&eid, &digests_blob)?;
            digests.extend(active_digests);
        }
        Ok(digests)
    }

    fn gc_expired_and_completed(&self, now_ms: u64, retention_ms: u64) -> StoreResult<usize> {
        let cutoff = now_ms.saturating_sub(retention_ms);
        let cutoff_i64 = u64_to_i64(cutoff, "gc.cutoff")?;
        let now_i64 = u64_to_i64(now_ms, "gc.now_ms")?;

        // 兼容旧库未填充 expires_at_ms (= 0) 的 replay_guard 行：在事务外解密筛选已过期主键。
        let legacy_replay_rows: Vec<(MembershipId, EventId, Vec<u8>)> = {
            let conn = self.lock_conn()?;
            let mut stmt = conn.prepare_cached(
                "SELECT source_membership_id, event_id, encrypted_blob \
                 FROM replay_guard WHERE expires_at_ms = 0",
            )?;
            let mut q = stmt.query([])?;
            let mut out = Vec::new();
            while let Some(row) = q.next()? {
                let src_bytes: Vec<u8> = row.get(0)?;
                let eid_bytes: Vec<u8> = row.get(1)?;
                let blob: Vec<u8> = row.get(2)?;
                out.push((
                    MembershipId(bytes_to_fixed::<16>(
                        &src_bytes,
                        "replay_guard.source_membership_id",
                    )?),
                    EventId(bytes_to_fixed::<16>(&eid_bytes, "replay_guard.event_id")?),
                    blob,
                ));
            }
            out
        };
        let mut legacy_expired_keys = Vec::new();
        for (src, eid, blob) in legacy_replay_rows {
            let entry = self.decrypt_replay(&src, &eid, &blob)?;
            let fallback_exp = entry
                .received_at_ms
                .saturating_add(zclip_protocol::types::MAX_EVENT_TTL_MS);
            if fallback_exp <= cutoff {
                legacy_expired_keys.push((src, eid));
            }
        }

        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;

        // 1. 清理已过期或所属事件全部终态且超出保留期的 outbox 任务。
        let removed_outbox = {
            let mut stmt = tx.prepare_cached(
                "DELETE FROM outbox \
                 WHERE expires_at_ms <= ?1 \
                    OR ( \
                        status NOT IN (?2, ?3) \
                        AND updated_at_ms <= ?1 \
                        AND NOT EXISTS ( \
                            SELECT 1 FROM outbox o2 \
                            WHERE o2.event_id = outbox.event_id \
                              AND o2.status IN (?2, ?3) \
                              AND o2.expires_at_ms >= ?4 \
                        ) \
                    )",
            )?;
            stmt.execute(params![
                cutoff_i64,
                OutboxStatus::Pending.as_code(),
                OutboxStatus::StagedOnServer.as_code(),
                now_i64
            ])?
        };

        // 2. 清理已无任何 outbox 引用的 event_blobs。
        let removed_blobs = {
            let mut stmt = tx.prepare_cached(
                "DELETE FROM event_blobs \
                 WHERE NOT EXISTS ( \
                     SELECT 1 FROM outbox o WHERE o.event_id = event_blobs.event_id \
                 )",
            )?;
            stmt.execute([])?
        };

        // 3. 清理已过期的 replay_guard 记录。
        let mut removed_replay = {
            let mut stmt = tx.prepare_cached(
                "DELETE FROM replay_guard WHERE expires_at_ms > 0 AND expires_at_ms <= ?1",
            )?;
            stmt.execute(params![cutoff_i64])?
        };
        if !legacy_expired_keys.is_empty() {
            let mut stmt = tx.prepare_cached(
                "DELETE FROM replay_guard WHERE source_membership_id = ?1 AND event_id = ?2",
            )?;
            for (src, eid) in &legacy_expired_keys {
                removed_replay += stmt.execute(params![
                    src.as_bytes().as_slice(),
                    eid.as_bytes().as_slice()
                ])?;
            }
        }

        tx.commit()?;
        Ok(removed_outbox + removed_blobs + removed_replay)
    }

    fn get_event_blob(&self, event_id: &EventId) -> StoreResult<Option<EventBlobRecord>> {
        let encrypted = {
            let conn = self.lock_conn()?;
            let mut stmt =
                conn.prepare_cached("SELECT encrypted_blob FROM event_blobs WHERE event_id = ?1")?;
            stmt.query_row(params![event_id.as_bytes().as_slice()], |row| {
                row.get::<_, Vec<u8>>(0)
            })
            .optional()?
        };
        match encrypted {
            Some(blob) => Ok(Some(self.decrypt_event_blob(event_id, &blob)?)),
            None => Ok(None),
        }
    }

    fn list_pending_outbox(&self, now_ms: u64, limit: usize) -> StoreResult<Vec<OutboxTask>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let now_i64 = u64_to_i64(now_ms, "outbox.now_ms")?;
        let limit_i64 = u64_to_i64(limit as u64, "outbox.limit")?;

        let raw_rows = {
            let conn = self.lock_conn()?;
            let mut stmt = conn.prepare_cached(
                "SELECT event_id, target_membership_id, origin_group_id, status, \
                        created_at_ms, expires_at_ms, updated_at_ms, retry_count, encrypted_error \
                 FROM outbox \
                 WHERE status IN (?1, ?2) AND expires_at_ms >= ?3 \
                 ORDER BY created_at_ms ASC, event_id ASC, target_membership_id ASC \
                 LIMIT ?4",
            )?;
            let mut rows = stmt.query(params![
                OutboxStatus::Pending.as_code(),
                OutboxStatus::StagedOnServer.as_code(),
                now_i64,
                limit_i64
            ])?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                out.push(read_raw_outbox_row(row)?);
            }
            out
        };

        self.decode_outbox_rows(raw_rows)
    }

    fn list_outbox_for_event(&self, event_id: &EventId) -> StoreResult<Vec<OutboxTask>> {
        let raw_rows = {
            let conn = self.lock_conn()?;
            let mut stmt = conn.prepare_cached(
                "SELECT event_id, target_membership_id, origin_group_id, status, \
                        created_at_ms, expires_at_ms, updated_at_ms, retry_count, encrypted_error \
                 FROM outbox \
                 WHERE event_id = ?1 \
                 ORDER BY target_membership_id ASC",
            )?;
            let mut rows = stmt.query(params![event_id.as_bytes().as_slice()])?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                out.push(read_raw_outbox_row(row)?);
            }
            out
        };

        self.decode_outbox_rows(raw_rows)
    }

    fn update_outbox_status(
        &self,
        event_id: &EventId,
        target_membership_id: &MembershipId,
        status: OutboxStatus,
        updated_at_ms: u64,
        last_error: Option<String>,
    ) -> StoreResult<bool> {
        let updated_i64 = u64_to_i64(updated_at_ms, "outbox.updated_at_ms")?;
        let bump_retry: i64 = i64::from(matches!(status, OutboxStatus::Pending));
        let encrypted_error =
            self.encrypt_outbox_error(event_id, target_membership_id, last_error.as_deref())?;

        let conn = self.lock_conn()?;
        // 终态守卫：仅允许 Pending / StagedOnServer 转移状态，以及 Delivered -> WrittenOnTarget 单调升级，
        // 严禁把已 Delivered / WrittenOnTarget / Revoked / Expired / BlockedSecurity 的任务复活。
        let affected = if status == OutboxStatus::WrittenOnTarget {
            let mut stmt = conn.prepare_cached(
                "UPDATE outbox \
                 SET status = ?1, \
                     updated_at_ms = ?2, \
                     retry_count = CASE WHEN ?3 = 1 THEN MIN(retry_count + 1, 4294967295) ELSE retry_count END, \
                     encrypted_error = ?4 \
                 WHERE event_id = ?5 AND target_membership_id = ?6 \
                   AND status IN (?7, ?8, ?9)",
            )?;
            stmt.execute(params![
                status.as_code(),
                updated_i64,
                bump_retry,
                encrypted_error.as_deref(),
                event_id.as_bytes().as_slice(),
                target_membership_id.as_bytes().as_slice(),
                OutboxStatus::Pending.as_code(),
                OutboxStatus::StagedOnServer.as_code(),
                OutboxStatus::Delivered.as_code(),
            ])?
        } else {
            let mut stmt = conn.prepare_cached(
                "UPDATE outbox \
                 SET status = ?1, \
                     updated_at_ms = ?2, \
                     retry_count = CASE WHEN ?3 = 1 THEN MIN(retry_count + 1, 4294967295) ELSE retry_count END, \
                     encrypted_error = ?4 \
                 WHERE event_id = ?5 AND target_membership_id = ?6 \
                   AND status IN (?7, ?8)",
            )?;
            stmt.execute(params![
                status.as_code(),
                updated_i64,
                bump_retry,
                encrypted_error.as_deref(),
                event_id.as_bytes().as_slice(),
                target_membership_id.as_bytes().as_slice(),
                OutboxStatus::Pending.as_code(),
                OutboxStatus::StagedOnServer.as_code(),
            ])?
        };
        Ok(affected > 0)
    }

    fn revoke_outbox_for_target(
        &self,
        target_membership_id: &MembershipId,
        updated_at_ms: u64,
    ) -> StoreResult<usize> {
        let updated_i64 = u64_to_i64(updated_at_ms, "outbox.updated_at_ms")?;
        let conn = self.lock_conn()?;
        // 单条 SQL 批量撤销指定目标的活跃任务，走 idx_outbox_target 索引，且不触碰已终结记录。
        let mut stmt = conn.prepare_cached(
            "UPDATE outbox \
             SET status = ?1, updated_at_ms = ?2, encrypted_error = NULL \
             WHERE target_membership_id = ?3 AND status IN (?4, ?5)",
        )?;
        let affected = stmt.execute(params![
            OutboxStatus::Revoked.as_code(),
            updated_i64,
            target_membership_id.as_bytes().as_slice(),
            OutboxStatus::Pending.as_code(),
            OutboxStatus::StagedOnServer.as_code()
        ])?;
        Ok(affected)
    }

    fn revoke_outbox_for_group(
        &self,
        group_id: &GroupId,
        updated_at_ms: u64,
    ) -> StoreResult<usize> {
        let updated_i64 = u64_to_i64(updated_at_ms, "outbox.updated_at_ms")?;
        let conn = self.lock_conn()?;
        // 单条 SQL 批量撤销旧组的全部活跃任务，走 idx_outbox_group 索引，不触碰已送达记录。
        let mut stmt = conn.prepare_cached(
            "UPDATE outbox \
             SET status = ?1, updated_at_ms = ?2, encrypted_error = NULL \
             WHERE origin_group_id = ?3 AND status IN (?4, ?5)",
        )?;
        let affected = stmt.execute(params![
            OutboxStatus::Revoked.as_code(),
            updated_i64,
            group_id.as_bytes().as_slice(),
            OutboxStatus::Pending.as_code(),
            OutboxStatus::StagedOnServer.as_code()
        ])?;
        Ok(affected)
    }

    fn get_replay_entry(
        &self,
        source_membership_id: &MembershipId,
        event_id: &EventId,
    ) -> StoreResult<Option<ReplayEntry>> {
        let encrypted = {
            let conn = self.lock_conn()?;
            let mut stmt = conn.prepare_cached(
                "SELECT encrypted_blob FROM replay_guard \
                 WHERE source_membership_id = ?1 AND event_id = ?2",
            )?;
            stmt.query_row(
                params![
                    source_membership_id.as_bytes().as_slice(),
                    event_id.as_bytes().as_slice()
                ],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()?
        };
        match encrypted {
            Some(blob) => Ok(Some(self.decrypt_replay(
                source_membership_id,
                event_id,
                &blob,
            )?)),
            None => Ok(None),
        }
    }

    fn get_replay_entry_by_event(&self, event_id: &EventId) -> StoreResult<Option<ReplayEntry>> {
        let found = {
            let conn = self.lock_conn()?;
            let mut stmt = conn.prepare_cached(
                "SELECT source_membership_id, encrypted_blob FROM replay_guard \
                 WHERE event_id = ?1 LIMIT 1",
            )?;
            stmt.query_row(params![event_id.as_bytes().as_slice()], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
            })
            .optional()?
        };
        match found {
            Some((src_bytes, blob)) => {
                let src = MembershipId(bytes_to_fixed::<16>(
                    &src_bytes,
                    "replay_guard.source_membership_id",
                )?);
                Ok(Some(self.decrypt_replay(&src, event_id, &blob)?))
            }
            None => Ok(None),
        }
    }

    fn update_replay_receipt(&self, replay: &ReplayEntry) -> StoreResult<bool> {
        let replay_blob = self.encrypt_replay(replay)?;
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare_cached(
            "UPDATE replay_guard SET encrypted_blob = ?1 \
             WHERE source_membership_id = ?2 AND event_id = ?3",
        )?;
        let affected = stmt.execute(params![
            replay_blob,
            replay.source_membership_id.as_bytes().as_slice(),
            replay.event_id.as_bytes().as_slice(),
        ])?;
        Ok(affected > 0)
    }
}

/// 历史记录二进制帧的轻量规范头部（不含正文与图片大字节，体积恒远小于 64 KiB）。
#[derive(Serialize, Deserialize)]
struct HistoryFrameHeader {
    event_id: EventId,
    origin_group_id: GroupId,
    source_device_id: DeviceId,
    source_membership_id: MembershipId,
    source_seq: u64,
    created_at_ms: u64,
    expires_at_ms: u64,
    kind: ContentKind,
    is_local: bool,
    is_startup: bool,
    is_backfill: bool,
    realtime_eligible: bool,
    image_width: Option<u32>,
    image_height: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ephemeral_ttl_secs: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ephemeral_expires_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    content_hash: Option<Digest32>,
}

/// 独立加密存储于 `history.header_blob` 的轻量历史头结构（避免列表查询加载重型图片正文）。
#[derive(Serialize, Deserialize)]
struct HistoryHeaderBlob {
    summary: HistorySummary,
    #[serde(default)]
    search_snippet: Option<String>,
}

/// 历史记录列表扫描时的零图片拷贝轻量解码视图。
struct HistorySummaryView<'a> {
    summary: HistorySummary,
    text: Option<&'a str>,
}

/// 共享密文包二进制帧的轻量规范头部（不含大体积 `ciphertext_body`）。
#[derive(Serialize, Deserialize)]
struct EventBlobFrameHeader {
    event_id: EventId,
    descriptor: DeliveryDescriptor,
}

/// 从 `history` 表读取的未解密轻量头行（不拉取重型 `encrypted_blob`）。
struct RawHistoryRow {
    event_id: EventId,
    created_at_ms: u64,
    content_kind: ContentKind,
    pinned: bool,
    header_blob: Option<Vec<u8>>,
}

/// 预先加密并校验完毕、准备写入 `outbox` 表的行数据。
struct PreparedOutboxRow {
    event_id: EventId,
    target_membership_id: MembershipId,
    origin_group_id: GroupId,
    status_code: i64,
    created_at_ms: i64,
    expires_at_ms: i64,
    updated_at_ms: i64,
    retry_count: i64,
    encrypted_error: Option<Vec<u8>>,
}

/// 从 `outbox` 表读取的原始行。
struct RawOutboxRow {
    event_id: EventId,
    target_membership_id: MembershipId,
    origin_group_id: GroupId,
    status_code: i64,
    created_at_ms: i64,
    expires_at_ms: i64,
    updated_at_ms: i64,
    retry_count: i64,
    encrypted_error: Option<Vec<u8>>,
}

/// 在事务内使用单条 `IN (...)` 查询批量获取同组中已存在的成员密文。
fn query_existing_members_batch(
    tx: &rusqlite::Transaction<'_>,
    group_id: &GroupId,
    op_ids: &[OperationId],
) -> StoreResult<Vec<(OperationId, Vec<u8>)>> {
    if op_ids.is_empty() {
        return Ok(Vec::new());
    }
    let placeholders = std::iter::repeat("?")
        .take(op_ids.len())
        .collect::<Vec<_>>()
        .join(", ");
    let sql = format!(
        "SELECT op_id, encrypted_blob FROM members WHERE group_id = ? AND op_id IN ({placeholders})"
    );
    let mut bind_values: Vec<&dyn ToSql> = Vec::with_capacity(1 + op_ids.len());
    let group_slice: &[u8] = group_id.as_bytes().as_slice();
    bind_values.push(&group_slice);
    let op_slices: Vec<&[u8]> = op_ids.iter().map(|id| id.as_bytes().as_slice()).collect();
    for slice in &op_slices {
        bind_values.push(slice);
    }

    let mut stmt = tx.prepare(&sql)?;
    let mut rows = stmt.query(params_from_iter(bind_values))?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let op_bytes: Vec<u8> = row.get(0)?;
        let op_id = OperationId(bytes_to_fixed::<16>(&op_bytes, "members.op_id")?);
        let blob: Vec<u8> = row.get(1)?;
        out.push((op_id, blob));
    }
    Ok(out)
}

/// 构造 `meta` 表固定单行的 AAD。
fn meta_aad() -> &'static [u8] {
    b"meta:1"
}

/// 构造 `members` 表绑定 `(group_id, op_id)` 的 AAD。
fn member_aad(group_id: &GroupId, op_id: &OperationId) -> [u8; 40] {
    let mut aad = [0u8; 40];
    aad[..8].copy_from_slice(b"members:");
    aad[8..24].copy_from_slice(group_id.as_bytes());
    aad[24..40].copy_from_slice(op_id.as_bytes());
    aad
}

/// 构造 `history` 表正文列绑定 `event_id` 的 AAD。
fn history_aad(event_id: &EventId) -> [u8; 24] {
    let mut aad = [0u8; 24];
    aad[..8].copy_from_slice(b"history:");
    aad[8..24].copy_from_slice(event_id.as_bytes());
    aad
}

/// 构造 `history.header_blob` 轻量头列绑定 `event_id` 的独立 AAD（与正文列严格域隔离）。
fn history_header_aad(event_id: &EventId) -> [u8; 28] {
    let mut aad = [0u8; 28];
    aad[..12].copy_from_slice(b"history_hdr:");
    aad[12..28].copy_from_slice(event_id.as_bytes());
    aad
}

/// 构造 `event_blobs` 表绑定 `event_id` 的 AAD。
fn event_blob_aad(event_id: &EventId) -> [u8; 28] {
    let mut aad = [0u8; 28];
    aad[..12].copy_from_slice(b"event_blobs:");
    aad[12..28].copy_from_slice(event_id.as_bytes());
    aad
}

/// 构造 `event_blobs.file_digests_blob` 列绑定 `event_id` 的独立 AAD。
fn event_blob_digests_aad(event_id: &EventId) -> [u8; 32] {
    let mut aad = [0u8; 32];
    aad[..16].copy_from_slice(b"event_blob_fdig:");
    aad[16..32].copy_from_slice(event_id.as_bytes());
    aad
}

/// 构造 `outbox` 表绑定 `(event_id, target_membership_id)` 的 AAD。
fn outbox_aad(event_id: &EventId, target_membership_id: &MembershipId) -> [u8; 39] {
    let mut aad = [0u8; 39];
    aad[..7].copy_from_slice(b"outbox:");
    aad[7..23].copy_from_slice(event_id.as_bytes());
    aad[23..39].copy_from_slice(target_membership_id.as_bytes());
    aad
}

/// 构造 `replay_guard` 表绑定 `(source_membership_id, event_id)` 的 AAD。
fn replay_aad(source_membership_id: &MembershipId, event_id: &EventId) -> [u8; 45] {
    let mut aad = [0u8; 45];
    aad[..13].copy_from_slice(b"replay_guard:");
    aad[13..29].copy_from_slice(source_membership_id.as_bytes());
    aad[29..45].copy_from_slice(event_id.as_bytes());
    aad
}

/// 检查指定表是否已存在目标列（用于幂等结构迁移）。
fn table_has_column(conn: &Connection, table: &str, col: &str) -> StoreResult<bool> {
    let pragma = format!("PRAGMA table_info({table})");
    let mut stmt = conn.prepare(&pragma)?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let col_name: String = row.get(1)?;
        if col_name == col {
            return Ok(true);
        }
    }
    Ok(false)
}

/// 幂等执行旧版数据库增量列与复合索引迁移，确保无缝兼容既有磁盘库。
fn ensure_schema_migrations(conn: &Connection) -> StoreResult<()> {
    if !table_has_column(conn, "history", "pinned")? {
        conn.execute(
            "ALTER TABLE history ADD COLUMN pinned INTEGER NOT NULL DEFAULT 0",
            [],
        )?;
    }
    if !table_has_column(conn, "history", "header_blob")? {
        conn.execute("ALTER TABLE history ADD COLUMN header_blob BLOB", [])?;
    }
    if !table_has_column(conn, "history", "ephemeral_expires_at_ms")? {
        conn.execute(
            "ALTER TABLE history ADD COLUMN ephemeral_expires_at_ms INTEGER",
            [],
        )?;
    }
    if !table_has_column(conn, "history", "content_hash")? {
        conn.execute("ALTER TABLE history ADD COLUMN content_hash BLOB", [])?;
    }
    if !table_has_column(conn, "event_blobs", "file_digests_blob")? {
        conn.execute(
            "ALTER TABLE event_blobs ADD COLUMN file_digests_blob BLOB",
            [],
        )?;
    }
    if !table_has_column(conn, "replay_guard", "expires_at_ms")? {
        conn.execute(
            "ALTER TABLE replay_guard ADD COLUMN expires_at_ms INTEGER NOT NULL DEFAULT 0",
            [],
        )?;
    }
    conn.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_history_pinned_order \
             ON history (pinned, created_at_ms DESC, event_id DESC); \
         CREATE INDEX IF NOT EXISTS idx_history_pinned_kind_order \
             ON history (pinned DESC, content_kind, created_at_ms DESC, event_id DESC); \
         CREATE INDEX IF NOT EXISTS idx_history_content_hash_order \
             ON history (content_hash, created_at_ms DESC, event_id DESC) \
             WHERE content_hash IS NOT NULL; \
         CREATE INDEX IF NOT EXISTS idx_history_ephemeral_expires \
             ON history (ephemeral_expires_at_ms) \
             WHERE ephemeral_expires_at_ms IS NOT NULL; \
         CREATE INDEX IF NOT EXISTS idx_outbox_status_updated \
             ON outbox (status, updated_at_ms, created_at_ms); \
         CREATE INDEX IF NOT EXISTS idx_replay_expires \
             ON replay_guard (expires_at_ms);",
    )?;
    Ok(())
}

/// 将 `HistoryEntry` 编码为紧凑本地二进制帧（支持大图片、超长文本与文件清单，无 64 KiB 限制）。
fn encode_history_frame(
    entry: &HistoryEntry,
    normalized_note: Option<&str>,
) -> StoreResult<Vec<u8>> {
    let header = HistoryFrameHeader {
        event_id: entry.event_id,
        origin_group_id: entry.origin_group_id,
        source_device_id: entry.source_device_id,
        source_membership_id: entry.source_membership_id,
        source_seq: entry.source_seq,
        created_at_ms: entry.created_at_ms,
        expires_at_ms: entry.expires_at_ms,
        kind: entry.kind,
        is_local: entry.is_local,
        is_startup: entry.is_startup,
        is_backfill: entry.is_backfill,
        realtime_eligible: entry.payload.realtime_eligible,
        image_width: entry.payload.image_width,
        image_height: entry.payload.image_height,
        ephemeral_ttl_secs: entry.payload.ephemeral_ttl_secs,
        note: normalized_note.map(str::to_string),
        ephemeral_expires_at_ms: entry.ephemeral_expires_at_ms,
        content_hash: entry.content_hash,
    };
    let header_bytes = to_canonical_cbor(&header)?;
    let header_len = u32::try_from(header_bytes.len())
        .map_err(|_| StoreError::BudgetExceeded("历史记录头体积溢出".to_string()))?;

    let text_bytes = entry.payload.text.as_deref().map(str::as_bytes);
    let img_bytes = entry.payload.image_png.as_deref();
    let manifest_bytes = match entry.payload.file_manifest.as_ref() {
        Some(manifest) => {
            let mut buf = Vec::new();
            ciborium::into_writer(manifest, &mut buf)
                .map_err(|e| StoreError::Corrupted(format!("序列化历史文件清单失败: {e}")))?;
            Some(buf)
        }
        None => None,
    };

    let version = if manifest_bytes.is_some() {
        HISTORY_FRAME_V2
    } else {
        HISTORY_FRAME_V1
    };

    let total_len = 1
        + 4
        + header_bytes.len()
        + 1
        + text_bytes.map_or(0, |b| 4 + b.len())
        + 1
        + img_bytes.map_or(0, |b| 4 + b.len())
        + if version == HISTORY_FRAME_V2 {
            1 + manifest_bytes.as_ref().map_or(0, |b| 4 + b.len())
        } else {
            0
        };

    let mut out = Vec::with_capacity(total_len);
    out.push(version);
    out.extend_from_slice(&header_len.to_be_bytes());
    out.extend_from_slice(&header_bytes);

    match text_bytes {
        Some(bytes) => {
            let len = u32::try_from(bytes.len())
                .map_err(|_| StoreError::BudgetExceeded("历史文本长度溢出".to_string()))?;
            out.push(1);
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(bytes);
        }
        None => out.push(0),
    }

    match img_bytes {
        Some(bytes) => {
            let len = u32::try_from(bytes.len())
                .map_err(|_| StoreError::BudgetExceeded("历史图片长度溢出".to_string()))?;
            out.push(1);
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(bytes);
        }
        None => out.push(0),
    }

    if version == HISTORY_FRAME_V2 {
        match manifest_bytes {
            Some(bytes) => {
                let len = u32::try_from(bytes.len())
                    .map_err(|_| StoreError::BudgetExceeded("历史文件清单长度溢出".to_string()))?;
                out.push(1);
                out.extend_from_slice(&len.to_be_bytes());
                out.extend_from_slice(&bytes);
            }
            None => out.push(0),
        }
    }

    Ok(out)
}

/// 历史记录二进制帧的零拷贝切片解析结果。
struct HistoryFrameParts<'a> {
    header: HistoryFrameHeader,
    text: Option<&'a str>,
    image: Option<&'a [u8]>,
    manifest: Option<FileTransferManifest>,
}

/// 解析历史二进制帧的通用内部切片视图（零图片拷贝）。
fn parse_history_frame_parts(bytes: &[u8]) -> StoreResult<HistoryFrameParts<'_>> {
    let mut offset = 0usize;
    let version = read_u8(bytes, &mut offset, "history.frame.version")?;
    if version != HISTORY_FRAME_V1 && version != HISTORY_FRAME_V2 {
        return Err(StoreError::Corrupted(format!(
            "不支持的历史记录帧版本: {version}"
        )));
    }

    let header_len = read_u32(bytes, &mut offset, "history.frame.header_len")? as usize;
    let header_slice = read_slice(bytes, &mut offset, header_len, "history.frame.header")?;
    let header: HistoryFrameHeader = from_canonical_cbor(header_slice)?;

    let text = match read_u8(bytes, &mut offset, "history.frame.has_text")? {
        0 => None,
        1 => {
            let len = read_u32(bytes, &mut offset, "history.frame.text_len")? as usize;
            let raw = read_slice(bytes, &mut offset, len, "history.frame.text")?;
            let s = std::str::from_utf8(raw)
                .map_err(|_| StoreError::Corrupted("历史记录正文不是合法 UTF-8".to_string()))?;
            Some(s)
        }
        flag => {
            return Err(StoreError::Corrupted(format!(
                "历史记录文本标记非法: {flag}"
            )));
        }
    };

    let image = match read_u8(bytes, &mut offset, "history.frame.has_image")? {
        0 => None,
        1 => {
            let len = read_u32(bytes, &mut offset, "history.frame.image_len")? as usize;
            let raw = read_slice(bytes, &mut offset, len, "history.frame.image")?;
            Some(raw)
        }
        flag => {
            return Err(StoreError::Corrupted(format!(
                "历史记录图片标记非法: {flag}"
            )));
        }
    };

    let manifest = if version == HISTORY_FRAME_V2 {
        match read_u8(bytes, &mut offset, "history.frame.has_manifest")? {
            0 => None,
            1 => {
                let len = read_u32(bytes, &mut offset, "history.frame.manifest_len")? as usize;
                let raw = read_slice(bytes, &mut offset, len, "history.frame.manifest")?;
                let parsed: FileTransferManifest = ciborium::from_reader(raw)
                    .map_err(|e| StoreError::Corrupted(format!("反序列化历史文件清单失败: {e}")))?;
                Some(parsed)
            }
            flag => {
                return Err(StoreError::Corrupted(format!(
                    "历史记录文件清单标记非法: {flag}"
                )));
            }
        }
    } else {
        None
    };

    if offset != bytes.len() {
        return Err(StoreError::Corrupted(
            "历史记录帧存在未消费尾部字节".to_string(),
        ));
    }

    Ok(HistoryFrameParts {
        header,
        text,
        image,
        manifest,
    })
}

/// 完整解码历史二进制帧为 `HistoryEntry`。
fn decode_history_frame(bytes: &[u8]) -> StoreResult<HistoryEntry> {
    let HistoryFrameParts {
        header,
        text,
        image,
        manifest,
    } = parse_history_frame_parts(bytes)?;
    Ok(HistoryEntry {
        event_id: header.event_id,
        origin_group_id: header.origin_group_id,
        source_device_id: header.source_device_id,
        source_membership_id: header.source_membership_id,
        source_seq: header.source_seq,
        created_at_ms: header.created_at_ms,
        expires_at_ms: header.expires_at_ms,
        kind: header.kind,
        payload: ClipboardPayload {
            kind: header.kind,
            text: text.map(str::to_string),
            image_png: image.map(<[u8]>::to_vec),
            image_width: header.image_width,
            image_height: header.image_height,
            file_manifest: manifest,
            realtime_eligible: header.realtime_eligible,
            ephemeral_ttl_secs: header.ephemeral_ttl_secs,
        },
        is_local: header.is_local,
        is_startup: header.is_startup,
        is_backfill: header.is_backfill,
        pinned: false,
        note: header.note,
        ephemeral_expires_at_ms: header.ephemeral_expires_at_ms,
        content_hash: header.content_hash,
    })
}

/// 轻量解码历史二进制帧，仅生成列表摘要与正文切片引用，不分配图片字节缓冲区。
fn decode_history_frame_for_summary(bytes: &[u8]) -> StoreResult<HistorySummaryView<'_>> {
    let HistoryFrameParts {
        header,
        text,
        image: _,
        manifest,
    } = parse_history_frame_parts(bytes)?;
    let (file_count, total_file_bytes, primary_file_name, file_chunk_digests) = manifest
        .as_ref()
        .map(|m| {
            let digests = m
                .files
                .iter()
                .flat_map(|f| f.chunks.iter().map(|c| c.ciphertext_digest))
                .collect();
            (
                m.files.len(),
                m.total_size_bytes,
                m.primary_name().map(str::to_string),
                digests,
            )
        })
        .unwrap_or_else(|| (0, 0, None, Vec::new()));
    let preview_summary = match header.kind {
        ContentKind::Text | ContentKind::Link => {
            text.unwrap_or_default().chars().take(160).collect()
        }
        ContentKind::ImagePng => {
            let w = header.image_width.unwrap_or(0);
            let h = header.image_height.unwrap_or(0);
            format!("图片 ({w}×{h})")
        }
        ContentKind::File => {
            if let Some(ref m) = manifest {
                format_file_manifest_label(m).chars().take(160).collect()
            } else {
                text.unwrap_or("文件传输").chars().take(160).collect()
            }
        }
    };

    Ok(HistorySummaryView {
        summary: HistorySummary {
            event_id: header.event_id,
            created_at_ms: header.created_at_ms,
            kind: header.kind,
            preview_summary,
            source_device_id: header.source_device_id,
            source_membership_id: header.source_membership_id,
            is_local: header.is_local,
            is_startup: header.is_startup,
            is_backfill: header.is_backfill,
            pinned: false,
            note: header.note,
            ephemeral_expires_at_ms: header.ephemeral_expires_at_ms,
            image_width: header.image_width,
            image_height: header.image_height,
            file_count,
            total_file_bytes,
            primary_file_name,
            file_chunk_digests,
        },
        text,
    })
}

/// 将 `EventBlobRecord` 编码为紧凑二进制帧（支持大密文体，无 64 KiB 限制）。
fn encode_event_blob_frame(record: &EventBlobRecord) -> StoreResult<Vec<u8>> {
    let header = EventBlobFrameHeader {
        event_id: record.event_id,
        descriptor: record.descriptor.clone(),
    };
    let header_bytes = to_canonical_cbor(&header)?;
    let header_len = u32::try_from(header_bytes.len())
        .map_err(|_| StoreError::BudgetExceeded("共享载荷包头体积溢出".to_string()))?;
    let body_len = u32::try_from(record.ciphertext_body.len())
        .map_err(|_| StoreError::BudgetExceeded("共享密文体长度溢出".to_string()))?;

    let mut out = Vec::with_capacity(1 + 4 + header_bytes.len() + 4 + record.ciphertext_body.len());
    out.push(EVENT_BLOB_FRAME_V1);
    out.extend_from_slice(&header_len.to_be_bytes());
    out.extend_from_slice(&header_bytes);
    out.extend_from_slice(&body_len.to_be_bytes());
    out.extend_from_slice(&record.ciphertext_body);
    Ok(out)
}

/// 解码共享载荷包二进制帧为 `EventBlobRecord`。
fn decode_event_blob_frame(bytes: &[u8]) -> StoreResult<EventBlobRecord> {
    let mut offset = 0usize;
    let version = read_u8(bytes, &mut offset, "event_blob.frame.version")?;
    if version != EVENT_BLOB_FRAME_V1 {
        return Err(StoreError::Corrupted(format!(
            "不支持的共享载荷包帧版本: {version}"
        )));
    }
    let header_len = read_u32(bytes, &mut offset, "event_blob.frame.header_len")? as usize;
    let header_slice = read_slice(bytes, &mut offset, header_len, "event_blob.frame.header")?;
    let header: EventBlobFrameHeader = from_canonical_cbor(header_slice)?;

    let body_len = read_u32(bytes, &mut offset, "event_blob.frame.body_len")? as usize;
    let body_slice = read_slice(bytes, &mut offset, body_len, "event_blob.frame.body")?;

    if offset != bytes.len() {
        return Err(StoreError::Corrupted(
            "共享载荷包帧存在未消费尾部字节".to_string(),
        ));
    }

    Ok(EventBlobRecord {
        event_id: header.event_id,
        descriptor: header.descriptor,
        ciphertext_body: body_slice.to_vec(),
    })
}

/// 从 `rusqlite::Row` 提取轻量 `history` 头行（不含重型 `encrypted_blob`）。
fn read_raw_history_row(row: &rusqlite::Row<'_>) -> StoreResult<RawHistoryRow> {
    let event_bytes: Vec<u8> = row.get(0)?;
    let event_id = EventId(bytes_to_fixed::<16>(&event_bytes, "history.event_id")?);
    let created_at_i64: i64 = row.get(1)?;
    let created_at_ms = i64_to_u64(created_at_i64, "history.created_at_ms")?;
    let kind_code: i64 = row.get(2)?;
    let content_kind = ContentKind::from_code(kind_code)
        .ok_or_else(|| StoreError::Corrupted(format!("未知历史内容类型码: {kind_code}")))?;
    let pinned_flag: i64 = row.get(3)?;
    let header_blob: Option<Vec<u8>> = row.get(4)?;
    Ok(RawHistoryRow {
        event_id,
        created_at_ms,
        content_kind,
        pinned: pinned_flag != 0,
        header_blob,
    })
}

/// 从 `rusqlite::Row` 提取原始 `outbox` 行。
fn read_raw_outbox_row(row: &rusqlite::Row<'_>) -> StoreResult<RawOutboxRow> {
    let event_bytes: Vec<u8> = row.get(0)?;
    let target_bytes: Vec<u8> = row.get(1)?;
    let group_bytes: Vec<u8> = row.get(2)?;
    Ok(RawOutboxRow {
        event_id: EventId(bytes_to_fixed::<16>(&event_bytes, "outbox.event_id")?),
        target_membership_id: MembershipId(bytes_to_fixed::<16>(
            &target_bytes,
            "outbox.target_membership_id",
        )?),
        origin_group_id: GroupId(bytes_to_fixed::<16>(
            &group_bytes,
            "outbox.origin_group_id",
        )?),
        status_code: row.get(3)?,
        created_at_ms: row.get(4)?,
        expires_at_ms: row.get(5)?,
        updated_at_ms: row.get(6)?,
        retry_count: row.get(7)?,
        encrypted_error: row.get(8)?,
    })
}

/// 将无符号 64 位整数安全转换为 SQLite 有符号 64 位整数。
fn u64_to_i64(value: u64, field: &str) -> StoreResult<i64> {
    i64::try_from(value)
        .map_err(|_| StoreError::Corrupted(format!("字段 {field} 超出 SQLite 整数上限")))
}

/// 将 SQLite 有符号 64 位整数安全还原为非负 `u64`。
fn i64_to_u64(value: i64, field: &str) -> StoreResult<u64> {
    u64::try_from(value)
        .map_err(|_| StoreError::Corrupted(format!("字段 {field} 包含非法负数: {value}")))
}

/// 将变长字节切片严格转换为定长字节数组。
fn bytes_to_fixed<const N: usize>(bytes: &[u8], field: &str) -> StoreResult<[u8; N]> {
    bytes.try_into().map_err(|_| {
        StoreError::Corrupted(format!(
            "字段 {field} 字节长度异常: 期望 {N}，实际 {}",
            bytes.len()
        ))
    })
}

/// 从字节缓冲区安全读取 1 字节并推进偏移。
fn read_u8(buf: &[u8], offset: &mut usize, field: &str) -> StoreResult<u8> {
    let b = *buf
        .get(*offset)
        .ok_or_else(|| StoreError::Corrupted(format!("字段 {field} 截断")))?;
    *offset += 1;
    Ok(b)
}

/// 从字节缓冲区安全读取大端 `u32` 并推进偏移。
fn read_u32(buf: &[u8], offset: &mut usize, field: &str) -> StoreResult<u32> {
    let slice = read_slice(buf, offset, 4, field)?;
    Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// 从字节缓冲区安全读取指定长度切片并推进偏移。
fn read_slice<'a>(
    buf: &'a [u8],
    offset: &mut usize,
    len: usize,
    field: &str,
) -> StoreResult<&'a [u8]> {
    let end = offset
        .checked_add(len)
        .ok_or_else(|| StoreError::Corrupted(format!("字段 {field} 长度溢出")))?;
    let slice = buf
        .get(*offset..end)
        .ok_or_else(|| StoreError::Corrupted(format!("字段 {field} 数据越界")))?;
    *offset = end;
    Ok(slice)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use zclip_crypto::identity::DeviceKeyMaterial;
    use zclip_crypto::CryptoError;
    use zclip_protocol::delivery::{
        seal_clipboard_envelope, ClipboardPayload, ReceiptPhase, SignedReceipt,
    };
    use zclip_protocol::membership::{evaluate_group_records, MembershipRecord};
    use zclip_protocol::types::MAX_EVENT_TTL_MS;

    use crate::traits::ClipboardCheckpoint;

    /// 临时 SQLite 文件清理守卫，确保无论断言成功还是失败都删除主库及 WAL/SHM 附属文件。
    struct TempDbGuard {
        path: PathBuf,
    }

    impl TempDbGuard {
        /// 在系统临时目录中生成唯一命名的临时数据库路径。
        fn new(tag: &str) -> Self {
            let rand_suffix = EventId::random().to_hex();
            let path =
                std::env::temp_dir().join(format!("zclip_sqlite_{tag}_{rand_suffix}.sqlite"));
            Self { path }
        }

        /// 返回临时数据库主文件路径。
        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDbGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
            let mut wal = self.path.as_os_str().to_os_string();
            wal.push("-wal");
            let _ = std::fs::remove_file(wal);
            let mut shm = self.path.as_os_str().to_os_string();
            shm.push("-shm");
            let _ = std::fs::remove_file(shm);
        }
    }

    /// 构造测试用运行期元数据。
    fn sample_meta(group_id: GroupId, mid: MembershipId, display_name: &str) -> DeviceRuntimeMeta {
        DeviceRuntimeMeta {
            current_group_id: group_id,
            self_membership_id: mid,
            display_name: display_name.to_string(),
            paused: false,
            next_source_seq: 1,
            last_local_op_ms: 1_735_000_000_000,
            checkpoint: Some(ClipboardCheckpoint {
                boot_id: "boot-session-01".to_string(),
                change_count: 42,
            }),
        }
    }

    /// 构造测试用历史记录条目。
    fn sample_history_entry(
        event_id: EventId,
        group_id: GroupId,
        device_id: DeviceId,
        mid: MembershipId,
        created_at_ms: u64,
        payload: ClipboardPayload,
    ) -> HistoryEntry {
        HistoryEntry {
            event_id,
            origin_group_id: group_id,
            source_device_id: device_id,
            source_membership_id: mid,
            source_seq: 1,
            created_at_ms,
            expires_at_ms: created_at_ms + MAX_EVENT_TTL_MS,
            kind: payload.kind,
            payload,
            is_local: true,
            is_startup: false,
            is_backfill: false,
            pinned: false,
            note: None,
            ephemeral_expires_at_ms: None,
            content_hash: None,
        }
    }

    /// 构造包含 Alice 和 Bob 两台设备的合法成员组与签名记录。
    fn build_two_member_group() -> (
        DeviceKeyMaterial,
        DeviceKeyMaterial,
        GroupId,
        MembershipId,
        MembershipId,
        Vec<MembershipRecord>,
    ) {
        let alice = DeviceKeyMaterial::generate();
        let bob = DeviceKeyMaterial::generate();
        let genesis = MembershipRecord::create_genesis(&alice, "Mac-Alice", 1_000).unwrap();
        let gid = genesis.group_id();
        let mid_a = match &genesis {
            MembershipRecord::Genesis(g) => g.membership_id,
            _ => unreachable!(),
        };
        let add_bob = MembershipRecord::create_add(
            gid,
            mid_a,
            &alice,
            &bob,
            "Win-Bob",
            vec![genesis.unsigned_digest().unwrap()],
            2_000,
        )
        .unwrap();
        let mid_b = match &add_bob {
            MembershipRecord::Add(a) => a.membership_id,
            _ => unreachable!(),
        };
        (alice, bob, gid, mid_a, mid_b, vec![genesis, add_bob])
    }

    /// 编译期验证 `SqliteStore` 满足 `Send + Sync`。
    fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn sqlite_store_is_send_and_sync() {
        assert_send_sync::<SqliteStore>();
    }

    #[test]
    fn meta_save_load_and_overwrite() {
        let keys = DeviceKeyMaterial::generate();
        let store = SqliteStore::open_in_memory(keys.storage_master_key()).unwrap();
        assert!(store.load_meta().unwrap().is_none());

        let gid = GroupId::random();
        let mid = MembershipId::random();
        let meta1 = sample_meta(gid, mid, "MacBook-Pro");
        store.save_meta(&meta1).unwrap();
        assert_eq!(store.load_meta().unwrap().as_ref(), Some(&meta1));

        let mut meta2 = meta1;
        meta2.display_name = "MacBook-Pro-Renamed".to_string();
        meta2.paused = true;
        meta2.next_source_seq = 99;
        meta2.checkpoint = None;
        store.save_meta(&meta2).unwrap();
        assert_eq!(store.load_meta().unwrap().as_ref(), Some(&meta2));
    }

    #[test]
    fn membership_records_batch_idempotent_and_conflict_rollback() {
        let (alice, bob, gid, mid_a, mid_b, records) = build_two_member_group();
        let charlie = DeviceKeyMaterial::generate();
        let store = SqliteStore::open_in_memory(alice.storage_master_key()).unwrap();

        // 首次批量写入 2 条。
        assert_eq!(store.append_membership_records(&records).unwrap(), 2);
        assert_eq!(store.list_membership_records(&gid).unwrap().len(), 2);

        // 幂等重复写入相同记录应返回 0。
        assert_eq!(store.append_membership_records(&records).unwrap(), 0);
        assert_eq!(store.list_membership_records(&gid).unwrap().len(), 2);

        // 构造 1 条全新记录 + 1 条同 op_id 但被篡改展示名称的冲突记录，验证整体回滚。
        let add_charlie = MembershipRecord::create_add(
            gid,
            mid_a,
            &alice,
            &charlie,
            "Linux-Charlie",
            vec![records[1].unsigned_digest().unwrap()],
            3_000,
        )
        .unwrap();
        let mut tampered_bob = records[1].clone();
        if let MembershipRecord::Add(ref mut a) = tampered_bob {
            a.display_name = "Tampered-Bob".to_string();
        }

        let err = store
            .append_membership_records(&[add_charlie.clone(), tampered_bob])
            .unwrap_err();
        assert!(matches!(err, StoreError::Corrupted(_)));

        // 整批回滚后，add_charlie 也不应被写入。
        let stored = store.list_membership_records(&gid).unwrap();
        assert_eq!(stored.len(), 2);
        assert!(stored.iter().all(|r| r.op_id() != add_charlie.op_id()));

        // 同批内部包含同 op_id 冲突时同样必须报错且不写入任何记录。
        let mut tampered_charlie = add_charlie.clone();
        if let MembershipRecord::Add(ref mut a) = tampered_charlie {
            a.display_name = "Conflict-Charlie".to_string();
        }
        let batch_err = store
            .append_membership_records(&[add_charlie.clone(), tampered_charlie])
            .unwrap_err();
        assert!(matches!(batch_err, StoreError::Corrupted(_)));
        assert_eq!(store.list_membership_records(&gid).unwrap().len(), 2);

        // 正常单独追加合法记录应成功，并能完整求值。
        let remove_bob = MembershipRecord::create_remove(
            gid,
            mid_b,
            mid_a,
            &alice,
            vec![records[1].unsigned_digest().unwrap()],
            4_000,
        )
        .unwrap();
        assert_eq!(
            store
                .append_membership_records(&[add_charlie, remove_bob])
                .unwrap(),
            2
        );
        let all = store.list_membership_records(&gid).unwrap();
        assert_eq!(all.len(), 4);
        let state = evaluate_group_records(&all).unwrap();
        assert!(!state.is_active(&mid_b));
        assert!(state.is_active(&mid_a));
        let _ = bob;
    }

    #[test]
    fn outbound_and_inbound_atomic_write_and_restart_recovery() {
        let guard = TempDbGuard::new("restart");
        let (alice, bob, gid, mid_a, mid_b, records) = build_two_member_group();
        let state = evaluate_group_records(&records).unwrap();
        let bob_info = state.active_members.get(&mid_b).unwrap();

        let out_event_id = EventId::random();
        let out_payload = ClipboardPayload::text("出站原子提交与重启恢复验证", true);
        let envelope = seal_clipboard_envelope(
            out_event_id,
            gid,
            mid_a,
            &alice,
            1,
            &[bob_info],
            &out_payload,
            10_000,
            60_000,
        )
        .unwrap();
        let meta = sample_meta(gid, mid_a, "Mac-Alice");
        let out_entry = sample_history_entry(
            out_event_id,
            gid,
            DeviceId(alice.device_id()),
            mid_a,
            10_000,
            out_payload,
        );
        let blob = EventBlobRecord {
            event_id: out_event_id,
            descriptor: envelope.descriptor.clone(),
            ciphertext_body: envelope.ciphertext_body.clone(),
        };
        let task = OutboxTask {
            event_id: out_event_id,
            target_membership_id: mid_b,
            origin_group_id: gid,
            status: OutboxStatus::Pending,
            created_at_ms: 10_000,
            expires_at_ms: 70_000,
            updated_at_ms: 10_000,
            retry_count: 0,
            last_error: Some("initial_dial_timeout".to_string()),
        };

        let in_event_id = EventId::random();
        let in_payload = ClipboardPayload::link("https://example.com/zclip", true);
        let in_entry = sample_history_entry(
            in_event_id,
            gid,
            DeviceId(bob.device_id()),
            mid_b,
            12_000,
            in_payload,
        );
        let receipt = SignedReceipt::sign_for_descriptor(
            &envelope.descriptor,
            mid_b,
            &bob,
            ReceiptPhase::Saved,
            12_500,
        )
        .unwrap();
        let replay = ReplayEntry {
            source_membership_id: mid_b,
            event_id: in_event_id,
            ciphertext_digest: envelope.descriptor.ciphertext_digest,
            received_at_ms: 12_500,
            receipt,
        };

        // 首次打开写入并关闭，并核实文件库关键 PRAGMA 已生效。
        {
            let store = SqliteStore::open(guard.path(), alice.storage_master_key()).unwrap();
            {
                let conn = store.lock_conn().unwrap();
                let fk: i64 = conn
                    .pragma_query_value(None, "foreign_keys", |r| r.get(0))
                    .unwrap();
                let timeout: i64 = conn
                    .pragma_query_value(None, "busy_timeout", |r| r.get(0))
                    .unwrap();
                let journal_mode: String = conn
                    .pragma_query_value(None, "journal_mode", |r| r.get(0))
                    .unwrap();
                assert_eq!(fk, 1);
                assert_eq!(timeout, 5000);
                assert_eq!(journal_mode.to_lowercase(), "wal");
            }
            store.append_membership_records(&records).unwrap();
            store
                .save_outbound_event_atomic(
                    &meta,
                    &out_entry,
                    Some(&blob),
                    std::slice::from_ref(&task),
                )
                .unwrap();
            store.save_inbound_event_atomic(&in_entry, &replay).unwrap();
        }

        // 使用同一密钥重新打开，验证全部 6 张表的数据完整恢复。
        {
            let reopened = SqliteStore::open(guard.path(), alice.storage_master_key()).unwrap();
            assert_eq!(reopened.load_meta().unwrap().as_ref(), Some(&meta));
            assert_eq!(reopened.list_membership_records(&gid).unwrap().len(), 2);
            assert_eq!(
                reopened.get_history_entry(&out_event_id).unwrap().as_ref(),
                Some(&out_entry)
            );
            assert_eq!(
                reopened.get_history_entry(&in_event_id).unwrap().as_ref(),
                Some(&in_entry)
            );
            assert_eq!(
                reopened.get_event_blob(&out_event_id).unwrap().as_ref(),
                Some(&blob)
            );
            assert_eq!(
                reopened.list_outbox_for_event(&out_event_id).unwrap(),
                vec![task]
            );
            assert_eq!(
                reopened
                    .get_replay_entry(&mid_b, &in_event_id)
                    .unwrap()
                    .as_ref(),
                Some(&replay)
            );
        }

        // 使用错误主密钥打开后，读取密文必须拒绝。
        let wrong_key = DeviceKeyMaterial::generate();
        let wrong_store = SqliteStore::open(guard.path(), wrong_key.storage_master_key()).unwrap();
        assert!(matches!(
            wrong_store.load_meta(),
            Err(StoreError::Crypto(CryptoError::DecryptionFailed))
        ));
    }

    #[test]
    fn query_history_filters_cursor_pagination_tie_break_and_empty() {
        let keys = DeviceKeyMaterial::generate();
        let store = SqliteStore::open_in_memory(keys.storage_master_key()).unwrap();
        let gid = GroupId::random();
        let mid = MembershipId::random();
        let did = DeviceId(keys.device_id());
        let meta = sample_meta(gid, mid, "Mac");

        // 空库边界。
        let empty = store.query_history(&HistoryQuery::default()).unwrap();
        assert!(empty.items.is_empty());
        assert!(empty.next_cursor.is_none());

        // 写入 75 条记录（超过单批 64 行，覆盖跨批扫描），并在同一毫秒放置 4 条测试 event_id 打破平局。
        let mut expected_ids_desc = Vec::new();
        for i in 0..71u64 {
            let eid = EventId::random();
            let payload = if i % 5 == 0 {
                ClipboardPayload::link(format!("https://docs.example.com/Item-{i}"), true)
            } else if i % 7 == 0 {
                ClipboardPayload::image_png(vec![0x89, 0x50, 0x4E, 0x47], 640, 480, false)
            } else if i % 3 == 0 {
                ClipboardPayload::text(format!("中文密钥检索 AlphaBeta #{i}"), true)
            } else {
                ClipboardPayload::text(format!("ordinary clipboard entry {i}"), true)
            };
            let entry = sample_history_entry(eid, gid, did, mid, 10_000 + i, payload);
            store
                .save_outbound_event_atomic(&meta, &entry, None, &[])
                .unwrap();
            expected_ids_desc.push((10_000 + i, eid));
        }

        // 同毫秒（20_000）4 条记录，使用确定字节构造便于断言顺序。
        let same_ts = 20_000u64;
        for b in [0x10u8, 0x40, 0x20, 0x30] {
            let eid = EventId([b; 16]);
            let entry = sample_history_entry(
                eid,
                gid,
                did,
                mid,
                same_ts,
                ClipboardPayload::text(format!("SameMs AlphaBeta {b:02x}"), true),
            );
            store
                .save_outbound_event_atomic(&meta, &entry, None, &[])
                .unwrap();
            expected_ids_desc.push((same_ts, eid));
        }

        expected_ids_desc.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));

        // 1. 全量按游标分页（每页 2 条先验证同毫秒 4 条跨页无漏无重，再整体按每页 13 条翻完）。
        let p1 = store
            .query_history(&HistoryQuery {
                limit: 2,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(p1.items.len(), 2);
        assert_eq!(p1.items[0].event_id, EventId([0x40; 16]));
        assert_eq!(p1.items[1].event_id, EventId([0x30; 16]));
        assert!(p1.next_cursor.is_some());

        let p2 = store
            .query_history(&HistoryQuery {
                cursor: p1.next_cursor,
                limit: 2,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(p2.items.len(), 2);
        assert_eq!(p2.items[0].event_id, EventId([0x20; 16]));
        assert_eq!(p2.items[1].event_id, EventId([0x10; 16]));

        let mut collected = Vec::new();
        let mut cursor = None;
        loop {
            let page = store
                .query_history(&HistoryQuery {
                    cursor,
                    limit: 13,
                    ..Default::default()
                })
                .unwrap();
            collected.extend(page.items.iter().map(|it| (it.created_at_ms, it.event_id)));
            cursor = page.next_cursor;
            if cursor.is_none() {
                break;
            }
        }
        assert_eq!(collected, expected_ids_desc);

        // 2. 按类型筛选（Link / ImagePng）。
        let links = store
            .query_history(&HistoryQuery {
                kind: Some(ContentKind::Link),
                limit: 100,
                ..Default::default()
            })
            .unwrap();
        assert!(!links.items.is_empty());
        assert!(links.items.iter().all(|it| it.kind == ContentKind::Link));

        let images = store
            .query_history(&HistoryQuery {
                kind: Some(ContentKind::ImagePng),
                limit: 100,
                ..Default::default()
            })
            .unwrap();
        assert!(!images.items.is_empty());
        assert!(images
            .items
            .iter()
            .all(|it| it.kind == ContentKind::ImagePng && it.image_width == Some(640)));

        // 3. 中英文大小写无关关键字过滤 + 跨页翻页。
        let mut kw_items = Vec::new();
        let mut kw_cursor = None;
        loop {
            let page = store
                .query_history(&HistoryQuery {
                    kind: Some(ContentKind::Text),
                    keyword: Some("  alphabeta ".to_string()),
                    pinned_only: false,
                    cursor: kw_cursor,
                    limit: 5,
                })
                .unwrap();
            kw_items.extend(page.items);
            kw_cursor = page.next_cursor;
            if kw_cursor.is_none() {
                break;
            }
        }
        assert!(kw_items.len() >= 10);
        assert!(kw_items
            .iter()
            .all(|it| it.preview_summary.to_lowercase().contains("alphabeta")));

        let zh_page = store
            .query_history(&HistoryQuery {
                keyword: Some("中文密钥检索".to_string()),
                limit: 50,
                ..Default::default()
            })
            .unwrap();
        assert!(!zh_page.items.is_empty());

        // 4. 空白关键字等同于不限条件；图片摘要关键字可命中；无匹配关键字返回空页。
        let blank_kw = store
            .query_history(&HistoryQuery {
                keyword: Some("   \t ".to_string()),
                limit: 100,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(blank_kw.items.len(), expected_ids_desc.len());

        let img_kw = store
            .query_history(&HistoryQuery {
                keyword: Some("640×480".to_string()),
                limit: 50,
                ..Default::default()
            })
            .unwrap();
        assert!(!img_kw.items.is_empty());
        assert!(img_kw
            .items
            .iter()
            .all(|it| it.kind == ContentKind::ImagePng));

        let no_match = store
            .query_history(&HistoryQuery {
                keyword: Some("definitely-nonexistent-token-xyz".to_string()),
                limit: 20,
                ..Default::default()
            })
            .unwrap();
        assert!(no_match.items.is_empty());
        assert!(no_match.next_cursor.is_none());

        // 5. 校验游标分页查询命中复合索引，避免全表扫描排序。
        {
            let conn = store.lock_conn().unwrap();
            let mut stmt = conn
                .prepare(
                    "EXPLAIN QUERY PLAN \
                     SELECT event_id, created_at_ms, content_kind, encrypted_blob \
                     FROM history \
                     WHERE content_kind = ?1 AND (created_at_ms, event_id) < (?2, ?3) \
                     ORDER BY created_at_ms DESC, event_id DESC \
                     LIMIT ?4",
                )
                .unwrap();
            let details: Vec<String> = stmt
                .query_map(
                    params![
                        ContentKind::Text.as_code(),
                        20_000i64,
                        [0x40u8; 16].as_slice(),
                        64i64
                    ],
                    |r| r.get::<_, String>(3),
                )
                .unwrap()
                .map(|r| r.unwrap())
                .collect();
            assert!(
                details.iter().any(|d| d.contains("idx_history_kind_order")),
                "预期命中 idx_history_kind_order 索引，实际计划: {details:?}"
            );
        }
    }

    #[test]
    fn large_png_and_large_text_roundtrip() {
        let (alice, _bob, gid, mid_a, mid_b, records) = build_two_member_group();
        let state = evaluate_group_records(&records).unwrap();
        let bob_info = state.active_members.get(&mid_b).unwrap();
        let store = SqliteStore::open_in_memory(alice.storage_master_key()).unwrap();
        let meta = sample_meta(gid, mid_a, "Mac-Alice");

        // 构造 192 KiB（> 128 KiB 且远超 64 KiB 规范 CBOR 上限）的 PNG 字节载荷。
        let mut png_bytes = Vec::with_capacity(192 * 1024);
        png_bytes.extend_from_slice(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);
        for i in 8..(192 * 1024) {
            png_bytes.push((i % 251) as u8);
        }
        let img_event_id = EventId::random();
        let img_payload = ClipboardPayload::image_png(png_bytes.clone(), 2560, 1440, false);
        let envelope = seal_clipboard_envelope(
            img_event_id,
            gid,
            mid_a,
            &alice,
            1,
            &[bob_info],
            &img_payload,
            50_000,
            60_000,
        )
        .unwrap();
        let img_entry = sample_history_entry(
            img_event_id,
            gid,
            DeviceId(alice.device_id()),
            mid_a,
            50_000,
            img_payload,
        );
        let img_blob = EventBlobRecord {
            event_id: img_event_id,
            descriptor: envelope.descriptor,
            ciphertext_body: envelope.ciphertext_body.clone(),
        };

        store
            .save_outbound_event_atomic(&meta, &img_entry, Some(&img_blob), &[])
            .unwrap();

        // 列表查询只返回轻量摘要（含宽高）。
        let page = store
            .query_history(&HistoryQuery {
                kind: Some(ContentKind::ImagePng),
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].event_id, img_event_id);
        assert_eq!(page.items[0].image_width, Some(2560));
        assert_eq!(page.items[0].image_height, Some(1440));
        assert_eq!(page.items[0].preview_summary, "图片 (2560×1440)");

        // 按需读取完整记录与共享大密文包均必须 100% 字节一致。
        let restored = store.get_history_entry(&img_event_id).unwrap().unwrap();
        assert_eq!(
            restored.payload.image_png.as_deref(),
            Some(png_bytes.as_slice())
        );
        let restored_blob = store.get_event_blob(&img_event_id).unwrap().unwrap();
        assert_eq!(restored_blob.ciphertext_body, envelope.ciphertext_body);

        // 顺带验证超 64 KiB 长文本也能无损存储与检索。
        let long_text = format!("LONG_TEXT_HEADER_{}", "A".repeat(80 * 1024));
        let text_event_id = EventId::random();
        let text_entry = sample_history_entry(
            text_event_id,
            gid,
            DeviceId(alice.device_id()),
            mid_a,
            51_000,
            ClipboardPayload::text(long_text.clone(), true),
        );
        store
            .save_outbound_event_atomic(&meta, &text_entry, None, &[])
            .unwrap();
        let restored_text = store.get_history_entry(&text_event_id).unwrap().unwrap();
        assert_eq!(
            restored_text.payload.text.as_deref(),
            Some(long_text.as_str())
        );
    }

    #[test]
    fn delete_and_clear_history_preserve_members_replay_and_outbox() {
        let (alice, bob, gid, mid_a, mid_b, records) = build_two_member_group();
        let state = evaluate_group_records(&records).unwrap();
        let bob_info = state.active_members.get(&mid_b).unwrap();
        let store = SqliteStore::open_in_memory(alice.storage_master_key()).unwrap();
        store.append_membership_records(&records).unwrap();

        let meta = sample_meta(gid, mid_a, "Mac-Alice");
        let eid1 = EventId::random();
        let eid2 = EventId::random();
        let payload1 = ClipboardPayload::text("第一条历史", true);
        let env = seal_clipboard_envelope(
            eid1,
            gid,
            mid_a,
            &alice,
            1,
            &[bob_info],
            &payload1,
            10_000,
            60_000,
        )
        .unwrap();
        let entry1 = sample_history_entry(
            eid1,
            gid,
            DeviceId(alice.device_id()),
            mid_a,
            10_000,
            payload1,
        );
        let task = OutboxTask {
            event_id: eid1,
            target_membership_id: mid_b,
            origin_group_id: gid,
            status: OutboxStatus::Pending,
            created_at_ms: 10_000,
            expires_at_ms: 70_000,
            updated_at_ms: 10_000,
            retry_count: 0,
            last_error: None,
        };
        store
            .save_outbound_event_atomic(&meta, &entry1, None, std::slice::from_ref(&task))
            .unwrap();

        let entry2 = sample_history_entry(
            eid2,
            gid,
            DeviceId(bob.device_id()),
            mid_b,
            11_000,
            ClipboardPayload::text("第二条入站历史", true),
        );
        let receipt = SignedReceipt::sign_for_descriptor(
            &env.descriptor,
            mid_b,
            &bob,
            ReceiptPhase::Saved,
            11_500,
        )
        .unwrap();
        let replay = ReplayEntry {
            source_membership_id: mid_b,
            event_id: eid2,
            ciphertext_digest: env.descriptor.ciphertext_digest,
            received_at_ms: 11_500,
            receipt,
        };
        store.save_inbound_event_atomic(&entry2, &replay).unwrap();

        // 删除单条历史。
        assert!(store.delete_history(&eid1).unwrap());
        assert!(!store.delete_history(&eid1).unwrap());
        assert!(store.get_history_entry(&eid1).unwrap().is_none());
        assert!(store.get_history_entry(&eid2).unwrap().is_some());

        // 清空全部历史后，members、replay_guard、outbox 与 meta 必须完好无损。
        assert_eq!(store.clear_history().unwrap(), 1);
        assert_eq!(store.clear_history().unwrap(), 0);
        assert!(store
            .query_history(&HistoryQuery::default())
            .unwrap()
            .items
            .is_empty());

        assert_eq!(store.list_membership_records(&gid).unwrap().len(), 2);
        assert_eq!(
            store.get_replay_entry(&mid_b, &eid2).unwrap().as_ref(),
            Some(&replay)
        );
        assert_eq!(store.list_outbox_for_event(&eid1).unwrap(), vec![task]);
        assert_eq!(store.load_meta().unwrap().as_ref(), Some(&meta));
    }

    #[test]
    fn outbox_status_update_and_batch_revoke_by_target_and_group() {
        let keys = DeviceKeyMaterial::generate();
        let store = SqliteStore::open_in_memory(keys.storage_master_key()).unwrap();
        let gid1 = GroupId::random();
        let gid2 = GroupId::random();
        let mid_self = MembershipId::random();
        let target_a = MembershipId::random();
        let target_b = MembershipId::random();
        let did = DeviceId(keys.device_id());
        let meta = sample_meta(gid1, mid_self, "Mac");

        let eid1 = EventId::random();
        let eid2 = EventId::random();
        let eid3 = EventId::random();
        let eid4 = EventId::random();

        let make_task = |event_id: EventId,
                         target: MembershipId,
                         group: GroupId,
                         status: OutboxStatus,
                         created_at_ms: u64,
                         expires_at_ms: u64| OutboxTask {
            event_id,
            target_membership_id: target,
            origin_group_id: group,
            status,
            created_at_ms,
            expires_at_ms,
            updated_at_ms: created_at_ms,
            retry_count: 0,
            last_error: None,
        };

        let entry1 = sample_history_entry(
            eid1,
            gid1,
            did,
            mid_self,
            1_000,
            ClipboardPayload::text("ev1", true),
        );
        store
            .save_outbound_event_atomic(
                &meta,
                &entry1,
                None,
                &[
                    make_task(eid1, target_a, gid1, OutboxStatus::Pending, 1_000, 9_000),
                    make_task(eid1, target_b, gid1, OutboxStatus::Pending, 1_000, 9_000),
                ],
            )
            .unwrap();

        let entry2 = sample_history_entry(
            eid2,
            gid1,
            did,
            mid_self,
            2_000,
            ClipboardPayload::text("ev2", true),
        );
        store
            .save_outbound_event_atomic(
                &meta,
                &entry2,
                None,
                &[
                    make_task(
                        eid2,
                        target_a,
                        gid1,
                        OutboxStatus::StagedOnServer,
                        2_000,
                        9_000,
                    ),
                    make_task(
                        eid2,
                        target_b,
                        gid1,
                        OutboxStatus::StagedOnServer,
                        2_000,
                        9_000,
                    ),
                ],
            )
            .unwrap();

        let entry3 = sample_history_entry(
            eid3,
            gid1,
            did,
            mid_self,
            3_000,
            ClipboardPayload::text("ev3", true),
        );
        store
            .save_outbound_event_atomic(
                &meta,
                &entry3,
                None,
                &[
                    make_task(eid3, target_a, gid1, OutboxStatus::Delivered, 3_000, 9_000),
                    make_task(eid3, target_b, gid1, OutboxStatus::Delivered, 3_000, 9_000),
                ],
            )
            .unwrap();

        // 另一组 gid2 的活跃任务，确保撤销 gid1 不会误伤 gid2。
        let entry4 = sample_history_entry(
            eid4,
            gid2,
            did,
            mid_self,
            4_000,
            ClipboardPayload::text("ev4", true),
        );
        store
            .save_outbound_event_atomic(
                &meta,
                &entry4,
                None,
                &[make_task(
                    eid4,
                    target_b,
                    gid2,
                    OutboxStatus::Pending,
                    4_000,
                    9_000,
                )],
            )
            .unwrap();

        // 测试 update_outbox_status：转为 Pending 时 retry_count + 1 并保存加密错误。
        assert!(store
            .update_outbox_status(
                &eid1,
                &target_a,
                OutboxStatus::Pending,
                1_500,
                Some("peer_unreachable".to_string()),
            )
            .unwrap());
        let tasks_e1 = store.list_outbox_for_event(&eid1).unwrap();
        let t_e1_a = tasks_e1
            .iter()
            .find(|t| t.target_membership_id == target_a)
            .unwrap();
        assert_eq!(t_e1_a.retry_count, 1);
        assert_eq!(t_e1_a.last_error.as_deref(), Some("peer_unreachable"));

        // 查询活跃未过期任务：过期时间 9_000 >= 5_000 共有 5 条活跃任务；若 now_ms=10_000 则为 0 条。
        assert_eq!(store.list_pending_outbox(5_000, 100).unwrap().len(), 5);
        assert!(store.list_pending_outbox(10_000, 100).unwrap().is_empty());

        // 1. 按 target_a 批量撤销：仅 eid1(Pending) 与 eid2(StagedOnServer) 转为 Revoked；eid3(Delivered) 保持不变。
        assert_eq!(store.revoke_outbox_for_target(&target_a, 6_000).unwrap(), 2);
        let t_e1_a_after = store
            .list_outbox_for_event(&eid1)
            .unwrap()
            .into_iter()
            .find(|t| t.target_membership_id == target_a)
            .unwrap();
        assert_eq!(t_e1_a_after.status, OutboxStatus::Revoked);
        assert_eq!(t_e1_a_after.updated_at_ms, 6_000);
        let t_e2_a_after = store
            .list_outbox_for_event(&eid2)
            .unwrap()
            .into_iter()
            .find(|t| t.target_membership_id == target_a)
            .unwrap();
        assert_eq!(t_e2_a_after.status, OutboxStatus::Revoked);
        let t_e3_a_after = store
            .list_outbox_for_event(&eid3)
            .unwrap()
            .into_iter()
            .find(|t| t.target_membership_id == target_a)
            .unwrap();
        assert_eq!(t_e3_a_after.status, OutboxStatus::Delivered);

        // 2. 按 gid1 批量撤销：仅 target_b 在 gid1 的 2 条活跃任务转为 Revoked；Delivered 与 gid2 不受影响。
        assert_eq!(store.revoke_outbox_for_group(&gid1, 7_000).unwrap(), 2);
        let t_e3_b_after = store
            .list_outbox_for_event(&eid3)
            .unwrap()
            .into_iter()
            .find(|t| t.target_membership_id == target_b)
            .unwrap();
        assert_eq!(t_e3_b_after.status, OutboxStatus::Delivered);

        let remaining_active = store.list_pending_outbox(5_000, 100).unwrap();
        assert_eq!(remaining_active.len(), 1);
        assert_eq!(remaining_active[0].event_id, eid4);
        assert_eq!(remaining_active[0].origin_group_id, gid2);
    }

    #[test]
    fn aad_cross_row_ciphertext_swap_is_rejected() {
        let (alice, bob, gid, mid_a, mid_b, records) = build_two_member_group();
        let state = evaluate_group_records(&records).unwrap();
        let bob_info = state.active_members.get(&mid_b).unwrap();
        let store = SqliteStore::open_in_memory(alice.storage_master_key()).unwrap();
        let meta = sample_meta(gid, mid_a, "Mac-Alice");

        store.append_membership_records(&records).unwrap();

        let eid1 = EventId::random();
        let eid2 = EventId::random();
        let p1 = ClipboardPayload::text("Row-1 Secret", true);
        let p2 = ClipboardPayload::text("Row-2 Secret", true);
        let env1 = seal_clipboard_envelope(
            eid1,
            gid,
            mid_a,
            &alice,
            1,
            &[bob_info],
            &p1,
            10_000,
            60_000,
        )
        .unwrap();
        let env2 = seal_clipboard_envelope(
            eid2,
            gid,
            mid_a,
            &alice,
            2,
            &[bob_info],
            &p2,
            11_000,
            60_000,
        )
        .unwrap();

        let e1 = sample_history_entry(eid1, gid, DeviceId(alice.device_id()), mid_a, 10_000, p1);
        let e2 = sample_history_entry(eid2, gid, DeviceId(alice.device_id()), mid_a, 11_000, p2);
        let b1 = EventBlobRecord {
            event_id: eid1,
            descriptor: env1.descriptor.clone(),
            ciphertext_body: env1.ciphertext_body,
        };
        let b2 = EventBlobRecord {
            event_id: eid2,
            descriptor: env2.descriptor.clone(),
            ciphertext_body: env2.ciphertext_body,
        };
        let t1 = OutboxTask {
            event_id: eid1,
            target_membership_id: mid_b,
            origin_group_id: gid,
            status: OutboxStatus::Pending,
            created_at_ms: 10_000,
            expires_at_ms: 70_000,
            updated_at_ms: 10_000,
            retry_count: 1,
            last_error: Some("err_one".to_string()),
        };
        let t2 = OutboxTask {
            event_id: eid2,
            target_membership_id: mid_b,
            origin_group_id: gid,
            status: OutboxStatus::Pending,
            created_at_ms: 11_000,
            expires_at_ms: 71_000,
            updated_at_ms: 11_000,
            retry_count: 1,
            last_error: Some("err_two".to_string()),
        };

        store
            .save_outbound_event_atomic(&meta, &e1, Some(&b1), &[t1])
            .unwrap();
        store
            .save_outbound_event_atomic(&meta, &e2, Some(&b2), &[t2])
            .unwrap();

        let r1 = ReplayEntry {
            source_membership_id: mid_b,
            event_id: eid1,
            ciphertext_digest: env1.descriptor.ciphertext_digest,
            received_at_ms: 10_500,
            receipt: SignedReceipt::sign_for_descriptor(
                &env1.descriptor,
                mid_b,
                &bob,
                ReceiptPhase::Saved,
                10_500,
            )
            .unwrap(),
        };
        let r2 = ReplayEntry {
            source_membership_id: mid_b,
            event_id: eid2,
            ciphertext_digest: env2.descriptor.ciphertext_digest,
            received_at_ms: 11_500,
            receipt: SignedReceipt::sign_for_descriptor(
                &env2.descriptor,
                mid_b,
                &bob,
                ReceiptPhase::Saved,
                11_500,
            )
            .unwrap(),
        };
        store.save_inbound_event_atomic(&e1, &r1).unwrap();
        store.save_inbound_event_atomic(&e2, &r2).unwrap();

        // 直接通过底层 SQL 把各表第 1 行密文复制到第 2 行，模拟跨行替换攻击。
        {
            let conn = store.lock_conn().unwrap();
            conn.execute(
                "UPDATE history SET encrypted_blob = \
                 (SELECT encrypted_blob FROM history WHERE event_id = ?1) \
                 WHERE event_id = ?2",
                params![eid1.as_bytes().as_slice(), eid2.as_bytes().as_slice()],
            )
            .unwrap();

            conn.execute(
                "UPDATE members SET encrypted_blob = \
                 (SELECT encrypted_blob FROM members WHERE group_id = ?1 AND op_id = ?2) \
                 WHERE group_id = ?1 AND op_id = ?3",
                params![
                    gid.as_bytes().as_slice(),
                    records[0].op_id().as_bytes().as_slice(),
                    records[1].op_id().as_bytes().as_slice()
                ],
            )
            .unwrap();

            conn.execute(
                "UPDATE event_blobs SET encrypted_blob = \
                 (SELECT encrypted_blob FROM event_blobs WHERE event_id = ?1) \
                 WHERE event_id = ?2",
                params![eid1.as_bytes().as_slice(), eid2.as_bytes().as_slice()],
            )
            .unwrap();

            conn.execute(
                "UPDATE outbox SET encrypted_error = \
                 (SELECT encrypted_error FROM outbox WHERE event_id = ?1 AND target_membership_id = ?2) \
                 WHERE event_id = ?3 AND target_membership_id = ?2",
                params![
                    eid1.as_bytes().as_slice(),
                    mid_b.as_bytes().as_slice(),
                    eid2.as_bytes().as_slice()
                ],
            )
            .unwrap();

            conn.execute(
                "UPDATE replay_guard SET encrypted_blob = \
                 (SELECT encrypted_blob FROM replay_guard WHERE source_membership_id = ?1 AND event_id = ?2) \
                 WHERE source_membership_id = ?1 AND event_id = ?3",
                params![
                    mid_b.as_bytes().as_slice(),
                    eid1.as_bytes().as_slice(),
                    eid2.as_bytes().as_slice()
                ],
            )
            .unwrap();
        }

        // 所有被跨行替换的记录都必须因 AAD 不匹配而解密失败拒绝。
        assert!(matches!(
            store.get_history_entry(&eid2),
            Err(StoreError::Crypto(CryptoError::DecryptionFailed))
        ));
        assert!(matches!(
            store.list_membership_records(&gid),
            Err(StoreError::Crypto(CryptoError::DecryptionFailed))
        ));
        assert!(matches!(
            store.get_event_blob(&eid2),
            Err(StoreError::Crypto(CryptoError::DecryptionFailed))
        ));
        assert!(matches!(
            store.list_outbox_for_event(&eid2),
            Err(StoreError::Crypto(CryptoError::DecryptionFailed))
        ));
        assert!(matches!(
            store.get_replay_entry(&mid_b, &eid2),
            Err(StoreError::Crypto(CryptoError::DecryptionFailed))
        ));
    }

    #[test]
    fn disk_sqlite_file_contains_zero_plaintext_bytes() {
        let guard = TempDbGuard::new("zero_plaintext");
        let (alice, bob, gid, mid_a, mid_b, records) = build_two_member_group();
        let state = evaluate_group_records(&records).unwrap();
        let bob_info = state.active_members.get(&mid_b).unwrap();

        let secret_text = "ZCLIP_SENSITIVE_CLIPBOARD_TOKEN_9F2A81";
        let secret_zh = "绝密中文剪贴板口令_零明文落盘校验";
        let secret_url = "https://intranet.secret-vault.local/token/abcd1234";
        let secret_device_name = "SUPER_SECRET_MACBOOK_NAME_XYZ";
        let secret_error = "SENSITIVE_OUTBOX_REASON_42";

        {
            let store = SqliteStore::open(guard.path(), alice.storage_master_key()).unwrap();
            let meta = sample_meta(gid, mid_a, secret_device_name);
            store.append_membership_records(&records).unwrap();

            let eid1 = EventId::random();
            let p1 = ClipboardPayload::text(format!("{secret_text} | {secret_zh}"), true);
            let env1 = seal_clipboard_envelope(
                eid1,
                gid,
                mid_a,
                &alice,
                1,
                &[bob_info],
                &p1,
                10_000,
                60_000,
            )
            .unwrap();
            let e1 =
                sample_history_entry(eid1, gid, DeviceId(alice.device_id()), mid_a, 10_000, p1);
            let b1 = EventBlobRecord {
                event_id: eid1,
                descriptor: env1.descriptor.clone(),
                ciphertext_body: env1.ciphertext_body,
            };
            let t1 = OutboxTask {
                event_id: eid1,
                target_membership_id: mid_b,
                origin_group_id: gid,
                status: OutboxStatus::Pending,
                created_at_ms: 10_000,
                expires_at_ms: 70_000,
                updated_at_ms: 10_000,
                retry_count: 1,
                last_error: Some(secret_error.to_string()),
            };
            store
                .save_outbound_event_atomic(&meta, &e1, Some(&b1), &[t1])
                .unwrap();

            let eid2 = EventId::random();
            let e2 = sample_history_entry(
                eid2,
                gid,
                DeviceId(bob.device_id()),
                mid_b,
                11_000,
                ClipboardPayload::link(secret_url, true),
            );
            let replay = ReplayEntry {
                source_membership_id: mid_b,
                event_id: eid2,
                ciphertext_digest: env1.descriptor.ciphertext_digest,
                received_at_ms: 11_500,
                receipt: SignedReceipt::sign_for_descriptor(
                    &env1.descriptor,
                    mid_b,
                    &bob,
                    ReceiptPhase::Saved,
                    11_500,
                )
                .unwrap(),
            };
            store.save_inbound_event_atomic(&e2, &replay).unwrap();
        }

        // 关闭连接后扫描磁盘主文件及可能残留的 WAL 文件，确认绝不包含任何特征明文子串。
        let mut raw_disk_bytes = std::fs::read(guard.path()).unwrap();
        let mut wal_path = guard.path().as_os_str().to_os_string();
        wal_path.push("-wal");
        if let Ok(wal_bytes) = std::fs::read(&wal_path) {
            raw_disk_bytes.extend_from_slice(&wal_bytes);
        }
        assert!(!raw_disk_bytes.is_empty());

        for marker in [
            secret_text,
            secret_zh,
            secret_url,
            secret_device_name,
            secret_error,
            "Mac-Alice",
            "Win-Bob",
        ] {
            let needle = marker.as_bytes();
            assert!(
                !raw_disk_bytes.windows(needle.len()).any(|w| w == needle),
                "磁盘 SQLite 原始字节中检测到未加密明文片段"
            );
        }

        let db_path = guard.path().to_path_buf();
        drop(guard);
        assert!(!db_path.exists());
    }

    #[test]
    fn pinned_protection_prune_and_file_manifest_roundtrip() {
        let alice = DeviceKeyMaterial::generate();
        let gid = GroupId::random();
        let mid = MembershipId::random();
        let dev = DeviceId(alice.device_id());
        let store = SqliteStore::open_in_memory(alice.storage_master_key()).unwrap();
        let meta = sample_meta(gid, mid, "Mac-Pin");

        let e_old_pinned = EventId::random();
        let e_old_unpinned = EventId::random();
        let e_mid_unpinned = EventId::random();
        let e_new_file = EventId::random();

        for (eid, ts, text) in [
            (e_old_pinned, 1_000, "重要收藏"),
            (e_old_unpinned, 2_000, "过期未收藏"),
            (e_mid_unpinned, 50_000, "普通条目"),
        ] {
            let entry =
                sample_history_entry(eid, gid, dev, mid, ts, ClipboardPayload::text(text, true));
            store
                .save_outbound_event_atomic(&meta, &entry, None, &[])
                .unwrap();
        }

        // 添加带文件清单的历史条目。
        let chunk_digest = Digest32([0xAB; 32]);
        let manifest = zclip_protocol::delivery::FileTransferManifest {
            transfer_id: e_new_file,
            file_key: [0x55; 32],
            total_size_bytes: 1024,
            files: vec![zclip_protocol::delivery::FileItemMeta {
                relative_name: "demo.pdf".to_string(),
                mime_type: "application/pdf".to_string(),
                size_bytes: 1024,
                sha256: Digest32([0xCD; 32]),
                chunk_size: zclip_protocol::types::FILE_CHUNK_SIZE as u32,
                chunks: vec![zclip_protocol::delivery::FileChunkRef {
                    index: 0,
                    ciphertext_digest: chunk_digest,
                    ciphertext_len: 1064,
                }],
            }],
        };
        let file_entry = sample_history_entry(
            e_new_file,
            gid,
            dev,
            mid,
            60_000,
            ClipboardPayload::files(manifest.clone(), None, false),
        );
        store
            .save_outbound_event_atomic(&meta, &file_entry, None, &[])
            .unwrap();

        assert!(store.set_history_pinned(&e_old_pinned, true).unwrap());

        // 仅查询收藏项。
        let pinned_page = store
            .query_history(&HistoryQuery {
                pinned_only: true,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(pinned_page.items.len(), 1);
        assert_eq!(pinned_page.items[0].event_id, e_old_pinned);
        assert!(pinned_page.items[0].pinned);

        // 自动清理按时间 + 条数裁剪，收藏项必须毫发无损。
        let pruned = store.prune_history(Some(1), Some(20_000), 65_000).unwrap();
        assert_eq!(pruned.len(), 2);
        assert!(store.get_history_entry(&e_old_pinned).unwrap().is_some());
        assert!(store.get_history_entry(&e_new_file).unwrap().is_some());

        // 校验文件清单和引用分块摘要恢复完整。
        let restored_file = store.get_history_entry(&e_new_file).unwrap().unwrap();
        assert_eq!(restored_file.payload.file_manifest, Some(manifest));
        let refs = store.list_referenced_file_digests().unwrap();
        assert!(refs.contains(&chunk_digest));

        // 保留收藏清空历史：仅清理未收藏项，收藏项保留。
        let cleared = store.clear_history_with_options(true).unwrap();
        assert_eq!(cleared, 1);
        assert!(store.get_history_entry(&e_old_pinned).unwrap().is_some());
        assert!(store.get_history_entry(&e_new_file).unwrap().is_none());
    }

    #[test]
    fn header_body_separation_avoids_reading_large_image_blobs_and_supports_legacy_fallback() {
        let alice = DeviceKeyMaterial::generate();
        let gid = GroupId::random();
        let mid = MembershipId::random();
        let dev = DeviceId(alice.device_id());
        let store = SqliteStore::open_in_memory(alice.storage_master_key()).unwrap();
        let meta = sample_meta(gid, mid, "Mac-BigImg");

        // 写入带大图片的记录，核验 header_blob 远小于 encrypted_blob（仅数百字节）。
        let big_png = vec![0x89u8; 512 * 1024];
        let img_eid = EventId::random();
        let img_entry = sample_history_entry(
            img_eid,
            gid,
            dev,
            mid,
            10_000,
            ClipboardPayload::image_png(big_png.clone(), 3840, 2160, false),
        );
        store
            .save_outbound_event_atomic(&meta, &img_entry, None, &[])
            .unwrap();

        // 即使直接破坏正文列（不改 header_blob），query_history 也完全不碰 encrypted_blob！
        {
            let conn = store.lock_conn().unwrap();
            let (hdr_len, body_len): (i64, i64) = conn
                .query_row(
                    "SELECT length(header_blob), length(encrypted_blob) FROM history WHERE event_id = ?1",
                    params![img_eid.as_bytes().as_slice()],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert!(hdr_len < 1024, "header_blob 应保持轻量，实际 {hdr_len}");
            assert!(body_len > 500 * 1024);

            conn.execute(
                "UPDATE history SET encrypted_blob = X'00' WHERE event_id = ?1",
                params![img_eid.as_bytes().as_slice()],
            )
            .unwrap();
        }
        let page = store.query_history(&HistoryQuery::default()).unwrap();
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].event_id, img_eid);
        assert_eq!(page.items[0].image_width, Some(3840));
        // 读取完整详情时才会接触 encrypted_blob 并报告损坏。
        assert!(store.get_history_entry(&img_eid).is_err());

        // 验证旧表兼容回退：将新行的 header_blob 置 NULL，query_history 仍可回退读取正文生成摘要。
        let legacy_eid = EventId::random();
        let legacy_entry = sample_history_entry(
            legacy_eid,
            gid,
            dev,
            mid,
            20_000,
            ClipboardPayload::text("兼容旧表空 header_blob 文本", true),
        );
        store
            .save_outbound_event_atomic(&meta, &legacy_entry, None, &[])
            .unwrap();
        {
            let conn = store.lock_conn().unwrap();
            conn.execute(
                "UPDATE history SET header_blob = NULL WHERE event_id = ?1",
                params![legacy_eid.as_bytes().as_slice()],
            )
            .unwrap();
        }
        let legacy_page = store
            .query_history(&HistoryQuery {
                keyword: Some("旧表空".to_string()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(legacy_page.items.len(), 1);
        assert_eq!(legacy_page.items[0].event_id, legacy_eid);
    }

    #[test]
    fn outbox_terminal_guard_gc_active_file_digest_protection_and_file_budget_prune() {
        let (alice, bob, gid, mid_a, mid_b, records) = build_two_member_group();
        let state = evaluate_group_records(&records).unwrap();
        let bob_info = state.active_members.get(&mid_b).unwrap();
        let store = SqliteStore::open_in_memory(alice.storage_master_key()).unwrap();
        let meta = sample_meta(gid, mid_a, "Mac-Alice");

        // 1. 终态守卫：Delivered 仅允许单调升级至 WrittenOnTarget，绝不允许复活或被覆盖为 Revoked/Pending。
        let eid1 = EventId::random();
        let chunk_d1 = Digest32([0x11; 32]);
        let manifest1 = zclip_protocol::delivery::FileTransferManifest {
            transfer_id: eid1,
            file_key: [0x22; 32],
            total_size_bytes: 500,
            files: vec![zclip_protocol::delivery::FileItemMeta {
                relative_name: "a.bin".to_string(),
                mime_type: "application/octet-stream".to_string(),
                size_bytes: 500,
                sha256: Digest32([0x33; 32]),
                chunk_size: zclip_protocol::types::FILE_CHUNK_SIZE as u32,
                chunks: vec![zclip_protocol::delivery::FileChunkRef {
                    index: 0,
                    ciphertext_digest: chunk_d1,
                    ciphertext_len: 540,
                }],
            }],
        };
        let p1 = ClipboardPayload::files(manifest1, None, false);
        let env1 = seal_clipboard_envelope(
            eid1,
            gid,
            mid_a,
            &alice,
            1,
            &[bob_info],
            &p1,
            10_000,
            60_000,
        )
        .unwrap();
        let e1 = sample_history_entry(eid1, gid, DeviceId(alice.device_id()), mid_a, 10_000, p1);
        let b1 = EventBlobRecord {
            event_id: eid1,
            descriptor: env1.descriptor.clone(),
            ciphertext_body: env1.ciphertext_body,
        };
        let t1 = OutboxTask {
            event_id: eid1,
            target_membership_id: mid_b,
            origin_group_id: gid,
            status: OutboxStatus::Pending,
            created_at_ms: 10_000,
            expires_at_ms: 70_000,
            updated_at_ms: 10_000,
            retry_count: 0,
            last_error: None,
        };
        store
            .save_outbound_event_atomic(&meta, &e1, Some(&b1), &[t1])
            .unwrap();

        // HistorySummary 必须直接包含 file_chunk_digests。
        let summary_page = store.query_history(&HistoryQuery::default()).unwrap();
        assert_eq!(summary_page.items[0].file_chunk_digests, vec![chunk_d1]);

        // 即使立即删除本地历史，只要 outbox 仍处于活跃状态，chunk_d1 依然受 list_referenced_file_digests 保护！
        assert!(store.delete_history(&eid1).unwrap());
        assert!(store
            .list_referenced_file_digests()
            .unwrap()
            .contains(&chunk_d1));

        // 推进至 Delivered 后，禁止复活为 Pending 或覆盖为 Revoked，但允许升级为 WrittenOnTarget。
        assert!(store
            .update_outbox_status(&eid1, &mid_b, OutboxStatus::Delivered, 12_000, None)
            .unwrap());
        assert!(!store
            .update_outbox_status(&eid1, &mid_b, OutboxStatus::Pending, 13_000, None)
            .unwrap());
        assert!(!store
            .update_outbox_status(&eid1, &mid_b, OutboxStatus::Revoked, 13_000, None)
            .unwrap());
        assert!(store
            .update_outbox_status(&eid1, &mid_b, OutboxStatus::WrittenOnTarget, 14_000, None)
            .unwrap());
        // WrittenOnTarget 后不可再改变状态。
        assert!(!store
            .update_outbox_status(&eid1, &mid_b, OutboxStatus::Delivered, 15_000, None)
            .unwrap());

        // 已终态后，活跃出站不再保护该已删历史的分块摘要。
        assert!(!store
            .list_referenced_file_digests()
            .unwrap()
            .contains(&chunk_d1));

        // 2. 写入一条入站防重放记录，验证 gc_expired_and_completed 清理全部终态 outbox、无引用 event_blob 与过期 replay。
        let in_eid = EventId::random();
        let mut in_entry = sample_history_entry(
            in_eid,
            gid,
            DeviceId(bob.device_id()),
            mid_b,
            10_000,
            ClipboardPayload::text("inbound", true),
        );
        in_entry.expires_at_ms = 50_000;
        let receipt = SignedReceipt::sign_for_descriptor(
            &env1.descriptor,
            mid_b,
            &bob,
            ReceiptPhase::Saved,
            10_500,
        )
        .unwrap();
        let replay = ReplayEntry {
            source_membership_id: mid_b,
            event_id: in_eid,
            ciphertext_digest: env1.descriptor.ciphertext_digest,
            received_at_ms: 10_500,
            receipt,
        };
        store.save_inbound_event_atomic(&in_entry, &replay).unwrap();

        // 在保留期内（now=15_000, retention=10_000 -> cutoff=5_000）不清理。
        assert_eq!(store.gc_expired_and_completed(15_000, 10_000).unwrap(), 0);
        // 超过保留期且超过 replay 过期时间（now=100_000, retention=10_000 -> cutoff=90_000）：
        // 1 条 outbox + 1 条 event_blob + 1 条 replay_guard 全部被清理。
        assert_eq!(store.gc_expired_and_completed(100_000, 10_000).unwrap(), 3);
        assert!(store.get_event_blob(&eid1).unwrap().is_none());
        assert!(store.list_outbox_for_event(&eid1).unwrap().is_empty());
        assert!(store.get_replay_entry(&mid_b, &in_eid).unwrap().is_none());

        // 3. 按字节预算淘汰最老未收藏文件历史，收藏文件不受影响。
        let make_file_entry = |eid: EventId, ts: u64, size: u64| {
            let m = zclip_protocol::delivery::FileTransferManifest {
                transfer_id: eid,
                file_key: [0x44; 32],
                total_size_bytes: size,
                files: vec![zclip_protocol::delivery::FileItemMeta {
                    relative_name: format!("f_{ts}.bin"),
                    mime_type: "application/octet-stream".to_string(),
                    size_bytes: size,
                    sha256: Digest32([0x55; 32]),
                    chunk_size: zclip_protocol::types::FILE_CHUNK_SIZE as u32,
                    chunks: vec![zclip_protocol::delivery::FileChunkRef {
                        index: 0,
                        ciphertext_digest: Digest32([0x66; 32]),
                        ciphertext_len: size as u32 + 40,
                    }],
                }],
            };
            sample_history_entry(
                eid,
                gid,
                DeviceId(alice.device_id()),
                mid_a,
                ts,
                ClipboardPayload::files(m, None, false),
            )
        };
        let f_pinned = EventId::random();
        let f_old = EventId::random();
        let f_new = EventId::random();
        for (eid, ts, sz) in [
            (f_pinned, 1_000, 600),
            (f_old, 2_000, 600),
            (f_new, 3_000, 600),
        ] {
            store
                .save_outbound_event_atomic(&meta, &make_file_entry(eid, ts, sz), None, &[])
                .unwrap();
        }
        store.set_history_pinned(&f_pinned, true).unwrap();
        let evicted = store.prune_unpinned_files_for_budget(800).unwrap();
        assert_eq!(evicted, vec![f_old]);
        assert!(store.get_history_entry(&f_pinned).unwrap().is_some());
        assert!(store.get_history_entry(&f_new).unwrap().is_some());
        assert!(store.get_history_entry(&f_old).unwrap().is_none());
    }

    #[test]
    fn sqlite_encrypted_note_search_and_zero_plaintext_on_disk() {
        let guard = TempDbGuard::new("encrypted_note_zero_plain");
        let (alice, _, gid, mid_a, _, _) = build_two_member_group();
        let meta = sample_meta(gid, mid_a, "Mac-Alice");
        let store = SqliteStore::open(guard.path(), alice.storage_master_key()).unwrap();

        let eid = EventId::random();
        let secret_body = "SUPER_SECRET_CLIPBOARD_BODY_TOKEN_9911";
        let secret_note = "ProdRedisMasterPasswordAlias_8822";
        let entry = sample_history_entry(
            eid,
            gid,
            DeviceId(alice.device_id()),
            mid_a,
            10_000,
            ClipboardPayload::text(secret_body, true),
        );
        store
            .save_outbound_event_atomic(&meta, &entry, None, &[])
            .unwrap();

        // 更新备注（前后空白自动修剪，超 120 字符自动截断）。
        assert!(store
            .set_history_note(&eid, Some(format!("  {secret_note}  ")))
            .unwrap());
        let fetched = store.get_history_entry(&eid).unwrap().unwrap();
        assert_eq!(fetched.note.as_deref(), Some(secret_note));

        // 不区分大小写按备注关键词检索应命中。
        let hit = store
            .query_history(&HistoryQuery {
                kind: None,
                keyword: Some("prodredismaster".to_string()),
                pinned_only: false,
                cursor: None,
                limit: 10,
            })
            .unwrap();
        assert_eq!(hit.items.len(), 1);
        assert_eq!(hit.items[0].event_id, eid);
        assert_eq!(hit.items[0].note.as_deref(), Some(secret_note));

        // 测试超长备注截断为 120 字符与纯空白清空为 None。
        let long_note = "备".repeat(150);
        assert!(store.set_history_note(&eid, Some(long_note)).unwrap());
        assert_eq!(
            store
                .get_history_entry(&eid)
                .unwrap()
                .unwrap()
                .note
                .as_deref()
                .map(|s| s.chars().count()),
            Some(120)
        );
        assert!(store
            .set_history_note(&eid, Some("   \t\n  ".to_string()))
            .unwrap());
        assert_eq!(store.get_history_entry(&eid).unwrap().unwrap().note, None);

        // 重新设置敏感备注并检查磁盘主库及 WAL 文件绝不含任何正文或备注明文。
        assert!(store
            .set_history_note(&eid, Some(secret_note.to_string()))
            .unwrap());
        drop(store);

        let mut all_disk_bytes = std::fs::read(guard.path()).unwrap();
        let mut wal_path = guard.path().as_os_str().to_os_string();
        wal_path.push("-wal");
        if let Ok(wal_bytes) = std::fs::read(wal_path) {
            all_disk_bytes.extend_from_slice(&wal_bytes);
        }
        assert!(
            !all_disk_bytes
                .windows(secret_body.len())
                .any(|w| w == secret_body.as_bytes()),
            "磁盘数据库或 WAL 中绝不能出现剪贴板明文"
        );
        assert!(
            !all_disk_bytes
                .windows(secret_note.len())
                .any(|w| w == secret_note.as_bytes()),
            "磁盘数据库或 WAL 中绝不能出现短备注明文"
        );
    }

    #[test]
    fn sqlite_bump_recent_duplicate_and_purge_expired_ephemeral() {
        let (alice, _, gid, mid_a, _, _) = build_two_member_group();
        let meta = sample_meta(gid, mid_a, "Mac-Alice");
        let store = SqliteStore::open_in_memory(alice.storage_master_key()).unwrap();

        let e_dup = EventId::random();
        let e_other = EventId::random();
        let e_ephemeral_pinned = EventId::random();
        let e_ephemeral_fresh = EventId::random();

        let dup_payload = ClipboardPayload::text("重复折叠置顶文本", true);
        let dup_hash = crate::compute_payload_content_hash(&dup_payload);

        let entry_dup = sample_history_entry(
            e_dup,
            gid,
            DeviceId(alice.device_id()),
            mid_a,
            10_000,
            dup_payload,
        );
        let entry_other = sample_history_entry(
            e_other,
            gid,
            DeviceId(alice.device_id()),
            mid_a,
            20_000,
            ClipboardPayload::text("中间插入的新文本", true),
        );
        let mut entry_eph_pinned = sample_history_entry(
            e_ephemeral_pinned,
            gid,
            DeviceId(alice.device_id()),
            mid_a,
            25_000,
            ClipboardPayload::text("482910", true).with_ephemeral_ttl(Some(30)),
        );
        entry_eph_pinned.ephemeral_expires_at_ms = Some(55_000);
        let mut entry_eph_fresh = sample_history_entry(
            e_ephemeral_fresh,
            gid,
            DeviceId(alice.device_id()),
            mid_a,
            30_000,
            ClipboardPayload::text("992211", true).with_ephemeral_ttl(Some(90)),
        );
        entry_eph_fresh.ephemeral_expires_at_ms = Some(120_000);

        for e in [
            &entry_dup,
            &entry_other,
            &entry_eph_pinned,
            &entry_eph_fresh,
        ] {
            store
                .save_outbound_event_atomic(&meta, e, None, &[])
                .unwrap();
        }
        store.set_history_pinned(&e_dup, true).unwrap();
        store
            .set_history_note(&e_dup, Some("保留的备注".to_string()))
            .unwrap();
        // 故意收藏阅后即焚记录，验证到期后依然被安全销毁。
        store.set_history_pinned(&e_ephemeral_pinned, true).unwrap();

        // 1. 窗口外（dedup_window=5_000, new=40_000 -> cutoff=35_000 > 10_000）不命中。
        assert!(store
            .bump_recent_duplicate(&dup_hash, 40_000, 5_000)
            .unwrap()
            .is_none());

        // 2. 阅后即焚记录不参与重复折叠置顶。
        let eph_hash = entry_eph_pinned.effective_content_hash();
        assert!(store
            .bump_recent_duplicate(&eph_hash, 40_000, 60_000)
            .unwrap()
            .is_none());

        // 3. 窗口内命中常规记录：原地顶到最前且完整保留 pinned 与 note。
        let bumped = store
            .bump_recent_duplicate(&dup_hash, 40_000, 60_000)
            .unwrap()
            .expect("应命中近期重复项");
        assert_eq!(bumped.event_id, e_dup);
        assert_eq!(bumped.created_at_ms, 40_000);
        assert!(bumped.pinned);
        assert_eq!(bumped.note.as_deref(), Some("保留的备注"));

        let page = store.query_history(&HistoryQuery::default()).unwrap();
        assert_eq!(page.items[0].event_id, e_dup);
        assert_eq!(page.items[0].created_at_ms, 40_000);
        assert!(page.items[0].pinned);
        assert_eq!(page.items[0].note.as_deref(), Some("保留的备注"));

        // 4. 到期清理阅后即焚：即便被收藏也必须销毁，未到期与常规记录保持不变。
        let purged = store.purge_expired_ephemeral(60_000).unwrap();
        assert_eq!(purged, vec![e_ephemeral_pinned]);
        assert!(store
            .get_history_entry(&e_ephemeral_pinned)
            .unwrap()
            .is_none());
        assert!(store
            .get_history_entry(&e_ephemeral_fresh)
            .unwrap()
            .is_some());
        assert!(store.get_history_entry(&e_dup).unwrap().is_some());
    }

    #[test]
    fn sqlite_migrates_legacy_history_schema_idempotently() {
        let guard = TempDbGuard::new("legacy_migration");
        let (alice, _, gid, mid_a, _, _) = build_two_member_group();
        let meta = sample_meta(gid, mid_a, "Mac-Alice");

        // 手工创建不含 ephemeral_expires_at_ms 与 content_hash 列的旧版 history 表。
        {
            let conn = Connection::open(guard.path()).unwrap();
            conn.execute_batch(
                "CREATE TABLE meta (id INTEGER PRIMARY KEY CHECK(id = 1), encrypted_blob BLOB NOT NULL);
                 CREATE TABLE members (group_id BLOB NOT NULL, op_id BLOB NOT NULL, encrypted_blob BLOB NOT NULL, PRIMARY KEY (group_id, op_id));
                 CREATE TABLE history (
                     event_id BLOB PRIMARY KEY,
                     created_at_ms INTEGER NOT NULL,
                     content_kind INTEGER NOT NULL,
                     pinned INTEGER NOT NULL DEFAULT 0,
                     header_blob BLOB,
                     encrypted_blob BLOB NOT NULL
                 );",
            )
            .unwrap();
        }

        // 用新版 SqliteStore 打开旧库应自动幂等迁移新列且正常读写。
        let store = SqliteStore::open(guard.path(), alice.storage_master_key()).unwrap();
        let eid = EventId::random();
        let mut entry = sample_history_entry(
            eid,
            gid,
            DeviceId(alice.device_id()),
            mid_a,
            10_000,
            ClipboardPayload::text("迁移后新条目", true),
        );
        entry.ephemeral_expires_at_ms = Some(20_000);
        store
            .save_outbound_event_atomic(&meta, &entry, None, &[])
            .unwrap();
        assert_eq!(store.purge_expired_ephemeral(25_000).unwrap(), vec![eid]);
    }
}
