//! 纯内存 `MemoryStore` 实现。
//!
//! 专用于 `zclip-core` 单元测试与多设备内存模拟，零磁盘 IO、不依赖 SQLite。

use std::collections::{BTreeMap, BTreeSet};
use std::sync::RwLock;

use zclip_protocol::delivery::ContentKind;
use zclip_protocol::membership::MembershipRecord;
use zclip_protocol::types::{Digest32, EventId, GroupId, MembershipId, OperationId};

use crate::traits::{
    normalize_history_note, DeviceRuntimeMeta, EventBlobRecord, HistoryCursor, HistoryEntry,
    HistoryPage, HistoryQuery, HistorySummary, OutboxStatus, OutboxTask, ReplayEntry, Store,
    StoreError, StoreResult,
};

/// 纯内存状态容器。
#[derive(Default)]
struct MemoryState {
    meta: Option<DeviceRuntimeMeta>,
    /// `group_id -> (op_id -> MembershipRecord)`
    members: BTreeMap<GroupId, BTreeMap<OperationId, MembershipRecord>>,
    /// `event_id -> HistoryEntry`
    history: BTreeMap<EventId, HistoryEntry>,
    /// `event_id -> EventBlobRecord`
    blobs: BTreeMap<EventId, EventBlobRecord>,
    /// 活跃出站文件事件引用的加密分块摘要：`event_id -> Vec<Digest32>`
    blob_file_digests: BTreeMap<EventId, Vec<Digest32>>,
    /// `(event_id, target_membership_id) -> OutboxTask`
    outbox: BTreeMap<(EventId, MembershipId), OutboxTask>,
    /// `(source_membership_id, event_id) -> ReplayEntry`
    replay: BTreeMap<(MembershipId, EventId), ReplayEntry>,
    /// `(source_membership_id, event_id) -> 事件绝对过期时间戳`
    replay_expires: BTreeMap<(MembershipId, EventId), u64>,
}

/// 线程安全的纯内存存储替身。
#[derive(Default)]
pub struct MemoryStore {
    inner: RwLock<MemoryState>,
}

impl MemoryStore {
    /// 创建一个空的纯内存存储实例。
    pub fn new() -> Self {
        Self::default()
    }
}

impl Store for MemoryStore {
    fn load_meta(&self) -> StoreResult<Option<DeviceRuntimeMeta>> {
        let guard = self
            .inner
            .read()
            .map_err(|_| StoreError::Corrupted("内存存储读锁中毒".to_string()))?;
        Ok(guard.meta.clone())
    }

    fn save_meta(&self, meta: &DeviceRuntimeMeta) -> StoreResult<()> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| StoreError::Corrupted("内存存储写锁中毒".to_string()))?;
        guard.meta = Some(meta.clone());
        Ok(())
    }

    fn list_membership_records(&self, group_id: &GroupId) -> StoreResult<Vec<MembershipRecord>> {
        let guard = self
            .inner
            .read()
            .map_err(|_| StoreError::Corrupted("内存存储读锁中毒".to_string()))?;
        Ok(guard
            .members
            .get(group_id)
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default())
    }

    fn append_membership_records(&self, records: &[MembershipRecord]) -> StoreResult<usize> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| StoreError::Corrupted("内存存储写锁中毒".to_string()))?;

        // 先整体校验冲突，确保失败时不留半写入状态。
        for rec in records {
            if let Some(existing) = guard
                .members
                .get(&rec.group_id())
                .and_then(|m| m.get(&rec.op_id()))
            {
                if existing != rec {
                    return Err(StoreError::Corrupted(format!(
                        "成员记录 op_id {} 内容冲突",
                        rec.op_id()
                    )));
                }
            }
        }

        let mut inserted = 0usize;
        for rec in records {
            let group_map = guard.members.entry(rec.group_id()).or_default();
            if let std::collections::btree_map::Entry::Vacant(e) = group_map.entry(rec.op_id()) {
                e.insert(rec.clone());
                inserted += 1;
            }
        }
        Ok(inserted)
    }

    fn save_outbound_event_atomic(
        &self,
        meta: &DeviceRuntimeMeta,
        entry: &HistoryEntry,
        blob: Option<&EventBlobRecord>,
        tasks: &[OutboxTask],
    ) -> StoreResult<()> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| StoreError::Corrupted("内存存储写锁中毒".to_string()))?;
        let mut stored_entry = entry.clone();
        stored_entry.note = normalize_history_note(stored_entry.note);
        guard.meta = Some(meta.clone());
        guard.history.insert(stored_entry.event_id, stored_entry);
        if let Some(b) = blob {
            guard.blobs.insert(b.event_id, b.clone());
            if let Some(ref manifest) = entry.payload.file_manifest {
                let digests: Vec<Digest32> = manifest
                    .files
                    .iter()
                    .flat_map(|f| f.chunks.iter().map(|c| c.ciphertext_digest))
                    .collect();
                if !digests.is_empty() {
                    guard.blob_file_digests.insert(b.event_id, digests);
                }
            }
        }
        for task in tasks {
            guard
                .outbox
                .insert((task.event_id, task.target_membership_id), task.clone());
        }
        Ok(())
    }

    fn save_inbound_event_atomic(
        &self,
        entry: &HistoryEntry,
        replay: &ReplayEntry,
    ) -> StoreResult<()> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| StoreError::Corrupted("内存存储写锁中毒".to_string()))?;
        let mut stored_entry = entry.clone();
        stored_entry.note = normalize_history_note(stored_entry.note);
        guard.history.insert(stored_entry.event_id, stored_entry);
        let key = (replay.source_membership_id, replay.event_id);
        guard.replay.insert(key, replay.clone());
        guard.replay_expires.insert(key, entry.expires_at_ms);
        Ok(())
    }

    fn query_history(&self, query: &HistoryQuery) -> StoreResult<HistoryPage> {
        let guard = self
            .inner
            .read()
            .map_err(|_| StoreError::Corrupted("内存存储读锁中毒".to_string()))?;
        let limit = query.limit.clamp(1, 200);
        let keyword_lower = query
            .keyword
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_lowercase);

        // 按 (created_at_ms DESC, event_id DESC) 严格排序。
        let mut entries: Vec<&HistoryEntry> = guard.history.values().collect();
        entries.sort_by(|a, b| {
            b.created_at_ms
                .cmp(&a.created_at_ms)
                .then_with(|| b.event_id.cmp(&a.event_id))
        });

        let mut matched = Vec::with_capacity(limit + 1);
        for entry in entries {
            if let Some(cursor) = query.cursor {
                let before_cursor = entry.created_at_ms < cursor.created_at_ms
                    || (entry.created_at_ms == cursor.created_at_ms
                        && entry.event_id < cursor.event_id);
                if !before_cursor {
                    continue;
                }
            }
            if let Some(kind) = query.kind {
                if entry.kind != kind {
                    continue;
                }
            }
            if query.pinned_only && !entry.pinned {
                continue;
            }
            if let Some(ref kw) = keyword_lower {
                let text_match = entry
                    .payload
                    .text
                    .as_deref()
                    .map(|t| t.to_lowercase().contains(kw))
                    .unwrap_or(false);
                let summary_match = entry
                    .payload
                    .preview_summary(160)
                    .to_lowercase()
                    .contains(kw);
                let note_match = entry
                    .note
                    .as_deref()
                    .map(|n| n.to_lowercase().contains(kw))
                    .unwrap_or(false);
                if !text_match && !summary_match && !note_match {
                    continue;
                }
            }
            matched.push(entry.to_summary());
            if matched.len() > limit {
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
        let guard = self
            .inner
            .read()
            .map_err(|_| StoreError::Corrupted("内存存储读锁中毒".to_string()))?;
        Ok(guard.history.get(event_id).cloned())
    }

    fn delete_history(&self, event_id: &EventId) -> StoreResult<bool> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| StoreError::Corrupted("内存存储写锁中毒".to_string()))?;
        Ok(guard.history.remove(event_id).is_some())
    }

    fn clear_history(&self) -> StoreResult<usize> {
        self.clear_history_with_options(false)
    }

    fn set_history_pinned(&self, event_id: &EventId, pinned: bool) -> StoreResult<bool> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| StoreError::Corrupted("内存存储写锁中毒".to_string()))?;
        if let Some(entry) = guard.history.get_mut(event_id) {
            entry.pinned = pinned;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn set_history_note(&self, event_id: &EventId, note: Option<String>) -> StoreResult<bool> {
        let normalized = normalize_history_note(note);
        let mut guard = self
            .inner
            .write()
            .map_err(|_| StoreError::Corrupted("内存存储写锁中毒".to_string()))?;
        if let Some(entry) = guard.history.get_mut(event_id) {
            entry.note = normalized;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn bump_recent_duplicate(
        &self,
        content_hash: &Digest32,
        new_created_at_ms: u64,
        dedup_window_ms: u64,
    ) -> StoreResult<Option<HistorySummary>> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| StoreError::Corrupted("内存存储写锁中毒".to_string()))?;
        let cutoff = new_created_at_ms.saturating_sub(dedup_window_ms);
        // 在去重时间窗内寻找最近一条非阅后即焚的同内容哈希记录。
        let best_id = guard
            .history
            .values()
            .filter(|entry| {
                entry.ephemeral_expires_at_ms.is_none()
                    && entry.created_at_ms >= cutoff
                    && entry.created_at_ms <= new_created_at_ms
                    && entry.effective_content_hash() == *content_hash
            })
            .max_by(|a, b| {
                a.created_at_ms
                    .cmp(&b.created_at_ms)
                    .then_with(|| a.event_id.cmp(&b.event_id))
            })
            .map(|entry| entry.event_id);

        let Some(target_id) = best_id else {
            return Ok(None);
        };
        if let Some(entry) = guard.history.get_mut(&target_id) {
            entry.created_at_ms = new_created_at_ms;
            Ok(Some(entry.to_summary()))
        } else {
            Ok(None)
        }
    }

    fn purge_expired_ephemeral(&self, now_ms: u64) -> StoreResult<Vec<EventId>> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| StoreError::Corrupted("内存存储写锁中毒".to_string()))?;
        // 阅后即焚到期后无条件销毁（即使被误标收藏也按安全策略彻底删除）。
        let expired: Vec<EventId> = guard
            .history
            .values()
            .filter(|entry| {
                entry
                    .ephemeral_expires_at_ms
                    .is_some_and(|exp| exp <= now_ms)
            })
            .map(|entry| entry.event_id)
            .collect();
        for eid in &expired {
            guard.history.remove(eid);
        }
        Ok(expired)
    }

    fn clear_history_with_options(&self, keep_pinned: bool) -> StoreResult<usize> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| StoreError::Corrupted("内存存储写锁中毒".to_string()))?;
        let before = guard.history.len();
        if keep_pinned {
            guard.history.retain(|_, entry| entry.pinned);
        } else {
            guard.history.clear();
        }
        Ok(before.saturating_sub(guard.history.len()))
    }

    fn prune_history(
        &self,
        max_items: Option<usize>,
        max_age_ms: Option<u64>,
        now_ms: u64,
    ) -> StoreResult<Vec<EventId>> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| StoreError::Corrupted("内存存储写锁中毒".to_string()))?;
        let mut to_remove: BTreeSet<EventId> = BTreeSet::new();

        if let Some(age_ms) = max_age_ms {
            let cutoff = now_ms.saturating_sub(age_ms);
            for (eid, entry) in &guard.history {
                if !entry.pinned && entry.created_at_ms < cutoff {
                    to_remove.insert(*eid);
                }
            }
        }

        if let Some(limit) = max_items {
            let mut unpinned: Vec<(u64, EventId)> = guard
                .history
                .values()
                .filter(|e| !e.pinned && !to_remove.contains(&e.event_id))
                .map(|e| (e.created_at_ms, e.event_id))
                .collect();
            unpinned.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
            if unpinned.len() > limit {
                for (_, eid) in unpinned.into_iter().skip(limit) {
                    to_remove.insert(eid);
                }
            }
        }

        let removed: Vec<EventId> = to_remove.into_iter().collect();
        for eid in &removed {
            guard.history.remove(eid);
        }
        Ok(removed)
    }

    fn prune_unpinned_files_for_budget(&self, max_bytes: u64) -> StoreResult<Vec<EventId>> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| StoreError::Corrupted("内存存储写锁中毒".to_string()))?;
        let mut unpinned_files: Vec<(u64, EventId, u64)> = guard
            .history
            .values()
            .filter(|e| !e.pinned && e.kind == ContentKind::File)
            .map(|e| {
                let bytes = e
                    .payload
                    .file_manifest
                    .as_ref()
                    .map_or(0, |m| m.total_size_bytes);
                (e.created_at_ms, e.event_id, bytes)
            })
            .collect();
        unpinned_files.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));

        let mut used = 0u64;
        let mut evicted = Vec::new();
        for (_, eid, size_bytes) in unpinned_files {
            if used.saturating_add(size_bytes) <= max_bytes {
                used = used.saturating_add(size_bytes);
            } else {
                evicted.push(eid);
            }
        }
        for eid in &evicted {
            guard.history.remove(eid);
        }
        Ok(evicted)
    }

    fn list_referenced_file_digests(&self) -> StoreResult<BTreeSet<Digest32>> {
        let guard = self
            .inner
            .read()
            .map_err(|_| StoreError::Corrupted("内存存储读锁中毒".to_string()))?;
        let mut digests = BTreeSet::new();
        for entry in guard.history.values() {
            if let Some(ref manifest) = entry.payload.file_manifest {
                for f in &manifest.files {
                    for c in &f.chunks {
                        digests.insert(c.ciphertext_digest);
                    }
                }
            }
        }
        // 同时保留所有仍存在活跃出站任务的事件所关联的文件分块，防止刚发送即删历史导致对端拉块失败。
        let active_events: BTreeSet<EventId> = guard
            .outbox
            .values()
            .filter(|t| t.status.is_active())
            .map(|t| t.event_id)
            .collect();
        for eid in active_events {
            if let Some(event_digests) = guard.blob_file_digests.get(&eid) {
                digests.extend(event_digests.iter().copied());
            }
        }
        Ok(digests)
    }

    fn gc_expired_and_completed(&self, now_ms: u64, retention_ms: u64) -> StoreResult<usize> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| StoreError::Corrupted("内存存储写锁中毒".to_string()))?;
        let cutoff = now_ms.saturating_sub(retention_ms);

        // 1. 找出仍存在未过期活跃出站任务的事件集合。
        let events_with_active_unexpired: BTreeSet<EventId> = guard
            .outbox
            .values()
            .filter(|t| t.status.is_active() && t.expires_at_ms >= now_ms)
            .map(|t| t.event_id)
            .collect();

        // 2. 清理已过期或所属事件全部终态且超出保留期的 outbox 任务。
        let outbox_before = guard.outbox.len();
        guard.outbox.retain(|_, t| {
            let expired_past_cutoff = t.expires_at_ms <= cutoff;
            let completed_past_cutoff = !t.status.is_active()
                && t.updated_at_ms <= cutoff
                && !events_with_active_unexpired.contains(&t.event_id);
            !(expired_past_cutoff || completed_past_cutoff)
        });
        let removed_outbox = outbox_before.saturating_sub(guard.outbox.len());

        // 3. 清理已无任何 outbox 引用的 event_blobs 与关联文件块索引。
        let referenced_blob_events: BTreeSet<EventId> =
            guard.outbox.values().map(|t| t.event_id).collect();
        let blobs_before = guard.blobs.len();
        guard
            .blobs
            .retain(|eid, _| referenced_blob_events.contains(eid));
        guard
            .blob_file_digests
            .retain(|eid, _| referenced_blob_events.contains(eid));
        let removed_blobs = blobs_before.saturating_sub(guard.blobs.len());

        // 4. 清理已过期的 replay_guard 记录。
        let replay_before = guard.replay.len();
        let expired_replay_keys: Vec<(MembershipId, EventId)> = guard
            .replay
            .iter()
            .filter_map(|(k, r)| {
                let exp = guard.replay_expires.get(k).copied().unwrap_or_else(|| {
                    r.received_at_ms
                        .saturating_add(zclip_protocol::types::MAX_EVENT_TTL_MS)
                });
                (exp <= cutoff).then_some(*k)
            })
            .collect();
        for k in expired_replay_keys {
            guard.replay.remove(&k);
            guard.replay_expires.remove(&k);
        }
        let removed_replay = replay_before.saturating_sub(guard.replay.len());

        Ok(removed_outbox + removed_blobs + removed_replay)
    }

    fn get_event_blob(&self, event_id: &EventId) -> StoreResult<Option<EventBlobRecord>> {
        let guard = self
            .inner
            .read()
            .map_err(|_| StoreError::Corrupted("内存存储读锁中毒".to_string()))?;
        Ok(guard.blobs.get(event_id).cloned())
    }

    fn list_pending_outbox(&self, now_ms: u64, limit: usize) -> StoreResult<Vec<OutboxTask>> {
        let guard = self
            .inner
            .read()
            .map_err(|_| StoreError::Corrupted("内存存储读锁中毒".to_string()))?;
        let mut tasks: Vec<OutboxTask> = guard
            .outbox
            .values()
            .filter(|t| t.status.is_active() && t.expires_at_ms >= now_ms)
            .cloned()
            .collect();
        tasks.sort_by(|a, b| {
            a.created_at_ms
                .cmp(&b.created_at_ms)
                .then_with(|| a.event_id.cmp(&b.event_id))
        });
        tasks.truncate(limit);
        Ok(tasks)
    }

    fn list_outbox_for_event(&self, event_id: &EventId) -> StoreResult<Vec<OutboxTask>> {
        let guard = self
            .inner
            .read()
            .map_err(|_| StoreError::Corrupted("内存存储读锁中毒".to_string()))?;
        Ok(guard
            .outbox
            .iter()
            .filter(|((eid, _), _)| eid == event_id)
            .map(|(_, t)| t.clone())
            .collect())
    }

    fn update_outbox_status(
        &self,
        event_id: &EventId,
        target_membership_id: &MembershipId,
        status: OutboxStatus,
        updated_at_ms: u64,
        last_error: Option<String>,
    ) -> StoreResult<bool> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| StoreError::Corrupted("内存存储写锁中毒".to_string()))?;
        if let Some(task) = guard.outbox.get_mut(&(*event_id, *target_membership_id)) {
            // 终态守卫：仅允许非终态转移，以及 Delivered -> WrittenOnTarget 单调升级，严禁复活终态任务。
            let allowed = task.status.is_active()
                || (task.status == OutboxStatus::Delivered
                    && status == OutboxStatus::WrittenOnTarget);
            if !allowed {
                return Ok(false);
            }
            if matches!(status, OutboxStatus::Pending) {
                task.retry_count = task.retry_count.saturating_add(1);
            }
            task.status = status;
            task.updated_at_ms = updated_at_ms;
            task.last_error = last_error;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn revoke_outbox_for_target(
        &self,
        target_membership_id: &MembershipId,
        updated_at_ms: u64,
    ) -> StoreResult<usize> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| StoreError::Corrupted("内存存储写锁中毒".to_string()))?;
        let mut count = 0usize;
        for task in guard.outbox.values_mut() {
            if task.target_membership_id == *target_membership_id && task.status.is_active() {
                task.status = OutboxStatus::Revoked;
                task.updated_at_ms = updated_at_ms;
                task.last_error = None;
                count += 1;
            }
        }
        Ok(count)
    }

    fn revoke_outbox_for_group(
        &self,
        group_id: &GroupId,
        updated_at_ms: u64,
    ) -> StoreResult<usize> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| StoreError::Corrupted("内存存储写锁中毒".to_string()))?;
        let mut count = 0usize;
        for task in guard.outbox.values_mut() {
            if task.origin_group_id == *group_id && task.status.is_active() {
                task.status = OutboxStatus::Revoked;
                task.updated_at_ms = updated_at_ms;
                task.last_error = None;
                count += 1;
            }
        }
        Ok(count)
    }

    fn get_replay_entry(
        &self,
        source_membership_id: &MembershipId,
        event_id: &EventId,
    ) -> StoreResult<Option<ReplayEntry>> {
        let guard = self
            .inner
            .read()
            .map_err(|_| StoreError::Corrupted("内存存储读锁中毒".to_string()))?;
        Ok(guard
            .replay
            .get(&(*source_membership_id, *event_id))
            .cloned())
    }

    fn get_replay_entry_by_event(&self, event_id: &EventId) -> StoreResult<Option<ReplayEntry>> {
        let guard = self
            .inner
            .read()
            .map_err(|_| StoreError::Corrupted("内存存储读锁中毒".to_string()))?;
        Ok(guard
            .replay
            .iter()
            .find(|((_, eid), _)| eid == event_id)
            .map(|(_, entry)| entry.clone()))
    }

    fn update_replay_receipt(&self, replay: &ReplayEntry) -> StoreResult<bool> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| StoreError::Corrupted("内存存储写锁中毒".to_string()))?;
        let key = (replay.source_membership_id, replay.event_id);
        if let Some(existing) = guard.replay.get_mut(&key) {
            existing.receipt = replay.receipt.clone();
            Ok(true)
        } else {
            Ok(false)
        }
    }
}
