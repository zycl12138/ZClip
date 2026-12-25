//! 纯内存 `MemoryStore` 实现。
//!
//! 专用于 `zclip-core` 单元测试与多设备内存模拟，零磁盘 IO、不依赖 SQLite。

use std::collections::{BTreeMap, BTreeSet};
use std::sync::RwLock;

use zclip_protocol::membership::MembershipRecord;
use zclip_protocol::types::{Digest32, EventId, GroupId, MembershipId, OperationId};

use crate::traits::{
    DeviceRuntimeMeta, EventBlobRecord, HistoryCursor, HistoryEntry, HistoryPage, HistoryQuery,
    OutboxStatus, OutboxTask, ReplayEntry, Store, StoreError, StoreResult,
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
    /// `(event_id, target_membership_id) -> OutboxTask`
    outbox: BTreeMap<(EventId, MembershipId), OutboxTask>,
    /// `(source_membership_id, event_id) -> ReplayEntry`
    replay: BTreeMap<(MembershipId, EventId), ReplayEntry>,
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
        guard.meta = Some(meta.clone());
        guard.history.insert(entry.event_id, entry.clone());
        if let Some(b) = blob {
            guard.blobs.insert(b.event_id, b.clone());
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
        guard.history.insert(entry.event_id, entry.clone());
        guard.replay.insert(
            (replay.source_membership_id, replay.event_id),
            replay.clone(),
        );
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
                if !text_match && !summary_match {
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
        Ok(digests)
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
                task.last_error = Some("target_revoked".to_string());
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
                task.last_error = Some("group_left".to_string());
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
}
