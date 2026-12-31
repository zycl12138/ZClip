//! 后台定期清理任务模块。
//!
//! 按配置周期清理过期认证挑战、过期会话、过期配对引导会话、过期上传令牌、
//! 过期/已终结暂存任务以及无引用的孤儿密文 Blob，通过 `spawn_blocking` 执行存储清理，支持优雅退出无泄漏。

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::state::{current_time_ms, EphemeralCleanupStats, ServerState};
use crate::storage::StorageCleanupStats;

/// 单次全量清理统计报告。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CleanupReport {
    /// 内存态过期对象清理统计。
    pub ephemeral: EphemeralCleanupStats,
    /// SQLite 与磁盘密文 Blob 清理统计。
    pub storage: StorageCleanupStats,
}

impl CleanupReport {
    /// 本轮是否实际回收了任意资源。
    pub fn has_reclaimed(&self) -> bool {
        self.ephemeral.expired_challenges > 0
            || self.ephemeral.expired_sessions > 0
            || self.ephemeral.expired_pairings > 0
            || self.ephemeral.expired_upload_tokens > 0
            || self.storage.removed_staged_tasks > 0
            || self.storage.removed_staged_file_chunks > 0
            || self.storage.removed_orphan_blobs > 0
            || self.storage.removed_expired_enrollment_tokens > 0
            || self.storage.removed_stale_temp_blobs > 0
    }
}

/// 立即执行一次全量过期清理（供后台定时任务及单元测试调用）。
pub fn run_cleanup_once(state: &ServerState, now_ms: u64) -> CleanupReport {
    let ephemeral = state.cleanup_ephemeral(now_ms);
    let storage = match state.storage.cleanup_expired(now_ms) {
        Ok(stats) => stats,
        Err(err) => {
            warn!("执行存储过期清理失败: {err}");
            StorageCleanupStats::default()
        }
    };
    CleanupReport { ephemeral, storage }
}

/// 启动后台定期清理协程，监听 `shutdown_rx` 信号优雅退出。
pub fn spawn_cleanup_task(
    state: Arc<ServerState>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    let interval_secs = state.config.cleanup_interval_secs.max(1);
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // 跳过启动时刻的立即触发，待第一个周期到达后再清理。
        ticker.tick().await;

        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let state_for_blocking = Arc::clone(&state);
                    let now_ms = current_time_ms();
                    let report_res = tokio::task::spawn_blocking(move || {
                        run_cleanup_once(&state_for_blocking, now_ms)
                    })
                    .await;
                    if let Ok(report) = report_res {
                        if report.has_reclaimed() {
                            debug!(
                                challenges = report.ephemeral.expired_challenges,
                                sessions = report.ephemeral.expired_sessions,
                                pairings = report.ephemeral.expired_pairings,
                                upload_tokens = report.ephemeral.expired_upload_tokens,
                                staged_tasks = report.storage.removed_staged_tasks,
                                staged_file_chunks = report.storage.removed_staged_file_chunks,
                                orphan_blobs = report.storage.removed_orphan_blobs,
                                expired_tokens = report.storage.removed_expired_enrollment_tokens,
                                stale_temp_blobs = report.storage.removed_stale_temp_blobs,
                                "后台过期资源清理完成"
                            );
                        }
                    }
                }
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use zclip_crypto::auth::RelayAuthKeys;
    use zclip_crypto::identity::DeviceKeyMaterial;
    use zclip_crypto::Zeroizing;
    use zclip_protocol::types::{DeviceId, Digest32, GroupId, MembershipId};

    use super::*;
    use crate::config::ServerConfig;
    use crate::state::{AuthSession, PendingChallenge};

    #[test]
    fn cleanup_once_reclaims_all_expired_ephemeral_maps() {
        let state = ServerState::new(ServerConfig::for_test("pwd")).unwrap();
        let keys = DeviceKeyMaterial::generate();
        let pub_id = keys.public_identity();
        let dev_id = DeviceId(pub_id.device_id);

        state
            .insert_challenge(
                [1u8; 16],
                PendingChallenge {
                    identity: pub_id,
                    client_nonce: [2u8; 16],
                    server_nonce: [3u8; 32],
                    client_eph_pub: [6u8; 32],
                    server_eph_pub: [7u8; 32],
                    server_identity_pub: [8u8; 32],
                    auth_keys: RelayAuthKeys {
                        auth_proof_key: [9u8; 32],
                        session_mac_key: [10u8; 32],
                    },
                    issued_at_ms: 1_000,
                    expires_at_ms: 2_000,
                },
                1_000,
            )
            .unwrap();
        state.insert_session(
            [4u8; 16],
            AuthSession {
                device_id: dev_id,
                identity: pub_id,
                session_mac_key: Zeroizing::new([10u8; 32]),
                expires_at_ms: 2_000,
            },
            1_000,
        );
        let _ = state
            .create_pairing_session(GroupId::random(), MembershipId::random(), 1_000, 1_000)
            .unwrap();
        let _ = state
            .issue_upload_token(Digest32([5u8; 32]), 64, GroupId::random(), dev_id, 1_000)
            .unwrap();

        let report = run_cleanup_once(&state, 10_000_000);
        assert_eq!(report.ephemeral.expired_challenges, 1);
        assert_eq!(report.ephemeral.expired_sessions, 1);
        assert_eq!(report.ephemeral.expired_pairings, 1);
        assert_eq!(report.ephemeral.expired_upload_tokens, 1);
        assert!(report.has_reclaimed());
    }
}
