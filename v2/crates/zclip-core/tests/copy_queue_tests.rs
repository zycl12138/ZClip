//! `SerialCopyQueue` 有界串行复制队列单元测试。

use std::sync::{Arc, Mutex};

use tokio::sync::oneshot;
use zclip_core::{
    CopyFailure, CopyQueueError, CopyRequest, CopyWriterFn, FakeClock, LocalCaptureInput,
    SerialCopyQueue, SyncEngine,
};
use zclip_crypto::identity::DeviceKeyMaterial;
use zclip_protocol::delivery::ClipboardPayload;
use zclip_protocol::types::{EventId, PlatformKind};
use zclip_storage::MemoryStore;

/// 往测试存储写入若干剪贴板历史条目并返回对应的 `EventId` 列表。
fn seed_history_entries(texts: &[&str]) -> (Arc<MemoryStore>, Vec<EventId>) {
    let store = Arc::new(MemoryStore::new());
    let clock = Arc::new(FakeClock::new(1_000_000));
    let engine = SyncEngine::init(
        DeviceKeyMaterial::generate(),
        Arc::clone(&store),
        clock,
        PlatformKind::Macos,
        "CopyQueue-Mac",
    )
    .unwrap();

    let mut ids = Vec::with_capacity(texts.len());
    for (idx, text) in texts.iter().enumerate() {
        let outcome = engine
            .ingest_local_capture(LocalCaptureInput {
                boot_id: "boot-1".to_string(),
                change_count: (idx + 1) as u64,
                payload: Some(ClipboardPayload::text(*text, true)),
                is_startup: false,
                is_hidden_or_unsupported: false,
            })
            .unwrap();
        let zclip_core::CaptureOutcome::Captured { event_id, .. } = outcome else {
            panic!("历史条目初始化应成功");
        };
        ids.push(event_id);
    }
    (store, ids)
}

#[tokio::test]
async fn fifo_serial_execution_and_on_demand_payload_loading() {
    let (store, ids) = seed_history_entries(&["第一条", "第二条", "第三条"]);
    let executed = Arc::new(Mutex::new(Vec::<(u64, u64, String)>::new()));
    let exec_ref = Arc::clone(&executed);

    let writer: CopyWriterFn = Arc::new(move |req: &CopyRequest, payload: &ClipboardPayload| {
        exec_ref.lock().unwrap().push((
            req.request_id,
            req.window_generation,
            payload.text.clone().unwrap_or_default(),
        ));
        Ok(())
    });

    let queue = SerialCopyQueue::with_default_capacity(store, writer);
    let t1 = queue.enqueue(ids[0], 1).unwrap();
    let t2 = queue.enqueue(ids[1], 1).unwrap();
    let t3 = queue.enqueue(ids[2], 2).unwrap();

    let r1 = t1.wait().await.unwrap();
    let r2 = t2.wait().await.unwrap();
    let r3 = t3.wait().await.unwrap();
    assert!(r1.result.is_ok());
    assert!(r2.result.is_ok());
    assert!(r3.result.is_ok());

    {
        let log = executed.lock().unwrap();
        assert_eq!(
            *log,
            vec![
                (1, 1, "第一条".to_string()),
                (2, 1, "第二条".to_string()),
                (3, 2, "第三条".to_string()),
            ]
        );
    }

    queue.shutdown().await;
}

#[tokio::test]
async fn bounded_queue_rejects_when_full_and_shutdown_drains_inflight() {
    let (store, ids) = seed_history_entries(&["阻塞第一条", "排队第二条", "溢出第三条"]);

    // 使用 oneshot 在阻塞写入线程与异步测试协程间精确同步，避免单线程 runtime 死锁。
    let (entered_tx, entered_rx) = oneshot::channel::<()>();
    let (release_tx, release_rx) = oneshot::channel::<()>();
    let entered_tx = Arc::new(Mutex::new(Some(entered_tx)));
    let release_rx = Arc::new(Mutex::new(Some(release_rx)));
    let written = Arc::new(Mutex::new(Vec::<String>::new()));
    let written_w = Arc::clone(&written);

    let writer: CopyWriterFn = Arc::new(move |req: &CopyRequest, payload: &ClipboardPayload| {
        if req.request_id == 1 {
            if let Some(tx) = entered_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            if let Some(rx) = release_rx.lock().unwrap().take() {
                let _ = rx.blocking_recv();
            }
        }
        written_w
            .lock()
            .unwrap()
            .push(payload.text.clone().unwrap_or_default());
        Ok(())
    });

    // 容量设为 2：第 1 个在途执行，第 2 个在队列等待，第 3 个必须被满载拒绝。
    let queue = Arc::new(SerialCopyQueue::new(store, writer, 2));
    let t1 = queue.enqueue(ids[0], 1).unwrap();
    entered_rx.await.unwrap();

    let t2 = queue.enqueue(ids[1], 1).unwrap();
    let overflow = queue.enqueue(ids[2], 1);
    assert!(matches!(
        overflow,
        Err(CopyQueueError::QueueFull { capacity: 2 })
    ));

    // 启动 shutdown：立即拒绝新请求，同时放行第 1 个任务并等待第 1、2 个全部完成。
    let q_shutdown = Arc::clone(&queue);
    let shutdown_task = tokio::spawn(async move {
        q_shutdown.shutdown().await;
    });

    // 等待 shutdown 置位关闭标志后，验证新请求立即被 Closed 拒绝。
    while !queue.is_closed() {
        tokio::task::yield_now().await;
    }
    assert!(matches!(
        queue.enqueue(ids[2], 1),
        Err(CopyQueueError::Closed)
    ));

    // 放行在途的第 1 个任务，确认第 1、2 个全部完成且 shutdown 干净退出。
    let _ = release_tx.send(());
    assert!(t1.wait().await.unwrap().result.is_ok());
    assert!(t2.wait().await.unwrap().result.is_ok());
    shutdown_task.await.unwrap();

    assert_eq!(
        *written.lock().unwrap(),
        vec!["阻塞第一条".to_string(), "排队第二条".to_string()]
    );
}

#[tokio::test]
async fn single_failure_reports_honestly_and_does_not_block_subsequent_requests() {
    let (store, ids) = seed_history_entries(&["会失败的写入", "后续正常条目"]);
    let missing_id = EventId::random();

    let writer: CopyWriterFn = Arc::new(move |_req: &CopyRequest, payload: &ClipboardPayload| {
        if payload.text.as_deref() == Some("会失败的写入") {
            return Err("pasteboard_busy".to_string());
        }
        Ok(())
    });

    let queue = SerialCopyQueue::with_default_capacity(store, writer);
    let t_missing = queue.enqueue(missing_id, 1).unwrap();
    let t_write_err = queue.enqueue(ids[0], 1).unwrap();
    let t_ok = queue.enqueue(ids[1], 1).unwrap();

    let r_missing = t_missing.wait().await.unwrap();
    assert_eq!(
        r_missing.result,
        Err(CopyFailure::EntryNotFound(missing_id))
    );

    let r_write_err = t_write_err.wait().await.unwrap();
    assert_eq!(
        r_write_err.result,
        Err(CopyFailure::WriterFailed("pasteboard_busy".to_string()))
    );

    let r_ok = t_ok.wait().await.unwrap();
    assert!(r_ok.result.is_ok(), "前面两条失败绝不能阻断后续请求成功");

    queue.shutdown().await;
}
