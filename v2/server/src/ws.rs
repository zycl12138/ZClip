//! WebSocket 双向实时密文中转通道模块（`GET /v1/ws`）。
//!
//! 职责边界：
//! - 仅接受 `x-zclip-session` 请求头鉴权（彻底禁止 `?session=` 查询参数传令牌，防日志泄露）；
//! - 绑定路由前强制校验 `(group_id, membership_id) -> owner_device_id` 设备归属并限制单连接绑定数；
//! - 出站队列同时受帧数上限（16 帧）与估算总字节上限（64 MiB）保护；
//! - 订阅全局停机广播信号并每 30 秒发送 Ping、75 秒无入站自动清理僵尸半开连接；
//! - 目标不在线时返回 `RelayWsFrame::TargetOffline`，严禁冒充送达或伪造签名回执；
//! - 收到客户端 `RelayWsFrame::Error` 时仅记录脱敏日志并忽略，绝不回发错误帧引发协议互打。

use std::sync::Arc;
use std::time::Duration;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use futures_util::{SinkExt, StreamExt};
use tokio::time::Instant;
use tracing::debug;
use zclip_crypto::sha256;
use zclip_protocol::delivery::{CancelReason, DeliveryDescriptor, SignedCancel, SignedReceipt};
use zclip_protocol::relay::{
    P2pSignalPayload, RelayErrorEnvelope, RelayWsFrame, HEADER_SESSION_TOKEN,
};
use zclip_protocol::types::{MembershipId, MAX_CIPHERTEXT_BYTES, MAX_GROUP_MEMBERS};

use crate::routes::{
    authenticate_session_hex, decode_cbor, encode_cbor, map_membership_owner_error,
    verify_signed_cancel, verify_signed_receipt, ApiError,
};
use crate::state::{
    current_time_ms, AuthSession, BindRouteError, ServerState, WsOutboundPayload, WsOutboundSender,
};

/// 单个 WebSocket 二进制帧硬上限（覆盖 32 MiB 密文体及描述符开销）。
const MAX_WS_FRAME_BYTES: usize = MAX_CIPHERTEXT_BYTES + 128 * 1024;
/// 单条 WebSocket 连接允许绑定的最大 `membership_id` 数量。
const MAX_BOUND_MEMBERSHIPS_PER_CONN: usize = 32;
/// 服务端主动发送 WebSocket Ping 心跳的周期（30 秒）。
const WS_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);
/// 服务端判定半开/僵尸连接的无入站超时时间（75 秒）。
const WS_IDLE_TIMEOUT: Duration = Duration::from_secs(75);

/// `GET /v1/ws` 入口处理：仅接受 `x-zclip-session` 请求头鉴权后升级为 WebSocket 连接。
pub async fn ws_handler(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    if state.is_shutting_down() {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "service_shutting_down",
            true,
            "服务端正在优雅停机，请稍后重连",
        ));
    }

    let now_ms = current_time_ms();
    let token_hex = headers
        .get(HEADER_SESSION_TOKEN)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            ApiError::unauthorized("auth_required", "缺少 x-zclip-session 会话认证请求头")
        })?;

    let session = authenticate_session_hex(&state, token_hex, now_ms)?;

    Ok(ws
        .max_message_size(MAX_WS_FRAME_BYTES)
        .max_frame_size(MAX_WS_FRAME_BYTES)
        .on_upgrade(move |socket| handle_ws_connection(state, session, socket)))
}

/// 驱动单个已认证 WebSocket 连接的全生命周期：心跳保活、僵尸清理、优雅停机与断连路由回收。
async fn handle_ws_connection(state: Arc<ServerState>, session: AuthSession, socket: WebSocket) {
    let conn_id = state.alloc_conn_id();
    let (mut ws_sink, mut ws_stream) = socket.split();
    let (out_tx, mut out_rx) = WsOutboundSender::channel();
    let mut shutdown_rx = state.subscribe_shutdown();

    // 独立写协程负责将业务帧、Ping 心跳与优雅 Close 帧顺序推入 WebSocket。
    let writer_task = tokio::spawn(async move {
        while let Some(item) = out_rx.recv().await {
            match &item.payload {
                WsOutboundPayload::Frame(frame) => {
                    let Ok(encoded) = encode_cbor(frame.as_ref()) else {
                        continue;
                    };
                    if ws_sink.send(Message::Binary(encoded)).await.is_err() {
                        break;
                    }
                }
                WsOutboundPayload::Ping => {
                    if ws_sink.send(Message::Ping(Vec::new())).await.is_err() {
                        break;
                    }
                }
                WsOutboundPayload::Close => {
                    let _ = ws_sink.send(Message::Close(None)).await;
                    break;
                }
            }
        }
        let _ = ws_sink.close().await;
    });

    let mut bound_memberships: Vec<MembershipId> = Vec::new();
    let mut last_inbound_at = Instant::now();
    let mut heartbeat_ticker = tokio::time::interval(WS_HEARTBEAT_INTERVAL);
    heartbeat_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // 跳过连接刚建立时的立即 tick，等待第一个 30 秒周期。
    heartbeat_ticker.tick().await;

    if *shutdown_rx.borrow() {
        let _ = out_tx.try_send_close();
    } else {
        loop {
            tokio::select! {
                msg_opt = ws_stream.next() => {
                    let Some(msg_res) = msg_opt else {
                        break;
                    };
                    let Ok(msg) = msg_res else {
                        break;
                    };
                    last_inbound_at = Instant::now();
                    match msg {
                        Message::Binary(payload) => {
                            let frame: RelayWsFrame = match decode_cbor(&payload, MAX_WS_FRAME_BYTES) {
                                Ok(frame) => frame,
                                Err(err) => {
                                    send_ws_error(&out_tx, err.code, false, err.message);
                                    continue;
                                }
                            };
                            handle_inbound_frame(
                                &state,
                                &session,
                                conn_id,
                                &out_tx,
                                &mut bound_memberships,
                                frame,
                            )
                            .await;
                        }
                        Message::Close(_) => break,
                        Message::Text(_) => {
                            send_ws_error(
                                &out_tx,
                                "unsupported_frame",
                                false,
                                "仅接受二进制 CBOR 协议帧",
                            );
                        }
                        Message::Ping(_) | Message::Pong(_) => {}
                    }
                }
                _ = heartbeat_ticker.tick() => {
                    if last_inbound_at.elapsed() >= WS_IDLE_TIMEOUT {
                        debug!(conn_id, "WebSocket 连接超过 75 秒无入站/Pong，判定僵尸连接并断开");
                        let _ = out_tx.try_send_close();
                        break;
                    }
                    let _ = out_tx.try_send_ping();
                }
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        debug!(conn_id, "收到优雅停机信号，立即发送 WS Close 并退出连接循环");
                        let _ = out_tx.try_send_close();
                        break;
                    }
                }
            }
        }
    }

    // 无论正常关闭、心跳超时还是停机退出，必须回收本连接绑定的全部在线路由，杜绝内存泄漏。
    state.unbind_online_routes(conn_id, &bound_memberships);
    drop(out_tx);
    let _ = writer_task.await;
}

/// 分发处理客户端发来的单条 `RelayWsFrame`。
async fn handle_inbound_frame(
    state: &Arc<ServerState>,
    session: &AuthSession,
    conn_id: u64,
    out_tx: &WsOutboundSender,
    bound_memberships: &mut Vec<MembershipId>,
    frame: RelayWsFrame,
) {
    let now_ms = current_time_ms();
    match frame {
        RelayWsFrame::BindRoute {
            group_id,
            membership_id,
        } => {
            if !bound_memberships.contains(&membership_id)
                && bound_memberships.len() >= MAX_BOUND_MEMBERSHIPS_PER_CONN
            {
                send_ws_error(
                    out_tx,
                    "membership_limit_exceeded",
                    false,
                    format!("单条连接最多绑定 {MAX_BOUND_MEMBERSHIPS_PER_CONN} 个入组身份"),
                );
                return;
            }

            let state_clone = Arc::clone(state);
            let dev_id = session.device_id;
            let sender_clone = out_tx.clone();
            let bind_res = tokio::task::spawn_blocking(move || {
                state_clone.bind_online_route(
                    group_id,
                    membership_id,
                    conn_id,
                    dev_id,
                    sender_clone,
                    now_ms,
                )
            })
            .await;

            match bind_res {
                Ok(Ok(())) => {
                    if !bound_memberships.contains(&membership_id) {
                        bound_memberships.push(membership_id);
                    }
                    let _ = out_tx.try_send_frame(RelayWsFrame::RouteBound { membership_id });
                }
                Ok(Err(BindRouteError::HijackDenied)) => {
                    send_ws_error(
                        out_tx,
                        "membership_hijack_denied",
                        false,
                        "该入组身份已归属其他设备，拒绝路由劫持",
                    );
                }
                Ok(Err(BindRouteError::RouteLimitExceeded)) => {
                    send_ws_error(
                        out_tx,
                        "route_limit_exceeded",
                        true,
                        "服务端当前在线路由数量已达上限，请稍后重试",
                    );
                }
                Ok(Err(BindRouteError::StorageFailure)) | Err(_) => {
                    send_ws_error(out_tx, "internal_error", true, "绑定在线路由失败");
                }
            }
        }
        RelayWsFrame::DeliverEnvelope {
            target_membership_id,
            descriptor,
            ciphertext_body,
        } => {
            handle_deliver_envelope(
                state,
                session,
                out_tx,
                bound_memberships,
                target_membership_id,
                descriptor,
                ciphertext_body,
                now_ms,
            )
            .await;
        }
        RelayWsFrame::Receipt {
            to_membership_id,
            receipt,
        } => {
            handle_ws_receipt(state, session, out_tx, to_membership_id, receipt, now_ms).await;
        }
        RelayWsFrame::MembershipBroadcast {
            group_id,
            targets,
            records,
        } => {
            if targets.len() > MAX_GROUP_MEMBERS {
                send_ws_error(
                    out_tx,
                    "invalid_targets",
                    false,
                    "成员广播目标数超过组规模上限",
                );
                return;
            }
            for target in &targets {
                let _ = state.try_send_online(
                    target,
                    RelayWsFrame::MembershipBroadcast {
                        group_id,
                        targets: vec![*target],
                        records: records.clone(),
                    },
                );
            }
        }
        RelayWsFrame::CancelForward {
            to_membership_id,
            cancel,
        } => {
            handle_ws_cancel(state, session, out_tx, to_membership_id, cancel, now_ms).await;
        }
        RelayWsFrame::P2pSignal {
            target_membership_id,
            from_membership_id,
            signal,
        } => {
            handle_ws_p2p_signal(
                state,
                session,
                out_tx,
                bound_memberships,
                target_membership_id,
                from_membership_id,
                signal,
                now_ms,
            );
        }
        RelayWsFrame::Ping { ts_ms } => {
            let _ = out_tx.try_send_frame(RelayWsFrame::Pong { ts_ms });
        }
        RelayWsFrame::Error(err) => {
            // 仅记录脱敏错误码，绝不向客户端回发 Error 帧避免双向死循环互打。
            debug!(
                conn_id,
                code = %err.code,
                retryable = err.retryable,
                "收到客户端上报的错误帧，已安全忽略"
            );
        }
        RelayWsFrame::RouteBound { .. }
        | RelayWsFrame::TargetOffline { .. }
        | RelayWsFrame::Pong { .. } => {
            send_ws_error(
                out_tx,
                "unexpected_frame",
                false,
                "收到仅允许服务端下发的控制帧",
            );
        }
    }
}

/// 校验并实时转发端到端加密信封；目标离线时严格回复 `TargetOffline`。
#[allow(clippy::too_many_arguments)]
async fn handle_deliver_envelope(
    state: &Arc<ServerState>,
    session: &AuthSession,
    out_tx: &WsOutboundSender,
    bound_memberships: &[MembershipId],
    target_membership_id: MembershipId,
    descriptor: DeliveryDescriptor,
    ciphertext_body: Vec<u8>,
    now_ms: u64,
) {
    if descriptor.source_device_id != session.device_id {
        send_ws_error(
            out_tx,
            "access_denied",
            false,
            "投递来源设备与当前认证会话不一致",
        );
        return;
    }
    if let Err(err) =
        descriptor.verify_source_signature(&session.identity.signing_public_key, now_ms)
    {
        send_ws_error(
            out_tx,
            "invalid_descriptor",
            false,
            format!("实时投递描述符校验失败: {err}"),
        );
        return;
    }
    if !descriptor.targets.contains(&target_membership_id) {
        send_ws_error(
            out_tx,
            "target_scope_violation",
            false,
            "目标成员未在描述符授权列表中",
        );
        return;
    }
    if ciphertext_body.len() as u64 != descriptor.ciphertext_length
        || sha256(&ciphertext_body) != descriptor.ciphertext_digest.0
    {
        send_ws_error(
            out_tx,
            "digest_mismatch",
            false,
            "实时密文体长度或 SHA-256 摘要校验失败",
        );
        return;
    }

    // 若来源入组身份尚未在当前连接绑定，需核验其不归属于其他设备。
    if !bound_memberships.contains(&descriptor.source_membership_id) {
        let state_clone = Arc::clone(state);
        let group_id = descriptor.origin_group_id;
        let src_mid = descriptor.source_membership_id;
        let dev_id = session.device_id;
        let owner_res = tokio::task::spawn_blocking(move || {
            state_clone.claim_or_verify_membership_owner(group_id, src_mid, dev_id, now_ms)
        })
        .await;
        match owner_res {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                let api_err = map_membership_owner_error(err);
                send_ws_error(out_tx, api_err.code, api_err.retryable, api_err.message);
                return;
            }
            Err(_) => {
                send_ws_error(out_tx, "internal_error", true, "校验来源身份归属失败");
                return;
            }
        }
    }

    let event_id = descriptor.event_id;
    let forwarded = state.try_send_online(
        &target_membership_id,
        RelayWsFrame::DeliverEnvelope {
            target_membership_id,
            descriptor,
            ciphertext_body,
        },
    );

    if !forwarded {
        // 目标不在线或出站队列已满时明确回报 TargetOffline，由客户端决定是否转入离线暂存，绝不冒充已送达。
        let _ = out_tx.try_send_frame(RelayWsFrame::TargetOffline {
            event_id,
            target_membership_id,
        });
    }
}

/// 处理 WebSocket 目标回执：在阻塞池验签并清理对应暂存任务，随后尝试转发给来源端。
async fn handle_ws_receipt(
    state: &Arc<ServerState>,
    session: &AuthSession,
    out_tx: &WsOutboundSender,
    to_membership_id: MembershipId,
    receipt: SignedReceipt,
    now_ms: u64,
) {
    if to_membership_id != receipt.source_membership_id {
        send_ws_error(
            out_tx,
            "invalid_receipt",
            false,
            "回执转发目标与来源入组标识不一致",
        );
        return;
    }

    let state_clone = Arc::clone(state);
    let session_clone = session.clone();
    let receipt_clone = receipt.clone();
    let db_res = tokio::task::spawn_blocking(move || {
        verify_signed_receipt(&state_clone, &session_clone, &receipt_clone, now_ms)?;
        let _ = state_clone
            .storage
            .complete_staged_task(receipt_clone.event_id, receipt_clone.target_membership_id);
        Ok::<(), ApiError>(())
    })
    .await;

    match db_res {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            send_ws_error(out_tx, err.code, false, err.message);
            return;
        }
        Err(_) => {
            send_ws_error(out_tx, "internal_error", true, "处理回执失败");
            return;
        }
    }

    let _ = state.try_send_online(
        &to_membership_id,
        RelayWsFrame::Receipt {
            to_membership_id,
            receipt,
        },
    );
}

/// 处理 WebSocket 精确取消帧：在阻塞池验签并终止暂存任务与文件分块，随后尝试转发给对端。
async fn handle_ws_cancel(
    state: &Arc<ServerState>,
    session: &AuthSession,
    out_tx: &WsOutboundSender,
    to_membership_id: MembershipId,
    cancel: SignedCancel,
    now_ms: u64,
) {
    let expected_forward = match cancel.reason {
        CancelReason::SourceCancel => cancel.target_membership_id,
        CancelReason::RecipientReject => cancel.source_membership_id,
    };
    if to_membership_id != expected_forward {
        send_ws_error(
            out_tx,
            "invalid_cancel",
            false,
            "取消转发目标与取消原因语义不一致",
        );
        return;
    }

    let state_clone = Arc::clone(state);
    let session_clone = session.clone();
    let cancel_clone = cancel.clone();
    let db_res = tokio::task::spawn_blocking(move || {
        verify_signed_cancel(&state_clone, &session_clone, &cancel_clone, now_ms)?;
        let _ = state_clone
            .storage
            .cancel_staged_task(cancel_clone.event_id, cancel_clone.target_membership_id);
        Ok::<(), ApiError>(())
    })
    .await;

    match db_res {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            send_ws_error(out_tx, err.code, false, err.message);
            return;
        }
        Err(_) => {
            send_ws_error(out_tx, "internal_error", true, "处理取消指令失败");
            return;
        }
    }

    let _ = state.try_send_online(
        &to_membership_id,
        RelayWsFrame::CancelForward {
            to_membership_id,
            cancel,
        },
    );
}

/// 校验并安全转发 P2P 打洞协商信令：严格核验连接路由绑定、身份一致性、时效与 Ed25519 签名。
#[allow(clippy::too_many_arguments)]
fn handle_ws_p2p_signal(
    state: &ServerState,
    session: &AuthSession,
    out_tx: &WsOutboundSender,
    bound_memberships: &[MembershipId],
    target_membership_id: MembershipId,
    from_membership_id: MembershipId,
    signal: P2pSignalPayload,
    now_ms: u64,
) {
    // 1. 严禁未绑定该 membership_id 的连接冒充发信令。
    if !bound_memberships.contains(&from_membership_id) {
        send_ws_error(
            out_tx,
            "access_denied",
            false,
            "发送方入组标识未绑定到当前 WebSocket 连接",
        );
        return;
    }

    // 2. 校验帧路由字段与签名载荷中的发送方/目标/设备标识完全一致。
    if signal.sender_membership_id != from_membership_id
        || signal.target_membership_id != target_membership_id
        || signal.sender_device_id != session.device_id
    {
        send_ws_error(
            out_tx,
            "access_denied",
            false,
            "P2P 打洞信令身份字段与当前会话或路由不匹配",
        );
        return;
    }

    // 3. 调用协议层验签与时效检查，拦截伪造、篡改或过期打洞信令。
    if let Err(err) = signal.verify(&session.identity.signing_public_key, now_ms) {
        send_ws_error(
            out_tx,
            "invalid_p2p_signal",
            false,
            format!("P2P 打洞信令校验失败: {err}"),
        );
        return;
    }

    // 4. 验签通过后原样转发给在线目标（不在线时静默忽略，不阻断当前连接）。
    let _ = state.try_send_online(
        &target_membership_id,
        RelayWsFrame::P2pSignal {
            target_membership_id,
            from_membership_id,
            signal,
        },
    );
}

/// 通过当前连接向客户端下发脱敏错误帧。
fn send_ws_error(
    out_tx: &WsOutboundSender,
    code: &str,
    retryable: bool,
    message: impl Into<String>,
) {
    let _ = out_tx.try_send_frame(RelayWsFrame::Error(RelayErrorEnvelope {
        code: code.to_string(),
        retryable,
        message: message.into(),
    }));
}
