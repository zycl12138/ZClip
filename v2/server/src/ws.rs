//! WebSocket 双向实时密文中转通道模块（`GET /v1/ws`）。
//!
//! 职责边界：
//! - 鉴权支持 `x-zclip-session` 请求头或 `?session=<hex>` 查询参数；
//! - 仅按客户端声明的 `membership_id` 维护轻量内存路由表并原样转发加密帧；
//! - 目标不在线时返回 `RelayWsFrame::TargetOffline`，严禁冒充送达或伪造签名回执；
//! - 转发 `Receipt` 时顺带完成对应暂存任务；断连时精准清理路由表防止内存泄漏。

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::Response;
use futures_util::{SinkExt, StreamExt};
use tokio::sync::mpsc;
use zclip_crypto::sha256;
use zclip_protocol::delivery::{CancelReason, DeliveryDescriptor, SignedCancel, SignedReceipt};
use zclip_protocol::relay::{
    P2pSignalPayload, RelayErrorEnvelope, RelayWsFrame, HEADER_SESSION_TOKEN,
};
use zclip_protocol::types::{MembershipId, MAX_CIPHERTEXT_BYTES, MAX_GROUP_MEMBERS};

use crate::routes::{
    authenticate_session_hex, decode_cbor, encode_cbor, verify_signed_cancel,
    verify_signed_receipt, ApiError,
};
use crate::state::{current_time_ms, AuthSession, ServerState};

/// 单个 WebSocket 连接下行缓冲队列容量（有界队列防止慢连接堆积内存）。
const WS_OUTBOUND_QUEUE_CAP: usize = 64;
/// 单个 WebSocket 二进制帧硬上限（覆盖 32 MiB 密文体及描述符开销）。
const MAX_WS_FRAME_BYTES: usize = MAX_CIPHERTEXT_BYTES + 128 * 1024;

/// `GET /v1/ws` 入口处理：先鉴权，再升级为 WebSocket 连接。
pub async fn ws_handler(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    let now_ms = current_time_ms();
    let token_hex = headers
        .get(HEADER_SESSION_TOKEN)
        .and_then(|v| v.to_str().ok())
        .or_else(|| query.get("session").map(String::as_str))
        .ok_or_else(|| ApiError::unauthorized("auth_required", "缺少 WebSocket 会话认证凭证"))?;

    let session = authenticate_session_hex(&state, token_hex, now_ms)?;

    Ok(ws
        .max_message_size(MAX_WS_FRAME_BYTES)
        .max_frame_size(MAX_WS_FRAME_BYTES)
        .on_upgrade(move |socket| handle_ws_connection(state, session, socket)))
}

/// 驱动单个已认证 WebSocket 连接的全生命周期，并在退出时确保清理路由表。
async fn handle_ws_connection(state: Arc<ServerState>, session: AuthSession, socket: WebSocket) {
    let conn_id = state.alloc_conn_id();
    let (mut ws_sink, mut ws_stream) = socket.split();
    let (out_tx, mut out_rx) = mpsc::channel::<RelayWsFrame>(WS_OUTBOUND_QUEUE_CAP);

    // 独立写协程负责将业务帧编码为 CBOR 二进制并推入 WebSocket。
    let writer_task = tokio::spawn(async move {
        while let Some(frame) = out_rx.recv().await {
            let Ok(encoded) = encode_cbor(&frame) else {
                continue;
            };
            if ws_sink.send(Message::Binary(encoded)).await.is_err() {
                break;
            }
        }
        let _ = ws_sink.close().await;
    });

    let mut bound_memberships: Vec<MembershipId> = Vec::new();

    while let Some(msg_res) = ws_stream.next().await {
        let Ok(msg) = msg_res else {
            break;
        };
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
                );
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

    // 无论正常关闭还是异常断开，必须回收本连接绑定的全部在线路由，杜绝内存泄漏。
    state.unbind_online_routes(conn_id, &bound_memberships);
    drop(out_tx);
    let _ = writer_task.await;
}

/// 分发处理客户端发来的单条 `RelayWsFrame`。
fn handle_inbound_frame(
    state: &ServerState,
    session: &AuthSession,
    conn_id: u64,
    out_tx: &mpsc::Sender<RelayWsFrame>,
    bound_memberships: &mut Vec<MembershipId>,
    frame: RelayWsFrame,
) {
    let now_ms = current_time_ms();
    match frame {
        RelayWsFrame::BindRoute {
            group_id: _,
            membership_id,
        } => {
            state.bind_online_route(membership_id, conn_id, session.device_id, out_tx.clone());
            if !bound_memberships.contains(&membership_id) {
                bound_memberships.push(membership_id);
            }
            let _ = out_tx.try_send(RelayWsFrame::RouteBound { membership_id });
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
                target_membership_id,
                descriptor,
                ciphertext_body,
                now_ms,
            );
        }
        RelayWsFrame::Receipt {
            to_membership_id,
            receipt,
        } => {
            handle_ws_receipt(state, session, out_tx, to_membership_id, receipt, now_ms);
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
            handle_ws_cancel(state, session, out_tx, to_membership_id, cancel, now_ms);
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
            let _ = out_tx.try_send(RelayWsFrame::Pong { ts_ms });
        }
        RelayWsFrame::RouteBound { .. }
        | RelayWsFrame::TargetOffline { .. }
        | RelayWsFrame::Pong { .. }
        | RelayWsFrame::Error(_) => {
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
fn handle_deliver_envelope(
    state: &ServerState,
    session: &AuthSession,
    out_tx: &mpsc::Sender<RelayWsFrame>,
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
        // 目标不在线时明确回报 TargetOffline，由客户端决定是否转入离线暂存，绝不冒充已送达。
        let _ = out_tx.try_send(RelayWsFrame::TargetOffline {
            event_id,
            target_membership_id,
        });
    }
}

/// 处理 WebSocket 目标回执：验签、清理对应暂存任务并尝试转发给来源端。
fn handle_ws_receipt(
    state: &ServerState,
    session: &AuthSession,
    out_tx: &mpsc::Sender<RelayWsFrame>,
    to_membership_id: MembershipId,
    receipt: SignedReceipt,
    now_ms: u64,
) {
    if let Err(err) = verify_signed_receipt(state, session, &receipt, now_ms) {
        send_ws_error(out_tx, err.code, false, err.message);
        return;
    }
    if to_membership_id != receipt.source_membership_id {
        send_ws_error(
            out_tx,
            "invalid_receipt",
            false,
            "回执转发目标与来源入组标识不一致",
        );
        return;
    }

    let _ = state
        .storage
        .complete_staged_task(receipt.event_id, receipt.target_membership_id);

    let _ = state.try_send_online(
        &to_membership_id,
        RelayWsFrame::Receipt {
            to_membership_id,
            receipt,
        },
    );
}

/// 处理 WebSocket 精确取消帧：验签、终止暂存任务并尝试转发给对端。
fn handle_ws_cancel(
    state: &ServerState,
    session: &AuthSession,
    out_tx: &mpsc::Sender<RelayWsFrame>,
    to_membership_id: MembershipId,
    cancel: SignedCancel,
    now_ms: u64,
) {
    if let Err(err) = verify_signed_cancel(state, session, &cancel, now_ms) {
        send_ws_error(out_tx, err.code, false, err.message);
        return;
    }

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

    let _ = state
        .storage
        .cancel_staged_task(cancel.event_id, cancel.target_membership_id);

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
    out_tx: &mpsc::Sender<RelayWsFrame>,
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
    out_tx: &mpsc::Sender<RelayWsFrame>,
    code: &str,
    retryable: bool,
    message: impl Into<String>,
) {
    let _ = out_tx.try_send(RelayWsFrame::Error(RelayErrorEnvelope {
        code: code.to_string(),
        retryable,
        message: message.into(),
    }));
}
