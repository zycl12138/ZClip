//! 服务端 HTTP 路由、鉴权、CBOR 编解码与核心业务处理模块。
//!
//! 严格复用 `zclip_protocol::relay::*` 路径常量、请求头常量与 DTO 契约，
//! 并暴露 [`build_router`] 供生产启动与零磁盘集成测试直接复用。

use std::collections::BTreeSet;
use std::io::Cursor;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tower_http::trace::TraceLayer;
use zclip_crypto::canonical::to_canonical_cbor;
use zclip_crypto::signing::verify_canonical;
use zclip_crypto::{random_bytes, sha256};
use zclip_protocol::delivery::{CancelReason, ReceiptPhase, SignedCancel, SignedReceipt};
use zclip_protocol::relay::{
    AuthBeginRequest, AuthBeginResponse, AuthChallengeTranscript, AuthFinishRequest,
    AuthFinishResponse, BackfillQueryRequest, BackfillQueryResponse, CancelAckResponse,
    PairingCreateRequest, PairingCreateResponse, PairingExchangeRequest, PairingExchangeResponse,
    ReceiptAckResponse, RelayErrorEnvelope, RelayWsFrame, StageEventRequest, StageEventResponse,
    StageFileRequest, StageFileResponse, StageFileUploadTicket, CONTENT_TYPE_CBOR, HEADER_EVENT_ID,
    HEADER_SESSION_TOKEN, HEADER_TARGET_MEMBERSHIP, HEADER_UPLOAD_TOKEN, PATH_AUTH_BEGIN,
    PATH_AUTH_FINISH, PATH_BACKFILL_LIST, PATH_BLOBS_PREFIX, PATH_CANCEL, PATH_EVENTS_STAGE,
    PATH_FILES_STAGE, PATH_HEALTHZ, PATH_PAIRING_CREATE, PATH_PAIRING_EXCHANGE, PATH_RECEIPTS,
    PATH_WS,
};
use zclip_protocol::types::{
    DeviceId, Digest32, EventId, GroupId, MembershipId, OperationId, MAX_CIPHERTEXT_BYTES,
    MAX_CONTROL_TTL_MS, MAX_EVENT_TARGETS, PROTOCOL_VERSION,
};

use crate::state::{
    constant_time_eq, current_time_ms, AuthSession, PairingExchangeError, PendingChallenge,
    ServerState, CHALLENGE_TTL_MS, MAX_PAIRING_PAYLOAD_BYTES, MAX_PAIRING_TTL_MS, SESSION_TTL_MS,
};
use crate::storage::StorageError;
use crate::ws;

/// 控制面 HTTP 请求体硬上限（256 KiB，防止恶意超大控制包耗尽内存）。
const MAX_CONTROL_BODY_BYTES: usize = 256 * 1024;
/// 离线补收单页允许的最大条数。
const MAX_BACKFILL_PAGE_LIMIT: usize = 100;
/// 单次跨网文件分块暂存登记允许携带的最大加密分块数量。
const MAX_STAGE_FILE_CHUNKS: usize = 2048;

/// `/healthz` 健康检查 JSON 响应结构。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthResponse {
    /// 服务状态固定为 `"ok"`。
    pub status: String,
    /// 服务端协议版本（`zclip/v2`）。
    pub protocol: String,
    /// 当前在线 WebSocket 路由连接数。
    pub online_routes: usize,
    /// 当前未过期的待补收暂存任务数。
    pub staged_tasks: usize,
    /// 是否已启用内置 UDP STUN / 地址反射服务。
    pub udp_stun_enabled: bool,
    /// 内置 UDP STUN / 地址反射实际监听地址（未启用时为 `None`）。
    pub udp_stun_addr: Option<String>,
    /// 跨网中转单次文件分块暂存总大小上限（字节）。
    pub max_relay_file_bytes: u64,
}

/// 服务端统一 HTTP 错误响应（序列化为 `RelayErrorEnvelope` CBOR）。
#[derive(Debug)]
pub struct ApiError {
    /// HTTP 状态码。
    pub status: StatusCode,
    /// 机器可读错误码。
    pub code: &'static str,
    /// 是否允许沿原幂等键重试。
    pub retryable: bool,
    /// 脱敏错误说明（绝不夹带密码、明文或私钥）。
    pub message: String,
}

impl ApiError {
    /// 构造标准错误响应。
    pub fn new(
        status: StatusCode,
        code: &'static str,
        retryable: bool,
        message: impl Into<String>,
    ) -> Self {
        Self {
            status,
            code,
            retryable,
            message: message.into(),
        }
    }

    /// 400 请求参数或格式非法。
    pub fn bad_request(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code, false, message)
    }

    /// 401 认证或会话校验失败。
    pub fn unauthorized(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, code, false, message)
    }

    /// 403 越权访问或身份绑定不匹配。
    pub fn forbidden(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, code, false, message)
    }

    /// 500 内部脱敏错误。
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            true,
            message,
        )
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let envelope = RelayErrorEnvelope {
            code: self.code.to_string(),
            retryable: self.retryable,
            message: self.message,
        };
        let body = encode_cbor(&envelope).unwrap_or_default();
        (
            self.status,
            [(header::CONTENT_TYPE, CONTENT_TYPE_CBOR)],
            body,
        )
            .into_response()
    }
}

/// 构造完整 `axum::Router`，涵盖健康检查、8 组业务端点与 WebSocket 中转通道。
pub fn build_router(state: Arc<ServerState>) -> Router {
    let control_routes = Router::new()
        .route(PATH_HEALTHZ, get(healthz))
        .route(PATH_AUTH_BEGIN, post(auth_begin))
        .route(PATH_AUTH_FINISH, post(auth_finish))
        .route(PATH_PAIRING_CREATE, post(pairing_create))
        .route(PATH_PAIRING_EXCHANGE, post(pairing_exchange))
        .route(PATH_EVENTS_STAGE, post(events_stage))
        .route(PATH_FILES_STAGE, post(files_stage))
        .route(PATH_BACKFILL_LIST, post(backfill_list))
        .route(PATH_RECEIPTS, post(submit_receipt))
        .route(PATH_CANCEL, post(submit_cancel))
        .route(PATH_WS, get(ws::ws_handler))
        .layer(DefaultBodyLimit::max(MAX_CONTROL_BODY_BYTES));

    // Blob 路由单独开放 32 MiB 请求体上限，覆盖高清剪贴板截图密文流。
    let blob_path_pattern = format!("{PATH_BLOBS_PREFIX}/:digest");
    let blob_routes = Router::new()
        .route(&blob_path_pattern, put(blob_put).get(blob_get))
        .layer(DefaultBodyLimit::max(MAX_CIPHERTEXT_BYTES));

    // Trace 仅记录 HTTP 方法与路径（剔除查询参数与请求头，避免泄露 session 或凭据）。
    let trace_layer = TraceLayer::new_for_http().make_span_with(|req: &axum::http::Request<_>| {
        tracing::info_span!(
            "http_request",
            method = %req.method(),
            path = %req.uri().path()
        )
    });

    Router::new()
        .merge(control_routes)
        .merge(blob_routes)
        .layer(trace_layer)
        .with_state(state)
}

/// `GET /healthz`：返回轻量健康状态、协议版本、内置 UDP STUN 状态与配额基础信息。
async fn healthz(State(state): State<Arc<ServerState>>) -> Result<Json<HealthResponse>, ApiError> {
    let now_ms = current_time_ms();
    let staged_tasks = state
        .storage
        .pending_task_count(now_ms)
        .map_err(|_| ApiError::internal("读取暂存任务计数失败"))?;
    let udp_stun_addr = state.udp_stun_addr();
    Ok(Json(HealthResponse {
        status: "ok".to_string(),
        protocol: PROTOCOL_VERSION.to_string(),
        online_routes: state.online_route_count(),
        staged_tasks,
        udp_stun_enabled: udp_stun_addr.is_some(),
        udp_stun_addr,
        max_relay_file_bytes: state.config.max_relay_file_bytes,
    }))
}

/// `POST /v1/auth/begin`：校验协议版本、实例连接密码与设备身份绑定，签发短期挑战。
async fn auth_begin(
    State(state): State<Arc<ServerState>>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let req: AuthBeginRequest = decode_cbor(&body, MAX_CONTROL_BODY_BYTES)?;
    if req.protocol != PROTOCOL_VERSION {
        return Err(ApiError::new(
            StatusCode::UPGRADE_REQUIRED,
            "version_incompatible",
            false,
            format!("仅支持协议版本 {PROTOCOL_VERSION}"),
        ));
    }

    if !constant_time_eq(
        req.instance_password.as_bytes(),
        state.config.instance_password.as_bytes(),
    ) {
        return Err(ApiError::unauthorized("auth_failed", "实例认证未通过"));
    }

    req.identity
        .verify_binding()
        .map_err(|_| ApiError::bad_request("invalid_identity", "设备公开身份与签名公钥绑定无效"))?;

    let now_ms = current_time_ms();
    let challenge_id = random_bytes::<16>();
    let server_nonce = random_bytes::<32>();
    let expires_at_ms = now_ms.saturating_add(CHALLENGE_TTL_MS);

    state
        .insert_challenge(
            challenge_id,
            PendingChallenge {
                identity: req.identity,
                client_nonce: req.client_nonce,
                server_nonce,
                issued_at_ms: now_ms,
                expires_at_ms,
            },
            now_ms,
        )
        .map_err(|msg| ApiError::new(StatusCode::TOO_MANY_REQUESTS, "rate_limited", true, msg))?;

    cbor_ok(
        StatusCode::OK,
        &AuthBeginResponse {
            challenge_id,
            server_nonce,
            issued_at_ms: now_ms,
            expires_at_ms,
        },
    )
}

/// `POST /v1/auth/finish`：使用认证第一步绑定的 Ed25519 公钥严格验签后签发 24h 会话令牌。
async fn auth_finish(
    State(state): State<Arc<ServerState>>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let req: AuthFinishRequest = decode_cbor(&body, MAX_CONTROL_BODY_BYTES)?;
    let challenge = state
        .take_challenge(&req.challenge_id)
        .ok_or_else(|| ApiError::unauthorized("auth_failed", "认证挑战不存在或已被使用"))?;

    let now_ms = current_time_ms();
    if now_ms > challenge.expires_at_ms {
        return Err(ApiError::unauthorized("auth_expired", "认证挑战已过期"));
    }
    if req.device_id.0 != challenge.identity.device_id {
        return Err(ApiError::unauthorized(
            "auth_failed",
            "设备标识与挑战绑定不一致",
        ));
    }

    let transcript = AuthChallengeTranscript {
        protocol: PROTOCOL_VERSION.to_string(),
        challenge_id: req.challenge_id,
        server_nonce: challenge.server_nonce,
        client_nonce: challenge.client_nonce,
        device_id: req.device_id,
        issued_at_ms: challenge.issued_at_ms,
        expires_at_ms: challenge.expires_at_ms,
    };

    verify_canonical(
        &challenge.identity.signing_public_key,
        "auth-challenge",
        "device",
        &transcript,
        &req.signature.0,
    )
    .map_err(|_| ApiError::unauthorized("auth_failed", "认证挑战签名校验失败"))?;

    let session_token = random_bytes::<16>();
    let expires_at_ms = now_ms.saturating_add(SESSION_TTL_MS);
    state.insert_session(
        session_token,
        AuthSession {
            device_id: req.device_id,
            identity: challenge.identity,
            expires_at_ms,
        },
    );

    cbor_ok(
        StatusCode::OK,
        &AuthFinishResponse {
            session_token,
            expires_at_ms,
        },
    )
}

/// `POST /v1/pairing/session`：鉴权后创建最长 10 分钟的跨网配对有限引导会话（不审批成员）。
async fn pairing_create(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let now_ms = current_time_ms();
    let _session = authenticate_headers(&state, &headers, now_ms)?;
    let req: PairingCreateRequest = decode_cbor(&body, MAX_CONTROL_BODY_BYTES)?;

    if req.ttl_ms == 0 || req.ttl_ms > MAX_PAIRING_TTL_MS {
        return Err(ApiError::bad_request(
            "invalid_ttl",
            format!("配对会话有效期必须在 1..={MAX_PAIRING_TTL_MS} 毫秒内"),
        ));
    }

    let created = state
        .create_pairing_session(req.group_id, req.inviter_membership_id, req.ttl_ms, now_ms)
        .map_err(|msg| ApiError::new(StatusCode::TOO_MANY_REQUESTS, "pairing_limit", true, msg))?;

    cbor_ok(
        StatusCode::OK,
        &PairingCreateResponse {
            pairing_id: created.pairing_id,
            pairing_secret: created.pairing_secret,
            short_code: created.short_code,
            expires_at_ms: created.expires_at_ms,
        },
    )
}

/// `POST /v1/pairing/exchange`：鉴权并核对配对口令后转发不透明配对材料（单条 ≤ 32 KiB）。
async fn pairing_exchange(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let now_ms = current_time_ms();
    let session = authenticate_headers(&state, &headers, now_ms)?;
    let req: PairingExchangeRequest = decode_cbor(&body, MAX_CONTROL_BODY_BYTES)?;

    if let Some(ref payload) = req.outbound_payload {
        if payload.is_empty() {
            return Err(ApiError::bad_request("invalid_payload", "配对载荷不能为空"));
        }
        if payload.len() > MAX_PAIRING_PAYLOAD_BYTES {
            return Err(ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload_too_large",
                false,
                format!("单条配对材料不得超过 {MAX_PAIRING_PAYLOAD_BYTES} 字节"),
            ));
        }
    }

    let items = state
        .exchange_pairing(
            &req.pairing_id,
            &req.pairing_secret,
            session.device_id,
            req.outbound_payload,
            req.after_seq,
            now_ms,
        )
        .map_err(|err| match err {
            PairingExchangeError::NotFound => ApiError::new(
                StatusCode::NOT_FOUND,
                "pairing_not_found",
                false,
                "配对引导会话不存在或已过期",
            ),
            PairingExchangeError::InvalidSecret => {
                ApiError::forbidden("access_denied", "配对引导访问口令校验失败")
            }
            PairingExchangeError::QueueFull => ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "pairing_queue_full",
                false,
                "该配对引导会话消息数已达上限",
            ),
        })?;

    cbor_ok(StatusCode::OK, &PairingExchangeResponse { items })
}

/// `POST /v1/events/stage`：校验来源签名、收件人子集与存储配额后登记暂存并签发一次性上传令牌。
async fn events_stage(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let now_ms = current_time_ms();
    let session = authenticate_headers(&state, &headers, now_ms)?;
    let req: StageEventRequest = decode_cbor(&body, MAX_CONTROL_BODY_BYTES)?;

    if req.descriptor.source_device_id != session.device_id {
        return Err(ApiError::forbidden(
            "access_denied",
            "暂存事件来源设备与当前认证会话不一致",
        ));
    }

    req.descriptor
        .verify_source_signature(&session.identity.signing_public_key, now_ms)
        .map_err(|e| {
            ApiError::bad_request("invalid_descriptor", format!("投递描述符校验失败: {e}"))
        })?;

    if req.stage_targets.is_empty() {
        return Err(ApiError::bad_request(
            "invalid_targets",
            "stage_targets 不能为空",
        ));
    }

    // 校验待暂存目标无重复，且严格为 descriptor.targets 的子集（服务端绝不扩大收件人范围）。
    let declared_targets: BTreeSet<MembershipId> = req.descriptor.targets.iter().copied().collect();
    let mut unique_stage_targets = BTreeSet::new();
    for target in &req.stage_targets {
        if !unique_stage_targets.insert(*target) {
            return Err(ApiError::bad_request(
                "invalid_targets",
                "stage_targets 包含重复目标",
            ));
        }
        if !declared_targets.contains(target) {
            return Err(ApiError::forbidden(
                "target_scope_violation",
                "stage_targets 包含未在描述符中授权的目标成员",
            ));
        }
    }

    let staging_expires_at_ms = req
        .descriptor
        .expires_at_ms
        .min(now_ms.saturating_add(state.config.staging_retention_ms));
    let descriptor_cbor = to_canonical_cbor(&req.descriptor).map_err(|e| {
        ApiError::bad_request("invalid_descriptor", format!("描述符规范编码失败: {e}"))
    })?;

    let outcome = state
        .storage
        .stage_event(
            &req.descriptor,
            &descriptor_cbor,
            &req.stage_targets,
            staging_expires_at_ms,
            now_ms,
        )
        .map_err(map_storage_error)?;

    let upload_token = state.issue_upload_token(
        req.descriptor.ciphertext_digest,
        req.descriptor.ciphertext_length,
        req.descriptor.origin_group_id,
        session.device_id,
        now_ms,
    );

    cbor_ok(
        StatusCode::OK,
        &StageEventResponse {
            upload_token,
            blob_already_present: outcome.blob_already_present,
            staging_expires_at_ms: outcome.staging_expires_at_ms,
        },
    )
}

/// `POST /v1/files/stage`：校验跨网文件分块总大小上限与存储配额，登记目标授权并批量签发上传凭证。
async fn files_stage(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let now_ms = current_time_ms();
    let session = authenticate_headers(&state, &headers, now_ms)?;
    let req: StageFileRequest = decode_cbor(&body, MAX_CONTROL_BODY_BYTES)?;

    if req.source_device_id != session.device_id {
        return Err(ApiError::forbidden(
            "access_denied",
            "暂存文件来源设备与当前认证会话不一致",
        ));
    }
    if req.targets.is_empty() || req.targets.len() > MAX_EVENT_TARGETS {
        return Err(ApiError::bad_request(
            "invalid_targets",
            format!("targets 数量必须在 1..={MAX_EVENT_TARGETS} 之间"),
        ));
    }

    // 禁止目标列表包含重复成员，避免冗余写入。
    let mut unique_targets = BTreeSet::new();
    for target in &req.targets {
        if !unique_targets.insert(*target) {
            return Err(ApiError::bad_request(
                "invalid_targets",
                "targets 包含重复目标成员",
            ));
        }
    }

    if req.chunks.is_empty() || req.chunks.len() > MAX_STAGE_FILE_CHUNKS {
        return Err(ApiError::bad_request(
            "invalid_chunks",
            format!("chunks 数量必须在 1..={MAX_STAGE_FILE_CHUNKS} 之间"),
        ));
    }
    if req.expires_at_ms <= now_ms {
        return Err(ApiError::bad_request(
            "event_expired",
            "文件暂存事件已过有效期",
        ));
    }

    // 累加本次事件全部加密分块总字节，超出服务端 max_relay_file_bytes 直接拒绝（413）。
    let mut total_bytes: u64 = 0;
    for chunk in &req.chunks {
        if chunk.length == 0 {
            return Err(ApiError::bad_request(
                "invalid_chunks",
                "加密分块长度必须大于 0",
            ));
        }
        if chunk.length as usize > MAX_CIPHERTEXT_BYTES {
            return Err(ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "file_too_large",
                false,
                format!("单个加密分块超出最大密文上限 {MAX_CIPHERTEXT_BYTES} 字节"),
            ));
        }
        total_bytes = total_bytes.saturating_add(u64::from(chunk.length));
    }

    if total_bytes > state.config.max_relay_file_bytes {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "file_too_large",
            false,
            format!(
                "文件分块总大小 {total_bytes} 字节超出服务端中转上限 {} 字节",
                state.config.max_relay_file_bytes
            ),
        ));
    }

    let staging_expires_at_ms = req
        .expires_at_ms
        .min(now_ms.saturating_add(state.config.staging_retention_ms));

    let outcome = state
        .storage
        .stage_file_chunks(
            req.event_id,
            req.origin_group_id,
            &req.targets,
            &req.chunks,
            staging_expires_at_ms,
            now_ms,
        )
        .map_err(map_storage_error)?;

    // 仅对服务端尚不存在的密文分块签发一次性上传令牌，已存在的分块标记免重复上传。
    let tickets: Vec<StageFileUploadTicket> = req
        .chunks
        .iter()
        .zip(outcome.chunk_already_present)
        .map(|(chunk, already_present)| {
            let upload_token = if already_present {
                String::new()
            } else {
                state.issue_upload_token(
                    chunk.digest,
                    u64::from(chunk.length),
                    req.origin_group_id,
                    session.device_id,
                    now_ms,
                )
            };
            StageFileUploadTicket {
                digest: chunk.digest,
                upload_token,
                already_present,
            }
        })
        .collect();

    cbor_ok(
        StatusCode::OK,
        &StageFileResponse {
            tickets,
            staging_expires_at_ms: outcome.staging_expires_at_ms,
        },
    )
}

/// `PUT /v1/blobs/:digest`：校验一次性上传令牌、字节长度与 `SHA-256(body) == digest` 后落盘密文。
async fn blob_put(
    State(state): State<Arc<ServerState>>,
    Path(digest_hex): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    let now_ms = current_time_ms();
    let digest = Digest32::from_hex(&digest_hex)
        .ok_or_else(|| ApiError::bad_request("invalid_digest", "密文摘要格式非法"))?;

    let token_str = header_str(&headers, HEADER_UPLOAD_TOKEN)
        .ok_or_else(|| ApiError::unauthorized("missing_upload_token", "缺少一次性密文上传令牌"))?;

    let token_entry = state
        .take_upload_token(token_str)
        .ok_or_else(|| ApiError::unauthorized("invalid_upload_token", "上传令牌无效或已使用"))?;

    if now_ms > token_entry.expires_at_ms {
        return Err(ApiError::unauthorized(
            "upload_token_expired",
            "上传令牌已过期",
        ));
    }
    if token_entry.digest != digest {
        return Err(ApiError::forbidden(
            "digest_scope_mismatch",
            "上传令牌与目标密文摘要不匹配",
        ));
    }

    // 若调用方同时携带了会话头，核对其属于发起暂存的同一设备。
    if headers.contains_key(HEADER_SESSION_TOKEN) {
        let session = authenticate_headers(&state, &headers, now_ms)?;
        if session.device_id != token_entry.uploader_device_id {
            return Err(ApiError::forbidden(
                "access_denied",
                "会话设备与密文上传令牌归属不一致",
            ));
        }
    }

    if body.len() as u64 != token_entry.expected_length {
        return Err(ApiError::bad_request(
            "length_mismatch",
            "上传密文字节长度与暂存描述符声明不一致",
        ));
    }

    if sha256(&body) != digest.0 {
        return Err(ApiError::bad_request(
            "digest_mismatch",
            "上传密文 SHA-256 摘要校验失败",
        ));
    }

    state
        .storage
        .put_blob(&digest, token_entry.group_id, &body)
        .map_err(map_storage_error)?;

    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v1/backfill`：按精确 `target_membership_id` 与游标分页返回待补收密文描述符。
async fn backfill_list(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let now_ms = current_time_ms();
    let _session = authenticate_headers(&state, &headers, now_ms)?;
    let req: BackfillQueryRequest = decode_cbor(&body, MAX_CONTROL_BODY_BYTES)?;

    if req.limit == 0 || req.limit > MAX_BACKFILL_PAGE_LIMIT {
        return Err(ApiError::bad_request(
            "invalid_limit",
            format!("分页大小 limit 必须在 1..={MAX_BACKFILL_PAGE_LIMIT} 之间"),
        ));
    }

    let (items, has_more) = state
        .storage
        .query_backfill(req.target_membership_id, req.after_seq, req.limit, now_ms)
        .map_err(map_storage_error)?;

    cbor_ok(StatusCode::OK, &BackfillQueryResponse { items, has_more })
}

/// `GET /v1/blobs/:digest`：校验会话与 `(target_membership_id, event_id, digest)` 权限后返回密文流。
async fn blob_get(
    State(state): State<Arc<ServerState>>,
    Path(digest_hex): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now_ms = current_time_ms();
    let _session = authenticate_headers(&state, &headers, now_ms)?;

    let digest = Digest32::from_hex(&digest_hex)
        .ok_or_else(|| ApiError::bad_request("invalid_digest", "密文摘要格式非法"))?;
    let target_membership_id = header_str(&headers, HEADER_TARGET_MEMBERSHIP)
        .and_then(MembershipId::from_hex)
        .ok_or_else(|| {
            ApiError::bad_request(
                "invalid_headers",
                "缺少或非法的 x-zclip-target-membership 请求头",
            )
        })?;
    let event_id = header_str(&headers, HEADER_EVENT_ID)
        .and_then(EventId::from_hex)
        .ok_or_else(|| {
            ApiError::bad_request("invalid_headers", "缺少或非法的 x-zclip-event-id 请求头")
        })?;

    let allowed = state
        .storage
        .verify_blob_download_access(target_membership_id, event_id, digest, now_ms)
        .map_err(map_storage_error)?;
    if !allowed {
        return Err(ApiError::forbidden(
            "access_denied",
            "当前目标入组身份无权下载该事件密文",
        ));
    }

    let blob_bytes = state.storage.get_blob(&digest).map_err(map_storage_error)?;
    Ok((
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/octet-stream")],
        blob_bytes,
    )
        .into_response())
}

/// `POST /v1/receipts`：校验目标签名回执时效与签名，完成对应暂存任务并尝试在线转发给来源端。
async fn submit_receipt(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let now_ms = current_time_ms();
    let session = authenticate_headers(&state, &headers, now_ms)?;
    let receipt: SignedReceipt = decode_cbor(&body, MAX_CONTROL_BODY_BYTES)?;

    verify_signed_receipt(&state, &session, &receipt, now_ms)?;

    state
        .storage
        .complete_staged_task(receipt.event_id, receipt.target_membership_id)
        .map_err(map_storage_error)?;

    let op_id = receipt.op_id;
    let source_membership = receipt.source_membership_id;
    let _ = state.try_send_online(
        &source_membership,
        RelayWsFrame::Receipt {
            to_membership_id: source_membership,
            receipt,
        },
    );

    cbor_ok(
        StatusCode::OK,
        &ReceiptAckResponse {
            op_id,
            accepted: true,
        },
    )
}

/// `POST /v1/cancel`：校验精确取消指令签名与绑定，终止对应暂存任务并尝试在线转发。
async fn submit_cancel(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let now_ms = current_time_ms();
    let session = authenticate_headers(&state, &headers, now_ms)?;
    let cancel: SignedCancel = decode_cbor(&body, MAX_CONTROL_BODY_BYTES)?;

    verify_signed_cancel(&state, &session, &cancel, now_ms)?;

    let canceled_staged_tasks = state
        .storage
        .cancel_staged_task(cancel.event_id, cancel.target_membership_id)
        .map_err(map_storage_error)?;

    let op_id = cancel.op_id;
    let forward_target = match cancel.reason {
        CancelReason::SourceCancel => cancel.target_membership_id,
        CancelReason::RecipientReject => cancel.source_membership_id,
    };
    let _ = state.try_send_online(
        &forward_target,
        RelayWsFrame::CancelForward {
            to_membership_id: forward_target,
            cancel,
        },
    );

    cbor_ok(
        StatusCode::OK,
        &CancelAckResponse {
            op_id,
            canceled_staged_tasks,
        },
    )
}

/// 校验证书与待签名结构镜像（与 `zclip_protocol::delivery::SignedReceipt` 严格一致）。
#[derive(Serialize)]
struct UnsignedReceiptMirror {
    op_id: OperationId,
    origin_group_id: GroupId,
    source_device_id: DeviceId,
    source_membership_id: MembershipId,
    target_device_id: DeviceId,
    target_membership_id: MembershipId,
    event_id: EventId,
    descriptor_digest: Digest32,
    ciphertext_digest: Digest32,
    phase: ReceiptPhase,
    issued_at_ms: u64,
    expires_at_ms: u64,
}

/// 校验目标签发回执的会话归属、时效、签名与暂存任务绑定（HTTP 与 WebSocket 复用）。
pub(crate) fn verify_signed_receipt(
    state: &ServerState,
    session: &AuthSession,
    receipt: &SignedReceipt,
    now_ms: u64,
) -> Result<(), ApiError> {
    if receipt.target_device_id != session.device_id {
        return Err(ApiError::forbidden(
            "access_denied",
            "回执目标设备与当前认证会话不一致",
        ));
    }

    if receipt.expires_at_ms < receipt.issued_at_ms
        || receipt.expires_at_ms - receipt.issued_at_ms > MAX_CONTROL_TTL_MS
    {
        return Err(ApiError::bad_request(
            "invalid_receipt",
            "回执有效期超出允许上限",
        ));
    }
    if now_ms > receipt.expires_at_ms {
        return Err(ApiError::bad_request("receipt_expired", "目标回执已过期"));
    }

    // 若对应暂存任务存在，使用协议层完整字段绑定核验；否则对回执签名本身执行严格验签。
    if let Some(descriptor) = state
        .storage
        .find_staged_descriptor(receipt.event_id, receipt.target_membership_id)
        .map_err(map_storage_error)?
    {
        receipt
            .verify_against(
                &descriptor,
                receipt.target_membership_id,
                &session.identity.signing_public_key,
                now_ms,
            )
            .map_err(|e| ApiError::bad_request("invalid_receipt", format!("回执校验失败: {e}")))?;
        return Ok(());
    }

    let unsigned = UnsignedReceiptMirror {
        op_id: receipt.op_id,
        origin_group_id: receipt.origin_group_id,
        source_device_id: receipt.source_device_id,
        source_membership_id: receipt.source_membership_id,
        target_device_id: receipt.target_device_id,
        target_membership_id: receipt.target_membership_id,
        event_id: receipt.event_id,
        descriptor_digest: receipt.descriptor_digest,
        ciphertext_digest: receipt.ciphertext_digest,
        phase: receipt.phase,
        issued_at_ms: receipt.issued_at_ms,
        expires_at_ms: receipt.expires_at_ms,
    };
    verify_canonical(
        &session.identity.signing_public_key,
        "receipt",
        "target",
        &unsigned,
        &receipt.signature.0,
    )
    .map_err(|_| ApiError::bad_request("invalid_receipt", "回执签名校验未通过"))?;

    Ok(())
}

/// 校验精确取消指令的签名、时效与暂存任务归属（HTTP 与 WebSocket 复用）。
pub(crate) fn verify_signed_cancel(
    state: &ServerState,
    session: &AuthSession,
    cancel: &SignedCancel,
    now_ms: u64,
) -> Result<(), ApiError> {
    cancel
        .verify(&session.identity.signing_public_key, now_ms)
        .map_err(|e| ApiError::bad_request("invalid_cancel", format!("取消指令校验失败: {e}")))?;

    if let Some(descriptor) = state
        .storage
        .find_staged_descriptor(cancel.event_id, cancel.target_membership_id)
        .map_err(map_storage_error)?
    {
        let expected_digest = descriptor
            .unsigned_digest()
            .map_err(|_| ApiError::internal("计算暂存描述符摘要失败"))?;
        if cancel.origin_group_id != descriptor.origin_group_id
            || cancel.source_membership_id != descriptor.source_membership_id
            || cancel.descriptor_digest != expected_digest
        {
            return Err(ApiError::forbidden(
                "cancel_binding_mismatch",
                "取消指令字段与暂存任务绑定不匹配",
            ));
        }
        if cancel.reason == CancelReason::SourceCancel
            && session.device_id != descriptor.source_device_id
        {
            return Err(ApiError::forbidden(
                "access_denied",
                "仅原始来源设备可发起 SourceCancel",
            ));
        }
    }

    Ok(())
}

/// 从请求头校验 `x-zclip-session` 并返回有效会话。
pub(crate) fn authenticate_headers(
    state: &ServerState,
    headers: &HeaderMap,
    now_ms: u64,
) -> Result<AuthSession, ApiError> {
    let raw = header_str(headers, HEADER_SESSION_TOKEN)
        .ok_or_else(|| ApiError::unauthorized("auth_required", "缺少会话认证请求头"))?;
    authenticate_session_hex(state, raw, now_ms)
}

/// 解析十六进制会话令牌并核对有效性（HTTP 头与 WebSocket 查询参数共用）。
pub(crate) fn authenticate_session_hex(
    state: &ServerState,
    hex_token: &str,
    now_ms: u64,
) -> Result<AuthSession, ApiError> {
    let decoded = hex::decode(hex_token)
        .ok()
        .and_then(|v| <[u8; 16]>::try_from(v).ok())
        .ok_or_else(|| ApiError::unauthorized("invalid_session", "会话令牌格式非法"))?;
    state
        .get_valid_session(&decoded, now_ms)
        .ok_or_else(|| ApiError::unauthorized("session_expired", "会话令牌无效或已过期"))
}

/// 将任意可序列化对象编码为 CBOR（≤ 64 KiB 优先采用确定性规范 CBOR，超大响应平滑回退标准 CBOR）。
pub(crate) fn encode_cbor<T: Serialize>(value: &T) -> Result<Vec<u8>, String> {
    match to_canonical_cbor(value) {
        Ok(bytes) => Ok(bytes),
        Err(_) => {
            let mut buf = Vec::new();
            ciborium::into_writer(value, &mut buf).map_err(|e| format!("CBOR 编码失败: {e}"))?;
            Ok(buf)
        }
    }
}

/// 严格检查长度与尾部多余字节后解码 CBOR 请求体或消息帧。
pub(crate) fn decode_cbor<T: DeserializeOwned>(
    bytes: &[u8],
    max_bytes: usize,
) -> Result<T, ApiError> {
    if bytes.is_empty() || bytes.len() > max_bytes {
        return Err(ApiError::bad_request(
            "invalid_cbor",
            format!("CBOR 载荷长度非法（允许 1..={max_bytes} 字节）"),
        ));
    }
    let mut cursor = Cursor::new(bytes);
    let value: T = ciborium::from_reader(&mut cursor)
        .map_err(|e| ApiError::bad_request("invalid_cbor", format!("CBOR 解码失败: {e}")))?;
    if cursor.position() as usize != bytes.len() {
        return Err(ApiError::bad_request(
            "invalid_cbor",
            "CBOR 包含尾部多余字节",
        ));
    }
    Ok(value)
}

/// 构造 CBOR 成功响应。
fn cbor_ok<T: Serialize>(status: StatusCode, payload: &T) -> Result<Response, ApiError> {
    let bytes = encode_cbor(payload).map_err(|_| ApiError::internal("响应序列化失败"))?;
    Ok((status, [(header::CONTENT_TYPE, CONTENT_TYPE_CBOR)], bytes).into_response())
}

/// 提取指定名称的 UTF-8 请求头文本。
fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name)?.to_str().ok()
}

/// 将存储层错误映射为统一 HTTP 错误响应。
fn map_storage_error(err: StorageError) -> ApiError {
    match err {
        StorageError::QuotaFull(msg) => {
            ApiError::new(StatusCode::INSUFFICIENT_STORAGE, "quota_full", true, msg)
        }
        StorageError::BlobNotFound => ApiError::new(
            StatusCode::NOT_FOUND,
            "blob_not_found",
            true,
            "对应密文尚未上传或已被回收",
        ),
        StorageError::DigestLengthConflict => {
            ApiError::bad_request("digest_length_conflict", "密文摘要与历史记录长度冲突")
        }
        StorageError::Sqlite(_) | StorageError::Io(_) | StorageError::CorruptDescriptor(_) => {
            ApiError::internal("服务端存储访问失败")
        }
    }
}
