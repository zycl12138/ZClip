//! 服务端 HTTP 路由、鉴权、流式密文校验、CBOR 编解码与核心业务处理模块。
//!
//! 严格复用 `zclip_protocol::relay::*` 路径常量、请求头常量与 DTO 契约，
//! 并暴露 [`build_router`] 供生产启动与零磁盘集成测试直接复用。
//! 所有 SQLite 与磁盘文件 I/O 均通过 `tokio::task::spawn_blocking` 执行，绝不阻塞异步工作线程。

use std::collections::BTreeSet;
use std::io::Cursor;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use futures_util::StreamExt;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tower_http::trace::TraceLayer;
use zclip_crypto::canonical::to_canonical_cbor;
use zclip_crypto::random_bytes;
use zclip_crypto::signing::verify_canonical;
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
    constant_time_eq, current_time_ms, AuthSession, MembershipOwnerError, PairingExchangeError,
    PendingChallenge, ServerState, CHALLENGE_TTL_MS, MAX_PAIRING_PAYLOAD_BYTES, MAX_PAIRING_TTL_MS,
    SESSION_TTL_MS,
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
    /// 内置 UDP STUN / 地址反射对外地址（配置公网地址时优先返回公网地址，未启用时为 `None`）。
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

/// 构造完整 `axum::Router`，涵盖健康检查、业务端点与 WebSocket 中转通道。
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

    // Blob 上传改为先鉴权后流式限长读取，不在鉴权前缓存任何请求体。
    let blob_path_pattern = format!("{PATH_BLOBS_PREFIX}/:digest");
    let blob_routes = Router::new().route(&blob_path_pattern, put(blob_put).get(blob_get));

    // Trace 仅记录 HTTP 方法与路径（剔除查询参数与请求头，避免泄露会话令牌或凭据）。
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
    let state_for_db = Arc::clone(&state);
    let staged_tasks = run_blocking(move || state_for_db.storage.pending_task_count(now_ms))
        .await?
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

/// `POST /v1/auth/begin`：先做来源滑动窗口限流，再校验协议版本、实例密码与身份绑定并签发短期挑战。
async fn auth_begin(
    State(state): State<Arc<ServerState>>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let now_ms = current_time_ms();
    let source_key = extract_rate_limit_source(connect_info.map(|c| c.0), &headers);
    state
        .check_auth_rate_limit(&source_key, now_ms)
        .map_err(|msg| ApiError::new(StatusCode::TOO_MANY_REQUESTS, "rate_limited", true, msg))?;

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
        state.record_auth_failure(&source_key, now_ms);
        return Err(ApiError::unauthorized("auth_failed", "实例认证未通过"));
    }

    if req.identity.verify_binding().is_err() {
        state.record_auth_failure(&source_key, now_ms);
        return Err(ApiError::bad_request(
            "invalid_identity",
            "设备公开身份与签名公钥绑定无效",
        ));
    }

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
    connect_info: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let now_ms = current_time_ms();
    let source_key = extract_rate_limit_source(connect_info.map(|c| c.0), &headers);
    state
        .check_auth_rate_limit(&source_key, now_ms)
        .map_err(|msg| ApiError::new(StatusCode::TOO_MANY_REQUESTS, "rate_limited", true, msg))?;

    let req: AuthFinishRequest = decode_cbor(&body, MAX_CONTROL_BODY_BYTES)?;
    let Some(challenge) = state.take_challenge(&req.challenge_id) else {
        state.record_auth_failure(&source_key, now_ms);
        return Err(ApiError::unauthorized(
            "auth_failed",
            "认证挑战不存在或已被使用",
        ));
    };

    if now_ms > challenge.expires_at_ms {
        return Err(ApiError::unauthorized("auth_expired", "认证挑战已过期"));
    }
    if req.device_id.0 != challenge.identity.device_id {
        state.record_auth_failure(&source_key, now_ms);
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

    if verify_canonical(
        &challenge.identity.signing_public_key,
        "auth-challenge",
        "device",
        &transcript,
        &req.signature.0,
    )
    .is_err()
    {
        state.record_auth_failure(&source_key, now_ms);
        return Err(ApiError::unauthorized(
            "auth_failed",
            "认证挑战签名校验失败",
        ));
    }

    let session_token = random_bytes::<16>();
    let expires_at_ms = now_ms.saturating_add(SESSION_TTL_MS);
    state.insert_session(
        session_token,
        AuthSession {
            device_id: req.device_id,
            identity: challenge.identity,
            expires_at_ms,
        },
        now_ms,
    );

    cbor_ok(
        StatusCode::OK,
        &AuthFinishResponse {
            session_token,
            expires_at_ms,
        },
    )
}

/// `POST /v1/pairing/session`：鉴权并核验邀请方归属后创建最长 10 分钟的跨网配对有限引导会话。
async fn pairing_create(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let now_ms = current_time_ms();
    let session = authenticate_headers(&state, &headers, now_ms)?;
    let req: PairingCreateRequest = decode_cbor(&body, MAX_CONTROL_BODY_BYTES)?;

    if req.ttl_ms == 0 || req.ttl_ms > MAX_PAIRING_TTL_MS {
        return Err(ApiError::bad_request(
            "invalid_ttl",
            format!("配对会话有效期必须在 1..={MAX_PAIRING_TTL_MS} 毫秒内"),
        ));
    }

    // 校验邀请方入组标识不被其他设备冒用。
    let state_for_owner = Arc::clone(&state);
    let group_id = req.group_id;
    let inviter_mid = req.inviter_membership_id;
    let dev_id = session.device_id;
    run_blocking(move || {
        state_for_owner.claim_or_verify_membership_owner(group_id, inviter_mid, dev_id, now_ms)
    })
    .await?
    .map_err(map_membership_owner_error)?;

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

/// `POST /v1/events/stage`：校验来源签名、收件人子集与存储配额后登记暂存；仅在密文不存在时签发上传令牌。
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

    let digest = req.descriptor.ciphertext_digest;
    let ciphertext_length = req.descriptor.ciphertext_length;
    let origin_group_id = req.descriptor.origin_group_id;
    let source_membership_id = req.descriptor.source_membership_id;
    let dev_id = session.device_id;
    let state_for_db = Arc::clone(&state);

    let outcome = run_blocking(move || {
        state_for_db
            .claim_or_verify_membership_owner(origin_group_id, source_membership_id, dev_id, now_ms)
            .map_err(map_membership_owner_error)?;
        state_for_db
            .storage
            .stage_event(
                &req.descriptor,
                &descriptor_cbor,
                &req.stage_targets,
                staging_expires_at_ms,
                now_ms,
            )
            .map_err(map_storage_error)
    })
    .await??;

    // 密文已存在时不再签发无用上传令牌，避免浪费令牌表配额。
    let upload_token = if outcome.blob_already_present {
        String::new()
    } else {
        state
            .issue_upload_token(digest, ciphertext_length, origin_group_id, dev_id, now_ms)
            .map_err(|msg| {
                ApiError::new(StatusCode::TOO_MANY_REQUESTS, "rate_limited", true, msg)
            })?
    };

    cbor_ok(
        StatusCode::OK,
        &StageEventResponse {
            upload_token,
            blob_already_present: outcome.blob_already_present,
            staging_expires_at_ms: outcome.staging_expires_at_ms,
        },
    )
}

/// `POST /v1/files/stage`：强制校验源端 Ed25519 签名、累计文件大小与存储配额，登记目标授权并批量签发上传凭证。
async fn files_stage(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let now_ms = current_time_ms();
    let session = authenticate_headers(&state, &headers, now_ms)?;
    let req: StageFileRequest = decode_cbor(&body, MAX_CONTROL_BODY_BYTES)?;

    // 强制校验来源设备归属与 Ed25519 签名（失败一律返回 403 invalid_signature）。
    if req.source_device_id != session.device_id
        || req.verify(&session.identity.signing_public_key).is_err()
    {
        return Err(ApiError::forbidden(
            "invalid_signature",
            "文件暂存请求的来源设备标识或 Ed25519 签名校验失败",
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

    // 预检本次请求分块合法性与去重总大小，超出上限立即快速拒绝（同 event_id 跨请求累计检查在事务内原子执行）。
    let mut seen_digests = BTreeSet::new();
    let mut req_unique_bytes: u64 = 0;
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
        if seen_digests.insert(chunk.digest) {
            req_unique_bytes = req_unique_bytes.saturating_add(u64::from(chunk.length));
        }
    }

    if req_unique_bytes > state.config.max_relay_file_bytes {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "file_too_large",
            false,
            format!(
                "文件分块总大小 {req_unique_bytes} 字节超出服务端中转上限 {} 字节",
                state.config.max_relay_file_bytes
            ),
        ));
    }

    let staging_expires_at_ms = req
        .expires_at_ms
        .min(now_ms.saturating_add(state.config.staging_retention_ms));

    let state_for_db = Arc::clone(&state);
    let event_id = req.event_id;
    let origin_group_id = req.origin_group_id;
    let dev_id = session.device_id;
    let targets = req.targets;
    let chunks_for_db = req.chunks.clone();

    let outcome = run_blocking(move || {
        state_for_db
            .storage
            .stage_file_chunks(
                event_id,
                origin_group_id,
                dev_id,
                &targets,
                &chunks_for_db,
                staging_expires_at_ms,
                now_ms,
            )
            .map_err(map_storage_error)
    })
    .await??;

    // 仅对服务端尚不存在的密文分块签发一次性上传令牌，已存在的分块标记免重复上传。
    let mut tickets = Vec::with_capacity(req.chunks.len());
    for (chunk, already_present) in req.chunks.into_iter().zip(outcome.chunk_already_present) {
        let upload_token = if already_present {
            String::new()
        } else {
            state
                .issue_upload_token(
                    chunk.digest,
                    u64::from(chunk.length),
                    origin_group_id,
                    dev_id,
                    now_ms,
                )
                .map_err(|msg| {
                    ApiError::new(StatusCode::TOO_MANY_REQUESTS, "rate_limited", true, msg)
                })?
        };
        tickets.push(StageFileUploadTicket {
            digest: chunk.digest,
            upload_token,
            already_present,
        });
    }

    cbor_ok(
        StatusCode::OK,
        &StageFileResponse {
            tickets,
            staging_expires_at_ms: outcome.staging_expires_at_ms,
        },
    )
}

/// `PUT /v1/blobs/:digest`：先零字节读取完成令牌与引用鉴权，再按 `expected_length` 流式限长读取并边读边算 SHA-256。
async fn blob_put(
    State(state): State<Arc<ServerState>>,
    Path(digest_hex): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Result<StatusCode, ApiError> {
    let now_ms = current_time_ms();

    // 1. 鉴权阶段：绝不读取任何请求体字节，未通过立即返回 400/401/403/410/413。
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

    if token_entry.expected_length > MAX_CIPHERTEXT_BYTES as u64 {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            false,
            "声明密文长度超过服务端最大限制",
        ));
    }

    // 若请求头声明的 Content-Length 已超出预期长度，直接拒收（零字节读取）。
    if let Some(cl_raw) = header_str(&headers, header::CONTENT_LENGTH.as_str()) {
        if let Ok(declared_len) = cl_raw.trim().parse::<u64>() {
            if declared_len > token_entry.expected_length {
                return Err(ApiError::new(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "payload_too_large",
                    false,
                    "上传密文字节长度超出声明上限",
                ));
            }
        }
    }

    // 校验对应任务/文件分块是否仍处于活跃引用状态，已取消或过期时拒绝写入孤儿 Blob。
    let state_for_ref = Arc::clone(&state);
    let has_active_ref = run_blocking(move || {
        state_for_ref
            .storage
            .has_active_blob_reference(&digest, now_ms)
            .map_err(map_storage_error)
    })
    .await??;
    if !has_active_ref {
        return Err(ApiError::new(
            StatusCode::GONE,
            "task_not_active",
            false,
            "关联暂存任务已取消或过期，拒绝写入孤儿密文",
        ));
    }

    // 2. 流式限长读取并边读边算 SHA-256，超出 expected_length 立即中断返回 413。
    let expected_length = token_entry.expected_length;
    let mut stream = body.into_data_stream();
    let mut buf = Vec::with_capacity((expected_length as usize).min(256 * 1024));
    let mut hasher = StreamingSha256::new();
    let mut total_read: u64 = 0;

    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res
            .map_err(|_| ApiError::bad_request("body_read_failed", "读取密文上传流失败"))?;
        total_read = total_read.saturating_add(chunk.len() as u64);
        if total_read > expected_length || total_read > MAX_CIPHERTEXT_BYTES as u64 {
            return Err(ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload_too_large",
                false,
                "上传密文流超出暂存声明长度上限",
            ));
        }
        hasher.update(&chunk);
        buf.extend_from_slice(&chunk);
    }

    if total_read != expected_length {
        return Err(ApiError::bad_request(
            "length_mismatch",
            "上传密文字节长度与暂存描述符声明不一致",
        ));
    }
    if hasher.finalize() != digest.0 {
        return Err(ApiError::bad_request(
            "digest_mismatch",
            "上传密文 SHA-256 摘要校验失败",
        ));
    }

    // 3. 在 spawn_blocking 内原子复核活跃引用并落盘密文，杜绝并发取消导致的孤儿密文。
    let state_for_write = Arc::clone(&state);
    let group_id = token_entry.group_id;
    let write_now_ms = current_time_ms();
    run_blocking(move || {
        state_for_write
            .storage
            .put_blob_if_referenced(&digest, group_id, &buf, write_now_ms)
            .map_err(map_storage_error)
    })
    .await??;

    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v1/backfill`：校验会话与 `target_membership_id` 归属后分页返回待补收密文描述符。
async fn backfill_list(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let now_ms = current_time_ms();
    let session = authenticate_headers(&state, &headers, now_ms)?;
    let req: BackfillQueryRequest = decode_cbor(&body, MAX_CONTROL_BODY_BYTES)?;

    if req.limit == 0 || req.limit > MAX_BACKFILL_PAGE_LIMIT {
        return Err(ApiError::bad_request(
            "invalid_limit",
            format!("分页大小 limit 必须在 1..={MAX_BACKFILL_PAGE_LIMIT} 之间"),
        ));
    }

    let state_for_db = Arc::clone(&state);
    let dev_id = session.device_id;
    let (items, has_more) = run_blocking(move || {
        state_for_db
            .verify_membership_owner_if_bound(req.target_membership_id, None, dev_id)
            .map_err(map_membership_owner_error)?;
        state_for_db
            .storage
            .query_backfill(req.target_membership_id, req.after_seq, req.limit, now_ms)
            .map_err(map_storage_error)
    })
    .await??;

    cbor_ok(StatusCode::OK, &BackfillQueryResponse { items, has_more })
}

/// `GET /v1/blobs/:digest`：校验会话、`target_membership_id` 设备归属与下载权限后返回密文流。
async fn blob_get(
    State(state): State<Arc<ServerState>>,
    Path(digest_hex): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now_ms = current_time_ms();
    let session = authenticate_headers(&state, &headers, now_ms)?;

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

    let state_for_db = Arc::clone(&state);
    let dev_id = session.device_id;
    let blob_bytes = run_blocking(move || {
        state_for_db
            .verify_membership_owner_if_bound(target_membership_id, None, dev_id)
            .map_err(map_membership_owner_error)?;

        let allowed = state_for_db
            .storage
            .verify_blob_download_access(target_membership_id, event_id, digest, now_ms)
            .map_err(map_storage_error)?;
        if !allowed {
            return Err(ApiError::forbidden(
                "access_denied",
                "当前目标入组身份无权下载该事件密文",
            ));
        }

        state_for_db
            .storage
            .get_blob(&digest)
            .map_err(map_storage_error)
    })
    .await??;

    Ok((
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/octet-stream")],
        blob_bytes,
    )
        .into_response())
}

/// `POST /v1/receipts`：校验目标签名回执时效、归属与签名，完成对应暂存任务并尝试在线转发给来源端。
async fn submit_receipt(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let now_ms = current_time_ms();
    let session = authenticate_headers(&state, &headers, now_ms)?;
    let receipt: SignedReceipt = decode_cbor(&body, MAX_CONTROL_BODY_BYTES)?;

    let state_for_db = Arc::clone(&state);
    let receipt_for_db = receipt.clone();
    run_blocking(move || {
        verify_signed_receipt(&state_for_db, &session, &receipt_for_db, now_ms)?;
        state_for_db
            .storage
            .complete_staged_task(receipt_for_db.event_id, receipt_for_db.target_membership_id)
            .map_err(map_storage_error)?;
        Ok::<(), ApiError>(())
    })
    .await??;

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

/// `POST /v1/cancel`：校验精确取消指令签名与归属绑定，终止对应暂存任务与文件分块授权并尝试在线转发。
async fn submit_cancel(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let now_ms = current_time_ms();
    let session = authenticate_headers(&state, &headers, now_ms)?;
    let cancel: SignedCancel = decode_cbor(&body, MAX_CONTROL_BODY_BYTES)?;

    let state_for_db = Arc::clone(&state);
    let cancel_for_db = cancel.clone();
    let canceled_staged_tasks = run_blocking(move || {
        verify_signed_cancel(&state_for_db, &session, &cancel_for_db, now_ms)?;
        state_for_db
            .storage
            .cancel_staged_task(cancel_for_db.event_id, cancel_for_db.target_membership_id)
            .map_err(map_storage_error)
    })
    .await??;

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

/// 校验目标签发回执的会话归属、`target_membership_id` 绑定、时效、签名与暂存任务绑定（HTTP 与 WebSocket 复用）。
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

    // 校验目标入组标识归属，彻底阻止第三者伪造回执删除他人离线任务。
    state
        .verify_membership_owner_if_bound(
            receipt.target_membership_id,
            Some(receipt.origin_group_id),
            session.device_id,
        )
        .map_err(map_membership_owner_error)?;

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

/// 校验精确取消指令的签名、发起方会话归属与暂存任务绑定（HTTP 与 WebSocket 复用）。
pub(crate) fn verify_signed_cancel(
    state: &ServerState,
    session: &AuthSession,
    cancel: &SignedCancel,
    now_ms: u64,
) -> Result<(), ApiError> {
    // 严格使用当前认证会话的设备公钥验签，确保签名发起方即为 session.device_id。
    cancel
        .verify(&session.identity.signing_public_key, now_ms)
        .map_err(|e| ApiError::bad_request("invalid_cancel", format!("取消指令校验失败: {e}")))?;

    match cancel.reason {
        CancelReason::SourceCancel => {
            state
                .verify_membership_owner_if_bound(
                    cancel.source_membership_id,
                    Some(cancel.origin_group_id),
                    session.device_id,
                )
                .map_err(map_membership_owner_error)?;
        }
        CancelReason::RecipientReject => {
            // 拒绝第三者冒充接收方取消他人离线任务。
            state
                .verify_membership_owner_if_bound(
                    cancel.target_membership_id,
                    Some(cancel.origin_group_id),
                    session.device_id,
                )
                .map_err(map_membership_owner_error)?;
        }
    }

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
    } else if cancel.reason == CancelReason::SourceCancel {
        // 若仅存在文件分块暂存记录，同样校验发起 SourceCancel 的设备与组一致。
        if let Some((file_group, file_source_dev)) = state
            .storage
            .find_staged_file_owner(cancel.event_id, cancel.target_membership_id)
            .map_err(map_storage_error)?
        {
            if cancel.origin_group_id != file_group || session.device_id != file_source_dev {
                return Err(ApiError::forbidden(
                    "access_denied",
                    "仅原始来源设备可取消对应文件暂存任务",
                ));
            }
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

/// 解析十六进制会话令牌并核对有效性。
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

/// 提取认证限流来源标识：直连公网取对端 IP 防止伪造头绕过，仅回环反代或无 `ConnectInfo` 时读取代理头。
fn extract_rate_limit_source(connect_addr: Option<SocketAddr>, headers: &HeaderMap) -> String {
    let trust_proxy_headers = connect_addr.map_or(true, |addr| addr.ip().is_loopback());
    if trust_proxy_headers {
        if let Some(real_ip) = header_str(headers, "x-real-ip")
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= 64 && s.is_ascii())
        {
            return real_ip.to_string();
        }
        if let Some(first_xff) = header_str(headers, "x-forwarded-for")
            .and_then(|v| v.split(',').next())
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= 64 && s.is_ascii())
        {
            return first_xff.to_string();
        }
    }
    connect_addr
        .map(|addr| addr.ip().to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

/// 将阻塞型 SQLite / 文件 I/O 调度到 Tokio 专用阻塞线程池，避免阻塞异步工作线程。
async fn run_blocking<F, R>(f: F) -> Result<R, ApiError>
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| ApiError::internal("服务端后台存储任务执行失败"))
}

/// 将入组身份归属校验错误映射为统一 HTTP 错误响应。
pub(crate) fn map_membership_owner_error(err: MembershipOwnerError) -> ApiError {
    match err {
        MembershipOwnerError::HijackDenied => ApiError::forbidden(
            "membership_hijack_denied",
            "该入组身份已归属其他设备，拒绝越权绑定或访问",
        ),
        MembershipOwnerError::StorageFailure => ApiError::internal("校验入组身份归属失败"),
    }
}

/// 将存储层错误映射为统一 HTTP 错误响应。
fn map_storage_error(err: StorageError) -> ApiError {
    match err {
        StorageError::QuotaFull(msg) => {
            ApiError::new(StatusCode::INSUFFICIENT_STORAGE, "quota_full", true, msg)
        }
        StorageError::FileTooLarge {
            total_bytes,
            max_bytes,
        } => ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "file_too_large",
            false,
            format!("文件分块累计大小 {total_bytes} 字节超出服务端中转上限 {max_bytes} 字节"),
        ),
        StorageError::EventOwnershipConflict(msg) => ApiError::forbidden("access_denied", msg),
        StorageError::TaskNotActive => ApiError::new(
            StatusCode::GONE,
            "task_not_active",
            false,
            "关联暂存任务已取消或过期，拒绝写入孤儿密文",
        ),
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

/// 零额外依赖的流式 SHA-256 增量摘要器（FIPS 180-4），用于在流式读取上传密文时边读边算摘要。
struct StreamingSha256 {
    state: [u32; 8],
    block: [u8; 64],
    block_len: usize,
    total_bytes: u64,
}

impl StreamingSha256 {
    /// 标准 SHA-256 初始哈希向量。
    const INIT: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    /// 标准 SHA-256 64 轮压缩常量。
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    /// 创建新的流式 SHA-256 计算上下文。
    fn new() -> Self {
        Self {
            state: Self::INIT,
            block: [0u8; 64],
            block_len: 0,
            total_bytes: 0,
        }
    }

    /// 向哈希上下文喂入一段任意长度的流式字节切片。
    fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.saturating_add(data.len() as u64);

        if self.block_len > 0 {
            let take = (64 - self.block_len).min(data.len());
            self.block[self.block_len..self.block_len + take].copy_from_slice(&data[..take]);
            self.block_len += take;
            data = &data[take..];
            if self.block_len == 64 {
                let block = self.block;
                self.compress(&block);
                self.block_len = 0;
            }
        }

        while data.len() >= 64 {
            let mut chunk = [0u8; 64];
            chunk.copy_from_slice(&data[..64]);
            self.compress(&chunk);
            data = &data[64..];
        }

        if !data.is_empty() {
            self.block[..data.len()].copy_from_slice(data);
            self.block_len = data.len();
        }
    }

    /// 补齐填充位并输出最终 32 字节 SHA-256 摘要。
    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_bytes.wrapping_mul(8);
        self.block[self.block_len] = 0x80;
        self.block_len += 1;

        if self.block_len > 56 {
            self.block[self.block_len..64].fill(0);
            let block = self.block;
            self.compress(&block);
            self.block.fill(0);
        } else {
            self.block[self.block_len..56].fill(0);
        }

        self.block[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.block;
        self.compress(&block);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    /// 执行单个 64 字节分块的 SHA-256 压缩函数。
    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for (&k_i, &w_i) in Self::K.iter().zip(w.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(k_i)
                .wrapping_add(w_i);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streaming_sha256_matches_zclip_crypto_across_boundaries() {
        let cases: Vec<Vec<u8>> = vec![
            vec![],
            b"abc".to_vec(),
            vec![0x5Au8; 55],
            vec![0x5Au8; 56],
            vec![0x5Au8; 63],
            vec![0x5Au8; 64],
            vec![0x5Au8; 65],
            vec![0xA5u8; 128],
            (0..5000).map(|i| (i % 251) as u8).collect(),
        ];

        for data in cases {
            let expected = zclip_crypto::sha256(&data);
            // 按不规则切片大小增量喂入，验证与一次性 sha256 完全一致。
            let mut hasher = StreamingSha256::new();
            let mut pos = 0;
            let steps = [1usize, 7, 13, 64, 3, 129, 257];
            let mut step_idx = 0;
            while pos < data.len() {
                let end = (pos + steps[step_idx % steps.len()]).min(data.len());
                hasher.update(&data[pos..end]);
                pos = end;
                step_idx += 1;
            }
            assert_eq!(hasher.finalize(), expected, "len={} 摘要不一致", data.len());
        }
    }
}
