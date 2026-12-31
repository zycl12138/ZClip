//! 服务端 HTTP 路由、零信任双向认证、全量 PoP MAC 鉴权、流式磁盘密文校验与核心业务处理模块。
//!
//! 严格复用 `zclip_protocol::relay::*` 路径常量、请求头常量与 DTO 契约，
//! 并暴露 [`build_router`] 供生产启动与集成测试直接复用。
//! 所有 SQLite 与磁盘文件 I/O 均通过 `tokio::task::spawn_blocking` 执行，绝不阻塞异步工作线程。

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{BufWriter, Cursor, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Request, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use futures_util::StreamExt;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tower_http::trace::TraceLayer;
use zclip_crypto::auth::{
    compute_extra_headers_digest, constant_time_eq_bytes, derive_relay_auth_keys,
    hash_relay_credential, verify_credential_proof, verify_request_pop_mac, EphemeralX25519Key,
};
use zclip_crypto::canonical::to_canonical_cbor;
use zclip_crypto::signing::{sign_canonical, verify_canonical};
use zclip_crypto::{random_bytes, sha256, Zeroizing};
use zclip_protocol::delivery::{CancelReason, ReceiptPhase, SignedCancel, SignedReceipt};
use zclip_protocol::relay::{
    blob_path, AuthBeginRequest, AuthBeginResponse, AuthChallengeTranscript, AuthCredentialKind,
    AuthFinishRequest, AuthFinishResponse, BackfillQueryRequest, BackfillQueryResponse,
    CancelAckResponse, PairingCreateRequest, PairingCreateResponse, PairingExchangeRequest,
    PairingExchangeResponse, ReceiptAckResponse, RelayErrorEnvelope, RelayWsFrame,
    ServerAuthChallengeTranscript, ServerCapabilities, StageEventRequest, StageEventResponse,
    StageFileRequest, StageFileResponse, StageFileUploadTicket, CONTENT_TYPE_CBOR, HEADER_EVENT_ID,
    HEADER_POP_MAC, HEADER_POP_TIMESTAMP, HEADER_PROXY_AUTH, HEADER_SESSION_TOKEN,
    HEADER_TARGET_MEMBERSHIP, HEADER_UPLOAD_TOKEN, PATH_AUTH_BEGIN, PATH_AUTH_FINISH,
    PATH_BACKFILL_LIST, PATH_BLOBS_PREFIX, PATH_CANCEL, PATH_EVENTS_STAGE, PATH_FILES_STAGE,
    PATH_HEALTHZ, PATH_PAIRING_CREATE, PATH_PAIRING_EXCHANGE, PATH_RECEIPTS, PATH_WS,
    POP_CLOCK_SKEW_WINDOW_MS,
};
use zclip_protocol::types::{
    DeviceId, Digest32, EventId, GroupId, MembershipId, OperationId, Signature64,
    MAX_CIPHERTEXT_BYTES, MAX_CONTROL_TTL_MS, MAX_EVENT_TARGETS, PROTOCOL_VERSION,
};

use crate::config::{AuthMode, ServerConfig};
use crate::state::{
    current_time_ms, AuthSession, MembershipOwnerError, PairingExchangeError, PairingGrantError,
    PendingChallenge, ServerState, CHALLENGE_TTL_MS, MAX_PAIRING_PAYLOAD_BYTES, MAX_PAIRING_TTL_MS,
    SESSION_TTL_MS,
};
use crate::storage::{DeviceAllowStatus, StorageError};
use crate::ws;

/// 控制面 HTTP 请求体硬上限（256 KiB，防止恶意超大控制包耗尽内存）。
const MAX_CONTROL_BODY_BYTES: usize = 256 * 1024;
/// 离线补收单页允许的最大条数。
const MAX_BACKFILL_PAGE_LIMIT: usize = 100;
/// 单次跨网文件分块暂存登记允许携带的最大加密分块数量。
const MAX_STAGE_FILE_CHUNKS: usize = 2048;
/// 磁盘流式上传单块落盘缓冲大小（64 KiB，将单次大文件上传内存峰值严格控制在百 KiB 级）。
const STREAMING_DISK_CHUNK_BYTES: usize = 64 * 1024;

/// `/healthz` 最小化健康检查 JSON 响应结构（不暴露任何内部计数、协议或网络拓扑）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthResponse {
    /// 服务状态固定为 `"ok"`。
    pub status: String,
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

    /// 401 认证、会话或 PoP MAC 校验失败。
    pub fn unauthorized(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, code, false, message)
    }

    /// 403 越权访问、设备已吊销或身份绑定不匹配。
    pub fn forbidden(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, code, false, message)
    }

    /// 429 请求触发限流或渐进封禁。
    pub fn rate_limited(message: impl Into<String>) -> Self {
        Self::new(StatusCode::TOO_MANY_REQUESTS, "rate_limited", true, message)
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

/// 构造完整 `axum::Router`，涵盖最小化健康检查、全量 `/v1/*` 业务端点与 WebSocket 中转通道。
pub fn build_router(state: Arc<ServerState>) -> Router {
    let health_route = Router::new().route(PATH_HEALTHZ, get(healthz));

    let v1_control_routes = Router::new()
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

    // Blob 上传在读取请求体前先完成 PoP MAC 与一次性令牌鉴权，随后以 64 KiB 流式落盘。
    let blob_path_pattern = format!("{PATH_BLOBS_PREFIX}/:digest");
    let v1_blob_routes = Router::new().route(&blob_path_pattern, put(blob_put).get(blob_get));

    // 所有 /v1/* 路由统一挂载 Origin 硬拦截中间件，杜绝浏览器跨域、CSWSH 与 DNS Rebinding。
    let v1_routes = Router::new()
        .merge(v1_control_routes)
        .merge(v1_blob_routes)
        .layer(middleware::from_fn(reject_browser_origin_middleware));

    // Trace 仅记录 HTTP 方法与路径（剔除查询参数与请求头，避免泄露任何凭据或反代密钥）。
    let trace_layer = TraceLayer::new_for_http().make_span_with(|req: &axum::http::Request<_>| {
        tracing::info_span!(
            "http_request",
            method = %req.method(),
            path = %req.uri().path()
        )
    });

    Router::new()
        .merge(health_route)
        .merge(v1_routes)
        .layer(trace_layer)
        .with_state(state)
}

/// 全局 `/v1/*` 中间件：硬拒携带 `Origin` 请求头的浏览器跨域与 CSWSH 请求。
async fn reject_browser_origin_middleware(req: Request, next: Next) -> Response {
    if req.headers().contains_key(header::ORIGIN) {
        return ApiError::forbidden(
            "origin_forbidden",
            "禁止携带 Origin 请求头的浏览器跨域或 CSWSH 请求",
        )
        .into_response();
    }
    next.run(req).await
}

/// `GET /healthz`：仅返回最小化存活响应 `{"status":"ok"}`，不查询数据库亦不暴露任何内部元数据。
async fn healthz() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok".to_string(),
    })
}

/// `POST /v1/auth/begin`：执行 1-RTT X25519 密钥协商与服务端长期 Ed25519 挑战签名（零明文凭据上线路）。
async fn auth_begin(
    State(state): State<Arc<ServerState>>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let now_ms = current_time_ms();
    let client_ip = extract_real_client_ip(&state.config, connect_info.map(|c| c.0), &headers);

    if let Some(retry_after_ms) = state.check_ip_banned_or_rate_limited(&client_ip, now_ms) {
        state.record_auth_failure(&client_ip, now_ms);
        tracing::warn!(
            audit_event = "auth_begin_rate_limited",
            client_ip = %client_ip,
            retry_after_ms,
            "拦截到触发限流或渐进封禁的认证开始请求"
        );
        return Err(ApiError::rate_limited(
            "认证尝试过于频繁或已被临时封禁，请稍后重试",
        ));
    }

    let req: AuthBeginRequest = decode_cbor(&body, MAX_CONTROL_BODY_BYTES)?;
    if req.protocol != PROTOCOL_VERSION {
        return Err(ApiError::new(
            StatusCode::UPGRADE_REQUIRED,
            "version_incompatible",
            false,
            format!("仅支持协议版本 {PROTOCOL_VERSION}"),
        ));
    }

    if req.identity.verify_binding().is_err() {
        state.record_auth_failure(&client_ip, now_ms);
        return Err(ApiError::bad_request(
            "invalid_identity",
            "设备公开身份与签名公钥绑定无效",
        ));
    }

    let device_id = DeviceId(req.identity.device_id);
    let device_short = short_device_hex(&device_id);

    // 提前查库拒绝已被管理员吊销的设备，避免无谓的椭圆曲线协商开销。
    let state_for_db = Arc::clone(&state);
    let existing = run_blocking(move || state_for_db.storage.get_device_record(device_id))
        .await?
        .map_err(map_storage_error)?;
    if existing.is_some_and(|r| r.status == DeviceAllowStatus::Revoked) {
        tracing::warn!(
            audit_event = "auth_begin_device_revoked",
            client_ip = %client_ip,
            device_short = %device_short,
            "已吊销设备尝试重新认证，已阻断"
        );
        return Err(ApiError::forbidden(
            "device_revoked",
            "当前设备已被服务端管理员吊销，禁止接入",
        ));
    }

    let server_eph = EphemeralX25519Key::generate();
    let server_eph_pub = server_eph.public_bytes();
    let shared_secret = match server_eph.diffie_hellman(&req.client_eph_pub) {
        Ok(secret) => secret,
        Err(_) => {
            state.record_auth_failure(&client_ip, now_ms);
            return Err(ApiError::bad_request(
                "invalid_ephemeral_key",
                "客户端临时 X25519 公钥非法或为低阶点",
            ));
        }
    };

    let challenge_id = random_bytes::<16>();
    let server_nonce = random_bytes::<32>();
    let expires_at_ms = now_ms.saturating_add(CHALLENGE_TTL_MS);
    let server_identity_pub = state.server_identity().public_key_bytes();

    let auth_keys = derive_relay_auth_keys(
        &shared_secret,
        &challenge_id,
        &req.client_nonce,
        &server_nonce,
        &req.client_eph_pub,
        &server_eph_pub,
        &req.identity.device_id,
        &server_identity_pub,
    )
    .map_err(|_| ApiError::internal("派生握手会话密钥失败"))?;

    let server_transcript = ServerAuthChallengeTranscript {
        protocol: PROTOCOL_VERSION.to_string(),
        challenge_id,
        client_nonce: req.client_nonce,
        server_nonce,
        client_eph_pub: req.client_eph_pub,
        server_eph_pub,
        device_id,
        server_identity_pub,
        issued_at_ms: now_ms,
        expires_at_ms,
    };
    let server_sig = sign_canonical(
        &state.server_identity().signing_key(),
        "auth-challenge",
        "server",
        &server_transcript,
    )
    .map_err(|_| ApiError::internal("签署服务端挑战失败"))?;

    state
        .insert_challenge(
            challenge_id,
            PendingChallenge {
                identity: req.identity,
                client_nonce: req.client_nonce,
                server_nonce,
                client_eph_pub: req.client_eph_pub,
                server_eph_pub,
                server_identity_pub,
                auth_keys,
                issued_at_ms: now_ms,
                expires_at_ms,
            },
            now_ms,
        )
        .map_err(ApiError::rate_limited)?;

    cbor_ok(
        StatusCode::OK,
        &AuthBeginResponse {
            challenge_id,
            server_nonce,
            server_eph_pub,
            server_identity_pub,
            issued_at_ms: now_ms,
            expires_at_ms,
            server_signature: Signature64(server_sig),
        },
    )
}

/// 认证第二步设备准入评估结果。
enum AdmissionDecision {
    /// 准入通过，附带是否已入持久白名单标记与脱敏审计事件名。
    Allowed {
        device_enrolled: bool,
        audit_event: &'static str,
    },
    /// 设备已被吊销。
    Revoked,
    /// 白名单模式下未授权设备且未提供注册码/配对票据。
    NotEnrolled,
    /// 配对自动准入功能已被服务端配置禁用。
    PairingEnrollDisabled,
    /// 零明文凭据证明无效、已过期、已用尽或已被其他设备领用。
    CredentialFailed(&'static str),
}

/// `POST /v1/auth/finish`：核验信道绑定 Ed25519 挑战签名、执行零明文准入判定并签发会话标识与能力元数据。
async fn auth_finish(
    State(state): State<Arc<ServerState>>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let now_ms = current_time_ms();
    let client_ip = extract_real_client_ip(&state.config, connect_info.map(|c| c.0), &headers);

    if let Some(retry_after_ms) = state.check_ip_banned_or_rate_limited(&client_ip, now_ms) {
        state.record_auth_failure(&client_ip, now_ms);
        tracing::warn!(
            audit_event = "auth_finish_rate_limited",
            client_ip = %client_ip,
            retry_after_ms,
            "拦截到触发限流或渐进封禁的认证完成请求"
        );
        return Err(ApiError::rate_limited(
            "认证尝试过于频繁或已被临时封禁，请稍后重试",
        ));
    }

    let req: AuthFinishRequest = decode_cbor(&body, MAX_CONTROL_BODY_BYTES)?;
    let device_short = short_device_hex(&req.device_id);

    let Some(challenge) = state.take_challenge(&req.challenge_id) else {
        state.record_auth_failure(&client_ip, now_ms);
        return Err(ApiError::unauthorized(
            "auth_failed",
            "认证挑战不存在或已被使用",
        ));
    };

    if now_ms > challenge.expires_at_ms {
        return Err(ApiError::unauthorized("auth_expired", "认证挑战已过期"));
    }
    if req.device_id.0 != challenge.identity.device_id {
        state.record_auth_failure(&client_ip, now_ms);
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
        client_eph_pub: challenge.client_eph_pub,
        server_eph_pub: challenge.server_eph_pub,
        device_id: req.device_id,
        server_identity_pub: challenge.server_identity_pub,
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
        state.record_auth_failure(&client_ip, now_ms);
        tracing::warn!(
            audit_event = "auth_signature_failed",
            client_ip = %client_ip,
            device_short = %device_short,
            "设备挑战签名验签失败"
        );
        return Err(ApiError::unauthorized(
            "auth_failed",
            "认证挑战签名校验失败",
        ));
    }

    let proof_opt: Option<[u8; 32]> = match (&req.credential_kind, &req.credential_proof) {
        (AuthCredentialKind::None, _) => None,
        (_, Some(bytes)) if bytes.len() == 32 => {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(bytes);
            Some(arr)
        }
        _ => {
            state.record_auth_failure(&client_ip, now_ms);
            return Err(ApiError::unauthorized(
                "auth_failed",
                "缺少合法的 32 字节零明文准入证明",
            ));
        }
    };

    let sanitized_label: String = req
        .device_label
        .as_deref()
        .unwrap_or("")
        .trim()
        .chars()
        .take(64)
        .collect();

    let state_for_admission = Arc::clone(&state);
    let device_id = req.device_id;
    let signing_pub = challenge.identity.signing_public_key;
    let auth_proof_key = challenge.auth_keys.auth_proof_key;
    let cred_kind = req.credential_kind.clone();

    let decision = run_blocking(move || {
        evaluate_device_admission(
            &state_for_admission,
            device_id,
            signing_pub,
            &auth_proof_key,
            &cred_kind,
            proof_opt.as_ref(),
            &sanitized_label,
            now_ms,
        )
    })
    .await?
    .map_err(map_storage_error)?;

    let (device_enrolled, audit_event) = match decision {
        AdmissionDecision::Allowed {
            device_enrolled,
            audit_event,
        } => (device_enrolled, audit_event),
        AdmissionDecision::Revoked => {
            tracing::warn!(
                audit_event = "auth_denied_revoked",
                client_ip = %client_ip,
                device_short = %device_short,
                "已吊销设备认证被拦截"
            );
            return Err(ApiError::forbidden(
                "device_revoked",
                "当前设备已被服务端管理员吊销，禁止接入",
            ));
        }
        AdmissionDecision::NotEnrolled => {
            state.record_auth_failure(&client_ip, now_ms);
            tracing::warn!(
                audit_event = "auth_denied_not_enrolled",
                client_ip = %client_ip,
                device_short = %device_short,
                "白名单模式下未授权设备认证被拒"
            );
            return Err(ApiError::forbidden(
                "device_not_enrolled",
                "当前设备尚未加入服务端白名单，请提供一次性注册码或跨网配对准入票据",
            ));
        }
        AdmissionDecision::PairingEnrollDisabled => {
            state.record_auth_failure(&client_ip, now_ms);
            return Err(ApiError::forbidden(
                "pairing_enroll_disabled",
                "服务端已禁用跨网配对自动准入功能",
            ));
        }
        AdmissionDecision::CredentialFailed(reason) => {
            state.record_auth_failure(&client_ip, now_ms);
            tracing::warn!(
                audit_event = "auth_credential_failed",
                client_ip = %client_ip,
                device_short = %device_short,
                "设备零明文准入凭据证明校验失败"
            );
            return Err(ApiError::unauthorized("auth_failed", reason));
        }
    };

    state.record_auth_success(&client_ip);

    let session_token = random_bytes::<16>();
    let expires_at_ms = now_ms.saturating_add(SESSION_TTL_MS);
    state.insert_session(
        session_token,
        AuthSession {
            device_id: req.device_id,
            identity: challenge.identity,
            session_mac_key: Zeroizing::new(challenge.auth_keys.session_mac_key),
            expires_at_ms,
        },
        now_ms,
    );

    tracing::info!(
        audit_event,
        client_ip = %client_ip,
        device_short = %device_short,
        auth_mode = state.config.auth_mode.as_str(),
        device_enrolled,
        "设备零信任认证通过并签发会话"
    );

    let server_capabilities = ServerCapabilities {
        max_relay_file_bytes: state.config.max_relay_file_bytes,
        udp_stun_addr: state.udp_stun_addr(),
        auth_mode: state.config.auth_mode.as_str().to_string(),
        device_enrolled,
    };

    cbor_ok(
        StatusCode::OK,
        &AuthFinishResponse {
            session_token,
            expires_at_ms,
            server_capabilities,
        },
    )
}

/// 按当前鉴权模式、白名单表、一次性注册码、实例密码（含旧过渡密码）及跨网配对票据评估设备准入资格。
#[allow(clippy::too_many_arguments)]
fn evaluate_device_admission(
    state: &ServerState,
    device_id: DeviceId,
    signing_pub: [u8; 32],
    auth_proof_key: &[u8; 32],
    cred_kind: &AuthCredentialKind,
    proof_opt: Option<&[u8; 32]>,
    device_label: &str,
    now_ms: u64,
) -> Result<AdmissionDecision, StorageError> {
    let existing = state.storage.get_device_record(device_id)?;
    if let Some(ref rec) = existing {
        if rec.status == DeviceAllowStatus::Revoked {
            return Ok(AdmissionDecision::Revoked);
        }
    }
    let is_already_allowed = existing
        .as_ref()
        .is_some_and(|r| r.status == DeviceAllowStatus::Active);

    match state.config.auth_mode {
        AuthMode::Allowlist => {
            if is_already_allowed {
                state
                    .storage
                    .touch_device_and_sync_key(device_id, signing_pub, now_ms)?;
                return Ok(AdmissionDecision::Allowed {
                    device_enrolled: true,
                    audit_event: "auth_allowlist_pass",
                });
            }
            match cred_kind {
                AuthCredentialKind::None => Ok(AdmissionDecision::NotEnrolled),
                AuthCredentialKind::SecretProof => {
                    let Some(proof) = proof_opt else {
                        return Ok(AdmissionDecision::CredentialFailed("缺少一次性注册码证明"));
                    };
                    if try_consume_enrollment_token(
                        state,
                        auth_proof_key,
                        proof,
                        device_id,
                        signing_pub,
                        device_label,
                        now_ms,
                    )? {
                        Ok(AdmissionDecision::Allowed {
                            device_enrolled: true,
                            audit_event: "device_enrolled_by_token",
                        })
                    } else {
                        Ok(AdmissionDecision::CredentialFailed(
                            "一次性注册码无效、已过期或已被使用",
                        ))
                    }
                }
                AuthCredentialKind::PairingGrant { pairing_id } => {
                    if !state.config.allow_peer_invite_enroll {
                        return Ok(AdmissionDecision::PairingEnrollDisabled);
                    }
                    let Some(proof) = proof_opt else {
                        return Ok(AdmissionDecision::CredentialFailed("缺少配对准入票据证明"));
                    };
                    match state.verify_and_claim_pairing_grant(
                        *pairing_id,
                        auth_proof_key,
                        proof,
                        device_id,
                        now_ms,
                    ) {
                        Ok(()) => {
                            state.storage.upsert_allowed_device(
                                device_id,
                                signing_pub,
                                device_label,
                                now_ms,
                            )?;
                            Ok(AdmissionDecision::Allowed {
                                device_enrolled: true,
                                audit_event: "device_enrolled_by_pairing_grant",
                            })
                        }
                        Err(PairingGrantError::AlreadyClaimed) => {
                            Ok(AdmissionDecision::CredentialFailed(
                                "该配对会话的自动准入名额已被其他设备领用",
                            ))
                        }
                        Err(_) => Ok(AdmissionDecision::CredentialFailed(
                            "跨网配对自动准入票据无效或已过期",
                        )),
                    }
                }
            }
        }
        AuthMode::Hybrid => {
            if is_already_allowed {
                state
                    .storage
                    .touch_device_and_sync_key(device_id, signing_pub, now_ms)?;
                return Ok(AdmissionDecision::Allowed {
                    device_enrolled: true,
                    audit_event: "auth_hybrid_allowlist_pass",
                });
            }
            match cred_kind {
                AuthCredentialKind::None => Ok(AdmissionDecision::CredentialFailed(
                    "新设备首次接入需提供实例密码或注册码证明",
                )),
                AuthCredentialKind::SecretProof => {
                    let Some(proof) = proof_opt else {
                        return Ok(AdmissionDecision::CredentialFailed("缺少凭据证明"));
                    };
                    if try_consume_enrollment_token(
                        state,
                        auth_proof_key,
                        proof,
                        device_id,
                        signing_pub,
                        device_label,
                        now_ms,
                    )? {
                        return Ok(AdmissionDecision::Allowed {
                            device_enrolled: true,
                            audit_event: "device_enrolled_by_token",
                        });
                    }
                    if verify_instance_password_proof(&state.config, auth_proof_key, proof) {
                        state.storage.upsert_allowed_device(
                            device_id,
                            signing_pub,
                            device_label,
                            now_ms,
                        )?;
                        return Ok(AdmissionDecision::Allowed {
                            device_enrolled: true,
                            audit_event: "device_enrolled_by_password",
                        });
                    }
                    Ok(AdmissionDecision::CredentialFailed(
                        "实例密码或注册码校验未通过",
                    ))
                }
                AuthCredentialKind::PairingGrant { pairing_id } => {
                    if !state.config.allow_peer_invite_enroll {
                        return Ok(AdmissionDecision::PairingEnrollDisabled);
                    }
                    let Some(proof) = proof_opt else {
                        return Ok(AdmissionDecision::CredentialFailed("缺少配对准入票据证明"));
                    };
                    match state.verify_and_claim_pairing_grant(
                        *pairing_id,
                        auth_proof_key,
                        proof,
                        device_id,
                        now_ms,
                    ) {
                        Ok(()) => {
                            state.storage.upsert_allowed_device(
                                device_id,
                                signing_pub,
                                device_label,
                                now_ms,
                            )?;
                            Ok(AdmissionDecision::Allowed {
                                device_enrolled: true,
                                audit_event: "device_enrolled_by_pairing_grant",
                            })
                        }
                        Err(PairingGrantError::AlreadyClaimed) => {
                            Ok(AdmissionDecision::CredentialFailed(
                                "该配对会话的自动准入名额已被其他设备领用",
                            ))
                        }
                        Err(_) => Ok(AdmissionDecision::CredentialFailed(
                            "跨网配对自动准入票据无效或已过期",
                        )),
                    }
                }
            }
        }
        AuthMode::Password => match cred_kind {
            AuthCredentialKind::SecretProof => {
                let Some(proof) = proof_opt else {
                    return Ok(AdmissionDecision::CredentialFailed("缺少实例密码证明"));
                };
                if verify_instance_password_proof(&state.config, auth_proof_key, proof) {
                    if is_already_allowed {
                        state.storage.touch_device_last_seen(device_id, now_ms)?;
                    }
                    Ok(AdmissionDecision::Allowed {
                        device_enrolled: is_already_allowed,
                        audit_event: "auth_password_pass",
                    })
                } else {
                    Ok(AdmissionDecision::CredentialFailed("实例认证未通过"))
                }
            }
            AuthCredentialKind::PairingGrant { pairing_id } => {
                if !state.config.allow_peer_invite_enroll {
                    return Ok(AdmissionDecision::PairingEnrollDisabled);
                }
                let Some(proof) = proof_opt else {
                    return Ok(AdmissionDecision::CredentialFailed("缺少配对准入票据证明"));
                };
                match state.verify_and_claim_pairing_grant(
                    *pairing_id,
                    auth_proof_key,
                    proof,
                    device_id,
                    now_ms,
                ) {
                    Ok(()) => Ok(AdmissionDecision::Allowed {
                        device_enrolled: is_already_allowed,
                        audit_event: "auth_password_pairing_grant_pass",
                    }),
                    Err(_) => Ok(AdmissionDecision::CredentialFailed(
                        "跨网配对自动准入票据无效或已过期",
                    )),
                }
            }
            AuthCredentialKind::None => Ok(AdmissionDecision::CredentialFailed(
                "纯密码模式必须提供实例密码证明",
            )),
        },
    }
}

/// 校验零明文实例密码证明（支持轮换过渡期新旧两把密码）。
fn verify_instance_password_proof(
    config: &ServerConfig,
    auth_proof_key: &[u8; 32],
    proof: &[u8; 32],
) -> bool {
    if !config.instance_password.is_empty() {
        let current_hash = hash_relay_credential(&config.instance_password);
        if verify_credential_proof(auth_proof_key, &current_hash, proof) {
            return true;
        }
    }
    if let Some(ref prev) = config.instance_password_previous {
        if !prev.is_empty() {
            let prev_hash = hash_relay_credential(prev);
            if verify_credential_proof(auth_proof_key, &prev_hash, proof) {
                return true;
            }
        }
    }
    false
}

/// 匹配活跃注册码哈希并在短事务内原子核销并入白名单。
fn try_consume_enrollment_token(
    state: &ServerState,
    auth_proof_key: &[u8; 32],
    proof: &[u8; 32],
    device_id: DeviceId,
    signing_pub: [u8; 32],
    device_label: &str,
    now_ms: u64,
) -> Result<bool, StorageError> {
    let active_tokens = state.storage.list_active_enrollment_token_hashes(now_ms)?;
    let mut matched: Option<(String, String)> = None;
    for (token_id, token_hash, token_label) in active_tokens {
        if verify_credential_proof(auth_proof_key, &token_hash, proof) && matched.is_none() {
            matched = Some((token_id, token_label));
        }
    }
    let Some((token_id, token_label)) = matched else {
        return Ok(false);
    };
    let final_label = if device_label.is_empty() {
        token_label.as_str()
    } else {
        device_label
    };
    state.storage.consume_enrollment_token_and_enroll_device(
        &token_id,
        device_id,
        signing_pub,
        final_label,
        now_ms,
    )
}

/// `POST /v1/pairing/session`：鉴权、校验同步组白名单与邀请方归属后创建最长 10 分钟的跨网配对有限引导会话。
async fn pairing_create(
    State(state): State<Arc<ServerState>>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let now_ms = current_time_ms();
    let client_ip = extract_real_client_ip(&state.config, connect_info.map(|c| c.0), &headers);
    let session = authenticate_post_with_pop(
        &state,
        &headers,
        &client_ip,
        PATH_PAIRING_CREATE,
        &body,
        now_ms,
    )
    .await?;
    let req: PairingCreateRequest = decode_cbor(&body, MAX_CONTROL_BODY_BYTES)?;

    ensure_group_allowed(&state.config, req.group_id)?;

    if req.ttl_ms == 0 || req.ttl_ms > MAX_PAIRING_TTL_MS {
        return Err(ApiError::bad_request(
            "invalid_ttl",
            format!("配对会话有效期必须在 1..={MAX_PAIRING_TTL_MS} 毫秒内"),
        ));
    }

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

/// `POST /v1/pairing/exchange`：PoP 鉴权并核对配对口令（5 次输错自动销毁会话）后转发不透明配对材料。
async fn pairing_exchange(
    State(state): State<Arc<ServerState>>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let now_ms = current_time_ms();
    let client_ip = extract_real_client_ip(&state.config, connect_info.map(|c| c.0), &headers);
    let session = authenticate_post_with_pop(
        &state,
        &headers,
        &client_ip,
        PATH_PAIRING_EXCHANGE,
        &body,
        now_ms,
    )
    .await?;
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

/// `POST /v1/events/stage`：PoP 鉴权、组白名单校验、来源验签与配额校验后登记暂存。
async fn events_stage(
    State(state): State<Arc<ServerState>>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let now_ms = current_time_ms();
    let client_ip = extract_real_client_ip(&state.config, connect_info.map(|c| c.0), &headers);
    let session = authenticate_post_with_pop(
        &state,
        &headers,
        &client_ip,
        PATH_EVENTS_STAGE,
        &body,
        now_ms,
    )
    .await?;
    let req: StageEventRequest = decode_cbor(&body, MAX_CONTROL_BODY_BYTES)?;

    ensure_group_allowed(&state.config, req.descriptor.origin_group_id)?;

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

    let upload_token = if outcome.blob_already_present {
        String::new()
    } else {
        state
            .issue_upload_token(digest, ciphertext_length, origin_group_id, dev_id, now_ms)
            .map_err(ApiError::rate_limited)?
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

/// `POST /v1/files/stage`：PoP 鉴权、组白名单校验、源端 Ed25519 验签与配额校验后批量签发上传凭证。
async fn files_stage(
    State(state): State<Arc<ServerState>>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let now_ms = current_time_ms();
    let client_ip = extract_real_client_ip(&state.config, connect_info.map(|c| c.0), &headers);
    let session = authenticate_post_with_pop(
        &state,
        &headers,
        &client_ip,
        PATH_FILES_STAGE,
        &body,
        now_ms,
    )
    .await?;
    let req: StageFileRequest = decode_cbor(&body, MAX_CONTROL_BODY_BYTES)?;

    ensure_group_allowed(&state.config, req.origin_group_id)?;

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
                .map_err(ApiError::rate_limited)?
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

/// 磁盘流式写入通道消息（仅在长度与 SHA-256 全部通过后发送 `Finish`）。
enum DiskUploadMsg {
    /// 一段已通过长度上限检查的密文字节块。
    Chunk(Bytes),
    /// 全部字节已验完长度与 SHA-256，要求刷盘关闭句柄保留临时文件供原子提交。
    Finish,
}

/// 临时密文文件 RAII 清理守卫（未显式 disarm 前离开作用域自动删除 `.tmp-*`）。
struct TempBlobGuard {
    path: Option<PathBuf>,
}

impl TempBlobGuard {
    /// 构造绑定到指定临时文件路径的清理守卫。
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    /// 原子提交完成后解除守卫，避免误删已重命名的文件。
    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempBlobGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.path {
            let _ = fs::remove_file(p);
        }
    }
}

/// `PUT /v1/blobs/:digest`：先零体读取完成 PoP MAC 与上传令牌鉴权，再在并发信号量与超时保护下以 64 KiB 流式落盘。
async fn blob_put(
    State(state): State<Arc<ServerState>>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    Path(digest_hex): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Result<StatusCode, ApiError> {
    let now_ms = current_time_ms();
    let client_ip = extract_real_client_ip(&state.config, connect_info.map(|c| c.0), &headers);

    // 1. 零字节读取前置鉴权：直接以 URL 中 digest.0 作为 body_sha256 执行全量 PoP 验签。
    let digest = Digest32::from_hex(&digest_hex)
        .ok_or_else(|| ApiError::bad_request("invalid_digest", "密文摘要格式非法"))?;
    let canonical_path = blob_path(&digest);

    ensure_revocation_cache_fresh(&state, now_ms).await;
    let session =
        authenticate_request_with_pop(&state, &headers, "PUT", &canonical_path, digest.0, now_ms)?;

    if !state.check_api_rate_limit(&client_ip, Some(session.device_id), now_ms) {
        return Err(ApiError::rate_limited("请求过于频繁，请稍后重试"));
    }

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
    if session.device_id != token_entry.uploader_device_id {
        return Err(ApiError::forbidden(
            "access_denied",
            "会话设备与密文上传令牌归属不一致",
        ));
    }

    if token_entry.expected_length > MAX_CIPHERTEXT_BYTES as u64 {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            false,
            "声明密文长度超过服务端最大限制",
        ));
    }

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

    // 2. 获取全局并发上传信号量许可，并在单次上传超时保护下流式落盘或内存缓冲。
    let upload_timeout = Duration::from_secs(state.config.blob_upload_timeout_secs);
    let _permit = tokio::time::timeout(
        upload_timeout,
        Arc::clone(state.blob_upload_semaphore()).acquire_owned(),
    )
    .await
    .map_err(|_| {
        ApiError::new(
            StatusCode::REQUEST_TIMEOUT,
            "upload_timeout",
            true,
            "等待密文上传并发槽位超时",
        )
    })?
    .map_err(|_| ApiError::internal("获取密文上传并发许可失败"))?;

    let expected_length = token_entry.expected_length;
    if let Some(temp_path) = state.storage.create_temp_blob_path() {
        stream_blob_to_disk_and_commit(
            &state,
            digest,
            temp_path,
            expected_length,
            upload_timeout,
            body,
        )
        .await?;
    } else {
        stream_blob_to_memory_and_commit(
            &state,
            digest,
            token_entry.group_id,
            expected_length,
            upload_timeout,
            body,
        )
        .await?;
    }

    Ok(StatusCode::NO_CONTENT)
}

/// 磁盘持久化模式：以 64 KiB 有界通道流式写入 `.tmp-*`，校验通过后原子重命名落盘，异常/超时自动清理临时文件。
async fn stream_blob_to_disk_and_commit(
    state: &Arc<ServerState>,
    digest: Digest32,
    temp_path: PathBuf,
    expected_length: u64,
    upload_timeout: Duration,
    body: Body,
) -> Result<(), ApiError> {
    let (tx, mut rx) = mpsc::channel::<DiskUploadMsg>(4);
    let writer_path = temp_path.clone();

    // 独立阻塞写线程持有文件句柄；若未收到 Finish 信号（断连、超时、超长或摘要不符），自动关闭句柄并删除临时文件。
    let writer_handle = tokio::task::spawn_blocking(move || -> Result<(), std::io::Error> {
        let mut guard = TempBlobGuard::new(writer_path.clone());
        let file = File::create(&writer_path)?;
        let mut writer = BufWriter::with_capacity(STREAMING_DISK_CHUNK_BYTES, file);
        let mut finished_ok = false;

        while let Some(msg) = rx.blocking_recv() {
            match msg {
                DiskUploadMsg::Chunk(bytes) => {
                    writer.write_all(&bytes)?;
                }
                DiskUploadMsg::Finish => {
                    writer.flush()?;
                    let inner = writer.into_inner().map_err(|e| e.into_error())?;
                    inner.sync_all()?;
                    drop(inner);
                    finished_ok = true;
                    break;
                }
            }
        }

        if finished_ok {
            guard.disarm();
        }
        Ok(())
    });

    let stream_res = tokio::time::timeout(upload_timeout, async {
        let mut stream = body.into_data_stream();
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

            // 按 64 KiB 分片投递给磁盘写线程，保持极低在途内存占用。
            let mut offset = 0usize;
            while offset < chunk.len() {
                let end = (offset + STREAMING_DISK_CHUNK_BYTES).min(chunk.len());
                let slice = chunk.slice(offset..end);
                tx.send(DiskUploadMsg::Chunk(slice))
                    .await
                    .map_err(|_| ApiError::internal("流式写入密文临时文件失败"))?;
                offset = end;
            }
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

        tx.send(DiskUploadMsg::Finish)
            .await
            .map_err(|_| ApiError::internal("刷盘密文临时文件失败"))?;
        Ok::<(), ApiError>(())
    })
    .await;

    // 释放发送端确保写线程立即退出，并等待文件句柄彻底关闭（兼容 Windows 句柄语义）。
    drop(tx);
    let writer_join = writer_handle.await;

    match stream_res {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            let _ = fs::remove_file(&temp_path);
            return Err(err);
        }
        Err(_) => {
            let _ = fs::remove_file(&temp_path);
            return Err(ApiError::new(
                StatusCode::REQUEST_TIMEOUT,
                "upload_timeout",
                true,
                "密文上传超时，已自动中断并清理临时文件",
            ));
        }
    }

    match writer_join {
        Ok(Ok(())) => {}
        _ => {
            let _ = fs::remove_file(&temp_path);
            return Err(ApiError::internal("写入磁盘密文临时文件失败"));
        }
    }

    let mut final_guard = TempBlobGuard::new(temp_path.clone());
    let state_for_commit = Arc::clone(state);
    let committed = run_blocking(move || {
        state_for_commit
            .storage
            .commit_temp_blob_if_referenced(digest, &temp_path, expected_length as usize)
            .map_err(map_storage_error)
    })
    .await??;

    final_guard.disarm();
    if !committed {
        return Err(ApiError::new(
            StatusCode::GONE,
            "task_not_active",
            false,
            "关联暂存任务已取消或过期，拒绝写入孤儿密文",
        ));
    }
    Ok(())
}

/// 纯内存模式（测试/无 `data_dir`）：在超时与限长保护下流式读取并写入内存 SQLite。
async fn stream_blob_to_memory_and_commit(
    state: &Arc<ServerState>,
    digest: Digest32,
    group_id: GroupId,
    expected_length: u64,
    upload_timeout: Duration,
    body: Body,
) -> Result<(), ApiError> {
    let buf = tokio::time::timeout(upload_timeout, async {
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
        Ok::<Vec<u8>, ApiError>(buf)
    })
    .await
    .map_err(|_| {
        ApiError::new(
            StatusCode::REQUEST_TIMEOUT,
            "upload_timeout",
            true,
            "密文上传超时",
        )
    })??;

    let state_for_write = Arc::clone(state);
    let write_now_ms = current_time_ms();
    run_blocking(move || {
        state_for_write
            .storage
            .put_blob_if_referenced(&digest, group_id, &buf, write_now_ms)
            .map_err(map_storage_error)
    })
    .await??;
    Ok(())
}

/// `POST /v1/backfill`：PoP 鉴权并强制校验 `target_membership_id` 归属（首次认领须带有效 `MembershipRecord` 证明）后分页补收。
async fn backfill_list(
    State(state): State<Arc<ServerState>>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let now_ms = current_time_ms();
    let client_ip = extract_real_client_ip(&state.config, connect_info.map(|c| c.0), &headers);
    let session = authenticate_post_with_pop(
        &state,
        &headers,
        &client_ip,
        PATH_BACKFILL_LIST,
        &body,
        now_ms,
    )
    .await?;
    let req: BackfillQueryRequest = decode_cbor(&body, MAX_CONTROL_BODY_BYTES)?;

    if req.limit == 0 || req.limit > MAX_BACKFILL_PAGE_LIMIT {
        return Err(ApiError::bad_request(
            "invalid_limit",
            format!("分页大小 limit 必须在 1..={MAX_BACKFILL_PAGE_LIMIT} 之间"),
        ));
    }

    let state_for_db = Arc::clone(&state);
    let dev_id = session.device_id;
    let signing_pub = session.identity.signing_public_key;
    let (items, has_more) = run_blocking(move || {
        let group_id = state_for_db
            .claim_or_verify_membership_for_backfill(
                req.target_membership_id,
                dev_id,
                &signing_pub,
                req.membership_proof.as_ref(),
                now_ms,
            )
            .map_err(map_membership_owner_error)?;
        ensure_group_allowed(&state_for_db.config, group_id)?;
        state_for_db
            .storage
            .query_backfill(req.target_membership_id, req.after_seq, req.limit, now_ms)
            .map_err(map_storage_error)
    })
    .await??;

    cbor_ok(StatusCode::OK, &BackfillQueryResponse { items, has_more })
}

/// `GET /v1/blobs/:digest`：校验 PoP MAC（`body_sha256 = sha256(&[])`）、设备归属与下载权限后返回密文字节。
async fn blob_get(
    State(state): State<Arc<ServerState>>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    Path(digest_hex): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now_ms = current_time_ms();
    let client_ip = extract_real_client_ip(&state.config, connect_info.map(|c| c.0), &headers);

    let digest = Digest32::from_hex(&digest_hex)
        .ok_or_else(|| ApiError::bad_request("invalid_digest", "密文摘要格式非法"))?;
    let canonical_path = blob_path(&digest);

    ensure_revocation_cache_fresh(&state, now_ms).await;
    let session = authenticate_request_with_pop(
        &state,
        &headers,
        "GET",
        &canonical_path,
        sha256(&[]),
        now_ms,
    )?;

    if !state.check_api_rate_limit(&client_ip, Some(session.device_id), now_ms) {
        return Err(ApiError::rate_limited("请求过于频繁，请稍后重试"));
    }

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

/// `POST /v1/receipts`：PoP 鉴权并校验目标签名回执后完成对应暂存任务，同时尝试在线转发给来源端。
async fn submit_receipt(
    State(state): State<Arc<ServerState>>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let now_ms = current_time_ms();
    let client_ip = extract_real_client_ip(&state.config, connect_info.map(|c| c.0), &headers);
    let session =
        authenticate_post_with_pop(&state, &headers, &client_ip, PATH_RECEIPTS, &body, now_ms)
            .await?;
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

/// `POST /v1/cancel`：PoP 鉴权并校验精确取消指令后终止暂存任务与文件分块授权，同时尝试在线转发。
async fn submit_cancel(
    State(state): State<Arc<ServerState>>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let now_ms = current_time_ms();
    let client_ip = extract_real_client_ip(&state.config, connect_info.map(|c| c.0), &headers);
    let session =
        authenticate_post_with_pop(&state, &headers, &client_ip, PATH_CANCEL, &body, now_ms)
            .await?;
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

/// 回执待签名结构镜像（与 `zclip_protocol::delivery::SignedReceipt` 严格一致）。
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

/// 异步刷新跨进程吊销设备缓存（仅在超过 1 秒刷新间隔时投递 `spawn_blocking`，常规路径零开销）。
pub(crate) async fn ensure_revocation_cache_fresh(state: &Arc<ServerState>, now_ms: u64) {
    if state.needs_revocation_refresh(now_ms) {
        let state_clone = Arc::clone(state);
        let _ = tokio::task::spawn_blocking(move || {
            state_clone.refresh_revoked_devices_from_storage(now_ms);
        })
        .await;
    }
}

/// 校验 POST 控制面请求的 PoP MAC 与业务限流。
async fn authenticate_post_with_pop(
    state: &Arc<ServerState>,
    headers: &HeaderMap,
    client_ip: &str,
    canonical_path: &str,
    body: &[u8],
    now_ms: u64,
) -> Result<AuthSession, ApiError> {
    ensure_revocation_cache_fresh(state, now_ms).await;
    let body_sha256 = sha256(body);
    let session =
        authenticate_request_with_pop(state, headers, "POST", canonical_path, body_sha256, now_ms)?;
    if !state.check_api_rate_limit(client_ip, Some(session.device_id), now_ms) {
        return Err(ApiError::rate_limited("请求过于频繁，请稍后重试"));
    }
    Ok(session)
}

/// 全量请求 PoP（Proof-of-Possession）HMAC-SHA256 鉴权统一入口（覆盖全部已认证 HTTP 路由与 `/v1/ws` 握手）。
pub(crate) fn authenticate_request_with_pop(
    state: &ServerState,
    headers: &HeaderMap,
    method: &str,
    canonical_path: &str,
    body_sha256: [u8; 32],
    now_ms: u64,
) -> Result<AuthSession, ApiError> {
    let token_hex = header_str(headers, HEADER_SESSION_TOKEN).ok_or_else(|| {
        ApiError::unauthorized("auth_required", "缺少 x-zclip-session 会话认证请求头")
    })?;
    let ts_raw = header_str(headers, HEADER_POP_TIMESTAMP)
        .ok_or_else(|| ApiError::unauthorized("auth_required", "缺少 x-zclip-ts 请求时间戳头"))?;
    let mac_hex = header_str(headers, HEADER_POP_MAC).ok_or_else(|| {
        ApiError::unauthorized("auth_required", "缺少 x-zclip-mac 请求 PoP 签名头")
    })?;

    let token_bytes = hex::decode(token_hex.trim())
        .ok()
        .and_then(|v| <[u8; 16]>::try_from(v).ok())
        .ok_or_else(|| ApiError::unauthorized("invalid_session", "会话令牌格式非法"))?;

    let ts_ms: u64 = ts_raw
        .trim()
        .parse()
        .map_err(|_| ApiError::unauthorized("pop_invalid", "x-zclip-ts 时间戳格式非法"))?;

    let mac_bytes = hex::decode(mac_hex.trim())
        .ok()
        .and_then(|v| <[u8; 32]>::try_from(v).ok())
        .ok_or_else(|| ApiError::unauthorized("pop_invalid", "x-zclip-mac 签名格式非法"))?;

    if now_ms.abs_diff(ts_ms) > POP_CLOCK_SKEW_WINDOW_MS {
        return Err(ApiError::unauthorized(
            "clock_skew",
            "客户端与服务端时钟偏差超出允许窗口（±120 秒），请校时后重试",
        ));
    }

    let session = state
        .get_valid_session(&token_bytes, now_ms)
        .ok_or_else(|| ApiError::unauthorized("session_expired", "会话令牌无效或已过期"))?;

    if state.is_device_revoked(session.device_id, now_ms) {
        return Err(ApiError::forbidden(
            "device_revoked",
            "当前设备已被服务端管理员吊销",
        ));
    }

    let extra_headers_digest = compute_extra_headers_digest(
        header_str(headers, HEADER_UPLOAD_TOKEN),
        header_str(headers, HEADER_TARGET_MEMBERSHIP),
        header_str(headers, HEADER_EVENT_ID),
    );

    if !verify_request_pop_mac(
        &session.session_mac_key,
        method,
        canonical_path,
        ts_ms,
        &body_sha256,
        &extra_headers_digest,
        &mac_bytes,
    ) {
        return Err(ApiError::unauthorized(
            "pop_invalid",
            "请求 PoP MAC 签名校验未通过",
        ));
    }

    Ok(session)
}

/// 校验目标同步组是否处于实例允许列表内。
pub(crate) fn ensure_group_allowed(
    config: &ServerConfig,
    group_id: GroupId,
) -> Result<(), ApiError> {
    if config.is_group_allowed(group_id) {
        Ok(())
    } else {
        Err(ApiError::forbidden(
            "group_not_allowed",
            "该同步组不在本服务端允许接入的白名单范围内",
        ))
    }
}

/// 双因子提取真实客户端源 IP：仅当直接对端命中 `trusted_proxies` 且通过可选 `proxy_secret` 校验时信任反代头。
pub(crate) fn extract_real_client_ip(
    config: &ServerConfig,
    connect_addr: Option<SocketAddr>,
    headers: &HeaderMap,
) -> String {
    let peer_ip = connect_addr.map(|addr| addr.ip());
    let peer_trusted =
        peer_ip.is_some_and(|ip| config.trusted_proxies.iter().any(|cidr| cidr.contains(ip)));
    let secret_ok = match &config.proxy_secret {
        None => true,
        Some(secret) => header_str(headers, HEADER_PROXY_AUTH)
            .is_some_and(|hdr| constant_time_eq_bytes(hdr.trim().as_bytes(), secret.as_bytes())),
    };

    if peer_trusted && secret_ok {
        if let Some(real_ip) =
            header_str(headers, "x-real-ip").and_then(|v| v.trim().parse::<IpAddr>().ok())
        {
            return real_ip.to_string();
        }
        if let Some(xff_raw) = header_str(headers, "x-forwarded-for") {
            let valid_ips: Vec<IpAddr> = xff_raw
                .split(',')
                .filter_map(|part| part.trim().parse::<IpAddr>().ok())
                .collect();
            // 从最右侧向左寻找首个非可信反代 IP，抵御客户端伪造左侧 X-Forwarded-For 链。
            for &ip in valid_ips.iter().rev() {
                if !config.trusted_proxies.iter().any(|cidr| cidr.contains(ip)) {
                    return ip.to_string();
                }
            }
            if let Some(&first) = valid_ips.first() {
                return first.to_string();
            }
        }
    }

    peer_ip
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

/// 生成脱敏设备短标识（仅取前 6 字节十六进制，供审计日志排查）。
fn short_device_hex(device_id: &DeviceId) -> String {
    hex::encode(&device_id.0[..6])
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
        MembershipOwnerError::ProofRequiredOrInvalid => ApiError::forbidden(
            "membership_proof_invalid",
            "首次认领入组身份必须提供有效的成员归属证明",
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
    use crate::config::parse_cidr_list;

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

    #[test]
    fn extract_real_client_ip_enforces_two_factor_trusted_proxy() {
        let mut cfg = ServerConfig::for_test_allowlist();
        cfg.trusted_proxies = parse_cidr_list("10.10.10.1/32").unwrap();
        cfg.proxy_secret = Some("secret-bastion-key".to_string());

        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            "1.1.1.1, 198.51.100.77, 10.10.10.1".parse().unwrap(),
        );
        headers.insert(HEADER_PROXY_AUTH, "secret-bastion-key".parse().unwrap());

        // 非可信 peer 伪造代理头与密钥均必须忽略，直接取 TCP peer IP。
        let untrusted_peer: SocketAddr = "203.0.113.9:50000".parse().unwrap();
        assert_eq!(
            extract_real_client_ip(&cfg, Some(untrusted_peer), &headers),
            "203.0.113.9"
        );

        // 可信 peer 但密钥错误必须忽略代理头。
        let trusted_peer: SocketAddr = "10.10.10.1:41234".parse().unwrap();
        let mut bad_secret_headers = headers.clone();
        bad_secret_headers.insert(HEADER_PROXY_AUTH, "wrong".parse().unwrap());
        assert_eq!(
            extract_real_client_ip(&cfg, Some(trusted_peer), &bad_secret_headers),
            "10.10.10.1"
        );

        // 双因子均通过时，取 X-Forwarded-For 最右侧非可信代理 IP（抵御伪造左侧 1.1.1.1）。
        assert_eq!(
            extract_real_client_ip(&cfg, Some(trusted_peer), &headers),
            "198.51.100.77"
        );
    }
}
