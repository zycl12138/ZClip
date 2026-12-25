//! 远程密文中转与离线补收客户端模块。
//!
//! 严格复用 `zclip_protocol::relay::*` 的路径常量、请求头常量与 DTO（CBOR `application/cbor` 编解码）：
//! - `RelayClient`：完成两步 Ed25519 挑战认证与会话自动续期、离线暂存（`/v1/events/stage` + `/v1/blobs/{digest}`）、
//!   离线补收（`/v1/backfill` + `/v1/blobs/{digest}` 且强制校验密文摘要）、回执/取消提交与 WebSocket 在线路由绑定；
//! - `RelayTransport`：实现 `zclip_core::Transport`，优先走已连接 WS 在线等待目标签名回执，
//!   目标离线或超时未收到回执时自动走 `/v1/events/stage` 短期暂存并准确返回 `SendOutcome::StagedOnServer`，绝不冒充送达。

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::{SinkExt, StreamExt};
use reqwest::header::{HeaderMap, HeaderValue, CONTENT_TYPE};
use reqwest::StatusCode;
use serde::{de::DeserializeOwned, Serialize};
use tokio::net::TcpStream;
use tokio::runtime::Handle;
use tokio::sync::{mpsc, oneshot, RwLock};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderName;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::{connect_async, MaybeTlsStream, WebSocketStream};
use tracing::{debug, info, warn};
use zclip_core::{
    CancelHandler, DeliveryRoute, EnvelopeHandler, MembershipHandler, PeerDispatchError,
    SendOutcome, Transport,
};
use zclip_crypto::canonical::to_canonical_cbor;
use zclip_crypto::identity::DeviceKeyMaterial;
use zclip_crypto::signing::sign_canonical;
use zclip_crypto::{random_bytes, sha256};
use zclip_protocol::delivery::{EncryptedEnvelope, SignedCancel, SignedReceipt};
use zclip_protocol::membership::MembershipRecord;
use zclip_protocol::relay::{
    blob_path, AuthBeginRequest, AuthBeginResponse, AuthChallengeTranscript, AuthFinishRequest,
    AuthFinishResponse, BackfillEventItem, BackfillQueryRequest, BackfillQueryResponse,
    CancelAckResponse, P2pSignalPayload, PairingCreateRequest, PairingCreateResponse,
    PairingExchangeRequest, PairingExchangeResponse, PairingRelayItem, ReceiptAckResponse,
    RelayErrorEnvelope, RelayWsFrame, StageEventRequest, StageEventResponse, StageFileRequest,
    StageFileResponse, StageFileUploadTicket, CONTENT_TYPE_CBOR, HEADER_EVENT_ID,
    HEADER_SESSION_TOKEN, HEADER_TARGET_MEMBERSHIP, HEADER_UPLOAD_TOKEN, PATH_AUTH_BEGIN,
    PATH_AUTH_FINISH, PATH_BACKFILL_LIST, PATH_CANCEL, PATH_EVENTS_STAGE, PATH_FILES_STAGE,
    PATH_PAIRING_CREATE, PATH_PAIRING_EXCHANGE, PATH_RECEIPTS, PATH_WS,
};
use zclip_protocol::types::{
    DeviceId, Digest32, EventId, GroupId, MembershipId, Signature64, MAX_CIPHERTEXT_BYTES,
    PROTOCOL_VERSION,
};

use crate::error::{NetError, NetResult};
use crate::lan::block_on_runtime;

/// 会话令牌提前续期安全余量（30 秒）。
const SESSION_RENEW_MARGIN_MS: u64 = 30_000;

/// 默认单次 HTTP/WS 请求超时（15 秒）。
pub const DEFAULT_RELAY_TIMEOUT_MS: u64 = 15_000;

/// 默认在线 WS 投递等待目标签名回执超时（3 秒，超时后自动转离线暂存）。
pub const DEFAULT_WS_RECEIPT_WAIT_MS: u64 = 3_000;

/// 远程密文中转客户端配置。
///
/// `Debug` 实现对 `instance_password` 严格脱敏，严禁将实例密码写入日志。
#[derive(Clone, PartialEq, Eq)]
pub struct RelayClientConfig {
    /// 远程中转服务端基础地址（如 `https://relay.example.com`）。
    pub base_url: String,
    /// 自建实例连接密码（仅用于实例接入鉴权，不授予任何同步组权限）。
    pub instance_password: String,
    /// 单次请求超时时间（毫秒）。
    pub request_timeout_ms: u64,
}

impl fmt::Debug for RelayClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayClientConfig")
            .field("base_url", &self.base_url)
            .field("instance_password", &"[REDACTED]")
            .field("request_timeout_ms", &self.request_timeout_ms)
            .finish()
    }
}

/// 已缓存的中转实例访问会话。
#[derive(Clone, PartialEq, Eq)]
pub struct RelaySession {
    /// 16 字节随机实例会话令牌。
    pub session_token: [u8; 16],
    /// 会话过期时间戳（Unix 毫秒）。
    pub expires_at_ms: u64,
}

impl fmt::Debug for RelaySession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelaySession")
            .field("session_token", &"[REDACTED]")
            .field("expires_at_ms", &self.expires_at_ms)
            .finish()
    }
}

impl RelaySession {
    /// 返回用于 HTTP/WS 请求头的十六进制会话令牌值。
    pub fn token_hex(&self) -> String {
        hex::encode(self.session_token)
    }

    /// 判断当前会话在给定时间戳是否仍有效（含 30 秒续期余量）。
    pub fn is_valid_at(&self, now_ms: u64) -> bool {
        now_ms.saturating_add(SESSION_RENEW_MARGIN_MS) < self.expires_at_ms
    }
}

/// 已绑定路由的远程中转 WebSocket 连接句柄。
pub struct RelayWsConnection {
    stream: WebSocketStream<MaybeTlsStream<TcpStream>>,
    bound_membership_id: MembershipId,
}

impl RelayWsConnection {
    /// 返回当前已绑定的本机入组标识。
    pub fn bound_membership_id(&self) -> MembershipId {
        self.bound_membership_id
    }

    /// 将 [`RelayWsFrame`] 编码为 CBOR 二进制帧发送给中转服务端。
    pub async fn send_frame(&mut self, frame: &RelayWsFrame) -> NetResult<()> {
        let mut buf = Vec::new();
        ciborium::into_writer(frame, &mut buf)
            .map_err(|e| NetError::Codec(format!("编码 RelayWsFrame 失败: {e}")))?;
        self.stream
            .send(WsMessage::Binary(buf))
            .await
            .map_err(|e| NetError::NetworkRetryable(format!("ws_send:{e}")))?;
        Ok(())
    }

    /// 从中转服务端读取下一条 [`RelayWsFrame`]（自动忽略非数据帧，连接关闭时返回 `Ok(None)`）。
    pub async fn recv_frame(&mut self) -> NetResult<Option<RelayWsFrame>> {
        while let Some(item) = self.stream.next().await {
            let msg = item.map_err(|e| NetError::NetworkRetryable(format!("ws_recv:{e}")))?;
            match msg {
                WsMessage::Binary(bytes) => {
                    let frame: RelayWsFrame = ciborium::from_reader(bytes.as_slice())
                        .map_err(|e| NetError::Codec(format!("解码 RelayWsFrame 失败: {e}")))?;
                    return Ok(Some(frame));
                }
                WsMessage::Ping(payload) => {
                    let _ = self.stream.send(WsMessage::Pong(payload)).await;
                }
                WsMessage::Pong(_) => {}
                WsMessage::Close(_) => return Ok(None),
                WsMessage::Text(_) | WsMessage::Frame(_) => {
                    return Err(NetError::SecurityBlocked(
                        "unexpected_non_binary_ws_frame".to_string(),
                    ));
                }
            }
        }
        Ok(None)
    }

    /// 拆分为底层流，便于后台全双工读写协程使用。
    pub fn into_inner(self) -> WebSocketStream<MaybeTlsStream<TcpStream>> {
        self.stream
    }
}

/// 远程密文中转与离线补收异步客户端。
pub struct RelayClient {
    config: RelayClientConfig,
    keys: Arc<DeviceKeyMaterial>,
    http: reqwest::Client,
    session: Arc<RwLock<Option<RelaySession>>>,
}

impl RelayClient {
    /// 构造远程密文中转客户端实例。
    pub fn new(config: RelayClientConfig, keys: Arc<DeviceKeyMaterial>) -> NetResult<Self> {
        let timeout_ms = if config.request_timeout_ms == 0 {
            DEFAULT_RELAY_TIMEOUT_MS
        } else {
            config.request_timeout_ms
        };
        let http = reqwest::Client::builder()
            .timeout(Duration::from_millis(timeout_ms))
            .build()
            .map_err(|e| NetError::NetworkRetryable(format!("构建 HTTP 客户端失败: {e}")))?;

        Ok(Self {
            config,
            keys,
            http,
            session: Arc::new(RwLock::new(None)),
        })
    }

    /// 返回当前客户端配置引用。
    pub fn config(&self) -> &RelayClientConfig {
        &self.config
    }

    /// 执行两步实例认证（`POST /v1/auth/begin` -> 签发 `AuthChallengeTranscript` -> `POST /v1/auth/finish`）并缓存会话令牌。
    pub async fn authenticate(&self) -> NetResult<RelaySession> {
        let client_nonce = random_bytes::<16>();
        let begin_req = AuthBeginRequest {
            protocol: PROTOCOL_VERSION.to_string(),
            identity: self.keys.public_identity(),
            client_nonce,
            instance_password: self.config.instance_password.clone(),
        };

        let begin_body = to_canonical_cbor(&begin_req)?;
        let begin_resp: AuthBeginResponse = self
            .post_cbor_unauthenticated(PATH_AUTH_BEGIN, begin_body)
            .await?;

        let device_id = DeviceId(self.keys.device_id());
        let transcript = AuthChallengeTranscript {
            protocol: PROTOCOL_VERSION.to_string(),
            challenge_id: begin_resp.challenge_id,
            server_nonce: begin_resp.server_nonce,
            client_nonce,
            device_id,
            issued_at_ms: begin_resp.issued_at_ms,
            expires_at_ms: begin_resp.expires_at_ms,
        };

        // 严格按协议约定使用 kind="auth-challenge", role="device" 域分离签名。
        let signature = sign_canonical(
            &self.keys.signing_key(),
            "auth-challenge",
            "device",
            &transcript,
        )?;
        let finish_req = AuthFinishRequest {
            challenge_id: begin_resp.challenge_id,
            device_id,
            signature: Signature64(signature),
        };
        let finish_body = to_canonical_cbor(&finish_req)?;
        let finish_resp: AuthFinishResponse = self
            .post_cbor_unauthenticated(PATH_AUTH_FINISH, finish_body)
            .await?;

        let session = RelaySession {
            session_token: finish_resp.session_token,
            expires_at_ms: finish_resp.expires_at_ms,
        };
        *self.session.write().await = Some(session.clone());
        info!(expires_at_ms = session.expires_at_ms, "远程中转认证成功");
        Ok(session)
    }

    /// 获取当前有效会话令牌；若不存在或即将过期则自动执行续期认证。
    pub async fn ensure_session(&self) -> NetResult<RelaySession> {
        let now_ms = current_unix_ms();
        if let Some(existing) = self.session.read().await.clone() {
            if existing.is_valid_at(now_ms) {
                return Ok(existing);
            }
        }
        self.authenticate().await
    }

    /// 清除本地缓存会话（例如收到 401 时强制下次重新认证）。
    pub async fn invalidate_session(&self) {
        *self.session.write().await = None;
    }

    /// 登记离线密文暂存事件（`POST /v1/events/stage`）并按需上传密文 Blob（`PUT /v1/blobs/{digest}`）。
    pub async fn stage_event(
        &self,
        envelope: &EncryptedEnvelope,
        stage_targets: Vec<MembershipId>,
    ) -> NetResult<StageEventResponse> {
        let req = StageEventRequest {
            descriptor: envelope.descriptor.clone(),
            stage_targets,
        };
        let resp: StageEventResponse = self
            .post_cbor_authenticated(PATH_EVENTS_STAGE, &req)
            .await?;

        if !resp.blob_already_present {
            self.upload_blob(
                &envelope.descriptor.ciphertext_digest,
                &resp.upload_token,
                &envelope.ciphertext_body,
            )
            .await?;
        }
        Ok(resp)
    }

    /// 上传密文体 Blob 至 `/v1/blobs/{digest_hex}`。
    pub async fn upload_blob(
        &self,
        digest: &zclip_protocol::types::Digest32,
        upload_token: &str,
        ciphertext_body: &[u8],
    ) -> NetResult<()> {
        if ciphertext_body.len() > MAX_CIPHERTEXT_BYTES {
            return Err(NetError::SecurityBlocked(
                "ciphertext_exceeds_32mib_limit".to_string(),
            ));
        }
        let path = blob_path(digest);
        let session = self.ensure_session().await?;
        let url = self.endpoint_url(&path);

        let mut headers = HeaderMap::new();
        headers.insert(
            HEADER_SESSION_TOKEN,
            HeaderValue::from_str(&session.token_hex())
                .map_err(|e| NetError::Codec(format!("无效会话头: {e}")))?,
        );
        headers.insert(
            HEADER_UPLOAD_TOKEN,
            HeaderValue::from_str(upload_token)
                .map_err(|e| NetError::Codec(format!("无效上传令牌头: {e}")))?,
        );
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );

        let resp = self
            .http
            .put(&url)
            .headers(headers)
            .body(ciphertext_body.to_vec())
            .send()
            .await
            .map_err(|e| NetError::NetworkRetryable(format!("upload_blob:{e}")))?;

        if resp.status().is_success() {
            Ok(())
        } else {
            Err(parse_error_response(resp).await)
        }
    }

    /// 按精确 `target_membership_id` 分页拉取离线补收描述符列表（`POST /v1/backfill`）。
    pub async fn list_backfill(
        &self,
        target_membership_id: MembershipId,
        after_seq: u64,
        limit: usize,
    ) -> NetResult<BackfillQueryResponse> {
        let req = BackfillQueryRequest {
            target_membership_id,
            after_seq,
            limit: limit.clamp(1, 100),
        };
        self.post_cbor_authenticated(PATH_BACKFILL_LIST, &req).await
    }

    /// 下载单条离线补收事件对应的密文 Blob（`GET /v1/blobs/{digest_hex}`），并立即核验长度与 SHA-256 摘要。
    pub async fn download_blob(
        &self,
        item: &BackfillEventItem,
        target_membership_id: MembershipId,
    ) -> NetResult<Vec<u8>> {
        let path = blob_path(&item.descriptor.ciphertext_digest);
        let session = self.ensure_session().await?;
        let url = self.endpoint_url(&path);

        let mut headers = HeaderMap::new();
        headers.insert(
            HEADER_SESSION_TOKEN,
            HeaderValue::from_str(&session.token_hex())
                .map_err(|e| NetError::Codec(format!("无效会话头: {e}")))?,
        );
        headers.insert(
            HEADER_TARGET_MEMBERSHIP,
            HeaderValue::from_str(&target_membership_id.to_hex())
                .map_err(|e| NetError::Codec(format!("无效目标入组头: {e}")))?,
        );
        headers.insert(
            HEADER_EVENT_ID,
            HeaderValue::from_str(&item.descriptor.event_id.to_hex())
                .map_err(|e| NetError::Codec(format!("无效事件头: {e}")))?,
        );

        let resp = self
            .http
            .get(&url)
            .headers(headers)
            .send()
            .await
            .map_err(|e| NetError::NetworkRetryable(format!("download_blob:{e}")))?;

        if !resp.status().is_success() {
            return Err(parse_error_response(resp).await);
        }

        let bytes = resp
            .bytes()
            .await
            .map_err(|e| NetError::NetworkRetryable(format!("read_blob_body:{e}")))?
            .to_vec();

        // 安全红线：下载的密文体必须与源端签名描述符声明的长度和 SHA-256 摘要严格一致。
        if bytes.len() > MAX_CIPHERTEXT_BYTES
            || bytes.len() as u64 != item.descriptor.ciphertext_length
            || sha256(&bytes) != item.descriptor.ciphertext_digest.0
        {
            return Err(NetError::SecurityBlocked(
                "relay_blob_digest_mismatch".to_string(),
            ));
        }
        Ok(bytes)
    }

    /// 一站式分页拉取离线补收事件并下载校验对应密文体，返回 `(server_seq, EncryptedEnvelope)` 列表及 `has_more`。
    pub async fn fetch_backfill(
        &self,
        target_membership_id: MembershipId,
        after_seq: u64,
        limit: usize,
    ) -> NetResult<(Vec<(u64, EncryptedEnvelope)>, bool)> {
        let page = self
            .list_backfill(target_membership_id, after_seq, limit)
            .await?;
        let mut envelopes = Vec::with_capacity(page.items.len());
        for item in page.items {
            let ciphertext_body = self.download_blob(&item, target_membership_id).await?;
            envelopes.push((
                item.server_seq,
                EncryptedEnvelope {
                    descriptor: item.descriptor,
                    ciphertext_body,
                },
            ));
        }
        Ok((envelopes, page.has_more))
    }

    /// 向远程中转服务端提交目标签名接收回执（`POST /v1/receipts`）。
    pub async fn submit_receipt(&self, receipt: &SignedReceipt) -> NetResult<ReceiptAckResponse> {
        self.post_cbor_authenticated(PATH_RECEIPTS, receipt).await
    }

    /// 向远程中转服务端提交精确任务取消指令（`POST /v1/cancel`）。
    pub async fn submit_cancel(&self, cancel: &SignedCancel) -> NetResult<CancelAckResponse> {
        self.post_cbor_authenticated(PATH_CANCEL, cancel).await
    }

    /// 创建跨网配对有限引导会话（`POST /v1/pairing/session`，服务端仅作不透明信令转发，绝不审批成员）。
    pub async fn create_pairing_session(
        &self,
        group_id: GroupId,
        inviter_mid: MembershipId,
        ttl_ms: u64,
    ) -> NetResult<PairingCreateResponse> {
        let req = PairingCreateRequest {
            group_id,
            inviter_membership_id: inviter_mid,
            ttl_ms,
        };
        self.post_cbor_authenticated(PATH_PAIRING_CREATE, &req)
            .await
    }

    /// 在跨网配对引导会话中发送或按序号拉取不透明端到端加密载荷（`POST /v1/pairing/exchange`）。
    pub async fn exchange_pairing(
        &self,
        pairing_id: [u8; 16],
        pairing_secret: [u8; 16],
        outbound_payload: Option<Vec<u8>>,
        after_seq: u64,
    ) -> NetResult<Vec<PairingRelayItem>> {
        let req = PairingExchangeRequest {
            pairing_id,
            pairing_secret,
            outbound_payload,
            after_seq,
        };
        let resp: PairingExchangeResponse = self
            .post_cbor_authenticated(PATH_PAIRING_EXCHANGE, &req)
            .await?;
        Ok(resp.items)
    }

    /// 登记跨网分块文件密文暂存并获取批量上传凭证（`POST /v1/files/stage`）。
    pub async fn stage_file_chunks(&self, req: &StageFileRequest) -> NetResult<StageFileResponse> {
        self.post_cbor_authenticated(PATH_FILES_STAGE, req).await
    }

    /// 按服务端返回的上传凭证决定是否上传单个加密文件分块；若服务端已命中去重则跳过上传并返回 `Ok(false)`。
    pub async fn upload_file_chunk_if_needed(
        &self,
        ticket: &StageFileUploadTicket,
        ciphertext_body: &[u8],
    ) -> NetResult<bool> {
        if ticket.already_present {
            return Ok(false);
        }
        if sha256(ciphertext_body) != ticket.digest.0 {
            return Err(NetError::SecurityBlocked(
                "file_chunk_upload_digest_mismatch".to_string(),
            ));
        }
        self.upload_blob(&ticket.digest, &ticket.upload_token, ciphertext_body)
            .await?;
        Ok(true)
    }

    /// 复用 `GET /v1/blobs/{digest_hex}` 下载单个跨网加密文件分块，强制校验字节上限与 SHA-256 摘要。
    pub async fn download_file_chunk(
        &self,
        target_mid: MembershipId,
        event_id: EventId,
        expected_digest: Digest32,
    ) -> NetResult<Vec<u8>> {
        let path = blob_path(&expected_digest);
        let session = self.ensure_session().await?;
        let url = self.endpoint_url(&path);

        let mut headers = HeaderMap::new();
        headers.insert(
            HEADER_SESSION_TOKEN,
            HeaderValue::from_str(&session.token_hex())
                .map_err(|e| NetError::Codec(format!("无效会话头: {e}")))?,
        );
        headers.insert(
            HEADER_TARGET_MEMBERSHIP,
            HeaderValue::from_str(&target_mid.to_hex())
                .map_err(|e| NetError::Codec(format!("无效目标入组头: {e}")))?,
        );
        headers.insert(
            HEADER_EVENT_ID,
            HeaderValue::from_str(&event_id.to_hex())
                .map_err(|e| NetError::Codec(format!("无效事件头: {e}")))?,
        );

        let resp = self
            .http
            .get(&url)
            .headers(headers)
            .send()
            .await
            .map_err(|e| NetError::NetworkRetryable(format!("download_file_chunk:{e}")))?;

        if !resp.status().is_success() {
            return Err(parse_error_response(resp).await);
        }

        let bytes = resp
            .bytes()
            .await
            .map_err(|e| NetError::NetworkRetryable(format!("read_file_chunk_body:{e}")))?
            .to_vec();

        // 安全红线：严禁信任服务端返回的任意字节，必须校验 SHA-256 与预期密文摘要完全一致。
        if bytes.len() > MAX_CIPHERTEXT_BYTES || sha256(&bytes) != expected_digest.0 {
            return Err(NetError::SecurityBlocked(
                "relay_file_chunk_digest_mismatch".to_string(),
            ));
        }
        Ok(bytes)
    }

    /// 建立 WebSocket 长连接并立即发送 [`RelayWsFrame::BindRoute`] 绑定当前入组路由。
    pub async fn connect_ws(
        &self,
        group_id: GroupId,
        membership_id: MembershipId,
    ) -> NetResult<RelayWsConnection> {
        let session = self.ensure_session().await?;
        let ws_url = self.ws_endpoint_url()?;
        let mut req = ws_url
            .into_client_request()
            .map_err(|e| NetError::Codec(format!("构造 WS 请求失败: {e}")))?;
        let header_name = HeaderName::from_static(HEADER_SESSION_TOKEN);
        let header_val =
            tokio_tungstenite::tungstenite::http::HeaderValue::from_str(&session.token_hex())
                .map_err(|e| NetError::Codec(format!("构造 WS 会话头失败: {e}")))?;
        req.headers_mut().insert(header_name, header_val);

        let (stream, _) = connect_async(req)
            .await
            .map_err(|e| NetError::NetworkRetryable(format!("ws_connect:{e}")))?;

        let mut conn = RelayWsConnection {
            stream,
            bound_membership_id: membership_id,
        };
        conn.send_frame(&RelayWsFrame::BindRoute {
            group_id,
            membership_id,
        })
        .await?;

        // 等待服务端确认 RouteBound，防止未绑定路由就开始投递导致静默丢包。
        let timeout_dur = Duration::from_millis(self.config.request_timeout_ms.max(1_000));
        let reply = tokio::time::timeout(timeout_dur, conn.recv_frame())
            .await
            .map_err(|_| NetError::NetworkRetryable("ws_bind_route_timeout".to_string()))??;

        match reply {
            Some(RelayWsFrame::RouteBound {
                membership_id: bound,
            }) if bound == membership_id => {
                debug!(membership_id = %membership_id, "远程中转 WS 路由绑定完成");
                Ok(conn)
            }
            Some(RelayWsFrame::Error(err)) => Err(NetError::RelayRejected {
                code: err.code,
                retryable: err.retryable,
                message: err.message,
            }),
            _ => Err(NetError::SecurityBlocked(
                "ws_bind_route_unexpected_response".to_string(),
            )),
        }
    }

    /// 发送无需会话令牌的 CBOR POST 请求（用于 `/v1/auth/begin` 与 `/v1/auth/finish`）。
    async fn post_cbor_unauthenticated<R: DeserializeOwned>(
        &self,
        path: &str,
        body: Vec<u8>,
    ) -> NetResult<R> {
        let url = self.endpoint_url(path);
        let resp = self
            .http
            .post(&url)
            .header(CONTENT_TYPE, CONTENT_TYPE_CBOR)
            .body(body)
            .send()
            .await
            .map_err(|e| NetError::NetworkRetryable(format!("http_post:{e}")))?;

        if resp.status() == StatusCode::UNAUTHORIZED || resp.status() == StatusCode::FORBIDDEN {
            let err = parse_error_response(resp).await;
            return Err(NetError::AuthFailed(err.to_string()));
        }
        if !resp.status().is_success() {
            return Err(parse_error_response(resp).await);
        }
        decode_cbor_response(resp).await
    }

    /// 发送携带会话令牌的 CBOR POST 请求，遇到 401 自动重新认证并重试一次。
    async fn post_cbor_authenticated<T: Serialize, R: DeserializeOwned>(
        &self,
        path: &str,
        payload: &T,
    ) -> NetResult<R> {
        let mut body = Vec::new();
        ciborium::into_writer(payload, &mut body)
            .map_err(|e| NetError::Codec(format!("CBOR 请求编码失败: {e}")))?;

        for attempt in 0..2 {
            let session = self.ensure_session().await?;
            let url = self.endpoint_url(path);
            let resp = self
                .http
                .post(&url)
                .header(CONTENT_TYPE, CONTENT_TYPE_CBOR)
                .header(HEADER_SESSION_TOKEN, session.token_hex())
                .body(body.clone())
                .send()
                .await
                .map_err(|e| NetError::NetworkRetryable(format!("http_post:{e}")))?;

            if resp.status() == StatusCode::UNAUTHORIZED && attempt == 0 {
                self.invalidate_session().await;
                continue;
            }
            if !resp.status().is_success() {
                return Err(parse_error_response(resp).await);
            }
            return decode_cbor_response(resp).await;
        }

        Err(NetError::AuthFailed("session_reauth_exhausted".to_string()))
    }

    /// 拼接 HTTP 完整接口地址。
    fn endpoint_url(&self, path: &str) -> String {
        let base = self.config.base_url.trim_end_matches('/');
        format!("{base}{path}")
    }

    /// 将 HTTP/HTTPS 基础地址转换为对应 WS/WSS 连接地址。
    fn ws_endpoint_url(&self) -> NetResult<String> {
        let mut parsed = url::Url::parse(&self.config.base_url)
            .map_err(|e| NetError::Codec(format!("非法中转地址: {e}")))?;
        let new_scheme = match parsed.scheme() {
            "https" | "wss" => "wss",
            "http" | "ws" => "ws",
            other => {
                return Err(NetError::Codec(format!("不支持的中转协议头: {other}")));
            }
        };
        parsed
            .set_scheme(new_scheme)
            .map_err(|_| NetError::Codec("切换 WS 协议头失败".to_string()))?;
        parsed.set_path(PATH_WS);
        Ok(parsed.to_string())
    }
}

/// 在线 WS 投递等待回执的唤醒结果。
enum WsDeliveryOutcome {
    Receipt(Box<SignedReceipt>),
    TargetOffline,
    SecurityBlocked(String),
}

/// 飞行中在线 WS 投递回执等待表类型别名。
type PendingReceiptMap =
    Arc<StdMutex<HashMap<(EventId, MembershipId), oneshot::Sender<WsDeliveryOutcome>>>>;

/// 入站 P2P 打洞信令转发回调类型：`(from_membership_id, signed_signal)`。
pub type P2pSignalHandler = Arc<dyn Fn(MembershipId, P2pSignalPayload) + Send + Sync>;

/// 远程中转入站业务处理回调集合（供已连接 WS 后台协程派发使用）。
#[derive(Clone)]
pub struct RelayInboundHandlers {
    /// 处理入站在线密文信封并返回目标签名回执。
    pub on_envelope: EnvelopeHandler,
    /// 处理成员变更记录广播（可选）。
    pub on_membership: Option<MembershipHandler>,
    /// 处理精确任务取消通知（可选）。
    pub on_cancel: Option<CancelHandler>,
    /// 处理对端经中转 WS 转发的签名 P2P 打洞信令（可选）。
    pub on_p2p_signal: Option<P2pSignalHandler>,
}

impl Default for RelayInboundHandlers {
    fn default() -> Self {
        Self {
            on_envelope: Arc::new(|_, _| {
                Err(PeerDispatchError::Retryable(
                    "unhandled_envelope".to_string(),
                ))
            }),
            on_membership: None,
            on_cancel: None,
            on_p2p_signal: None,
        }
    }
}

/// 活跃 WS 传输运行时句柄。
struct ActiveWsHandle {
    outbound_tx: mpsc::Sender<RelayWsFrame>,
    pending_receipts: PendingReceiptMap,
    task: JoinHandle<()>,
}

impl Drop for ActiveWsHandle {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// 实现 [`zclip_core::Transport`] 的远程密文中转传输适配器。
///
/// 投递策略：
/// 1. 若已连接 WS 在线通道，优先通过 `RelayWsFrame::DeliverEnvelope` 投递并等待目标签名回执；
/// 2. 若目标不在线（`TargetOffline`）、未连接 WS 或超时未收到目标签名回执，
///    自动改走 `/v1/events/stage` 短期暂存密文并准确返回 [`SendOutcome::StagedOnServer`]，绝不冒充已送达。
pub struct RelayTransport {
    client: Arc<RelayClient>,
    runtime: Handle,
    ws_handle: Arc<StdMutex<Option<ActiveWsHandle>>>,
    ws_receipt_wait: Duration,
}

impl RelayTransport {
    /// 创建远程密文中转传输适配器。
    pub fn new(client: Arc<RelayClient>, runtime: Handle) -> Self {
        Self {
            client,
            runtime,
            ws_handle: Arc::new(StdMutex::new(None)),
            ws_receipt_wait: Duration::from_millis(DEFAULT_WS_RECEIPT_WAIT_MS),
        }
    }

    /// 自定义在线 WS 等待目标签名回执的超时时长。
    pub fn with_ws_receipt_wait(mut self, wait: Duration) -> Self {
        self.ws_receipt_wait = wait;
        self
    }

    /// 获取底层 [`RelayClient`] 引用。
    pub fn client(&self) -> &Arc<RelayClient> {
        &self.client
    }

    /// 建立并挂载在线 WS 中转通道（自动收发实时密文、目标回执、成员广播与取消帧）。
    pub async fn connect_ws(
        &self,
        group_id: GroupId,
        membership_id: MembershipId,
        handlers: RelayInboundHandlers,
    ) -> NetResult<()> {
        let conn = self.client.connect_ws(group_id, membership_id).await?;
        let (mut ws_sink, mut ws_stream) = conn.into_inner().split();
        let (outbound_tx, mut outbound_rx) = mpsc::channel::<RelayWsFrame>(128);
        let outbound_tx_loop = outbound_tx.clone();
        let pending_receipts: PendingReceiptMap = Arc::new(StdMutex::new(HashMap::new()));
        let pending_reader = Arc::clone(&pending_receipts);

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    maybe_out = outbound_rx.recv() => {
                        let Some(frame) = maybe_out else {
                            break;
                        };
                        let mut buf = Vec::new();
                        if ciborium::into_writer(&frame, &mut buf).is_err() {
                            continue;
                        }
                        if ws_sink.send(WsMessage::Binary(buf)).await.is_err() {
                            break;
                        }
                    }
                    maybe_in = ws_stream.next() => {
                        let Some(Ok(msg)) = maybe_in else {
                            break;
                        };
                        match msg {
                            WsMessage::Binary(bytes) => {
                                let Ok(frame) = ciborium::from_reader::<RelayWsFrame, _>(bytes.as_slice()) else {
                                    warn!("忽略无法解析的 RelayWsFrame 二进制消息");
                                    continue;
                                };
                                handle_ws_inbound_frame(
                                    frame,
                                    &handlers,
                                    &pending_reader,
                                    &outbound_tx_loop,
                                ).await;
                            }
                            WsMessage::Ping(p) => {
                                let _ = ws_sink.send(WsMessage::Pong(p)).await;
                            }
                            WsMessage::Close(_) => break,
                            _ => {}
                        }
                    }
                }
            }
        });

        let mut guard = self.ws_handle.lock().expect("WS 句柄锁异常");
        *guard = Some(ActiveWsHandle {
            outbound_tx,
            pending_receipts,
            task,
        });
        Ok(())
    }

    /// 断开并释放当前活跃的 WS 在线通道。
    pub fn disconnect_ws(&self) {
        if let Ok(mut guard) = self.ws_handle.lock() {
            guard.take();
        }
    }

    /// 检查当前远程中转 WebSocket 在线通道是否处于活跃已连接状态。
    pub fn is_ws_connected(&self) -> bool {
        self.ws_handle
            .lock()
            .ok()
            .and_then(|guard| {
                guard
                    .as_ref()
                    .map(|h| !h.task.is_finished() && !h.outbound_tx.is_closed())
            })
            .unwrap_or(false)
    }

    /// 通过活跃 WS 在线通道向指定目标转发端到端签名的 [`P2pSignalPayload`] 打洞信令。
    pub fn send_p2p_signal(
        &self,
        target_mid: MembershipId,
        from_mid: MembershipId,
        signal: P2pSignalPayload,
    ) -> bool {
        let sender = self
            .ws_handle
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|h| h.outbound_tx.clone()));
        let Some(tx) = sender else {
            return false;
        };
        tx.try_send(RelayWsFrame::P2pSignal {
            target_membership_id: target_mid,
            from_membership_id: from_mid,
            signal,
        })
        .is_ok()
    }

    /// 异步执行在线优先、离线回退 `/v1/events/stage` 的密文投递流程。
    async fn send_envelope_async(
        &self,
        target_membership_id: MembershipId,
        envelope: &EncryptedEnvelope,
    ) -> SendOutcome {
        // 1. 若存在已连接的在线 WS 通道，优先尝试实时中转并等待目标签名回执。
        let ws_attempt = {
            let guard = self.ws_handle.lock().expect("WS 句柄锁异常");
            guard.as_ref().map(|h| {
                let (tx, rx) = oneshot::channel();
                if let Ok(mut pending) = h.pending_receipts.lock() {
                    pending.insert((envelope.descriptor.event_id, target_membership_id), tx);
                }
                (h.outbound_tx.clone(), Arc::clone(&h.pending_receipts), rx)
            })
        };

        if let Some((outbound_tx, pending_map, rx)) = ws_attempt {
            let key = (envelope.descriptor.event_id, target_membership_id);
            let frame = RelayWsFrame::DeliverEnvelope {
                target_membership_id,
                descriptor: envelope.descriptor.clone(),
                ciphertext_body: envelope.ciphertext_body.clone(),
            };
            if outbound_tx.send(frame).await.is_ok() {
                match tokio::time::timeout(self.ws_receipt_wait, rx).await {
                    Ok(Ok(WsDeliveryOutcome::Receipt(receipt))) => {
                        return SendOutcome::AcceptedByPeer {
                            route: DeliveryRoute::RelayServer,
                            receipt: *receipt,
                        };
                    }
                    Ok(Ok(WsDeliveryOutcome::SecurityBlocked(reason))) => {
                        return SendOutcome::SecurityBlocked(reason);
                    }
                    Ok(Ok(WsDeliveryOutcome::TargetOffline)) | Ok(Err(_)) | Err(_) => {
                        // 目标离线或未在窗口内收到目标回执：清理等待者并自动转入离线暂存。
                        if let Ok(mut pending) = pending_map.lock() {
                            pending.remove(&key);
                        }
                    }
                }
            } else if let Ok(mut pending) = pending_map.lock() {
                pending.remove(&key);
            }
        }

        // 2. 自动走 `/v1/events/stage` 短期密文暂存，严格返回 StagedOnServer（绝不冒充已送达）。
        match self
            .client
            .stage_event(envelope, vec![target_membership_id])
            .await
        {
            Ok(_) => SendOutcome::StagedOnServer,
            Err(err) => err.to_send_outcome(),
        }
    }
}

/// 分发处理中转 WS 收到的一条入站帧。
async fn handle_ws_inbound_frame(
    frame: RelayWsFrame,
    handlers: &RelayInboundHandlers,
    pending_receipts: &PendingReceiptMap,
    outbound_tx: &mpsc::Sender<RelayWsFrame>,
) {
    match frame {
        RelayWsFrame::Receipt { receipt, .. } => {
            let key = (receipt.event_id, receipt.target_membership_id);
            let waiter = pending_receipts
                .lock()
                .ok()
                .and_then(|mut map| map.remove(&key));
            if let Some(tx) = waiter {
                let _ = tx.send(WsDeliveryOutcome::Receipt(Box::new(receipt)));
            }
        }
        RelayWsFrame::TargetOffline {
            event_id,
            target_membership_id,
        } => {
            let key = (event_id, target_membership_id);
            let waiter = pending_receipts
                .lock()
                .ok()
                .and_then(|mut map| map.remove(&key));
            if let Some(tx) = waiter {
                let _ = tx.send(WsDeliveryOutcome::TargetOffline);
            }
        }
        RelayWsFrame::DeliverEnvelope {
            descriptor,
            ciphertext_body,
            ..
        } => {
            let source_mid = descriptor.source_membership_id;
            let envelope = EncryptedEnvelope {
                descriptor,
                ciphertext_body,
            };
            match (handlers.on_envelope)(&envelope, false) {
                Ok(receipt) => {
                    let _ = outbound_tx
                        .send(RelayWsFrame::Receipt {
                            to_membership_id: source_mid,
                            receipt,
                        })
                        .await;
                }
                Err(PeerDispatchError::SecurityBlocked(reason)) => {
                    let _ = outbound_tx
                        .send(RelayWsFrame::Error(RelayErrorEnvelope {
                            code: reason,
                            retryable: false,
                            message: "peer_security_blocked".to_string(),
                        }))
                        .await;
                }
                Err(PeerDispatchError::Retryable(reason)) => {
                    debug!(reason = %reason, "WS 入站信封暂不可处理");
                }
            }
        }
        RelayWsFrame::MembershipBroadcast {
            group_id, records, ..
        } => {
            if let Some(cb) = handlers.on_membership.as_ref() {
                let _ = cb(group_id, &records);
            }
        }
        RelayWsFrame::CancelForward { cancel, .. } => {
            if let Some(cb) = handlers.on_cancel.as_ref() {
                let _ = cb(&cancel);
            }
        }
        RelayWsFrame::Ping { ts_ms } => {
            let _ = outbound_tx.send(RelayWsFrame::Pong { ts_ms }).await;
        }
        RelayWsFrame::Error(err) => {
            if !err.retryable {
                // 收到不可重试安全错误时立即唤醒等待中的投递，防止错误降级。
                let waiters: Vec<_> = pending_receipts
                    .lock()
                    .ok()
                    .map(|mut map| map.drain().map(|(_, tx)| tx).collect())
                    .unwrap_or_default();
                for tx in waiters {
                    let _ = tx.send(WsDeliveryOutcome::SecurityBlocked(err.code.clone()));
                }
            }
        }
        RelayWsFrame::P2pSignal {
            from_membership_id,
            signal,
            ..
        } => {
            if let Some(cb) = handlers.on_p2p_signal.as_ref() {
                cb(from_membership_id, signal);
            }
        }
        RelayWsFrame::BindRoute { .. }
        | RelayWsFrame::RouteBound { .. }
        | RelayWsFrame::Pong { .. } => {}
    }
}

impl Transport for RelayTransport {
    fn send_envelope(
        &self,
        target_membership_id: MembershipId,
        envelope: &EncryptedEnvelope,
    ) -> SendOutcome {
        block_on_runtime(&self.runtime, async {
            self.send_envelope_async(target_membership_id, envelope)
                .await
        })
    }

    fn broadcast_membership(
        &self,
        group_id: GroupId,
        targets: &[MembershipId],
        records: &[MembershipRecord],
    ) -> usize {
        if targets.is_empty() {
            return 0;
        }
        let sender = self
            .ws_handle
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|h| h.outbound_tx.clone()));
        let Some(tx) = sender else {
            return 0;
        };
        let frame = RelayWsFrame::MembershipBroadcast {
            group_id,
            targets: targets.to_vec(),
            records: records.to_vec(),
        };
        let count = targets.len();
        block_on_runtime(&self.runtime, async move {
            if tx.send(frame).await.is_ok() {
                count
            } else {
                0
            }
        })
    }

    fn send_cancel(&self, target_membership_id: MembershipId, cancel: &SignedCancel) -> bool {
        let sender = self
            .ws_handle
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|h| h.outbound_tx.clone()));
        let client = Arc::clone(&self.client);
        let cancel_owned = cancel.clone();
        block_on_runtime(&self.runtime, async move {
            let mut delivered = false;
            if let Some(tx) = sender {
                if tx
                    .send(RelayWsFrame::CancelForward {
                        to_membership_id: target_membership_id,
                        cancel: cancel_owned.clone(),
                    })
                    .await
                    .is_ok()
                {
                    delivered = true;
                }
            }
            if client.submit_cancel(&cancel_owned).await.is_ok() {
                delivered = true;
            }
            delivered
        })
    }
}

/// 解码 HTTP CBOR 成功响应体。
async fn decode_cbor_response<T: DeserializeOwned>(resp: reqwest::Response) -> NetResult<T> {
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| NetError::NetworkRetryable(format!("read_http_body:{e}")))?;
    ciborium::from_reader(bytes.as_ref())
        .map_err(|e| NetError::Codec(format!("解析中转 CBOR 响应失败: {e}")))
}

/// 解析中转服务端非 2xx 错误响应（优先解析 `RelayErrorEnvelope`）。
async fn parse_error_response(resp: reqwest::Response) -> NetError {
    let status = resp.status();
    let bytes = resp.bytes().await.unwrap_or_default();
    if let Ok(env) = ciborium::from_reader::<RelayErrorEnvelope, _>(bytes.as_ref()) {
        return NetError::RelayRejected {
            code: env.code,
            retryable: env.retryable,
            message: env.message,
        };
    }
    if status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS {
        NetError::NetworkRetryable(format!("relay_http_{}", status.as_u16()))
    } else if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
        NetError::SecurityBlocked(format!("relay_http_{}", status.as_u16()))
    } else {
        NetError::RelayRejected {
            code: format!("http_{}", status.as_u16()),
            retryable: false,
            message: "中转请求被拒绝".to_string(),
        }
    }
}

/// 获取当前系统 Unix 毫秒时间戳。
fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
