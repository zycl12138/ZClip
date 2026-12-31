//! 远程密文中转与离线补收客户端模块。
//!
//! 严格复用 `zclip_protocol::relay::*` 的路径常量、请求头常量与 DTO（CBOR `application/cbor` 编解码）：
//! - `RelayClient`：完成两步 Ed25519 挑战认证与会话自动续期、离线暂存（`/v1/events/stage` + `/v1/blobs/{digest}`）、
//!   离线补收（`/v1/backfill` + `/v1/blobs/{digest}` 且强制校验密文摘要）、回执/取消提交与 WebSocket 在线路由绑定；
//! - `RelayTransport`：实现 `zclip_core::Transport`，优先走已连接 WS 在线等待目标签名回执，
//!   目标离线或超时未收到回执时自动走 `/v1/events/stage` 短期暂存并准确返回 `SendOutcome::StagedOnServer`，绝不冒充送达。

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::{SinkExt, StreamExt};
use reqwest::header::{HeaderMap, HeaderValue, CONTENT_TYPE};
use reqwest::StatusCode;
use serde::{de::DeserializeOwned, Serialize};
use tokio::net::TcpStream;
use tokio::runtime::Handle;
use tokio::sync::{mpsc, oneshot, watch, Mutex as AsyncMutex, Notify, RwLock};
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
    RelayErrorEnvelope, RelayWsFrame, StageEventRequest, StageEventResponse, StageFileChunkSpec,
    StageFileRequest, StageFileResponse, StageFileUploadTicket, CONTENT_TYPE_CBOR, HEADER_EVENT_ID,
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

/// 默认 WS 写协程主动发送协议层心跳 Ping 的周期（25 秒）。
pub const DEFAULT_WS_PING_INTERVAL: Duration = Duration::from_secs(25);

/// 默认 WS 读协程空闲超时（60 秒无任何帧或 Pong 即判定半开死链并触发重连）。
pub const DEFAULT_WS_READ_TIMEOUT: Duration = Duration::from_secs(60);

/// 默认 WS 断线自动重连初始退避（1 秒）。
pub const DEFAULT_WS_RECONNECT_INITIAL_BACKOFF: Duration = Duration::from_secs(1);

/// 默认 WS 断线自动重连最大退避（30 秒）。
pub const DEFAULT_WS_RECONNECT_MAX_BACKOFF: Duration = Duration::from_secs(30);

/// WS 单次写帧超时上限（15 秒）。
const WS_WRITE_TIMEOUT: Duration = Duration::from_secs(15);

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
    /// 单飞认证互斥锁，防止令牌过期瞬间多个并发请求惊群重复认证。
    auth_lock: Arc<AsyncMutex<()>>,
}

impl RelayClient {
    /// 构造远程密文中转客户端实例。
    pub fn new(config: RelayClientConfig, keys: Arc<DeviceKeyMaterial>) -> NetResult<Self> {
        let timeout_ms = if config.request_timeout_ms == 0 {
            DEFAULT_RELAY_TIMEOUT_MS
        } else {
            config.request_timeout_ms
        };
        // 确保纯 Rust ring 密码学提供者已就绪（配合 reqwest 0.13 `rustls-no-provider`，零 OpenSSL/aws-lc-rs 依赖）。
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let http = reqwest::Client::builder()
            .timeout(Duration::from_millis(timeout_ms))
            .build()
            .map_err(|e| NetError::NetworkRetryable(format!("构建 HTTP 客户端失败: {e}")))?;

        Ok(Self {
            config,
            keys,
            http,
            session: Arc::new(RwLock::new(None)),
            auth_lock: Arc::new(AsyncMutex::new(())),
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

    /// 获取当前有效会话令牌；若不存在或即将过期则单飞串行执行续期认证，防止并发惊群。
    pub async fn ensure_session(&self) -> NetResult<RelaySession> {
        let now_ms = current_unix_ms();
        if let Some(existing) = self.session.read().await.clone() {
            if existing.is_valid_at(now_ms) {
                return Ok(existing);
            }
        }
        let _guard = self.auth_lock.lock().await;
        // 拿到单飞锁后二次检查，避免前一个协程已刷新完毕时重复认证。
        let now_ms_after_lock = current_unix_ms();
        if let Some(existing) = self.session.read().await.clone() {
            if existing.is_valid_at(now_ms_after_lock) {
                return Ok(existing);
            }
        }
        self.authenticate().await
    }

    /// 清除本地缓存会话（例如收到 401 时强制下次重新认证）。
    pub async fn invalidate_session(&self) {
        *self.session.write().await = None;
    }

    /// 仅当缓存会话仍等于给定旧令牌时清除缓存，防止并发 401 误删其他协程刚刷新出的新令牌。
    async fn invalidate_session_if_matches(&self, stale_token: [u8; 16]) {
        let mut guard = self.session.write().await;
        if guard
            .as_ref()
            .is_some_and(|s| s.session_token == stale_token)
        {
            *guard = None;
        }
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

    /// 上传密文体 Blob 至 `/v1/blobs/{digest_hex}`，遇 HTTP 401 自动刷新会话并重试一次。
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
        let url = self.endpoint_url(&path);

        for attempt in 0..2 {
            let session = self.ensure_session().await?;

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

            if resp.status() == StatusCode::UNAUTHORIZED && attempt == 0 {
                self.invalidate_session_if_matches(session.session_token)
                    .await;
                continue;
            }
            if resp.status().is_success() {
                return Ok(());
            }
            return Err(parse_error_response(resp).await);
        }

        Err(NetError::AuthFailed(
            "upload_blob_reauth_exhausted".to_string(),
        ))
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

    /// 下载单条离线补收事件对应的密文 Blob（`GET /v1/blobs/{digest_hex}`），遇 401 自动刷新重试并核验长度与 SHA-256 摘要。
    pub async fn download_blob(
        &self,
        item: &BackfillEventItem,
        target_membership_id: MembershipId,
    ) -> NetResult<Vec<u8>> {
        let path = blob_path(&item.descriptor.ciphertext_digest);
        let url = self.endpoint_url(&path);

        for attempt in 0..2 {
            let session = self.ensure_session().await?;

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

            if resp.status() == StatusCode::UNAUTHORIZED && attempt == 0 {
                self.invalidate_session_if_matches(session.session_token)
                    .await;
                continue;
            }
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
            return Ok(bytes);
        }

        Err(NetError::AuthFailed(
            "download_blob_reauth_exhausted".to_string(),
        ))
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

    /// 使用本机设备私钥自动签发 [`StageFileRequest::sign`] 并提交分块文件暂存登记（便捷方法）。
    pub async fn stage_signed_file_chunks(
        &self,
        event_id: EventId,
        origin_group_id: GroupId,
        targets: Vec<MembershipId>,
        expires_at_ms: u64,
        chunks: Vec<StageFileChunkSpec>,
    ) -> NetResult<StageFileResponse> {
        let req = StageFileRequest::sign(
            event_id,
            origin_group_id,
            &self.keys,
            targets,
            expires_at_ms,
            chunks,
        )?;
        self.stage_file_chunks(&req).await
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

    /// 复用 `GET /v1/blobs/{digest_hex}` 下载单个跨网加密文件分块，遇 401 自动刷新重试并强制校验字节上限与 SHA-256 摘要。
    pub async fn download_file_chunk(
        &self,
        target_mid: MembershipId,
        event_id: EventId,
        expected_digest: Digest32,
    ) -> NetResult<Vec<u8>> {
        let path = blob_path(&expected_digest);
        let url = self.endpoint_url(&path);

        for attempt in 0..2 {
            let session = self.ensure_session().await?;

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

            if resp.status() == StatusCode::UNAUTHORIZED && attempt == 0 {
                self.invalidate_session_if_matches(session.session_token)
                    .await;
                continue;
            }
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
            return Ok(bytes);
        }

        Err(NetError::AuthFailed(
            "download_file_chunk_reauth_exhausted".to_string(),
        ))
    }

    /// 建立 WebSocket 长连接并立即发送 [`RelayWsFrame::BindRoute`] 绑定当前入组路由（握手遇 HTTP 401 自动刷新会话重试一次）。
    pub async fn connect_ws(
        &self,
        group_id: GroupId,
        membership_id: MembershipId,
    ) -> NetResult<RelayWsConnection> {
        let ws_url = self.ws_endpoint_url()?;
        let mut connected_stream = None;

        for attempt in 0..2 {
            let session = self.ensure_session().await?;
            let mut req = ws_url
                .as_str()
                .into_client_request()
                .map_err(|e| NetError::Codec(format!("构造 WS 请求失败: {e}")))?;
            let header_name = HeaderName::from_static(HEADER_SESSION_TOKEN);
            let header_val =
                tokio_tungstenite::tungstenite::http::HeaderValue::from_str(&session.token_hex())
                    .map_err(|e| NetError::Codec(format!("构造 WS 会话头失败: {e}")))?;
            req.headers_mut().insert(header_name, header_val);

            match connect_async(req).await {
                Ok((stream, _)) => {
                    connected_stream = Some(stream);
                    break;
                }
                Err(tokio_tungstenite::tungstenite::Error::Http(resp))
                    if resp.status().as_u16() == StatusCode::UNAUTHORIZED.as_u16() =>
                {
                    if attempt == 0 {
                        self.invalidate_session_if_matches(session.session_token)
                            .await;
                        continue;
                    }
                    return Err(NetError::AuthFailed("ws_connect_http_401".to_string()));
                }
                Err(e) => {
                    return Err(NetError::NetworkRetryable(format!("ws_connect:{e}")));
                }
            }
        }

        let stream = connected_stream
            .ok_or_else(|| NetError::AuthFailed("ws_connect_reauth_exhausted".to_string()))?;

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
                self.invalidate_session_if_matches(session.session_token)
                    .await;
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

    /// 将 HTTP/HTTPS 基础地址转换为对应 WS/WSS 连接地址，完整保留反向代理子路径前缀。
    ///
    /// 例如：`https://host/zclip` -> `wss://host/zclip/v1/ws`。
    pub fn ws_endpoint_url(&self) -> NetResult<String> {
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
        let base_path = parsed.path().trim_end_matches('/');
        let joined_path = format!("{base_path}{PATH_WS}");
        parsed.set_path(&joined_path);
        Ok(parsed.to_string())
    }
}

/// 在线 WS 投递等待回执的唤醒结果。
enum WsDeliveryOutcome {
    Receipt(Box<SignedReceipt>),
    TargetOffline,
}

/// WS 写协程内部出站消息项（统一封装业务帧与协议层 Pong 帧，大帧装箱降低通道内存占用）。
enum WsOutboundItem {
    Frame(Box<RelayWsFrame>),
    Pong(Vec<u8>),
}

/// 飞行中在线 WS 投递回执等待表（按 `(EventId, MembershipId)` 存储多等待者列表，防同键覆盖）。
type PendingReceiptMap =
    Arc<StdMutex<HashMap<(EventId, MembershipId), Vec<(u64, oneshot::Sender<WsDeliveryOutcome>)>>>>;

/// 在线 WS 投递等待者 Drop Guard，确保 Future 被取消或超时返回时自动移除自身等待者，绝不泄漏或误删同键其他等待者。
struct PendingReceiptGuard {
    map: PendingReceiptMap,
    key: (EventId, MembershipId),
    waiter_id: u64,
}

impl Drop for PendingReceiptGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.map.lock() {
            if let Some(list) = guard.get_mut(&self.key) {
                list.retain(|(id, _)| *id != self.waiter_id);
                if list.is_empty() {
                    guard.remove(&self.key);
                }
            }
        }
    }
}

/// 入站 P2P 打洞信令转发回调类型：`(from_membership_id, signed_signal)`。
pub type P2pSignalHandler = Arc<dyn Fn(MembershipId, P2pSignalPayload) + Send + Sync>;

/// 远程中转 WS 断线自动重连并重新 `BindRoute` 成功后的回调类型（可供上层触发离线补收）。
pub type RelayReconnectCallback = Arc<dyn Fn() + Send + Sync>;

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

/// 活跃 WS 传输监督运行时句柄（托管独立读/写双协程与断线指数退避自动重连循环）。
struct ActiveWsHandle {
    connected: Arc<AtomicBool>,
    reconnecting: Arc<AtomicBool>,
    reconnect_now: Arc<Notify>,
    outbound_tx: Arc<StdMutex<Option<mpsc::Sender<WsOutboundItem>>>>,
    pending_receipts: PendingReceiptMap,
    shutdown_tx: watch::Sender<bool>,
    supervisor_task: JoinHandle<()>,
}

impl Drop for ActiveWsHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        self.connected.store(false, Ordering::Release);
        if let Ok(mut tx_slot) = self.outbound_tx.lock() {
            tx_slot.take();
        }
        self.supervisor_task.abort();
    }
}

/// 实现 [`zclip_core::Transport`] 的远程密文中转传输适配器。
///
/// 投递与保活策略：
/// 1. WS 写循环（出站帧 + 25s 主动 Ping）与 WS 读循环（入站帧 + 60s 读超时检测半开死链）彻底拆分为双独立协程，杜绝单协程 `select!` 自死锁；
/// 2. 后台断线自动指数退避重连（1s→2s→4s→...→30s），重连成功后自动重新 `BindRoute` 并触发可选 `on_reconnected` 回调；
/// 3. 若已连接 WS 在线通道，优先通过 `RelayWsFrame::DeliverEnvelope` 投递并等待目标签名回执；
/// 4. 若目标不在线（`TargetOffline`）、未连接 WS 或超时未收到目标签名回执，
///    自动改走 `/v1/events/stage` 短期暂存密文并准确返回 [`SendOutcome::StagedOnServer`]，绝不冒充已送达。
pub struct RelayTransport {
    client: Arc<RelayClient>,
    runtime: Handle,
    ws_handle: Arc<StdMutex<Option<ActiveWsHandle>>>,
    on_reconnected: Arc<StdMutex<Option<RelayReconnectCallback>>>,
    ws_receipt_wait: Duration,
    ws_ping_interval: Duration,
    ws_read_timeout: Duration,
    ws_reconnect_initial_backoff: Duration,
    ws_reconnect_max_backoff: Duration,
    next_waiter_id: AtomicU64,
}

impl RelayTransport {
    /// 创建远程密文中转传输适配器。
    pub fn new(client: Arc<RelayClient>, runtime: Handle) -> Self {
        Self {
            client,
            runtime,
            ws_handle: Arc::new(StdMutex::new(None)),
            on_reconnected: Arc::new(StdMutex::new(None)),
            ws_receipt_wait: Duration::from_millis(DEFAULT_WS_RECEIPT_WAIT_MS),
            ws_ping_interval: DEFAULT_WS_PING_INTERVAL,
            ws_read_timeout: DEFAULT_WS_READ_TIMEOUT,
            ws_reconnect_initial_backoff: DEFAULT_WS_RECONNECT_INITIAL_BACKOFF,
            ws_reconnect_max_backoff: DEFAULT_WS_RECONNECT_MAX_BACKOFF,
            next_waiter_id: AtomicU64::new(1),
        }
    }

    /// 自定义在线 WS 等待目标签名回执的超时时长。
    pub fn with_ws_receipt_wait(mut self, wait: Duration) -> Self {
        self.ws_receipt_wait = wait;
        self
    }

    /// 自定义 WS 主动心跳 Ping 周期与读空闲死链检测超时。
    pub fn with_ws_heartbeat(mut self, ping_interval: Duration, read_timeout: Duration) -> Self {
        self.ws_ping_interval = ping_interval.max(Duration::from_millis(20));
        self.ws_read_timeout = read_timeout.max(Duration::from_millis(50));
        self
    }

    /// 自定义 WS 断线自动重连指数退避的初始值与上限。
    pub fn with_ws_reconnect_backoff(mut self, initial: Duration, max: Duration) -> Self {
        self.ws_reconnect_initial_backoff = initial.max(Duration::from_millis(10));
        self.ws_reconnect_max_backoff = max.max(self.ws_reconnect_initial_backoff);
        self
    }

    /// 构造期注册 WS 断线重连成功后的回调（便于上层在重连后立即拉取离线补收）。
    pub fn with_on_reconnected(self, callback: RelayReconnectCallback) -> Self {
        self.set_on_reconnected(Some(callback));
        self
    }

    /// 运行期设置或清除 WS 断线重连成功回调。
    pub fn set_on_reconnected(&self, callback: Option<RelayReconnectCallback>) {
        if let Ok(mut guard) = self.on_reconnected.lock() {
            *guard = callback;
        }
    }

    /// 获取底层 [`RelayClient`] 引用。
    pub fn client(&self) -> &Arc<RelayClient> {
        &self.client
    }

    /// 建立并挂载在线 WS 中转通道（拆分读写双独立协程 + 心跳保活 + 断线指数退避自动重连）。
    pub async fn connect_ws(
        &self,
        group_id: GroupId,
        membership_id: MembershipId,
        handlers: RelayInboundHandlers,
    ) -> NetResult<()> {
        let initial_conn = self.client.connect_ws(group_id, membership_id).await?;
        let connected = Arc::new(AtomicBool::new(true));
        let reconnecting = Arc::new(AtomicBool::new(false));
        let reconnect_now = Arc::new(Notify::new());
        let outbound_tx_slot: Arc<StdMutex<Option<mpsc::Sender<WsOutboundItem>>>> =
            Arc::new(StdMutex::new(None));
        let pending_receipts: PendingReceiptMap = Arc::new(StdMutex::new(HashMap::new()));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let client = Arc::clone(&self.client);
        let connected_sup = Arc::clone(&connected);
        let reconnecting_sup = Arc::clone(&reconnecting);
        let reconnect_now_sup = Arc::clone(&reconnect_now);
        let outbound_slot_sup = Arc::clone(&outbound_tx_slot);
        let pending_sup = Arc::clone(&pending_receipts);
        let on_reconnected_sup = Arc::clone(&self.on_reconnected);
        let ping_interval = self.ws_ping_interval;
        let read_timeout = self.ws_read_timeout;
        let reconnect_initial = self.ws_reconnect_initial_backoff;
        let reconnect_max = self.ws_reconnect_max_backoff;

        // 预先创建首轮会话的出站通道并挂载，确保 connect_ws 返回时立即可发帧。
        let (first_tx, first_rx) = mpsc::channel::<WsOutboundItem>(128);
        *outbound_tx_slot.lock().expect("WS 出站通道锁异常") = Some(first_tx.clone());

        let supervisor_task = tokio::spawn(async move {
            let mut current_session = Some((initial_conn, first_tx, first_rx));
            let mut backoff = reconnect_initial;
            let mut fast_reconnect = false;

            loop {
                let (conn, session_tx, mut session_rx) = match current_session.take() {
                    Some(s) => s,
                    None => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                        if fast_reconnect {
                            fast_reconnect = false;
                            backoff = reconnect_initial;
                        } else {
                            // 等待指数退避后自动重连（显式 disconnect_ws 或网络恢复信号立即中断）。
                            tokio::select! {
                                biased;
                                changed = shutdown_rx.changed() => {
                                    if changed.is_err() || *shutdown_rx.borrow() {
                                        break;
                                    }
                                }
                                _ = reconnect_now_sup.notified() => {
                                    backoff = reconnect_initial;
                                    info!(membership_id = %membership_id, "收到网络快路径恢复信号，立即打断 WS 指数退避并重连");
                                }
                                _ = tokio::time::sleep(backoff) => {}
                            }
                        }
                        if *shutdown_rx.borrow() {
                            break;
                        }

                        // 标记进入重连单飞态，并排空本次重连前可能并发合并进来的冗余唤醒 permit。
                        reconnecting_sup.store(true, Ordering::Release);
                        tokio::select! {
                            biased;
                            _ = reconnect_now_sup.notified() => {}
                            _ = std::future::ready(()) => {}
                        }
                        let connect_res = client.connect_ws(group_id, membership_id).await;
                        reconnecting_sup.store(false, Ordering::Release);

                        match connect_res {
                            Ok(new_conn) => {
                                backoff = reconnect_initial;
                                let (tx, rx) = mpsc::channel::<WsOutboundItem>(128);
                                if let Ok(mut slot) = outbound_slot_sup.lock() {
                                    *slot = Some(tx.clone());
                                }
                                connected_sup.store(true, Ordering::Release);
                                info!(membership_id = %membership_id, "远程中转 WS 断线自动重连并重新绑定路由成功");
                                if let Some(cb) =
                                    on_reconnected_sup.lock().ok().and_then(|g| g.clone())
                                {
                                    cb();
                                }
                                (new_conn, tx, rx)
                            }
                            Err(err) => {
                                warn!(
                                    error = %err,
                                    next_backoff_ms = backoff.as_millis() as u64,
                                    "远程中转 WS 自动重连失败，指数退避后重试"
                                );
                                backoff = backoff.saturating_mul(2).min(reconnect_max);
                                continue;
                            }
                        }
                    }
                };

                let (mut ws_sink, mut ws_stream) = conn.into_inner().split();
                let (session_stop_tx, mut writer_stop_rx) = watch::channel(false);
                let mut reader_stop_rx = session_stop_tx.subscribe();
                let mut writer_shutdown_rx = shutdown_rx.clone();
                let mut reader_shutdown_rx = shutdown_rx.clone();

                // 独立写协程：消费 outbound_rx 并按 25s 周期发送 WS Ping 保活，绝不与读协程共享单任务阻塞。
                let writer_stop_notify = session_stop_tx.clone();
                let writer_task = tokio::spawn(async move {
                    let first_tick = tokio::time::Instant::now() + ping_interval;
                    let mut ping_ticker = tokio::time::interval_at(first_tick, ping_interval);
                    ping_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

                    loop {
                        tokio::select! {
                            biased;
                            changed = writer_shutdown_rx.changed() => {
                                if changed.is_err() || *writer_shutdown_rx.borrow() {
                                    let _ = tokio::time::timeout(
                                        Duration::from_secs(1),
                                        ws_sink.send(WsMessage::Close(None)),
                                    )
                                    .await;
                                    break;
                                }
                            }
                            changed = writer_stop_rx.changed() => {
                                if changed.is_err() || *writer_stop_rx.borrow() {
                                    break;
                                }
                            }
                            maybe_out = session_rx.recv() => {
                                let Some(item) = maybe_out else {
                                    break;
                                };
                                let ws_msg = match item {
                                    WsOutboundItem::Frame(frame) => {
                                        let mut buf = Vec::new();
                                        if ciborium::into_writer(&*frame, &mut buf).is_err() {
                                            continue;
                                        }
                                        WsMessage::Binary(buf)
                                    }
                                    WsOutboundItem::Pong(payload) => WsMessage::Pong(payload),
                                };
                                match tokio::time::timeout(WS_WRITE_TIMEOUT, ws_sink.send(ws_msg)).await {
                                    Ok(Ok(())) => {}
                                    _ => break,
                                }
                            }
                            _ = ping_ticker.tick() => {
                                match tokio::time::timeout(
                                    WS_WRITE_TIMEOUT,
                                    ws_sink.send(WsMessage::Ping(Vec::new())),
                                )
                                .await
                                {
                                    Ok(Ok(())) => {}
                                    _ => break,
                                }
                            }
                        }
                    }
                    let _ = writer_stop_notify.send(true);
                });

                // 独立读协程：带 60s 读超时检测半开死链，解析帧并通过异步通道交由写协程发送回执/Pong。
                let reader_handlers = handlers.clone();
                let reader_pending = Arc::clone(&pending_sup);
                let reader_outbound_tx = session_tx.clone();
                let reader_stop_notify = session_stop_tx.clone();
                let reader_task = tokio::spawn(async move {
                    loop {
                        let next_item = tokio::select! {
                            biased;
                            changed = reader_shutdown_rx.changed() => {
                                if changed.is_err() || *reader_shutdown_rx.borrow() {
                                    break;
                                }
                                continue;
                            }
                            changed = reader_stop_rx.changed() => {
                                if changed.is_err() || *reader_stop_rx.borrow() {
                                    break;
                                }
                                continue;
                            }
                            res = tokio::time::timeout(read_timeout, ws_stream.next()) => res,
                        };

                        let msg = match next_item {
                            Ok(Some(Ok(msg))) => msg,
                            Ok(Some(Err(err))) => {
                                debug!(error = %err, "远程中转 WS 读协程连接错误，准备重连");
                                break;
                            }
                            Ok(None) => {
                                debug!("远程中转 WS 对端关闭连接");
                                break;
                            }
                            Err(_) => {
                                warn!(
                                    timeout_secs = read_timeout.as_secs(),
                                    "远程中转 WS 读空闲超时（疑似半开死链），触发断开重连"
                                );
                                break;
                            }
                        };

                        match msg {
                            WsMessage::Binary(bytes) => {
                                let Ok(frame) =
                                    ciborium::from_reader::<RelayWsFrame, _>(bytes.as_slice())
                                else {
                                    warn!("忽略无法解析的 RelayWsFrame 二进制消息");
                                    continue;
                                };
                                handle_ws_inbound_frame(
                                    frame,
                                    &reader_handlers,
                                    &reader_pending,
                                    &reader_outbound_tx,
                                )
                                .await;
                            }
                            WsMessage::Ping(payload) => {
                                let _ = reader_outbound_tx.try_send(WsOutboundItem::Pong(payload));
                            }
                            WsMessage::Pong(_) => {}
                            WsMessage::Close(_) => break,
                            WsMessage::Text(_) | WsMessage::Frame(_) => {}
                        }
                    }
                    let _ = reader_stop_notify.send(true);
                });

                let both_tasks = async {
                    let _ = tokio::join!(writer_task, reader_task);
                };
                tokio::pin!(both_tasks);

                tokio::select! {
                    biased;
                    _ = &mut both_tasks => {}
                    _ = reconnect_now_sup.notified() => {
                        if !*shutdown_rx.borrow() {
                            info!(membership_id = %membership_id, "活跃 WS 会话收到网络快路径恢复信号，主动关闭旧连接并立即重建");
                            reconnecting_sup.store(true, Ordering::Release);
                            fast_reconnect = true;
                            let _ = session_stop_tx.send(true);
                        }
                        both_tasks.await;
                    }
                }

                // 本轮连接已断开：立刻标记离线、清空出站通道并唤醒所有在途等待回执转入 HTTP 离线暂存。
                connected_sup.store(false, Ordering::Release);
                if let Ok(mut slot) = outbound_slot_sup.lock() {
                    slot.take();
                }
                fail_all_pending_as_offline(&pending_sup);

                if *shutdown_rx.borrow() {
                    reconnecting_sup.store(false, Ordering::Release);
                    break;
                }
            }
        });

        let mut guard = self.ws_handle.lock().expect("WS 句柄锁异常");
        *guard = Some(ActiveWsHandle {
            connected,
            reconnecting,
            reconnect_now,
            outbound_tx: outbound_tx_slot,
            pending_receipts,
            shutdown_tx,
            supervisor_task,
        });
        Ok(())
    }

    /// 网络切换或系统唤醒快路径：立刻唤醒后台 WS 重连循环。
    ///
    /// - 若 WS 正处于长指数退避休眠等待，立刻打断等待并重置退避尝试重连；
    /// - 若 WS 处于疑似半开连接状态，主动安全终止旧读写会话并零延迟重建长连接；
    /// - 重连成功后自动复用 `on_reconnected` 回调触发离线补收；
    /// - 内置单飞保护，正在重连途中重复调用不会触发并发或冗余重连。
    pub fn trigger_reconnect_now(&self) {
        if let Ok(guard) = self.ws_handle.lock() {
            if let Some(handle) = guard.as_ref() {
                if !handle.supervisor_task.is_finished()
                    && handle
                        .reconnecting
                        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                {
                    handle.reconnect_now.notify_one();
                }
            }
        }
    }

    /// 断开并释放当前活跃的 WS 在线通道，并停止后台自动重连循环。
    pub fn disconnect_ws(&self) {
        if let Ok(mut guard) = self.ws_handle.lock() {
            if let Some(handle) = guard.take() {
                let _ = handle.shutdown_tx.send(true);
                handle.connected.store(false, Ordering::Release);
                if let Ok(mut slot) = handle.outbound_tx.lock() {
                    slot.take();
                }
                fail_all_pending_as_offline(&handle.pending_receipts);
                drop(handle);
            }
        }
    }

    /// 检查当前远程中转 WebSocket 在线通道是否处于活跃已连接状态。
    pub fn is_ws_connected(&self) -> bool {
        self.ws_handle
            .lock()
            .ok()
            .and_then(|guard| {
                guard.as_ref().map(|h| {
                    h.connected.load(Ordering::Acquire)
                        && !h.supervisor_task.is_finished()
                        && h.outbound_tx
                            .lock()
                            .ok()
                            .and_then(|slot| slot.as_ref().map(|tx| !tx.is_closed()))
                            .unwrap_or(false)
                })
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
        let sender = self.active_outbound_sender();
        let Some(tx) = sender else {
            return false;
        };
        tx.try_send(WsOutboundItem::Frame(Box::new(RelayWsFrame::P2pSignal {
            target_membership_id: target_mid,
            from_membership_id: from_mid,
            signal,
        })))
        .is_ok()
    }

    /// 获取当前活跃在线 WS 写协程发送端（仅当连接在线且未关闭时返回 `Some`）。
    fn active_outbound_sender(&self) -> Option<mpsc::Sender<WsOutboundItem>> {
        let guard = self.ws_handle.lock().ok()?;
        let handle = guard.as_ref()?;
        if !handle.connected.load(Ordering::Acquire) || handle.supervisor_task.is_finished() {
            return None;
        }
        let slot = handle.outbound_tx.lock().ok()?;
        slot.as_ref().filter(|tx| !tx.is_closed()).cloned()
    }

    /// 异步执行在线优先、离线回退 `/v1/events/stage` 的密文投递流程。
    async fn send_envelope_async(
        &self,
        target_membership_id: MembershipId,
        envelope: &EncryptedEnvelope,
    ) -> SendOutcome {
        // 1. 若存在已连接的在线 WS 通道，优先尝试实时中转并等待目标签名回执。
        let key = (envelope.descriptor.event_id, target_membership_id);
        let waiter_id = self.next_waiter_id.fetch_add(1, Ordering::AcqRel);
        let ws_attempt = {
            let guard = self.ws_handle.lock().expect("WS 句柄锁异常");
            guard.as_ref().and_then(|h| {
                if !h.connected.load(Ordering::Acquire) || h.supervisor_task.is_finished() {
                    return None;
                }
                let tx_out = h
                    .outbound_tx
                    .lock()
                    .ok()
                    .and_then(|slot| slot.as_ref().filter(|t| !t.is_closed()).cloned())?;
                let (tx, rx) = oneshot::channel();
                if let Ok(mut pending) = h.pending_receipts.lock() {
                    pending.entry(key).or_default().push((waiter_id, tx));
                }
                Some((tx_out, Arc::clone(&h.pending_receipts), rx))
            })
        };

        if let Some((outbound_tx, pending_map, rx)) = ws_attempt {
            // Drop Guard 确保 Future 被取消、超时或发送失败时自动精准移除本 waiter_id，不覆盖也不泄漏。
            let _waiter_guard = PendingReceiptGuard {
                map: pending_map,
                key,
                waiter_id,
            };
            let frame = RelayWsFrame::DeliverEnvelope {
                target_membership_id,
                descriptor: envelope.descriptor.clone(),
                ciphertext_body: envelope.ciphertext_body.clone(),
            };
            if outbound_tx
                .send(WsOutboundItem::Frame(Box::new(frame)))
                .await
                .is_ok()
            {
                match tokio::time::timeout(self.ws_receipt_wait, rx).await {
                    Ok(Ok(WsDeliveryOutcome::Receipt(receipt))) => {
                        return SendOutcome::AcceptedByPeer {
                            route: DeliveryRoute::RelayServer,
                            receipt: *receipt,
                        };
                    }
                    Ok(Ok(WsDeliveryOutcome::TargetOffline)) | Ok(Err(_)) | Err(_) => {
                        // 目标离线或未在窗口内收到目标回执：退出作用域触发 Drop Guard 清理并转离线暂存。
                    }
                }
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

/// 连接中断时将所有飞行中等待回执唤醒为 `TargetOffline`，促使调用方立即回退 HTTP 离线暂存。
fn fail_all_pending_as_offline(pending_receipts: &PendingReceiptMap) {
    let waiters: Vec<oneshot::Sender<WsDeliveryOutcome>> = pending_receipts
        .lock()
        .ok()
        .map(|mut map| {
            map.drain()
                .flat_map(|(_, list)| list.into_iter().map(|(_, tx)| tx))
                .collect()
        })
        .unwrap_or_default();
    for tx in waiters {
        let _ = tx.send(WsDeliveryOutcome::TargetOffline);
    }
}

/// 分发处理中转 WS 收到的一条入站帧。
async fn handle_ws_inbound_frame(
    frame: RelayWsFrame,
    handlers: &RelayInboundHandlers,
    pending_receipts: &PendingReceiptMap,
    outbound_tx: &mpsc::Sender<WsOutboundItem>,
) {
    match frame {
        RelayWsFrame::Receipt { receipt, .. } => {
            let key = (receipt.event_id, receipt.target_membership_id);
            let waiters = pending_receipts
                .lock()
                .ok()
                .and_then(|mut map| map.remove(&key))
                .unwrap_or_default();
            for (_id, tx) in waiters {
                let _ = tx.send(WsDeliveryOutcome::Receipt(Box::new(receipt.clone())));
            }
        }
        RelayWsFrame::TargetOffline {
            event_id,
            target_membership_id,
        } => {
            let key = (event_id, target_membership_id);
            let waiters = pending_receipts
                .lock()
                .ok()
                .and_then(|mut map| map.remove(&key))
                .unwrap_or_default();
            for (_id, tx) in waiters {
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
                        .send(WsOutboundItem::Frame(Box::new(RelayWsFrame::Receipt {
                            to_membership_id: source_mid,
                            receipt,
                        })))
                        .await;
                }
                Err(PeerDispatchError::SecurityBlocked(reason)) => {
                    let _ = outbound_tx
                        .send(WsOutboundItem::Frame(Box::new(RelayWsFrame::Error(
                            RelayErrorEnvelope {
                                code: reason,
                                retryable: false,
                                message: "peer_security_blocked".to_string(),
                            },
                        ))))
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
            let _ = outbound_tx
                .send(WsOutboundItem::Frame(Box::new(RelayWsFrame::Pong {
                    ts_ms,
                })))
                .await;
        }
        RelayWsFrame::Error(err) => {
            // 通用 Error 帧未携带 event_id / target_membership_id，仅记录告警，
            // 严禁执行 pending_receipts.drain() 误杀其他无关在途投递任务！
            warn!(
                code = %err.code,
                retryable = err.retryable,
                message = %err.message,
                "收到中转 WS 通用错误帧，仅记录告警而不连坐取消无关在途投递"
            );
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
        if targets.is_empty() || !self.is_ws_connected() {
            return 0;
        }
        let Some(tx) = self.active_outbound_sender() else {
            return 0;
        };
        let frame = RelayWsFrame::MembershipBroadcast {
            group_id,
            targets: targets.to_vec(),
            records: records.to_vec(),
        };
        let count = targets.len();
        block_on_runtime(&self.runtime, async move {
            if tx
                .send(WsOutboundItem::Frame(Box::new(frame)))
                .await
                .is_ok()
            {
                count
            } else {
                0
            }
        })
    }

    fn send_cancel(&self, target_membership_id: MembershipId, cancel: &SignedCancel) -> bool {
        let sender = self.active_outbound_sender();
        let client = Arc::clone(&self.client);
        let cancel_owned = cancel.clone();
        block_on_runtime(&self.runtime, async move {
            let mut delivered = false;
            if let Some(tx) = sender {
                if tx
                    .send(WsOutboundItem::Frame(Box::new(
                        RelayWsFrame::CancelForward {
                            to_membership_id: target_membership_id,
                            cancel: cancel_owned.clone(),
                        },
                    )))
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
    } else if status == StatusCode::UNAUTHORIZED {
        NetError::AuthFailed("relay_http_401".to_string())
    } else if status == StatusCode::FORBIDDEN {
        NetError::SecurityBlocked("relay_http_403".to_string())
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ws_endpoint_url_preserves_subpath_prefix() {
        let keys = Arc::new(DeviceKeyMaterial::generate());
        let cases = [
            ("https://relay.example.com", "wss://relay.example.com/v1/ws"),
            (
                "https://relay.example.com/",
                "wss://relay.example.com/v1/ws",
            ),
            (
                "https://relay.example.com/zclip",
                "wss://relay.example.com/zclip/v1/ws",
            ),
            (
                "https://relay.example.com/zclip/",
                "wss://relay.example.com/zclip/v1/ws",
            ),
            (
                "http://127.0.0.1:8080/api/relay",
                "ws://127.0.0.1:8080/api/relay/v1/ws",
            ),
        ];

        for (base_url, expected) in cases {
            let client = RelayClient::new(
                RelayClientConfig {
                    base_url: base_url.to_string(),
                    instance_password: "secret".to_string(),
                    request_timeout_ms: 5_000,
                },
                Arc::clone(&keys),
            )
            .unwrap();
            assert_eq!(client.ws_endpoint_url().unwrap(), expected);
        }
    }
}
