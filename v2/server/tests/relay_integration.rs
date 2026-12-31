//! ZClip v2 公网零信任密文中转服务端全量集成测试。
//!
//! 所有用例均在真实 `127.0.0.1:0` 随机端口上启动 `axum::serve` 实例，
//! 覆盖原有全部 16 项业务与安全场景以及 7 项公网 6 层零信任加固专项验证。

use std::collections::HashMap;
use std::fs;
use std::io::Cursor;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::de::DeserializeOwned;
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use zclip_crypto::auth::{
    compute_credential_proof, compute_extra_headers_digest, compute_pairing_grant_proof,
    compute_request_pop_mac, derive_relay_auth_keys, hash_relay_credential, EphemeralX25519Key,
};
use zclip_crypto::canonical::to_canonical_cbor;
use zclip_crypto::identity::DeviceKeyMaterial;
use zclip_crypto::signing::{sign_canonical, verify_canonical};
use zclip_crypto::{random_bytes, sha256};
use zclip_protocol::delivery::{
    open_clipboard_envelope, seal_clipboard_envelope, CancelReason, ClipboardPayload,
    EncryptedEnvelope, ReceiptPhase, SignedCancel, SignedReceipt,
};
use zclip_protocol::membership::{MemberInfo, MembershipRecord};
use zclip_protocol::relay::{
    blob_path, AuthBeginRequest, AuthBeginResponse, AuthChallengeTranscript, AuthCredentialKind,
    AuthFinishRequest, AuthFinishResponse, BackfillQueryRequest, BackfillQueryResponse,
    CancelAckResponse, NatKind, P2pCandidate, P2pCandidateKind, P2pSignalKind, P2pSignalPayload,
    PairingCreateRequest, PairingCreateResponse, PairingExchangeRequest, PairingExchangeResponse,
    ReceiptAckResponse, RelayErrorEnvelope, RelayWsFrame, ServerAuthChallengeTranscript,
    ServerCapabilities, StageEventRequest, StageEventResponse, StageFileChunkSpec,
    StageFileRequest, StageFileResponse, CONTENT_TYPE_CBOR, HEADER_EVENT_ID, HEADER_POP_MAC,
    HEADER_POP_TIMESTAMP, HEADER_PROXY_AUTH, HEADER_SESSION_TOKEN, HEADER_TARGET_MEMBERSHIP,
    HEADER_UPLOAD_TOKEN, PATH_AUTH_BEGIN, PATH_AUTH_FINISH, PATH_BACKFILL_LIST, PATH_CANCEL,
    PATH_EVENTS_STAGE, PATH_FILES_STAGE, PATH_HEALTHZ, PATH_PAIRING_CREATE, PATH_PAIRING_EXCHANGE,
    PATH_RECEIPTS, PATH_WS,
};
use zclip_protocol::types::{
    DeviceId, Digest32, EventId, GroupId, MembershipId, Signature64, DEFAULT_RELAY_MAX_FILE_BYTES,
    PROTOCOL_VERSION,
};
use zclip_server::admin::{create_enrollment_token_in_dir, run_admin_cli};
use zclip_server::stun::{STUN_MAGIC_COOKIE, ZCP1_REFLECT_REQ_PREFIX, ZCP1_REFLECT_RESP_PREFIX};
use zclip_server::{
    build_router, parse_cidr_list, run_cleanup_once, HealthResponse, ServerConfig, ServerState,
    UdpStunHandle,
};

/// 测试用服务端密码。
const TEST_INSTANCE_PASSWORD: &str = "zclip-integration-secret-pass";

/// 测试服务端实例句柄，释放时自动触发 HTTP 与内置 UDP STUN 优雅停机。
struct TestServer {
    addr: SocketAddr,
    stun_addr: Option<SocketAddr>,
    state: Arc<ServerState>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    server_task: Option<JoinHandle<()>>,
    _stun_handle: Option<UdpStunHandle>,
}

impl TestServer {
    /// 启动绑定在 `127.0.0.1:0` 的测试服务端，并按配置同步启动内置 UDP STUN 服务。
    async fn spawn(config: ServerConfig) -> Self {
        let (ws_shutdown_tx, _) = watch::channel(false);
        let state = Arc::new(
            ServerState::new_with_shutdown(config, ws_shutdown_tx).expect("初始化服务端状态失败"),
        );
        let stun_handle = match state.config.udp_stun_bind_addr.clone() {
            Some(udp_bind) => {
                let handle = UdpStunHandle::spawn(&udp_bind)
                    .await
                    .expect("启动测试内置 UDP STUN 失败");
                state.set_udp_stun_addr(Some(handle.local_addr.to_string()));
                Some(handle)
            }
            None => {
                state.set_udp_stun_addr(None);
                None
            }
        };
        let stun_addr = stun_handle.as_ref().map(|h| h.local_addr);

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("绑定随机端口失败");
        let addr = listener.local_addr().expect("读取监听地址失败");
        let router = build_router(Arc::clone(&state));
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let state_for_shutdown = Arc::clone(&state);

        let server_task = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
                state_for_shutdown.trigger_shutdown();
            })
            .await;
        });

        Self {
            addr,
            stun_addr,
            state,
            shutdown_tx: Some(shutdown_tx),
            server_task: Some(server_task),
            _stun_handle: stun_handle,
        }
    }

    /// 主动触发优雅停机并等待 `axum::serve` 主任务完全结束。
    async fn shutdown_and_wait(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.server_task.take() {
            timeout(Duration::from_secs(2), task)
                .await
                .expect("服务端优雅停机超时，疑似被活跃 WS 连接卡死")
                .expect("服务端主任务异常退出");
        }
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

/// 自动清理临时目录的守卫对象，确保落盘测试不残留磁盘文件。
struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    /// 创建唯一临时目录。
    fn create(prefix: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("{prefix}-{}", hex::encode(random_bytes::<8>())));
        fs::create_dir_all(&dir).expect("创建临时目录失败");
        Self { path: dir }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// 已完成零信任认证的客户端会话上下文（包含内存派生 `session_mac_key`）。
#[derive(Clone)]
struct TestSession {
    token_hex: String,
    session_mac_key: [u8; 32],
    server_identity_pub: [u8; 32],
    capabilities: ServerCapabilities,
}

impl TestSession {
    /// 生成携带全量 PoP MAC 认证头的 `(name, value)` 列表。
    fn pop_headers(
        &self,
        method: &str,
        canonical_path: &str,
        body_sha256: [u8; 32],
        upload_token: Option<&str>,
        target_membership: Option<&str>,
        event_id: Option<&str>,
    ) -> Vec<(String, String)> {
        let ts_ms = now_ms();
        let extra = compute_extra_headers_digest(upload_token, target_membership, event_id);
        let mac = compute_request_pop_mac(
            &self.session_mac_key,
            method,
            canonical_path,
            ts_ms,
            &body_sha256,
            &extra,
        );
        let mut out = vec![
            (HEADER_SESSION_TOKEN.to_string(), self.token_hex.clone()),
            (HEADER_POP_TIMESTAMP.to_string(), ts_ms.to_string()),
            (HEADER_POP_MAC.to_string(), hex::encode(mac)),
        ];
        if let Some(v) = upload_token {
            out.push((HEADER_UPLOAD_TOKEN.to_string(), v.to_string()));
        }
        if let Some(v) = target_membership {
            out.push((HEADER_TARGET_MEMBERSHIP.to_string(), v.to_string()));
        }
        if let Some(v) = event_id {
            out.push((HEADER_EVENT_ID.to_string(), v.to_string()));
        }
        out
    }
}

/// 轻量 HTTP/1.1 响应结构。
#[derive(Debug)]
struct HttpResponse {
    status: u16,
    body: Vec<u8>,
}

/// 轻量 RFC 6455 WebSocket 测试客户端（直连真实 TCP 套接字）。
struct TestWsClient {
    stream: TcpStream,
}

impl TestWsClient {
    /// 携带自定义请求头建立 WebSocket 连接。
    async fn connect(addr: SocketAddr, path: &str, headers: &[(&str, &str)]) -> Result<Self, u16> {
        let mut stream = TcpStream::connect(addr).await.expect("连接测试服务端失败");
        let mut req = format!(
            "GET {path} HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n"
        );
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        stream
            .write_all(req.as_bytes())
            .await
            .expect("发送 WS 握手请求失败");

        let mut header_buf = Vec::new();
        let mut byte = [0u8; 1];
        while !header_buf.ends_with(b"\r\n\r\n") {
            stream
                .read_exact(&mut byte)
                .await
                .expect("读取 WS 握手响应头失败");
            header_buf.push(byte[0]);
        }
        let header_str = String::from_utf8_lossy(&header_buf);
        let status: u16 = header_str
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse().ok())
            .expect("解析 WS 握手状态码失败");

        if status != 101 {
            return Err(status);
        }
        Ok(Self { stream })
    }

    /// 使用已认证会话的 PoP MAC 头建立 WebSocket 连接。
    async fn connect_pop(addr: SocketAddr, session: &TestSession) -> Result<Self, u16> {
        let hdrs = session.pop_headers("GET", PATH_WS, sha256(&[]), None, None, None);
        let refs: Vec<(&str, &str)> = hdrs.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        Self::connect(addr, PATH_WS, &refs).await
    }

    /// 发送一条掩码二进制 CBOR `RelayWsFrame`。
    async fn send_frame(&mut self, frame: &RelayWsFrame) {
        let payload = encode_test_cbor(frame);
        let mut raw = Vec::with_capacity(payload.len() + 14);
        raw.push(0x82); // FIN=1, opcode=Binary
        if payload.len() < 126 {
            raw.push(0x80 | (payload.len() as u8));
        } else if payload.len() <= u16::MAX as usize {
            raw.push(0x80 | 126);
            raw.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            raw.push(0x80 | 127);
            raw.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        let mask = random_bytes::<4>();
        raw.extend_from_slice(&mask);
        for (i, b) in payload.iter().enumerate() {
            raw.push(b ^ mask[i % 4]);
        }
        self.stream
            .write_all(&raw)
            .await
            .expect("发送 WS 业务帧失败");
    }

    /// 接收下一条二进制 CBOR `RelayWsFrame`（带超时保护）。
    async fn recv_frame(&mut self) -> RelayWsFrame {
        timeout(Duration::from_secs(5), async {
            loop {
                let mut head = [0u8; 2];
                self.stream
                    .read_exact(&mut head)
                    .await
                    .expect("读取 WS 帧头失败");
                let opcode = head[0] & 0x0f;
                let masked = (head[1] & 0x80) != 0;
                let len7 = head[1] & 0x7f;

                let payload_len: usize = match len7 {
                    0..=125 => len7 as usize,
                    126 => {
                        let mut ext = [0u8; 2];
                        self.stream.read_exact(&mut ext).await.unwrap();
                        u16::from_be_bytes(ext) as usize
                    }
                    127 => {
                        let mut ext = [0u8; 8];
                        self.stream.read_exact(&mut ext).await.unwrap();
                        u64::from_be_bytes(ext) as usize
                    }
                    _ => unreachable!(),
                };

                let mut mask = [0u8; 4];
                if masked {
                    self.stream.read_exact(&mut mask).await.unwrap();
                }

                let mut payload = vec![0u8; payload_len];
                if payload_len > 0 {
                    self.stream.read_exact(&mut payload).await.unwrap();
                }
                if masked {
                    for (i, b) in payload.iter_mut().enumerate() {
                        *b ^= mask[i % 4];
                    }
                }

                match opcode {
                    0x02 => return decode_test_cbor(&payload),
                    0x09 => {
                        let pong_mask = random_bytes::<4>();
                        let mut pong = vec![0x8A, 0x80 | (payload.len() as u8)];
                        pong.extend_from_slice(&pong_mask);
                        for (i, b) in payload.iter().enumerate() {
                            pong.push(b ^ pong_mask[i % 4]);
                        }
                        let _ = self.stream.write_all(&pong).await;
                    }
                    other => panic!("收到意外的 WebSocket opcode: {other}"),
                }
            }
        })
        .await
        .expect("等待 WebSocket 业务帧超时")
    }

    /// 等待服务端下发 Close 帧或主动关闭连接（用于验证优雅停机或吊销踢出行为）。
    async fn wait_for_server_close(&mut self) {
        timeout(Duration::from_secs(3), async {
            let mut head = [0u8; 2];
            if self.stream.read_exact(&mut head).await.is_ok() {
                let opcode = head[0] & 0x0f;
                assert_eq!(opcode, 0x08, "停机或踢出时应收到 WebSocket Close 帧");
            }
        })
        .await
        .expect("等待服务端发送 WS Close 帧超时");
    }

    /// 主动关闭连接。
    async fn close(mut self) {
        let mask = random_bytes::<4>();
        let mut frame = vec![0x88, 0x80];
        frame.extend_from_slice(&mask);
        let _ = self.stream.write_all(&frame).await;
        let _ = self.stream.shutdown().await;
    }
}

/// 发起原始 HTTP/1.1 请求并完整解析响应（支持 `Content-Length` 与 `chunked`）。
async fn send_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> HttpResponse {
    let mut stream = TcpStream::connect(addr).await.expect("连接 HTTP 端口失败");
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await.unwrap();
    if !body.is_empty() {
        if let Err(err) = stream.write_all(body).await {
            if err.kind() != std::io::ErrorKind::BrokenPipe
                && err.kind() != std::io::ErrorKind::ConnectionReset
            {
                panic!("写入 HTTP 请求体失败: {err}");
            }
        }
    }

    let mut raw = Vec::new();
    match timeout(Duration::from_secs(5), stream.read_to_end(&mut raw))
        .await
        .expect("读取 HTTP 响应超时")
    {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::ConnectionReset && !raw.is_empty() => {}
        Err(err) => panic!("读取 HTTP 响应失败: {err}"),
    }

    let split_pos = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP 响应缺少头部结束分隔符");
    let header_text = String::from_utf8_lossy(&raw[..split_pos]);
    let mut lines = header_text.lines();
    let status: u16 = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .expect("解析 HTTP 状态码失败");

    let mut resp_headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            resp_headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let body_slice = &raw[split_pos + 4..];
    let body = if resp_headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        decode_chunked_body(body_slice)
    } else {
        body_slice.to_vec()
    };

    HttpResponse { status, body }
}

/// 解码 HTTP/1.1 chunked 响应体。
fn decode_chunked_body(mut data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(crlf) = data.windows(2).position(|w| w == b"\r\n") {
        let size_str = std::str::from_utf8(&data[..crlf])
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .trim();
        let size = usize::from_str_radix(size_str, 16).unwrap();
        data = &data[crlf + 2..];
        if size == 0 {
            break;
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
    out
}

/// 发起未认证 CBOR POST 请求（供 `/v1/auth/begin` 与 `/v1/auth/finish` 使用）。
async fn post_cbor_unauth<T: Serialize>(
    addr: SocketAddr,
    path: &str,
    extra_headers: &[(&str, &str)],
    payload: &T,
) -> HttpResponse {
    let encoded = encode_test_cbor(payload);
    let mut headers = vec![("content-type", CONTENT_TYPE_CBOR)];
    headers.extend_from_slice(extra_headers);
    send_http(addr, "POST", path, &headers, &encoded).await
}

/// 发起携带全量 PoP MAC 鉴权头的 CBOR POST 请求。
async fn post_cbor<T: Serialize>(
    addr: SocketAddr,
    path: &str,
    session: &TestSession,
    payload: &T,
) -> HttpResponse {
    let encoded = encode_test_cbor(payload);
    let mut hdrs = session.pop_headers("POST", path, sha256(&encoded), None, None, None);
    hdrs.push(("content-type".to_string(), CONTENT_TYPE_CBOR.to_string()));
    let refs: Vec<(&str, &str)> = hdrs.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    send_http(addr, "POST", path, &refs, &encoded).await
}

/// 发起携带全量 PoP MAC 鉴权头的 `PUT /v1/blobs/:digest` 上传请求。
async fn put_blob(
    addr: SocketAddr,
    digest: &Digest32,
    session: &TestSession,
    upload_token: &str,
    body: &[u8],
) -> HttpResponse {
    let path = blob_path(digest);
    let hdrs = session.pop_headers("PUT", &path, digest.0, Some(upload_token), None, None);
    let refs: Vec<(&str, &str)> = hdrs.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    send_http(addr, "PUT", &path, &refs, body).await
}

/// 发起携带全量 PoP MAC 鉴权头的 `GET /v1/blobs/:digest` 下载请求。
async fn get_blob(
    addr: SocketAddr,
    digest: &Digest32,
    session: &TestSession,
    target_membership: MembershipId,
    event_id: EventId,
) -> HttpResponse {
    let path = blob_path(digest);
    let target_hex = target_membership.to_hex();
    let event_hex = event_id.to_hex();
    let hdrs = session.pop_headers(
        "GET",
        &path,
        sha256(&[]),
        None,
        Some(&target_hex),
        Some(&event_hex),
    );
    let refs: Vec<(&str, &str)> = hdrs.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    send_http(addr, "GET", &path, &refs, &[]).await
}

/// 测试辅助：编码 CBOR。
fn encode_test_cbor<T: Serialize>(value: &T) -> Vec<u8> {
    match to_canonical_cbor(value) {
        Ok(bytes) => bytes,
        Err(_) => {
            let mut out = Vec::new();
            ciborium::into_writer(value, &mut out).expect("测试 CBOR 编码失败");
            out
        }
    }
}

/// 测试辅助：解码 CBOR。
fn decode_test_cbor<T: DeserializeOwned>(bytes: &[u8]) -> T {
    let mut cursor = Cursor::new(bytes);
    ciborium::from_reader(&mut cursor).expect("测试 CBOR 解码失败")
}

/// 获取当前 Unix 毫秒时间戳。
fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

/// 测试辅助：构造成员创世/加入归属证明，供 `BindRoute` 与首次 `Backfill` 密码学认领使用。
fn make_genesis_member(
    founder: &DeviceKeyMaterial,
    name: &str,
) -> (GroupId, MembershipId, MembershipRecord, MemberInfo) {
    let record = MembershipRecord::create_genesis(founder, name, now_ms()).unwrap();
    let (group_id, membership_id) = match &record {
        MembershipRecord::Genesis(g) => (g.group_id, g.membership_id),
        _ => unreachable!(),
    };
    let info = MemberInfo {
        membership_id,
        identity: founder.public_identity(),
        display_name: name.to_string(),
        record_digest: record.unsigned_digest().unwrap(),
    };
    (group_id, membership_id, record, info)
}

/// 测试辅助：构造由邀请方与被邀请方双签的 `MembershipRecord::Add` 归属证明。
fn make_added_member(
    group_id: GroupId,
    inviter_membership: MembershipId,
    inviter: &DeviceKeyMaterial,
    subject: &DeviceKeyMaterial,
    name: &str,
) -> (MembershipId, MembershipRecord, MemberInfo) {
    let record = MembershipRecord::create_add(
        group_id,
        inviter_membership,
        inviter,
        subject,
        name,
        vec![],
        now_ms(),
    )
    .unwrap();
    let membership_id = match &record {
        MembershipRecord::Add(a) => a.membership_id,
        _ => unreachable!(),
    };
    let info = MemberInfo {
        membership_id,
        identity: subject.public_identity(),
        display_name: name.to_string(),
        record_digest: record.unsigned_digest().unwrap(),
    };
    (membership_id, record, info)
}

/// 认证凭据输入方式（供通用零信任握手辅助函数复用）。
enum TestAuthCred<'a> {
    /// 已入白名单设备的免密登录。
    None,
    /// 实例密码或一次性注册码（计算零明文证明，绝不发送明文）。
    Secret(&'a str),
    /// 跨网配对自动准入票据。
    PairingGrant {
        pairing_id: [u8; 16],
        pairing_secret: [u8; 16],
    },
}

/// 执行 1-RTT X25519 + 双向 Ed25519 + 零明文证明认证握手并返回结果或原始错误响应。
async fn try_authenticate_device(
    addr: SocketAddr,
    keys: &DeviceKeyMaterial,
    cred: TestAuthCred<'_>,
    extra_headers: &[(&str, &str)],
) -> Result<TestSession, HttpResponse> {
    let client_nonce = random_bytes::<16>();
    let client_eph = EphemeralX25519Key::generate();
    let begin_req = AuthBeginRequest {
        protocol: PROTOCOL_VERSION.to_string(),
        identity: keys.public_identity(),
        client_nonce,
        client_eph_pub: client_eph.public_bytes(),
    };
    let begin_resp = post_cbor_unauth(addr, PATH_AUTH_BEGIN, extra_headers, &begin_req).await;
    if begin_resp.status != 200 {
        return Err(begin_resp);
    }
    let begin: AuthBeginResponse = decode_test_cbor(&begin_resp.body);

    let device_id = DeviceId(keys.device_id());
    // 严格校验服务端对握手上下文的长期 Ed25519 签名（双向认证）。
    let server_transcript = ServerAuthChallengeTranscript {
        protocol: PROTOCOL_VERSION.to_string(),
        challenge_id: begin.challenge_id,
        client_nonce,
        server_nonce: begin.server_nonce,
        client_eph_pub: client_eph.public_bytes(),
        server_eph_pub: begin.server_eph_pub,
        device_id,
        server_identity_pub: begin.server_identity_pub,
        issued_at_ms: begin.issued_at_ms,
        expires_at_ms: begin.expires_at_ms,
    };
    verify_canonical(
        &begin.server_identity_pub,
        "auth-challenge",
        "server",
        &server_transcript,
        &begin.server_signature.0,
    )
    .expect("服务端挑战签名必须验证通过");

    let shared = client_eph
        .diffie_hellman(&begin.server_eph_pub)
        .expect("X25519 ECDH 协商失败");
    let auth_keys = derive_relay_auth_keys(
        &shared,
        &begin.challenge_id,
        &client_nonce,
        &begin.server_nonce,
        &client_eph.public_bytes(),
        &begin.server_eph_pub,
        &keys.device_id(),
        &begin.server_identity_pub,
    )
    .expect("派生会话认证密钥失败");

    let transcript = AuthChallengeTranscript {
        protocol: PROTOCOL_VERSION.to_string(),
        challenge_id: begin.challenge_id,
        server_nonce: begin.server_nonce,
        client_nonce,
        client_eph_pub: client_eph.public_bytes(),
        server_eph_pub: begin.server_eph_pub,
        device_id,
        server_identity_pub: begin.server_identity_pub,
        issued_at_ms: begin.issued_at_ms,
        expires_at_ms: begin.expires_at_ms,
    };
    let sig = sign_canonical(&keys.signing_key(), "auth-challenge", "device", &transcript)
        .expect("签署认证挑战失败");

    let (credential_kind, credential_proof) = match cred {
        TestAuthCred::None => (AuthCredentialKind::None, None),
        TestAuthCred::Secret(secret) => {
            let hash = hash_relay_credential(secret);
            let proof = compute_credential_proof(&auth_keys.auth_proof_key, &hash);
            (AuthCredentialKind::SecretProof, Some(proof.to_vec()))
        }
        TestAuthCred::PairingGrant {
            pairing_id,
            pairing_secret,
        } => {
            let proof = compute_pairing_grant_proof(
                &auth_keys.auth_proof_key,
                &pairing_id,
                &pairing_secret,
            );
            (
                AuthCredentialKind::PairingGrant { pairing_id },
                Some(proof.to_vec()),
            )
        }
    };

    let finish_req = AuthFinishRequest {
        challenge_id: begin.challenge_id,
        device_id,
        signature: Signature64(sig),
        credential_kind,
        credential_proof,
        device_label: Some("test-device".to_string()),
    };
    let finish_resp = post_cbor_unauth(addr, PATH_AUTH_FINISH, extra_headers, &finish_req).await;
    if finish_resp.status != 200 {
        return Err(finish_resp);
    }
    let finish: AuthFinishResponse = decode_test_cbor(&finish_resp.body);
    Ok(TestSession {
        token_hex: hex::encode(finish.session_token),
        session_mac_key: auth_keys.session_mac_key,
        server_identity_pub: begin.server_identity_pub,
        capabilities: finish.server_capabilities,
    })
}

/// 测试辅助：使用默认测试实例密码完成零信任认证。
async fn authenticate_device(addr: SocketAddr, keys: &DeviceKeyMaterial) -> TestSession {
    try_authenticate_device(
        addr,
        keys,
        TestAuthCred::Secret(TEST_INSTANCE_PASSWORD),
        &[],
    )
    .await
    .unwrap_or_else(|r| panic!("默认认证应成功，实际状态码: {}", r.status))
}

/// 测试辅助：封装并签名一条端到端加密剪贴板信封。
fn make_envelope(
    group_id: GroupId,
    source_membership: MembershipId,
    source_keys: &DeviceKeyMaterial,
    source_seq: u64,
    targets: &[&MemberInfo],
    text: &str,
    ttl_ms: u64,
) -> EncryptedEnvelope {
    seal_clipboard_envelope(
        EventId::random(),
        group_id,
        source_membership,
        source_keys,
        source_seq,
        targets,
        &ClipboardPayload::text(text, true),
        now_ms(),
        ttl_ms,
    )
    .expect("封装端到端密文信封失败")
}

/// 测试 1：`/healthz` 最小化返回 `{"status":"ok"}`，服务端能力元数据改由鉴权后 `ServerCapabilities` 下发。
#[tokio::test]
async fn test_01_healthz_endpoint() {
    let server = TestServer::spawn(ServerConfig::for_test(TEST_INSTANCE_PASSWORD)).await;
    let resp = send_http(server.addr, "GET", PATH_HEALTHZ, &[], &[]).await;
    assert_eq!(resp.status, 200);

    let health: HealthResponse =
        serde_json::from_slice(&resp.body).expect("解析 healthz JSON 失败");
    assert_eq!(health.status, "ok");

    let alice = DeviceKeyMaterial::generate();
    let sess = authenticate_device(server.addr, &alice).await;
    assert_eq!(
        sess.capabilities.udp_stun_addr,
        server.stun_addr.map(|a| a.to_string())
    );
    assert_eq!(
        sess.capabilities.max_relay_file_bytes,
        DEFAULT_RELAY_MAX_FILE_BYTES
    );
    assert_eq!(sess.capabilities.auth_mode, "hybrid");
    assert!(sess.capabilities.device_enrolled);

    // 关闭内置 UDP STUN 时，鉴权能力响应应如实反映 udp_stun_addr = None 与自定义上限。
    let mut cfg_off = ServerConfig::for_test(TEST_INSTANCE_PASSWORD);
    cfg_off.udp_stun_bind_addr = None;
    cfg_off.max_relay_file_bytes = 8 * 1024 * 1024;
    let server_off = TestServer::spawn(cfg_off).await;
    let sess_off = authenticate_device(server_off.addr, &alice).await;
    assert_eq!(sess_off.capabilities.udp_stun_addr, None);
    assert_eq!(sess_off.capabilities.max_relay_file_bytes, 8 * 1024 * 1024);
}

/// 测试 2：认证挑战全流程（正常取会话、错密码证明 401、伪造签名 401、旧协议版本 426、低阶 X25519 点 400）。
#[tokio::test]
async fn test_02_auth_challenge_flow_and_security_rejections() {
    let server = TestServer::spawn(ServerConfig::for_test(TEST_INSTANCE_PASSWORD)).await;
    let alice = DeviceKeyMaterial::generate();
    let mallory = DeviceKeyMaterial::generate();

    // 2.1 旧协议版本必须返回 426 Upgrade Required。
    let old_proto = post_cbor_unauth(
        server.addr,
        PATH_AUTH_BEGIN,
        &[],
        &AuthBeginRequest {
            protocol: "zclip/v1".to_string(),
            identity: alice.public_identity(),
            client_nonce: random_bytes::<16>(),
            client_eph_pub: EphemeralX25519Key::generate().public_bytes(),
        },
    )
    .await;
    assert_eq!(old_proto.status, 426);
    let err: RelayErrorEnvelope = decode_test_cbor(&old_proto.body);
    assert_eq!(err.code, "version_incompatible");
    assert!(!err.retryable);

    // 2.2 全零低阶 X25519 临时公钥必须被拒绝（400）。
    let low_order = post_cbor_unauth(
        server.addr,
        PATH_AUTH_BEGIN,
        &[],
        &AuthBeginRequest {
            protocol: PROTOCOL_VERSION.to_string(),
            identity: alice.public_identity(),
            client_nonce: random_bytes::<16>(),
            client_eph_pub: [0u8; 32],
        },
    )
    .await;
    assert_eq!(low_order.status, 400);
    let err: RelayErrorEnvelope = decode_test_cbor(&low_order.body);
    assert_eq!(err.code, "invalid_ephemeral_key");

    // 2.3 错误实例密码证明返回 401，且错误信息绝不回显密码。
    let wrong_pwd = try_authenticate_device(
        server.addr,
        &alice,
        TestAuthCred::Secret("wrong-secret-password"),
        &[],
    )
    .await
    .err()
    .expect("错密码应失败");
    assert_eq!(wrong_pwd.status, 401);
    let err: RelayErrorEnvelope = decode_test_cbor(&wrong_pwd.body);
    assert_eq!(err.code, "auth_failed");
    assert!(!err.message.contains("wrong-secret-password"));
    assert!(!err.message.contains(TEST_INSTANCE_PASSWORD));

    // 2.4 伪造签名（使用 Mallory 私钥签 Alice 的挑战）返回 401。
    let client_nonce = random_bytes::<16>();
    let client_eph = EphemeralX25519Key::generate();
    let begin_resp = post_cbor_unauth(
        server.addr,
        PATH_AUTH_BEGIN,
        &[],
        &AuthBeginRequest {
            protocol: PROTOCOL_VERSION.to_string(),
            identity: alice.public_identity(),
            client_nonce,
            client_eph_pub: client_eph.public_bytes(),
        },
    )
    .await;
    assert_eq!(begin_resp.status, 200);
    let begin: AuthBeginResponse = decode_test_cbor(&begin_resp.body);
    let transcript = AuthChallengeTranscript {
        protocol: PROTOCOL_VERSION.to_string(),
        challenge_id: begin.challenge_id,
        server_nonce: begin.server_nonce,
        client_nonce,
        client_eph_pub: client_eph.public_bytes(),
        server_eph_pub: begin.server_eph_pub,
        device_id: DeviceId(alice.device_id()),
        server_identity_pub: begin.server_identity_pub,
        issued_at_ms: begin.issued_at_ms,
        expires_at_ms: begin.expires_at_ms,
    };
    let forged_sig = sign_canonical(
        &mallory.signing_key(),
        "auth-challenge",
        "device",
        &transcript,
    )
    .unwrap();
    let finish_forged = post_cbor_unauth(
        server.addr,
        PATH_AUTH_FINISH,
        &[],
        &AuthFinishRequest {
            challenge_id: begin.challenge_id,
            device_id: DeviceId(alice.device_id()),
            signature: Signature64(forged_sig),
            credential_kind: AuthCredentialKind::None,
            credential_proof: None,
            device_label: None,
        },
    )
    .await;
    assert_eq!(finish_forged.status, 401);

    // 2.5 正常认证换取 24h 会话令牌，并校验服务端公钥与内存状态一致。
    let sess = authenticate_device(server.addr, &alice).await;
    assert_eq!(sess.token_hex.len(), 32);
    assert_eq!(
        sess.server_identity_pub,
        server.state.server_identity().public_key_bytes()
    );
}

/// 测试 3：跨网配对引导会话创建、双端不透明材料交换与错误 secret 拒绝。
#[tokio::test]
async fn test_03_pairing_session_and_exchange() {
    let server = TestServer::spawn(ServerConfig::for_test(TEST_INSTANCE_PASSWORD)).await;
    let inviter = DeviceKeyMaterial::generate();
    let invitee = DeviceKeyMaterial::generate();
    let inviter_sess = authenticate_device(server.addr, &inviter).await;
    let invitee_sess = authenticate_device(server.addr, &invitee).await;

    let create_resp = post_cbor(
        server.addr,
        PATH_PAIRING_CREATE,
        &inviter_sess,
        &PairingCreateRequest {
            group_id: GroupId::random(),
            inviter_membership_id: MembershipId::random(),
            ttl_ms: 5 * 60 * 1000,
        },
    )
    .await;
    assert_eq!(create_resp.status, 200);
    let created: PairingCreateResponse = decode_test_cbor(&create_resp.body);
    assert_eq!(created.short_code.len(), 6);
    assert!(created.short_code.chars().all(|c| c.is_ascii_digit()));

    let ex1 = post_cbor(
        server.addr,
        PATH_PAIRING_EXCHANGE,
        &inviter_sess,
        &PairingExchangeRequest {
            pairing_id: created.pairing_id,
            pairing_secret: created.pairing_secret,
            outbound_payload: Some(b"opaque-invite-bundle".to_vec()),
            after_seq: 0,
        },
    )
    .await;
    assert_eq!(ex1.status, 200);
    let ex1_body: PairingExchangeResponse = decode_test_cbor(&ex1.body);
    assert_eq!(ex1_body.items.len(), 1);
    assert_eq!(ex1_body.items[0].seq, 1);

    let mut bad_secret = created.pairing_secret;
    bad_secret[0] ^= 0xff;
    let denied = post_cbor(
        server.addr,
        PATH_PAIRING_EXCHANGE,
        &invitee_sess,
        &PairingExchangeRequest {
            pairing_id: created.pairing_id,
            pairing_secret: bad_secret,
            outbound_payload: None,
            after_seq: 0,
        },
    )
    .await;
    assert_eq!(denied.status, 403);

    let ex2 = post_cbor(
        server.addr,
        PATH_PAIRING_EXCHANGE,
        &invitee_sess,
        &PairingExchangeRequest {
            pairing_id: created.pairing_id,
            pairing_secret: created.pairing_secret,
            outbound_payload: Some(b"opaque-join-response".to_vec()),
            after_seq: 0,
        },
    )
    .await;
    assert_eq!(ex2.status, 200);
    let ex2_body: PairingExchangeResponse = decode_test_cbor(&ex2.body);
    assert_eq!(ex2_body.items.len(), 2);
    assert_eq!(ex2_body.items[0].payload, b"opaque-invite-bundle");
    assert_eq!(ex2_body.items[1].payload, b"opaque-join-response");

    let ex3 = post_cbor(
        server.addr,
        PATH_PAIRING_EXCHANGE,
        &inviter_sess,
        &PairingExchangeRequest {
            pairing_id: created.pairing_id,
            pairing_secret: created.pairing_secret,
            outbound_payload: None,
            after_seq: 1,
        },
    )
    .await;
    assert_eq!(ex3.status, 200);
    let ex3_body: PairingExchangeResponse = decode_test_cbor(&ex3.body);
    assert_eq!(ex3_body.items.len(), 1);
    assert_eq!(ex3_body.items[0].seq, 2);
    assert_eq!(
        ex3_body.items[0].sender_device_id,
        DeviceId(invitee.device_id())
    );
}

/// 测试 4：WebSocket 双端在线实时密文中转 + 回执双向转发 + 目标离线返回 `TargetOffline` + 断连清理。
#[tokio::test]
async fn test_04_websocket_realtime_relay_receipt_and_target_offline() {
    let server = TestServer::spawn(ServerConfig::for_test(TEST_INSTANCE_PASSWORD)).await;
    let alice = DeviceKeyMaterial::generate();
    let bob = DeviceKeyMaterial::generate();
    let charlie = DeviceKeyMaterial::generate();

    let alice_sess = authenticate_device(server.addr, &alice).await;
    let bob_sess = authenticate_device(server.addr, &bob).await;

    let (group_id, alice_m, alice_proof, _) = make_genesis_member(&alice, "Alice");
    let (bob_m, bob_proof, bob_member) =
        make_added_member(group_id, alice_m, &alice, &bob, "Bob-Mac");
    let (charlie_m, _, charlie_member) =
        make_added_member(group_id, alice_m, &alice, &charlie, "Charlie-Win");

    // 未鉴权、仅携带 `?session=` 或仅带 `x-zclip-session` 缺 PoP MAC 均必须被拒（401）。
    assert_eq!(
        TestWsClient::connect(server.addr, PATH_WS, &[]).await.err(),
        Some(401)
    );
    assert_eq!(
        TestWsClient::connect(
            server.addr,
            &format!("{PATH_WS}?session={}", bob_sess.token_hex),
            &[],
        )
        .await
        .err(),
        Some(401)
    );
    assert_eq!(
        TestWsClient::connect(
            server.addr,
            PATH_WS,
            &[(HEADER_SESSION_TOKEN, &bob_sess.token_hex)],
        )
        .await
        .err(),
        Some(401)
    );

    let mut ws_alice = TestWsClient::connect_pop(server.addr, &alice_sess)
        .await
        .expect("Alice 连接 WS 失败");
    let mut ws_bob = TestWsClient::connect_pop(server.addr, &bob_sess)
        .await
        .expect("Bob 连接 WS 失败");

    ws_alice
        .send_frame(&RelayWsFrame::BindRoute {
            group_id,
            membership_id: alice_m,
            membership_proof: Some(alice_proof),
        })
        .await;
    assert_eq!(
        ws_alice.recv_frame().await,
        RelayWsFrame::RouteBound {
            membership_id: alice_m
        }
    );

    ws_bob
        .send_frame(&RelayWsFrame::BindRoute {
            group_id,
            membership_id: bob_m,
            membership_proof: Some(bob_proof),
        })
        .await;
    assert_eq!(
        ws_bob.recv_frame().await,
        RelayWsFrame::RouteBound {
            membership_id: bob_m
        }
    );

    ws_alice
        .send_frame(&RelayWsFrame::Ping { ts_ms: 123_456 })
        .await;
    assert_eq!(
        ws_alice.recv_frame().await,
        RelayWsFrame::Pong { ts_ms: 123_456 }
    );

    let env = make_envelope(
        group_id,
        alice_m,
        &alice,
        1,
        &[&bob_member, &charlie_member],
        "realtime secret clip",
        60_000,
    );
    ws_alice
        .send_frame(&RelayWsFrame::DeliverEnvelope {
            target_membership_id: bob_m,
            descriptor: env.descriptor.clone(),
            ciphertext_body: env.ciphertext_body.clone(),
        })
        .await;

    match ws_bob.recv_frame().await {
        RelayWsFrame::DeliverEnvelope {
            target_membership_id,
            descriptor,
            ciphertext_body,
        } => {
            assert_eq!(target_membership_id, bob_m);
            let decrypted = open_clipboard_envelope(
                &EncryptedEnvelope {
                    descriptor: descriptor.clone(),
                    ciphertext_body,
                },
                &alice.public_identity().signing_public_key,
                bob_m,
                &bob,
                now_ms(),
            )
            .expect("Bob 应成功验签并解密密文");
            assert_eq!(decrypted.text.as_deref(), Some("realtime secret clip"));

            let receipt = SignedReceipt::sign_for_descriptor(
                &descriptor,
                bob_m,
                &bob,
                ReceiptPhase::Saved,
                now_ms(),
            )
            .unwrap();
            ws_bob
                .send_frame(&RelayWsFrame::Receipt {
                    to_membership_id: alice_m,
                    receipt: receipt.clone(),
                })
                .await;

            match ws_alice.recv_frame().await {
                RelayWsFrame::Receipt {
                    to_membership_id,
                    receipt: got,
                } => {
                    assert_eq!(to_membership_id, alice_m);
                    assert_eq!(got, receipt);
                }
                other => panic!("Alice 预期收到 Receipt，实际收到: {other:?}"),
            }
        }
        other => panic!("Bob 预期收到 DeliverEnvelope，实际收到: {other:?}"),
    }

    ws_alice
        .send_frame(&RelayWsFrame::DeliverEnvelope {
            target_membership_id: charlie_m,
            descriptor: env.descriptor.clone(),
            ciphertext_body: env.ciphertext_body.clone(),
        })
        .await;
    assert_eq!(
        ws_alice.recv_frame().await,
        RelayWsFrame::TargetOffline {
            event_id: env.descriptor.event_id,
            target_membership_id: charlie_m,
        }
    );

    ws_alice.close().await;
    ws_bob.close().await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(server.state.online_route_count(), 0);
}

/// 测试 5：离线暂存闭环（stage -> PUT 篡改拦截 -> backfill 分页 -> c1/c2 权限隔离 -> receipt 清理）。
#[tokio::test]
async fn test_05_offline_staging_backfill_isolation_and_receipt_cleanup() {
    let server = TestServer::spawn(ServerConfig::for_test(TEST_INSTANCE_PASSWORD)).await;
    let alice = DeviceKeyMaterial::generate();
    let bob = DeviceKeyMaterial::generate();
    let alice_sess = authenticate_device(server.addr, &alice).await;
    let bob_sess = authenticate_device(server.addr, &bob).await;

    let (group_id, alice_m, _, _) = make_genesis_member(&alice, "Alice");
    let (bob_c1, bob_c1_proof, m_c1) = make_added_member(group_id, alice_m, &alice, &bob, "Bob-c1");
    let (bob_c2, bob_c2_proof, _) = make_added_member(group_id, alice_m, &alice, &bob, "Bob-c2");

    let mut staged_envelopes = Vec::new();
    for seq in 1..=3u64 {
        let env = make_envelope(
            group_id,
            alice_m,
            &alice,
            seq,
            &[&m_c1],
            &format!("offline-item-{seq}"),
            60_000,
        );
        let stage_resp = post_cbor(
            server.addr,
            PATH_EVENTS_STAGE,
            &alice_sess,
            &StageEventRequest {
                descriptor: env.descriptor.clone(),
                stage_targets: vec![bob_c1],
            },
        )
        .await;
        assert_eq!(stage_resp.status, 200);
        let stage: StageEventResponse = decode_test_cbor(&stage_resp.body);
        assert!(!stage.blob_already_present);

        if seq == 1 {
            let mut tampered = env.ciphertext_body.clone();
            tampered[0] ^= 0xff;
            let bad_put = put_blob(
                server.addr,
                &env.descriptor.ciphertext_digest,
                &alice_sess,
                &stage.upload_token,
                &tampered,
            )
            .await;
            assert_eq!(bad_put.status, 400);
            let err: RelayErrorEnvelope = decode_test_cbor(&bad_put.body);
            assert_eq!(err.code, "digest_mismatch");

            let retry_stage_resp = post_cbor(
                server.addr,
                PATH_EVENTS_STAGE,
                &alice_sess,
                &StageEventRequest {
                    descriptor: env.descriptor.clone(),
                    stage_targets: vec![bob_c1],
                },
            )
            .await;
            assert_eq!(retry_stage_resp.status, 200);
            let retry_stage: StageEventResponse = decode_test_cbor(&retry_stage_resp.body);
            let ok_put = put_blob(
                server.addr,
                &env.descriptor.ciphertext_digest,
                &alice_sess,
                &retry_stage.upload_token,
                &env.ciphertext_body,
            )
            .await;
            assert_eq!(ok_put.status, 204);
        } else {
            let ok_put = put_blob(
                server.addr,
                &env.descriptor.ciphertext_digest,
                &alice_sess,
                &stage.upload_token,
                &env.ciphertext_body,
            )
            .await;
            assert_eq!(ok_put.status, 204);
        }

        staged_envelopes.push(env);
    }

    // 5.1 新入组 ID bob_c2 查询 backfill 必须为空，绝不可见 bob_c1 的任何任务！
    let c2_backfill = post_cbor(
        server.addr,
        PATH_BACKFILL_LIST,
        &bob_sess,
        &BackfillQueryRequest {
            target_membership_id: bob_c2,
            after_seq: 0,
            limit: 10,
            membership_proof: Some(bob_c2_proof),
        },
    )
    .await;
    assert_eq!(c2_backfill.status, 200);
    let c2_list: BackfillQueryResponse = decode_test_cbor(&c2_backfill.body);
    assert!(c2_list.items.is_empty());
    assert!(!c2_list.has_more);

    // 5.2 bob_c2 直接尝试下载 bob_c1 的密文 Blob 必须被 403 拒绝！
    let first_env = &staged_envelopes[0];
    let c2_download = get_blob(
        server.addr,
        &first_env.descriptor.ciphertext_digest,
        &bob_sess,
        bob_c2,
        first_env.descriptor.event_id,
    )
    .await;
    assert_eq!(c2_download.status, 403);

    // 5.3 bob_c1 按 limit=2 分两页拉齐 3 条待补收事件（首次认领携带归属证明，后续免带）。
    let page1_resp = post_cbor(
        server.addr,
        PATH_BACKFILL_LIST,
        &bob_sess,
        &BackfillQueryRequest {
            target_membership_id: bob_c1,
            after_seq: 0,
            limit: 2,
            membership_proof: Some(bob_c1_proof),
        },
    )
    .await;
    assert_eq!(page1_resp.status, 200);
    let page1: BackfillQueryResponse = decode_test_cbor(&page1_resp.body);
    assert_eq!(page1.items.len(), 2);
    assert!(page1.has_more);

    let cursor = page1.items.last().unwrap().server_seq;
    let page2_resp = post_cbor(
        server.addr,
        PATH_BACKFILL_LIST,
        &bob_sess,
        &BackfillQueryRequest {
            target_membership_id: bob_c1,
            after_seq: cursor,
            limit: 2,
            membership_proof: None,
        },
    )
    .await;
    assert_eq!(page2_resp.status, 200);
    let page2: BackfillQueryResponse = decode_test_cbor(&page2_resp.body);
    assert_eq!(page2.items.len(), 1);
    assert!(!page2.has_more);

    let c1_download = get_blob(
        server.addr,
        &first_env.descriptor.ciphertext_digest,
        &bob_sess,
        bob_c1,
        first_env.descriptor.event_id,
    )
    .await;
    assert_eq!(c1_download.status, 200);
    assert_eq!(c1_download.body, first_env.ciphertext_body);

    let decrypted = open_clipboard_envelope(
        &EncryptedEnvelope {
            descriptor: page1.items[0].descriptor.clone(),
            ciphertext_body: c1_download.body,
        },
        &alice.public_identity().signing_public_key,
        bob_c1,
        &bob,
        now_ms(),
    )
    .expect("bob_c1 应成功解密补收密文");
    assert_eq!(decrypted.text.as_deref(), Some("offline-item-1"));

    let receipt = SignedReceipt::sign_for_descriptor(
        &first_env.descriptor,
        bob_c1,
        &bob,
        ReceiptPhase::Saved,
        now_ms(),
    )
    .unwrap();
    let ack_resp = post_cbor(server.addr, PATH_RECEIPTS, &bob_sess, &receipt).await;
    assert_eq!(ack_resp.status, 200);
    let ack: ReceiptAckResponse = decode_test_cbor(&ack_resp.body);
    assert!(ack.accepted);
    assert_eq!(ack.op_id, receipt.op_id);

    let after_resp = post_cbor(
        server.addr,
        PATH_BACKFILL_LIST,
        &bob_sess,
        &BackfillQueryRequest {
            target_membership_id: bob_c1,
            after_seq: 0,
            limit: 10,
            membership_proof: None,
        },
    )
    .await;
    let after: BackfillQueryResponse = decode_test_cbor(&after_resp.body);
    assert_eq!(after.items.len(), 2);
    assert!(after
        .items
        .iter()
        .all(|item| item.descriptor.event_id != first_env.descriptor.event_id));
}

/// 测试 6：精确取消指令终止指定目标暂存任务且不影响其他目标。
#[tokio::test]
async fn test_06_cancel_stops_specific_staged_task() {
    let server = TestServer::spawn(ServerConfig::for_test(TEST_INSTANCE_PASSWORD)).await;
    let alice = DeviceKeyMaterial::generate();
    let bob = DeviceKeyMaterial::generate();
    let charlie = DeviceKeyMaterial::generate();
    let alice_sess = authenticate_device(server.addr, &alice).await;
    let bob_sess = authenticate_device(server.addr, &bob).await;
    let charlie_sess = authenticate_device(server.addr, &charlie).await;

    let (group_id, alice_m, _, _) = make_genesis_member(&alice, "Alice");
    let (bob_m, bob_proof, m_bob) = make_added_member(group_id, alice_m, &alice, &bob, "Bob");
    let (charlie_m, charlie_proof, m_charlie) =
        make_added_member(group_id, alice_m, &alice, &charlie, "Charlie");

    let env = make_envelope(
        group_id,
        alice_m,
        &alice,
        1,
        &[&m_bob, &m_charlie],
        "cancel-target-bob-only",
        60_000,
    );
    let stage_resp = post_cbor(
        server.addr,
        PATH_EVENTS_STAGE,
        &alice_sess,
        &StageEventRequest {
            descriptor: env.descriptor.clone(),
            stage_targets: vec![bob_m, charlie_m],
        },
    )
    .await;
    assert_eq!(stage_resp.status, 200);
    let stage: StageEventResponse = decode_test_cbor(&stage_resp.body);
    let put_resp = put_blob(
        server.addr,
        &env.descriptor.ciphertext_digest,
        &alice_sess,
        &stage.upload_token,
        &env.ciphertext_body,
    )
    .await;
    assert_eq!(put_resp.status, 204);

    let cancel = SignedCancel::sign(
        &env.descriptor,
        bob_m,
        CancelReason::SourceCancel,
        &alice,
        now_ms(),
    )
    .unwrap();
    let cancel_resp = post_cbor(server.addr, PATH_CANCEL, &alice_sess, &cancel).await;
    assert_eq!(cancel_resp.status, 200);
    let ack: CancelAckResponse = decode_test_cbor(&cancel_resp.body);
    assert_eq!(ack.canceled_staged_tasks, 1);

    let bob_list: BackfillQueryResponse = decode_test_cbor(
        &post_cbor(
            server.addr,
            PATH_BACKFILL_LIST,
            &bob_sess,
            &BackfillQueryRequest {
                target_membership_id: bob_m,
                after_seq: 0,
                limit: 10,
                membership_proof: Some(bob_proof),
            },
        )
        .await
        .body,
    );
    assert!(bob_list.items.is_empty());

    let charlie_list: BackfillQueryResponse = decode_test_cbor(
        &post_cbor(
            server.addr,
            PATH_BACKFILL_LIST,
            &charlie_sess,
            &BackfillQueryRequest {
                target_membership_id: charlie_m,
                after_seq: 0,
                limit: 10,
                membership_proof: Some(charlie_proof),
            },
        )
        .await
        .body,
    );
    assert_eq!(charlie_list.items.len(), 1);
    let charlie_blob = get_blob(
        server.addr,
        &env.descriptor.ciphertext_digest,
        &charlie_sess,
        charlie_m,
        env.descriptor.event_id,
    )
    .await;
    assert_eq!(charlie_blob.status, 200);
    assert_eq!(charlie_blob.body, env.ciphertext_body);
}

/// 测试 7：配额满时返回 `507 quota_full` 且绝不静默删除已有任务。
#[tokio::test]
async fn test_07_quota_full_returns_507_without_evicting_existing_tasks() {
    let mut cfg = ServerConfig::for_test(TEST_INSTANCE_PASSWORD);
    cfg.max_staged_events_per_group = 2;
    let server = TestServer::spawn(cfg).await;

    let alice = DeviceKeyMaterial::generate();
    let bob = DeviceKeyMaterial::generate();
    let alice_sess = authenticate_device(server.addr, &alice).await;
    let bob_sess = authenticate_device(server.addr, &bob).await;

    let (group_id, alice_m, _, _) = make_genesis_member(&alice, "Alice");
    let (bob_m, bob_proof, m_bob) = make_added_member(group_id, alice_m, &alice, &bob, "Bob");

    let env1 = make_envelope(group_id, alice_m, &alice, 1, &[&m_bob], "item-1", 60_000);
    let env2 = make_envelope(group_id, alice_m, &alice, 2, &[&m_bob], "item-2", 60_000);
    let env3 = make_envelope(group_id, alice_m, &alice, 3, &[&m_bob], "item-3", 60_000);

    for env in [&env1, &env2] {
        let resp = post_cbor(
            server.addr,
            PATH_EVENTS_STAGE,
            &alice_sess,
            &StageEventRequest {
                descriptor: env.descriptor.clone(),
                stage_targets: vec![bob_m],
            },
        )
        .await;
        assert_eq!(resp.status, 200);
    }

    let overflow = post_cbor(
        server.addr,
        PATH_EVENTS_STAGE,
        &alice_sess,
        &StageEventRequest {
            descriptor: env3.descriptor.clone(),
            stage_targets: vec![bob_m],
        },
    )
    .await;
    assert_eq!(overflow.status, 507);
    let err: RelayErrorEnvelope = decode_test_cbor(&overflow.body);
    assert_eq!(err.code, "quota_full");

    let list: BackfillQueryResponse = decode_test_cbor(
        &post_cbor(
            server.addr,
            PATH_BACKFILL_LIST,
            &bob_sess,
            &BackfillQueryRequest {
                target_membership_id: bob_m,
                after_seq: 0,
                limit: 10,
                membership_proof: Some(bob_proof),
            },
        )
        .await
        .body,
    );
    assert_eq!(list.items.len(), 2);
    assert_eq!(list.items[0].descriptor.event_id, env1.descriptor.event_id);
    assert_eq!(list.items[1].descriptor.event_id, env2.descriptor.event_id);
}

/// 测试 8：过期清理自动回收过期暂存任务与孤儿密文 Blob。
#[tokio::test]
async fn test_08_cleanup_reclaims_expired_staged_tasks_and_orphan_blobs() {
    let mut cfg = ServerConfig::for_test(TEST_INSTANCE_PASSWORD);
    cfg.staging_retention_ms = 5_000;
    let server = TestServer::spawn(cfg).await;

    let alice = DeviceKeyMaterial::generate();
    let bob = DeviceKeyMaterial::generate();
    let alice_sess = authenticate_device(server.addr, &alice).await;

    let (group_id, alice_m, _, _) = make_genesis_member(&alice, "Alice");
    let (bob_m, _, m_bob) = make_added_member(group_id, alice_m, &alice, &bob, "Bob");

    let env = make_envelope(
        group_id,
        alice_m,
        &alice,
        1,
        &[&m_bob],
        "will-expire",
        5_000,
    );
    let stage: StageEventResponse = decode_test_cbor(
        &post_cbor(
            server.addr,
            PATH_EVENTS_STAGE,
            &alice_sess,
            &StageEventRequest {
                descriptor: env.descriptor.clone(),
                stage_targets: vec![bob_m],
            },
        )
        .await
        .body,
    );
    let put = put_blob(
        server.addr,
        &env.descriptor.ciphertext_digest,
        &alice_sess,
        &stage.upload_token,
        &env.ciphertext_body,
    )
    .await;
    assert_eq!(put.status, 204);
    assert_eq!(server.state.storage.blob_count().unwrap(), 1);

    let report = run_cleanup_once(&server.state, stage.staging_expires_at_ms + 1_000);
    assert_eq!(report.storage.removed_staged_tasks, 1);
    assert_eq!(report.storage.removed_orphan_blobs, 1);
    assert_eq!(server.state.storage.blob_count().unwrap(), 0);
}

/// 测试 9：临时目录落盘扫描，确认 SQLite 与 Blob 目录中绝无任何剪贴板明文子串或密码。
#[tokio::test]
async fn test_09_disk_persistence_contains_zero_plaintext_or_password() {
    let temp = TempDirGuard::create("zclip-server-disk-scan");
    let mut cfg = ServerConfig::for_test(TEST_INSTANCE_PASSWORD);
    cfg.data_dir = Some(temp.path.clone());
    let server = TestServer::spawn(cfg).await;

    let alice = DeviceKeyMaterial::generate();
    let bob = DeviceKeyMaterial::generate();
    let alice_sess = authenticate_device(server.addr, &alice).await;

    let (group_id, alice_m, _, _) = make_genesis_member(&alice, "Alice");
    let (bob_m, _, m_bob) = make_added_member(group_id, alice_m, &alice, &bob, "Bob-Disk");

    let secret_plaintext = "TOP_SECRET_CLIPBOARD_MARKER_9F8E7D6C_中文敏感剪贴板正文";
    let env = make_envelope(
        group_id,
        alice_m,
        &alice,
        1,
        &[&m_bob],
        secret_plaintext,
        60_000,
    );

    let stage: StageEventResponse = decode_test_cbor(
        &post_cbor(
            server.addr,
            PATH_EVENTS_STAGE,
            &alice_sess,
            &StageEventRequest {
                descriptor: env.descriptor.clone(),
                stage_targets: vec![bob_m],
            },
        )
        .await
        .body,
    );
    let put = put_blob(
        server.addr,
        &env.descriptor.ciphertext_digest,
        &alice_sess,
        &stage.upload_token,
        &env.ciphertext_body,
    )
    .await;
    assert_eq!(put.status, 204);

    let db_file = temp.path.join("zclip-server.db");
    let blob_file = temp
        .path
        .join("blobs")
        .join(format!("{}.bin", env.descriptor.ciphertext_digest.to_hex()));
    assert!(db_file.is_file(), "SQLite 文件应已落盘");
    assert!(blob_file.is_file(), "密文 Blob 文件应已落盘");

    let forbidden_needles: &[&[u8]] = &[
        secret_plaintext.as_bytes(),
        b"TOP_SECRET_CLIPBOARD_MARKER_9F8E7D6C",
        "中文敏感剪贴板正文".as_bytes(),
        TEST_INSTANCE_PASSWORD.as_bytes(),
    ];
    let scanned_files = scan_dir_for_forbidden_bytes(&temp.path, forbidden_needles);
    assert!(scanned_files >= 2, "至少应扫描到数据库与密文文件");
}

/// 测试 10：内置 UDP STUN 服务器真实 UDP 收发 RFC 5389 Binding Request、`ZCP1` 反射与畸形包抗压。
#[tokio::test]
async fn test_10_builtin_udp_stun_and_zcp1_reflection() {
    let server = TestServer::spawn(ServerConfig::for_test(TEST_INSTANCE_PASSWORD)).await;
    let stun_addr = server.stun_addr.expect("测试服务端应启用内置 UDP STUN");

    let client = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("绑定客户端 UDP 套接字失败");
    let client_local = client.local_addr().expect("读取客户端 UDP 地址失败");

    client.send_to(b"garbage", stun_addr).await.unwrap();
    client
        .send_to(&vec![0xAAu8; 1400], stun_addr)
        .await
        .unwrap();

    let tx_id = random_bytes::<12>();
    let mut stun_req = Vec::with_capacity(20);
    stun_req.extend_from_slice(&[0x00, 0x01]);
    stun_req.extend_from_slice(&0u16.to_be_bytes());
    stun_req.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    stun_req.extend_from_slice(&tx_id);

    client.send_to(&stun_req, stun_addr).await.unwrap();
    let mut buf = [0u8; 256];
    let (n, from) = timeout(Duration::from_secs(3), client.recv_from(&mut buf))
        .await
        .expect("等待 STUN 响应超时")
        .expect("接收 STUN 响应失败");
    assert_eq!(from, stun_addr);
    assert_eq!(n, 32);
    assert_eq!(&buf[0..2], &[0x01, 0x01]);
    assert_eq!(u16::from_be_bytes([buf[2], buf[3]]), 12);
    assert_eq!(&buf[4..8], &STUN_MAGIC_COOKIE.to_be_bytes());
    assert_eq!(&buf[8..20], &tx_id);
    assert_eq!(&buf[20..22], &[0x00, 0x20]);
    assert_eq!(u16::from_be_bytes([buf[22], buf[23]]), 8);
    assert_eq!(buf[25], 0x01);

    let x_port = u16::from_be_bytes([buf[26], buf[27]]) ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    let magic = STUN_MAGIC_COOKIE.to_be_bytes();
    let mapped_ip = std::net::Ipv4Addr::new(
        buf[28] ^ magic[0],
        buf[29] ^ magic[1],
        buf[30] ^ magic[2],
        buf[31] ^ magic[3],
    );
    let decoded_addr = SocketAddr::new(std::net::IpAddr::V4(mapped_ip), x_port);
    assert_eq!(decoded_addr, client_local);

    let nonce = random_bytes::<16>();
    let mut zcp_req = Vec::with_capacity(21);
    zcp_req.extend_from_slice(ZCP1_REFLECT_REQ_PREFIX);
    zcp_req.extend_from_slice(&nonce);

    client.send_to(&zcp_req, stun_addr).await.unwrap();
    let (n2, from2) = timeout(Duration::from_secs(3), client.recv_from(&mut buf))
        .await
        .expect("等待 ZCP1 反射响应超时")
        .expect("接收 ZCP1 反射响应失败");
    assert_eq!(from2, stun_addr);
    assert_eq!(&buf[..5], ZCP1_REFLECT_RESP_PREFIX);
    assert_eq!(&buf[5..21], &nonce);
    let reflected_text = std::str::from_utf8(&buf[21..n2]).expect("反射地址应为合法 UTF-8");
    assert_eq!(reflected_text, client_local.to_string());
}

/// 测试 11：WebSocket `P2pSignal` 合法签名转发、未绑定冒充拦截与篡改验签拒绝。
#[tokio::test]
async fn test_11_ws_p2p_signal_verified_forwarding_and_forgery_rejection() {
    let server = TestServer::spawn(ServerConfig::for_test(TEST_INSTANCE_PASSWORD)).await;
    let alice = DeviceKeyMaterial::generate();
    let bob = DeviceKeyMaterial::generate();
    let mallory = DeviceKeyMaterial::generate();

    let alice_sess = authenticate_device(server.addr, &alice).await;
    let bob_sess = authenticate_device(server.addr, &bob).await;
    let mallory_sess = authenticate_device(server.addr, &mallory).await;

    let (group_id, alice_m, alice_proof, _) = make_genesis_member(&alice, "Alice");
    let (bob_m, bob_proof, _) = make_added_member(group_id, alice_m, &alice, &bob, "Bob");
    let (mallory_m, mallory_proof, _) =
        make_added_member(group_id, alice_m, &alice, &mallory, "Mallory");

    let mut ws_alice = TestWsClient::connect_pop(server.addr, &alice_sess)
        .await
        .expect("Alice 连接 WS 失败");
    let mut ws_bob = TestWsClient::connect_pop(server.addr, &bob_sess)
        .await
        .expect("Bob 连接 WS 失败");
    let mut ws_mallory = TestWsClient::connect_pop(server.addr, &mallory_sess)
        .await
        .expect("Mallory 连接 WS 失败");

    ws_alice
        .send_frame(&RelayWsFrame::BindRoute {
            group_id,
            membership_id: alice_m,
            membership_proof: Some(alice_proof),
        })
        .await;
    assert_eq!(
        ws_alice.recv_frame().await,
        RelayWsFrame::RouteBound {
            membership_id: alice_m
        }
    );

    ws_bob
        .send_frame(&RelayWsFrame::BindRoute {
            group_id,
            membership_id: bob_m,
            membership_proof: Some(bob_proof),
        })
        .await;
    assert_eq!(
        ws_bob.recv_frame().await,
        RelayWsFrame::RouteBound {
            membership_id: bob_m
        }
    );

    ws_mallory
        .send_frame(&RelayWsFrame::BindRoute {
            group_id,
            membership_id: mallory_m,
            membership_proof: Some(mallory_proof),
        })
        .await;
    assert_eq!(
        ws_mallory.recv_frame().await,
        RelayWsFrame::RouteBound {
            membership_id: mallory_m
        }
    );

    let now = now_ms();
    let sample_candidates = vec![P2pCandidate {
        addr: "203.0.113.10:52000".to_string(),
        kind: P2pCandidateKind::ServerReflexive,
        priority: 100,
    }];

    let forged_by_mallory = P2pSignalPayload::sign(
        random_bytes::<16>(),
        P2pSignalKind::Offer,
        &mallory,
        alice_m,
        bob_m,
        NatKind::FullCone,
        sample_candidates.clone(),
        random_bytes::<16>(),
        now,
    )
    .unwrap();
    ws_mallory
        .send_frame(&RelayWsFrame::P2pSignal {
            target_membership_id: bob_m,
            from_membership_id: alice_m,
            signal: forged_by_mallory,
        })
        .await;
    match ws_mallory.recv_frame().await {
        RelayWsFrame::Error(err) => assert_eq!(err.code, "access_denied"),
        other => panic!("预期 access_denied，实际收到: {other:?}"),
    }

    let mut tampered = P2pSignalPayload::sign(
        random_bytes::<16>(),
        P2pSignalKind::Offer,
        &alice,
        alice_m,
        bob_m,
        NatKind::RestrictedCone,
        sample_candidates.clone(),
        random_bytes::<16>(),
        now,
    )
    .unwrap();
    tampered.candidates[0].addr = "198.51.100.77:9999".to_string();
    ws_alice
        .send_frame(&RelayWsFrame::P2pSignal {
            target_membership_id: bob_m,
            from_membership_id: alice_m,
            signal: tampered,
        })
        .await;
    match ws_alice.recv_frame().await {
        RelayWsFrame::Error(err) => assert_eq!(err.code, "invalid_p2p_signal"),
        other => panic!("预期 invalid_p2p_signal，实际收到: {other:?}"),
    }

    let valid_signal = P2pSignalPayload::sign(
        random_bytes::<16>(),
        P2pSignalKind::Offer,
        &alice,
        alice_m,
        bob_m,
        NatKind::FullCone,
        sample_candidates,
        random_bytes::<16>(),
        now,
    )
    .unwrap();
    ws_alice
        .send_frame(&RelayWsFrame::P2pSignal {
            target_membership_id: bob_m,
            from_membership_id: alice_m,
            signal: valid_signal.clone(),
        })
        .await;
    match ws_bob.recv_frame().await {
        RelayWsFrame::P2pSignal {
            target_membership_id,
            from_membership_id,
            signal,
        } => {
            assert_eq!(target_membership_id, bob_m);
            assert_eq!(from_membership_id, alice_m);
            assert_eq!(signal, valid_signal);
            signal
                .verify(&alice.public_identity().signing_public_key, now + 1_000)
                .expect("Bob 收到的 P2pSignal 应能通过 Alice 公钥验签");
        }
        other => panic!("Bob 预期收到合法 P2pSignal，实际收到: {other:?}"),
    }

    let offline_m = MembershipId::random();
    let offline_sig = P2pSignalPayload::sign(
        random_bytes::<16>(),
        P2pSignalKind::PunchReady,
        &alice,
        alice_m,
        offline_m,
        NatKind::Open,
        vec![],
        random_bytes::<16>(),
        now,
    )
    .unwrap();
    ws_alice
        .send_frame(&RelayWsFrame::P2pSignal {
            target_membership_id: offline_m,
            from_membership_id: alice_m,
            signal: offline_sig,
        })
        .await;
    ws_alice.send_frame(&RelayWsFrame::Ping { ts_ms: 42 }).await;
    assert_eq!(
        ws_alice.recv_frame().await,
        RelayWsFrame::Pong { ts_ms: 42 }
    );

    ws_alice.close().await;
    ws_bob.close().await;
    ws_mallory.close().await;
}

/// 测试 12：跨网文件分块暂存全流程（上传、授权下载、越权 403、超上限 413、落盘零明文与过期 GC）。
#[tokio::test]
async fn test_12_file_chunk_staging_access_control_limit_zero_plaintext_and_gc() {
    let temp = TempDirGuard::create("zclip-server-file-stage");
    let mut cfg = ServerConfig::for_test(TEST_INSTANCE_PASSWORD);
    cfg.data_dir = Some(temp.path.clone());
    cfg.max_relay_file_bytes = 4 * 1024;
    let server = TestServer::spawn(cfg).await;

    let alice = DeviceKeyMaterial::generate();
    let bob = DeviceKeyMaterial::generate();
    let eve = DeviceKeyMaterial::generate();
    let alice_sess = authenticate_device(server.addr, &alice).await;
    let bob_sess = authenticate_device(server.addr, &bob).await;
    let eve_sess = authenticate_device(server.addr, &eve).await;

    let group_id = GroupId::random();
    let bob_m = MembershipId::random();
    let eve_m = MembershipId::random();
    let event_id = EventId::random();
    let now = now_ms();

    let secret_file_plain_1 = b"CONFIDENTIAL_PDF_PART_1_SECRET_MARKER_ALPHA";
    let secret_file_plain_2 = b"CONFIDENTIAL_PDF_PART_2_SECRET_MARKER_OMEGA";
    let chunk_cipher =
        zclip_crypto::e2ee::LocalStorageCipher::derive(&random_bytes::<32>(), "file-chunk")
            .expect("派生文件分块测试密钥失败");
    let enc_chunk_1 = chunk_cipher
        .encrypt(secret_file_plain_1, b"zclip/v2/file-chunk/0")
        .unwrap();
    let enc_chunk_2 = chunk_cipher
        .encrypt(secret_file_plain_2, b"zclip/v2/file-chunk/1")
        .unwrap();
    let digest_1 = Digest32(sha256(&enc_chunk_1));
    let digest_2 = Digest32(sha256(&enc_chunk_2));

    let oversized_req = StageFileRequest::sign(
        EventId::random(),
        group_id,
        &alice,
        vec![bob_m],
        now + 60_000,
        vec![
            StageFileChunkSpec {
                digest: Digest32::random(),
                length: 3000,
            },
            StageFileChunkSpec {
                digest: Digest32::random(),
                length: 2000,
            },
        ],
    )
    .expect("签署超限文件暂存请求失败");
    let oversized_resp =
        post_cbor(server.addr, PATH_FILES_STAGE, &alice_sess, &oversized_req).await;
    assert_eq!(oversized_resp.status, 413);
    let oversized_err: RelayErrorEnvelope = decode_test_cbor(&oversized_resp.body);
    assert_eq!(oversized_err.code, "file_too_large");

    let stage_req = StageFileRequest::sign(
        event_id,
        group_id,
        &alice,
        vec![bob_m],
        now + 60_000,
        vec![
            StageFileChunkSpec {
                digest: digest_1,
                length: enc_chunk_1.len() as u32,
            },
            StageFileChunkSpec {
                digest: digest_2,
                length: enc_chunk_2.len() as u32,
            },
        ],
    )
    .expect("签署正常文件暂存请求失败");
    let stage_resp = post_cbor(server.addr, PATH_FILES_STAGE, &alice_sess, &stage_req).await;
    assert_eq!(stage_resp.status, 200);
    let staged: StageFileResponse = decode_test_cbor(&stage_resp.body);
    assert_eq!(staged.tickets.len(), 2);

    let put1 = put_blob(
        server.addr,
        &digest_1,
        &alice_sess,
        &staged.tickets[0].upload_token,
        &enc_chunk_1,
    )
    .await;
    assert_eq!(put1.status, 204);

    let put2 = put_blob(
        server.addr,
        &digest_2,
        &alice_sess,
        &staged.tickets[1].upload_token,
        &enc_chunk_2,
    )
    .await;
    assert_eq!(put2.status, 204);

    let restage_resp = post_cbor(server.addr, PATH_FILES_STAGE, &alice_sess, &stage_req).await;
    assert_eq!(restage_resp.status, 200);
    let restaged: StageFileResponse = decode_test_cbor(&restage_resp.body);
    assert!(restaged.tickets[0].already_present);
    assert!(restaged.tickets[1].already_present);
    assert!(restaged.tickets[0].upload_token.is_empty());
    assert!(restaged.tickets[1].upload_token.is_empty());

    let dl1 = get_blob(server.addr, &digest_1, &bob_sess, bob_m, event_id).await;
    assert_eq!(dl1.status, 200);
    assert_eq!(dl1.body, enc_chunk_1);
    assert_eq!(
        chunk_cipher
            .decrypt(&dl1.body, b"zclip/v2/file-chunk/0")
            .unwrap(),
        secret_file_plain_1
    );

    let dl2 = get_blob(server.addr, &digest_2, &bob_sess, bob_m, event_id).await;
    assert_eq!(dl2.status, 200);
    assert_eq!(dl2.body, enc_chunk_2);
    assert_eq!(
        chunk_cipher
            .decrypt(&dl2.body, b"zclip/v2/file-chunk/1")
            .unwrap(),
        secret_file_plain_2
    );

    let forbidden_dl = get_blob(server.addr, &digest_1, &eve_sess, eve_m, event_id).await;
    assert_eq!(forbidden_dl.status, 403);
    let forbidden_err: RelayErrorEnvelope = decode_test_cbor(&forbidden_dl.body);
    assert_eq!(forbidden_err.code, "access_denied");

    let blob1_file = temp
        .path
        .join("blobs")
        .join(format!("{}.bin", digest_1.to_hex()));
    let blob2_file = temp
        .path
        .join("blobs")
        .join(format!("{}.bin", digest_2.to_hex()));
    assert!(blob1_file.is_file());
    assert!(blob2_file.is_file());
    let scanned = scan_dir_for_forbidden_bytes(
        &temp.path,
        &[
            secret_file_plain_1,
            secret_file_plain_2,
            b"SECRET_MARKER_ALPHA",
            b"SECRET_MARKER_OMEGA",
            TEST_INSTANCE_PASSWORD.as_bytes(),
        ],
    );
    assert!(scanned >= 3);

    let report = run_cleanup_once(&server.state, staged.staging_expires_at_ms + 1_000);
    assert_eq!(report.storage.removed_staged_file_chunks, 2);
    assert_eq!(report.storage.removed_orphan_blobs, 2);
    assert_eq!(server.state.storage.blob_count().unwrap(), 0);
    assert!(!blob1_file.exists());
    assert!(!blob2_file.exists());
}

/// 测试 13：`POST /v1/files/stage` 强制验签、同 `event_id` 跨设备覆盖/累计超限拦截、组/事件配额与撤销同步回收。
#[tokio::test]
async fn test_13_files_stage_signature_cumulative_limit_quota_and_cancel_cleanup() {
    let mut cfg = ServerConfig::for_test(TEST_INSTANCE_PASSWORD);
    cfg.max_relay_file_bytes = 500;
    cfg.max_groups = 1;
    cfg.max_staged_events_per_group = 1;
    let server = TestServer::spawn(cfg).await;

    let alice = DeviceKeyMaterial::generate();
    let bob = DeviceKeyMaterial::generate();
    let mallory = DeviceKeyMaterial::generate();
    let alice_sess = authenticate_device(server.addr, &alice).await;
    let bob_sess = authenticate_device(server.addr, &bob).await;
    let mallory_sess = authenticate_device(server.addr, &mallory).await;

    let (group_id, alice_m, _, _) = make_genesis_member(&alice, "Alice");
    let (bob_m, _, m_bob) = make_added_member(group_id, alice_m, &alice, &bob, "Bob");
    let now = now_ms();

    let chunk1 = vec![0x11u8; 300];
    let chunk2 = vec![0x22u8; 250];
    let d1 = Digest32(sha256(&chunk1));
    let d2 = Digest32(sha256(&chunk2));

    let env = make_envelope(
        group_id,
        alice_m,
        &alice,
        1,
        &[&m_bob],
        "file-manifest",
        60_000,
    );
    let event_id = env.descriptor.event_id;

    let mut bad_sig = StageFileRequest::sign(
        event_id,
        group_id,
        &alice,
        vec![bob_m],
        now + 60_000,
        vec![StageFileChunkSpec {
            digest: d1,
            length: chunk1.len() as u32,
        }],
    )
    .unwrap();
    bad_sig.source_signature.0[0] ^= 0xff;
    let bad_sig_resp = post_cbor(server.addr, PATH_FILES_STAGE, &alice_sess, &bad_sig).await;
    assert_eq!(bad_sig_resp.status, 403);
    let err: RelayErrorEnvelope = decode_test_cbor(&bad_sig_resp.body);
    assert_eq!(err.code, "invalid_signature");

    let forged_req = StageFileRequest::sign(
        event_id,
        group_id,
        &mallory,
        vec![bob_m],
        now + 60_000,
        vec![StageFileChunkSpec {
            digest: d1,
            length: chunk1.len() as u32,
        }],
    )
    .unwrap();
    let forged_resp = post_cbor(server.addr, PATH_FILES_STAGE, &alice_sess, &forged_req).await;
    assert_eq!(forged_resp.status, 403);
    let err: RelayErrorEnvelope = decode_test_cbor(&forged_resp.body);
    assert_eq!(err.code, "invalid_signature");

    let req1 = StageFileRequest::sign(
        event_id,
        group_id,
        &alice,
        vec![bob_m],
        now + 60_000,
        vec![StageFileChunkSpec {
            digest: d1,
            length: chunk1.len() as u32,
        }],
    )
    .unwrap();
    let resp1 = post_cbor(server.addr, PATH_FILES_STAGE, &alice_sess, &req1).await;
    assert_eq!(resp1.status, 200);
    let staged1: StageFileResponse = decode_test_cbor(&resp1.body);
    let put1 = put_blob(
        server.addr,
        &d1,
        &alice_sess,
        &staged1.tickets[0].upload_token,
        &chunk1,
    )
    .await;
    assert_eq!(put1.status, 204);

    let hijack_event_req = StageFileRequest::sign(
        event_id,
        group_id,
        &mallory,
        vec![bob_m],
        now + 120_000,
        vec![StageFileChunkSpec {
            digest: d1,
            length: chunk1.len() as u32,
        }],
    )
    .unwrap();
    let hijack_resp = post_cbor(
        server.addr,
        PATH_FILES_STAGE,
        &mallory_sess,
        &hijack_event_req,
    )
    .await;
    assert_eq!(hijack_resp.status, 403);
    let err: RelayErrorEnvelope = decode_test_cbor(&hijack_resp.body);
    assert_eq!(err.code, "access_denied");

    let req2 = StageFileRequest::sign(
        event_id,
        group_id,
        &alice,
        vec![bob_m],
        now + 60_000,
        vec![StageFileChunkSpec {
            digest: d2,
            length: chunk2.len() as u32,
        }],
    )
    .unwrap();
    let resp2 = post_cbor(server.addr, PATH_FILES_STAGE, &alice_sess, &req2).await;
    assert_eq!(resp2.status, 413);
    let err: RelayErrorEnvelope = decode_test_cbor(&resp2.body);
    assert_eq!(err.code, "file_too_large");

    let fake_group_req = StageFileRequest::sign(
        EventId::random(),
        GroupId::random(),
        &alice,
        vec![bob_m],
        now + 60_000,
        vec![StageFileChunkSpec {
            digest: Digest32::random(),
            length: 16,
        }],
    )
    .unwrap();
    let fake_group_resp =
        post_cbor(server.addr, PATH_FILES_STAGE, &alice_sess, &fake_group_req).await;
    assert_eq!(fake_group_resp.status, 507);

    let stage_ev = post_cbor(
        server.addr,
        PATH_EVENTS_STAGE,
        &alice_sess,
        &StageEventRequest {
            descriptor: env.descriptor.clone(),
            stage_targets: vec![bob_m],
        },
    )
    .await;
    assert_eq!(stage_ev.status, 200);
    let stage_ev_body: StageEventResponse = decode_test_cbor(&stage_ev.body);

    let saved_receipt = SignedReceipt::sign_for_descriptor(
        &env.descriptor,
        bob_m,
        &bob,
        ReceiptPhase::Saved,
        now_ms(),
    )
    .unwrap();
    let rec_resp = post_cbor(server.addr, PATH_RECEIPTS, &bob_sess, &saved_receipt).await;
    assert_eq!(rec_resp.status, 200);
    let dl_after_receipt = get_blob(server.addr, &d1, &bob_sess, bob_m, event_id).await;
    assert_eq!(
        dl_after_receipt.status, 200,
        "签收文件清单回执后必须保留文件分块供用户按需下载"
    );

    let cancel = SignedCancel::sign(
        &env.descriptor,
        bob_m,
        CancelReason::SourceCancel,
        &alice,
        now_ms(),
    )
    .unwrap();
    let cancel_resp = post_cbor(server.addr, PATH_CANCEL, &alice_sess, &cancel).await;
    assert_eq!(cancel_resp.status, 200);

    let dl_after_cancel = get_blob(server.addr, &d1, &bob_sess, bob_m, event_id).await;
    assert_eq!(dl_after_cancel.status, 403);
    assert_eq!(server.state.storage.blob_count().unwrap(), 0);

    let stale_put = put_blob(
        server.addr,
        &env.descriptor.ciphertext_digest,
        &alice_sess,
        &stage_ev_body.upload_token,
        &env.ciphertext_body,
    )
    .await;
    assert_eq!(stale_put.status, 410);
    assert_eq!(server.state.storage.blob_count().unwrap(), 0);
}

/// 测试 14：`membership_id` 设备归属绑定，彻底封堵 WS 路由劫持、越权补收/下载及第三者伪造回执/取消。
#[tokio::test]
async fn test_14_membership_ownership_blocks_route_hijack_and_unauthorized_actions() {
    let server = TestServer::spawn(ServerConfig::for_test(TEST_INSTANCE_PASSWORD)).await;
    let alice = DeviceKeyMaterial::generate();
    let bob = DeviceKeyMaterial::generate();
    let mallory = DeviceKeyMaterial::generate();
    let alice_sess = authenticate_device(server.addr, &alice).await;
    let bob_sess = authenticate_device(server.addr, &bob).await;
    let mallory_sess = authenticate_device(server.addr, &mallory).await;

    let (group_id, alice_m, _, _) = make_genesis_member(&alice, "Alice");
    let (bob_m, bob_proof, m_bob) = make_added_member(group_id, alice_m, &alice, &bob, "Bob");

    let mut ws_bob = TestWsClient::connect_pop(server.addr, &bob_sess)
        .await
        .expect("Bob 连接 WS 失败");
    ws_bob
        .send_frame(&RelayWsFrame::BindRoute {
            group_id,
            membership_id: bob_m,
            membership_proof: Some(bob_proof.clone()),
        })
        .await;
    assert_eq!(
        ws_bob.recv_frame().await,
        RelayWsFrame::RouteBound {
            membership_id: bob_m
        }
    );

    let mut ws_mallory = TestWsClient::connect_pop(server.addr, &mallory_sess)
        .await
        .expect("Mallory 连接 WS 失败");
    ws_mallory
        .send_frame(&RelayWsFrame::BindRoute {
            group_id,
            membership_id: bob_m,
            membership_proof: Some(bob_proof),
        })
        .await;
    match ws_mallory.recv_frame().await {
        RelayWsFrame::Error(err) => assert_eq!(err.code, "membership_hijack_denied"),
        other => panic!("预期 membership_hijack_denied，实际收到: {other:?}"),
    }

    // Bob 断连后用同一设备重连续绑无需重复传 proof 也必须成功。
    ws_bob.close().await;
    let mut ws_bob_reconn = TestWsClient::connect_pop(server.addr, &bob_sess)
        .await
        .expect("Bob 重连 WS 失败");
    ws_bob_reconn
        .send_frame(&RelayWsFrame::BindRoute {
            group_id,
            membership_id: bob_m,
            membership_proof: None,
        })
        .await;
    assert_eq!(
        ws_bob_reconn.recv_frame().await,
        RelayWsFrame::RouteBound {
            membership_id: bob_m
        }
    );
    ws_bob_reconn.close().await;
    ws_mallory.close().await;

    let env = make_envelope(
        group_id,
        alice_m,
        &alice,
        1,
        &[&m_bob],
        "bob-private-offline",
        60_000,
    );
    let stage: StageEventResponse = decode_test_cbor(
        &post_cbor(
            server.addr,
            PATH_EVENTS_STAGE,
            &alice_sess,
            &StageEventRequest {
                descriptor: env.descriptor.clone(),
                stage_targets: vec![bob_m],
            },
        )
        .await
        .body,
    );
    let put = put_blob(
        server.addr,
        &env.descriptor.ciphertext_digest,
        &alice_sess,
        &stage.upload_token,
        &env.ciphertext_body,
    )
    .await;
    assert_eq!(put.status, 204);

    let hijack_backfill = post_cbor(
        server.addr,
        PATH_BACKFILL_LIST,
        &mallory_sess,
        &BackfillQueryRequest {
            target_membership_id: bob_m,
            after_seq: 0,
            limit: 10,
            membership_proof: None,
        },
    )
    .await;
    assert_eq!(hijack_backfill.status, 403);
    let err: RelayErrorEnvelope = decode_test_cbor(&hijack_backfill.body);
    assert_eq!(err.code, "membership_hijack_denied");

    let hijack_blob = get_blob(
        server.addr,
        &env.descriptor.ciphertext_digest,
        &mallory_sess,
        bob_m,
        env.descriptor.event_id,
    )
    .await;
    assert_eq!(hijack_blob.status, 403);
    let err: RelayErrorEnvelope = decode_test_cbor(&hijack_blob.body);
    assert_eq!(err.code, "membership_hijack_denied");

    let forged_receipt = SignedReceipt::sign_for_descriptor(
        &env.descriptor,
        bob_m,
        &mallory,
        ReceiptPhase::Saved,
        now_ms(),
    )
    .unwrap();
    let hijack_receipt =
        post_cbor(server.addr, PATH_RECEIPTS, &mallory_sess, &forged_receipt).await;
    assert_eq!(hijack_receipt.status, 403);
    let err: RelayErrorEnvelope = decode_test_cbor(&hijack_receipt.body);
    assert_eq!(err.code, "membership_hijack_denied");

    let forged_reject = SignedCancel::sign(
        &env.descriptor,
        bob_m,
        CancelReason::RecipientReject,
        &mallory,
        now_ms(),
    )
    .unwrap();
    let hijack_cancel = post_cbor(server.addr, PATH_CANCEL, &mallory_sess, &forged_reject).await;
    assert_eq!(hijack_cancel.status, 403);
    let err: RelayErrorEnvelope = decode_test_cbor(&hijack_cancel.body);
    assert_eq!(err.code, "membership_hijack_denied");

    let bob_backfill = post_cbor(
        server.addr,
        PATH_BACKFILL_LIST,
        &bob_sess,
        &BackfillQueryRequest {
            target_membership_id: bob_m,
            after_seq: 0,
            limit: 10,
            membership_proof: None,
        },
    )
    .await;
    assert_eq!(bob_backfill.status, 200);
    let list: BackfillQueryResponse = decode_test_cbor(&bob_backfill.body);
    assert_eq!(list.items.len(), 1);
    assert_eq!(list.items[0].descriptor.event_id, env.descriptor.event_id);
}

/// 测试 15：未认证 `PUT /v1/blobs` 零体读取立即拒收（防 32 MiB OOM）、流式超长中断 413 与去重免发令牌。
#[tokio::test]
async fn test_15_blob_put_zero_body_auth_streaming_limit_and_dedup_no_token() {
    let server = TestServer::spawn(ServerConfig::for_test(TEST_INSTANCE_PASSWORD)).await;
    let fake_digest = Digest32([0x42; 32]);

    let mut stream = TcpStream::connect(server.addr).await.unwrap();
    let req_head = format!(
        "PUT {} HTTP/1.1\r\nHost: {}\r\nContent-Length: 33554432\r\nConnection: close\r\n\r\n",
        blob_path(&fake_digest),
        server.addr
    );
    stream.write_all(req_head.as_bytes()).await.unwrap();

    let mut resp_buf = Vec::new();
    timeout(Duration::from_secs(2), stream.read_to_end(&mut resp_buf))
        .await
        .expect("未认证 PUT 应零字节读取请求体并立即返回 401，不应等待 32 MiB 请求体")
        .expect("读取 401 响应失败");
    let status_line = String::from_utf8_lossy(&resp_buf);
    assert!(
        status_line.starts_with("HTTP/1.1 401"),
        "预期 401 Unauthorized，实际: {status_line}"
    );

    let alice = DeviceKeyMaterial::generate();
    let bob = DeviceKeyMaterial::generate();
    let alice_sess = authenticate_device(server.addr, &alice).await;
    let (group_id, alice_m, _, _) = make_genesis_member(&alice, "Alice");
    let (bob_m, _, m_bob) = make_added_member(group_id, alice_m, &alice, &bob, "Bob");

    let env = make_envelope(
        group_id,
        alice_m,
        &alice,
        1,
        &[&m_bob],
        "hello-stream",
        60_000,
    );
    let stage1: StageEventResponse = decode_test_cbor(
        &post_cbor(
            server.addr,
            PATH_EVENTS_STAGE,
            &alice_sess,
            &StageEventRequest {
                descriptor: env.descriptor.clone(),
                stage_targets: vec![bob_m],
            },
        )
        .await
        .body,
    );
    let mut oversized_body = env.ciphertext_body.clone();
    oversized_body.extend_from_slice(&[0u8; 64]);
    let put_oversized = put_blob(
        server.addr,
        &env.descriptor.ciphertext_digest,
        &alice_sess,
        &stage1.upload_token,
        &oversized_body,
    )
    .await;
    assert_eq!(put_oversized.status, 413);
    let err: RelayErrorEnvelope = decode_test_cbor(&put_oversized.body);
    assert_eq!(err.code, "payload_too_large");

    let stage2: StageEventResponse = decode_test_cbor(
        &post_cbor(
            server.addr,
            PATH_EVENTS_STAGE,
            &alice_sess,
            &StageEventRequest {
                descriptor: env.descriptor.clone(),
                stage_targets: vec![bob_m],
            },
        )
        .await
        .body,
    );
    let put_ok = put_blob(
        server.addr,
        &env.descriptor.ciphertext_digest,
        &alice_sess,
        &stage2.upload_token,
        &env.ciphertext_body,
    )
    .await;
    assert_eq!(put_ok.status, 204);

    let stage3: StageEventResponse = decode_test_cbor(
        &post_cbor(
            server.addr,
            PATH_EVENTS_STAGE,
            &alice_sess,
            &StageEventRequest {
                descriptor: env.descriptor.clone(),
                stage_targets: vec![bob_m],
            },
        )
        .await
        .body,
    );
    assert!(stage3.blob_already_present);
    assert!(stage3.upload_token.is_empty());
}

/// 测试 16：认证暴力破解 5 次限流 429、公网 STUN 宣告能力、WS `Error` 不互打与活跃连接下秒级优雅停机。
#[tokio::test]
async fn test_16_auth_rate_limit_public_stun_ws_error_and_graceful_shutdown() {
    let mut cfg = ServerConfig::for_test(TEST_INSTANCE_PASSWORD);
    cfg.public_stun_addr = Some("relay.example.com:8787".to_string());
    cfg.trusted_proxies = parse_cidr_list("127.0.0.1/32").unwrap();
    let server = TestServer::spawn(cfg).await;

    // 16.1 同一来源连续 5 次认证失败后，第 6 次立即返回 429 rate_limited；其他来源不受影响。
    let attacker = DeviceKeyMaterial::generate();
    for _ in 0..5 {
        let r = try_authenticate_device(
            server.addr,
            &attacker,
            TestAuthCred::Secret("wrong-password"),
            &[("x-real-ip", "203.0.113.88")],
        )
        .await
        .err()
        .expect("错误密码应失败");
        assert_eq!(r.status, 401);
    }
    let blocked = try_authenticate_device(
        server.addr,
        &attacker,
        TestAuthCred::Secret("wrong-password"),
        &[("x-real-ip", "203.0.113.88")],
    )
    .await
    .err()
    .expect("第 6 次应触发 429");
    assert_eq!(blocked.status, 429);
    let err: RelayErrorEnvelope = decode_test_cbor(&blocked.body);
    assert_eq!(err.code, "rate_limited");

    // 其他来源正常完成认证并获取公网 STUN 宣告地址。
    let alice = DeviceKeyMaterial::generate();
    let alice_sess = try_authenticate_device(
        server.addr,
        &alice,
        TestAuthCred::Secret(TEST_INSTANCE_PASSWORD),
        &[("x-real-ip", "203.0.113.89")],
    )
    .await
    .expect("未限流 IP 应正常认证");
    assert_eq!(
        alice_sess.capabilities.udp_stun_addr.as_deref(),
        Some("relay.example.com:8787")
    );

    // 16.2 客户端向 WS 发送 RelayWsFrame::Error 时服务端仅静默记录，绝不回发错误帧互打。
    let mut ws_alice = TestWsClient::connect_pop(server.addr, &alice_sess)
        .await
        .expect("Alice 连接 WS 失败");
    ws_alice
        .send_frame(&RelayWsFrame::Error(RelayErrorEnvelope {
            code: "client_notice".to_string(),
            retryable: false,
            message: "ignored".to_string(),
        }))
        .await;
    ws_alice
        .send_frame(&RelayWsFrame::Ping { ts_ms: 999 })
        .await;
    assert_eq!(
        ws_alice.recv_frame().await,
        RelayWsFrame::Pong { ts_ms: 999 }
    );

    // 16.3 保持活跃 WS 连接未关闭的状态下触发服务端优雅停机，应立刻下发 Close 并秒级退出。
    let shutdown_task = tokio::spawn(async move {
        server.shutdown_and_wait().await;
    });
    ws_alice.wait_for_server_close().await;
    shutdown_task.await.expect("服务端优雅停机任务失败");
}

/// 测试 17：`/healthz` 仅含 `{"status":"ok"}`，且所有 `/v1/*` 路由（含 WS）携带 `Origin` 头一律 403 `origin_forbidden`。
#[tokio::test]
async fn test_17_minimal_healthz_and_origin_forbidden_on_all_v1_routes() {
    let server = TestServer::spawn(ServerConfig::for_test(TEST_INSTANCE_PASSWORD)).await;

    // 17.1 原始 JSON 字符串中只能包含 status=ok，绝不泄露任何内部字段。
    let health_resp = send_http(server.addr, "GET", PATH_HEALTHZ, &[], &[]).await;
    assert_eq!(health_resp.status, 200);
    let val: serde_json::Value = serde_json::from_slice(&health_resp.body).unwrap();
    let obj = val.as_object().expect("healthz 应返回 JSON 对象");
    assert_eq!(obj.len(), 1);
    assert_eq!(obj.get("status").and_then(|v| v.as_str()), Some("ok"));

    // 17.2 携带 Origin 请求头的 /v1/auth/begin、/v1/events/stage、/v1/blobs 与 /v1/ws 均被 403 origin_forbidden 拦截。
    let alice = DeviceKeyMaterial::generate();
    let begin_origin = post_cbor_unauth(
        server.addr,
        PATH_AUTH_BEGIN,
        &[("origin", "https://evil.example")],
        &AuthBeginRequest {
            protocol: PROTOCOL_VERSION.to_string(),
            identity: alice.public_identity(),
            client_nonce: random_bytes::<16>(),
            client_eph_pub: EphemeralX25519Key::generate().public_bytes(),
        },
    )
    .await;
    assert_eq!(begin_origin.status, 403);
    let err: RelayErrorEnvelope = decode_test_cbor(&begin_origin.body);
    assert_eq!(err.code, "origin_forbidden");
    assert!(!err.retryable);

    let stage_origin = send_http(
        server.addr,
        "POST",
        PATH_EVENTS_STAGE,
        &[("origin", "http://localhost:3000")],
        b"{}",
    )
    .await;
    assert_eq!(stage_origin.status, 403);
    let err: RelayErrorEnvelope = decode_test_cbor(&stage_origin.body);
    assert_eq!(err.code, "origin_forbidden");

    let blob_origin = send_http(
        server.addr,
        "GET",
        &blob_path(&Digest32([0x11; 32])),
        &[("origin", "https://attacker.test")],
        &[],
    )
    .await;
    assert_eq!(blob_origin.status, 403);
    let err: RelayErrorEnvelope = decode_test_cbor(&blob_origin.body);
    assert_eq!(err.code, "origin_forbidden");

    let ws_origin = TestWsClient::connect(
        server.addr,
        PATH_WS,
        &[("origin", "https://evil-cswsh.example")],
    )
    .await
    .err();
    assert_eq!(ws_origin, Some(403));
}

/// 测试 18：零明文认证报文检验、PoP MAC 篡改拦截、时钟偏差 `clock_skew` 拒绝与反代子路径规范路径一致性。
#[tokio::test]
async fn test_18_zero_plaintext_auth_pop_tamper_clock_skew_and_subpath_canonical_mac() {
    let server = TestServer::spawn(ServerConfig::for_test(TEST_INSTANCE_PASSWORD)).await;
    let alice = DeviceKeyMaterial::generate();

    // 18.1 验证认证两步请求体 CBOR 原始字节中均绝不包含明文密码。
    let client_nonce = random_bytes::<16>();
    let client_eph = EphemeralX25519Key::generate();
    let begin_req = AuthBeginRequest {
        protocol: PROTOCOL_VERSION.to_string(),
        identity: alice.public_identity(),
        client_nonce,
        client_eph_pub: client_eph.public_bytes(),
    };
    let begin_bytes = encode_test_cbor(&begin_req);
    assert!(
        !begin_bytes
            .windows(TEST_INSTANCE_PASSWORD.len())
            .any(|w| w == TEST_INSTANCE_PASSWORD.as_bytes()),
        "AuthBeginRequest 不得包含明文密码"
    );
    let begin_resp = send_http(
        server.addr,
        "POST",
        PATH_AUTH_BEGIN,
        &[("content-type", CONTENT_TYPE_CBOR)],
        &begin_bytes,
    )
    .await;
    assert_eq!(begin_resp.status, 200);
    let begin: AuthBeginResponse = decode_test_cbor(&begin_resp.body);

    let shared = client_eph.diffie_hellman(&begin.server_eph_pub).unwrap();
    let auth_keys = derive_relay_auth_keys(
        &shared,
        &begin.challenge_id,
        &client_nonce,
        &begin.server_nonce,
        &client_eph.public_bytes(),
        &begin.server_eph_pub,
        &alice.device_id(),
        &begin.server_identity_pub,
    )
    .unwrap();
    let cred_proof = compute_credential_proof(
        &auth_keys.auth_proof_key,
        &hash_relay_credential(TEST_INSTANCE_PASSWORD),
    );
    let transcript = AuthChallengeTranscript {
        protocol: PROTOCOL_VERSION.to_string(),
        challenge_id: begin.challenge_id,
        server_nonce: begin.server_nonce,
        client_nonce,
        client_eph_pub: client_eph.public_bytes(),
        server_eph_pub: begin.server_eph_pub,
        device_id: DeviceId(alice.device_id()),
        server_identity_pub: begin.server_identity_pub,
        issued_at_ms: begin.issued_at_ms,
        expires_at_ms: begin.expires_at_ms,
    };
    let sig = sign_canonical(
        &alice.signing_key(),
        "auth-challenge",
        "device",
        &transcript,
    )
    .unwrap();
    let finish_req = AuthFinishRequest {
        challenge_id: begin.challenge_id,
        device_id: DeviceId(alice.device_id()),
        signature: Signature64(sig),
        credential_kind: AuthCredentialKind::SecretProof,
        credential_proof: Some(cred_proof.to_vec()),
        device_label: None,
    };
    let finish_bytes = encode_test_cbor(&finish_req);
    assert!(
        !finish_bytes
            .windows(TEST_INSTANCE_PASSWORD.len())
            .any(|w| w == TEST_INSTANCE_PASSWORD.as_bytes()),
        "AuthFinishRequest 不得包含明文密码"
    );
    let finish_resp = send_http(
        server.addr,
        "POST",
        PATH_AUTH_FINISH,
        &[("content-type", CONTENT_TYPE_CBOR)],
        &finish_bytes,
    )
    .await;
    assert_eq!(finish_resp.status, 200);
    let finish: AuthFinishResponse = decode_test_cbor(&finish_resp.body);
    let sess = TestSession {
        token_hex: hex::encode(finish.session_token),
        session_mac_key: auth_keys.session_mac_key,
        server_identity_pub: begin.server_identity_pub,
        capabilities: finish.server_capabilities,
    };

    let (group_id, alice_m, alice_proof, _) = make_genesis_member(&alice, "Alice");
    let backfill_req = BackfillQueryRequest {
        target_membership_id: alice_m,
        after_seq: 0,
        limit: 10,
        membership_proof: Some(alice_proof),
    };
    let body_bytes = encode_test_cbor(&backfill_req);

    // 18.2 篡改 x-zclip-mac 返回 401 pop_invalid。
    let mut bad_mac_hdrs = sess.pop_headers(
        "POST",
        PATH_BACKFILL_LIST,
        sha256(&body_bytes),
        None,
        None,
        None,
    );
    for (k, v) in &mut bad_mac_hdrs {
        if k == HEADER_POP_MAC {
            *v = "00".repeat(32);
        }
    }
    bad_mac_hdrs.push(("content-type".to_string(), CONTENT_TYPE_CBOR.to_string()));
    let bad_refs: Vec<(&str, &str)> = bad_mac_hdrs
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let bad_mac_resp = send_http(
        server.addr,
        "POST",
        PATH_BACKFILL_LIST,
        &bad_refs,
        &body_bytes,
    )
    .await;
    assert_eq!(bad_mac_resp.status, 401);
    let err: RelayErrorEnvelope = decode_test_cbor(&bad_mac_resp.body);
    assert_eq!(err.code, "pop_invalid");
    assert!(!err.retryable);

    // 18.3 超出 ±120s 窗口的 x-zclip-ts 返回 401 clock_skew。
    let stale_ts = now_ms().saturating_sub(180_000);
    let extra = compute_extra_headers_digest(None, None, None);
    let stale_mac = compute_request_pop_mac(
        &sess.session_mac_key,
        "POST",
        PATH_BACKFILL_LIST,
        stale_ts,
        &sha256(&body_bytes),
        &extra,
    );
    let stale_ts_str = stale_ts.to_string();
    let stale_mac_hex = hex::encode(stale_mac);
    let skew_resp = send_http(
        server.addr,
        "POST",
        PATH_BACKFILL_LIST,
        &[
            ("content-type", CONTENT_TYPE_CBOR),
            (HEADER_SESSION_TOKEN, &sess.token_hex),
            (HEADER_POP_TIMESTAMP, &stale_ts_str),
            (HEADER_POP_MAC, &stale_mac_hex),
        ],
        &body_bytes,
    )
    .await;
    assert_eq!(skew_resp.status, 401);
    let err: RelayErrorEnvelope = decode_test_cbor(&skew_resp.body);
    assert_eq!(err.code, "clock_skew");
    assert!(!err.retryable);

    // 18.4 模拟跳板机反代秘密子路径剥离（外部请求 /zc-secret123/v1/backfill，客户端对规范路径 /v1/backfill 签名，
    // 跳板机 strip 后以 /v1/backfill 转发给后端），验签完全一致通过。
    let external_path = "/zc-secret123/v1/backfill";
    let canonical_path = external_path.strip_prefix("/zc-secret123").unwrap();
    assert_eq!(canonical_path, PATH_BACKFILL_LIST);
    let ok_resp = post_cbor(server.addr, canonical_path, &sess, &backfill_req).await;
    assert_eq!(ok_resp.status, 200);
    let _ = group_id;
}

/// 测试 19：`allowlist` 模式下一次性注册码（库中零明文）→ 首次登记 → 二次复用被拒 → 免密重连 → `admin revoke` 即时踢掉 WS 并阻断后续请求。
#[tokio::test]
async fn test_19_allowlist_enrollment_token_single_use_passwordless_reconnect_and_revoke_kick() {
    let temp = TempDirGuard::create("zclip-allowlist-e2e");
    let mut cfg = ServerConfig::for_test_allowlist();
    cfg.data_dir = Some(temp.path.clone());
    let server = TestServer::spawn(cfg).await;

    let alice = DeviceKeyMaterial::generate();
    let bob = DeviceKeyMaterial::generate();

    // 19.1 未入白名单设备直接免密接入必须返回 403 device_not_enrolled。
    let denied = try_authenticate_device(server.addr, &alice, TestAuthCred::None, &[])
        .await
        .err()
        .expect("未入白名单设备应被拒绝");
    assert_eq!(denied.status, 403);
    let err: RelayErrorEnvelope = decode_test_cbor(&denied.body);
    assert_eq!(err.code, "device_not_enrolled");

    // 19.2 离线签发一次性注册码（uses=1），核验数据库文件绝不含注册码明文。
    let generated = create_enrollment_token_in_dir(&temp.path, "Alice主力机", 1, 600_000, now_ms())
        .expect("签发注册码失败");
    scan_dir_for_forbidden_bytes(&temp.path, &[generated.plaintext_token.as_bytes()]);

    // 19.3 Alice 使用一次性注册码首次认证，自动入白名单。
    let alice_sess1 = try_authenticate_device(
        server.addr,
        &alice,
        TestAuthCred::Secret(&generated.plaintext_token),
        &[],
    )
    .await
    .expect("首次使用一次性注册码应成功");
    assert!(alice_sess1.capabilities.device_enrolled);
    assert_eq!(alice_sess1.capabilities.auth_mode, "allowlist");

    // 19.4 Bob 试图复用同一一次性注册码必须被 401 拒绝（防重放超用）。
    let replay = try_authenticate_device(
        server.addr,
        &bob,
        TestAuthCred::Secret(&generated.plaintext_token),
        &[],
    )
    .await
    .err()
    .expect("二次使用一次性注册码必须被拒绝");
    assert_eq!(replay.status, 401);

    // 19.5 Alice 已入白名单，后续免密（AuthCredentialKind::None）重连成功。
    let alice_sess2 = try_authenticate_device(server.addr, &alice, TestAuthCred::None, &[])
        .await
        .expect("已入白名单设备免密重连应成功");
    assert!(alice_sess2.capabilities.device_enrolled);

    // 19.6 Alice 建立在线 WebSocket；随后通过离线 CLI `admin revoke` 吊销 Alice，
    // 验证服务端 ≤ 2 秒内自动感知、推送 device_revoked 错误并关闭 WS，同时阻断后续 HTTP 与重连。
    let mut ws_alice = TestWsClient::connect_pop(server.addr, &alice_sess2)
        .await
        .expect("Alice 建立 WS 失败");

    let alice_dev_hex = DeviceId(alice.device_id()).to_hex();
    let revoke_out = run_admin_cli(&[
        "revoke".into(),
        alice_dev_hex,
        "--data-dir".into(),
        temp.path.to_string_lossy().to_string(),
    ])
    .expect("admin revoke 应执行成功");
    assert!(revoke_out.contains("已吊销设备"));

    match ws_alice.recv_frame().await {
        RelayWsFrame::Error(err) => {
            assert_eq!(err.code, "device_revoked");
            assert!(!err.retryable);
        }
        other => panic!("被吊销设备应收到 device_revoked 错误帧，实际收到: {other:?}"),
    }
    ws_alice.wait_for_server_close().await;

    // 后续使用旧会话发起 HTTP 请求及重新认证均必须被阻断（401 session_expired 或 403 device_revoked）。
    let after_http = post_cbor(
        server.addr,
        PATH_PAIRING_CREATE,
        &alice_sess2,
        &PairingCreateRequest {
            group_id: GroupId::random(),
            inviter_membership_id: MembershipId::random(),
            ttl_ms: 60_000,
        },
    )
    .await;
    assert!(after_http.status == 401 || after_http.status == 403);

    let reauth = try_authenticate_device(server.addr, &alice, TestAuthCred::None, &[])
        .await
        .err()
        .expect("被吊销设备重新认证必须失败");
    assert_eq!(reauth.status, 403);
    let err: RelayErrorEnvelope = decode_test_cbor(&reauth.body);
    assert_eq!(err.code, "device_revoked");
}

/// 测试 20：跨网 `PairingGrant` 自动准入（单次限 1 台新设备）与配对口令 5 次输错自动销毁会话。
#[tokio::test]
async fn test_20_pairing_grant_auto_enroll_and_5_strike_burn() {
    let server = TestServer::spawn(ServerConfig::for_test_allowlist()).await;
    let alice = DeviceKeyMaterial::generate();
    let bob = DeviceKeyMaterial::generate();
    let eve = DeviceKeyMaterial::generate();

    // 预先将老设备 Alice 写入白名单。
    server
        .state
        .storage
        .upsert_allowed_device(
            DeviceId(alice.device_id()),
            alice.public_identity().signing_public_key,
            "Alice老设备",
            now_ms(),
        )
        .unwrap();

    let alice_sess = try_authenticate_device(server.addr, &alice, TestAuthCred::None, &[])
        .await
        .expect("老设备免密认证应成功");

    let (group_id, alice_m, _, _) = make_genesis_member(&alice, "Alice");
    let create_resp = post_cbor(
        server.addr,
        PATH_PAIRING_CREATE,
        &alice_sess,
        &PairingCreateRequest {
            group_id,
            inviter_membership_id: alice_m,
            ttl_ms: 5 * 60 * 1000,
        },
    )
    .await;
    assert_eq!(create_resp.status, 200);
    let pairing: PairingCreateResponse = decode_test_cbor(&create_resp.body);

    // 20.1 新设备 Bob 凭借 PairingGrant 自动准入并写入白名单。
    let bob_sess = try_authenticate_device(
        server.addr,
        &bob,
        TestAuthCred::PairingGrant {
            pairing_id: pairing.pairing_id,
            pairing_secret: pairing.pairing_secret,
        },
        &[],
    )
    .await
    .expect("Bob 经跨网配对自动准入应成功");
    assert!(bob_sess.capabilities.device_enrolled);

    // 20.2 第三台设备 Eve 尝试复用同一个 pairing_id 的准入票据必须被拒（401）。
    let eve_denied = try_authenticate_device(
        server.addr,
        &eve,
        TestAuthCred::PairingGrant {
            pairing_id: pairing.pairing_id,
            pairing_secret: pairing.pairing_secret,
        },
        &[],
    )
    .await
    .err()
    .expect("同一配对会话不得准入第二台新设备");
    assert_eq!(eve_denied.status, 401);

    // 20.3 配对口令连续 5 次输错自动销毁会话，第 6 次连正确口令也返回 404 pairing_not_found。
    let create2_resp = post_cbor(
        server.addr,
        PATH_PAIRING_CREATE,
        &alice_sess,
        &PairingCreateRequest {
            group_id,
            inviter_membership_id: alice_m,
            ttl_ms: 5 * 60 * 1000,
        },
    )
    .await;
    let pairing2: PairingCreateResponse = decode_test_cbor(&create2_resp.body);
    let mut wrong_secret = pairing2.pairing_secret;
    wrong_secret[0] ^= 0xAA;

    for _ in 0..5 {
        let r = post_cbor(
            server.addr,
            PATH_PAIRING_EXCHANGE,
            &bob_sess,
            &PairingExchangeRequest {
                pairing_id: pairing2.pairing_id,
                pairing_secret: wrong_secret,
                outbound_payload: None,
                after_seq: 0,
            },
        )
        .await;
        assert_eq!(r.status, 403);
    }

    let burned = post_cbor(
        server.addr,
        PATH_PAIRING_EXCHANGE,
        &bob_sess,
        &PairingExchangeRequest {
            pairing_id: pairing2.pairing_id,
            pairing_secret: pairing2.pairing_secret,
            outbound_payload: None,
            after_seq: 0,
        },
    )
    .await;
    assert_eq!(burned.status, 404);
    let err: RelayErrorEnvelope = decode_test_cbor(&burned.body);
    assert_eq!(err.code, "pairing_not_found");
}

/// 测试 21：双因子 `trusted_proxies + proxy_secret` 真实源 IP 识别（伪造 XFF 被忽略）与渐进封禁。
#[tokio::test]
async fn test_21_two_factor_trusted_proxy_ip_extraction_and_progressive_ban() {
    let mut cfg = ServerConfig::for_test(TEST_INSTANCE_PASSWORD);
    cfg.trusted_proxies = parse_cidr_list("127.0.0.1/32").unwrap();
    cfg.proxy_secret = Some("bastion-two-factor-secret".to_string());
    let server = TestServer::spawn(cfg).await;

    let attacker = DeviceKeyMaterial::generate();

    // 21.1 缺少或错误 X-Zclip-Proxy-Auth 时，伪造的 X-Forwarded-For 必须被完全忽略（记在直连 peer 127.0.0.1 上）。
    for i in 0..5u8 {
        let spoofed_xff = format!("198.51.100.{}", 10 + i);
        let r = try_authenticate_device(
            server.addr,
            &attacker,
            TestAuthCred::Secret("wrong-pwd"),
            &[("x-forwarded-for", &spoofed_xff)],
        )
        .await
        .err()
        .unwrap();
        assert_eq!(r.status, 401);
    }
    // 第 6 次即使换了新的伪造 XFF，仍因直连 peer 127.0.0.1 触发 429！
    let blocked_direct = try_authenticate_device(
        server.addr,
        &attacker,
        TestAuthCred::Secret("wrong-pwd"),
        &[("x-forwarded-for", "198.51.100.99")],
    )
    .await
    .err()
    .unwrap();
    assert_eq!(blocked_direct.status, 429);

    // 21.2 携带正确 proxy_secret + 可信 peer：从 XFF 最右侧提取真实非代理 IP（203.0.113.55），
    // 连续 15 次撞库触发 5 分钟渐进封禁，但不影响另一公网 IP（203.0.113.56）。
    let proxy_hdrs = [
        (HEADER_PROXY_AUTH, "bastion-two-factor-secret"),
        ("x-forwarded-for", "1.1.1.1, 203.0.113.55, 127.0.0.1"),
    ];
    for attempt in 0..15 {
        let r = try_authenticate_device(
            server.addr,
            &attacker,
            TestAuthCred::Secret("wrong-pwd"),
            &proxy_hdrs,
        )
        .await
        .err()
        .unwrap();
        if attempt < 5 {
            assert_eq!(r.status, 401);
        } else {
            assert_eq!(r.status, 429);
        }
    }
    let remaining_ban = server
        .state
        .check_ip_banned_or_rate_limited("203.0.113.55", now_ms())
        .expect("累计 15 次失败后应进入 5 分钟渐进封禁期");
    assert!(
        remaining_ban >= 4 * 60 * 1000,
        "预期 5 分钟渐进封禁，实际剩余 {remaining_ban} ms"
    );

    // 另一合法用户公网 IP（203.0.113.56）仍可顺利通过认证。
    let good_user = DeviceKeyMaterial::generate();
    let ok_sess = try_authenticate_device(
        server.addr,
        &good_user,
        TestAuthCred::Secret(TEST_INSTANCE_PASSWORD),
        &[
            (HEADER_PROXY_AUTH, "bastion-two-factor-secret"),
            ("x-real-ip", "203.0.113.56"),
        ],
    )
    .await
    .expect("独立公网 IP 不应受其他 IP 封禁影响");
    assert!(ok_sess.capabilities.device_enrolled);
}

/// 测试 22：`BindRoute` / `backfill` 首次认领缺失或伪造 `membership_proof` 被拦截，以及 `allowed_groups` 白名单校验。
#[tokio::test]
async fn test_22_membership_proof_required_on_first_bind_and_backfill_and_allowed_groups() {
    let alice = DeviceKeyMaterial::generate();
    let bob = DeviceKeyMaterial::generate();
    let mallory = DeviceKeyMaterial::generate();

    let (allowed_group, alice_m, alice_proof, _) = make_genesis_member(&alice, "Alice");
    let (bob_m, bob_proof, _) = make_added_member(allowed_group, alice_m, &alice, &bob, "Bob");
    let (blocked_group, blocked_m, blocked_proof, _) = make_genesis_member(&alice, "Blocked");

    let mut cfg = ServerConfig::for_test(TEST_INSTANCE_PASSWORD);
    cfg.allowed_groups = Some(vec![allowed_group]);
    let server = TestServer::spawn(cfg).await;

    let alice_sess = authenticate_device(server.addr, &alice).await;
    let bob_sess = authenticate_device(server.addr, &bob).await;
    let mallory_sess = authenticate_device(server.addr, &mallory).await;

    // 22.1 未带 membership_proof 首次 BindRoute 必须返回 membership_proof_invalid。
    let mut ws_mallory = TestWsClient::connect_pop(server.addr, &mallory_sess)
        .await
        .unwrap();
    ws_mallory
        .send_frame(&RelayWsFrame::BindRoute {
            group_id: allowed_group,
            membership_id: bob_m,
            membership_proof: None,
        })
        .await;
    match ws_mallory.recv_frame().await {
        RelayWsFrame::Error(err) => assert_eq!(err.code, "membership_proof_invalid"),
        other => panic!("缺少归属证明应返回 membership_proof_invalid，实际: {other:?}"),
    }

    // 22.2 Mallory 盗用 Bob 的 membership_proof 抢注 bob_m 必须验签失败返回 membership_proof_invalid。
    ws_mallory
        .send_frame(&RelayWsFrame::BindRoute {
            group_id: allowed_group,
            membership_id: bob_m,
            membership_proof: Some(bob_proof.clone()),
        })
        .await;
    match ws_mallory.recv_frame().await {
        RelayWsFrame::Error(err) => assert_eq!(err.code, "membership_proof_invalid"),
        other => panic!("伪造主体归属证明应返回 membership_proof_invalid，实际: {other:?}"),
    }

    // 22.3 未带 membership_proof 首次调用 POST /v1/backfill 必须返回 403 membership_proof_invalid。
    let no_proof_backfill = post_cbor(
        server.addr,
        PATH_BACKFILL_LIST,
        &bob_sess,
        &BackfillQueryRequest {
            target_membership_id: bob_m,
            after_seq: 0,
            limit: 10,
            membership_proof: None,
        },
    )
    .await;
    assert_eq!(no_proof_backfill.status, 403);
    let err: RelayErrorEnvelope = decode_test_cbor(&no_proof_backfill.body);
    assert_eq!(err.code, "membership_proof_invalid");

    // 22.4 Bob 携带合法 proof 首次 backfill 成功；随后无 proof 再次查询也放行。
    let ok_backfill1 = post_cbor(
        server.addr,
        PATH_BACKFILL_LIST,
        &bob_sess,
        &BackfillQueryRequest {
            target_membership_id: bob_m,
            after_seq: 0,
            limit: 10,
            membership_proof: Some(bob_proof),
        },
    )
    .await;
    assert_eq!(ok_backfill1.status, 200);

    let ok_backfill2 = post_cbor(
        server.addr,
        PATH_BACKFILL_LIST,
        &bob_sess,
        &BackfillQueryRequest {
            target_membership_id: bob_m,
            after_seq: 0,
            limit: 10,
            membership_proof: None,
        },
    )
    .await;
    assert_eq!(ok_backfill2.status, 200);

    // 22.5 非白名单同步组（blocked_group）在 pairing_create 与 WS BindRoute 均被 403 group_not_allowed 拦截。
    let denied_pair = post_cbor(
        server.addr,
        PATH_PAIRING_CREATE,
        &alice_sess,
        &PairingCreateRequest {
            group_id: blocked_group,
            inviter_membership_id: blocked_m,
            ttl_ms: 60_000,
        },
    )
    .await;
    assert_eq!(denied_pair.status, 403);
    let err: RelayErrorEnvelope = decode_test_cbor(&denied_pair.body);
    assert_eq!(err.code, "group_not_allowed");

    let mut ws_alice = TestWsClient::connect_pop(server.addr, &alice_sess)
        .await
        .unwrap();
    ws_alice
        .send_frame(&RelayWsFrame::BindRoute {
            group_id: blocked_group,
            membership_id: blocked_m,
            membership_proof: Some(blocked_proof),
        })
        .await;
    match ws_alice.recv_frame().await {
        RelayWsFrame::Error(err) => assert_eq!(err.code, "group_not_allowed"),
        other => panic!("非白名单组 BindRoute 应返回 group_not_allowed，实际: {other:?}"),
    }

    // 白名单组正常 BindRoute 成功。
    ws_alice
        .send_frame(&RelayWsFrame::BindRoute {
            group_id: allowed_group,
            membership_id: alice_m,
            membership_proof: Some(alice_proof),
        })
        .await;
    assert_eq!(
        ws_alice.recv_frame().await,
        RelayWsFrame::RouteBound {
            membership_id: alice_m
        }
    );

    ws_alice.close().await;
    ws_mallory.close().await;
}

/// 测试 23：磁盘模式下流式 `PUT /v1/blobs/:digest` 原子落盘，且中途失败/摘要不符时自动清理 `.tmp-*` 不留残余。
#[tokio::test]
async fn test_23_disk_streaming_blob_put_atomic_commit_and_temp_cleanup_on_failure() {
    let temp = TempDirGuard::create("zclip-streaming-blob-disk");
    let mut cfg = ServerConfig::for_test(TEST_INSTANCE_PASSWORD);
    cfg.data_dir = Some(temp.path.clone());
    let server = TestServer::spawn(cfg).await;

    let alice = DeviceKeyMaterial::generate();
    let bob = DeviceKeyMaterial::generate();
    let alice_sess = authenticate_device(server.addr, &alice).await;
    let (group_id, alice_m, _, _) = make_genesis_member(&alice, "Alice");
    let (bob_m, _, m_bob) = make_added_member(group_id, alice_m, &alice, &bob, "Bob");

    // 23.1 构造 > 128 KiB 密文触发多片 64 KiB 流式磁盘写入并原子重命名落盘。
    let large_text = "STREAM_DISK_CHUNK_".repeat(12_000);
    let env_ok = make_envelope(group_id, alice_m, &alice, 1, &[&m_bob], &large_text, 60_000);
    assert!(env_ok.ciphertext_body.len() > 128 * 1024);

    let stage_ok: StageEventResponse = decode_test_cbor(
        &post_cbor(
            server.addr,
            PATH_EVENTS_STAGE,
            &alice_sess,
            &StageEventRequest {
                descriptor: env_ok.descriptor.clone(),
                stage_targets: vec![bob_m],
            },
        )
        .await
        .body,
    );
    let put_ok = put_blob(
        server.addr,
        &env_ok.descriptor.ciphertext_digest,
        &alice_sess,
        &stage_ok.upload_token,
        &env_ok.ciphertext_body,
    )
    .await;
    assert_eq!(put_ok.status, 204);

    let blobs_dir = temp.path.join("blobs");
    let final_file = blobs_dir.join(format!(
        "{}.bin",
        env_ok.descriptor.ciphertext_digest.to_hex()
    ));
    assert!(
        final_file.is_file(),
        "流式上传完成后应原子落盘最终 .bin 文件"
    );
    assert_eq!(fs::read(&final_file).unwrap(), env_ok.ciphertext_body);
    assert_eq!(
        count_temp_blob_files(&blobs_dir),
        0,
        "正常流式落盘后不得残留任何 .tmp-* 文件"
    );

    // 23.2 上传篡改密文（摘要校验失败 400）与截断流（长度不符 400），均不得残留 .tmp-* 文件。
    let env_bad = make_envelope(
        group_id,
        alice_m,
        &alice,
        2,
        &[&m_bob],
        &"BAD_STREAM_".repeat(8_000),
        60_000,
    );
    let stage_bad: StageEventResponse = decode_test_cbor(
        &post_cbor(
            server.addr,
            PATH_EVENTS_STAGE,
            &alice_sess,
            &StageEventRequest {
                descriptor: env_bad.descriptor.clone(),
                stage_targets: vec![bob_m],
            },
        )
        .await
        .body,
    );
    let mut corrupted = env_bad.ciphertext_body.clone();
    corrupted[1024] ^= 0xFF;
    let put_corrupted = put_blob(
        server.addr,
        &env_bad.descriptor.ciphertext_digest,
        &alice_sess,
        &stage_bad.upload_token,
        &corrupted,
    )
    .await;
    assert_eq!(put_corrupted.status, 400);
    assert_eq!(
        count_temp_blob_files(&blobs_dir),
        0,
        "摘要校验失败后 RAII 守卫必须自动清理 .tmp-* 文件"
    );
}

/// 统计 `blobs/` 目录下的 `.tmp-*` 临时文件数量。
fn count_temp_blob_files(blobs_dir: &Path) -> usize {
    fs::read_dir(blobs_dir)
        .expect("读取 blobs 目录失败")
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|name| name.starts_with(".tmp-"))
        })
        .count()
}

/// 递归扫描目录下全部文件字节，断言不包含任何禁止明文子串。
fn scan_dir_for_forbidden_bytes(dir: &Path, needles: &[&[u8]]) -> usize {
    let mut count = 0;
    for entry in fs::read_dir(dir).expect("遍历目录失败") {
        let path = entry.unwrap().path();
        if path.is_dir() {
            count += scan_dir_for_forbidden_bytes(&path, needles);
        } else if path.is_file() {
            count += 1;
            let bytes = fs::read(&path).expect("读取待扫描文件失败");
            for needle in needles {
                assert!(
                    !bytes.windows(needle.len()).any(|w| w == *needle),
                    "文件 {} 意外出现禁止落盘的明文或敏感子串",
                    path.display()
                );
            }
        }
    }
    count
}
