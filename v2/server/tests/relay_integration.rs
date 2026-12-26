//! ZClip v2 轻量密文中转服务端全量集成测试。
//!
//! 所有用例均在真实 `127.0.0.1:0` 随机端口上启动 `axum::serve` 实例，
//! 默认采用零磁盘内存 SQLite，并包含 1 个独立临时目录落盘零明文扫描测试（退出自动清理）。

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
use zclip_crypto::canonical::to_canonical_cbor;
use zclip_crypto::identity::DeviceKeyMaterial;
use zclip_crypto::signing::sign_canonical;
use zclip_crypto::{random_bytes, sha256};
use zclip_protocol::delivery::{
    open_clipboard_envelope, seal_clipboard_envelope, CancelReason, ClipboardPayload,
    EncryptedEnvelope, ReceiptPhase, SignedCancel, SignedReceipt,
};
use zclip_protocol::membership::MemberInfo;
use zclip_protocol::relay::{
    blob_path, AuthBeginRequest, AuthBeginResponse, AuthChallengeTranscript, AuthFinishRequest,
    AuthFinishResponse, BackfillQueryRequest, BackfillQueryResponse, CancelAckResponse, NatKind,
    P2pCandidate, P2pCandidateKind, P2pSignalKind, P2pSignalPayload, PairingCreateRequest,
    PairingCreateResponse, PairingExchangeRequest, PairingExchangeResponse, ReceiptAckResponse,
    RelayErrorEnvelope, RelayWsFrame, StageEventRequest, StageEventResponse, StageFileChunkSpec,
    StageFileRequest, StageFileResponse, CONTENT_TYPE_CBOR, HEADER_EVENT_ID, HEADER_SESSION_TOKEN,
    HEADER_TARGET_MEMBERSHIP, HEADER_UPLOAD_TOKEN, PATH_AUTH_BEGIN, PATH_AUTH_FINISH,
    PATH_BACKFILL_LIST, PATH_CANCEL, PATH_EVENTS_STAGE, PATH_FILES_STAGE, PATH_HEALTHZ,
    PATH_PAIRING_CREATE, PATH_PAIRING_EXCHANGE, PATH_RECEIPTS, PATH_WS,
};
use zclip_protocol::types::{
    DeviceId, Digest32, EventId, GroupId, MembershipId, Signature64, DEFAULT_RELAY_MAX_FILE_BYTES,
    PROTOCOL_VERSION,
};
use zclip_server::stun::{STUN_MAGIC_COOKIE, ZCP1_REFLECT_REQ_PREFIX, ZCP1_REFLECT_RESP_PREFIX};
use zclip_server::{
    build_router, run_cleanup_once, HealthResponse, ServerConfig, ServerState, UdpStunHandle,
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

/// 轻量 HTTP/1.1 响应结构。
struct HttpResponse {
    status: u16,
    body: Vec<u8>,
}

/// 轻量 RFC 6455 WebSocket 测试客户端（直连真实 TCP 套接字）。
struct TestWsClient {
    stream: TcpStream,
}

impl TestWsClient {
    /// 携带 `x-zclip-session` 请求头或查询参数建立 WebSocket 连接。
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
                        // 自动回应服务端 Ping。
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

    /// 等待服务端下发 Close 帧或主动关闭连接（用于验证优雅停机行为）。
    async fn wait_for_server_close(&mut self) {
        timeout(Duration::from_secs(2), async {
            let mut head = [0u8; 2];
            match self.stream.read_exact(&mut head).await {
                Ok(_) => {
                    let opcode = head[0] & 0x0f;
                    assert_eq!(opcode, 0x08, "停机时应收到 WebSocket Close 帧");
                }
                Err(_) => {
                    // 连接已由服务端直接 EOF 关闭。
                }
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
        // 服务端在鉴权失败或超限时可能不读请求体即直接回 401/413 并关闭连接，忽略写端复位错误以便继续读取响应。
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
        Err(err) if err.kind() == std::io::ErrorKind::ConnectionReset && !raw.is_empty() => {
            // macOS/Windows 在服务端未消费完大请求体即关闭连接时会发送 TCP RST，但响应字节已完整到达缓冲。
        }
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

/// 发起 CBOR POST 请求。
async fn post_cbor<T: Serialize>(
    addr: SocketAddr,
    path: &str,
    session_hex: Option<&str>,
    payload: &T,
) -> HttpResponse {
    let encoded = encode_test_cbor(payload);
    let mut headers = vec![("content-type", CONTENT_TYPE_CBOR)];
    if let Some(tok) = session_hex {
        headers.push((HEADER_SESSION_TOKEN, tok));
    }
    send_http(addr, "POST", path, &headers, &encoded).await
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

/// 测试辅助：构造 `MemberInfo`。
fn make_member(keys: &DeviceKeyMaterial, membership_id: MembershipId, name: &str) -> MemberInfo {
    MemberInfo {
        membership_id,
        identity: keys.public_identity(),
        display_name: name.to_string(),
        record_digest: Digest32::random(),
    }
}

/// 测试辅助：执行完整的 `begin -> sign -> finish` 认证流程并返回十六进制会话令牌。
async fn authenticate_device(addr: SocketAddr, keys: &DeviceKeyMaterial) -> String {
    let client_nonce = random_bytes::<16>();
    let begin_req = AuthBeginRequest {
        protocol: PROTOCOL_VERSION.to_string(),
        identity: keys.public_identity(),
        client_nonce,
        instance_password: TEST_INSTANCE_PASSWORD.to_string(),
    };
    let begin_resp = post_cbor(addr, PATH_AUTH_BEGIN, None, &begin_req).await;
    assert_eq!(begin_resp.status, 200, "auth/begin 应成功");
    let begin: AuthBeginResponse = decode_test_cbor(&begin_resp.body);

    let device_id = DeviceId(keys.device_id());
    let transcript = AuthChallengeTranscript {
        protocol: PROTOCOL_VERSION.to_string(),
        challenge_id: begin.challenge_id,
        server_nonce: begin.server_nonce,
        client_nonce,
        device_id,
        issued_at_ms: begin.issued_at_ms,
        expires_at_ms: begin.expires_at_ms,
    };
    let sig = sign_canonical(&keys.signing_key(), "auth-challenge", "device", &transcript)
        .expect("签署认证挑战失败");

    let finish_req = AuthFinishRequest {
        challenge_id: begin.challenge_id,
        device_id,
        signature: Signature64(sig),
    };
    let finish_resp = post_cbor(addr, PATH_AUTH_FINISH, None, &finish_req).await;
    assert_eq!(finish_resp.status, 200, "auth/finish 应成功");
    let finish: AuthFinishResponse = decode_test_cbor(&finish_resp.body);
    hex::encode(finish.session_token)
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

/// 测试 1：`/healthz` 健康检查返回轻量 JSON、协议版本、UDP STUN 状态与文件上限。
#[tokio::test]
async fn test_01_healthz_endpoint() {
    let server = TestServer::spawn(ServerConfig::for_test(TEST_INSTANCE_PASSWORD)).await;
    let resp = send_http(server.addr, "GET", PATH_HEALTHZ, &[], &[]).await;
    assert_eq!(resp.status, 200);

    let health: HealthResponse =
        serde_json::from_slice(&resp.body).expect("解析 healthz JSON 失败");
    assert_eq!(health.status, "ok");
    assert_eq!(health.protocol, PROTOCOL_VERSION);
    assert_eq!(health.online_routes, 0);
    assert_eq!(health.staged_tasks, 0);
    assert!(health.udp_stun_enabled);
    assert_eq!(
        health.udp_stun_addr,
        server.stun_addr.map(|a| a.to_string())
    );
    assert_eq!(health.max_relay_file_bytes, DEFAULT_RELAY_MAX_FILE_BYTES);

    // 关闭内置 UDP STUN 时 /healthz 应如实反映状态。
    let mut cfg_off = ServerConfig::for_test(TEST_INSTANCE_PASSWORD);
    cfg_off.udp_stun_bind_addr = None;
    cfg_off.max_relay_file_bytes = 8 * 1024 * 1024;
    let server_off = TestServer::spawn(cfg_off).await;
    let resp_off = send_http(server_off.addr, "GET", PATH_HEALTHZ, &[], &[]).await;
    assert_eq!(resp_off.status, 200);
    let health_off: HealthResponse =
        serde_json::from_slice(&resp_off.body).expect("解析关闭 STUN 后的 healthz 失败");
    assert!(!health_off.udp_stun_enabled);
    assert_eq!(health_off.udp_stun_addr, None);
    assert_eq!(health_off.max_relay_file_bytes, 8 * 1024 * 1024);
}

/// 测试 2：认证挑战全流程（正常取会话、错密码 401、伪造签名 401、旧协议版本 426）。
#[tokio::test]
async fn test_02_auth_challenge_flow_and_security_rejections() {
    let server = TestServer::spawn(ServerConfig::for_test(TEST_INSTANCE_PASSWORD)).await;
    let alice = DeviceKeyMaterial::generate();
    let mallory = DeviceKeyMaterial::generate();

    // 2.1 旧协议版本必须返回 426 Upgrade Required。
    let old_proto = post_cbor(
        server.addr,
        PATH_AUTH_BEGIN,
        None,
        &AuthBeginRequest {
            protocol: "zclip/v1".to_string(),
            identity: alice.public_identity(),
            client_nonce: random_bytes::<16>(),
            instance_password: TEST_INSTANCE_PASSWORD.to_string(),
        },
    )
    .await;
    assert_eq!(old_proto.status, 426);
    let err: RelayErrorEnvelope = decode_test_cbor(&old_proto.body);
    assert_eq!(err.code, "version_incompatible");
    assert!(!err.retryable);

    // 2.2 错误实例密码返回 401，且错误信息绝不回显密码。
    let wrong_pwd = post_cbor(
        server.addr,
        PATH_AUTH_BEGIN,
        None,
        &AuthBeginRequest {
            protocol: PROTOCOL_VERSION.to_string(),
            identity: alice.public_identity(),
            client_nonce: random_bytes::<16>(),
            instance_password: "wrong-secret-password".to_string(),
        },
    )
    .await;
    assert_eq!(wrong_pwd.status, 401);
    let err: RelayErrorEnvelope = decode_test_cbor(&wrong_pwd.body);
    assert_eq!(err.code, "auth_failed");
    assert!(!err.message.contains("wrong-secret-password"));
    assert!(!err.message.contains(TEST_INSTANCE_PASSWORD));

    // 2.3 伪造签名（使用 Mallory 私钥签 Alice 的挑战）返回 401。
    let client_nonce = random_bytes::<16>();
    let begin_resp = post_cbor(
        server.addr,
        PATH_AUTH_BEGIN,
        None,
        &AuthBeginRequest {
            protocol: PROTOCOL_VERSION.to_string(),
            identity: alice.public_identity(),
            client_nonce,
            instance_password: TEST_INSTANCE_PASSWORD.to_string(),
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
        device_id: DeviceId(alice.device_id()),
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
    let finish_forged = post_cbor(
        server.addr,
        PATH_AUTH_FINISH,
        None,
        &AuthFinishRequest {
            challenge_id: begin.challenge_id,
            device_id: DeviceId(alice.device_id()),
            signature: Signature64(forged_sig),
        },
    )
    .await;
    assert_eq!(finish_forged.status, 401);

    // 2.4 正常认证换取 24h 会话令牌，并可用作受保护端点鉴权。
    let token = authenticate_device(server.addr, &alice).await;
    assert_eq!(token.len(), 32);
}

/// 测试 3：跨网配对引导会话创建、双端不透明材料交换与错误 secret 拒绝。
#[tokio::test]
async fn test_03_pairing_session_and_exchange() {
    let server = TestServer::spawn(ServerConfig::for_test(TEST_INSTANCE_PASSWORD)).await;
    let inviter = DeviceKeyMaterial::generate();
    let invitee = DeviceKeyMaterial::generate();
    let inviter_tok = authenticate_device(server.addr, &inviter).await;
    let invitee_tok = authenticate_device(server.addr, &invitee).await;

    let create_resp = post_cbor(
        server.addr,
        PATH_PAIRING_CREATE,
        Some(&inviter_tok),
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

    // 邀请方投递第一段配对材料。
    let ex1 = post_cbor(
        server.addr,
        PATH_PAIRING_EXCHANGE,
        Some(&inviter_tok),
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

    // 被邀请方使用错误 pairing_secret 必须被拒绝（403）。
    let mut bad_secret = created.pairing_secret;
    bad_secret[0] ^= 0xff;
    let denied = post_cbor(
        server.addr,
        PATH_PAIRING_EXCHANGE,
        Some(&invitee_tok),
        &PairingExchangeRequest {
            pairing_id: created.pairing_id,
            pairing_secret: bad_secret,
            outbound_payload: None,
            after_seq: 0,
        },
    )
    .await;
    assert_eq!(denied.status, 403);

    // 被邀请方携带正确 secret 投递回执材料并拉取邀请方材料。
    let ex2 = post_cbor(
        server.addr,
        PATH_PAIRING_EXCHANGE,
        Some(&invitee_tok),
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

    // 邀请方使用 after_seq=1 增量拉取仅获得第 2 条。
    let ex3 = post_cbor(
        server.addr,
        PATH_PAIRING_EXCHANGE,
        Some(&inviter_tok),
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

    let alice_tok = authenticate_device(server.addr, &alice).await;
    let bob_tok = authenticate_device(server.addr, &bob).await;

    let group_id = GroupId::random();
    let alice_m = MembershipId::random();
    let bob_m = MembershipId::random();
    let charlie_m = MembershipId::random();

    let bob_member = make_member(&bob, bob_m, "Bob-Mac");
    let charlie_member = make_member(&charlie, charlie_m, "Charlie-Win");

    // 未鉴权或仅通过 `?session=` 查询参数传令牌的 WS 握手均必须被拒（401）。
    assert_eq!(
        TestWsClient::connect(server.addr, PATH_WS, &[]).await.err(),
        Some(401)
    );
    assert_eq!(
        TestWsClient::connect(server.addr, &format!("{PATH_WS}?session={bob_tok}"), &[])
            .await
            .err(),
        Some(401)
    );

    // Alice 与 Bob 均通过 `x-zclip-session` 请求头鉴权建连。
    let mut ws_alice =
        TestWsClient::connect(server.addr, PATH_WS, &[(HEADER_SESSION_TOKEN, &alice_tok)])
            .await
            .expect("Alice 连接 WS 失败");
    let mut ws_bob =
        TestWsClient::connect(server.addr, PATH_WS, &[(HEADER_SESSION_TOKEN, &bob_tok)])
            .await
            .expect("Bob 连接 WS 失败");

    ws_alice
        .send_frame(&RelayWsFrame::BindRoute {
            group_id,
            membership_id: alice_m,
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
        })
        .await;
    assert_eq!(
        ws_bob.recv_frame().await,
        RelayWsFrame::RouteBound {
            membership_id: bob_m
        }
    );

    // Ping / Pong 心跳验证。
    ws_alice
        .send_frame(&RelayWsFrame::Ping { ts_ms: 123_456 })
        .await;
    assert_eq!(
        ws_alice.recv_frame().await,
        RelayWsFrame::Pong { ts_ms: 123_456 }
    );

    // 4.1 Alice 向在线 Bob 实时转发端到端加密信封。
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

    let bob_recv = ws_bob.recv_frame().await;
    match bob_recv {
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

            // 4.2 Bob 签发 Saved 回执并经 WS 转发回 Alice。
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

            let alice_receipt = ws_alice.recv_frame().await;
            match alice_receipt {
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

    // 4.3 Alice 向离线 Charlie 发送时，服务端严禁冒充送达，必须回复 TargetOffline。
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

    // 4.4 断开两端连接后，在线路由表应自动清空（无内存泄漏）。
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
    let alice_tok = authenticate_device(server.addr, &alice).await;
    let bob_tok = authenticate_device(server.addr, &bob).await;

    let group_id = GroupId::random();
    let alice_m = MembershipId::random();
    let bob_c1 = MembershipId::random();
    let bob_c2 = MembershipId::random(); // Bob 退出重加后的新入组 ID
    let m_c1 = make_member(&bob, bob_c1, "Bob-c1");

    // 暂存 3 条面向 bob_c1 的事件以同时验证分页与权限隔离。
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
            Some(&alice_tok),
            &StageEventRequest {
                descriptor: env.descriptor.clone(),
                stage_targets: vec![bob_c1],
            },
        )
        .await;
        assert_eq!(stage_resp.status, 200);
        let stage: StageEventResponse = decode_test_cbor(&stage_resp.body);
        assert!(!stage.blob_already_present);

        let path = blob_path(&env.descriptor.ciphertext_digest);

        // 第一条先测试上传被篡改密文字节必须返回 400（消费旧 token 后重新 stage 获取新 token）。
        if seq == 1 {
            let mut tampered = env.ciphertext_body.clone();
            tampered[0] ^= 0xff;
            let bad_put = send_http(
                server.addr,
                "PUT",
                &path,
                &[(HEADER_UPLOAD_TOKEN, &stage.upload_token)],
                &tampered,
            )
            .await;
            assert_eq!(bad_put.status, 400);
            let err: RelayErrorEnvelope = decode_test_cbor(&bad_put.body);
            assert_eq!(err.code, "digest_mismatch");

            // 重新幂等 stage 拿到新的一次性上传令牌，再上传正确密文。
            let retry_stage_resp = post_cbor(
                server.addr,
                PATH_EVENTS_STAGE,
                Some(&alice_tok),
                &StageEventRequest {
                    descriptor: env.descriptor.clone(),
                    stage_targets: vec![bob_c1],
                },
            )
            .await;
            assert_eq!(retry_stage_resp.status, 200);
            let retry_stage: StageEventResponse = decode_test_cbor(&retry_stage_resp.body);
            let ok_put = send_http(
                server.addr,
                "PUT",
                &path,
                &[(HEADER_UPLOAD_TOKEN, &retry_stage.upload_token)],
                &env.ciphertext_body,
            )
            .await;
            assert_eq!(ok_put.status, 204);
        } else {
            let ok_put = send_http(
                server.addr,
                "PUT",
                &path,
                &[(HEADER_UPLOAD_TOKEN, &stage.upload_token)],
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
        Some(&bob_tok),
        &BackfillQueryRequest {
            target_membership_id: bob_c2,
            after_seq: 0,
            limit: 10,
        },
    )
    .await;
    assert_eq!(c2_backfill.status, 200);
    let c2_list: BackfillQueryResponse = decode_test_cbor(&c2_backfill.body);
    assert!(c2_list.items.is_empty());
    assert!(!c2_list.has_more);

    // 5.2 bob_c2 直接尝试下载 bob_c1 的密文 Blob 必须被 403 拒绝！
    let first_env = &staged_envelopes[0];
    let c2_download = send_http(
        server.addr,
        "GET",
        &blob_path(&first_env.descriptor.ciphertext_digest),
        &[
            (HEADER_SESSION_TOKEN, &bob_tok),
            (HEADER_TARGET_MEMBERSHIP, &bob_c2.to_hex()),
            (HEADER_EVENT_ID, &first_env.descriptor.event_id.to_hex()),
        ],
        &[],
    )
    .await;
    assert_eq!(c2_download.status, 403);

    // 5.3 bob_c1 按 limit=2 分两页拉齐 3 条待补收事件。
    let page1_resp = post_cbor(
        server.addr,
        PATH_BACKFILL_LIST,
        Some(&bob_tok),
        &BackfillQueryRequest {
            target_membership_id: bob_c1,
            after_seq: 0,
            limit: 2,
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
        Some(&bob_tok),
        &BackfillQueryRequest {
            target_membership_id: bob_c1,
            after_seq: cursor,
            limit: 2,
        },
    )
    .await;
    assert_eq!(page2_resp.status, 200);
    let page2: BackfillQueryResponse = decode_test_cbor(&page2_resp.body);
    assert_eq!(page2.items.len(), 1);
    assert!(!page2.has_more);

    // 5.4 bob_c1 下载第一条密文、端到端解密并提交签名回执清理服务端任务。
    let c1_download = send_http(
        server.addr,
        "GET",
        &blob_path(&first_env.descriptor.ciphertext_digest),
        &[
            (HEADER_SESSION_TOKEN, &bob_tok),
            (HEADER_TARGET_MEMBERSHIP, &bob_c1.to_hex()),
            (HEADER_EVENT_ID, &first_env.descriptor.event_id.to_hex()),
        ],
        &[],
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
    let ack_resp = post_cbor(server.addr, PATH_RECEIPTS, Some(&bob_tok), &receipt).await;
    assert_eq!(ack_resp.status, 200);
    let ack: ReceiptAckResponse = decode_test_cbor(&ack_resp.body);
    assert!(ack.accepted);
    assert_eq!(ack.op_id, receipt.op_id);

    // 已回执确认的任务不应再出现在 backfill，且其孤儿密文已回收。
    let after_resp = post_cbor(
        server.addr,
        PATH_BACKFILL_LIST,
        Some(&bob_tok),
        &BackfillQueryRequest {
            target_membership_id: bob_c1,
            after_seq: 0,
            limit: 10,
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
    let alice_tok = authenticate_device(server.addr, &alice).await;
    let bob_tok = authenticate_device(server.addr, &bob).await;
    let charlie_tok = authenticate_device(server.addr, &charlie).await;

    let group_id = GroupId::random();
    let alice_m = MembershipId::random();
    let bob_m = MembershipId::random();
    let charlie_m = MembershipId::random();
    let m_bob = make_member(&bob, bob_m, "Bob");
    let m_charlie = make_member(&charlie, charlie_m, "Charlie");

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
        Some(&alice_tok),
        &StageEventRequest {
            descriptor: env.descriptor.clone(),
            stage_targets: vec![bob_m, charlie_m],
        },
    )
    .await;
    assert_eq!(stage_resp.status, 200);
    let stage: StageEventResponse = decode_test_cbor(&stage_resp.body);
    let put_resp = send_http(
        server.addr,
        "PUT",
        &blob_path(&env.descriptor.ciphertext_digest),
        &[(HEADER_UPLOAD_TOKEN, &stage.upload_token)],
        &env.ciphertext_body,
    )
    .await;
    assert_eq!(put_resp.status, 204);

    // Alice 仅取消发往 Bob 的暂存任务。
    let cancel = SignedCancel::sign(
        &env.descriptor,
        bob_m,
        CancelReason::SourceCancel,
        &alice,
        now_ms(),
    )
    .unwrap();
    let cancel_resp = post_cbor(server.addr, PATH_CANCEL, Some(&alice_tok), &cancel).await;
    assert_eq!(cancel_resp.status, 200);
    let ack: CancelAckResponse = decode_test_cbor(&cancel_resp.body);
    assert_eq!(ack.canceled_staged_tasks, 1);

    // Bob 拉不到该任务且无法下载密文；Charlie 的任务与密文完好无损。
    let bob_list: BackfillQueryResponse = decode_test_cbor(
        &post_cbor(
            server.addr,
            PATH_BACKFILL_LIST,
            Some(&bob_tok),
            &BackfillQueryRequest {
                target_membership_id: bob_m,
                after_seq: 0,
                limit: 10,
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
            Some(&charlie_tok),
            &BackfillQueryRequest {
                target_membership_id: charlie_m,
                after_seq: 0,
                limit: 10,
            },
        )
        .await
        .body,
    );
    assert_eq!(charlie_list.items.len(), 1);
    let charlie_blob = send_http(
        server.addr,
        "GET",
        &blob_path(&env.descriptor.ciphertext_digest),
        &[
            (HEADER_SESSION_TOKEN, &charlie_tok),
            (HEADER_TARGET_MEMBERSHIP, &charlie_m.to_hex()),
            (HEADER_EVENT_ID, &env.descriptor.event_id.to_hex()),
        ],
        &[],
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
    let alice_tok = authenticate_device(server.addr, &alice).await;
    let bob_tok = authenticate_device(server.addr, &bob).await;

    let group_id = GroupId::random();
    let alice_m = MembershipId::random();
    let bob_m = MembershipId::random();
    let m_bob = make_member(&bob, bob_m, "Bob");

    let env1 = make_envelope(group_id, alice_m, &alice, 1, &[&m_bob], "item-1", 60_000);
    let env2 = make_envelope(group_id, alice_m, &alice, 2, &[&m_bob], "item-2", 60_000);
    let env3 = make_envelope(group_id, alice_m, &alice, 3, &[&m_bob], "item-3", 60_000);

    for env in [&env1, &env2] {
        let resp = post_cbor(
            server.addr,
            PATH_EVENTS_STAGE,
            Some(&alice_tok),
            &StageEventRequest {
                descriptor: env.descriptor.clone(),
                stage_targets: vec![bob_m],
            },
        )
        .await;
        assert_eq!(resp.status, 200);
    }

    // 第 3 条超出单组上限 2，必须返回 HTTP 507 + code=quota_full。
    let overflow = post_cbor(
        server.addr,
        PATH_EVENTS_STAGE,
        Some(&alice_tok),
        &StageEventRequest {
            descriptor: env3.descriptor.clone(),
            stage_targets: vec![bob_m],
        },
    )
    .await;
    assert_eq!(overflow.status, 507);
    let err: RelayErrorEnvelope = decode_test_cbor(&overflow.body);
    assert_eq!(err.code, "quota_full");

    // 原先的 2 条任务必须完好保留，未被静默淘汰。
    let list: BackfillQueryResponse = decode_test_cbor(
        &post_cbor(
            server.addr,
            PATH_BACKFILL_LIST,
            Some(&bob_tok),
            &BackfillQueryRequest {
                target_membership_id: bob_m,
                after_seq: 0,
                limit: 10,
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
    let alice_tok = authenticate_device(server.addr, &alice).await;

    let group_id = GroupId::random();
    let alice_m = MembershipId::random();
    let bob_m = MembershipId::random();
    let m_bob = make_member(&bob, bob_m, "Bob");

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
            Some(&alice_tok),
            &StageEventRequest {
                descriptor: env.descriptor.clone(),
                stage_targets: vec![bob_m],
            },
        )
        .await
        .body,
    );
    let put = send_http(
        server.addr,
        "PUT",
        &blob_path(&env.descriptor.ciphertext_digest),
        &[(HEADER_UPLOAD_TOKEN, &stage.upload_token)],
        &env.ciphertext_body,
    )
    .await;
    assert_eq!(put.status, 204);
    assert_eq!(server.state.storage.blob_count().unwrap(), 1);

    // 推进清理时钟至过期时间之后，验证任务与孤儿密文均被回收。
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
    let alice_tok = authenticate_device(server.addr, &alice).await;

    let group_id = GroupId::random();
    let alice_m = MembershipId::random();
    let bob_m = MembershipId::random();
    let m_bob = make_member(&bob, bob_m, "Bob-Disk");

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
            Some(&alice_tok),
            &StageEventRequest {
                descriptor: env.descriptor.clone(),
                stage_targets: vec![bob_m],
            },
        )
        .await
        .body,
    );
    let put = send_http(
        server.addr,
        "PUT",
        &blob_path(&env.descriptor.ciphertext_digest),
        &[(HEADER_UPLOAD_TOKEN, &stage.upload_token)],
        &env.ciphertext_body,
    )
    .await;
    assert_eq!(put.status, 204);

    // 确认 SQLite 数据库文件与密文 Blob 文件确实已落盘。
    let db_file = temp.path.join("zclip-server.db");
    let blob_file = temp
        .path
        .join("blobs")
        .join(format!("{}.bin", env.descriptor.ciphertext_digest.to_hex()));
    assert!(db_file.is_file(), "SQLite 文件应已落盘");
    assert!(blob_file.is_file(), "密文 Blob 文件应已落盘");

    // 递归扫描数据目录下所有文件原始字节，严禁包含任何剪贴板明文子串或实例密码。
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

    // 10.1 发送畸形短包与超长垃圾包，确认服务端忽略且不崩溃。
    client.send_to(b"garbage", stun_addr).await.unwrap();
    client
        .send_to(&vec![0xAAu8; 1400], stun_addr)
        .await
        .unwrap();

    // 10.2 发送标准 RFC 5389 STUN Binding Request 并校验 XOR-MAPPED-ADDRESS 精确解码。
    let tx_id = random_bytes::<12>();
    let mut stun_req = Vec::with_capacity(20);
    stun_req.extend_from_slice(&[0x00, 0x01]); // Binding Request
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
    assert_eq!(&buf[0..2], &[0x01, 0x01]); // Binding Success Response
    assert_eq!(u16::from_be_bytes([buf[2], buf[3]]), 12);
    assert_eq!(&buf[4..8], &STUN_MAGIC_COOKIE.to_be_bytes());
    assert_eq!(&buf[8..20], &tx_id);
    assert_eq!(&buf[20..22], &[0x00, 0x20]); // XOR-MAPPED-ADDRESS
    assert_eq!(u16::from_be_bytes([buf[22], buf[23]]), 8);
    assert_eq!(buf[25], 0x01); // IPv4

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

    // 10.3 发送 ZClip 轻量反射探针 ZCP1\x03 || nonce16 并校验响应。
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

    let alice_tok = authenticate_device(server.addr, &alice).await;
    let bob_tok = authenticate_device(server.addr, &bob).await;
    let mallory_tok = authenticate_device(server.addr, &mallory).await;

    let group_id = GroupId::random();
    let alice_m = MembershipId::random();
    let bob_m = MembershipId::random();
    let mallory_m = MembershipId::random();

    let mut ws_alice =
        TestWsClient::connect(server.addr, PATH_WS, &[(HEADER_SESSION_TOKEN, &alice_tok)])
            .await
            .expect("Alice 连接 WS 失败");
    let mut ws_bob =
        TestWsClient::connect(server.addr, PATH_WS, &[(HEADER_SESSION_TOKEN, &bob_tok)])
            .await
            .expect("Bob 连接 WS 失败");
    let mut ws_mallory = TestWsClient::connect(
        server.addr,
        PATH_WS,
        &[(HEADER_SESSION_TOKEN, &mallory_tok)],
    )
    .await
    .expect("Mallory 连接 WS 失败");

    ws_alice
        .send_frame(&RelayWsFrame::BindRoute {
            group_id,
            membership_id: alice_m,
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

    // 11.1 Mallory 冒充未绑定在自己连接上的 alice_m 发信令 -> 必须返回 access_denied。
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

    // 11.2 Alice 发送被篡改候选地址（破坏 Ed25519 签名）的信令 -> 必须返回 invalid_p2p_signal。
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

    // 11.3 Alice 发送合法签名的 P2pSignal，Bob 应精确收到并能用 Alice 公钥验签通过。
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

    // 11.4 发送给离线目标不阻断连接，后续 Ping 仍正常返回 Pong。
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
    // 刻意设置较小的单文件上限（4 KiB）以便快速验证 413 拒绝。
    cfg.max_relay_file_bytes = 4 * 1024;
    let server = TestServer::spawn(cfg).await;

    let alice = DeviceKeyMaterial::generate();
    let bob = DeviceKeyMaterial::generate();
    let eve = DeviceKeyMaterial::generate();
    let alice_tok = authenticate_device(server.addr, &alice).await;
    let bob_tok = authenticate_device(server.addr, &bob).await;
    let eve_tok = authenticate_device(server.addr, &eve).await;

    let group_id = GroupId::random();
    let bob_m = MembershipId::random();
    let eve_m = MembershipId::random();
    let event_id = EventId::random();
    let now = now_ms();

    // 使用真实端到端加密（XChaCha20-Poly1305）生成两个文件加密分块，确认落盘无任何明文。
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

    // 12.1 超出 max_relay_file_bytes（4 KiB）必须返回 413 Payload Too Large（file_too_large）。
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
    let oversized_resp = post_cbor(
        server.addr,
        PATH_FILES_STAGE,
        Some(&alice_tok),
        &oversized_req,
    )
    .await;
    assert_eq!(oversized_resp.status, 413);
    let oversized_err: RelayErrorEnvelope = decode_test_cbor(&oversized_resp.body);
    assert_eq!(oversized_err.code, "file_too_large");

    // 12.2 正常登记两个加密文件分块。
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
    let stage_resp = post_cbor(server.addr, PATH_FILES_STAGE, Some(&alice_tok), &stage_req).await;
    assert_eq!(stage_resp.status, 200);
    let staged: StageFileResponse = decode_test_cbor(&stage_resp.body);
    assert_eq!(staged.tickets.len(), 2);
    assert!(!staged.tickets[0].already_present);
    assert!(!staged.tickets[1].already_present);
    assert!(!staged.tickets[0].upload_token.is_empty());
    assert!(!staged.tickets[1].upload_token.is_empty());

    // 12.3 逐块通过一次性 upload_token 上传密文。
    let put1 = send_http(
        server.addr,
        "PUT",
        &blob_path(&digest_1),
        &[(HEADER_UPLOAD_TOKEN, &staged.tickets[0].upload_token)],
        &enc_chunk_1,
    )
    .await;
    assert_eq!(put1.status, 204);

    let put2 = send_http(
        server.addr,
        "PUT",
        &blob_path(&digest_2),
        &[(HEADER_UPLOAD_TOKEN, &staged.tickets[1].upload_token)],
        &enc_chunk_2,
    )
    .await;
    assert_eq!(put2.status, 204);

    // 12.4 重复登记同一批分块应返回 already_present = true 且免签发上传令牌。
    let restage_resp = post_cbor(server.addr, PATH_FILES_STAGE, Some(&alice_tok), &stage_req).await;
    assert_eq!(restage_resp.status, 200);
    let restaged: StageFileResponse = decode_test_cbor(&restage_resp.body);
    assert!(restaged.tickets[0].already_present);
    assert!(restaged.tickets[1].already_present);
    assert!(restaged.tickets[0].upload_token.is_empty());
    assert!(restaged.tickets[1].upload_token.is_empty());

    // 12.5 授权目标 Bob 可以成功下载两个密文分块，且内容字节完全一致。
    let event_hex = event_id.to_hex();
    let bob_hex = bob_m.to_hex();
    let eve_hex = eve_m.to_hex();

    let dl1 = send_http(
        server.addr,
        "GET",
        &blob_path(&digest_1),
        &[
            (HEADER_SESSION_TOKEN, &bob_tok),
            (HEADER_TARGET_MEMBERSHIP, &bob_hex),
            (HEADER_EVENT_ID, &event_hex),
        ],
        &[],
    )
    .await;
    assert_eq!(dl1.status, 200);
    assert_eq!(dl1.body, enc_chunk_1);
    assert_eq!(
        chunk_cipher
            .decrypt(&dl1.body, b"zclip/v2/file-chunk/0")
            .unwrap(),
        secret_file_plain_1
    );

    let dl2 = send_http(
        server.addr,
        "GET",
        &blob_path(&digest_2),
        &[
            (HEADER_SESSION_TOKEN, &bob_tok),
            (HEADER_TARGET_MEMBERSHIP, &bob_hex),
            (HEADER_EVENT_ID, &event_hex),
        ],
        &[],
    )
    .await;
    assert_eq!(dl2.status, 200);
    assert_eq!(dl2.body, enc_chunk_2);
    assert_eq!(
        chunk_cipher
            .decrypt(&dl2.body, b"zclip/v2/file-chunk/1")
            .unwrap(),
        secret_file_plain_2
    );

    // 12.6 未授权目标 Eve 尝试下载同一分块必须返回 403 Forbidden（access_denied）。
    let forbidden_dl = send_http(
        server.addr,
        "GET",
        &blob_path(&digest_1),
        &[
            (HEADER_SESSION_TOKEN, &eve_tok),
            (HEADER_TARGET_MEMBERSHIP, &eve_hex),
            (HEADER_EVENT_ID, &event_hex),
        ],
        &[],
    )
    .await;
    assert_eq!(forbidden_dl.status, 403);
    let forbidden_err: RelayErrorEnvelope = decode_test_cbor(&forbidden_dl.body);
    assert_eq!(forbidden_err.code, "access_denied");

    // 12.7 扫描落盘 SQLite 与密文分块文件，确认零明文、零密码泄露。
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

    // 12.8 过期后执行清理，确认 staged_file_chunks 与磁盘孤儿密文分块文件均被自动 GC 删除。
    let report = run_cleanup_once(&server.state, staged.staging_expires_at_ms + 1_000);
    assert_eq!(report.storage.removed_staged_file_chunks, 2);
    assert_eq!(report.storage.removed_orphan_blobs, 2);
    assert_eq!(server.state.storage.blob_count().unwrap(), 0);
    assert!(!blob1_file.exists(), "过期孤儿密文分块文件应已从磁盘删除");
    assert!(!blob2_file.exists(), "过期孤儿密文分块文件应已从磁盘删除");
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
    let alice_tok = authenticate_device(server.addr, &alice).await;
    let bob_tok = authenticate_device(server.addr, &bob).await;
    let mallory_tok = authenticate_device(server.addr, &mallory).await;

    let group_id = GroupId::random();
    let alice_m = MembershipId::random();
    let bob_m = MembershipId::random();
    let m_bob = make_member(&bob, bob_m, "Bob");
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

    // 13.1 篡改签名的文件暂存请求必须返回 403 invalid_signature。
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
    let bad_sig_resp = post_cbor(server.addr, PATH_FILES_STAGE, Some(&alice_tok), &bad_sig).await;
    assert_eq!(bad_sig_resp.status, 403);
    let err: RelayErrorEnvelope = decode_test_cbor(&bad_sig_resp.body);
    assert_eq!(err.code, "invalid_signature");

    // 13.2 用 Mallory 的签名伪装 Alice 提交同样返回 403 invalid_signature。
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
    let forged_resp = post_cbor(server.addr, PATH_FILES_STAGE, Some(&alice_tok), &forged_req).await;
    assert_eq!(forged_resp.status, 403);
    let err: RelayErrorEnvelope = decode_test_cbor(&forged_resp.body);
    assert_eq!(err.code, "invalid_signature");

    // 13.3 Alice 合法暂存第 1 块（300B <= 500B）并上传密文。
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
    let resp1 = post_cbor(server.addr, PATH_FILES_STAGE, Some(&alice_tok), &req1).await;
    assert_eq!(resp1.status, 200);
    let staged1: StageFileResponse = decode_test_cbor(&resp1.body);
    let put1 = send_http(
        server.addr,
        "PUT",
        &blob_path(&d1),
        &[(HEADER_UPLOAD_TOKEN, &staged1.tickets[0].upload_token)],
        &chunk1,
    )
    .await;
    assert_eq!(put1.status, 204);

    // 13.4 Mallory 试图用自己的合法签名向同一 event_id 越权追加或续期 -> 403 access_denied。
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
        Some(&mallory_tok),
        &hijack_event_req,
    )
    .await;
    assert_eq!(hijack_resp.status, 403);
    let err: RelayErrorEnvelope = decode_test_cbor(&hijack_resp.body);
    assert_eq!(err.code, "access_denied");

    // 13.5 Alice 拆分第二次请求向同一 event_id 追加 250B，累计 550B > 500B -> 413 file_too_large。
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
    let resp2 = post_cbor(server.addr, PATH_FILES_STAGE, Some(&alice_tok), &req2).await;
    assert_eq!(resp2.status, 413);
    let err: RelayErrorEnvelope = decode_test_cbor(&resp2.body);
    assert_eq!(err.code, "file_too_large");

    // 13.6 建第二个假组触发 max_groups=1 -> 507 quota_full。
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
    let fake_group_resp = post_cbor(
        server.addr,
        PATH_FILES_STAGE,
        Some(&alice_tok),
        &fake_group_req,
    )
    .await;
    assert_eq!(fake_group_resp.status, 507);

    // 13.7 Alice 登记同 event_id 的事件描述符（与文件分块共用 event_id 不重复占用事件数），再撤销 Bob。
    let stage_ev = post_cbor(
        server.addr,
        PATH_EVENTS_STAGE,
        Some(&alice_tok),
        &StageEventRequest {
            descriptor: env.descriptor.clone(),
            stage_targets: vec![bob_m],
        },
    )
    .await;
    assert_eq!(stage_ev.status, 200);
    let stage_ev_body: StageEventResponse = decode_test_cbor(&stage_ev.body);

    // 13.7a 模拟 Bob 收到清单后先提交 Saved 回执（不撤销）：文件分块必须仍保留供 Bob 稍后按需下载（200 OK）！
    let saved_receipt = SignedReceipt::sign_for_descriptor(
        &env.descriptor,
        bob_m,
        &bob,
        ReceiptPhase::Saved,
        now_ms(),
    )
    .unwrap();
    let rec_resp = post_cbor(server.addr, PATH_RECEIPTS, Some(&bob_tok), &saved_receipt).await;
    assert_eq!(rec_resp.status, 200);
    let dl_after_receipt = send_http(
        server.addr,
        "GET",
        &blob_path(&d1),
        &[
            (HEADER_SESSION_TOKEN, &bob_tok),
            (HEADER_TARGET_MEMBERSHIP, &bob_m.to_hex()),
            (HEADER_EVENT_ID, &event_id.to_hex()),
        ],
        &[],
    )
    .await;
    assert_eq!(
        dl_after_receipt.status, 200,
        "签收文件清单回执后必须保留文件分块供用户按需下载"
    );

    // 13.7b 撤销 Bob 任务后，Bob 立即失去文件分块下载权限，且孤儿分块 Blob 已同步回收；
    // 此前签发给该已取消任务的 upload_token 也必须被拒绝（410），绝不写入孤儿 Blob。
    let cancel = SignedCancel::sign(
        &env.descriptor,
        bob_m,
        CancelReason::SourceCancel,
        &alice,
        now_ms(),
    )
    .unwrap();
    let cancel_resp = post_cbor(server.addr, PATH_CANCEL, Some(&alice_tok), &cancel).await;
    assert_eq!(cancel_resp.status, 200);

    let dl_after_cancel = send_http(
        server.addr,
        "GET",
        &blob_path(&d1),
        &[
            (HEADER_SESSION_TOKEN, &bob_tok),
            (HEADER_TARGET_MEMBERSHIP, &bob_m.to_hex()),
            (HEADER_EVENT_ID, &event_id.to_hex()),
        ],
        &[],
    )
    .await;
    assert_eq!(dl_after_cancel.status, 403);
    assert_eq!(server.state.storage.blob_count().unwrap(), 0);

    let stale_put = send_http(
        server.addr,
        "PUT",
        &blob_path(&env.descriptor.ciphertext_digest),
        &[(HEADER_UPLOAD_TOKEN, &stage_ev_body.upload_token)],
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
    let alice_tok = authenticate_device(server.addr, &alice).await;
    let bob_tok = authenticate_device(server.addr, &bob).await;
    let mallory_tok = authenticate_device(server.addr, &mallory).await;

    let group_id = GroupId::random();
    let alice_m = MembershipId::random();
    let bob_m = MembershipId::random();
    let m_bob = make_member(&bob, bob_m, "Bob");

    // 14.1 Bob 合法绑定 bob_m 到自己的设备归属。
    let mut ws_bob =
        TestWsClient::connect(server.addr, PATH_WS, &[(HEADER_SESSION_TOKEN, &bob_tok)])
            .await
            .expect("Bob 连接 WS 失败");
    ws_bob
        .send_frame(&RelayWsFrame::BindRoute {
            group_id,
            membership_id: bob_m,
        })
        .await;
    assert_eq!(
        ws_bob.recv_frame().await,
        RelayWsFrame::RouteBound {
            membership_id: bob_m
        }
    );

    // 14.2 Mallory 尝试劫持绑定 bob_m 必须收到 membership_hijack_denied。
    let mut ws_mallory = TestWsClient::connect(
        server.addr,
        PATH_WS,
        &[(HEADER_SESSION_TOKEN, &mallory_tok)],
    )
    .await
    .expect("Mallory 连接 WS 失败");
    ws_mallory
        .send_frame(&RelayWsFrame::BindRoute {
            group_id,
            membership_id: bob_m,
        })
        .await;
    match ws_mallory.recv_frame().await {
        RelayWsFrame::Error(err) => assert_eq!(err.code, "membership_hijack_denied"),
        other => panic!("预期 membership_hijack_denied，实际收到: {other:?}"),
    }

    // Bob 断连后用同一设备重连续绑必须成功。
    ws_bob.close().await;
    let mut ws_bob_reconn =
        TestWsClient::connect(server.addr, PATH_WS, &[(HEADER_SESSION_TOKEN, &bob_tok)])
            .await
            .expect("Bob 重连 WS 失败");
    ws_bob_reconn
        .send_frame(&RelayWsFrame::BindRoute {
            group_id,
            membership_id: bob_m,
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

    // 14.3 Alice 为 bob_m 暂存一条离线事件并上传密文。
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
            Some(&alice_tok),
            &StageEventRequest {
                descriptor: env.descriptor.clone(),
                stage_targets: vec![bob_m],
            },
        )
        .await
        .body,
    );
    let put = send_http(
        server.addr,
        "PUT",
        &blob_path(&env.descriptor.ciphertext_digest),
        &[(HEADER_UPLOAD_TOKEN, &stage.upload_token)],
        &env.ciphertext_body,
    )
    .await;
    assert_eq!(put.status, 204);

    // 14.4 Mallory 越权枚举 bob_m 的 backfill 必须返回 403 membership_hijack_denied。
    let hijack_backfill = post_cbor(
        server.addr,
        PATH_BACKFILL_LIST,
        Some(&mallory_tok),
        &BackfillQueryRequest {
            target_membership_id: bob_m,
            after_seq: 0,
            limit: 10,
        },
    )
    .await;
    assert_eq!(hijack_backfill.status, 403);
    let err: RelayErrorEnvelope = decode_test_cbor(&hijack_backfill.body);
    assert_eq!(err.code, "membership_hijack_denied");

    // 14.5 Mallory 越权下载 bob_m 的密文必须返回 403 membership_hijack_denied。
    let hijack_blob = send_http(
        server.addr,
        "GET",
        &blob_path(&env.descriptor.ciphertext_digest),
        &[
            (HEADER_SESSION_TOKEN, &mallory_tok),
            (HEADER_TARGET_MEMBERSHIP, &bob_m.to_hex()),
            (HEADER_EVENT_ID, &env.descriptor.event_id.to_hex()),
        ],
        &[],
    )
    .await;
    assert_eq!(hijack_blob.status, 403);
    let err: RelayErrorEnvelope = decode_test_cbor(&hijack_blob.body);
    assert_eq!(err.code, "membership_hijack_denied");

    // 14.6 Mallory 伪造目标回执企图删除 Bob 的离线任务必须返回 403 membership_hijack_denied。
    let forged_receipt = SignedReceipt::sign_for_descriptor(
        &env.descriptor,
        bob_m,
        &mallory,
        ReceiptPhase::Saved,
        now_ms(),
    )
    .unwrap();
    let hijack_receipt = post_cbor(
        server.addr,
        PATH_RECEIPTS,
        Some(&mallory_tok),
        &forged_receipt,
    )
    .await;
    assert_eq!(hijack_receipt.status, 403);
    let err: RelayErrorEnvelope = decode_test_cbor(&hijack_receipt.body);
    assert_eq!(err.code, "membership_hijack_denied");

    // 14.7 Mallory 冒充接收方发起 RecipientReject 取消 Bob 任务必须返回 403 membership_hijack_denied。
    let forged_reject = SignedCancel::sign(
        &env.descriptor,
        bob_m,
        CancelReason::RecipientReject,
        &mallory,
        now_ms(),
    )
    .unwrap();
    let hijack_cancel =
        post_cbor(server.addr, PATH_CANCEL, Some(&mallory_tok), &forged_reject).await;
    assert_eq!(hijack_cancel.status, 403);
    let err: RelayErrorEnvelope = decode_test_cbor(&hijack_cancel.body);
    assert_eq!(err.code, "membership_hijack_denied");

    // 14.8 Bob 本人的离线任务完好无损，且可正常拉取并确认完成。
    let bob_backfill = post_cbor(
        server.addr,
        PATH_BACKFILL_LIST,
        Some(&bob_tok),
        &BackfillQueryRequest {
            target_membership_id: bob_m,
            after_seq: 0,
            limit: 10,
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

    // 15.1 仅发 HTTP 头声明 32 MiB Content-Length 但完全不发任何请求体字节：
    // 若服务端先缓存 body 必然死等超时；零体读取鉴权则会在毫秒级立刻回 401！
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

    // 15.2 合法令牌上传超出 expected_length 的流应立刻返回 413 payload_too_large。
    let alice = DeviceKeyMaterial::generate();
    let bob = DeviceKeyMaterial::generate();
    let alice_tok = authenticate_device(server.addr, &alice).await;
    let group_id = GroupId::random();
    let alice_m = MembershipId::random();
    let bob_m = MembershipId::random();
    let m_bob = make_member(&bob, bob_m, "Bob");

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
            Some(&alice_tok),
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
    let put_oversized = send_http(
        server.addr,
        "PUT",
        &blob_path(&env.descriptor.ciphertext_digest),
        &[(HEADER_UPLOAD_TOKEN, &stage1.upload_token)],
        &oversized_body,
    )
    .await;
    assert_eq!(put_oversized.status, 413);
    let err: RelayErrorEnvelope = decode_test_cbor(&put_oversized.body);
    assert_eq!(err.code, "payload_too_large");

    // 15.3 正常上传成功后，再次调用 events_stage 命中去重时不再签发无用 upload_token。
    let stage2: StageEventResponse = decode_test_cbor(
        &post_cbor(
            server.addr,
            PATH_EVENTS_STAGE,
            Some(&alice_tok),
            &StageEventRequest {
                descriptor: env.descriptor.clone(),
                stage_targets: vec![bob_m],
            },
        )
        .await
        .body,
    );
    let put_ok = send_http(
        server.addr,
        "PUT",
        &blob_path(&env.descriptor.ciphertext_digest),
        &[(HEADER_UPLOAD_TOKEN, &stage2.upload_token)],
        &env.ciphertext_body,
    )
    .await;
    assert_eq!(put_ok.status, 204);

    let stage3: StageEventResponse = decode_test_cbor(
        &post_cbor(
            server.addr,
            PATH_EVENTS_STAGE,
            Some(&alice_tok),
            &StageEventRequest {
                descriptor: env.descriptor.clone(),
                stage_targets: vec![bob_m],
            },
        )
        .await
        .body,
    );
    assert!(stage3.blob_already_present);
    assert!(
        stage3.upload_token.is_empty(),
        "blob_already_present=true 时不应再签发无用 upload_token"
    );
}

/// 测试 16：认证暴力破解限流 429、公网 STUN 宣告地址、WS `Error` 不互打与活跃连接下秒级优雅停机。
#[tokio::test]
async fn test_16_auth_rate_limit_public_stun_ws_error_and_graceful_shutdown() {
    let mut cfg = ServerConfig::for_test(TEST_INSTANCE_PASSWORD);
    cfg.public_stun_addr = Some("relay.example.com:8787".to_string());
    let server = TestServer::spawn(cfg).await;

    // 16.1 /healthz 返回配置的公网 STUN 地址。
    let health_resp = send_http(server.addr, "GET", PATH_HEALTHZ, &[], &[]).await;
    assert_eq!(health_resp.status, 200);
    let health: HealthResponse = serde_json::from_slice(&health_resp.body).unwrap();
    assert!(health.udp_stun_enabled);
    assert_eq!(
        health.udp_stun_addr.as_deref(),
        Some("relay.example.com:8787")
    );

    // 16.2 同一来源连续 20 次密码错误后，第 21 次立即返回 429 rate_limited；其他来源不受影响。
    let attacker = DeviceKeyMaterial::generate();
    let bad_req = AuthBeginRequest {
        protocol: PROTOCOL_VERSION.to_string(),
        identity: attacker.public_identity(),
        client_nonce: random_bytes::<16>(),
        instance_password: "wrong-password".to_string(),
    };
    let encoded_bad = encode_test_cbor(&bad_req);
    for _ in 0..20 {
        let r = send_http(
            server.addr,
            "POST",
            PATH_AUTH_BEGIN,
            &[
                ("content-type", CONTENT_TYPE_CBOR),
                ("x-real-ip", "203.0.113.88"),
            ],
            &encoded_bad,
        )
        .await;
        assert_eq!(r.status, 401);
    }
    let blocked = send_http(
        server.addr,
        "POST",
        PATH_AUTH_BEGIN,
        &[
            ("content-type", CONTENT_TYPE_CBOR),
            ("x-real-ip", "203.0.113.88"),
        ],
        &encoded_bad,
    )
    .await;
    assert_eq!(blocked.status, 429);
    let err: RelayErrorEnvelope = decode_test_cbor(&blocked.body);
    assert_eq!(err.code, "rate_limited");

    // 其他来源仍可正常完成认证。
    let alice = DeviceKeyMaterial::generate();
    let alice_tok = authenticate_device(server.addr, &alice).await;

    // 16.3 客户端向 WS 发送 RelayWsFrame::Error 时服务端仅静默记录，绝不回发 unexpected_frame 互打。
    let mut ws_alice =
        TestWsClient::connect(server.addr, PATH_WS, &[(HEADER_SESSION_TOKEN, &alice_tok)])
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
    // 紧接发出的 Ping 应直接收到 Pong，中间绝无 Error 帧互打。
    assert_eq!(
        ws_alice.recv_frame().await,
        RelayWsFrame::Pong { ts_ms: 999 }
    );

    // 16.4 保持活跃 WS 连接未关闭的状态下触发服务端优雅停机，服务端应立刻下发 Close 并秒级退出不卡死。
    let shutdown_task = tokio::spawn(async move {
        server.shutdown_and_wait().await;
    });
    ws_alice.wait_for_server_close().await;
    shutdown_task.await.expect("服务端优雅停机任务失败");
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
