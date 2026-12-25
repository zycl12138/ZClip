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
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::timeout;
use zclip_crypto::canonical::to_canonical_cbor;
use zclip_crypto::identity::DeviceKeyMaterial;
use zclip_crypto::random_bytes;
use zclip_crypto::signing::sign_canonical;
use zclip_protocol::delivery::{
    open_clipboard_envelope, seal_clipboard_envelope, CancelReason, ClipboardPayload,
    EncryptedEnvelope, ReceiptPhase, SignedCancel, SignedReceipt,
};
use zclip_protocol::membership::MemberInfo;
use zclip_protocol::relay::{
    blob_path, AuthBeginRequest, AuthBeginResponse, AuthChallengeTranscript, AuthFinishRequest,
    AuthFinishResponse, BackfillQueryRequest, BackfillQueryResponse, CancelAckResponse,
    PairingCreateRequest, PairingCreateResponse, PairingExchangeRequest, PairingExchangeResponse,
    ReceiptAckResponse, RelayErrorEnvelope, RelayWsFrame, StageEventRequest, StageEventResponse,
    CONTENT_TYPE_CBOR, HEADER_EVENT_ID, HEADER_SESSION_TOKEN, HEADER_TARGET_MEMBERSHIP,
    HEADER_UPLOAD_TOKEN, PATH_AUTH_BEGIN, PATH_AUTH_FINISH, PATH_BACKFILL_LIST, PATH_CANCEL,
    PATH_EVENTS_STAGE, PATH_HEALTHZ, PATH_PAIRING_CREATE, PATH_PAIRING_EXCHANGE, PATH_RECEIPTS,
    PATH_WS,
};
use zclip_protocol::types::{
    DeviceId, Digest32, EventId, GroupId, MembershipId, Signature64, PROTOCOL_VERSION,
};
use zclip_server::{build_router, run_cleanup_once, HealthResponse, ServerConfig, ServerState};

/// 测试用服务端密码。
const TEST_INSTANCE_PASSWORD: &str = "zclip-integration-secret-pass";

/// 测试服务端实例句柄，释放时自动触发优雅停机。
struct TestServer {
    addr: SocketAddr,
    state: Arc<ServerState>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl TestServer {
    /// 启动绑定在 `127.0.0.1:0` 的测试服务端。
    async fn spawn(config: ServerConfig) -> Self {
        let state = Arc::new(ServerState::new(config).expect("初始化服务端状态失败"));
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("绑定随机端口失败");
        let addr = listener.local_addr().expect("读取监听地址失败");
        let router = build_router(Arc::clone(&state));
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

        tokio::spawn(async move {
            let _ = axum::serve(listener, router)
                .with_graceful_shutdown(async {
                    let _ = shutdown_rx.await;
                })
                .await;
        });

        Self {
            addr,
            state,
            shutdown_tx: Some(shutdown_tx),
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
        stream.write_all(body).await.unwrap();
    }

    let mut raw = Vec::new();
    timeout(Duration::from_secs(5), stream.read_to_end(&mut raw))
        .await
        .expect("读取 HTTP 响应超时")
        .expect("读取 HTTP 响应失败");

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

/// 测试 1：`/healthz` 健康检查返回轻量 JSON 与协议版本。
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

    // 未鉴权 WS 握手被拒（401）。
    assert_eq!(
        TestWsClient::connect(server.addr, PATH_WS, &[]).await.err(),
        Some(401)
    );

    // Alice 使用请求头鉴权，Bob 使用 `?session=` 参数鉴权。
    let mut ws_alice =
        TestWsClient::connect(server.addr, PATH_WS, &[(HEADER_SESSION_TOKEN, &alice_tok)])
            .await
            .expect("Alice 连接 WS 失败");
    let mut ws_bob =
        TestWsClient::connect(server.addr, &format!("{PATH_WS}?session={bob_tok}"), &[])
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
