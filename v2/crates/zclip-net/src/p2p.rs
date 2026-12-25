//! 纯 Rust QUIC over UDP 单端口复用打洞、双向通道绑定 Ed25519 鉴权与流式文件分块传输模块。
//!
//! 架构要点与安全红线：
//! - **单端口复用（[`MuxUdpSocket`]）**：同一绑定 UDP 套接字同时处理 RFC 5389 STUN、
//!   `ZCP1` 打洞探针与 `quinn` QUIC 数据报，杜绝因切换端口导致 NAT 洞口失效；
//! - **端到端签名信令**：`Offer` / `Answer` / `PunchReady` 均经 [`P2pSignalPayload::verify`] 严校验，
//!   防止中转服务器篡改或注入伪造候选地址；
//! - **TLS 1.3 + 通道绑定双向 Ed25519 鉴权**：QUIC 连接建立后立刻在首个双向流上完成与 `lan.rs` 一致的
//!   双向 Ed25519 身份互认，绑定双方 `DeviceId`、`MembershipId`、随机挑战数与服务端 TLS 叶子证书 SHA-256，
//!   任何未授权或验签失败立即关闭连接并返回 `SecurityBlocked`；
//! - **连接复用与零泄漏**：已鉴权的 QUIC 连接自动双向缓存复用，停机或移除成员时立即关闭连接并回收任务。

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::future::Future;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock};
use std::task::{ready, Context, Poll};
use std::time::Duration;

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{
    AsyncUdpSocket, ClientConfig as QuinnClientConfig, Connection, Endpoint, EndpointConfig,
    ServerConfig as QuinnServerConfig, TokioRuntime, TransportConfig, UdpPoller, VarInt,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ClientConfig as RustlsClientConfig, ServerConfig as RustlsServerConfig};
use serde::{Deserialize, Serialize};
use tokio::io::Interest;
use tokio::runtime::Handle;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};
use zclip_core::{
    CancelHandler, DeliveryRoute, EnvelopeHandler, MembershipHandler, PeerDispatchError,
    SendOutcome, Transport,
};
use zclip_crypto::identity::DeviceKeyMaterial;
use zclip_crypto::signing::{sign_canonical, verify_canonical};
use zclip_crypto::{random_bytes, sha256};
use zclip_protocol::delivery::{EncryptedEnvelope, SignedCancel};
use zclip_protocol::membership::{MemberInfo, MembershipRecord};
use zclip_protocol::relay::{
    NatKind, P2pCandidate, P2pCandidateKind, P2pSignalKind, P2pSignalPayload,
};
use zclip_protocol::types::{
    DeviceId, Digest32, EventId, GroupId, MembershipId, Signature64, PROTOCOL_VERSION,
};
use zclip_protocol::wire::WireMessage;

use crate::error::{NetError, NetResult};
use crate::lan::{
    block_on_runtime, ct_eq_bytes, current_unix_ms, detect_local_lan_ipv4_addrs, read_cbor_frame,
    write_cbor_frame, EphemeralSelfSignedVerifier, FileChunkRequestHandler, LanHandlers,
};
use crate::stun::{
    classify_nat, decode_stun_binding_response, decode_zcp1_reflect_response,
    encode_stun_binding_request, encode_zcp1_reflect_request, is_stun_packet, is_zcp1_packet,
    NatProbeResult, DEFAULT_STUN_PROBE_TIMEOUT, ZCP1_MAGIC, ZCP1_TYPE_PING, ZCP1_TYPE_PONG,
    ZCP1_TYPE_REFLECT_RESP,
};

/// `ZCP1` 打洞探针固定字节长度：`b"ZCP1"(4) + type(1) + session_id(16) + punch_nonce(16) = 37`。
pub const ZCP1_PUNCH_PACKET_LEN: usize = 37;

/// P2P QUIC ALPN 协议标识。
const P2P_QUIC_ALPN: &[u8] = b"zclip-p2p/2";

/// P2P QUIC 单次连接 / 鉴权 / 读写默认超时。
pub const DEFAULT_P2P_IO_TIMEOUT: Duration = Duration::from_secs(10);

/// 默认双向同时打洞等待超时。
pub const DEFAULT_P2P_PUNCH_TIMEOUT: Duration = Duration::from_secs(5);

/// 打洞会话状态在内存中的最长保留时长（毫秒），超时自动清理防泄漏。
const PUNCH_SESSION_TTL_MS: u64 = 30_000;

/// 单次打洞触发的 Ping 突发轮次与间隔。
const PUNCH_BURST_ROUNDS: usize = 12;
const PUNCH_BURST_INTERVAL: Duration = Duration::from_millis(80);

/// 编码 `ZCP1` 打洞 Ping（`0x01`）或 Pong（`0x02`）探针报文（固定 37 字节）。
pub fn encode_zcp1_punch(
    pkt_type: u8,
    session_id: &[u8; 16],
    punch_nonce: &[u8; 16],
) -> [u8; ZCP1_PUNCH_PACKET_LEN] {
    let mut pkt = [0u8; ZCP1_PUNCH_PACKET_LEN];
    pkt[0..4].copy_from_slice(ZCP1_MAGIC);
    pkt[4] = pkt_type;
    pkt[5..21].copy_from_slice(session_id);
    pkt[21..37].copy_from_slice(punch_nonce);
    pkt
}

/// 解码 `ZCP1` 打洞 Ping/Pong 报文，返回 `(pkt_type, session_id, punch_nonce)`。
pub fn decode_zcp1_punch(buf: &[u8]) -> Option<(u8, [u8; 16], [u8; 16])> {
    if buf.len() != ZCP1_PUNCH_PACKET_LEN || &buf[0..4] != ZCP1_MAGIC {
        return None;
    }
    let pkt_type = buf[4];
    if pkt_type != ZCP1_TYPE_PING && pkt_type != ZCP1_TYPE_PONG {
        return None;
    }
    let mut session_id = [0u8; 16];
    let mut punch_nonce = [0u8; 16];
    session_id.copy_from_slice(&buf[5..21]);
    punch_nonce.copy_from_slice(&buf[21..37]);
    Some((pkt_type, session_id, punch_nonce))
}

/// 旁路非 QUIC UDP 原始报文元组：`(来源地址, 原始报文负载)`。
pub type RawUdpPacket = (SocketAddr, Vec<u8>);

/// 单次写就绪异步 Future 类型别名。
type WritableFuture = Pin<Box<dyn Future<Output = io::Result<()>> + Send>>;

/// 单端口复用 UDP 套接字（实现 [`quinn::AsyncUdpSocket`]）。
///
/// 在 `poll_recv` 阶段自动分流 RFC 5389 STUN 包（首字节 `0x00`/`0x01` 且偏移 `4..8` 为 `0x2112A442`）
/// 与 `ZCP1` 协议包至旁路有界通道，其余 QUIC 数据报原样交由 `quinn::Endpoint` 驱动，
/// 彻底实现 STUN 探测、UDP 打洞与 QUIC 建链共享同一绑定端口。
pub struct MuxUdpSocket {
    io: Arc<tokio::net::UdpSocket>,
    state: quinn_udp::UdpSocketState,
    non_quic_tx: mpsc::Sender<RawUdpPacket>,
}

impl fmt::Debug for MuxUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MuxUdpSocket")
            .field("local_addr", &self.io.local_addr().ok())
            .finish()
    }
}

impl MuxUdpSocket {
    /// 绑定指定本地 UDP 地址并构造单端口复用套接字及旁路非 QUIC 报文接收器。
    pub fn bind(bind_addr: SocketAddr) -> io::Result<(Arc<Self>, mpsc::Receiver<RawUdpPacket>)> {
        let std_sock = std::net::UdpSocket::bind(bind_addr)?;
        std_sock.set_nonblocking(true)?;
        let state = quinn_udp::UdpSocketState::new((&std_sock).into())?;
        let io = Arc::new(tokio::net::UdpSocket::from_std(std_sock)?);
        let (non_quic_tx, non_quic_rx) = mpsc::channel(256);
        Ok((
            Arc::new(Self {
                io,
                state,
                non_quic_tx,
            }),
            non_quic_rx,
        ))
    }

    /// 返回当前实际绑定的本地 UDP 地址。
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }

    /// 直接通过同一底层 UDP 套接字发送原始 STUN 或 `ZCP1` 打洞报文。
    pub async fn send_raw(&self, payload: &[u8], target: SocketAddr) -> io::Result<usize> {
        self.io.send_to(payload, target).await
    }
}

/// 配合 [`MuxUdpSocket`] 使用的写就绪轮询器（实现 [`quinn::UdpPoller`]，零 `unsafe`）。
struct MuxUdpPoller {
    socket: Arc<MuxUdpSocket>,
    fut: StdMutex<Option<WritableFuture>>,
}

impl fmt::Debug for MuxUdpPoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MuxUdpPoller").finish_non_exhaustive()
    }
}

impl UdpPoller for MuxUdpPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        let mut guard = self.fut.lock().expect("MuxUdpPoller 锁异常");
        if guard.is_none() {
            let sock = Arc::clone(&self.socket);
            *guard = Some(Box::pin(async move { sock.io.writable().await }));
        }
        let res = guard
            .as_mut()
            .expect("已初始化 writable future")
            .as_mut()
            .poll(cx);
        if res.is_ready() {
            *guard = None;
        }
        res
    }
}

impl AsyncUdpSocket for MuxUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(MuxUdpPoller {
            socket: self,
            fut: StdMutex::new(None),
        })
    }

    fn try_send(&self, transmit: &quinn_udp::Transmit) -> io::Result<()> {
        self.io.try_io(Interest::WRITABLE, || {
            self.state.send((&self.io).into(), transmit)
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [quinn_udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            ready!(self.io.poll_recv_ready(cx))?;
            let res = self.io.try_io(Interest::READABLE, || {
                self.state.recv((&self.io).into(), bufs, meta)
            });
            match res {
                Ok(n) => {
                    let mut kept = 0usize;
                    for i in 0..n {
                        let m = meta[i];
                        let len = m.len.min(bufs[i].len());
                        let is_single_dgram = m.stride == 0 || m.stride >= len;
                        let is_sidechannel = is_single_dgram
                            && (is_stun_packet(&bufs[i][..len]) || is_zcp1_packet(&bufs[i][..len]));

                        if is_sidechannel {
                            let pkt = bufs[i][..len].to_vec();
                            let _ = self.non_quic_tx.try_send((m.addr, pkt));
                            continue;
                        }

                        if kept != i {
                            let tmp = bufs[i][..len].to_vec();
                            bufs[kept][..len].copy_from_slice(&tmp);
                            meta[kept] = m;
                        }
                        kept += 1;
                    }

                    if kept > 0 {
                        return Poll::Ready(Ok(kept));
                    }
                    // 本批全为 STUN/ZCP1 旁路报文，继续循环等待后续 QUIC 数据报。
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.state.max_gso_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.state.gro_segments()
    }

    fn may_fragment(&self) -> bool {
        self.state.may_fragment()
    }
}

/// 通过中转 WS 转发签名 P2P 打洞信令的回调类型：`(target_mid, from_mid, signal) -> bool`。
pub type P2pSignalSender =
    Arc<dyn Fn(MembershipId, MembershipId, P2pSignalPayload) -> bool + Send + Sync>;

/// P2P 节点入站业务消息回调集合。
#[derive(Clone)]
pub struct P2pHandlers {
    /// 处理入站加密信封并返回目标签名回执。
    pub on_envelope: EnvelopeHandler,
    /// 处理成员变更记录同步（可选）。
    pub on_membership: Option<MembershipHandler>,
    /// 处理精确取消指令（可选）。
    pub on_cancel: Option<CancelHandler>,
    /// 处理入站流式文件分块拉取请求（可选）。
    pub on_file_chunk_request: Option<FileChunkRequestHandler>,
}

impl Default for P2pHandlers {
    fn default() -> Self {
        Self {
            on_envelope: Arc::new(|_, _| {
                Err(PeerDispatchError::Retryable(
                    "unhandled_envelope".to_string(),
                ))
            }),
            on_membership: None,
            on_cancel: None,
            on_file_chunk_request: None,
        }
    }
}

impl From<LanHandlers> for P2pHandlers {
    fn from(h: LanHandlers) -> Self {
        Self {
            on_envelope: h.on_envelope,
            on_membership: h.on_membership,
            on_cancel: h.on_cancel,
            on_file_chunk_request: h.on_file_chunk_request,
        }
    }
}

/// P2P 节点运行诊断快照（便于 UI 展示 NAT 状态、外网映射与打洞连通统计）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P2pDiagnostics {
    /// 本机单端口复用 UDP 监听地址。
    pub local_udp_addr: SocketAddr,
    /// STUN / 反射探测到的外网映射地址。
    pub external_addr: Option<SocketAddr>,
    /// 推断的 NAT 类型。
    pub nat_kind: NatKind,
    /// 当前已建立直连通道的成员入组标识列表。
    pub connected_peers: Vec<MembershipId>,
    /// 累计打洞尝试次数。
    pub punch_attempts: u64,
    /// 累计打洞成功次数。
    pub punch_successes: u64,
}

/// P2P QUIC 认证问候载荷。
#[derive(Debug, Clone, Serialize, Deserialize)]
struct P2pAuthHello {
    protocol: String,
    device_id: DeviceId,
    membership_id: MembershipId,
    #[serde(with = "serde_bytes")]
    nonce: [u8; 32],
}

/// 双向 Ed25519 Challenge-Response 待签名抄本（绑定双方身份、挑战随机数与 QUIC 服务端证书 SHA-256）。
#[derive(Debug, Serialize)]
struct P2pAuthTranscript {
    protocol: String,
    server_cert_digest: Digest32,
    client_device_id: DeviceId,
    client_membership_id: MembershipId,
    #[serde(with = "serde_bytes")]
    client_nonce: [u8; 32],
    server_device_id: DeviceId,
    server_membership_id: MembershipId,
    #[serde(with = "serde_bytes")]
    server_nonce: [u8; 32],
}

/// P2P 认证签名证明。
#[derive(Debug, Clone, Serialize, Deserialize)]
struct P2pAuthProof {
    signature: Signature64,
}

/// P2P QUIC 双向流内部帧封装。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "frame", rename_all = "snake_case")]
enum P2pWirePacket {
    /// 客户端认证问候。
    AuthHello(P2pAuthHello),
    /// 服务端认证问候与 Ed25519 证明。
    AuthServerProof {
        hello: P2pAuthHello,
        proof: P2pAuthProof,
    },
    /// 客户端 Ed25519 证明。
    AuthClientProof(P2pAuthProof),
    /// 双向认证通过。
    AuthOk,
    /// 双向认证拒绝。
    AuthReject { code: String },
    /// 认证通过后的统一业务消息帧（复用 `WireMessage`）。
    Message(WireMessage),
    /// 控制类消息确认。
    ControlAck { ok: bool },
}

/// 活跃中的单次打洞会话状态。
struct PunchSession {
    peer_mid: MembershipId,
    punch_nonce: [u8; 16],
    remote_candidates: Vec<SocketAddr>,
    punched_tx: watch::Sender<Option<SocketAddr>>,
    expires_at_ms: u64,
}

/// 节点内部共享上下文。
struct P2pNodeInner {
    keys: Arc<DeviceKeyMaterial>,
    self_membership_id: RwLock<MembershipId>,
    authorized_peers: RwLock<BTreeMap<MembershipId, MemberInfo>>,
    punched_addrs: RwLock<BTreeMap<MembershipId, SocketAddr>>,
    connections: RwLock<BTreeMap<MembershipId, Connection>>,
    signal_sender: RwLock<Option<P2pSignalSender>>,
    punch_sessions: RwLock<HashMap<[u8; 16], PunchSession>>,
    stun_waiters: RwLock<Vec<mpsc::Sender<RawUdpPacket>>>,
    nat_state: RwLock<(Option<SocketAddr>, NatKind)>,
    mux_socket: Arc<MuxUdpSocket>,
    endpoint: Endpoint,
    server_cert_digest: Digest32,
    handlers: Arc<P2pHandlers>,
    io_timeout: Duration,
    punch_attempts: AtomicU64,
    punch_successes: AtomicU64,
}

/// 纯 Rust QUIC P2P 双向打洞与通道绑定鉴权节点。
pub struct P2pNode {
    inner: Arc<P2pNodeInner>,
    local_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    accept_task: RwLock<Option<JoinHandle<()>>>,
    mux_task: RwLock<Option<JoinHandle<()>>>,
}

impl P2pNode {
    /// 绑定单个 UDP 套接字，启动单端口复用 [`MuxUdpSocket`] 与 `quinn::Endpoint`。
    pub async fn bind(
        bind_addr: SocketAddr,
        keys: Arc<DeviceKeyMaterial>,
        self_membership_id: MembershipId,
        handlers: P2pHandlers,
    ) -> NetResult<Self> {
        let (server_cfg, client_cfg, server_cert_digest) = build_quic_tls_configs()?;
        let (mux_socket, mut non_quic_rx) = MuxUdpSocket::bind(bind_addr)?;
        let local_addr = mux_socket.local_addr()?;

        let abstract_sock: Arc<dyn AsyncUdpSocket> =
            Arc::clone(&mux_socket) as Arc<dyn AsyncUdpSocket>;
        let mut endpoint = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            Some(server_cfg),
            abstract_sock,
            Arc::new(TokioRuntime),
        )?;
        endpoint.set_default_client_config(client_cfg);

        let inner = Arc::new(P2pNodeInner {
            keys,
            self_membership_id: RwLock::new(self_membership_id),
            authorized_peers: RwLock::new(BTreeMap::new()),
            punched_addrs: RwLock::new(BTreeMap::new()),
            connections: RwLock::new(BTreeMap::new()),
            signal_sender: RwLock::new(None),
            punch_sessions: RwLock::new(HashMap::new()),
            stun_waiters: RwLock::new(Vec::new()),
            nat_state: RwLock::new((None, NatKind::Unknown)),
            mux_socket,
            endpoint,
            server_cert_digest,
            handlers: Arc::new(handlers),
            io_timeout: DEFAULT_P2P_IO_TIMEOUT,
            punch_attempts: AtomicU64::new(0),
            punch_successes: AtomicU64::new(0),
        });

        let (shutdown_tx, mut accept_shutdown_rx) = watch::channel(false);
        let mut mux_shutdown_rx = shutdown_tx.subscribe();

        // 后台任务 1：接收并鉴权入站 QUIC 连接。
        let accept_inner = Arc::clone(&inner);
        let accept_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    changed = accept_shutdown_rx.changed() => {
                        if changed.is_err() || *accept_shutdown_rx.borrow() {
                            break;
                        }
                    }
                    incoming = accept_inner.endpoint.accept() => {
                        let Some(incoming) = incoming else {
                            break;
                        };
                        let conn_inner = Arc::clone(&accept_inner);
                        tokio::spawn(async move {
                            match incoming.await {
                                Ok(conn) => {
                                    if let Err(err) = handle_inbound_quic_connection(conn_inner, conn).await {
                                        if err.is_security_blocked() {
                                            warn!(error = %err, "P2P 入站 QUIC 连接被安全阻断");
                                        } else {
                                            debug!(error = %err, "P2P 入站 QUIC 连接处理结束");
                                        }
                                    }
                                }
                                Err(err) => {
                                    debug!(error = %err, "P2P QUIC 握手未完成");
                                }
                            }
                        });
                    }
                }
            }
        });

        // 后台任务 2：处理从单端口复用 UDP 分流出来的 STUN / ZCP1 报文。
        let mux_inner = Arc::clone(&inner);
        let mux_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    changed = mux_shutdown_rx.changed() => {
                        if changed.is_err() || *mux_shutdown_rx.borrow() {
                            break;
                        }
                    }
                    maybe_pkt = non_quic_rx.recv() => {
                        let Some((src_addr, data)) = maybe_pkt else {
                            break;
                        };
                        dispatch_non_quic_datagram(&mux_inner, src_addr, data).await;
                    }
                }
            }
        });

        info!(addr = %local_addr, "QUIC P2P 单端口复用节点已启动");
        Ok(Self {
            inner,
            local_addr,
            shutdown_tx,
            accept_task: RwLock::new(Some(accept_task)),
            mux_task: RwLock::new(Some(mux_task)),
        })
    }

    /// 返回本机单端口复用 UDP 套接字实际绑定地址。
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// 更新本机当前有效 `membership_id`。
    pub fn set_self_membership_id(&self, membership_id: MembershipId) {
        if let Ok(mut guard) = self.inner.self_membership_id.write() {
            *guard = membership_id;
        }
    }

    /// 批量替换当前已授权同步组成员名单，并立刻关闭已移除成员的缓存 QUIC 连接。
    pub fn set_authorized_peers(&self, peers: Vec<MemberInfo>) {
        let new_map: BTreeMap<MembershipId, MemberInfo> =
            peers.into_iter().map(|m| (m.membership_id, m)).collect();

        let removed_conns: Vec<Connection> = {
            let mut auth_guard = self
                .inner
                .authorized_peers
                .write()
                .expect("授权名单写锁异常");
            let mut addr_guard = self.inner.punched_addrs.write().expect("地址表写锁异常");
            let mut conn_guard = self.inner.connections.write().expect("连接表写锁异常");

            let removed_ids: Vec<MembershipId> = auth_guard
                .keys()
                .filter(|mid| !new_map.contains_key(mid))
                .copied()
                .collect();

            let mut conns = Vec::new();
            for mid in removed_ids {
                addr_guard.remove(&mid);
                if let Some(c) = conn_guard.remove(&mid) {
                    conns.push(c);
                }
            }
            *auth_guard = new_map;
            conns
        };

        for conn in removed_conns {
            conn.close(VarInt::from_u32(403), b"peer_revoked");
        }
    }

    /// 登记或更新单个已授权组成员信息及可选已知 UDP 端点地址。
    pub fn upsert_authorized_peer(&self, member: MemberInfo, addr: Option<SocketAddr>) {
        let mid = member.membership_id;
        if let Ok(mut guard) = self.inner.authorized_peers.write() {
            guard.insert(mid, member);
        }
        if let Some(udp_addr) = addr {
            if let Ok(mut guard) = self.inner.punched_addrs.write() {
                guard.insert(mid, udp_addr);
            }
        }
    }

    /// 更新指定已授权成员的直连 UDP 地址。
    pub fn update_peer_addr(&self, membership_id: MembershipId, addr: SocketAddr) {
        let is_authorized = self
            .inner
            .authorized_peers
            .read()
            .map(|g| g.contains_key(&membership_id))
            .unwrap_or(false);
        if is_authorized {
            if let Ok(mut guard) = self.inner.punched_addrs.write() {
                guard.insert(membership_id, addr);
            }
        }
    }

    /// 移除已授权成员并立刻关闭其已缓存 QUIC 连接。
    pub fn remove_authorized_peer(&self, membership_id: &MembershipId) {
        if let Ok(mut guard) = self.inner.authorized_peers.write() {
            guard.remove(membership_id);
        }
        if let Ok(mut guard) = self.inner.punched_addrs.write() {
            guard.remove(membership_id);
        }
        if let Ok(mut guard) = self.inner.connections.write() {
            if let Some(conn) = guard.remove(membership_id) {
                conn.close(VarInt::from_u32(403), b"peer_removed");
            }
        }
    }

    /// 设置用于经远程中转 WS 转发签名 [`P2pSignalPayload`] 的回调发送器。
    pub fn set_signal_sender(&self, sender: Option<P2pSignalSender>) {
        if let Ok(mut guard) = self.inner.signal_sender.write() {
            *guard = sender;
        }
    }

    /// 在当前单端口复用 UDP 套接字上执行 STUN / `ZCP1` 反射探测并更新本地 NAT 分类状态。
    pub async fn probe_nat(
        &self,
        stun_addrs: &[SocketAddr],
        per_probe_timeout: Duration,
    ) -> NatProbeResult {
        let timeout = if per_probe_timeout.is_zero() {
            DEFAULT_STUN_PROBE_TIMEOUT
        } else {
            per_probe_timeout
        };
        let (tx, mut rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(64);
        {
            if let Ok(mut waiters) = self.inner.stun_waiters.write() {
                waiters.push(tx);
            }
        }

        let mut mapped_addrs = Vec::new();
        for &server_addr in stun_addrs {
            if let Some(mapped) =
                probe_endpoint_via_mux(&self.inner.mux_socket, &mut rx, server_addr, timeout).await
            {
                mapped_addrs.push(mapped);
            }
        }

        // 清理已完成探测的临时等待通道，避免堆积。
        drop(rx);
        if let Ok(mut waiters) = self.inner.stun_waiters.write() {
            waiters.retain(|w| !w.is_closed());
        }

        let nat_kind = classify_nat(Some(self.local_addr), &mapped_addrs);
        let external_addr = mapped_addrs.first().copied();
        if let Ok(mut state) = self.inner.nat_state.write() {
            *state = (external_addr, nat_kind);
        }

        NatProbeResult {
            external_addr,
            nat_kind,
            probes_succeeded: mapped_addrs.len(),
        }
    }

    /// 向指定已授权目标发起双向同时 UDP 打洞，打通后在同一端口建立 QUIC + 双向 Ed25519 鉴权连接。
    pub async fn initiate_hole_punch(
        &self,
        target_mid: MembershipId,
        timeout: Duration,
    ) -> NetResult<SocketAddr> {
        // 先校验目标是否属于已授权成员。
        let is_authorized = self
            .inner
            .authorized_peers
            .read()
            .map(|g| g.contains_key(&target_mid))
            .unwrap_or(false);
        if !is_authorized {
            return Err(NetError::SecurityBlocked(
                "target_not_in_authorized_group".to_string(),
            ));
        }

        let sender = self
            .inner
            .signal_sender
            .read()
            .ok()
            .and_then(|g| g.clone())
            .ok_or_else(|| NetError::NetworkRetryable("p2p_signal_sender_not_set".to_string()))?;

        self.inner.punch_attempts.fetch_add(1, Ordering::AcqRel);
        let session_id = random_bytes::<16>();
        let punch_nonce = random_bytes::<16>();
        let now_ms = current_unix_ms();

        let (punched_tx, mut punched_rx) = watch::channel(None);
        {
            let mut sessions = self.inner.punch_sessions.write().map_err(|_| {
                NetError::NetworkRetryable("punch_session_lock_poisoned".to_string())
            })?;
            sessions.retain(|_, s| s.expires_at_ms > now_ms);
            sessions.insert(
                session_id,
                PunchSession {
                    peer_mid: target_mid,
                    punch_nonce,
                    remote_candidates: Vec::new(),
                    punched_tx,
                    expires_at_ms: now_ms.saturating_add(PUNCH_SESSION_TTL_MS),
                },
            );
        }

        let self_mid = *self
            .inner
            .self_membership_id
            .read()
            .map_err(|_| NetError::NetworkRetryable("self_mid_lock_poisoned".to_string()))?;
        let (nat_kind, candidates) = self.gather_local_candidates();
        let offer = P2pSignalPayload::sign(
            session_id,
            P2pSignalKind::Offer,
            &self.inner.keys,
            self_mid,
            target_mid,
            nat_kind,
            candidates,
            punch_nonce,
            now_ms,
        )?;

        if !sender(target_mid, self_mid, offer) {
            if let Ok(mut sessions) = self.inner.punch_sessions.write() {
                sessions.remove(&session_id);
            }
            return Err(NetError::NetworkRetryable(
                "p2p_signal_send_failed".to_string(),
            ));
        }

        let wait_timeout = if timeout.is_zero() {
            DEFAULT_P2P_PUNCH_TIMEOUT
        } else {
            timeout
        };
        let punched_addr = tokio::time::timeout(wait_timeout, async {
            loop {
                if let Some(addr) = *punched_rx.borrow() {
                    return Ok(addr);
                }
                if punched_rx.changed().await.is_err() {
                    return Err(NetError::NetworkRetryable(
                        "p2p_punch_channel_closed".to_string(),
                    ));
                }
            }
        })
        .await
        .map_err(|_| NetError::NetworkRetryable("p2p_hole_punch_timeout".to_string()))??;

        if let Ok(mut sessions) = self.inner.punch_sessions.write() {
            sessions.remove(&session_id);
        }

        // 打通 UDP 洞口后立即在同一单端口复用套接字上建立 QUIC + 双向 Ed25519 鉴权连接。
        let _conn = self
            .connect_and_authenticate_addr(target_mid, punched_addr)
            .await?;
        self.inner.punch_successes.fetch_add(1, Ordering::AcqRel);
        info!(target = %target_mid, remote = %punched_addr, "P2P UDP 打洞与 QUIC 双向鉴权成功");
        Ok(punched_addr)
    }

    /// 处理经中转 WS 收到的对端签名 [`P2pSignalPayload`]（严格验签，防中转篡改候选地址）。
    pub async fn handle_incoming_signal(
        &self,
        from_mid: MembershipId,
        signal: P2pSignalPayload,
    ) -> NetResult<()> {
        let now_ms = current_unix_ms();
        let peer_member = {
            let guard = self
                .inner
                .authorized_peers
                .read()
                .map_err(|_| NetError::NetworkRetryable("peer_lock_poisoned".to_string()))?;
            guard.get(&from_mid).cloned()
        }
        .ok_or_else(|| NetError::SecurityBlocked("unauthorized_p2p_signal_sender".to_string()))?;

        let self_mid = *self
            .inner
            .self_membership_id
            .read()
            .map_err(|_| NetError::NetworkRetryable("self_mid_lock_poisoned".to_string()))?;

        if signal.sender_membership_id != from_mid || signal.target_membership_id != self_mid {
            return Err(NetError::SecurityBlocked(
                "p2p_signal_membership_binding_mismatch".to_string(),
            ));
        }

        // 安全红线：强制用本地授权成员公钥验签，防止中转服务器伪造或篡改候选地址。
        signal
            .verify(&peer_member.identity.signing_public_key, now_ms)
            .map_err(|e| NetError::SecurityBlocked(format!("p2p_signal_verify_failed:{e}")))?;

        let remote_candidates = parse_sorted_candidates(&signal.candidates);
        match signal.kind {
            P2pSignalKind::Offer => {
                self.inner.punch_attempts.fetch_add(1, Ordering::AcqRel);
                let (punched_tx, punched_rx) = watch::channel(None);
                {
                    let mut sessions = self.inner.punch_sessions.write().map_err(|_| {
                        NetError::NetworkRetryable("punch_session_lock_poisoned".to_string())
                    })?;
                    sessions.retain(|_, s| s.expires_at_ms > now_ms);
                    sessions.insert(
                        signal.session_id,
                        PunchSession {
                            peer_mid: from_mid,
                            punch_nonce: signal.punch_nonce,
                            remote_candidates: remote_candidates.clone(),
                            punched_tx,
                            expires_at_ms: now_ms.saturating_add(PUNCH_SESSION_TTL_MS),
                        },
                    );
                }

                // 签发并回传 Answer，随后并发向对方候选地址发送 ZCP1 Ping 开启同时打洞。
                if let Some(sender) = self.inner.signal_sender.read().ok().and_then(|g| g.clone()) {
                    let (nat_kind, local_candidates) = self.gather_local_candidates();
                    let answer = P2pSignalPayload::sign(
                        signal.session_id,
                        P2pSignalKind::Answer,
                        &self.inner.keys,
                        self_mid,
                        from_mid,
                        nat_kind,
                        local_candidates,
                        signal.punch_nonce,
                        now_ms,
                    )?;
                    let _ = sender(from_mid, self_mid, answer);
                }

                spawn_punch_ping_burst(
                    Arc::clone(&self.inner.mux_socket),
                    signal.session_id,
                    signal.punch_nonce,
                    remote_candidates,
                    punched_rx,
                );
            }
            P2pSignalKind::Answer => {
                let punched_rx = {
                    let mut sessions = self.inner.punch_sessions.write().map_err(|_| {
                        NetError::NetworkRetryable("punch_session_lock_poisoned".to_string())
                    })?;
                    let Some(session) = sessions.get_mut(&signal.session_id) else {
                        return Err(NetError::SecurityBlocked(
                            "p2p_answer_unknown_session".to_string(),
                        ));
                    };
                    if session.peer_mid != from_mid
                        || !ct_eq_bytes(&session.punch_nonce, &signal.punch_nonce)
                    {
                        return Err(NetError::SecurityBlocked(
                            "p2p_answer_session_mismatch".to_string(),
                        ));
                    }
                    session.remote_candidates = remote_candidates.clone();
                    session.punched_tx.subscribe()
                };

                // 通知响应方进入 PunchReady 同步窗口并立刻并发发送 ZCP1 Ping。
                if let Some(sender) = self.inner.signal_sender.read().ok().and_then(|g| g.clone()) {
                    let (nat_kind, local_candidates) = self.gather_local_candidates();
                    let ready = P2pSignalPayload::sign(
                        signal.session_id,
                        P2pSignalKind::PunchReady,
                        &self.inner.keys,
                        self_mid,
                        from_mid,
                        nat_kind,
                        local_candidates,
                        signal.punch_nonce,
                        now_ms,
                    )?;
                    let _ = sender(from_mid, self_mid, ready);
                }

                spawn_punch_ping_burst(
                    Arc::clone(&self.inner.mux_socket),
                    signal.session_id,
                    signal.punch_nonce,
                    remote_candidates,
                    punched_rx,
                );
            }
            P2pSignalKind::PunchReady => {
                let (targets, punched_rx) = {
                    let sessions = self.inner.punch_sessions.read().map_err(|_| {
                        NetError::NetworkRetryable("punch_session_lock_poisoned".to_string())
                    })?;
                    let Some(session) = sessions.get(&signal.session_id) else {
                        return Ok(());
                    };
                    if session.peer_mid != from_mid
                        || !ct_eq_bytes(&session.punch_nonce, &signal.punch_nonce)
                    {
                        return Err(NetError::SecurityBlocked(
                            "p2p_ready_session_mismatch".to_string(),
                        ));
                    }
                    let merged = if remote_candidates.is_empty() {
                        session.remote_candidates.clone()
                    } else {
                        remote_candidates
                    };
                    (merged, session.punched_tx.subscribe())
                };

                spawn_punch_ping_burst(
                    Arc::clone(&self.inner.mux_socket),
                    signal.session_id,
                    signal.punch_nonce,
                    targets,
                    punched_rx,
                );
            }
        }

        Ok(())
    }

    /// 通过 P2P QUIC 直连通道向指定目标投递加密信封并等待目标签名回执（返回 `DeliveryRoute::P2pDirect`）。
    pub async fn send_envelope(
        &self,
        target_membership_id: MembershipId,
        envelope: &EncryptedEnvelope,
    ) -> SendOutcome {
        let conn = match self
            .get_or_connect_authenticated(target_membership_id)
            .await
        {
            Ok(c) => c,
            Err(err) => return err.to_send_outcome(),
        };

        let pkt = P2pWirePacket::Message(WireMessage::Delivery {
            descriptor: envelope.descriptor.clone(),
            ciphertext_body: envelope.ciphertext_body.clone(),
        });

        match self.send_wire_request(&conn, &pkt).await {
            Ok(P2pWirePacket::Message(WireMessage::Receipt(receipt))) => {
                SendOutcome::AcceptedByPeer {
                    route: DeliveryRoute::P2pDirect,
                    receipt,
                }
            }
            Ok(P2pWirePacket::Message(WireMessage::Error {
                code,
                retryable: false,
                ..
            })) => SendOutcome::SecurityBlocked(code),
            Ok(P2pWirePacket::Message(WireMessage::Error {
                code,
                retryable: true,
                ..
            })) => SendOutcome::NetworkRetryable(code),
            Ok(P2pWirePacket::AuthReject { code }) => SendOutcome::SecurityBlocked(code),
            Ok(_) => SendOutcome::SecurityBlocked("unexpected_p2p_response".to_string()),
            Err(err) => {
                if !err.is_security_blocked() {
                    self.evict_connection_if_closed(target_membership_id, &conn);
                }
                err.to_send_outcome()
            }
        }
    }

    /// 通过 P2P QUIC 通道向多个已打通成员广播不可变签名成员记录。
    pub async fn broadcast_membership(
        &self,
        group_id: GroupId,
        targets: &[MembershipId],
        records: &[MembershipRecord],
    ) -> usize {
        let mut delivered = 0usize;
        for &target_id in targets {
            let Ok(conn) = self.get_or_connect_authenticated(target_id).await else {
                continue;
            };
            let pkt = P2pWirePacket::Message(WireMessage::MembershipSync {
                group_id,
                records: records.to_vec(),
            });
            if matches!(
                self.send_wire_request(&conn, &pkt).await,
                Ok(P2pWirePacket::ControlAck { ok: true })
            ) {
                delivered += 1;
            }
        }
        delivered
    }

    /// 通过 P2P QUIC 通道向指定已打通成员发送精确取消指令。
    pub async fn send_cancel(
        &self,
        target_membership_id: MembershipId,
        cancel: &SignedCancel,
    ) -> bool {
        let Ok(conn) = self
            .get_or_connect_authenticated(target_membership_id)
            .await
        else {
            return false;
        };
        let pkt = P2pWirePacket::Message(WireMessage::Cancel(cancel.clone()));
        matches!(
            self.send_wire_request(&conn, &pkt).await,
            Ok(P2pWirePacket::ControlAck { ok: true })
        )
    }

    /// 通过 P2P QUIC 双向流拉取单个加密文件分块，强制核验 SHA-256 摘要。
    pub async fn fetch_file_chunk(
        &self,
        target_membership_id: MembershipId,
        event_id: EventId,
        file_index: u32,
        chunk_index: u32,
        expected_digest: Digest32,
    ) -> NetResult<Vec<u8>> {
        let conn = self
            .get_or_connect_authenticated(target_membership_id)
            .await?;
        let req = P2pWirePacket::Message(WireMessage::FileChunkRequest {
            event_id,
            file_index,
            chunk_index,
            ciphertext_digest: expected_digest,
        });

        let reply = self.send_wire_request(&conn, &req).await?;
        match reply {
            P2pWirePacket::Message(WireMessage::FileChunkResponse {
                event_id: resp_event_id,
                file_index: resp_file_index,
                chunk_index: resp_chunk_index,
                ciphertext_digest,
                ciphertext_body,
            }) => {
                if resp_event_id != event_id
                    || resp_file_index != file_index
                    || resp_chunk_index != chunk_index
                    || ciphertext_digest != expected_digest
                {
                    return Err(NetError::SecurityBlocked(
                        "p2p_file_chunk_metadata_mismatch".to_string(),
                    ));
                }
                if sha256(&ciphertext_body) != expected_digest.0 {
                    return Err(NetError::SecurityBlocked(
                        "p2p_file_chunk_digest_mismatch".to_string(),
                    ));
                }
                Ok(ciphertext_body)
            }
            P2pWirePacket::Message(WireMessage::FileChunkError { code, message, .. }) => {
                if code == "access_denied" {
                    Err(NetError::SecurityBlocked(format!(
                        "p2p_file_chunk_denied:{message}"
                    )))
                } else {
                    Err(NetError::NetworkRetryable(format!(
                        "p2p_file_chunk_error:{code}"
                    )))
                }
            }
            P2pWirePacket::AuthReject { code } => Err(NetError::SecurityBlocked(code)),
            _ => Err(NetError::SecurityBlocked(
                "unexpected_p2p_file_chunk_response".to_string(),
            )),
        }
    }

    /// 返回当前 P2P 节点诊断快照（本地 UDP 地址、外网地址、NAT 类型、已打通成员及打洞统计）。
    pub fn diagnostics(&self) -> P2pDiagnostics {
        let (external_addr, nat_kind) = self
            .inner
            .nat_state
            .read()
            .map(|g| *g)
            .unwrap_or((None, NatKind::Unknown));
        let connected_peers = self
            .inner
            .connections
            .read()
            .map(|g| {
                g.iter()
                    .filter(|(_, conn)| conn.close_reason().is_none())
                    .map(|(mid, _)| *mid)
                    .collect()
            })
            .unwrap_or_default();

        P2pDiagnostics {
            local_udp_addr: self.local_addr,
            external_addr,
            nat_kind,
            connected_peers,
            punch_attempts: self.inner.punch_attempts.load(Ordering::Acquire),
            punch_successes: self.inner.punch_successes.load(Ordering::Acquire),
        }
    }

    /// 优雅关闭 P2P 节点、QUIC 端点与所有后台监听协程。
    pub async fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        self.inner.endpoint.close(VarInt::from_u32(0), b"shutdown");
        if let Ok(mut guard) = self.inner.connections.write() {
            for (_, conn) in std::mem::take(&mut *guard) {
                conn.close(VarInt::from_u32(0), b"shutdown");
            }
        }
        let accept_handle = self.accept_task.write().ok().and_then(|mut g| g.take());
        if let Some(h) = accept_handle {
            let _ = h.await;
        }
        let mux_handle = self.mux_task.write().ok().and_then(|mut g| g.take());
        if let Some(h) = mux_handle {
            let _ = h.await;
        }
    }

    /// 收集本机 Host + ServerReflexive UDP 候选地址与当前 NAT 类型。
    fn gather_local_candidates(&self) -> (NatKind, Vec<P2pCandidate>) {
        let mut candidates = Vec::new();
        let (external_addr, nat_kind) = self
            .inner
            .nat_state
            .read()
            .map(|g| *g)
            .unwrap_or((None, NatKind::Unknown));

        if let Some(ext) = external_addr {
            candidates.push(P2pCandidate {
                addr: ext.to_string(),
                kind: P2pCandidateKind::ServerReflexive,
                priority: 200,
            });
        }

        if self.local_addr.ip().is_unspecified() {
            let port = self.local_addr.port();
            for ip in detect_local_lan_ipv4_addrs() {
                let addr_str = SocketAddr::new(IpAddr::V4(ip), port).to_string();
                if !candidates.iter().any(|c| c.addr == addr_str) {
                    candidates.push(P2pCandidate {
                        addr: addr_str,
                        kind: P2pCandidateKind::Host,
                        priority: 100,
                    });
                }
            }
        } else {
            let addr_str = self.local_addr.to_string();
            if !candidates.iter().any(|c| c.addr == addr_str) {
                candidates.push(P2pCandidate {
                    addr: addr_str,
                    kind: P2pCandidateKind::Host,
                    priority: 100,
                });
            }
        }

        candidates.truncate(P2pSignalPayload::MAX_CANDIDATES);
        (nat_kind, candidates)
    }

    /// 获取已鉴权的缓存 QUIC 连接；若未连接或已断开则向已打通地址重新建链并执行双向 Ed25519 鉴权。
    async fn get_or_connect_authenticated(
        &self,
        target_membership_id: MembershipId,
    ) -> NetResult<Connection> {
        // 先校验成员授权状态，防止已撤销成员继续复用旧连接。
        let is_authorized = self
            .inner
            .authorized_peers
            .read()
            .map(|g| g.contains_key(&target_membership_id))
            .unwrap_or(false);
        if !is_authorized {
            return Err(NetError::SecurityBlocked(
                "target_not_in_authorized_group".to_string(),
            ));
        }

        if let Ok(guard) = self.inner.connections.read() {
            if let Some(conn) = guard.get(&target_membership_id) {
                if conn.close_reason().is_none() {
                    return Ok(conn.clone());
                }
            }
        }

        let peer_addr = self
            .inner
            .punched_addrs
            .read()
            .ok()
            .and_then(|g| g.get(&target_membership_id).copied())
            .ok_or_else(|| NetError::NetworkRetryable("p2p_peer_not_punched".to_string()))?;

        self.connect_and_authenticate_addr(target_membership_id, peer_addr)
            .await
    }

    /// 主动发起 QUIC 连接并在首个双向流完成绑定服务端证书 SHA-256 的双向 Ed25519 身份认证。
    async fn connect_and_authenticate_addr(
        &self,
        target_membership_id: MembershipId,
        peer_addr: SocketAddr,
    ) -> NetResult<Connection> {
        let expected_peer = {
            let guard = self
                .inner
                .authorized_peers
                .read()
                .map_err(|_| NetError::NetworkRetryable("peer_lock_poisoned".to_string()))?;
            guard.get(&target_membership_id).cloned().ok_or_else(|| {
                NetError::SecurityBlocked("target_not_in_authorized_group".to_string())
            })?
        };

        let connecting = self
            .inner
            .endpoint
            .connect(peer_addr, "zclip.p2p")
            .map_err(|e| NetError::NetworkRetryable(format!("p2p_quic_connect_init:{e}")))?;

        let conn = tokio::time::timeout(self.inner.io_timeout, connecting)
            .await
            .map_err(|_| NetError::NetworkRetryable("p2p_quic_connect_timeout".to_string()))?
            .map_err(|e| NetError::NetworkRetryable(format!("p2p_quic_handshake:{e}")))?;

        // 提取服务端 QUIC TLS 1.3 叶子证书 SHA-256 指纹，用于通道绑定防中间人。
        let server_cert_digest = extract_quic_peer_cert_digest(&conn)?;

        let auth_result =
            run_client_mutual_auth(&self.inner, &conn, &expected_peer, server_cert_digest).await;
        if let Err(err) = auth_result {
            conn.close(VarInt::from_u32(403), b"p2p_auth_failed");
            return Err(err);
        }

        if let Ok(mut guard) = self.inner.punched_addrs.write() {
            guard.insert(target_membership_id, peer_addr);
        }
        if let Ok(mut guard) = self.inner.connections.write() {
            guard.insert(target_membership_id, conn.clone());
        }

        // 启动双向流监听循环，使对端也可以复用本条已鉴权 QUIC 连接反向发送消息。
        let inner_bg = Arc::clone(&self.inner);
        let conn_bg = conn.clone();
        let peer_device_id = expected_peer.device_id();
        tokio::spawn(async move {
            serve_authenticated_streams(inner_bg, conn_bg, target_membership_id, peer_device_id)
                .await;
        });

        Ok(conn)
    }

    /// 在已鉴权 QUIC 连接上新开一条双向流发送业务请求并读取响应。
    async fn send_wire_request(
        &self,
        conn: &Connection,
        packet: &P2pWirePacket,
    ) -> NetResult<P2pWirePacket> {
        tokio::time::timeout(self.inner.io_timeout, async {
            let (mut send, mut recv) = conn
                .open_bi()
                .await
                .map_err(|e| NetError::NetworkRetryable(format!("p2p_open_bi:{e}")))?;
            write_cbor_frame(&mut send, packet).await?;
            let _ = send.finish();
            read_cbor_frame(&mut recv).await
        })
        .await
        .map_err(|_| NetError::NetworkRetryable("p2p_stream_io_timeout".to_string()))?
    }

    /// 若缓存连接已失效则从连接表清理，便于下次重建。
    fn evict_connection_if_closed(&self, mid: MembershipId, conn: &Connection) {
        if conn.close_reason().is_some() {
            if let Ok(mut guard) = self.inner.connections.write() {
                if guard
                    .get(&mid)
                    .is_some_and(|cached| cached.stable_id() == conn.stable_id())
                {
                    guard.remove(&mid);
                }
            }
        }
    }
}

impl Drop for P2pNode {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        self.inner.endpoint.close(VarInt::from_u32(0), b"drop");
        if let Some(h) = self.accept_task.write().ok().and_then(|mut g| g.take()) {
            h.abort();
        }
        if let Some(h) = self.mux_task.write().ok().and_then(|mut g| g.take()) {
            h.abort();
        }
    }
}

/// 实现 [`zclip_core::Transport`] 的 QUIC P2P 直连同步适配器（返回 `DeliveryRoute::P2pDirect`）。
#[derive(Clone)]
pub struct P2pTransport {
    node: Arc<P2pNode>,
    runtime: Handle,
}

impl P2pTransport {
    /// 使用指定 [`P2pNode`] 与 Tokio 运行时句柄构造同步传输适配器。
    pub fn new(node: Arc<P2pNode>, runtime: Handle) -> Self {
        Self { node, runtime }
    }

    /// 获取底层 [`P2pNode`] 引用。
    pub fn node(&self) -> &Arc<P2pNode> {
        &self.node
    }
}

impl Transport for P2pTransport {
    fn send_envelope(
        &self,
        target_membership_id: MembershipId,
        envelope: &EncryptedEnvelope,
    ) -> SendOutcome {
        let node = Arc::clone(&self.node);
        let env = envelope.clone();
        block_on_runtime(&self.runtime, async move {
            node.send_envelope(target_membership_id, &env).await
        })
    }

    fn broadcast_membership(
        &self,
        group_id: GroupId,
        targets: &[MembershipId],
        records: &[MembershipRecord],
    ) -> usize {
        let node = Arc::clone(&self.node);
        let targets_owned = targets.to_vec();
        let records_owned = records.to_vec();
        block_on_runtime(&self.runtime, async move {
            node.broadcast_membership(group_id, &targets_owned, &records_owned)
                .await
        })
    }

    fn send_cancel(&self, target_membership_id: MembershipId, cancel: &SignedCancel) -> bool {
        let node = Arc::clone(&self.node);
        let cancel_owned = cancel.clone();
        block_on_runtime(&self.runtime, async move {
            node.send_cancel(target_membership_id, &cancel_owned).await
        })
    }
}

/// 构造基于纯 Rust `rustls`（`ring`）与 `rcgen` 一次性自签证书的 QUIC TLS 1.3 服务端/客户端配置。
fn build_quic_tls_configs() -> NetResult<(QuinnServerConfig, QuinnClientConfig, Digest32)> {
    let certified = rcgen::generate_simple_self_signed(vec!["zclip.p2p".to_string()])
        .map_err(|e| NetError::Tls(format!("生成 P2P QUIC 自签证书失败: {e}")))?;

    let cert_der: CertificateDer<'static> = certified.cert.der().clone();
    let server_cert_digest = Digest32(sha256(cert_der.as_ref()));
    let key_der =
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()));

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());

    let mut rustls_server = RustlsServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| NetError::Tls(format!("配置 QUIC 服务端 TLS 1.3 失败: {e}")))?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .map_err(|e| NetError::Tls(format!("加载 QUIC 服务端证书失败: {e}")))?;
    rustls_server.alpn_protocols = vec![P2P_QUIC_ALPN.to_vec()];
    rustls_server.max_early_data_size = 0;

    let quic_server_crypto = QuicServerConfig::try_from(rustls_server)
        .map_err(|e| NetError::Tls(format!("构建 QuicServerConfig 失败: {e}")))?;

    let verifier = Arc::new(EphemeralSelfSignedVerifier::new(Arc::clone(&provider)));
    let mut rustls_client = RustlsClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| NetError::Tls(format!("配置 QUIC 客户端 TLS 1.3 失败: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    rustls_client.alpn_protocols = vec![P2P_QUIC_ALPN.to_vec()];

    let quic_client_crypto = QuicClientConfig::try_from(rustls_client)
        .map_err(|e| NetError::Tls(format!("构建 QuicClientConfig 失败: {e}")))?;

    let mut transport = TransportConfig::default();
    transport.keep_alive_interval(Some(Duration::from_secs(10)));
    if let Ok(idle) = Duration::from_secs(45).try_into() {
        transport.max_idle_timeout(Some(idle));
    }
    let transport = Arc::new(transport);

    let mut server_cfg = QuinnServerConfig::with_crypto(Arc::new(quic_server_crypto));
    server_cfg.transport_config(Arc::clone(&transport));

    let mut client_cfg = QuinnClientConfig::new(Arc::new(quic_client_crypto));
    client_cfg.transport_config(transport);

    Ok((server_cfg, client_cfg, server_cert_digest))
}

/// 从已建链 QUIC 客户端连接提取对端服务端 TLS 叶子证书 SHA-256 指纹。
fn extract_quic_peer_cert_digest(conn: &Connection) -> NetResult<Digest32> {
    let identity = conn
        .peer_identity()
        .ok_or_else(|| NetError::SecurityBlocked("missing_p2p_peer_tls_cert".to_string()))?;
    let certs = identity
        .downcast::<Vec<CertificateDer<'static>>>()
        .map_err(|_| NetError::SecurityBlocked("invalid_p2p_peer_tls_cert_type".to_string()))?;
    let leaf = certs
        .first()
        .ok_or_else(|| NetError::SecurityBlocked("empty_p2p_peer_tls_cert".to_string()))?;
    Ok(Digest32(sha256(leaf.as_ref())))
}

/// 客户端在 QUIC 首个双向流上执行通道绑定双向 Ed25519 身份认证。
async fn run_client_mutual_auth(
    inner: &P2pNodeInner,
    conn: &Connection,
    expected_peer: &MemberInfo,
    server_cert_digest: Digest32,
) -> NetResult<()> {
    let self_membership_id = *inner
        .self_membership_id
        .read()
        .map_err(|_| NetError::NetworkRetryable("self_mid_lock_poisoned".to_string()))?;
    let self_device_id = DeviceId(inner.keys.device_id());
    let client_nonce = random_bytes::<32>();

    let (mut send, mut recv) = tokio::time::timeout(inner.io_timeout, conn.open_bi())
        .await
        .map_err(|_| NetError::NetworkRetryable("p2p_auth_open_bi_timeout".to_string()))?
        .map_err(|e| NetError::NetworkRetryable(format!("p2p_auth_open_bi:{e}")))?;

    let client_hello = P2pAuthHello {
        protocol: PROTOCOL_VERSION.to_string(),
        device_id: self_device_id,
        membership_id: self_membership_id,
        nonce: client_nonce,
    };

    let server_reply: P2pWirePacket = tokio::time::timeout(inner.io_timeout, async {
        write_cbor_frame(&mut send, &P2pWirePacket::AuthHello(client_hello)).await?;
        read_cbor_frame(&mut recv).await
    })
    .await
    .map_err(|_| NetError::NetworkRetryable("p2p_auth_server_reply_timeout".to_string()))??;

    let (server_hello, server_proof) = match server_reply {
        P2pWirePacket::AuthServerProof { hello, proof } => (hello, proof),
        P2pWirePacket::AuthReject { code } => {
            return Err(NetError::SecurityBlocked(format!(
                "p2p_peer_rejected_auth:{code}"
            )));
        }
        _ => {
            return Err(NetError::SecurityBlocked(
                "unexpected_p2p_auth_server_frame".to_string(),
            ));
        }
    };

    if server_hello.protocol != PROTOCOL_VERSION {
        return Err(NetError::SecurityBlocked(
            "p2p_peer_protocol_incompatible".to_string(),
        ));
    }
    if server_hello.membership_id != expected_peer.membership_id {
        return Err(NetError::SecurityBlocked(
            "p2p_peer_membership_mismatch".to_string(),
        ));
    }
    let expected_device_id = DeviceId(zclip_crypto::identity::derive_device_id(
        &expected_peer.identity.signing_public_key,
    ));
    if server_hello.device_id != expected_device_id
        || expected_peer.device_id() != expected_device_id
    {
        return Err(NetError::SecurityBlocked(
            "p2p_peer_device_id_mismatch".to_string(),
        ));
    }

    let transcript = P2pAuthTranscript {
        protocol: PROTOCOL_VERSION.to_string(),
        server_cert_digest,
        client_device_id: self_device_id,
        client_membership_id: self_membership_id,
        client_nonce,
        server_device_id: server_hello.device_id,
        server_membership_id: server_hello.membership_id,
        server_nonce: server_hello.nonce,
    };

    verify_canonical(
        &expected_peer.identity.signing_public_key,
        "p2p-auth",
        "server",
        &transcript,
        &server_proof.signature.0,
    )
    .map_err(|_| NetError::SecurityBlocked("p2p_server_signature_invalid".to_string()))?;

    let client_sig = sign_canonical(&inner.keys.signing_key(), "p2p-auth", "client", &transcript)?;

    let ack: P2pWirePacket = tokio::time::timeout(inner.io_timeout, async {
        write_cbor_frame(
            &mut send,
            &P2pWirePacket::AuthClientProof(P2pAuthProof {
                signature: Signature64(client_sig),
            }),
        )
        .await?;
        let _ = send.finish();
        read_cbor_frame(&mut recv).await
    })
    .await
    .map_err(|_| NetError::NetworkRetryable("p2p_auth_ack_timeout".to_string()))??;

    match ack {
        P2pWirePacket::AuthOk => Ok(()),
        P2pWirePacket::AuthReject { code } => Err(NetError::SecurityBlocked(format!(
            "p2p_peer_rejected_client_proof:{code}"
        ))),
        _ => Err(NetError::SecurityBlocked(
            "unexpected_p2p_auth_ack_frame".to_string(),
        )),
    }
}

/// 处理入站 QUIC 连接：在首个双向流完成双向 Ed25519 认证，通过后缓存连接并持续服务业务流。
async fn handle_inbound_quic_connection(
    inner: Arc<P2pNodeInner>,
    conn: Connection,
) -> NetResult<()> {
    let (mut send, mut recv) = tokio::time::timeout(inner.io_timeout, conn.accept_bi())
        .await
        .map_err(|_| NetError::NetworkRetryable("p2p_inbound_auth_stream_timeout".to_string()))?
        .map_err(|e| NetError::NetworkRetryable(format!("p2p_inbound_accept_bi:{e}")))?;

    let first_pkt: P2pWirePacket =
        tokio::time::timeout(inner.io_timeout, read_cbor_frame(&mut recv))
            .await
            .map_err(|_| {
                NetError::NetworkRetryable("p2p_inbound_auth_hello_timeout".to_string())
            })??;

    let client_hello = match first_pkt {
        P2pWirePacket::AuthHello(h) => h,
        _ => {
            let _ = send_reject_and_close(&mut send, &conn, "expected_auth_hello").await;
            return Err(NetError::SecurityBlocked(
                "missing_p2p_auth_hello".to_string(),
            ));
        }
    };

    if client_hello.protocol != PROTOCOL_VERSION {
        let _ = send_reject_and_close(&mut send, &conn, "protocol_incompatible").await;
        return Err(NetError::SecurityBlocked(
            "p2p_inbound_protocol_incompatible".to_string(),
        ));
    }

    let client_member = {
        let guard = inner
            .authorized_peers
            .read()
            .map_err(|_| NetError::NetworkRetryable("peer_lock_poisoned".to_string()))?;
        guard.get(&client_hello.membership_id).cloned()
    };
    let Some(client_member) = client_member else {
        let _ = send_reject_and_close(&mut send, &conn, "unauthorized_peer").await;
        return Err(NetError::SecurityBlocked(
            "unauthorized_p2p_inbound_peer".to_string(),
        ));
    };

    let derived_client_id = DeviceId(zclip_crypto::identity::derive_device_id(
        &client_member.identity.signing_public_key,
    ));
    if client_hello.device_id != derived_client_id || client_member.device_id() != derived_client_id
    {
        let _ = send_reject_and_close(&mut send, &conn, "device_id_mismatch").await;
        return Err(NetError::SecurityBlocked(
            "p2p_inbound_device_id_mismatch".to_string(),
        ));
    }

    let self_membership_id = *inner
        .self_membership_id
        .read()
        .map_err(|_| NetError::NetworkRetryable("self_mid_lock_poisoned".to_string()))?;
    let self_device_id = DeviceId(inner.keys.device_id());
    let server_nonce = random_bytes::<32>();

    let server_hello = P2pAuthHello {
        protocol: PROTOCOL_VERSION.to_string(),
        device_id: self_device_id,
        membership_id: self_membership_id,
        nonce: server_nonce,
    };
    let transcript = P2pAuthTranscript {
        protocol: PROTOCOL_VERSION.to_string(),
        server_cert_digest: inner.server_cert_digest,
        client_device_id: client_hello.device_id,
        client_membership_id: client_hello.membership_id,
        client_nonce: client_hello.nonce,
        server_device_id: self_device_id,
        server_membership_id: self_membership_id,
        server_nonce,
    };
    let server_sig = sign_canonical(&inner.keys.signing_key(), "p2p-auth", "server", &transcript)?;

    write_cbor_frame(
        &mut send,
        &P2pWirePacket::AuthServerProof {
            hello: server_hello,
            proof: P2pAuthProof {
                signature: Signature64(server_sig),
            },
        },
    )
    .await?;

    let client_proof_pkt: P2pWirePacket =
        tokio::time::timeout(inner.io_timeout, read_cbor_frame(&mut recv))
            .await
            .map_err(|_| NetError::NetworkRetryable("p2p_client_proof_timeout".to_string()))??;

    let client_proof = match client_proof_pkt {
        P2pWirePacket::AuthClientProof(p) => p,
        _ => {
            let _ = send_reject_and_close(&mut send, &conn, "expected_client_proof").await;
            return Err(NetError::SecurityBlocked(
                "missing_p2p_client_proof".to_string(),
            ));
        }
    };

    if verify_canonical(
        &client_member.identity.signing_public_key,
        "p2p-auth",
        "client",
        &transcript,
        &client_proof.signature.0,
    )
    .is_err()
    {
        let _ = send_reject_and_close(&mut send, &conn, "invalid_client_signature").await;
        return Err(NetError::SecurityBlocked(
            "invalid_p2p_client_signature".to_string(),
        ));
    }

    write_cbor_frame(&mut send, &P2pWirePacket::AuthOk).await?;
    let _ = send.finish();

    // 鉴权通过：缓存双向复用连接与对端真实地址，随后持续处理对端新开的业务流。
    let peer_mid = client_hello.membership_id;
    let peer_device_id = client_hello.device_id;
    if let Ok(mut addrs) = inner.punched_addrs.write() {
        addrs.insert(peer_mid, conn.remote_address());
    }
    if let Ok(mut conns) = inner.connections.write() {
        conns.insert(peer_mid, conn.clone());
    }

    serve_authenticated_streams(inner, conn, peer_mid, peer_device_id).await;
    Ok(())
}

/// 持续接收单条已鉴权 QUIC 连接上的业务双向流并并发派发处理。
async fn serve_authenticated_streams(
    inner: Arc<P2pNodeInner>,
    conn: Connection,
    peer_mid: MembershipId,
    peer_device_id: DeviceId,
) {
    loop {
        let Ok((send, recv)) = conn.accept_bi().await else {
            break;
        };
        let stream_inner = Arc::clone(&inner);
        tokio::spawn(async move {
            let _ =
                handle_business_stream(stream_inner, send, recv, peer_mid, peer_device_id).await;
        });
    }
}

/// 处理已鉴权 QUIC 连接上的一条业务双向流（`Delivery`/`MembershipSync`/`Cancel`/`FileChunkRequest`）。
async fn handle_business_stream(
    inner: Arc<P2pNodeInner>,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    peer_mid: MembershipId,
    peer_device_id: DeviceId,
) -> NetResult<()> {
    // 再次确认该对端仍在授权名单内，确保撤销成员后旧连接无法继续投递业务消息。
    let still_authorized = inner
        .authorized_peers
        .read()
        .map(|g| g.contains_key(&peer_mid))
        .unwrap_or(false);
    if !still_authorized {
        let _ = write_cbor_frame(
            &mut send,
            &P2pWirePacket::AuthReject {
                code: "peer_revoked".to_string(),
            },
        )
        .await;
        let _ = send.finish();
        return Err(NetError::SecurityBlocked("p2p_peer_revoked".to_string()));
    }

    let pkt: P2pWirePacket = tokio::time::timeout(inner.io_timeout, read_cbor_frame(&mut recv))
        .await
        .map_err(|_| NetError::NetworkRetryable("p2p_business_read_timeout".to_string()))??;

    let P2pWirePacket::Message(msg) = pkt else {
        return Err(NetError::SecurityBlocked(
            "expected_p2p_wire_message".to_string(),
        ));
    };

    let self_membership_id = *inner
        .self_membership_id
        .read()
        .map_err(|_| NetError::NetworkRetryable("self_mid_lock_poisoned".to_string()))?;

    let reply = match msg {
        WireMessage::Delivery {
            descriptor,
            ciphertext_body,
        } => {
            if descriptor.source_membership_id != peer_mid
                || descriptor.source_device_id != peer_device_id
            {
                P2pWirePacket::Message(WireMessage::Error {
                    code: "source_identity_mismatch".to_string(),
                    retryable: false,
                    event_id: Some(descriptor.event_id),
                    target_membership_id: Some(self_membership_id),
                })
            } else {
                let envelope = EncryptedEnvelope {
                    descriptor,
                    ciphertext_body,
                };
                match (inner.handlers.on_envelope)(&envelope, false) {
                    Ok(receipt) => P2pWirePacket::Message(WireMessage::Receipt(receipt)),
                    Err(PeerDispatchError::SecurityBlocked(code)) => {
                        P2pWirePacket::Message(WireMessage::Error {
                            code,
                            retryable: false,
                            event_id: Some(envelope.descriptor.event_id),
                            target_membership_id: Some(self_membership_id),
                        })
                    }
                    Err(PeerDispatchError::Retryable(code)) => {
                        P2pWirePacket::Message(WireMessage::Error {
                            code,
                            retryable: true,
                            event_id: Some(envelope.descriptor.event_id),
                            target_membership_id: Some(self_membership_id),
                        })
                    }
                }
            }
        }
        WireMessage::MembershipSync { group_id, records } => {
            let ok = inner
                .handlers
                .on_membership
                .as_ref()
                .is_some_and(|cb| cb(group_id, &records));
            P2pWirePacket::ControlAck { ok }
        }
        WireMessage::Cancel(cancel) => {
            let ok = inner
                .handlers
                .on_cancel
                .as_ref()
                .is_some_and(|cb| cb(&cancel));
            P2pWirePacket::ControlAck { ok }
        }
        WireMessage::FileChunkRequest {
            event_id,
            file_index,
            chunk_index,
            ciphertext_digest,
        } => match inner.handlers.on_file_chunk_request.as_ref() {
            Some(cb) => match cb(event_id, file_index, chunk_index, ciphertext_digest) {
                Ok(ciphertext_body) => P2pWirePacket::Message(WireMessage::FileChunkResponse {
                    event_id,
                    file_index,
                    chunk_index,
                    ciphertext_digest,
                    ciphertext_body,
                }),
                Err((code, message)) => P2pWirePacket::Message(WireMessage::FileChunkError {
                    event_id,
                    code,
                    message,
                }),
            },
            None => P2pWirePacket::Message(WireMessage::FileChunkError {
                event_id,
                code: "chunk_handler_unavailable".to_string(),
                message: "文件分块处理器尚未挂载".to_string(),
            }),
        },
        WireMessage::FileChunkResponse { .. }
        | WireMessage::FileChunkError { .. }
        | WireMessage::Receipt(_)
        | WireMessage::Error { .. } => P2pWirePacket::ControlAck { ok: true },
    };

    write_cbor_frame(&mut send, &reply).await?;
    let _ = send.finish();
    Ok(())
}

/// 发送认证拒绝帧并立即关闭 QUIC 连接。
async fn send_reject_and_close(
    send: &mut quinn::SendStream,
    conn: &Connection,
    code: &str,
) -> NetResult<()> {
    let _ = write_cbor_frame(
        send,
        &P2pWirePacket::AuthReject {
            code: code.to_string(),
        },
    )
    .await;
    let _ = send.finish();
    // 略作让出确保拒绝帧刷出后再发 CONNECTION_CLOSE，便于对端准确收到安全拒绝码。
    tokio::time::sleep(Duration::from_millis(15)).await;
    conn.close(VarInt::from_u32(403), code.as_bytes());
    Ok(())
}

/// 分发从 [`MuxUdpSocket`] 分流出来的 STUN 与 `ZCP1` 非 QUIC UDP 报文。
async fn dispatch_non_quic_datagram(
    inner: &Arc<P2pNodeInner>,
    src_addr: SocketAddr,
    data: Vec<u8>,
) {
    // 1. STUN 或 ZCP1 地址反射响应：转发给正在执行 `probe_nat` 的等待通道。
    let is_reflect_resp =
        data.len() >= 5 && &data[..4] == ZCP1_MAGIC && data[4] == ZCP1_TYPE_REFLECT_RESP;
    if is_stun_packet(&data) || is_reflect_resp {
        let waiters: Vec<_> = inner
            .stun_waiters
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        for tx in waiters {
            let _ = tx.try_send((src_addr, data.clone()));
        }
        return;
    }

    // 2. ZCP1 打洞 Ping/Pong 报文处理。
    let Some((pkt_type, session_id, nonce)) = decode_zcp1_punch(&data) else {
        return;
    };

    let matched = {
        let sessions = inner.punch_sessions.read().ok();
        sessions.and_then(|guard| {
            let s = guard.get(&session_id)?;
            if ct_eq_bytes(&s.punch_nonce, &nonce) {
                Some((s.peer_mid, s.punched_tx.clone()))
            } else {
                None
            }
        })
    };

    let Some((peer_mid, punched_tx)) = matched else {
        return;
    };

    match pkt_type {
        ZCP1_TYPE_PING => {
            // 收到匹配 Ping：立即向真实来包地址回发 Pong（自动学习 PeerReflexive 地址）。
            let pong = encode_zcp1_punch(ZCP1_TYPE_PONG, &session_id, &nonce);
            let _ = inner.mux_socket.send_raw(&pong, src_addr).await;
            if let Ok(mut addrs) = inner.punched_addrs.write() {
                addrs.insert(peer_mid, src_addr);
            }
        }
        ZCP1_TYPE_PONG => {
            // 收到匹配 Pong：确认双向 UDP 洞口已打通，唤醒建链流程。
            if let Ok(mut addrs) = inner.punched_addrs.write() {
                addrs.insert(peer_mid, src_addr);
            }
            let _ = punched_tx.send_replace(Some(src_addr));
        }
        _ => {}
    }
}

/// 经 [`MuxUdpSocket`] 与旁路接收通道对单个 STUN / `ZCP1` 反射端点执行一次探测。
async fn probe_endpoint_via_mux(
    mux_socket: &MuxUdpSocket,
    rx: &mut mpsc::Receiver<(SocketAddr, Vec<u8>)>,
    server_addr: SocketAddr,
    timeout: Duration,
) -> Option<SocketAddr> {
    let tx_id = random_bytes::<12>();
    let stun_req = encode_stun_binding_request(&tx_id);
    let zcp_nonce = random_bytes::<16>();
    let zcp_req = encode_zcp1_reflect_request(&zcp_nonce);

    let _ = mux_socket.send_raw(&stun_req, server_addr).await;

    let half_timeout = (timeout / 2).max(Duration::from_millis(100));
    let deadline = tokio::time::Instant::now() + timeout;
    let fallback_at = tokio::time::Instant::now() + half_timeout;
    let mut zcp_sent = false;

    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return None;
        }
        let next_wait = if !zcp_sent && fallback_at < deadline {
            fallback_at.saturating_duration_since(now)
        } else {
            deadline.saturating_duration_since(now)
        };

        match tokio::time::timeout(next_wait, rx.recv()).await {
            Ok(Some((_src, pkt))) => {
                if is_stun_packet(&pkt) {
                    if let Ok(mapped) = decode_stun_binding_response(&pkt, &tx_id) {
                        return Some(mapped);
                    }
                } else if is_zcp1_packet(&pkt) {
                    if let Ok(mapped) = decode_zcp1_reflect_response(&pkt, &zcp_nonce) {
                        return Some(mapped);
                    }
                }
            }
            Ok(None) => return None,
            Err(_) => {
                if !zcp_sent {
                    zcp_sent = true;
                    let _ = mux_socket.send_raw(&zcp_req, server_addr).await;
                } else {
                    return None;
                }
            }
        }
    }
}

/// 并发向对端候选地址列表发送多轮 `ZCP1` Ping 探针，洞口打通后立即提前退出。
fn spawn_punch_ping_burst(
    mux_socket: Arc<MuxUdpSocket>,
    session_id: [u8; 16],
    punch_nonce: [u8; 16],
    candidates: Vec<SocketAddr>,
    punched_rx: watch::Receiver<Option<SocketAddr>>,
) {
    if candidates.is_empty() {
        return;
    }
    let ping = encode_zcp1_punch(ZCP1_TYPE_PING, &session_id, &punch_nonce);
    tokio::spawn(async move {
        for _ in 0..PUNCH_BURST_ROUNDS {
            if punched_rx.borrow().is_some() {
                break;
            }
            for &addr in &candidates {
                let _ = mux_socket.send_raw(&ping, addr).await;
            }
            tokio::time::sleep(PUNCH_BURST_INTERVAL).await;
        }
    });
}

/// 解析并按优先级降序去重候选地址列表。
fn parse_sorted_candidates(candidates: &[P2pCandidate]) -> Vec<SocketAddr> {
    let mut sorted = candidates.to_vec();
    sorted.sort_by_key(|b| std::cmp::Reverse(b.priority));
    let mut out = Vec::new();
    for c in sorted {
        if let Ok(addr) = c.addr.parse::<SocketAddr>() {
            if !out.contains(&addr) {
                out.push(addr);
            }
        }
    }
    out
}
