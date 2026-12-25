//! 局域网 mDNS 发现、TLS 1.3 双向 Ed25519 身份认证与帧传输模块。
//!
//! 安全红线：
//! - mDNS 广播仅暴露 `device_id` 短指纹与协议版本 `zclip/v2`，发现结果仅作为候选地址，绝不直接建立信任；
//! - 传输层强制使用纯 Rust `rustls` TLS 1.3 加密；
//! - TLS 握手完成后**立刻**执行应用层双向 Ed25519 Challenge-Response 身份认证，
//!   将双方身份公钥、`membership_id`、随机挑战数与服务端 TLS 证书摘要（Channel Binding）绑定签名验证；
//! - 任何未授权成员、公钥不匹配、验签失败或帧越界连接立即断开并返回 `SecurityBlocked`，绝不静默降级！

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, ServerConfig, SignatureScheme};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::{Handle, RuntimeFlavor};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_rustls::{TlsAcceptor, TlsConnector};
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
use zclip_protocol::types::{
    DeviceId, Digest32, GroupId, MembershipId, Signature64, PROTOCOL_VERSION,
};
use zclip_protocol::wire::WireMessage;

use crate::error::{NetError, NetResult};

/// 局域网 mDNS 服务类型标识。
pub const MDNS_SERVICE_TYPE: &str = "_zclip._tcp.local.";

/// 局域网帧协议单帧硬上限（34 MiB，涵盖 32 MiB 密文与 CBOR 描述符开销，防范畸形大包 OOM）。
pub const MAX_LAN_FRAME_BYTES: usize = 34 * 1024 * 1024;

/// 局域网单次连接/握手/读写默认超时（10 秒）。
pub const DEFAULT_LAN_IO_TIMEOUT: Duration = Duration::from_secs(10);

/// mDNS 发现到的局域网候选设备信息（仅作地址候选，绝不代表信任）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredPeer {
    /// mDNS 服务全名。
    pub fullname: String,
    /// TXT 中的 `device_id` 短指纹（16 字符十六进制前缀）。
    pub device_fingerprint: String,
    /// TXT 中的协议版本（应为 `zclip/v2`）。
    pub protocol_version: String,
    /// 解析得到的候选局域网地址列表。
    pub addresses: Vec<SocketAddr>,
}

/// 局域网 mDNS 广播与发现管理器。
///
/// 发现到的节点仅作为候选连接地址，必须经 TLS 1.3 + 双向 Ed25519 身份核验后方可通信。
pub struct LanDiscovery {
    daemon: ServiceDaemon,
    peers: Arc<RwLock<HashMap<String, DiscoveredPeer>>>,
    registered_fullname: RwLock<Option<String>>,
    browse_thread: RwLock<Option<std::thread::JoinHandle<()>>>,
}

impl LanDiscovery {
    /// 创建 mDNS 发现服务实例。
    pub fn new() -> NetResult<Self> {
        let daemon = ServiceDaemon::new().map_err(|e| NetError::Mdns(e.to_string()))?;
        Ok(Self {
            daemon,
            peers: Arc::new(RwLock::new(HashMap::new())),
            registered_fullname: RwLock::new(None),
            browse_thread: RwLock::new(None),
        })
    }

    /// 计算设备标识用于 mDNS TXT 广播的 16 字符短指纹（不暴露完整身份或敏感字段）。
    pub fn device_short_fingerprint(device_id: &DeviceId) -> String {
        hex::encode(&device_id.as_bytes()[..8])
    }

    /// 在局域网广播本机的 `_zclip._tcp.local.` 服务（TXT 仅携带 `did` 短指纹与 `ver=zclip/v2`）。
    pub fn advertise(&self, device_id: &DeviceId, port: u16) -> NetResult<String> {
        let short_fp = Self::device_short_fingerprint(device_id);
        let instance_name = format!("zclip-{short_fp}");
        let host_name = format!("{instance_name}.local.");
        let properties = [("did", short_fp.as_str()), ("ver", PROTOCOL_VERSION)];

        let service_info = ServiceInfo::new(
            MDNS_SERVICE_TYPE,
            &instance_name,
            &host_name,
            "",
            port,
            &properties[..],
        )
        .map_err(|e| NetError::Mdns(format!("构造 mDNS ServiceInfo 失败: {e}")))?
        .enable_addr_auto();

        let fullname = service_info.get_fullname().to_string();
        self.daemon
            .register(service_info)
            .map_err(|e| NetError::Mdns(format!("注册 mDNS 广播失败: {e}")))?;

        *self
            .registered_fullname
            .write()
            .expect("mDNS 注册名写锁异常") = Some(fullname.clone());
        info!(fingerprint = %short_fp, port, "已启动局域网 mDNS 服务广播");
        Ok(fullname)
    }

    /// 开始浏览局域网内 `_zclip._tcp.local.` 候选节点并实时更新候选表。
    pub fn start_browsing(&self) -> NetResult<()> {
        let receiver = self
            .daemon
            .browse(MDNS_SERVICE_TYPE)
            .map_err(|e| NetError::Mdns(format!("启动 mDNS 浏览失败: {e}")))?;

        let peers = Arc::clone(&self.peers);
        let handle = std::thread::Builder::new()
            .name("zclip-mdns-browse".to_string())
            .spawn(move || {
                while let Ok(event) = receiver.recv() {
                    match event {
                        ServiceEvent::ServiceResolved(info) => {
                            let version = info
                                .get_property_val_str("ver")
                                .unwrap_or_default()
                                .to_string();
                            if version != PROTOCOL_VERSION {
                                debug!(version = %version, "忽略不兼容协议版本的 mDNS 候选节点");
                                continue;
                            }
                            let fingerprint = info
                                .get_property_val_str("did")
                                .unwrap_or_default()
                                .to_string();
                            let port = info.get_port();
                            let addresses: Vec<SocketAddr> = info
                                .get_addresses()
                                .iter()
                                .map(|ip| SocketAddr::new(*ip, port))
                                .collect();
                            let fullname = info.get_fullname().to_string();
                            let peer = DiscoveredPeer {
                                fullname: fullname.clone(),
                                device_fingerprint: fingerprint,
                                protocol_version: version,
                                addresses,
                            };
                            if let Ok(mut guard) = peers.write() {
                                guard.insert(fullname, peer);
                            }
                        }
                        ServiceEvent::ServiceRemoved(_, fullname) => {
                            if let Ok(mut guard) = peers.write() {
                                guard.remove(&fullname);
                            }
                        }
                        ServiceEvent::SearchStopped(_) => break,
                        _ => {}
                    }
                }
            })
            .map_err(|e| NetError::Mdns(format!("启动 mDNS 浏览线程失败: {e}")))?;

        *self.browse_thread.write().expect("mDNS 线程句柄写锁异常") = Some(handle);
        Ok(())
    }

    /// 返回当前已发现的局域网候选地址列表（仅供连接探测，不代表信任）。
    pub fn discovered_peers(&self) -> Vec<DiscoveredPeer> {
        self.peers
            .read()
            .map(|g| g.values().cloned().collect())
            .unwrap_or_default()
    }

    /// 停止广播与浏览并关闭 mDNS 守护线程。
    pub fn shutdown(&self) {
        if let Some(fullname) = self
            .registered_fullname
            .write()
            .ok()
            .and_then(|mut g| g.take())
        {
            let _ = self.daemon.unregister(&fullname);
        }
        let _ = self.daemon.stop_browse(MDNS_SERVICE_TYPE);
        let _ = self.daemon.shutdown();
        if let Some(handle) = self.browse_thread.write().ok().and_then(|mut g| g.take()) {
            let _ = handle.join();
        }
    }
}

impl Drop for LanDiscovery {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// 一次性自签证书的 TLS 1.3 验证器（验证 TLS 1.3 握手签名本身，身份信任严格交由应用层 Ed25519 互认）。
#[derive(Debug)]
struct EphemeralSelfSignedVerifier {
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for EphemeralSelfSignedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if end_entity.is_empty() {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        }
        // 传输层允许一次性自签证书建链，随后强制在应用层完成绑定证书指纹的双向 Ed25519 身份认证。
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// 局域网 TLS 1.3 传输加密配置（基于 `rcgen` 一次性自签证书 + `rustls` TLS 1.3）。
pub struct LanTlsConfig {
    /// 服务端 TLS 1.3 接收器。
    pub acceptor: TlsAcceptor,
    /// 客户端 TLS 1.3 连接器。
    pub connector: TlsConnector,
    /// 本机一次性服务端证书的 SHA-256 指纹（用于与双向 Ed25519 认证通道强绑定）。
    pub server_cert_digest: Digest32,
}

impl fmt::Debug for LanTlsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LanTlsConfig")
            .field("server_cert_digest", &self.server_cert_digest)
            .finish()
    }
}

impl LanTlsConfig {
    /// 使用 `rcgen` 生成一次性自签证书并构造严格锁定 TLS 1.3 的服务端与客户端配置。
    pub fn generate_ephemeral() -> NetResult<Self> {
        let certified = rcgen::generate_simple_self_signed(vec!["zclip.local".to_string()])
            .map_err(|e| NetError::Tls(format!("生成一次性自签证书失败: {e}")))?;

        let cert_der: CertificateDer<'static> = certified.cert.der().clone();
        let server_cert_digest = Digest32(sha256(cert_der.as_ref()));
        let key_der =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()));

        // 工作区统一启用 rustls 的 `ring` 后端特性，这里显式使用该 provider 避免依赖全局默认初始化。
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());

        let server_config = ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| NetError::Tls(format!("配置服务端 TLS 1.3 失败: {e}")))?
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .map_err(|e| NetError::Tls(format!("加载服务端自签证书失败: {e}")))?;

        let verifier = Arc::new(EphemeralSelfSignedVerifier {
            provider: Arc::clone(&provider),
        });
        let client_config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| NetError::Tls(format!("配置客户端 TLS 1.3 失败: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();

        Ok(Self {
            acceptor: TlsAcceptor::from(Arc::new(server_config)),
            connector: TlsConnector::from(Arc::new(client_config)),
            server_cert_digest,
        })
    }
}

/// 局域网认证握手问候载荷。
#[derive(Debug, Clone, Serialize, Deserialize)]
struct LanAuthHello {
    protocol: String,
    device_id: DeviceId,
    membership_id: MembershipId,
    #[serde(with = "serde_bytes")]
    nonce: [u8; 32],
}

/// 双向 Ed25519 Challenge-Response 待签名规范抄本（绑定双方身份、挑战随机数与 TLS 证书指纹）。
#[derive(Debug, Serialize)]
struct LanAuthTranscript {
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

/// 局域网认证签名证明。
#[derive(Debug, Clone, Serialize, Deserialize)]
struct LanAuthProof {
    signature: Signature64,
}

/// 局域网长/短连接传输的内部帧封装（复用 `zclip_protocol::wire::WireMessage`）。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "frame", rename_all = "snake_case")]
enum LanWirePacket {
    /// 客户端认证问候。
    AuthHello(LanAuthHello),
    /// 服务端认证问候与签名证明。
    AuthServerProof {
        hello: LanAuthHello,
        proof: LanAuthProof,
    },
    /// 客户端签名证明。
    AuthClientProof(LanAuthProof),
    /// 双向认证通过。
    AuthOk,
    /// 双向认证被安全拒绝。
    AuthReject { code: String },
    /// 认证通过后的正式业务消息（复用 `WireMessage`）。
    Message(WireMessage),
    /// 控制类消息（成员同步/取消）轻量确认。
    ControlAck { ok: bool },
}

/// 将任意可序列化帧以 `[len: u32 BE][cbor(value)]` 写入异步流，严格校验 34 MiB 上限。
pub async fn write_cbor_frame<W, T>(writer: &mut W, value: &T) -> NetResult<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let mut payload = Vec::new();
    ciborium::into_writer(value, &mut payload)
        .map_err(|e| NetError::Codec(format!("CBOR 帧编码失败: {e}")))?;

    if payload.is_empty() || payload.len() > MAX_LAN_FRAME_BYTES {
        return Err(NetError::FrameTooLarge {
            actual: payload.len(),
            max: MAX_LAN_FRAME_BYTES,
        });
    }

    let len_bytes = (payload.len() as u32).to_be_bytes();
    writer.write_all(&len_bytes).await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(())
}

/// 从异步流按 `[len: u32 BE][cbor(value)]` 读取单帧，分配前严格校验 34 MiB 硬上限防范 OOM。
pub async fn read_cbor_frame<R, T>(reader: &mut R) -> NetResult<T>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let frame_len = u32::from_be_bytes(len_buf) as usize;

    if frame_len == 0 || frame_len > MAX_LAN_FRAME_BYTES {
        return Err(NetError::FrameTooLarge {
            actual: frame_len,
            max: MAX_LAN_FRAME_BYTES,
        });
    }

    let mut payload = vec![0u8; frame_len];
    reader.read_exact(&mut payload).await?;

    let decoded: T = ciborium::from_reader(payload.as_slice())
        .map_err(|e| NetError::Codec(format!("CBOR 帧解码失败: {e}")))?;
    Ok(decoded)
}

/// 局域网入站业务消息回调集合。
#[derive(Clone)]
pub struct LanHandlers {
    /// 处理入站加密信封并返回目标签名回执。
    pub on_envelope: EnvelopeHandler,
    /// 处理成员变更记录同步（可选）。
    pub on_membership: Option<MembershipHandler>,
    /// 处理精确取消指令（可选）。
    pub on_cancel: Option<CancelHandler>,
}

/// 本地已授权组成员的局域网路由记录。
#[derive(Debug, Clone)]
struct AuthorizedPeer {
    member: MemberInfo,
    addr: Option<SocketAddr>,
}

/// 局域网节点内部共享上下文。
struct LanNodeInner {
    keys: Arc<DeviceKeyMaterial>,
    self_membership_id: RwLock<MembershipId>,
    authorized_peers: RwLock<BTreeMap<MembershipId, AuthorizedPeer>>,
    tls: Arc<LanTlsConfig>,
    handlers: Arc<LanHandlers>,
    io_timeout: Duration,
}

/// 局域网 TLS 1.3 + 双向 Ed25519 认证节点。
///
/// 支持绑定 `127.0.0.1:0` 随机端口进行真实回环集成测试，支持优雅停机零泄漏。
pub struct LanNode {
    inner: Arc<LanNodeInner>,
    local_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    accept_task: RwLock<Option<JoinHandle<()>>>,
}

impl LanNode {
    /// 绑定指定本地监听地址并启动局域网 TLS 1.3 接收循环。
    pub async fn bind(
        bind_addr: SocketAddr,
        keys: Arc<DeviceKeyMaterial>,
        self_membership_id: MembershipId,
        handlers: LanHandlers,
    ) -> NetResult<Self> {
        let tls = Arc::new(LanTlsConfig::generate_ephemeral()?);
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;

        let inner = Arc::new(LanNodeInner {
            keys,
            self_membership_id: RwLock::new(self_membership_id),
            authorized_peers: RwLock::new(BTreeMap::new()),
            tls,
            handlers: Arc::new(handlers),
            io_timeout: DEFAULT_LAN_IO_TIMEOUT,
        });

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let worker_inner = Arc::clone(&inner);

        let accept_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            debug!("局域网监听循环收到停机信号，优雅退出");
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, peer_addr)) => {
                                let conn_inner = Arc::clone(&worker_inner);
                                tokio::spawn(async move {
                                    if let Err(err) = handle_inbound_connection(conn_inner, stream, peer_addr).await {
                                        if err.is_security_blocked() {
                                            warn!(peer = %peer_addr, error = %err, "局域网入站连接被安全阻断");
                                        } else {
                                            debug!(peer = %peer_addr, error = %err, "局域网入站连接处理结束");
                                        }
                                    }
                                });
                            }
                            Err(err) => {
                                warn!(error = %err, "局域网 accept 失败");
                            }
                        }
                    }
                }
            }
        });

        info!(addr = %local_addr, "局域网 TLS 1.3 节点已启动");
        Ok(Self {
            inner,
            local_addr,
            shutdown_tx,
            accept_task: RwLock::new(Some(accept_task)),
        })
    }

    /// 返回节点实际绑定的本地监听地址（支持 `0` 端口动态分配）。
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// 更新本机当前有效 `membership_id`（例如退组重建或加入新组后）。
    pub fn set_self_membership_id(&self, membership_id: MembershipId) {
        if let Ok(mut guard) = self.inner.self_membership_id.write() {
            *guard = membership_id;
        }
    }

    /// 登记或更新已授权组成员信息及可选局域网直连地址。
    pub fn upsert_authorized_peer(&self, member: MemberInfo, addr: Option<SocketAddr>) {
        if let Ok(mut guard) = self.inner.authorized_peers.write() {
            let merged_addr =
                addr.or_else(|| guard.get(&member.membership_id).and_then(|p| p.addr));
            guard.insert(
                member.membership_id,
                AuthorizedPeer {
                    member,
                    addr: merged_addr,
                },
            );
        }
    }

    /// 更新已授权成员的局域网候选地址（若该成员未授权则忽略）。
    pub fn update_peer_addr(&self, membership_id: MembershipId, addr: SocketAddr) {
        if let Ok(mut guard) = self.inner.authorized_peers.write() {
            if let Some(entry) = guard.get_mut(&membership_id) {
                entry.addr = Some(addr);
            }
        }
    }

    /// 从本地授权名单移除指定 `membership_id`（撤销后将立即拒绝其后续连接与发送）。
    pub fn remove_authorized_peer(&self, membership_id: &MembershipId) {
        if let Ok(mut guard) = self.inner.authorized_peers.write() {
            guard.remove(membership_id);
        }
    }

    /// 主动向指定已授权目标发送端到端加密信封并等待其签名回执。
    pub async fn send_envelope(
        &self,
        target_membership_id: MembershipId,
        envelope: &EncryptedEnvelope,
    ) -> SendOutcome {
        let mut stream = match self.connect_and_authenticate(target_membership_id).await {
            Ok(s) => s,
            Err(err) => return err.to_send_outcome(),
        };

        let packet = LanWirePacket::Message(WireMessage::Delivery {
            descriptor: envelope.descriptor.clone(),
            ciphertext_body: envelope.ciphertext_body.clone(),
        });

        let io_result: NetResult<LanWirePacket> =
            tokio::time::timeout(self.inner.io_timeout, async {
                write_cbor_frame(&mut stream, &packet).await?;
                read_cbor_frame(&mut stream).await
            })
            .await
            .map_err(|_| NetError::NetworkRetryable("lan_delivery_timeout".to_string()))
            .and_then(|r| r);

        match io_result {
            Ok(LanWirePacket::Message(WireMessage::Receipt(receipt))) => {
                SendOutcome::AcceptedByPeer {
                    route: DeliveryRoute::LanDirect,
                    receipt,
                }
            }
            Ok(LanWirePacket::Message(WireMessage::Error {
                code,
                retryable: false,
                ..
            })) => SendOutcome::SecurityBlocked(code),
            Ok(LanWirePacket::Message(WireMessage::Error {
                code,
                retryable: true,
                ..
            })) => SendOutcome::NetworkRetryable(code),
            Ok(LanWirePacket::AuthReject { code }) => SendOutcome::SecurityBlocked(code),
            Ok(_) => SendOutcome::SecurityBlocked("unexpected_lan_response".to_string()),
            Err(err) => err.to_send_outcome(),
        }
    }

    /// 向多个已授权目标广播不可变签名成员变更记录，返回成功接收的目标数量。
    pub async fn broadcast_membership(
        &self,
        group_id: GroupId,
        targets: &[MembershipId],
        records: &[MembershipRecord],
    ) -> usize {
        let mut delivered = 0usize;
        for &target_id in targets {
            let Ok(mut stream) = self.connect_and_authenticate(target_id).await else {
                continue;
            };
            let packet = LanWirePacket::Message(WireMessage::MembershipSync {
                group_id,
                records: records.to_vec(),
            });
            let res: NetResult<LanWirePacket> =
                tokio::time::timeout(self.inner.io_timeout, async {
                    write_cbor_frame(&mut stream, &packet).await?;
                    read_cbor_frame(&mut stream).await
                })
                .await
                .map_err(|_| NetError::NetworkRetryable("lan_membership_timeout".to_string()))
                .and_then(|r| r);

            if matches!(res, Ok(LanWirePacket::ControlAck { ok: true })) {
                delivered += 1;
            }
        }
        delivered
    }

    /// 向指定已授权目标发送精确任务取消指令，返回是否成功被对端接收。
    pub async fn send_cancel(
        &self,
        target_membership_id: MembershipId,
        cancel: &SignedCancel,
    ) -> bool {
        let Ok(mut stream) = self.connect_and_authenticate(target_membership_id).await else {
            return false;
        };
        let packet = LanWirePacket::Message(WireMessage::Cancel(cancel.clone()));
        let res: NetResult<LanWirePacket> = tokio::time::timeout(self.inner.io_timeout, async {
            write_cbor_frame(&mut stream, &packet).await?;
            read_cbor_frame(&mut stream).await
        })
        .await
        .map_err(|_| NetError::NetworkRetryable("lan_cancel_timeout".to_string()))
        .and_then(|r| r);

        matches!(res, Ok(LanWirePacket::ControlAck { ok: true }))
    }

    /// 优雅关闭局域网监听循环并等待后台任务退出。
    pub async fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        let handle = self.accept_task.write().ok().and_then(|mut g| g.take());
        if let Some(h) = handle {
            let _ = h.await;
        }
    }

    /// 发起 TCP + TLS 1.3 连接，并立刻执行绑定证书指纹的双向 Ed25519 身份认证。
    async fn connect_and_authenticate(
        &self,
        target_membership_id: MembershipId,
    ) -> NetResult<tokio_rustls::client::TlsStream<TcpStream>> {
        let (expected_peer, peer_addr) = {
            let guard = self
                .inner
                .authorized_peers
                .read()
                .map_err(|_| NetError::NetworkRetryable("peer_lock_poisoned".to_string()))?;
            let entry = guard.get(&target_membership_id).ok_or_else(|| {
                NetError::SecurityBlocked("target_not_in_authorized_group".to_string())
            })?;
            let addr = entry
                .addr
                .ok_or_else(|| NetError::NetworkRetryable("lan_peer_addr_unknown".to_string()))?;
            (entry.member.clone(), addr)
        };

        let tcp = tokio::time::timeout(self.inner.io_timeout, TcpStream::connect(peer_addr))
            .await
            .map_err(|_| NetError::NetworkRetryable("lan_tcp_connect_timeout".to_string()))?
            .map_err(|e| NetError::NetworkRetryable(format!("lan_tcp_connect:{}", e.kind())))?;

        let server_name = ServerName::try_from("zclip.local")
            .map_err(|e| NetError::Tls(format!("构造 SNI 失败: {e}")))?
            .to_owned();

        let mut tls_stream = tokio::time::timeout(
            self.inner.io_timeout,
            self.inner.tls.connector.connect(server_name, tcp),
        )
        .await
        .map_err(|_| NetError::NetworkRetryable("lan_tls_handshake_timeout".to_string()))?
        .map_err(|e| NetError::Tls(format!("TLS 1.3 客户端握手失败: {e}")))?;

        // 提取对端 TLS 叶子证书 SHA-256 指纹，与后续双向 Ed25519 签名抄本强绑定。
        let server_cert_digest = {
            let certs =
                tls_stream.get_ref().1.peer_certificates().ok_or_else(|| {
                    NetError::SecurityBlocked("missing_peer_tls_cert".to_string())
                })?;
            let leaf = certs
                .first()
                .ok_or_else(|| NetError::SecurityBlocked("empty_peer_tls_cert".to_string()))?;
            Digest32(sha256(leaf.as_ref()))
        };

        let self_membership_id = *self
            .inner
            .self_membership_id
            .read()
            .map_err(|_| NetError::NetworkRetryable("self_mid_lock_poisoned".to_string()))?;
        let self_device_id = DeviceId(self.inner.keys.device_id());
        let client_nonce = random_bytes::<32>();

        let client_hello = LanAuthHello {
            protocol: PROTOCOL_VERSION.to_string(),
            device_id: self_device_id,
            membership_id: self_membership_id,
            nonce: client_nonce,
        };

        // 1. 发送客户端认证问候并接收服务端证明。
        let server_reply: LanWirePacket = tokio::time::timeout(self.inner.io_timeout, async {
            write_cbor_frame(&mut tls_stream, &LanWirePacket::AuthHello(client_hello)).await?;
            read_cbor_frame(&mut tls_stream).await
        })
        .await
        .map_err(|_| NetError::NetworkRetryable("lan_auth_timeout".to_string()))??;

        let (server_hello, server_proof) = match server_reply {
            LanWirePacket::AuthServerProof { hello, proof } => (hello, proof),
            LanWirePacket::AuthReject { code } => {
                return Err(NetError::SecurityBlocked(format!(
                    "peer_rejected_auth:{code}"
                )));
            }
            _ => {
                return Err(NetError::SecurityBlocked(
                    "unexpected_auth_server_frame".to_string(),
                ));
            }
        };

        // 2. 严格校验对端协议版本、入组身份、设备标识与 Ed25519 签名证明。
        if server_hello.protocol != PROTOCOL_VERSION {
            return Err(NetError::SecurityBlocked(
                "lan_peer_protocol_incompatible".to_string(),
            ));
        }
        if server_hello.membership_id != target_membership_id {
            return Err(NetError::SecurityBlocked(
                "lan_peer_membership_mismatch".to_string(),
            ));
        }
        let expected_device_id = DeviceId(zclip_crypto::identity::derive_device_id(
            &expected_peer.identity.signing_public_key,
        ));
        if server_hello.device_id != expected_device_id
            || expected_peer.device_id() != expected_device_id
        {
            return Err(NetError::SecurityBlocked(
                "lan_peer_device_id_mismatch".to_string(),
            ));
        }

        let transcript = LanAuthTranscript {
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
            "lan-auth",
            "server",
            &transcript,
            &server_proof.signature.0,
        )
        .map_err(|_| NetError::SecurityBlocked("lan_server_signature_invalid".to_string()))?;

        // 3. 发送客户端 Ed25519 签名证明并等待服务端确认。
        let client_sig = sign_canonical(
            &self.inner.keys.signing_key(),
            "lan-auth",
            "client",
            &transcript,
        )?;
        let ack: LanWirePacket = tokio::time::timeout(self.inner.io_timeout, async {
            write_cbor_frame(
                &mut tls_stream,
                &LanWirePacket::AuthClientProof(LanAuthProof {
                    signature: Signature64(client_sig),
                }),
            )
            .await?;
            read_cbor_frame(&mut tls_stream).await
        })
        .await
        .map_err(|_| NetError::NetworkRetryable("lan_auth_ack_timeout".to_string()))??;

        match ack {
            LanWirePacket::AuthOk => Ok(tls_stream),
            LanWirePacket::AuthReject { code } => Err(NetError::SecurityBlocked(format!(
                "peer_rejected_client_proof:{code}"
            ))),
            _ => Err(NetError::SecurityBlocked(
                "unexpected_auth_ack_frame".to_string(),
            )),
        }
    }
}

impl Drop for LanNode {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.accept_task.write().ok().and_then(|mut g| g.take()) {
            handle.abort();
        }
    }
}

/// 处理单条局域网入站 TCP 连接：TLS 1.3 握手 -> 强制双向 Ed25519 认证 -> 派发业务帧。
async fn handle_inbound_connection(
    inner: Arc<LanNodeInner>,
    tcp: TcpStream,
    peer_addr: SocketAddr,
) -> NetResult<()> {
    let mut tls_stream = tokio::time::timeout(inner.io_timeout, inner.tls.acceptor.accept(tcp))
        .await
        .map_err(|_| NetError::NetworkRetryable("lan_inbound_tls_timeout".to_string()))?
        .map_err(|e| NetError::Tls(format!("TLS 1.3 服务端握手失败: {e}")))?;

    // 1. 读取客户端认证问候。
    let first_packet: LanWirePacket =
        tokio::time::timeout(inner.io_timeout, read_cbor_frame(&mut tls_stream))
            .await
            .map_err(|_| NetError::NetworkRetryable("lan_inbound_auth_timeout".to_string()))??;

    let client_hello = match first_packet {
        LanWirePacket::AuthHello(hello) => hello,
        _ => {
            let _ = write_cbor_frame(
                &mut tls_stream,
                &LanWirePacket::AuthReject {
                    code: "expected_auth_hello".to_string(),
                },
            )
            .await;
            return Err(NetError::SecurityBlocked(
                "missing_lan_auth_hello".to_string(),
            ));
        }
    };

    if client_hello.protocol != PROTOCOL_VERSION {
        let _ = write_cbor_frame(
            &mut tls_stream,
            &LanWirePacket::AuthReject {
                code: "protocol_incompatible".to_string(),
            },
        )
        .await;
        return Err(NetError::SecurityBlocked(
            "inbound_protocol_incompatible".to_string(),
        ));
    }

    // 2. 校验对端是否属于本地已授权组成员且公钥派生的 device_id 严格匹配。
    let client_member = {
        let guard = inner
            .authorized_peers
            .read()
            .map_err(|_| NetError::NetworkRetryable("peer_lock_poisoned".to_string()))?;
        guard
            .get(&client_hello.membership_id)
            .map(|p| p.member.clone())
    };
    let Some(client_member) = client_member else {
        let _ = write_cbor_frame(
            &mut tls_stream,
            &LanWirePacket::AuthReject {
                code: "unauthorized_peer".to_string(),
            },
        )
        .await;
        return Err(NetError::SecurityBlocked(format!(
            "unauthorized_inbound_peer:{peer_addr}"
        )));
    };

    let derived_client_id = DeviceId(zclip_crypto::identity::derive_device_id(
        &client_member.identity.signing_public_key,
    ));
    if client_hello.device_id != derived_client_id || client_member.device_id() != derived_client_id
    {
        let _ = write_cbor_frame(
            &mut tls_stream,
            &LanWirePacket::AuthReject {
                code: "device_id_mismatch".to_string(),
            },
        )
        .await;
        return Err(NetError::SecurityBlocked(
            "inbound_device_id_mismatch".to_string(),
        ));
    }

    // 3. 发送服务端问候与 Ed25519 签名证明（绑定服务端 TLS 证书摘要）。
    let self_membership_id = *inner
        .self_membership_id
        .read()
        .map_err(|_| NetError::NetworkRetryable("self_mid_lock_poisoned".to_string()))?;
    let self_device_id = DeviceId(inner.keys.device_id());
    let server_nonce = random_bytes::<32>();

    let server_hello = LanAuthHello {
        protocol: PROTOCOL_VERSION.to_string(),
        device_id: self_device_id,
        membership_id: self_membership_id,
        nonce: server_nonce,
    };
    let transcript = LanAuthTranscript {
        protocol: PROTOCOL_VERSION.to_string(),
        server_cert_digest: inner.tls.server_cert_digest,
        client_device_id: client_hello.device_id,
        client_membership_id: client_hello.membership_id,
        client_nonce: client_hello.nonce,
        server_device_id: self_device_id,
        server_membership_id: self_membership_id,
        server_nonce,
    };

    let server_sig = sign_canonical(&inner.keys.signing_key(), "lan-auth", "server", &transcript)?;
    write_cbor_frame(
        &mut tls_stream,
        &LanWirePacket::AuthServerProof {
            hello: server_hello,
            proof: LanAuthProof {
                signature: Signature64(server_sig),
            },
        },
    )
    .await?;

    // 4. 读取并严格验证客户端 Ed25519 签名证明。
    let client_proof_pkt: LanWirePacket =
        tokio::time::timeout(inner.io_timeout, read_cbor_frame(&mut tls_stream))
            .await
            .map_err(|_| NetError::NetworkRetryable("lan_client_proof_timeout".to_string()))??;

    let client_proof = match client_proof_pkt {
        LanWirePacket::AuthClientProof(proof) => proof,
        _ => {
            let _ = write_cbor_frame(
                &mut tls_stream,
                &LanWirePacket::AuthReject {
                    code: "expected_client_proof".to_string(),
                },
            )
            .await;
            return Err(NetError::SecurityBlocked(
                "missing_client_auth_proof".to_string(),
            ));
        }
    };

    if verify_canonical(
        &client_member.identity.signing_public_key,
        "lan-auth",
        "client",
        &transcript,
        &client_proof.signature.0,
    )
    .is_err()
    {
        let _ = write_cbor_frame(
            &mut tls_stream,
            &LanWirePacket::AuthReject {
                code: "invalid_client_signature".to_string(),
            },
        )
        .await;
        return Err(NetError::SecurityBlocked(
            "invalid_inbound_client_signature".to_string(),
        ));
    }

    write_cbor_frame(&mut tls_stream, &LanWirePacket::AuthOk).await?;

    // 5. 双向认证通过后，读取正式业务帧并派发给注册的同步核心回调。
    let business_pkt: LanWirePacket =
        tokio::time::timeout(inner.io_timeout, read_cbor_frame(&mut tls_stream))
            .await
            .map_err(|_| NetError::NetworkRetryable("lan_business_read_timeout".to_string()))??;

    let LanWirePacket::Message(msg) = business_pkt else {
        return Err(NetError::SecurityBlocked(
            "expected_wire_message_after_auth".to_string(),
        ));
    };

    match msg {
        WireMessage::Delivery {
            descriptor,
            ciphertext_body,
        } => {
            // 校验投递来源身份与当前已认证连接一致，防范组内冒充。
            if descriptor.source_membership_id != client_hello.membership_id
                || descriptor.source_device_id != client_hello.device_id
            {
                let reply = LanWirePacket::Message(WireMessage::Error {
                    code: "source_identity_mismatch".to_string(),
                    retryable: false,
                    event_id: Some(descriptor.event_id),
                    target_membership_id: Some(self_membership_id),
                });
                let _ = write_cbor_frame(&mut tls_stream, &reply).await;
                return Err(NetError::SecurityBlocked(
                    "delivery_source_identity_mismatch".to_string(),
                ));
            }

            let envelope = EncryptedEnvelope {
                descriptor,
                ciphertext_body,
            };
            let reply = match (inner.handlers.on_envelope)(&envelope, false) {
                Ok(receipt) => LanWirePacket::Message(WireMessage::Receipt(receipt)),
                Err(PeerDispatchError::SecurityBlocked(code)) => {
                    LanWirePacket::Message(WireMessage::Error {
                        code,
                        retryable: false,
                        event_id: Some(envelope.descriptor.event_id),
                        target_membership_id: Some(self_membership_id),
                    })
                }
                Err(PeerDispatchError::Retryable(code)) => {
                    LanWirePacket::Message(WireMessage::Error {
                        code,
                        retryable: true,
                        event_id: Some(envelope.descriptor.event_id),
                        target_membership_id: Some(self_membership_id),
                    })
                }
            };
            write_cbor_frame(&mut tls_stream, &reply).await?;
        }
        WireMessage::MembershipSync { group_id, records } => {
            let ok = inner
                .handlers
                .on_membership
                .as_ref()
                .is_some_and(|cb| cb(group_id, &records));
            write_cbor_frame(&mut tls_stream, &LanWirePacket::ControlAck { ok }).await?;
        }
        WireMessage::Cancel(cancel) => {
            let ok = inner
                .handlers
                .on_cancel
                .as_ref()
                .is_some_and(|cb| cb(&cancel));
            write_cbor_frame(&mut tls_stream, &LanWirePacket::ControlAck { ok }).await?;
        }
        WireMessage::Receipt(_) | WireMessage::Error { .. } => {
            write_cbor_frame(&mut tls_stream, &LanWirePacket::ControlAck { ok: true }).await?;
        }
    }

    Ok(())
}

/// 将异步局域网节点 [`LanNode`] 桥接为同步 [`zclip_core::Transport`] trait。
#[derive(Clone)]
pub struct LanTransport {
    node: Arc<LanNode>,
    runtime: Handle,
}

impl LanTransport {
    /// 使用指定局域网节点与 Tokio 运行时句柄构造同步传输适配器。
    pub fn new(node: Arc<LanNode>, runtime: Handle) -> Self {
        Self { node, runtime }
    }

    /// 获取底层 [`LanNode`] 引用。
    pub fn node(&self) -> &Arc<LanNode> {
        &self.node
    }
}

impl Transport for LanTransport {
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

/// 安全地将同步 trait 方法桥接到给定的 Tokio 运行时句柄（避免在多线程 worker 上直接嵌套 `block_on` 崩溃）。
pub(crate) fn block_on_runtime<F>(runtime: &Handle, fut: F) -> F::Output
where
    F: Future,
{
    match Handle::try_current() {
        Ok(current) if current.runtime_flavor() == RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(|| runtime.block_on(fut))
        }
        _ => runtime.block_on(fut),
    }
}
