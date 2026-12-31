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
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64_URL;
use base64::Engine as _;
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, ServerConfig, SignatureScheme};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::{Handle, RuntimeFlavor};
use tokio::sync::{watch, Semaphore};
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
    DeviceId, Digest32, EventId, GroupId, MembershipId, Signature64, PROTOCOL_VERSION,
};
use zclip_protocol::wire::WireMessage;
use zclip_storage::EncryptedFileVault;

use crate::error::{NetError, NetResult};
use crate::pairing::{
    build_pairing_confirm_prompt, create_pairing_hello, invitee_prepare_confirm,
    invitee_verify_accepted, inviter_finalize_membership_add, inviter_verify_confirm_code,
    PairingMessage, PairingSasConfirmCallback,
};

/// 局域网配对邀请码字符串前缀。
pub const LAN_INVITE_PREFIX: &str = "zclip-lan://";

/// 局域网配对邀请默认有效期（5 分钟，单位毫秒）。
pub const DEFAULT_PAIRING_INVITE_TTL_MS: u64 = 5 * 60 * 1000;

/// 局域网配对邀请码结构（可序列化为 `zclip-lan://<base64url>` 在设备间传递）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanInviteCode {
    /// 协议版本（必须为 `zclip/v2`）。
    pub protocol: String,
    /// 邀请方监听的候选局域网地址列表（如 `192.168.1.10:54321`）。
    pub addrs: Vec<String>,
    /// 邀请方设备身份标识（用于被邀请方核验，防止局域网中间人掉包）。
    pub inviter_device_id: DeviceId,
    /// 本次一次性配对会话口令（16 字节随机数）。
    #[serde(with = "serde_bytes")]
    pub invite_token: [u8; 16],
    /// 6 位十进制展示核对码。
    pub short_code: String,
    /// 邀请过期时间戳（Unix 毫秒）。
    pub expires_at_ms: u64,
}

impl LanInviteCode {
    /// 将局域网邀请码编码为紧凑可复制的 `zclip-lan://...` 字符串。
    pub fn encode_string(&self) -> NetResult<String> {
        let mut buf = Vec::new();
        ciborium::into_writer(self, &mut buf)
            .map_err(|e| NetError::Codec(format!("编码局域网邀请码失败: {e}")))?;
        Ok(format!("{LAN_INVITE_PREFIX}{}", BASE64_URL.encode(buf)))
    }

    /// 解析并基础校验 `zclip-lan://...` 邀请码字符串。
    pub fn decode_string(raw: &str) -> NetResult<Self> {
        let trimmed = raw.trim();
        let encoded = trimmed.strip_prefix(LAN_INVITE_PREFIX).ok_or_else(|| {
            NetError::Pairing("邀请码格式错误，必须以 zclip-lan:// 开头".to_string())
        })?;
        let bytes = BASE64_URL
            .decode(encoded)
            .map_err(|e| NetError::Pairing(format!("邀请码 Base64 解码失败: {e}")))?;
        let code: Self = ciborium::from_reader(bytes.as_slice())
            .map_err(|e| NetError::Pairing(format!("邀请码 CBOR 解析失败: {e}")))?;
        if code.protocol != PROTOCOL_VERSION {
            return Err(NetError::SecurityBlocked(format!(
                "邀请码协议版本不兼容: {}",
                code.protocol
            )));
        }
        if code.addrs.is_empty() || code.short_code.len() != 6 {
            return Err(NetError::Pairing(
                "邀请码缺少有效地址或 6 位核对码".to_string(),
            ));
        }
        Ok(code)
    }
}

/// 邀请方完成新成员双签后的持久化回调：由调用方落盘成员记录并返回最新完整组记录列表。
pub type LanPairingAcceptCallback = Arc<
    dyn Fn(
            MembershipRecord,
            MemberInfo,
            Option<SocketAddr>,
        ) -> Result<Vec<MembershipRecord>, String>
        + Send
        + Sync,
>;

/// 被邀请方通过局域网完成双签配对后的结果。
#[derive(Debug, Clone)]
pub struct LanPairingCompleted {
    /// 新分配的本机入组标识。
    pub assigned_membership_id: MembershipId,
    /// 邀请方入组标识。
    pub inviter_membership_id: MembershipId,
    /// 当前同步组完整已签名成员记录（供本机调用 `join_group_with_records`）。
    pub group_records: Vec<MembershipRecord>,
    /// 本次配对实际连通的邀请方局域网地址。
    pub inviter_addr: SocketAddr,
}

/// 邀请方内存中保存的一次性限时配对窗口。
struct ActiveLanInvite {
    invite_token: [u8; 16],
    short_code: String,
    group_id: GroupId,
    inviter_display_name: String,
    deps: Vec<Digest32>,
    expires_at_ms: u64,
    /// 原子预占标记，防止多个并发入站配对请求在 TOCTOU 窗口内同时复用同一一次性邀请。
    in_use: bool,
    on_confirm: Option<PairingSasConfirmCallback>,
    on_accepted: LanPairingAcceptCallback,
}

/// 判断给定 IP 是否属于 mDNS / 局域网探测应过滤的不可用或虚拟接口地址。
///
/// 过滤链路本地（`169.254.0.0/16`、`fe80::/10`）、回环、未指定、组播、广播以及常见虚拟 TUN/代理网段
/// （如 `198.18.0.0/15`、`100.64.0.0/10`）。
pub(crate) fn is_filtered_lan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            let is_benchmark_or_tun = octets[0] == 198 && (octets[1] & 0xfe) == 18;
            let is_cgnat_overlay = octets[0] == 100 && (octets[1] & 0xc0) == 64;
            v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_documentation()
                || is_benchmark_or_tun
                || is_cgnat_overlay
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            v6.is_unspecified() || v6.is_loopback() || v6.is_multicast() || is_link_local
        }
    }
}

/// 计算局域网候选 IP 的优先级权重（数值越小优先级越高）。
///
/// 优先顺序：`192.168.x.x` > `10.x.x.x` > `172.16-31.x.x`（非默认 Docker 桥 `172.17.x.x`）>
/// `172.17.x.x` > 其他可用 IPv4 > 可用 IPv6。
fn lan_ip_priority(ip: IpAddr) -> u8 {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            if o[0] == 192 && o[1] == 168 {
                0
            } else if o[0] == 10 {
                1
            } else if o[0] == 172 && (16..=31).contains(&o[1]) {
                if o[1] == 17 {
                    3
                } else {
                    2
                }
            } else {
                4
            }
        }
        IpAddr::V6(_) => 5,
    }
}

/// 过滤并按局域网私网 IPv4 优先规则排序去重候选地址列表（供 mDNS 发现与多网卡回退复用）。
pub fn filter_and_sort_lan_addrs(addrs: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut filtered: Vec<SocketAddr> = addrs
        .iter()
        .copied()
        .filter(|addr| addr.port() > 0 && !is_filtered_lan_ip(addr.ip()))
        .collect();
    filtered.sort_by(|a, b| {
        lan_ip_priority(a.ip())
            .cmp(&lan_ip_priority(b.ip()))
            .then_with(|| a.to_string().cmp(&b.to_string()))
    });
    filtered.dedup();
    filtered
}

/// 探测本机优先局域网 IPv4 地址（零外部依赖，跨 macOS/Windows/Linux 通用）。
///
/// 覆盖 `192.0.2.1`、`10.255.255.1`、`172.16.0.1` 与 `192.168.1.1` 路由探测，
/// 过滤回环/链路本地/虚拟 TUN 地址并按私网局域网优先级排序；仅在完全无非回环地址时回退 `127.0.0.1`。
pub fn detect_local_lan_ipv4_addrs() -> Vec<Ipv4Addr> {
    let mut addrs = Vec::new();
    for target in [
        "192.0.2.1:80",
        "10.255.255.1:80",
        "172.16.0.1:80",
        "192.168.1.1:80",
    ] {
        if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
            if sock.connect(target).is_ok() {
                if let Ok(SocketAddr::V4(v4)) = sock.local_addr() {
                    let ip = *v4.ip();
                    if !is_filtered_lan_ip(IpAddr::V4(ip)) && !addrs.contains(&ip) {
                        addrs.push(ip);
                    }
                }
            }
        }
    }
    addrs.sort_by_key(|ip| lan_ip_priority(IpAddr::V4(*ip)));
    if addrs.is_empty() {
        addrs.push(Ipv4Addr::LOCALHOST);
    }
    addrs
}

/// 局域网 mDNS 服务类型标识。
pub const MDNS_SERVICE_TYPE: &str = "_zclip._tcp.local.";

/// 局域网帧协议单帧硬上限（34 MiB，涵盖 32 MiB 密文与 CBOR 描述符开销，防范畸形大包 OOM）。
pub const MAX_LAN_FRAME_BYTES: usize = 34 * 1024 * 1024;

/// 认证完成前与配对握手期间的严格单帧长度上限（64 KiB），防止未认证攻击者发 4 字节触发大内存预分配 DoS。
pub const MAX_PRE_AUTH_FRAME_BYTES: usize = 64 * 1024;

/// 入站并发连接信号量上限，防止连接洪泛导致内存与文件描述符耗尽。
pub const MAX_INBOUND_CONNECTIONS: usize = 64;

/// 单对端在局域网路由表中保留的最多候选地址数量。
const MAX_LAN_PEER_ADDRS: usize = 4;

/// 多候选局域网地址逐一尝试连接时的单地址短超时（3 秒）。
const LAN_CANDIDATE_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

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
    /// 已注册的本机广播元数据：`(device_id, port, fullname)`，供切网或唤醒后刷新广播地址。
    registered_service: RwLock<Option<(DeviceId, u16, String)>>,
    browse_thread: RwLock<Option<std::thread::JoinHandle<()>>>,
    /// 幂等关闭标记，防止 `Drop` 与显式 `shutdown()` 重复关闭 mDNS 守护线程。
    shutdown_done: AtomicBool,
}

impl LanDiscovery {
    /// 创建 mDNS 发现服务实例。
    pub fn new() -> NetResult<Self> {
        let daemon = ServiceDaemon::new().map_err(|e| NetError::Mdns(e.to_string()))?;
        // 仅在 IPv4 局域网接口收发组播，避免虚拟网卡（utun/awdl）缺少 IPv6 组播路由时产生刷屏报错。
        let _ = daemon.disable_interface(mdns_sd::IfKind::IPv6);
        Ok(Self {
            daemon,
            peers: Arc::new(RwLock::new(HashMap::new())),
            registered_service: RwLock::new(None),
            browse_thread: RwLock::new(None),
            shutdown_done: AtomicBool::new(false),
        })
    }

    /// 计算设备标识用于 mDNS TXT 广播的 16 字符短指纹（不暴露完整身份或敏感字段）。
    pub fn device_short_fingerprint(device_id: &DeviceId) -> String {
        hex::encode(&device_id.as_bytes()[..8])
    }

    /// 按当前最新有效局域网 IPv4 地址集合构造并注册本机 mDNS 服务记录。
    fn register_service_with_current_addrs(
        &self,
        device_id: &DeviceId,
        port: u16,
    ) -> NetResult<String> {
        let short_fp = Self::device_short_fingerprint(device_id);
        let instance_name = format!("zclip-{short_fp}");
        let host_name = format!("{instance_name}.local.");
        let properties = [("did", short_fp.as_str()), ("ver", PROTOCOL_VERSION)];

        let valid_ips: Vec<IpAddr> = detect_local_lan_ipv4_addrs()
            .into_iter()
            .filter(|ip| !is_filtered_lan_ip(IpAddr::V4(*ip)))
            .map(IpAddr::V4)
            .collect();

        let service_info = if valid_ips.is_empty() {
            ServiceInfo::new(
                MDNS_SERVICE_TYPE,
                &instance_name,
                &host_name,
                "",
                port,
                &properties[..],
            )
            .map_err(|e| NetError::Mdns(format!("构造 mDNS ServiceInfo 失败: {e}")))?
            .enable_addr_auto()
        } else {
            ServiceInfo::new(
                MDNS_SERVICE_TYPE,
                &instance_name,
                &host_name,
                valid_ips.as_slice(),
                port,
                &properties[..],
            )
            .map_err(|e| NetError::Mdns(format!("构造 mDNS ServiceInfo 失败: {e}")))?
        };

        let fullname = service_info.get_fullname().to_string();
        self.daemon
            .register(service_info)
            .map_err(|e| NetError::Mdns(format!("注册 mDNS 广播失败: {e}")))?;

        Ok(fullname)
    }

    /// 在局域网广播本机的 `_zclip._tcp.local.` 服务（TXT 仅携带 `did` 短指纹与 `ver=zclip/v2`）。
    pub fn advertise(&self, device_id: &DeviceId, port: u16) -> NetResult<String> {
        let fullname = self.register_service_with_current_addrs(device_id, port)?;
        *self
            .registered_service
            .write()
            .expect("mDNS 注册信息写锁异常") = Some((*device_id, port, fullname.clone()));
        info!(
            fingerprint = %Self::device_short_fingerprint(device_id),
            port,
            "已启动局域网 mDNS 服务广播"
        );
        Ok(fullname)
    }

    /// 切网或系统唤醒后，按最新本机局域网 IPv4 地址重新注册并刷新 mDNS 广播，防止旧 IP 卡死发现。
    ///
    /// 若尚未开启过 mDNS 广播，则幂等返回 `Ok(())`。
    pub fn refresh_local_broadcast(&self) -> NetResult<()> {
        let current = self
            .registered_service
            .read()
            .map_err(|_| NetError::Mdns("mDNS 注册信息读锁异常".to_string()))?
            .clone();
        let Some((device_id, port, old_fullname)) = current else {
            return Ok(());
        };

        if let Ok(rx) = self.daemon.unregister(&old_fullname) {
            let _ = rx.recv_timeout(Duration::from_millis(300));
        }
        let fullname = self.register_service_with_current_addrs(&device_id, port)?;
        *self
            .registered_service
            .write()
            .map_err(|_| NetError::Mdns("mDNS 注册信息写锁异常".to_string()))? =
            Some((device_id, port, fullname));
        info!(
            fingerprint = %Self::device_short_fingerprint(&device_id),
            port,
            "已按最新本机局域网 IPv4 地址刷新 mDNS 广播"
        );
        Ok(())
    }

    /// 开始浏览局域网内 `_zclip._tcp.local.` 候选节点并实时更新候选表（幂等复用，杜绝重复启动泄漏线程）。
    pub fn start_browsing(&self) -> NetResult<()> {
        let mut thread_guard = self
            .browse_thread
            .write()
            .map_err(|_| NetError::Mdns("mDNS 线程句柄写锁异常".to_string()))?;

        // 若已有活跃浏览线程则幂等复用；若旧线程已退出则先回收句柄再重启。
        if let Some(existing) = thread_guard.as_ref() {
            if !existing.is_finished() {
                return Ok(());
            }
        }
        if let Some(finished) = thread_guard.take() {
            let _ = finished.join();
        }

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
                            let raw_addrs: Vec<SocketAddr> = info
                                .get_addresses()
                                .iter()
                                .map(|ip| SocketAddr::new(*ip, port))
                                .collect();
                            let addresses = filter_and_sort_lan_addrs(&raw_addrs);
                            if addresses.is_empty() {
                                debug!(fullname = %info.get_fullname(), "过滤后无可用局域网地址，忽略该 mDNS 节点");
                                continue;
                            }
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

        *thread_guard = Some(handle);
        Ok(())
    }

    /// 返回当前已发现的局域网候选地址列表（仅供连接探测，不代表信任）。
    pub fn discovered_peers(&self) -> Vec<DiscoveredPeer> {
        self.peers
            .read()
            .map(|g| g.values().cloned().collect())
            .unwrap_or_default()
    }

    /// 停止广播与浏览并幂等等待 mDNS 守护线程平滑退出，避免通道提前释放引发噪声报错。
    pub fn shutdown(&self) {
        if self.shutdown_done.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Some((_, _, fullname)) = self
            .registered_service
            .write()
            .ok()
            .and_then(|mut g| g.take())
        {
            if let Ok(rx) = self.daemon.unregister(&fullname) {
                let _ = rx.recv_timeout(Duration::from_millis(300));
            }
        }
        let _ = self.daemon.stop_browse(MDNS_SERVICE_TYPE);
        if let Ok(rx) = self.daemon.shutdown() {
            let _ = rx.recv_timeout(Duration::from_millis(500));
        }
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
pub(crate) struct EphemeralSelfSignedVerifier {
    provider: Arc<CryptoProvider>,
}

impl EphemeralSelfSignedVerifier {
    /// 使用指定的 `rustls` 密码学后端构造一次性自签证书验证器。
    pub(crate) fn new(provider: Arc<CryptoProvider>) -> Self {
        Self { provider }
    }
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
    /// 被邀请方发起的限时局域网配对接入请求。
    PairBegin {
        protocol: String,
        #[serde(with = "serde_bytes")]
        invite_token: [u8; 16],
        short_code: String,
        peer_listen_port: u16,
    },
    /// 局域网 TLS 1.3 隧道内的配对协商消息帧。
    PairFrame(PairingMessage),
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

/// 带超时保护地写入单个 CBOR 帧，防止慢读/零窗口攻击永久挂起入站协程。
pub(crate) async fn write_cbor_frame_with_timeout<W, T>(
    writer: &mut W,
    value: &T,
    timeout: Duration,
) -> NetResult<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    tokio::time::timeout(timeout, write_cbor_frame(writer, value))
        .await
        .map_err(|_| NetError::NetworkRetryable("cbor_write_timeout".to_string()))?
}

/// 从异步流按 `[len: u32 BE][cbor(value)]` 读取单帧，在内存分配前严格校验给定上限 `max_len`（最高不超过 34 MiB）。
pub async fn read_cbor_frame_with_limit<R, T>(reader: &mut R, max_len: usize) -> NetResult<T>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let effective_max = max_len.min(MAX_LAN_FRAME_BYTES);
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let frame_len = u32::from_be_bytes(len_buf) as usize;

    if frame_len == 0 || frame_len > effective_max {
        return Err(NetError::FrameTooLarge {
            actual: frame_len,
            max: effective_max,
        });
    }

    let mut payload = vec![0u8; frame_len];
    reader.read_exact(&mut payload).await?;

    let decoded: T = ciborium::from_reader(payload.as_slice())
        .map_err(|e| NetError::Codec(format!("CBOR 帧解码失败: {e}")))?;
    Ok(decoded)
}

/// 从异步流按 `[len: u32 BE][cbor(value)]` 读取单帧，分配前严格校验 34 MiB 硬上限防范 OOM。
pub async fn read_cbor_frame<R, T>(reader: &mut R) -> NetResult<T>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    read_cbor_frame_with_limit(reader, MAX_LAN_FRAME_BYTES).await
}

/// 流式文件分块拉取处理回调：给定 `(event_id, file_index, chunk_index, expected_digest)` 返回加密分块密文。
pub type FileChunkRequestHandler =
    Arc<dyn Fn(EventId, u32, u32, Digest32) -> Result<Vec<u8>, (String, String)> + Send + Sync>;

/// 将本地 [`EncryptedFileVault`] 封装为可直接挂载到局域网 / P2P 节点的 [`FileChunkRequestHandler`]。
pub fn file_chunk_handler_from_vault(vault: Arc<EncryptedFileVault>) -> FileChunkRequestHandler {
    Arc::new(
        move |_event_id, _file_index, _chunk_index, expected_digest| {
            if !vault.has_chunk(&expected_digest) {
                return Err((
                    "chunk_not_found".to_string(),
                    "本地密文仓未找到请求的文件分块".to_string(),
                ));
            }
            vault.read_chunk(&expected_digest).map_err(|_| {
                (
                    "chunk_corrupted".to_string(),
                    "本地密文分块完整性校验失败".to_string(),
                )
            })
        },
    )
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
    /// 处理入站流式文件分块拉取请求（可选）。
    pub on_file_chunk_request: Option<FileChunkRequestHandler>,
}

impl Default for LanHandlers {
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

/// 本地已授权组成员的局域网路由记录（最多保留 4 个候选地址以支持多网卡快速回退）。
#[derive(Debug, Clone)]
struct AuthorizedPeer {
    member: MemberInfo,
    addrs: Vec<SocketAddr>,
}

/// 局域网节点内部共享上下文。
struct LanNodeInner {
    keys: Arc<DeviceKeyMaterial>,
    self_membership_id: RwLock<MembershipId>,
    authorized_peers: RwLock<BTreeMap<MembershipId, AuthorizedPeer>>,
    active_invite: RwLock<Option<ActiveLanInvite>>,
    tls: Arc<LanTlsConfig>,
    handlers: Arc<LanHandlers>,
    io_timeout: Duration,
    inbound_semaphore: Arc<Semaphore>,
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
            active_invite: RwLock::new(None),
            tls,
            handlers: Arc::new(handlers),
            io_timeout: DEFAULT_LAN_IO_TIMEOUT,
            inbound_semaphore: Arc::new(Semaphore::new(MAX_INBOUND_CONNECTIONS)),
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
                                let Ok(permit) = worker_inner.inbound_semaphore.clone().try_acquire_owned() else {
                                    warn!(peer = %peer_addr, limit = MAX_INBOUND_CONNECTIONS, "局域网入站并发连接数达到上限，立即拒绝新连接");
                                    drop(stream);
                                    continue;
                                };
                                let conn_inner = Arc::clone(&worker_inner);
                                tokio::spawn(async move {
                                    let _permit = permit;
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
            let mut merged_addrs = guard
                .get(&member.membership_id)
                .map(|p| p.addrs.clone())
                .unwrap_or_default();
            if let Some(new_addr) = addr {
                if new_addr.port() > 0 {
                    merged_addrs.retain(|a| *a != new_addr);
                    merged_addrs.insert(0, new_addr);
                    merged_addrs.truncate(MAX_LAN_PEER_ADDRS);
                }
            }
            guard.insert(
                member.membership_id,
                AuthorizedPeer {
                    member,
                    addrs: merged_addrs,
                },
            );
        }
    }

    /// 更新已授权成员的单一局域网候选地址（替换原有列表；若该成员未授权则忽略）。
    pub fn update_peer_addr(&self, membership_id: MembershipId, addr: SocketAddr) {
        if let Ok(mut guard) = self.inner.authorized_peers.write() {
            if let Some(entry) = guard.get_mut(&membership_id) {
                if addr.port() > 0 {
                    entry.addrs = vec![addr];
                } else {
                    entry.addrs.clear();
                }
            }
        }
    }

    /// 批量更新已授权成员的局域网候选地址列表（最多保留 4 个去重候选，直连失败时依次短超时回退）。
    pub fn update_peer_addrs(&self, membership_id: MembershipId, addrs: Vec<SocketAddr>) {
        if let Ok(mut guard) = self.inner.authorized_peers.write() {
            if let Some(entry) = guard.get_mut(&membership_id) {
                let mut deduped = Vec::with_capacity(MAX_LAN_PEER_ADDRS);
                for addr in addrs {
                    if addr.port() > 0 && !deduped.contains(&addr) {
                        deduped.push(addr);
                        if deduped.len() >= MAX_LAN_PEER_ADDRS {
                            break;
                        }
                    }
                }
                entry.addrs = deduped;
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

    /// 通过局域网 TLS 1.3 + 双向 Ed25519 通道流式拉取单个加密文件分块，强制校验密文 SHA-256 摘要。
    pub async fn fetch_file_chunk(
        &self,
        target_membership_id: MembershipId,
        event_id: EventId,
        file_index: u32,
        chunk_index: u32,
        expected_digest: Digest32,
    ) -> NetResult<Vec<u8>> {
        let mut stream = self.connect_and_authenticate(target_membership_id).await?;
        let req = LanWirePacket::Message(WireMessage::FileChunkRequest {
            event_id,
            file_index,
            chunk_index,
            ciphertext_digest: expected_digest,
        });

        let reply: LanWirePacket = tokio::time::timeout(self.inner.io_timeout, async {
            write_cbor_frame(&mut stream, &req).await?;
            read_cbor_frame(&mut stream).await
        })
        .await
        .map_err(|_| NetError::NetworkRetryable("lan_file_chunk_timeout".to_string()))??;

        match reply {
            LanWirePacket::Message(WireMessage::FileChunkResponse {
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
                        "lan_file_chunk_metadata_mismatch".to_string(),
                    ));
                }
                // 安全红线：强制校验拉取回来的加密分块 SHA-256 摘要，防中间人或损坏数据写入密文仓。
                if sha256(&ciphertext_body) != expected_digest.0 {
                    return Err(NetError::SecurityBlocked(
                        "lan_file_chunk_digest_mismatch".to_string(),
                    ));
                }
                Ok(ciphertext_body)
            }
            LanWirePacket::Message(WireMessage::FileChunkError { code, message, .. }) => {
                if code == "access_denied" {
                    Err(NetError::SecurityBlocked(format!(
                        "lan_file_chunk_denied:{message}"
                    )))
                } else {
                    Err(NetError::NetworkRetryable(format!(
                        "lan_file_chunk_error:{code}"
                    )))
                }
            }
            LanWirePacket::AuthReject { code } => Err(NetError::SecurityBlocked(code)),
            _ => Err(NetError::SecurityBlocked(
                "unexpected_lan_file_chunk_response".to_string(),
            )),
        }
    }

    /// 开启限时一次性局域网配对邀请窗口（兼容入口，不挂载 SAS 人工确认回调），返回可分享给新设备的 [`LanInviteCode`]。
    #[allow(clippy::too_many_arguments)]
    pub fn open_pairing_invite(
        &self,
        group_id: GroupId,
        inviter_display_name: impl Into<String>,
        deps: Vec<Digest32>,
        advertised_addrs: Option<Vec<SocketAddr>>,
        ttl_ms: u64,
        on_accepted: LanPairingAcceptCallback,
    ) -> NetResult<LanInviteCode> {
        self.open_pairing_invite_with_confirm(
            group_id,
            inviter_display_name,
            deps,
            advertised_addrs,
            ttl_ms,
            None,
            on_accepted,
        )
    }

    /// 开启限时一次性局域网配对邀请窗口（支持 6 位 SAS 核对码异步人工确认回调），返回 [`LanInviteCode`]。
    #[allow(clippy::too_many_arguments)]
    pub fn open_pairing_invite_with_confirm(
        &self,
        group_id: GroupId,
        inviter_display_name: impl Into<String>,
        deps: Vec<Digest32>,
        advertised_addrs: Option<Vec<SocketAddr>>,
        ttl_ms: u64,
        on_confirm: Option<PairingSasConfirmCallback>,
        on_accepted: LanPairingAcceptCallback,
    ) -> NetResult<LanInviteCode> {
        let now_ms = current_unix_ms();
        let ttl = ttl_ms.clamp(10_000, 15 * 60 * 1000);
        let expires_at_ms = now_ms.saturating_add(ttl);
        let invite_token = random_bytes::<16>();
        let short_raw = u32::from_be_bytes([
            invite_token[0],
            invite_token[1],
            invite_token[2],
            invite_token[3],
        ]) % 1_000_000;
        let short_code = format!("{short_raw:06}");

        let port = self.local_addr.port();
        let addr_strings: Vec<String> = match advertised_addrs {
            Some(list) if !list.is_empty() => list.into_iter().map(|a| a.to_string()).collect(),
            _ => {
                if self.local_addr.ip().is_unspecified() {
                    detect_local_lan_ipv4_addrs()
                        .into_iter()
                        .map(|ip| SocketAddr::new(IpAddr::V4(ip), port).to_string())
                        .collect()
                } else {
                    vec![self.local_addr.to_string()]
                }
            }
        };

        let active = ActiveLanInvite {
            invite_token,
            short_code: short_code.clone(),
            group_id,
            inviter_display_name: inviter_display_name.into(),
            deps,
            expires_at_ms,
            in_use: false,
            on_confirm,
            on_accepted,
        };
        *self
            .inner
            .active_invite
            .write()
            .map_err(|_| NetError::NetworkRetryable("invite_lock_poisoned".to_string()))? =
            Some(active);

        Ok(LanInviteCode {
            protocol: PROTOCOL_VERSION.to_string(),
            addrs: addr_strings,
            inviter_device_id: DeviceId(self.inner.keys.device_id()),
            invite_token,
            short_code,
            expires_at_ms,
        })
    }

    /// 取消当前未使用的局域网配对邀请窗口。
    pub fn cancel_pairing_invite(&self) {
        if let Ok(mut guard) = self.inner.active_invite.write() {
            *guard = None;
        }
    }

    /// 被邀请方凭借邀请码通过局域网 TLS 1.3 完成双签配对入组。
    pub async fn pair_with_lan_invite(
        &self,
        invite: &LanInviteCode,
        invitee_display_name: &str,
    ) -> NetResult<LanPairingCompleted> {
        if invite.protocol != PROTOCOL_VERSION {
            return Err(NetError::SecurityBlocked(
                "lan_invite_protocol_incompatible".to_string(),
            ));
        }
        let now_ms = current_unix_ms();
        if now_ms > invite.expires_at_ms {
            return Err(NetError::Pairing("局域网配对邀请码已过期".to_string()));
        }

        // 依次尝试候选局域网地址建立 TCP + TLS 1.3 连接（多候选缩短单地址连接超时至 3 秒快速回退）。
        let per_addr_timeout = if invite.addrs.len() > 1 {
            self.inner.io_timeout.min(LAN_CANDIDATE_CONNECT_TIMEOUT)
        } else {
            self.inner.io_timeout
        };
        let mut last_err = NetError::NetworkRetryable("lan_invite_no_reachable_addr".to_string());
        let mut connected: Option<(tokio_rustls::client::TlsStream<TcpStream>, SocketAddr)> = None;
        for raw_addr in &invite.addrs {
            let Ok(addr) = raw_addr.parse::<SocketAddr>() else {
                continue;
            };
            match tokio::time::timeout(per_addr_timeout, TcpStream::connect(addr)).await {
                Ok(Ok(tcp)) => {
                    let server_name = ServerName::try_from("zclip.local")
                        .map_err(|e| NetError::Tls(format!("构造 SNI 失败: {e}")))?
                        .to_owned();
                    match tokio::time::timeout(
                        per_addr_timeout,
                        self.inner.tls.connector.connect(server_name, tcp),
                    )
                    .await
                    {
                        Ok(Ok(tls)) => {
                            connected = Some((tls, addr));
                            break;
                        }
                        Ok(Err(e)) => last_err = NetError::Tls(format!("TLS 握手失败: {e}")),
                        Err(_) => {
                            last_err =
                                NetError::NetworkRetryable("lan_pairing_tls_timeout".to_string())
                        }
                    }
                }
                Ok(Err(e)) => {
                    last_err = NetError::NetworkRetryable(format!("lan_pair_connect:{}", e.kind()))
                }
                Err(_) => {
                    last_err = NetError::NetworkRetryable("lan_pair_connect_timeout".to_string())
                }
            }
        }

        let (mut tls_stream, inviter_addr) = connected.ok_or(last_err)?;

        // 1. 发送 PairBegin 并接收邀请方的 PairingMessage::Hello（配对阶段严格 64 KiB 帧上限）。
        let first_reply: LanWirePacket = tokio::time::timeout(self.inner.io_timeout, async {
            write_cbor_frame(
                &mut tls_stream,
                &LanWirePacket::PairBegin {
                    protocol: PROTOCOL_VERSION.to_string(),
                    invite_token: invite.invite_token,
                    short_code: invite.short_code.clone(),
                    peer_listen_port: self.local_addr.port(),
                },
            )
            .await?;
            read_cbor_frame_with_limit(&mut tls_stream, MAX_PRE_AUTH_FRAME_BYTES).await
        })
        .await
        .map_err(|_| NetError::NetworkRetryable("lan_pairing_hello_timeout".to_string()))??;

        let hello_msg = match first_reply {
            LanWirePacket::PairFrame(msg @ PairingMessage::Hello { .. }) => msg,
            LanWirePacket::AuthReject { code } => {
                return Err(NetError::SecurityBlocked(format!(
                    "lan_pairing_rejected:{code}"
                )));
            }
            _ => {
                return Err(NetError::SecurityBlocked(
                    "unexpected_lan_pairing_hello".to_string(),
                ));
            }
        };

        // 2. 强绑定校验邀请方 device_id 与邀请码声明一致，杜绝局域网中间人掉包。
        let (session_id, expected_group_id, inviter_membership_id) = match &hello_msg {
            PairingMessage::Hello {
                session_id,
                group_id,
                inviter_identity,
                inviter_membership_id,
                ..
            } => {
                if DeviceId(inviter_identity.device_id) != invite.inviter_device_id {
                    return Err(NetError::SecurityBlocked(
                        "lan_pairing_inviter_device_id_mismatch".to_string(),
                    ));
                }
                (*session_id, *group_id, *inviter_membership_id)
            }
            _ => unreachable!(),
        };

        // 3. 构造并回传被邀请方签名 Confirm，等待邀请方双签 Accepted。
        let (confirm_msg, _sas_code) = invitee_prepare_confirm(
            &hello_msg,
            &self.inner.keys,
            invitee_display_name,
            current_unix_ms(),
        )?;
        let expected_membership_id = match &confirm_msg {
            PairingMessage::Confirm { membership_id, .. } => *membership_id,
            _ => unreachable!(),
        };

        // 等待邀请方人工核对 SAS 核对码并返回 Accepted（按邀请剩余 TTL 宽限，上限 60 秒）。
        let remaining_ttl =
            Duration::from_millis(invite.expires_at_ms.saturating_sub(current_unix_ms()));
        let accept_wait_timeout = remaining_ttl
            .min(Duration::from_secs(60))
            .max(self.inner.io_timeout);

        let final_reply: LanWirePacket = tokio::time::timeout(accept_wait_timeout, async {
            write_cbor_frame_with_timeout(
                &mut tls_stream,
                &LanWirePacket::PairFrame(confirm_msg),
                self.inner.io_timeout,
            )
            .await?;
            read_cbor_frame_with_limit(&mut tls_stream, MAX_PRE_AUTH_FRAME_BYTES).await
        })
        .await
        .map_err(|_| NetError::NetworkRetryable("lan_pairing_accept_timeout".to_string()))??;

        let accepted_msg = match final_reply {
            LanWirePacket::PairFrame(msg @ PairingMessage::Accepted { .. }) => msg,
            LanWirePacket::PairFrame(PairingMessage::Rejected { reason, .. }) => {
                return Err(NetError::SecurityBlocked(format!(
                    "lan_pairing_rejected:{reason}"
                )));
            }
            LanWirePacket::AuthReject { code } => {
                return Err(NetError::SecurityBlocked(format!(
                    "lan_pairing_rejected:{code}"
                )));
            }
            _ => {
                return Err(NetError::SecurityBlocked(
                    "unexpected_lan_pairing_final_frame".to_string(),
                ));
            }
        };

        let (verified_add, group_records) = invitee_verify_accepted(
            &accepted_msg,
            &session_id,
            expected_group_id,
            expected_membership_id,
        )?;
        if verified_add.subject.device_id != self.inner.keys.device_id() {
            return Err(NetError::SecurityBlocked(
                "lan_pairing_subject_device_id_mismatch".to_string(),
            ));
        }

        Ok(LanPairingCompleted {
            assigned_membership_id: verified_add.membership_id,
            inviter_membership_id,
            group_records,
            inviter_addr,
        })
    }

    /// 优雅关闭局域网监听循环并等待后台任务退出。
    pub async fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        let handle = self.accept_task.write().ok().and_then(|mut g| g.take());
        if let Some(h) = handle {
            let _ = h.await;
        }
    }

    /// 发起 TCP + TLS 1.3 连接（支持多候选地址 3 秒短超时依次回退），并立刻执行绑定证书指纹的双向 Ed25519 身份认证。
    async fn connect_and_authenticate(
        &self,
        target_membership_id: MembershipId,
    ) -> NetResult<tokio_rustls::client::TlsStream<TcpStream>> {
        let (expected_peer, peer_addrs) = {
            let guard = self
                .inner
                .authorized_peers
                .read()
                .map_err(|_| NetError::NetworkRetryable("peer_lock_poisoned".to_string()))?;
            let entry = guard.get(&target_membership_id).ok_or_else(|| {
                NetError::SecurityBlocked("target_not_in_authorized_group".to_string())
            })?;
            if entry.addrs.is_empty() {
                return Err(NetError::NetworkRetryable(
                    "lan_peer_addr_unknown".to_string(),
                ));
            }
            (entry.member.clone(), entry.addrs.clone())
        };

        let connect_timeout = if peer_addrs.len() > 1 {
            self.inner.io_timeout.min(LAN_CANDIDATE_CONNECT_TIMEOUT)
        } else {
            self.inner.io_timeout
        };
        let mut last_err = NetError::NetworkRetryable("lan_peer_addr_unknown".to_string());
        let mut connected: Option<(tokio_rustls::client::TlsStream<TcpStream>, SocketAddr)> = None;

        for peer_addr in &peer_addrs {
            let tcp = match tokio::time::timeout(connect_timeout, TcpStream::connect(*peer_addr))
                .await
            {
                Ok(Ok(stream)) => stream,
                Ok(Err(e)) => {
                    last_err = NetError::NetworkRetryable(format!("lan_tcp_connect:{}", e.kind()));
                    continue;
                }
                Err(_) => {
                    last_err = NetError::NetworkRetryable("lan_tcp_connect_timeout".to_string());
                    continue;
                }
            };

            let server_name = ServerName::try_from("zclip.local")
                .map_err(|e| NetError::Tls(format!("构造 SNI 失败: {e}")))?
                .to_owned();

            match tokio::time::timeout(
                connect_timeout,
                self.inner.tls.connector.connect(server_name, tcp),
            )
            .await
            {
                Ok(Ok(tls_stream)) => {
                    connected = Some((tls_stream, *peer_addr));
                    break;
                }
                Ok(Err(e)) => {
                    last_err = NetError::Tls(format!("TLS 1.3 客户端握手失败: {e}"));
                }
                Err(_) => {
                    last_err = NetError::NetworkRetryable("lan_tls_handshake_timeout".to_string());
                }
            }
        }

        let (mut tls_stream, winning_addr) = connected.ok_or(last_err)?;

        // 将本次成功连通的地址提升到首位，后续请求无需再撞失效网卡地址。
        if peer_addrs.first() != Some(&winning_addr) {
            if let Ok(mut guard) = self.inner.authorized_peers.write() {
                if let Some(entry) = guard.get_mut(&target_membership_id) {
                    if let Some(pos) = entry.addrs.iter().position(|a| *a == winning_addr) {
                        entry.addrs.remove(pos);
                        entry.addrs.insert(0, winning_addr);
                    }
                }
            }
        }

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

        // 1. 发送客户端认证问候并接收服务端证明（认证阶段严格 64 KiB 帧上限）。
        let server_reply: LanWirePacket = tokio::time::timeout(self.inner.io_timeout, async {
            write_cbor_frame(&mut tls_stream, &LanWirePacket::AuthHello(client_hello)).await?;
            read_cbor_frame_with_limit(&mut tls_stream, MAX_PRE_AUTH_FRAME_BYTES).await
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
            read_cbor_frame_with_limit(&mut tls_stream, MAX_PRE_AUTH_FRAME_BYTES).await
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
    let reject_timeout = inner.io_timeout.min(Duration::from_secs(2));
    let mut tls_stream = tokio::time::timeout(inner.io_timeout, inner.tls.acceptor.accept(tcp))
        .await
        .map_err(|_| NetError::NetworkRetryable("lan_inbound_tls_timeout".to_string()))?
        .map_err(|e| NetError::Tls(format!("TLS 1.3 服务端握手失败: {e}")))?;

    // 1. 读取客户端认证问候（认证前严格限制 64 KiB 帧上限，防范未认证 OOM DoS）。
    let first_packet: LanWirePacket = tokio::time::timeout(
        inner.io_timeout,
        read_cbor_frame_with_limit(&mut tls_stream, MAX_PRE_AUTH_FRAME_BYTES),
    )
    .await
    .map_err(|_| NetError::NetworkRetryable("lan_inbound_auth_timeout".to_string()))??;

    let client_hello = match first_packet {
        LanWirePacket::AuthHello(hello) => hello,
        LanWirePacket::PairBegin {
            protocol,
            invite_token,
            short_code,
            peer_listen_port,
        } => {
            return handle_inbound_pairing(
                inner,
                tls_stream,
                peer_addr,
                protocol,
                invite_token,
                short_code,
                peer_listen_port,
            )
            .await;
        }
        _ => {
            let _ = write_cbor_frame_with_timeout(
                &mut tls_stream,
                &LanWirePacket::AuthReject {
                    code: "expected_auth_hello".to_string(),
                },
                reject_timeout,
            )
            .await;
            return Err(NetError::SecurityBlocked(
                "missing_lan_auth_hello".to_string(),
            ));
        }
    };

    if client_hello.protocol != PROTOCOL_VERSION {
        let _ = write_cbor_frame_with_timeout(
            &mut tls_stream,
            &LanWirePacket::AuthReject {
                code: "protocol_incompatible".to_string(),
            },
            reject_timeout,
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
        let _ = write_cbor_frame_with_timeout(
            &mut tls_stream,
            &LanWirePacket::AuthReject {
                code: "unauthorized_peer".to_string(),
            },
            reject_timeout,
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
        let _ = write_cbor_frame_with_timeout(
            &mut tls_stream,
            &LanWirePacket::AuthReject {
                code: "device_id_mismatch".to_string(),
            },
            reject_timeout,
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
    write_cbor_frame_with_timeout(
        &mut tls_stream,
        &LanWirePacket::AuthServerProof {
            hello: server_hello,
            proof: LanAuthProof {
                signature: Signature64(server_sig),
            },
        },
        inner.io_timeout,
    )
    .await?;

    // 4. 读取并严格验证客户端 Ed25519 签名证明（认证前严格限制 64 KiB 帧上限）。
    let client_proof_pkt: LanWirePacket = tokio::time::timeout(
        inner.io_timeout,
        read_cbor_frame_with_limit(&mut tls_stream, MAX_PRE_AUTH_FRAME_BYTES),
    )
    .await
    .map_err(|_| NetError::NetworkRetryable("lan_client_proof_timeout".to_string()))??;

    let client_proof = match client_proof_pkt {
        LanWirePacket::AuthClientProof(proof) => proof,
        _ => {
            let _ = write_cbor_frame_with_timeout(
                &mut tls_stream,
                &LanWirePacket::AuthReject {
                    code: "expected_client_proof".to_string(),
                },
                reject_timeout,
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
        let _ = write_cbor_frame_with_timeout(
            &mut tls_stream,
            &LanWirePacket::AuthReject {
                code: "invalid_client_signature".to_string(),
            },
            reject_timeout,
        )
        .await;
        return Err(NetError::SecurityBlocked(
            "invalid_inbound_client_signature".to_string(),
        ));
    }

    write_cbor_frame_with_timeout(&mut tls_stream, &LanWirePacket::AuthOk, inner.io_timeout)
        .await?;

    // 5. 双向认证通过后，读取正式业务帧（允许最高 34 MiB 密文帧）并派发给注册的同步核心回调。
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
                let _ =
                    write_cbor_frame_with_timeout(&mut tls_stream, &reply, reject_timeout).await;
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
            write_cbor_frame_with_timeout(&mut tls_stream, &reply, inner.io_timeout).await?;
        }
        WireMessage::MembershipSync { group_id, records } => {
            let ok = inner
                .handlers
                .on_membership
                .as_ref()
                .is_some_and(|cb| cb(group_id, &records));
            write_cbor_frame_with_timeout(
                &mut tls_stream,
                &LanWirePacket::ControlAck { ok },
                inner.io_timeout,
            )
            .await?;
        }
        WireMessage::Cancel(cancel) => {
            let ok = inner
                .handlers
                .on_cancel
                .as_ref()
                .is_some_and(|cb| cb(&cancel));
            write_cbor_frame_with_timeout(
                &mut tls_stream,
                &LanWirePacket::ControlAck { ok },
                inner.io_timeout,
            )
            .await?;
        }
        WireMessage::FileChunkRequest {
            event_id,
            file_index,
            chunk_index,
            ciphertext_digest,
        } => {
            let reply = match inner.handlers.on_file_chunk_request.as_ref() {
                Some(cb) => match cb(event_id, file_index, chunk_index, ciphertext_digest) {
                    Ok(ciphertext_body) => LanWirePacket::Message(WireMessage::FileChunkResponse {
                        event_id,
                        file_index,
                        chunk_index,
                        ciphertext_digest,
                        ciphertext_body,
                    }),
                    Err((code, message)) => LanWirePacket::Message(WireMessage::FileChunkError {
                        event_id,
                        code,
                        message,
                    }),
                },
                None => LanWirePacket::Message(WireMessage::FileChunkError {
                    event_id,
                    code: "chunk_handler_unavailable".to_string(),
                    message: "文件分块处理器尚未挂载".to_string(),
                }),
            };
            write_cbor_frame_with_timeout(&mut tls_stream, &reply, inner.io_timeout).await?;
        }
        WireMessage::FileChunkResponse { .. }
        | WireMessage::FileChunkError { .. }
        | WireMessage::Receipt(_)
        | WireMessage::Error { .. } => {
            write_cbor_frame_with_timeout(
                &mut tls_stream,
                &LanWirePacket::ControlAck { ok: true },
                inner.io_timeout,
            )
            .await?;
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

/// 安全地将同步 trait 方法桥接到给定的 Tokio 运行时句柄。
///
/// 兼容多线程运行时（使用 `block_in_place`）、非 Tokio 线程（直接 `block_on`）以及
/// 单线程 `CurrentThread` 运行时（借用 `std::thread::scope` 避免嵌套 `block_on` panic）。
pub(crate) fn block_on_runtime<F>(runtime: &Handle, fut: F) -> F::Output
where
    F: Future + Send,
    F::Output: Send,
{
    match Handle::try_current() {
        Ok(current) if current.runtime_flavor() == RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(|| runtime.block_on(fut))
        }
        Ok(current) => {
            // CurrentThread 运行时内严禁直接嵌套 block_on，也无法使用 block_in_place。
            // 若目标句柄为不同运行时（例如后台 MultiThread），在 scoped 线程内直接驱动；
            // 若目标句柄即当前同一 CurrentThread 运行时，则建立临时单线程运行时避免死锁与 panic。
            let same_current_thread = current.id() == runtime.id();
            std::thread::scope(|scope| {
                scope
                    .spawn(move || {
                        if same_current_thread {
                            let tmp_rt = tokio::runtime::Builder::new_current_thread()
                                .enable_all()
                                .build()
                                .expect("创建临时 Tokio CurrentThread 桥接运行时失败");
                            tmp_rt.block_on(fut)
                        } else {
                            runtime.block_on(fut)
                        }
                    })
                    .join()
                    .expect("block_on_runtime 桥接线程发生 panic")
            })
        }
        Err(_) => runtime.block_on(fut),
    }
}

/// 一次性局域网配对邀请预占 Drop Guard，确保异常/取消/拒绝时绝不会让 `in_use` 永久卡死。
struct InviteReservationGuard {
    inner: Arc<LanNodeInner>,
    invite_token: [u8; 16],
    consume_on_drop: bool,
}

impl InviteReservationGuard {
    /// 标记为消耗该一次性邀请（在配对成功或用户/安全拒绝后立即清除邀请窗口）。
    fn consume(&mut self) {
        self.consume_on_drop = true;
        if let Ok(mut guard) = self.inner.active_invite.write() {
            if guard
                .as_ref()
                .is_some_and(|a| ct_eq_bytes(&a.invite_token, &self.invite_token))
            {
                *guard = None;
            }
        }
    }
}

impl Drop for InviteReservationGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.inner.active_invite.write() {
            let Some(active) = guard.as_mut() else {
                return;
            };
            if !ct_eq_bytes(&active.invite_token, &self.invite_token) {
                return;
            }
            if self.consume_on_drop || current_unix_ms() > active.expires_at_ms {
                *guard = None;
            } else {
                active.in_use = false;
            }
        }
    }
}

/// 邀请方处理局域网入站配对请求：校验限时口令与短码后原子预占防 TOCTOU，完成 SAS 人工确认与双签 `MembershipAdd`。
async fn handle_inbound_pairing(
    inner: Arc<LanNodeInner>,
    mut tls_stream: tokio_rustls::server::TlsStream<TcpStream>,
    peer_addr: SocketAddr,
    protocol: String,
    invite_token: [u8; 16],
    short_code: String,
    peer_listen_port: u16,
) -> NetResult<()> {
    let reject_timeout = inner.io_timeout.min(Duration::from_secs(2));
    if protocol != PROTOCOL_VERSION {
        let _ = write_cbor_frame_with_timeout(
            &mut tls_stream,
            &LanWirePacket::AuthReject {
                code: "protocol_incompatible".to_string(),
            },
            reject_timeout,
        )
        .await;
        return Err(NetError::SecurityBlocked(
            "pairing_protocol_incompatible".to_string(),
        ));
    }

    // 原子检查口令、短码、有效期并立刻预占 `in_use = true`，根除双并发入站复用同一邀请的 TOCTOU 竞争。
    let now_ms = current_unix_ms();
    enum InviteMatch {
        Reserved {
            group_id: GroupId,
            inviter_display_name: String,
            deps: Vec<Digest32>,
            expires_at_ms: u64,
            on_confirm: Option<PairingSasConfirmCallback>,
            on_accepted: LanPairingAcceptCallback,
        },
        AlreadyInUse,
        InvalidOrExpired,
    }

    let match_result = {
        let mut guard = inner
            .active_invite
            .write()
            .map_err(|_| NetError::NetworkRetryable("invite_lock_poisoned".to_string()))?;
        match guard.as_mut() {
            None => InviteMatch::InvalidOrExpired,
            Some(active) if now_ms > active.expires_at_ms => {
                *guard = None;
                InviteMatch::InvalidOrExpired
            }
            Some(active)
                if ct_eq_bytes(&active.invite_token, &invite_token)
                    && ct_eq_bytes(active.short_code.as_bytes(), short_code.as_bytes()) =>
            {
                if active.in_use {
                    InviteMatch::AlreadyInUse
                } else {
                    active.in_use = true;
                    InviteMatch::Reserved {
                        group_id: active.group_id,
                        inviter_display_name: active.inviter_display_name.clone(),
                        deps: active.deps.clone(),
                        expires_at_ms: active.expires_at_ms,
                        on_confirm: active.on_confirm.clone(),
                        on_accepted: Arc::clone(&active.on_accepted),
                    }
                }
            }
            Some(_) => InviteMatch::InvalidOrExpired,
        }
    };

    let (group_id, inviter_display_name, deps, expires_at_ms, on_confirm, on_accepted) =
        match match_result {
            InviteMatch::Reserved {
                group_id,
                inviter_display_name,
                deps,
                expires_at_ms,
                on_confirm,
                on_accepted,
            } => (
                group_id,
                inviter_display_name,
                deps,
                expires_at_ms,
                on_confirm,
                on_accepted,
            ),
            InviteMatch::AlreadyInUse => {
                let _ = write_cbor_frame_with_timeout(
                    &mut tls_stream,
                    &LanWirePacket::AuthReject {
                        code: "invite_already_in_use".to_string(),
                    },
                    reject_timeout,
                )
                .await;
                return Err(NetError::SecurityBlocked(
                    "lan_invite_already_in_use".to_string(),
                ));
            }
            InviteMatch::InvalidOrExpired => {
                let _ = write_cbor_frame_with_timeout(
                    &mut tls_stream,
                    &LanWirePacket::AuthReject {
                        code: "invalid_or_expired_invite".to_string(),
                    },
                    reject_timeout,
                )
                .await;
                return Err(NetError::SecurityBlocked(
                    "invalid_or_expired_lan_invite".to_string(),
                ));
            }
        };

    let mut reservation_guard = InviteReservationGuard {
        inner: Arc::clone(&inner),
        invite_token,
        consume_on_drop: false,
    };

    let self_membership_id = *inner
        .self_membership_id
        .read()
        .map_err(|_| NetError::NetworkRetryable("self_mid_lock_poisoned".to_string()))?;

    let hello = create_pairing_hello(
        group_id,
        self_membership_id,
        &inner.keys,
        inviter_display_name,
        deps,
    )?;

    // 1. 发送 Hello 并接收被邀请方签名后的 Confirm（配对握手严格限制 64 KiB 帧上限）。
    let confirm_pkt: LanWirePacket = tokio::time::timeout(inner.io_timeout, async {
        write_cbor_frame(&mut tls_stream, &LanWirePacket::PairFrame(hello.clone())).await?;
        read_cbor_frame_with_limit(&mut tls_stream, MAX_PRE_AUTH_FRAME_BYTES).await
    })
    .await
    .map_err(|_| NetError::NetworkRetryable("lan_pairing_confirm_timeout".to_string()))??;

    let confirm_msg = match confirm_pkt {
        LanWirePacket::PairFrame(msg @ PairingMessage::Confirm { .. }) => msg,
        _ => {
            let _ = write_cbor_frame_with_timeout(
                &mut tls_stream,
                &LanWirePacket::AuthReject {
                    code: "expected_pairing_confirm".to_string(),
                },
                reject_timeout,
            )
            .await;
            return Err(NetError::SecurityBlocked(
                "missing_lan_pairing_confirm".to_string(),
            ));
        }
    };

    // 2. 验证被邀请方自签名并计算 6 位 SAS 核对码。
    let verification_code = inviter_verify_confirm_code(&hello, &confirm_msg)?;
    let confirm_session_id = match &confirm_msg {
        PairingMessage::Confirm { session_id, .. } => *session_id,
        _ => unreachable!(),
    };

    // 若注册了 6 位 SAS 人工确认回调，必须经用户明确确认后才签发双签 MembershipAdd。
    if let Some(confirm_cb) = on_confirm {
        let prompt = build_pairing_confirm_prompt(&confirm_msg, verification_code)?;
        let remaining = Duration::from_millis(expires_at_ms.saturating_sub(current_unix_ms()));
        let approved = if remaining.is_zero() {
            false
        } else {
            tokio::time::timeout(remaining, confirm_cb(prompt))
                .await
                .unwrap_or(false)
        };
        if !approved {
            reservation_guard.consume();
            let _ = write_cbor_frame_with_timeout(
                &mut tls_stream,
                &LanWirePacket::PairFrame(PairingMessage::Rejected {
                    session_id: confirm_session_id,
                    reason: "user_rejected_sas".to_string(),
                }),
                reject_timeout,
            )
            .await;
            return Err(NetError::Pairing(
                "邀请方用户拒绝了局域网配对 6 位核对码确认".to_string(),
            ));
        }
    }

    // 3. 补签双签 MembershipAdd。
    let empty_base: Vec<MembershipRecord> = Vec::new();
    let accepted_template =
        inviter_finalize_membership_add(&hello, &confirm_msg, &inner.keys, &empty_base)?;

    let (session_id, add_record) = match accepted_template {
        PairingMessage::Accepted {
            session_id,
            add_record,
            ..
        } => (session_id, add_record),
        _ => unreachable!(),
    };

    let add_member_record = MembershipRecord::Add(add_record.clone());
    let add_digest = add_member_record.unsigned_digest()?;
    let new_member_info = MemberInfo {
        membership_id: add_record.membership_id,
        identity: add_record.subject,
        display_name: add_record.display_name.clone(),
        record_digest: add_digest,
    };

    let peer_callback_addr =
        (peer_listen_port > 0).then(|| SocketAddr::new(peer_addr.ip(), peer_listen_port));

    // 4. 交给上层运行时原子落盘并取回完整组记录列表，同步更新本节点白名单与地址。
    let full_records = match on_accepted(
        add_member_record,
        new_member_info.clone(),
        peer_callback_addr,
    ) {
        Ok(records) => records,
        Err(reason) => {
            reservation_guard.consume();
            let _ = write_cbor_frame_with_timeout(
                &mut tls_stream,
                &LanWirePacket::PairFrame(PairingMessage::Rejected { session_id, reason }),
                reject_timeout,
            )
            .await;
            return Err(NetError::Pairing("邀请方持久化新成员失败".to_string()));
        }
    };

    // 消费一次性邀请并更新本节点授权成员路由表。
    reservation_guard.consume();
    if let Ok(mut peers) = inner.authorized_peers.write() {
        peers.insert(
            new_member_info.membership_id,
            AuthorizedPeer {
                member: new_member_info,
                addrs: peer_callback_addr.into_iter().collect(),
            },
        );
    }

    let accepted = PairingMessage::Accepted {
        session_id,
        add_record,
        group_records: full_records,
    };
    write_cbor_frame_with_timeout(
        &mut tls_stream,
        &LanWirePacket::PairFrame(accepted),
        inner.io_timeout,
    )
    .await?;
    info!(peer_ip = %peer_addr.ip(), "局域网 TLS 1.3 双签配对完成");
    Ok(())
}

/// 恒定时间字节比较，防范配对短码/口令时序侧信道。
pub(crate) fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// 读取当前 Unix 毫秒时间戳。
pub(crate) fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
