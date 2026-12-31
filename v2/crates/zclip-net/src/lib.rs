//! ZClip v2 统一网络传输与三层路由层。
//!
//! 模块组成：
//! - [`error`]：严格区分安全阻断与可重试网络故障的统一错误类型 [`NetError`]；
//! - [`pairing`]：6 位十进制核对码计算与双签 [`zclip_protocol::membership::MembershipAdd`] 配对协议；
//! - [`lan`]：局域网 mDNS 发现、TLS 1.3 加密、双向 Ed25519 身份认证、流式文件分块传输与 [`LanNode`]/[`LanTransport`]；
//! - [`stun`]：纯 Rust RFC 5389 STUN 与 `ZCP1` UDP 地址反射探测及 NAT 类型分类；
//! - [`p2p`]：单端口复用 [`MuxUdpSocket`]、QUIC over UDP 双向打洞、通道绑定双向 Ed25519 鉴权与 [`P2pNode`]/[`P2pTransport`]；
//! - [`relay_client`]：复用 `zclip_protocol::relay::*` 的远程密文中转客户端 [`RelayClient`] 与 [`RelayTransport`]；
//! - [`relay_pairing`]：经中转引导信箱完成的端到端加密双签跨网配对（`zclip-relay://`）；
//! - [`network_monitor`]：跨平台轻量网络拓扑变化与系统休眠唤醒监控器 [`NetworkMonitor`]；
//! - [`router`]：逐目标三层自动择路器 [`HybridTransport`]（`LanDirect` -> `P2pDirect` -> `RelayServer`，安全失败绝不回退）。

pub mod error;
pub mod lan;
pub mod network_monitor;
pub mod p2p;
pub mod pairing;
pub mod relay_client;
pub mod relay_pairing;
pub mod router;
pub mod stun;

pub use error::{NetError, NetResult};
pub use lan::{
    detect_local_lan_ipv4_addrs, file_chunk_handler_from_vault, filter_and_sort_lan_addrs,
    read_cbor_frame, read_cbor_frame_with_limit, write_cbor_frame, DiscoveredPeer,
    FileChunkRequestHandler, LanDiscovery, LanHandlers, LanInviteCode, LanNode,
    LanPairingAcceptCallback, LanPairingCompleted, LanTlsConfig, LanTransport,
    DEFAULT_LAN_IO_TIMEOUT, DEFAULT_PAIRING_INVITE_TTL_MS, LAN_INVITE_PREFIX,
    MAX_INBOUND_CONNECTIONS, MAX_LAN_FRAME_BYTES, MAX_PRE_AUTH_FRAME_BYTES, MDNS_SERVICE_TYPE,
};
pub use network_monitor::{
    detect_system_wake, normalize_local_ipv4_snapshot, snapshot_local_ipv4_addrs, NetworkAddrProbe,
    NetworkChangeDetector, NetworkChangeEvent, NetworkChangeKind, NetworkMonitor,
    NetworkMonitorConfig, DEFAULT_NETWORK_DEBOUNCE_WINDOW, DEFAULT_NETWORK_POLL_INTERVAL,
    DEFAULT_WAKE_JUMP_THRESHOLD,
};
pub use p2p::{
    decode_zcp1_punch, encode_zcp1_punch, MuxUdpSocket, P2pDiagnostics, P2pHandlers, P2pNode,
    P2pSignalSender, P2pTransport, DEFAULT_P2P_IO_TIMEOUT, DEFAULT_P2P_PUNCH_TIMEOUT,
    ZCP1_PUNCH_PACKET_LEN,
};
pub use pairing::{
    compute_verification_code, create_pairing_hello, derive_session_nonce, invitee_prepare_confirm,
    invitee_verify_accepted, inviter_finalize_membership_add, inviter_verify_confirm_code,
    PairingConfirmPrompt, PairingMessage, PairingSasConfirmCallback,
};
pub use relay_client::{
    P2pSignalHandler, RelayClient, RelayClientConfig, RelayInboundHandlers, RelayReconnectCallback,
    RelaySession, RelayTransport, RelayWsConnection, ServerPubkeyObservedCallback,
    DEFAULT_RELAY_TIMEOUT_MS, DEFAULT_WS_PING_INTERVAL, DEFAULT_WS_READ_TIMEOUT,
    DEFAULT_WS_RECEIPT_WAIT_MS, DEFAULT_WS_RECONNECT_INITIAL_BACKOFF,
    DEFAULT_WS_RECONNECT_MAX_BACKOFF,
};
pub use relay_pairing::{
    invitee_run_relay_pairing, inviter_run_relay_pairing, inviter_run_relay_pairing_with_confirm,
    open_relay_pairing_invite, RelayInviteCode, RelayPairingAcceptCallback, RelayPairingCompleted,
    RelayPairingInviterOutcome, DEFAULT_RELAY_PAIRING_POLL_INTERVAL, DEFAULT_RELAY_PAIRING_TTL_MS,
    RELAY_INVITE_PREFIX,
};
pub use router::{
    HybridRouterConfig, HybridTransport, TargetRouteState, DEFAULT_INITIAL_LAN_PROBE_BACKOFF_MS,
    DEFAULT_INITIAL_P2P_PROBE_BACKOFF_MS, DEFAULT_MAX_LAN_PROBE_BACKOFF_MS,
    DEFAULT_MAX_P2P_PROBE_BACKOFF_MS,
};
pub use stun::{
    classify_nat, classify_nat_with_candidates, decode_stun_binding_response,
    decode_zcp1_reflect_response, encode_stun_binding_request, encode_stun_binding_response,
    encode_zcp1_reflect_request, encode_zcp1_reflect_response, is_stun_packet, is_zcp1_packet,
    probe_nat_on_socket, NatProbeResult, DEFAULT_STUN_PROBE_TIMEOUT, STUN_ATTR_MAPPED_ADDRESS,
    STUN_ATTR_XOR_MAPPED_ADDRESS, STUN_HEADER_LEN, STUN_MAGIC_COOKIE, STUN_MSG_BINDING_REQUEST,
    STUN_MSG_BINDING_RESPONSE, ZCP1_MAGIC, ZCP1_REFLECT_REQ_LEN, ZCP1_TYPE_PING, ZCP1_TYPE_PONG,
    ZCP1_TYPE_REFLECT_REQ, ZCP1_TYPE_REFLECT_RESP,
};
