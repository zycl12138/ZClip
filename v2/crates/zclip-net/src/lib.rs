//! ZClip v2 统一网络传输与路由层。
//!
//! 模块组成：
//! - [`error`]：严格区分安全阻断与可重试网络故障的统一错误类型 [`NetError`]；
//! - [`pairing`]：6 位十进制核对码计算与双签 [`zclip_protocol::membership::MembershipAdd`] 配对协议；
//! - [`lan`]：局域网 mDNS 发现、TLS 1.3 加密、强制双向 Ed25519 身份认证、帧传输与 [`LanNode`]/[`LanTransport`]；
//! - [`relay_client`]：复用 `zclip_protocol::relay::*` 的远程密文中转客户端 [`RelayClient`] 与 [`RelayTransport`]；
//! - [`router`]：逐目标自动择路器 [`HybridTransport`]（局域网优先、安全失败绝不回退、自动指数退避回切）。

pub mod error;
pub mod lan;
pub mod pairing;
pub mod relay_client;
pub mod router;

pub use error::{NetError, NetResult};
pub use lan::{
    detect_local_lan_ipv4_addrs, read_cbor_frame, write_cbor_frame, DiscoveredPeer, LanDiscovery,
    LanHandlers, LanInviteCode, LanNode, LanPairingAcceptCallback, LanPairingCompleted,
    LanTlsConfig, LanTransport, DEFAULT_LAN_IO_TIMEOUT, DEFAULT_PAIRING_INVITE_TTL_MS,
    LAN_INVITE_PREFIX, MAX_LAN_FRAME_BYTES, MDNS_SERVICE_TYPE,
};
pub use pairing::{
    compute_verification_code, create_pairing_hello, derive_session_nonce, invitee_prepare_confirm,
    invitee_verify_accepted, inviter_finalize_membership_add, inviter_verify_confirm_code,
    PairingMessage,
};
pub use relay_client::{
    RelayClient, RelayClientConfig, RelayInboundHandlers, RelaySession, RelayTransport,
    RelayWsConnection, DEFAULT_RELAY_TIMEOUT_MS, DEFAULT_WS_RECEIPT_WAIT_MS,
};
pub use router::{
    HybridRouterConfig, HybridTransport, TargetRouteState, DEFAULT_INITIAL_LAN_PROBE_BACKOFF_MS,
    DEFAULT_MAX_LAN_PROBE_BACKOFF_MS,
};
