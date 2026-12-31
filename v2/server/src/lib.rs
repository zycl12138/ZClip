//! ZClip v2 轻量自建密文中转与短期密文暂存服务端库入口。
//!
//! 本服务端严守“零明文接触、公网零信任、绝不越权”红线：
//! - 通过 1-RTT 临时 X25519 + 双向 Ed25519 + 零明文证明完成设备准入认证，并由全量 PoP HMAC 保护每条请求；
//! - 绝不持有设备身份私钥或内容解密密钥，不提供明文预览、解密或正文检索；
//! - 绝不维护权威同步组成员名单、不批准成员加入、不扩大收件人范围、不伪造目标签名回执。

pub mod admin;
pub mod cleanup;
pub mod config;
pub mod routes;
pub mod state;
pub mod storage;
pub mod stun;
pub mod ws;

pub use cleanup::{run_cleanup_once, spawn_cleanup_task, CleanupReport};
pub use config::{parse_cidr_list, AuthMode, ConfigError, IpCidr, ServerConfig};
pub use routes::{build_router, HealthResponse};
pub use state::{
    BindRouteError, MembershipOwnerError, PairingGrantError, ServerInitError, ServerState,
    WsConnPermit,
};
pub use storage::{
    AllowedDeviceRecord, DeviceAllowStatus, RelayStorage, StageFileOutcome, StorageCleanupStats,
    StorageError,
};
pub use stun::UdpStunHandle;
