//! ZClip v2 轻量自建密文中转与短期密文暂存服务端库入口。
//!
//! 本服务端严守“零明文接触、绝不越权”红线：
//! - 仅校验实例接入密码、设备身份 Ed25519 挑战签名、摘要完整性与配额预算；
//! - 绝不持有设备身份私钥或内容解密密钥，不提供明文预览、解密或正文检索；
//! - 绝不维护权威同步组成员名单、不批准成员加入、不扩大收件人范围、不伪造目标签名回执。

pub mod cleanup;
pub mod config;
pub mod routes;
pub mod state;
pub mod storage;
pub mod stun;
pub mod ws;

pub use cleanup::{run_cleanup_once, spawn_cleanup_task, CleanupReport};
pub use config::{ConfigError, ServerConfig};
pub use routes::{build_router, HealthResponse};
pub use state::{BindRouteError, MembershipOwnerError, ServerInitError, ServerState};
pub use storage::{RelayStorage, StageFileOutcome, StorageCleanupStats, StorageError};
pub use stun::UdpStunHandle;
