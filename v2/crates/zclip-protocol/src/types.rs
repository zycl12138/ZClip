//! 强类型协议标识与系统安全预算常量。
//!
//! 所有定长字节标识统一通过 `serde_bytes` 序列化为 CBOR `bstr`，
//! 既减小编码体积，又保证全端字节内容严格相等比较。

use std::fmt;

use serde::{Deserialize, Serialize};
use zclip_crypto::random_bytes;

/// 当前协议版本标识（不兼容旧单管理协议，严禁静默降级）。
pub const PROTOCOL_VERSION: &str = "zclip/v2";

/// 单组最大有效设备数量（个人同步组默认值）。
pub const MAX_GROUP_MEMBERS: usize = 16;

/// 单次投递事件最大目标设备数量（不含源设备自身）。
pub const MAX_EVENT_TARGETS: usize = MAX_GROUP_MEMBERS - 1;

/// 单组允许保留的成员变更历史记录最大条数（防止无限膨胀）。
pub const MAX_MEMBERSHIP_LOG_RECORDS: usize = 4096;

/// 单条成员变更记录直接引用的前置依赖最大数量。
pub const MAX_RECORD_DEPS: usize = 16;

/// 单条剪贴板内联密文载荷硬上限（32 MiB，涵盖高清截图与长文本）。
pub const MAX_CIPHERTEXT_BYTES: usize = 32 * 1024 * 1024;

/// 局域网与 P2P 直连通道单次文件传输默认总大小硬上限（500 MiB，全程流式分块加密，内存恒定 ≤ 4 MiB）。
pub const MAX_DIRECT_FILE_BYTES: u64 = 500 * 1024 * 1024;

/// 远程中转服务端默认单次文件传输总大小上限（50 MiB，服务端可通过配置调整）。
pub const DEFAULT_RELAY_MAX_FILE_BYTES: u64 = 50 * 1024 * 1024;

/// 流式文件分块加密的标准明文分块大小（256 KiB）。
pub const FILE_CHUNK_SIZE: usize = 256 * 1024;

/// 单次剪贴板文件事件允许携带的最大文件条目数（防止清单体积膨胀）。
pub const MAX_FILE_ITEMS_PER_EVENT: usize = 64;

/// 照片或文件事件附带预览缩略图的硬上限（64 KiB）。
pub const MAX_FILE_THUMBNAIL_BYTES: usize = 64 * 1024;

/// 剪贴板事件默认最大有效期（7 天，单位毫秒）。
pub const MAX_EVENT_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1000;

/// 签名回执与取消指令的新鲜度上限（300 秒，单位毫秒）。
pub const MAX_CONTROL_TTL_MS: u64 = 300 * 1000;

/// 桌面端默认实时自动写入窗口（5 秒，单位毫秒）。
pub const DEFAULT_REALTIME_WINDOW_MS: u64 = 5 * 1000;

/// 定义强类型定长字节标识的内部宏，统一实现随机生成、十六进制展示与字节序列 CBOR 编解码。
macro_rules! define_fixed_id {
    ($(#[$meta:meta])* $name:ident, $len:expr) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(pub [u8; $len]);

        impl $name {
            /// 生成密码学安全随机标识。
            pub fn random() -> Self {
                Self(random_bytes::<$len>())
            }

            /// 返回底层定长字节数组引用。
            pub fn as_bytes(&self) -> &[u8; $len] {
                &self.0
            }

            /// 转为小写十六进制字符串（用于索引键和脱敏诊断日志）。
            pub fn to_hex(&self) -> String {
                hex::encode(self.0)
            }

            /// 从十六进制字符串解析标识。
            pub fn from_hex(s: &str) -> Option<Self> {
                let bytes = hex::decode(s).ok()?;
                let arr: [u8; $len] = bytes.try_into().ok()?;
                Some(Self(arr))
            }
        }

        impl From<[u8; $len]> for $name {
            fn from(value: [u8; $len]) -> Self {
                Self(value)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                let preview_len = $len.min(8);
                write!(f, "{}({})", stringify!($name), hex::encode(&self.0[..preview_len]))
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}", hex::encode(self.0))
            }
        }

        impl Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serde_bytes::Bytes::new(&self.0).serialize(serializer)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let buf: serde_bytes::ByteBuf = Deserialize::deserialize(deserializer)?;
                let arr: [u8; $len] = buf.into_vec().try_into().map_err(|v: Vec<u8>| {
                    serde::de::Error::invalid_length(v.len(), &concat!("长度为 ", stringify!($len), " 的字节串"))
                })?;
                Ok(Self(arr))
            }
        }
    };
}

define_fixed_id!(
    /// 设备身份唯一标识（`SHA-256(signing_public_key)`，32 字节）。
    DeviceId,
    32
);

define_fixed_id!(
    /// 同步组标识（16 字节，由创世核心确定性派生）。
    GroupId,
    16
);

define_fixed_id!(
    /// 单轮入组关系唯一标识（16 字节，退出或被移除后重新加入必须生成新 ID）。
    MembershipId,
    16
);

define_fixed_id!(
    /// 不可变成员变更或控制操作唯一标识（16 字节，用于幂等去重）。
    OperationId,
    16
);

define_fixed_id!(
    /// 单次剪贴板内容事件唯一标识（16 字节，永不复用）。
    EventId,
    16
);

define_fixed_id!(
    /// 32 字节 SHA-256 摘要标识。
    Digest32,
    32
);

define_fixed_id!(
    /// 64 字节 Ed25519 签名。
    Signature64,
    64
);

define_fixed_id!(
    /// 104 字节逐目标密钥封装材料（`ephPub32 || nonce24 || AEAD(contentKey32)`）。
    WrappedKeyBytes,
    104
);

/// 平台能力类别，用于区分桌面实时自动写入与移动端前台手动取用。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlatformKind {
    /// macOS 桌面端（支持自动采集与实时自动写入）。
    Macos,
    /// Windows 桌面端（支持自动采集与实时自动写入）。
    Windows,
    /// Linux 桌面端（支持自动采集与实时自动写入）。
    Linux,
    /// Android 移动端（前台接收，手动复制）。
    Android,
    /// iOS 移动端（前台接收与分享扩展，手动复制）。
    Ios,
}

impl PlatformKind {
    /// 判断该平台是否支持接收实时事件时自动写入系统剪贴板。
    pub fn supports_auto_write(self) -> bool {
        matches!(self, Self::Macos | Self::Windows | Self::Linux)
    }
}
