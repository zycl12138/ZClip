//! 剪贴板载荷、端到端投递描述符、目标签名回执与精确取消契约。
//!
//! 所有载荷在离开源设备前完成应用层端到端加密；
//! 接收端验证来源签名、目标授权、密文摘要及防重放后才解密落盘并签发 `SignedReceipt`。

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};
use zclip_crypto::canonical::{canonical_digest, from_canonical_cbor, to_canonical_cbor};
use zclip_crypto::e2ee::{
    decrypt_content_body, encrypt_content_body, unwrap_content_key, wrap_content_key_for_target,
    ContentAad, ContentKey, LocalStorageCipher, WrapAad, BODY_OVERHEAD_LEN,
};
use zclip_crypto::identity::DeviceKeyMaterial;
use zclip_crypto::signing::{sign_canonical, verify_canonical};
use zclip_crypto::{random_bytes, sha256, Zeroize, Zeroizing};

use crate::membership::MemberInfo;
use crate::types::{
    DeviceId, Digest32, EventId, GroupId, MembershipId, OperationId, Signature64, WrappedKeyBytes,
    FILE_CHUNK_SIZE, MAX_CIPHERTEXT_BYTES, MAX_CONTROL_TTL_MS, MAX_DIRECT_FILE_BYTES,
    MAX_EVENT_TARGETS, MAX_EVENT_TTL_MS, MAX_FILE_ITEMS_PER_EVENT, MAX_FILE_THUMBNAIL_BYTES,
};
use crate::{ProtocolError, ProtocolResult};

/// 剪贴板内容类型（用于快速筛选与展示图标，不含正文）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentKind {
    /// 纯文本。
    Text,
    /// HTTP/HTTPS 链接。
    Link,
    /// PNG 格式图片（截图或直接复制的位图）。
    ImagePng,
    /// 单个或多个文件/照片（流式分块端到端加密传输）。
    File,
}

impl ContentKind {
    /// 转换为 SQLite 整型枚举码（零明文、低体积）。
    pub fn as_code(self) -> i64 {
        match self {
            Self::Text => 1,
            Self::Link => 2,
            Self::ImagePng => 3,
            Self::File => 4,
        }
    }

    /// 由 SQLite 整型枚举码恢复类型。
    pub fn from_code(code: i64) -> Option<Self> {
        match code {
            1 => Some(Self::Text),
            2 => Some(Self::Link),
            3 => Some(Self::ImagePng),
            4 => Some(Self::File),
            _ => None,
        }
    }
}

/// 单个加密文件分块的索引与密文摘要引用。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileChunkRef {
    /// 分块在当前文件内的从零顺序号。
    pub index: u32,
    /// 该分块密文（`nonce24 || AEAD(chunk)`）的 SHA-256 摘要。
    pub ciphertext_digest: Digest32,
    /// 密文分块字节长度。
    pub ciphertext_len: u32,
}

/// 单个共享文件或照片的端到端加密清单项。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileItemMeta {
    /// 经严格安全净化的展示文件名（严禁包含路径穿越或目录分隔符）。
    pub relative_name: String,
    /// 推测的 MIME 类型（如 `image/jpeg`、`application/pdf`）。
    pub mime_type: String,
    /// 明文文件原始字节大小。
    pub size_bytes: u64,
    /// 明文文件整体 SHA-256 校验摘要。
    pub sha256: Digest32,
    /// 分块大小（字节，标准为 `FILE_CHUNK_SIZE` = 256 KiB）。
    pub chunk_size: u32,
    /// 按顺序排列的加密分块引用列表（空文件允许为空列表）。
    pub chunks: Vec<FileChunkRef>,
}

/// 端到端加密文件传输清单（本身随剪贴板载荷整体端到端加密，服务端永不可见）。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileTransferManifest {
    /// 本次文件传输唯一标识（用于绑定分块加密 AAD，默认与事件 ID 对齐）。
    pub transfer_id: EventId,
    /// 本次文件传输专用的 32 字节随机对称主密钥（严禁写入日志或暴露给服务端）。
    #[serde(with = "serde_bytes")]
    pub file_key: [u8; 32],
    /// 全部文件明文总大小（字节）。
    pub total_size_bytes: u64,
    /// 共享的文件与照片条目列表（1..=64 项）。
    pub files: Vec<FileItemMeta>,
}

impl Drop for FileTransferManifest {
    fn drop(&mut self) {
        self.file_key.zeroize();
    }
}

impl fmt::Debug for FileTransferManifest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileTransferManifest")
            .field("transfer_id", &self.transfer_id)
            .field("file_key", &"[REDACTED]")
            .field("total_size_bytes", &self.total_size_bytes)
            .field("file_count", &self.files.len())
            .finish()
    }
}

impl FileTransferManifest {
    /// 构造一份带随机 `file_key` 的文件传输清单并执行安全预算校验。
    pub fn new(
        transfer_id: EventId,
        files: Vec<FileItemMeta>,
        max_total_bytes: u64,
    ) -> ProtocolResult<Self> {
        let manifest = Self {
            transfer_id,
            file_key: random_bytes::<32>(),
            total_size_bytes: files.iter().map(|f| f.size_bytes).sum(),
            files,
        };
        manifest.validate(max_total_bytes)?;
        Ok(manifest)
    }

    /// 校验文件清单条目数、文件名安全、总大小上限与分块元数据一致性。
    pub fn validate(&self, max_total_bytes: u64) -> ProtocolResult<()> {
        if self.files.is_empty() || self.files.len() > MAX_FILE_ITEMS_PER_EVENT {
            return Err(ProtocolError::BudgetExceeded(format!(
                "文件条目数量 {} 超出范围 1..={MAX_FILE_ITEMS_PER_EVENT}",
                self.files.len()
            )));
        }
        let ceiling = max_total_bytes.min(MAX_DIRECT_FILE_BYTES);
        let max_chunk_ciphertext_len = FILE_CHUNK_SIZE as u32 + 64;
        let mut computed_total = 0u64;
        for file in &self.files {
            if !is_safe_relative_file_name(&file.relative_name) {
                return Err(ProtocolError::BindingMismatch(
                    "文件清单包含不安全的文件名".to_string(),
                ));
            }
            if file.chunk_size == 0 || file.chunk_size as usize > FILE_CHUNK_SIZE * 4 {
                return Err(ProtocolError::BudgetExceeded(
                    "文件分块大小非法".to_string(),
                ));
            }
            let expected_chunks = if file.size_bytes == 0 {
                0
            } else {
                file.size_bytes.div_ceil(file.chunk_size as u64)
            };
            if file.chunks.len() as u64 != expected_chunks {
                return Err(ProtocolError::BindingMismatch(
                    "文件分块数量与文件字节大小不匹配".to_string(),
                ));
            }
            for (idx, chunk) in file.chunks.iter().enumerate() {
                if chunk.index as usize != idx {
                    return Err(ProtocolError::BindingMismatch(
                        "文件分块索引不连续".to_string(),
                    ));
                }
                if (chunk.ciphertext_len as usize) < BODY_OVERHEAD_LEN {
                    return Err(ProtocolError::BindingMismatch(
                        "文件密文分块长度低于认证加密最小开销".to_string(),
                    ));
                }
                if chunk.ciphertext_len > max_chunk_ciphertext_len {
                    return Err(ProtocolError::BudgetExceeded(format!(
                        "文件密文分块长度 {} 超出上限 {max_chunk_ciphertext_len}",
                        chunk.ciphertext_len
                    )));
                }
            }
            computed_total = computed_total.saturating_add(file.size_bytes);
        }
        if computed_total != self.total_size_bytes {
            return Err(ProtocolError::BindingMismatch(
                "文件清单总大小与子项累加不一致".to_string(),
            ));
        }
        if self.total_size_bytes > ceiling {
            return Err(ProtocolError::BudgetExceeded(format!(
                "文件总大小 {} 字节超出上限 {} 字节",
                self.total_size_bytes, ceiling
            )));
        }
        Ok(())
    }

    /// 返回全部文件关联的加密分块总数。
    pub fn total_chunks(&self) -> usize {
        self.files.iter().map(|f| f.chunks.len()).sum()
    }

    /// 返回清单中第一个文件的展示名。
    pub fn primary_name(&self) -> Option<&str> {
        self.files.first().map(|f| f.relative_name.as_str())
    }
}

/// 判断文件名主干是否命中 Windows 保留设备名（不区分大小写，含带扩展名形式如 `CON.txt`）。
fn is_windows_reserved_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).trim_end_matches(' ');
    matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// 校验单个展示文件名是否绝对安全（无路径分隔符、冒号、控制字符及 Windows 保留设备名）。
fn is_safe_relative_file_name(name: &str) -> bool {
    if name.is_empty() || name == "." || name == ".." {
        return false;
    }
    if name
        .chars()
        .any(|c| c.is_control() || c == '/' || c == '\\' || c == ':' || c == '\0')
    {
        return false;
    }
    if is_windows_reserved_name(name) {
        return false;
    }
    true
}

/// 净化任意文件名：去除路径分隔符、冒号、控制字符、目录穿越与 Windows 保留设备名，确保只保留安全单层文件名。
pub fn sanitize_file_name(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("file").trim();
    let cleaned: String = base
        .chars()
        .filter(|&c| !c.is_control() && c != '/' && c != '\\' && c != ':' && c != '\0')
        .take(180)
        .collect();
    let cleaned = cleaned.trim().trim_end_matches(['.', ' ']).to_string();
    let trimmed = cleaned.trim_matches('.').trim();
    if trimmed.is_empty() || cleaned == "." || cleaned == ".." {
        return "untitled.bin".to_string();
    }
    if is_windows_reserved_name(&cleaned) {
        return format!("file_{cleaned}");
    }
    cleaned
}

/// 根据文件扩展名推断常见 MIME 类型（覆盖照片、文档、压缩包与媒体文件）。
pub fn guess_mime_type(file_name: &str) -> &'static str {
    let ext = file_name
        .rsplit('.')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "gif" => "image/gif",
        "bmp" => "image/bmp",
        "heic" | "heif" => "image/heic",
        "svg" => "image/svg+xml",
        "pdf" => "application/pdf",
        "txt" | "md" | "log" => "text/plain",
        "json" => "application/json",
        "csv" => "text/csv",
        "zip" => "application/zip",
        "tar" | "gz" | "tgz" => "application/gzip",
        "7z" => "application/x-7z-compressed",
        "mp4" | "mov" => "video/mp4",
        "mp3" | "wav" | "m4a" => "audio/mpeg",
        "doc" | "docx" => "application/msword",
        "xls" | "xlsx" => "application/vnd.ms-excel",
        "ppt" | "pptx" => "application/vnd.ms-powerpoint",
        _ => "application/octet-stream",
    }
}

/// 构造单个文件分块的域分离关联认证数据（防止跨事件、跨文件或跨分块调包）。
fn file_chunk_aad(transfer_id: &EventId, file_index: u32, chunk_index: u32) -> [u8; 41] {
    let mut aad = [0u8; 41];
    aad[..17].copy_from_slice(b"zclip:file-chunk:");
    aad[17..33].copy_from_slice(transfer_id.as_bytes());
    aad[33..37].copy_from_slice(&file_index.to_be_bytes());
    aad[37..41].copy_from_slice(&chunk_index.to_be_bytes());
    aad
}

/// 预派生文件分块加解密密钥句柄（单次 HKDF 派生后复用，避免多块流式加解密重复派生开销）。
pub struct FileChunkKey {
    cipher: LocalStorageCipher,
}

impl FileChunkKey {
    /// 由文件传输专用主密钥派生分块加密子密钥句柄。
    pub fn derive(file_key: &[u8; 32]) -> ProtocolResult<Self> {
        Ok(Self {
            cipher: LocalStorageCipher::derive(file_key, "file_chunk")?,
        })
    }

    /// 加密单个明文分块，返回 `(密文体, 密文 SHA-256 摘要)`。
    pub fn encrypt_chunk(
        &self,
        transfer_id: &EventId,
        file_index: u32,
        chunk_index: u32,
        plaintext_chunk: &[u8],
    ) -> ProtocolResult<(Vec<u8>, Digest32)> {
        let aad = file_chunk_aad(transfer_id, file_index, chunk_index);
        let ciphertext = self.cipher.encrypt(plaintext_chunk, &aad)?;
        let digest = Digest32(sha256(&ciphertext));
        Ok((ciphertext, digest))
    }

    /// 核验分块密文摘要并解密单个文件分块（摘要不匹配或 AAD 错绑立即阻断）。
    pub fn decrypt_chunk(
        &self,
        transfer_id: &EventId,
        file_index: u32,
        chunk_index: u32,
        expected_digest: &Digest32,
        ciphertext_chunk: &[u8],
    ) -> ProtocolResult<Vec<u8>> {
        if sha256(ciphertext_chunk) != expected_digest.0 {
            return Err(ProtocolError::BindingMismatch(
                "文件密文分块 SHA-256 摘要校验失败".to_string(),
            ));
        }
        let aad = file_chunk_aad(transfer_id, file_index, chunk_index);
        Ok(self.cipher.decrypt(ciphertext_chunk, &aad)?)
    }
}

/// 使用文件传输专用主密钥加密单个明文分块，返回 `(密文体, 密文 SHA-256 摘要)`。
pub fn encrypt_file_chunk(
    transfer_id: &EventId,
    file_key: &[u8; 32],
    file_index: u32,
    chunk_index: u32,
    plaintext_chunk: &[u8],
) -> ProtocolResult<(Vec<u8>, Digest32)> {
    FileChunkKey::derive(file_key)?.encrypt_chunk(
        transfer_id,
        file_index,
        chunk_index,
        plaintext_chunk,
    )
}

/// 核验分块密文摘要并解密单个文件分块（摘要不匹配或 AAD 错绑立即阻断）。
pub fn decrypt_file_chunk(
    transfer_id: &EventId,
    file_key: &[u8; 32],
    file_index: u32,
    chunk_index: u32,
    expected_digest: &Digest32,
    ciphertext_chunk: &[u8],
) -> ProtocolResult<Vec<u8>> {
    FileChunkKey::derive(file_key)?.decrypt_chunk(
        transfer_id,
        file_index,
        chunk_index,
        expected_digest,
        ciphertext_chunk,
    )
}

/// 端到端加密内部的明文剪贴板载荷（仅在源端与授权目标端内存中以明文存在）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipboardPayload {
    /// 内容类型。
    pub kind: ContentKind,
    /// 文本或链接正文（图片场景下为尺寸说明，文件场景下为文件名与大小摘要）。
    pub text: Option<String>,
    /// PNG 图片原始字节（`ImagePng` 存原图；`File` 照片场景下可选存 ≤ 64 KiB 预览缩略图）。
    #[serde(default, with = "serde_bytes")]
    pub image_png: Option<Vec<u8>>,
    /// 图片或照片缩略图宽度（像素）。
    pub image_width: Option<u32>,
    /// 图片或照片缩略图高度（像素）。
    pub image_height: Option<u32>,
    /// 文件/照片分块传输清单（仅 `ContentKind::File` 使用）。
    #[serde(default)]
    pub file_manifest: Option<FileTransferManifest>,
    /// 是否具备桌面实时自动写入资格（启动采集、手动补发与大文件永久为 `false`）。
    pub realtime_eligible: bool,
    /// 可选阅后即焚自动销毁秒数（用于短信验证码 OTP 或临时同步条目，跨设备加密传输后对端同样按期销毁）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ephemeral_ttl_secs: Option<u32>,
}

impl ClipboardPayload {
    /// 构造纯文本载荷。
    pub fn text(content: impl Into<String>, realtime_eligible: bool) -> Self {
        Self {
            kind: ContentKind::Text,
            text: Some(content.into()),
            image_png: None,
            image_width: None,
            image_height: None,
            file_manifest: None,
            realtime_eligible,
            ephemeral_ttl_secs: None,
        }
    }

    /// 构造链接载荷。
    pub fn link(url: impl Into<String>, realtime_eligible: bool) -> Self {
        Self {
            kind: ContentKind::Link,
            text: Some(url.into()),
            image_png: None,
            image_width: None,
            image_height: None,
            file_manifest: None,
            realtime_eligible,
            ephemeral_ttl_secs: None,
        }
    }

    /// 构造 PNG 图片载荷。
    pub fn image_png(bytes: Vec<u8>, width: u32, height: u32, realtime_eligible: bool) -> Self {
        Self {
            kind: ContentKind::ImagePng,
            text: Some(format!("图片 {width}x{height}")),
            image_png: Some(bytes),
            image_width: Some(width),
            image_height: Some(height),
            file_manifest: None,
            realtime_eligible,
            ephemeral_ttl_secs: None,
        }
    }

    /// 构造文件/照片分块传输载荷（自动校验可选缩略图不超过 64 KiB）。
    pub fn files(
        manifest: FileTransferManifest,
        thumbnail_png: Option<(Vec<u8>, u32, u32)>,
        realtime_eligible: bool,
    ) -> Self {
        let summary_text = format_file_manifest_label(&manifest);
        let (thumb_bytes, w, h) = match thumbnail_png {
            Some((bytes, width, height))
                if !bytes.is_empty() && bytes.len() <= MAX_FILE_THUMBNAIL_BYTES =>
            {
                (Some(bytes), Some(width), Some(height))
            }
            _ => (None, None, None),
        };
        Self {
            kind: ContentKind::File,
            text: Some(summary_text),
            image_png: thumb_bytes,
            image_width: w,
            image_height: h,
            file_manifest: Some(manifest),
            realtime_eligible,
            ephemeral_ttl_secs: None,
        }
    }

    /// 为载荷附加可选阅后即焚自动销毁秒数（0 秒自动归一为 `None`）。
    pub fn with_ephemeral_ttl(mut self, ttl_secs: Option<u32>) -> Self {
        self.ephemeral_ttl_secs = ttl_secs.filter(|&s| s > 0);
        self
    }

    /// 生成不超过指定字符数的安全摘要（仅限本地界面展示，严禁写入网络明文或日志）。
    pub fn preview_summary(&self, max_chars: usize) -> String {
        match self.kind {
            ContentKind::Text | ContentKind::Link => self
                .text
                .as_deref()
                .unwrap_or_default()
                .chars()
                .take(max_chars)
                .collect(),
            ContentKind::ImagePng => {
                let w = self.image_width.unwrap_or(0);
                let h = self.image_height.unwrap_or(0);
                format!("图片 ({w}×{h})")
            }
            ContentKind::File => {
                if let Some(ref manifest) = self.file_manifest {
                    format_file_manifest_label(manifest)
                        .chars()
                        .take(max_chars)
                        .collect()
                } else {
                    self.text
                        .as_deref()
                        .unwrap_or("文件传输")
                        .chars()
                        .take(max_chars)
                        .collect()
                }
            }
        }
    }
}

/// 生成文件清单的人类可读摘要标签（如 `report.pdf (2.4 MB)` 或 `photo.jpg 等 3 个文件 (12.8 MB)`）。
pub fn format_file_manifest_label(manifest: &FileTransferManifest) -> String {
    let size_label = format_human_bytes(manifest.total_size_bytes);
    match manifest.files.len() {
        0 => format!("文件 ({size_label})"),
        1 => format!("{} ({size_label})", manifest.files[0].relative_name),
        n => format!(
            "{} 等 {n} 个文件 ({size_label})",
            manifest.files[0].relative_name
        ),
    }
}

/// 将字节数格式化为简洁可读单位（B / KB / MB / GB）。
pub fn format_human_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.2} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

/// 逐目标封装的对称密钥条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetWrappedKey {
    /// 精确目标入组标识。
    pub target_membership_id: MembershipId,
    /// 固定 104 字节密钥封装材料。
    pub wrapped_key: WrappedKeyBytes,
}

/// 源端签名的端到端投递描述符（随密文体一同经局域网或中转发送）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryDescriptor {
    /// 本次剪贴板事件唯一标识。
    pub event_id: EventId,
    /// 事件创建时的同步组标识。
    pub origin_group_id: GroupId,
    /// 来源设备标识。
    pub source_device_id: DeviceId,
    /// 来源入组标识。
    pub source_membership_id: MembershipId,
    /// 来源设备单调递增事件序号。
    pub source_seq: u64,
    /// 事件创建时冻结的精确目标入组 ID 列表（不可事后扩大范围）。
    pub targets: Vec<MembershipId>,
    /// 创建时间戳（Unix 毫秒）。
    pub created_at_ms: u64,
    /// 事件绝对过期时间戳（Unix 毫秒，不可延长）。
    pub expires_at_ms: u64,
    /// 密文体 `SHA-256(body)`。
    pub ciphertext_digest: Digest32,
    /// 密文体总字节长度（含 24B nonce 与 16B tag）。
    pub ciphertext_length: u64,
    /// 与 `targets` 一一对应的逐目标密钥封装列表。
    pub wrapped_keys: Vec<TargetWrappedKey>,
    /// 来源设备对本描述符的 Ed25519 签名。
    pub signature: Signature64,
}

#[derive(Serialize)]
struct UnsignedDescriptor<'a> {
    event_id: EventId,
    origin_group_id: GroupId,
    source_device_id: DeviceId,
    source_membership_id: MembershipId,
    source_seq: u64,
    targets: &'a [MembershipId],
    created_at_ms: u64,
    expires_at_ms: u64,
    ciphertext_digest: Digest32,
    ciphertext_length: u64,
    wrapped_keys: &'a [TargetWrappedKey],
}

/// 完整的端到端加密事件包（签名描述符 + 密文载荷体）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedEnvelope {
    /// 源端签名的不可变描述符。
    pub descriptor: DeliveryDescriptor,
    /// `nonce24 || AEAD(plaintext)` 密文体。
    pub ciphertext_body: Vec<u8>,
}

impl DeliveryDescriptor {
    /// 计算描述符未签名体的规范 SHA-256 摘要（用于回执和取消指令强绑定）。
    pub fn unsigned_digest(&self) -> ProtocolResult<Digest32> {
        let digest = canonical_digest(&self.as_unsigned())?;
        Ok(Digest32(digest))
    }

    /// 构造内容加解密对应的关联认证数据（AAD）。
    pub fn content_aad(&self) -> ContentAad {
        ContentAad {
            event_id: self.event_id.0,
            origin_group_id: self.origin_group_id.0,
            source_device_id: self.source_device_id.0,
            source_membership_id: self.source_membership_id.0,
            source_seq: self.source_seq,
            created_at_ms: self.created_at_ms,
        }
    }

    /// 构造指定目标的密钥解封关联认证数据（AAD）。
    pub fn wrap_aad(&self, target_membership_id: MembershipId) -> WrapAad {
        WrapAad {
            event_id: self.event_id.0,
            origin_group_id: self.origin_group_id.0,
            source_device_id: self.source_device_id.0,
            source_membership_id: self.source_membership_id.0,
            target_membership_id: target_membership_id.0,
            ciphertext_digest: self.ciphertext_digest.0,
        }
    }

    /// 校验描述符自身结构预算、来源签名与时间边界。
    pub fn verify_source_signature(
        &self,
        source_signing_key: &[u8; 32],
        now_ms: u64,
    ) -> ProtocolResult<()> {
        if self.targets.is_empty() || self.targets.len() > MAX_EVENT_TARGETS {
            return Err(ProtocolError::BudgetExceeded(format!(
                "投递目标数 {} 非法（允许 1..={MAX_EVENT_TARGETS}）",
                self.targets.len()
            )));
        }
        if self.targets.len() != self.wrapped_keys.len() {
            return Err(ProtocolError::BindingMismatch(
                "wrapped_keys 数量与 targets 不一致".to_string(),
            ));
        }
        let target_set: BTreeSet<MembershipId> = self.targets.iter().copied().collect();
        if target_set.len() != self.targets.len() {
            return Err(ProtocolError::BindingMismatch(
                "targets 存在重复目标".to_string(),
            ));
        }
        let mut wrapped_target_set = BTreeSet::new();
        for wk in &self.wrapped_keys {
            if !target_set.contains(&wk.target_membership_id) {
                return Err(ProtocolError::BindingMismatch(
                    "wrapped_keys 包含未在 targets 中声明的成员".to_string(),
                ));
            }
            if !wrapped_target_set.insert(wk.target_membership_id) {
                return Err(ProtocolError::BindingMismatch(
                    "wrapped_keys 存在重复的 target_membership_id".to_string(),
                ));
            }
        }
        if self.expires_at_ms < self.created_at_ms
            || self.expires_at_ms - self.created_at_ms > MAX_EVENT_TTL_MS
        {
            return Err(ProtocolError::BudgetExceeded(
                "事件有效期超出上限".to_string(),
            ));
        }
        if now_ms > self.expires_at_ms {
            return Err(ProtocolError::Expired("投递事件已过期".to_string()));
        }
        if self.ciphertext_length < BODY_OVERHEAD_LEN as u64
            || self.ciphertext_length > MAX_CIPHERTEXT_BYTES as u64
        {
            return Err(ProtocolError::BudgetExceeded(
                "密文长度超出允许范围".to_string(),
            ));
        }

        let expected_device_id = zclip_crypto::identity::derive_device_id(source_signing_key);
        if expected_device_id != self.source_device_id.0 {
            return Err(ProtocolError::BindingMismatch(
                "来源签名公钥与 source_device_id 不匹配".to_string(),
            ));
        }

        verify_canonical(
            source_signing_key,
            "delivery",
            "source",
            &self.as_unsigned(),
            &self.signature.0,
        )?;
        Ok(())
    }

    fn as_unsigned(&self) -> UnsignedDescriptor<'_> {
        UnsignedDescriptor {
            event_id: self.event_id,
            origin_group_id: self.origin_group_id,
            source_device_id: self.source_device_id,
            source_membership_id: self.source_membership_id,
            source_seq: self.source_seq,
            targets: &self.targets,
            created_at_ms: self.created_at_ms,
            expires_at_ms: self.expires_at_ms,
            ciphertext_digest: self.ciphertext_digest,
            ciphertext_length: self.ciphertext_length,
            wrapped_keys: &self.wrapped_keys,
        }
    }
}

/// 源端将明文剪贴板载荷加密封装为多目标共享的端到端密文信封。
#[allow(clippy::too_many_arguments)]
pub fn seal_clipboard_envelope(
    event_id: EventId,
    origin_group_id: GroupId,
    source_membership_id: MembershipId,
    source_keys: &DeviceKeyMaterial,
    source_seq: u64,
    targets: &[&MemberInfo],
    payload: &ClipboardPayload,
    created_at_ms: u64,
    ttl_ms: u64,
) -> ProtocolResult<EncryptedEnvelope> {
    if targets.is_empty() || targets.len() > MAX_EVENT_TARGETS {
        return Err(ProtocolError::BudgetExceeded(format!(
            "目标数量 {} 超出范围 1..={MAX_EVENT_TARGETS}",
            targets.len()
        )));
    }
    if ttl_ms == 0 || ttl_ms > MAX_EVENT_TTL_MS {
        return Err(ProtocolError::BudgetExceeded("事件 TTL 非法".to_string()));
    }

    // 序列化明文载荷（图片可能超过 CBOR 控制包 64KiB 限额，因此明文体使用标准 CBOR 直接加密，不走 64KiB 控制上限）。
    // 使用 Zeroizing 包装明文缓冲，确保任意返回路径均自动擦除内存明文。
    let mut plaintext = Zeroizing::new(Vec::new());
    encode_payload_bytes(payload, &mut plaintext)?;
    if plaintext.len() + BODY_OVERHEAD_LEN > MAX_CIPHERTEXT_BYTES {
        return Err(ProtocolError::BudgetExceeded(
            "剪贴板载荷体积超过 32 MiB 硬上限".to_string(),
        ));
    }

    let source_device_id = DeviceId(source_keys.device_id());
    let content_key = ContentKey::generate();
    let content_aad = ContentAad {
        event_id: event_id.0,
        origin_group_id: origin_group_id.0,
        source_device_id: source_device_id.0,
        source_membership_id: source_membership_id.0,
        source_seq,
        created_at_ms,
    };
    let encrypted = encrypt_content_body(&content_key, &plaintext, &content_aad)?;

    let mut target_ids = Vec::with_capacity(targets.len());
    let mut wrapped_keys = Vec::with_capacity(targets.len());
    for member in targets {
        target_ids.push(member.membership_id);
        let wrap_aad = WrapAad {
            event_id: event_id.0,
            origin_group_id: origin_group_id.0,
            source_device_id: source_device_id.0,
            source_membership_id: source_membership_id.0,
            target_membership_id: member.membership_id.0,
            ciphertext_digest: encrypted.ciphertext_digest,
        };
        let wrapped = wrap_content_key_for_target(
            &content_key,
            &member.identity.agreement_public_key,
            &wrap_aad,
        )?;
        wrapped_keys.push(TargetWrappedKey {
            target_membership_id: member.membership_id,
            wrapped_key: WrappedKeyBytes(wrapped),
        });
    }

    let expires_at_ms = created_at_ms.saturating_add(ttl_ms);
    let ciphertext_digest = Digest32(encrypted.ciphertext_digest);
    let ciphertext_length = encrypted.body.len() as u64;

    let unsigned = UnsignedDescriptor {
        event_id,
        origin_group_id,
        source_device_id,
        source_membership_id,
        source_seq,
        targets: &target_ids,
        created_at_ms,
        expires_at_ms,
        ciphertext_digest,
        ciphertext_length,
        wrapped_keys: &wrapped_keys,
    };
    let sig = sign_canonical(&source_keys.signing_key(), "delivery", "source", &unsigned)?;

    Ok(EncryptedEnvelope {
        descriptor: DeliveryDescriptor {
            event_id,
            origin_group_id,
            source_device_id,
            source_membership_id,
            source_seq,
            targets: target_ids,
            created_at_ms,
            expires_at_ms,
            ciphertext_digest,
            ciphertext_length,
            wrapped_keys,
            signature: Signature64(sig),
        },
        ciphertext_body: encrypted.body,
    })
}

/// 接收端验证描述符、完整性与目标授权后解密剪贴板载荷。
pub fn open_clipboard_envelope(
    envelope: &EncryptedEnvelope,
    source_signing_key: &[u8; 32],
    target_membership_id: MembershipId,
    target_keys: &DeviceKeyMaterial,
    now_ms: u64,
) -> ProtocolResult<ClipboardPayload> {
    envelope
        .descriptor
        .verify_source_signature(source_signing_key, now_ms)?;

    if envelope.ciphertext_body.len() as u64 != envelope.descriptor.ciphertext_length {
        return Err(ProtocolError::BindingMismatch(
            "密文实际长度与描述符不一致".to_string(),
        ));
    }
    if sha256(&envelope.ciphertext_body) != envelope.descriptor.ciphertext_digest.0 {
        return Err(ProtocolError::BindingMismatch(
            "密文 SHA-256 摘要校验失败".to_string(),
        ));
    }

    let target_wk = envelope
        .descriptor
        .wrapped_keys
        .iter()
        .find(|w| w.target_membership_id == target_membership_id)
        .ok_or_else(|| {
            ProtocolError::Unauthorized("本设备入组标识不在事件授权目标列表中".to_string())
        })?;

    let wrap_aad = envelope.descriptor.wrap_aad(target_membership_id);
    let content_key = unwrap_content_key(
        &target_keys.agreement_secret(),
        &target_wk.wrapped_key.0,
        &wrap_aad,
    )?;

    let content_aad = envelope.descriptor.content_aad();
    let plaintext = Zeroizing::new(decrypt_content_body(
        &content_key,
        &envelope.ciphertext_body,
        &content_aad,
    )?);
    let payload = decode_payload_bytes(&plaintext)?;
    if payload.kind == ContentKind::File {
        let manifest = payload.file_manifest.as_ref().ok_or_else(|| {
            ProtocolError::BindingMismatch("文件类型载荷缺少 file_manifest 清单".to_string())
        })?;
        manifest.validate(MAX_DIRECT_FILE_BYTES)?;
        if manifest.transfer_id != envelope.descriptor.event_id {
            return Err(ProtocolError::BindingMismatch(
                "文件清单 transfer_id 与事件 event_id 不一致".to_string(),
            ));
        }
    }
    Ok(payload)
}

/// 目标接收确认阶段（区分“已可靠保存”与“已写入剪贴板”两个不同事实）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptPhase {
    /// 目标端已完成验签、解密并可靠落盘。
    Saved,
    /// 目标端已将内容写入系统剪贴板。
    Written,
}

/// 目标端签发的可验证接收回执（服务端暂存确认绝不能替代本回执）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedReceipt {
    /// 回执操作唯一标识（用于幂等处理）。
    pub op_id: OperationId,
    /// 原同步组标识。
    pub origin_group_id: GroupId,
    /// 来源设备标识。
    pub source_device_id: DeviceId,
    /// 来源入组标识。
    pub source_membership_id: MembershipId,
    /// 目标设备标识（必须等于 `SHA-256(target_signing_key)`）。
    pub target_device_id: DeviceId,
    /// 目标入组标识（防止新入组 ID `c2` 继承 `c1` 回执）。
    pub target_membership_id: MembershipId,
    /// 对应事件标识。
    pub event_id: EventId,
    /// 对应投递描述符摘要。
    pub descriptor_digest: Digest32,
    /// 对应密文体摘要。
    pub ciphertext_digest: Digest32,
    /// 确认阶段。
    pub phase: ReceiptPhase,
    /// 签发时间戳（Unix 毫秒）。
    pub issued_at_ms: u64,
    /// 回执有效期截止时间戳（Unix 毫秒）。
    pub expires_at_ms: u64,
    /// 目标设备 Ed25519 签名。
    pub signature: Signature64,
}

#[derive(Serialize)]
struct UnsignedReceipt {
    op_id: OperationId,
    origin_group_id: GroupId,
    source_device_id: DeviceId,
    source_membership_id: MembershipId,
    target_device_id: DeviceId,
    target_membership_id: MembershipId,
    event_id: EventId,
    descriptor_digest: Digest32,
    ciphertext_digest: Digest32,
    phase: ReceiptPhase,
    issued_at_ms: u64,
    expires_at_ms: u64,
}

impl SignedReceipt {
    /// 目标端针对已验证的投递描述符签发接收确认回执。
    pub fn sign_for_descriptor(
        descriptor: &DeliveryDescriptor,
        target_membership_id: MembershipId,
        target_keys: &DeviceKeyMaterial,
        phase: ReceiptPhase,
        now_ms: u64,
    ) -> ProtocolResult<Self> {
        let op_id = OperationId::random();
        let descriptor_digest = descriptor.unsigned_digest()?;
        let target_device_id = DeviceId(target_keys.device_id());
        let expires_at_ms = now_ms.saturating_add(MAX_CONTROL_TTL_MS);

        let unsigned = UnsignedReceipt {
            op_id,
            origin_group_id: descriptor.origin_group_id,
            source_device_id: descriptor.source_device_id,
            source_membership_id: descriptor.source_membership_id,
            target_device_id,
            target_membership_id,
            event_id: descriptor.event_id,
            descriptor_digest,
            ciphertext_digest: descriptor.ciphertext_digest,
            phase,
            issued_at_ms: now_ms,
            expires_at_ms,
        };
        let sig = sign_canonical(&target_keys.signing_key(), "receipt", "target", &unsigned)?;

        Ok(Self {
            op_id,
            origin_group_id: descriptor.origin_group_id,
            source_device_id: descriptor.source_device_id,
            source_membership_id: descriptor.source_membership_id,
            target_device_id,
            target_membership_id,
            event_id: descriptor.event_id,
            descriptor_digest,
            ciphertext_digest: descriptor.ciphertext_digest,
            phase,
            issued_at_ms: now_ms,
            expires_at_ms,
            signature: Signature64(sig),
        })
    }

    /// 基于已持久化的原回执元数据重新签发指定阶段（如刷新过期 `Saved` 回执或事后签发 `Written` 回执）。
    pub fn sign_from_existing(
        existing: &SignedReceipt,
        target_keys: &DeviceKeyMaterial,
        phase: ReceiptPhase,
        now_ms: u64,
    ) -> ProtocolResult<Self> {
        let op_id = OperationId::random();
        let target_device_id = DeviceId(target_keys.device_id());
        if target_device_id != existing.target_device_id {
            return Err(ProtocolError::BindingMismatch(
                "回执目标设备身份与签名私钥不匹配".to_string(),
            ));
        }
        let expires_at_ms = now_ms.saturating_add(MAX_CONTROL_TTL_MS);
        let unsigned = UnsignedReceipt {
            op_id,
            origin_group_id: existing.origin_group_id,
            source_device_id: existing.source_device_id,
            source_membership_id: existing.source_membership_id,
            target_device_id,
            target_membership_id: existing.target_membership_id,
            event_id: existing.event_id,
            descriptor_digest: existing.descriptor_digest,
            ciphertext_digest: existing.ciphertext_digest,
            phase,
            issued_at_ms: now_ms,
            expires_at_ms,
        };
        let sig = sign_canonical(&target_keys.signing_key(), "receipt", "target", &unsigned)?;
        Ok(Self {
            op_id,
            origin_group_id: existing.origin_group_id,
            source_device_id: existing.source_device_id,
            source_membership_id: existing.source_membership_id,
            target_device_id,
            target_membership_id: existing.target_membership_id,
            event_id: existing.event_id,
            descriptor_digest: existing.descriptor_digest,
            ciphertext_digest: existing.ciphertext_digest,
            phase,
            issued_at_ms: now_ms,
            expires_at_ms,
            signature: Signature64(sig),
        })
    }

    /// 来源端核验回执的签名、时效以及与原任务的全部字段强绑定。
    pub fn verify_against(
        &self,
        expected_descriptor: &DeliveryDescriptor,
        expected_target_membership_id: MembershipId,
        target_signing_key: &[u8; 32],
        now_ms: u64,
    ) -> ProtocolResult<()> {
        if self.expires_at_ms < self.issued_at_ms
            || self.expires_at_ms - self.issued_at_ms > MAX_CONTROL_TTL_MS
        {
            return Err(ProtocolError::BudgetExceeded(
                "回执有效期超出 300s 限制".to_string(),
            ));
        }
        if now_ms > self.expires_at_ms {
            return Err(ProtocolError::Expired("接收回执已过期".to_string()));
        }

        let expected_target_device_id =
            DeviceId(zclip_crypto::identity::derive_device_id(target_signing_key));
        let expected_desc_digest = expected_descriptor.unsigned_digest()?;
        if self.origin_group_id != expected_descriptor.origin_group_id
            || self.source_device_id != expected_descriptor.source_device_id
            || self.source_membership_id != expected_descriptor.source_membership_id
            || self.target_device_id != expected_target_device_id
            || self.target_membership_id != expected_target_membership_id
            || self.event_id != expected_descriptor.event_id
            || self.descriptor_digest != expected_desc_digest
            || self.ciphertext_digest != expected_descriptor.ciphertext_digest
        {
            return Err(ProtocolError::BindingMismatch(
                "回执字段与原始投递任务不匹配".to_string(),
            ));
        }

        let unsigned = UnsignedReceipt {
            op_id: self.op_id,
            origin_group_id: self.origin_group_id,
            source_device_id: self.source_device_id,
            source_membership_id: self.source_membership_id,
            target_device_id: self.target_device_id,
            target_membership_id: self.target_membership_id,
            event_id: self.event_id,
            descriptor_digest: self.descriptor_digest,
            ciphertext_digest: self.ciphertext_digest,
            phase: self.phase,
            issued_at_ms: self.issued_at_ms,
            expires_at_ms: self.expires_at_ms,
        };
        verify_canonical(
            target_signing_key,
            "receipt",
            "target",
            &unsigned,
            &self.signature.0,
        )?;
        Ok(())
    }
}

/// 取消投递任务的原因分支（决定签名角色绑定）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CancelReason {
    /// 来源端主动取消（例如目标已被撤销）。
    SourceCancel,
    /// 目标端主动拒收自己的任务。
    RecipientReject,
}

/// 针对单个精确目标任务的签名取消指令。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedCancel {
    /// 取消操作唯一标识。
    pub op_id: OperationId,
    /// 原同步组标识。
    pub origin_group_id: GroupId,
    /// 事件标识。
    pub event_id: EventId,
    /// 描述符摘要。
    pub descriptor_digest: Digest32,
    /// 来源入组标识。
    pub source_membership_id: MembershipId,
    /// 目标入组标识。
    pub target_membership_id: MembershipId,
    /// 取消原因（决定签名角色：`source` 或 `target`）。
    pub reason: CancelReason,
    /// 签发时间。
    pub issued_at_ms: u64,
    /// 过期时间。
    pub expires_at_ms: u64,
    /// 发起方 Ed25519 签名。
    pub signature: Signature64,
}

#[derive(Serialize)]
struct UnsignedCancel {
    op_id: OperationId,
    origin_group_id: GroupId,
    event_id: EventId,
    descriptor_digest: Digest32,
    source_membership_id: MembershipId,
    target_membership_id: MembershipId,
    reason: CancelReason,
    issued_at_ms: u64,
    expires_at_ms: u64,
}

impl SignedCancel {
    /// 签发精确取消指令。
    pub fn sign(
        descriptor: &DeliveryDescriptor,
        target_membership_id: MembershipId,
        reason: CancelReason,
        signer: &DeviceKeyMaterial,
        now_ms: u64,
    ) -> ProtocolResult<Self> {
        let op_id = OperationId::random();
        let descriptor_digest = descriptor.unsigned_digest()?;
        let expires_at_ms = now_ms.saturating_add(MAX_CONTROL_TTL_MS);
        let role = match reason {
            CancelReason::SourceCancel => "source",
            CancelReason::RecipientReject => "target",
        };
        let unsigned = UnsignedCancel {
            op_id,
            origin_group_id: descriptor.origin_group_id,
            event_id: descriptor.event_id,
            descriptor_digest,
            source_membership_id: descriptor.source_membership_id,
            target_membership_id,
            reason,
            issued_at_ms: now_ms,
            expires_at_ms,
        };
        let sig = sign_canonical(&signer.signing_key(), "cancel", role, &unsigned)?;
        Ok(Self {
            op_id,
            origin_group_id: descriptor.origin_group_id,
            event_id: descriptor.event_id,
            descriptor_digest,
            source_membership_id: descriptor.source_membership_id,
            target_membership_id,
            reason,
            issued_at_ms: now_ms,
            expires_at_ms,
            signature: Signature64(sig),
        })
    }

    /// 校验取消指令签名与角色绑定。
    pub fn verify(&self, expected_signer_key: &[u8; 32], now_ms: u64) -> ProtocolResult<()> {
        if self.expires_at_ms < self.issued_at_ms
            || self.expires_at_ms - self.issued_at_ms > MAX_CONTROL_TTL_MS
        {
            return Err(ProtocolError::BudgetExceeded(
                "取消指令有效期超限".to_string(),
            ));
        }
        if now_ms > self.expires_at_ms {
            return Err(ProtocolError::Expired("取消指令已过期".to_string()));
        }
        let role = match self.reason {
            CancelReason::SourceCancel => "source",
            CancelReason::RecipientReject => "target",
        };
        let unsigned = UnsignedCancel {
            op_id: self.op_id,
            origin_group_id: self.origin_group_id,
            event_id: self.event_id,
            descriptor_digest: self.descriptor_digest,
            source_membership_id: self.source_membership_id,
            target_membership_id: self.target_membership_id,
            reason: self.reason,
            issued_at_ms: self.issued_at_ms,
            expires_at_ms: self.expires_at_ms,
        };
        verify_canonical(
            expected_signer_key,
            "cancel",
            role,
            &unsigned,
            &self.signature.0,
        )?;
        Ok(())
    }
}

/// 将剪贴板明文载荷编码为内部二进制字节（加密后进入密文体，不直接暴露于网络）。
pub fn encode_payload_bytes(payload: &ClipboardPayload, out: &mut Vec<u8>) -> ProtocolResult<()> {
    // 含文件传输清单、超长文本或带阅后即焚的大图时采用 v3 扩展帧（避免破坏 v2 固定布局）。
    let is_large_image = payload
        .image_png
        .as_ref()
        .is_some_and(|img| img.len() > 32 * 1024);
    if payload.file_manifest.is_some()
        || payload.text.as_ref().is_some_and(|t| t.len() > 32 * 1024)
        || (is_large_image && payload.ephemeral_ttl_secs.is_some())
    {
        out.push(0x03);
        ciborium::into_writer(payload, out)
            .map_err(|e| ProtocolError::BindingMismatch(format!("编码扩展剪贴板载荷失败: {e}")))?;
        return Ok(());
    }
    // 超 32KiB 的常规纯图片载荷采用 v2 快速二进制帧，零额外拷贝。
    if is_large_image {
        out.push(0x02); // 大载荷快速二进制标记
        out.push(payload.kind.as_code() as u8);
        out.push(u8::from(payload.realtime_eligible));
        out.extend_from_slice(&payload.image_width.unwrap_or(0).to_be_bytes());
        out.extend_from_slice(&payload.image_height.unwrap_or(0).to_be_bytes());
        let text_bytes = payload.text.as_deref().unwrap_or_default().as_bytes();
        out.extend_from_slice(&(text_bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(text_bytes);
        let img = payload.image_png.as_deref().unwrap_or_default();
        out.extend_from_slice(&(img.len() as u32).to_be_bytes());
        out.extend_from_slice(img);
        return Ok(());
    }
    out.push(0x01); // 规范 CBOR 标记
    let cbor = to_canonical_cbor(payload)?;
    out.extend_from_slice(&cbor);
    Ok(())
}

/// 解码解密后的剪贴板明文载荷字节。
pub fn decode_payload_bytes(bytes: &[u8]) -> ProtocolResult<ClipboardPayload> {
    let (&tag, rest) = bytes
        .split_first()
        .ok_or_else(|| ProtocolError::BindingMismatch("明文载荷为空".to_string()))?;
    match tag {
        0x01 => Ok(from_canonical_cbor(rest)?),
        0x03 => {
            let mut cursor = std::io::Cursor::new(rest);
            let payload: ClipboardPayload = ciborium::from_reader(&mut cursor).map_err(|e| {
                ProtocolError::BindingMismatch(format!("解码扩展剪贴板载荷失败: {e}"))
            })?;
            if cursor.position() as usize != rest.len() {
                return Err(ProtocolError::BindingMismatch(
                    "扩展剪贴板载荷存在未消费尾部字节".to_string(),
                ));
            }
            Ok(payload)
        }
        0x02 => {
            if rest.len() < 18 {
                return Err(ProtocolError::BindingMismatch(
                    "大载荷头长度不足".to_string(),
                ));
            }
            let kind = ContentKind::from_code(rest[0] as i64)
                .ok_or_else(|| ProtocolError::BindingMismatch("未知内容类型码".to_string()))?;
            let realtime_eligible = rest[1] != 0;
            let image_width = u32::from_be_bytes(rest[2..6].try_into().unwrap());
            let image_height = u32::from_be_bytes(rest[6..10].try_into().unwrap());
            let text_len = u32::from_be_bytes(rest[10..14].try_into().unwrap()) as usize;
            let rest = &rest[14..];
            if rest.len() < text_len + 4 {
                return Err(ProtocolError::BindingMismatch(
                    "大载荷文本长度越界".to_string(),
                ));
            }
            let text_str = std::str::from_utf8(&rest[..text_len])
                .map_err(|_| ProtocolError::BindingMismatch("大载荷文本非合法 UTF-8".to_string()))?
                .to_string();
            let rest = &rest[text_len..];
            let img_len = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
            let img_bytes = &rest[4..];
            if img_bytes.len() != img_len {
                return Err(ProtocolError::BindingMismatch(
                    "大载荷图片长度不匹配".to_string(),
                ));
            }
            Ok(ClipboardPayload {
                kind,
                text: (!text_str.is_empty()).then_some(text_str),
                image_png: Some(img_bytes.to_vec()),
                image_width: (image_width > 0).then_some(image_width),
                image_height: (image_height > 0).then_some(image_height),
                file_manifest: None,
                realtime_eligible,
                ephemeral_ttl_secs: None,
            })
        }
        other => Err(ProtocolError::VersionIncompatible(format!(
            "未知载荷编码标记: {other}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::membership::{evaluate_group_records, MembershipRecord};

    #[test]
    fn seal_open_receipt_and_forged_rejection() {
        let alice = DeviceKeyMaterial::generate();
        let bob = DeviceKeyMaterial::generate();
        let charlie = DeviceKeyMaterial::generate();

        let g_a = MembershipRecord::create_genesis(&alice, "Mac-A", 1_000).unwrap();
        let gid = g_a.group_id();
        let mid_a = match &g_a {
            MembershipRecord::Genesis(g) => g.membership_id,
            _ => unreachable!(),
        };
        let add_b = MembershipRecord::create_add(
            gid,
            mid_a,
            &alice,
            &bob,
            "Win-B",
            vec![g_a.unsigned_digest().unwrap()],
            2_000,
        )
        .unwrap();
        let mid_b = match &add_b {
            MembershipRecord::Add(a) => a.membership_id,
            _ => unreachable!(),
        };
        let state = evaluate_group_records(&[g_a, add_b]).unwrap();
        let bob_info = state.active_members.get(&mid_b).unwrap();

        let payload = ClipboardPayload::text("端到端加密测试正文", true);
        let env = seal_clipboard_envelope(
            EventId::random(),
            gid,
            mid_a,
            &alice,
            1,
            &[bob_info],
            &payload,
            10_000,
            60_000,
        )
        .unwrap();

        // Bob 正常解封。
        let opened = open_clipboard_envelope(
            &env,
            &alice.public_identity().signing_public_key,
            mid_b,
            &bob,
            12_000,
        )
        .unwrap();
        assert_eq!(opened, payload);

        // 未授权设备 Charlie 无法解封。
        assert!(open_clipboard_envelope(
            &env,
            &alice.public_identity().signing_public_key,
            mid_b,
            &charlie,
            12_000,
        )
        .is_err());

        // Bob 签发回执，Alice 核验通过。
        let receipt = SignedReceipt::sign_for_descriptor(
            &env.descriptor,
            mid_b,
            &bob,
            ReceiptPhase::Saved,
            12_500,
        )
        .unwrap();
        receipt
            .verify_against(
                &env.descriptor,
                mid_b,
                &bob.public_identity().signing_public_key,
                13_000,
            )
            .expect("合法目标回执应通过");

        // 错绑 target_membership_id（例如 c1 回执拿去冒充 c2）必须失败。
        assert!(receipt
            .verify_against(
                &env.descriptor,
                MembershipId::random(),
                &bob.public_identity().signing_public_key,
                13_000,
            )
            .is_err());
    }

    #[test]
    fn large_png_payload_roundtrip() {
        let big_img = vec![0x89u8; 128 * 1024];
        let payload = ClipboardPayload::image_png(big_img.clone(), 1920, 1080, false);
        let mut buf = Vec::new();
        encode_payload_bytes(&payload, &mut buf).unwrap();
        let decoded = decode_payload_bytes(&buf).unwrap();
        assert_eq!(decoded.kind, ContentKind::ImagePng);
        assert_eq!(decoded.image_png.unwrap().len(), big_img.len());
        assert!(!decoded.realtime_eligible);
    }

    #[test]
    fn file_chunk_encryption_and_manifest_validation() {
        let transfer_id = EventId::random();
        let key = random_bytes::<32>();
        let plain = b"file-chunk-payload-for-e2ee-test";
        let (ct, digest) = encrypt_file_chunk(&transfer_id, &key, 0, 0, plain).unwrap();
        let opened = decrypt_file_chunk(&transfer_id, &key, 0, 0, &digest, &ct).unwrap();
        assert_eq!(opened, plain);
        // 跨分块索引调包必须失败。
        assert!(decrypt_file_chunk(&transfer_id, &key, 0, 1, &digest, &ct).is_err());

        assert_eq!(sanitize_file_name("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_file_name("..\\..\\evil.exe"), "evil.exe");
        assert_eq!(sanitize_file_name("..."), "untitled.bin");
        assert_eq!(sanitize_file_name("CON.txt"), "file_CON.txt");
        assert_eq!(sanitize_file_name("nul"), "file_nul");
        assert_eq!(sanitize_file_name("a:b\nc.txt"), "abc.txt");
        assert_eq!(guess_mime_type("vacation.JPG"), "image/jpeg");

        // 复用 FileChunkKey 加解密结果应与单次接口完全一致。
        let chunk_key = FileChunkKey::derive(&key).unwrap();
        let (ct2, digest2) = chunk_key.encrypt_chunk(&transfer_id, 0, 0, plain).unwrap();
        assert_eq!(
            chunk_key
                .decrypt_chunk(&transfer_id, 0, 0, &digest2, &ct2)
                .unwrap(),
            plain
        );

        let manifest = FileTransferManifest {
            transfer_id,
            file_key: key,
            total_size_bytes: plain.len() as u64,
            files: vec![FileItemMeta {
                relative_name: "hello.txt".to_string(),
                mime_type: "text/plain".to_string(),
                size_bytes: plain.len() as u64,
                sha256: Digest32(sha256(plain)),
                chunk_size: FILE_CHUNK_SIZE as u32,
                chunks: vec![FileChunkRef {
                    index: 0,
                    ciphertext_digest: digest,
                    ciphertext_len: ct.len() as u32,
                }],
            }],
        };
        manifest.validate(MAX_DIRECT_FILE_BYTES).unwrap();

        // 非法文件名（冒号、控制字符、Windows 保留设备名）与超大密文块长度必须拒绝。
        for bad_name in [
            "CON",
            "prn.txt",
            "LPT9.log",
            "bad:name.txt",
            "ctrl\nname.txt",
        ] {
            let mut bad_manifest = manifest.clone();
            bad_manifest.files[0].relative_name = bad_name.to_string();
            assert!(
                bad_manifest.validate(MAX_DIRECT_FILE_BYTES).is_err(),
                "应拒绝非法文件名 {bad_name}"
            );
        }
        let mut oversized_chunk = manifest.clone();
        oversized_chunk.files[0].chunks[0].ciphertext_len = FILE_CHUNK_SIZE as u32 + 65;
        assert!(oversized_chunk.validate(MAX_DIRECT_FILE_BYTES).is_err());

        let debug_str = format!("{manifest:?}");
        assert!(debug_str.contains("[REDACTED]"));

        let payload = ClipboardPayload::files(manifest.clone(), None, false);
        let mut encoded = Vec::new();
        encode_payload_bytes(&payload, &mut encoded).unwrap();
        let decoded = decode_payload_bytes(&encoded).unwrap();
        assert_eq!(decoded.kind, ContentKind::File);
        assert_eq!(decoded.file_manifest, Some(manifest));

        // tag 0x03 尾部多余字节必须被拒绝。
        encoded.push(0x00);
        assert!(decode_payload_bytes(&encoded).is_err());
    }

    #[test]
    fn open_envelope_validates_file_manifest_and_duplicate_wrapped_keys() {
        let alice = DeviceKeyMaterial::generate();
        let bob = DeviceKeyMaterial::generate();
        let charlie = DeviceKeyMaterial::generate();

        let g_a = MembershipRecord::create_genesis(&alice, "A", 1_000).unwrap();
        let gid = g_a.group_id();
        let mid_a = match &g_a {
            MembershipRecord::Genesis(g) => g.membership_id,
            _ => unreachable!(),
        };
        let add_b = MembershipRecord::create_add(
            gid,
            mid_a,
            &alice,
            &bob,
            "B",
            vec![g_a.unsigned_digest().unwrap()],
            2_000,
        )
        .unwrap();
        let mid_b = match &add_b {
            MembershipRecord::Add(a) => a.membership_id,
            _ => unreachable!(),
        };
        let add_c = MembershipRecord::create_add(
            gid,
            mid_a,
            &alice,
            &charlie,
            "C",
            vec![add_b.unsigned_digest().unwrap()],
            2_500,
        )
        .unwrap();
        let mid_c = match &add_c {
            MembershipRecord::Add(a) => a.membership_id,
            _ => unreachable!(),
        };
        let state = evaluate_group_records(&[g_a, add_b, add_c]).unwrap();
        let bob_info = state.active_members.get(&mid_b).unwrap();
        let charlie_info = state.active_members.get(&mid_c).unwrap();

        // 1. manifest.transfer_id 与 envelope.descriptor.event_id 不一致必须在 open_clipboard_envelope 拒绝。
        let event_id = EventId::random();
        let mismatched_transfer_id = EventId::random();
        let key = random_bytes::<32>();
        let (ct, digest) = encrypt_file_chunk(&mismatched_transfer_id, &key, 0, 0, b"hi").unwrap();
        let bad_manifest = FileTransferManifest {
            transfer_id: mismatched_transfer_id,
            file_key: key,
            total_size_bytes: 2,
            files: vec![FileItemMeta {
                relative_name: "ok.txt".to_string(),
                mime_type: "text/plain".to_string(),
                size_bytes: 2,
                sha256: Digest32(sha256(b"hi")),
                chunk_size: FILE_CHUNK_SIZE as u32,
                chunks: vec![FileChunkRef {
                    index: 0,
                    ciphertext_digest: digest,
                    ciphertext_len: ct.len() as u32,
                }],
            }],
        };
        let file_payload = ClipboardPayload::files(bad_manifest, None, false);
        let env = seal_clipboard_envelope(
            event_id,
            gid,
            mid_a,
            &alice,
            1,
            &[bob_info],
            &file_payload,
            10_000,
            60_000,
        )
        .unwrap();
        assert!(open_clipboard_envelope(
            &env,
            &alice.public_identity().signing_public_key,
            mid_b,
            &bob,
            12_000,
        )
        .is_err());

        // 2. wrapped_keys 存在重复 target_membership_id 必须在 verify_source_signature 拒绝。
        let mut dup_env = seal_clipboard_envelope(
            EventId::random(),
            gid,
            mid_a,
            &alice,
            2,
            &[bob_info, charlie_info],
            &ClipboardPayload::text("hi", true),
            10_000,
            60_000,
        )
        .unwrap();
        dup_env.descriptor.wrapped_keys[1].target_membership_id = mid_b;
        let unsigned = dup_env.descriptor.as_unsigned();
        let resigned =
            sign_canonical(&alice.signing_key(), "delivery", "source", &unsigned).unwrap();
        dup_env.descriptor.signature = Signature64(resigned);
        assert!(dup_env
            .descriptor
            .verify_source_signature(&alice.public_identity().signing_public_key, 12_000)
            .is_err());
    }

    #[test]
    fn ephemeral_ttl_backward_compat_and_roundtrip() {
        // 1. 常规载荷带 ephemeral_ttl_secs 编解码往返一致，0 秒自动归一为 None。
        let otp = ClipboardPayload::text("验证码 482910", true).with_ephemeral_ttl(Some(90));
        assert_eq!(otp.ephemeral_ttl_secs, Some(90));
        let mut encoded = Vec::new();
        encode_payload_bytes(&otp, &mut encoded).unwrap();
        let decoded = decode_payload_bytes(&encoded).unwrap();
        assert_eq!(decoded, otp);

        let zero_ttl = ClipboardPayload::text("normal", true).with_ephemeral_ttl(Some(0));
        assert_eq!(zero_ttl.ephemeral_ttl_secs, None);

        // 2. 模拟旧版 CBOR（不含 ephemeral_ttl_secs 键）应向后兼容默认解码为 None。
        #[derive(Serialize)]
        struct LegacyClipboardPayload {
            kind: ContentKind,
            text: Option<String>,
            #[serde(with = "serde_bytes")]
            image_png: Option<Vec<u8>>,
            image_width: Option<u32>,
            image_height: Option<u32>,
            file_manifest: Option<FileTransferManifest>,
            realtime_eligible: bool,
        }
        let legacy = LegacyClipboardPayload {
            kind: ContentKind::Text,
            text: Some("旧版客户端正文".to_string()),
            image_png: None,
            image_width: None,
            image_height: None,
            file_manifest: None,
            realtime_eligible: true,
        };
        let mut legacy_bytes = vec![0x01];
        legacy_bytes.extend_from_slice(&to_canonical_cbor(&legacy).unwrap());
        let parsed = decode_payload_bytes(&legacy_bytes).unwrap();
        assert_eq!(parsed.text.as_deref(), Some("旧版客户端正文"));
        assert_eq!(parsed.ephemeral_ttl_secs, None);

        // 3. 大图附带 ephemeral_ttl_secs 时应无损保留该字段。
        let ephemeral_img = ClipboardPayload::image_png(vec![0x89u8; 64 * 1024], 800, 600, false)
            .with_ephemeral_ttl(Some(45));
        let mut img_buf = Vec::new();
        encode_payload_bytes(&ephemeral_img, &mut img_buf).unwrap();
        let img_decoded = decode_payload_bytes(&img_buf).unwrap();
        assert_eq!(img_decoded.ephemeral_ttl_secs, Some(45));
        assert_eq!(img_decoded.image_png.as_ref().unwrap().len(), 64 * 1024);
    }
}
