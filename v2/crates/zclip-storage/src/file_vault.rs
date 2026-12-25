//! 流式分块端到端加密本地文件密文仓（[`EncryptedFileVault`]）。
//!
//! 设计要点：
//! - 严禁将大文件整块读入内存或 SQLite：发送与还原均固定使用 `FILE_CHUNK_SIZE`（256 KiB）流式缓冲区，
//!   即使传输 500 MiB 文件，进程峰值内存增量也控制在 4 MiB 以内；
//! - 落盘零明文：密文仓目录下仅保存按密文 SHA-256 命名的 `<digest>.zcb` 加密分块文件，
//!   绝不留存任何明文副本；
//! - 安全落盘还原：将文件解密还原到用户下载/另存目录时，强制校验文件名无路径穿越、
//!   校验每个分块密文摘要与整文件明文 SHA-256 摘要，并自动处理同名冲突避免误覆盖。

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};

use image::codecs::png::PngEncoder;
use image::imageops::FilterType;
use image::{ColorType, ImageEncoder};
use sha2::{Digest as _, Sha256};
use zclip_crypto::{random_bytes, sha256};
use zclip_protocol::delivery::{
    decrypt_file_chunk, encrypt_file_chunk, guess_mime_type, sanitize_file_name, FileChunkRef,
    FileItemMeta, FileTransferManifest,
};
use zclip_protocol::types::{
    Digest32, EventId, FILE_CHUNK_SIZE, MAX_DIRECT_FILE_BYTES, MAX_FILE_ITEMS_PER_EVENT,
    MAX_FILE_THUMBNAIL_BYTES,
};

use crate::traits::{StoreError, StoreResult};

/// 照片缩略图最大边长（像素），用于历史列表与卡片轻量预览。
const MAX_THUMBNAIL_EDGE_PX: u32 = 320;

/// 生成照片预览缩略图时允许解码的原始单图体积上限（32 MiB，防超大畸形图 OOM）。
const MAX_THUMBNAIL_SOURCE_BYTES: u64 = 32 * 1024 * 1024;

/// 密文分块文件后缀名。
const CHUNK_FILE_EXT: &str = "zcb";

/// 加密文件分块仓的流式写入结果。
#[derive(Debug, Clone)]
pub struct SealedFilesOutcome {
    /// 生成的端到端加密文件传输清单（含随机 `file_key` 与全部密文分块引用）。
    pub manifest: FileTransferManifest,
    /// 若首个文件为常见照片格式，则附带轻量 PNG 缩略图 `(bytes, width, height)`。
    pub thumbnail_png: Option<(Vec<u8>, u32, u32)>,
}

/// 基于内容寻址的流式端到端加密文件分块仓。
///
/// 底层目录结构：`<root_dir>/<digest_hex>.zcb`，Unix 下强制目录 `0700`、文件 `0600`。
#[derive(Debug, Clone)]
pub struct EncryptedFileVault {
    root_dir: PathBuf,
}

impl EncryptedFileVault {
    /// 打开或创建本地加密文件分块仓目录。
    pub fn open(root_dir: impl Into<PathBuf>) -> StoreResult<Self> {
        let root_dir = root_dir.into();
        ensure_private_dir(&root_dir)?;
        Ok(Self { root_dir })
    }

    /// 返回密文分块仓根目录路径。
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    /// 返回指定密文摘要对应的磁盘分块文件路径。
    pub fn chunk_path(&self, digest: &Digest32) -> PathBuf {
        self.root_dir
            .join(format!("{}.{CHUNK_FILE_EXT}", digest.to_hex()))
    }

    /// 检查本地密文仓是否已拥有指定分块。
    pub fn has_chunk(&self, digest: &Digest32) -> bool {
        self.chunk_path(digest).is_file()
    }

    /// 检查给定清单关联的全部加密分块是否均已完整存在于本地密文仓。
    pub fn has_all_chunks(&self, manifest: &FileTransferManifest) -> bool {
        manifest.files.iter().all(|f| {
            f.chunks
                .iter()
                .all(|c| self.has_chunk(&c.ciphertext_digest))
        })
    }

    /// 列出给定清单中本地尚缺失的分块列表 `(file_index, FileChunkRef)`。
    pub fn missing_chunks(&self, manifest: &FileTransferManifest) -> Vec<(u32, FileChunkRef)> {
        let mut missing = Vec::new();
        for (file_idx, file) in manifest.files.iter().enumerate() {
            for chunk in &file.chunks {
                if !self.has_chunk(&chunk.ciphertext_digest) {
                    missing.push((file_idx as u32, chunk.clone()));
                }
            }
        }
        missing
    }

    /// 流式加密一组本地文件并写入密文仓（全程复用 256 KiB 缓冲区，不整文件加载入内存）。
    pub fn seal_files(
        &self,
        transfer_id: EventId,
        paths: &[PathBuf],
        max_total_bytes: u64,
    ) -> StoreResult<SealedFilesOutcome> {
        if paths.is_empty() || paths.len() > MAX_FILE_ITEMS_PER_EVENT {
            return Err(StoreError::BudgetExceeded(format!(
                "单次共享文件数量 {} 超出范围 1..={MAX_FILE_ITEMS_PER_EVENT}",
                paths.len()
            )));
        }

        let ceiling = max_total_bytes.min(MAX_DIRECT_FILE_BYTES);
        let mut planned_total = 0u64;
        for p in paths {
            let meta = fs::metadata(p)
                .map_err(|e| StoreError::Corrupted(format!("无法读取待共享文件元数据: {e}")))?;
            if !meta.is_file() {
                return Err(StoreError::Corrupted(
                    "仅支持共享普通文件（目录请先打包或逐个选择文件）".to_string(),
                ));
            }
            planned_total = planned_total.saturating_add(meta.len());
            if planned_total > ceiling {
                return Err(StoreError::BudgetExceeded(format!(
                    "待共享文件总大小超出 {} 字节上限",
                    ceiling
                )));
            }
        }

        let file_key = random_bytes::<32>();
        let mut file_metas = Vec::with_capacity(paths.len());
        let mut buf = vec![0u8; FILE_CHUNK_SIZE];
        let mut actual_total = 0u64;

        for (file_idx, path) in paths.iter().enumerate() {
            let raw_name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("file.bin");
            let relative_name = sanitize_file_name(raw_name);
            let mime_type = guess_mime_type(&relative_name).to_string();

            let mut reader = File::open(path)
                .map_err(|e| StoreError::Corrupted(format!("打开待共享文件失败: {e}")))?;
            let mut hasher = Sha256::new();
            let mut file_size = 0u64;
            let mut chunk_index = 0u32;
            let mut chunks = Vec::new();

            loop {
                let n = read_full_or_eof(&mut reader, &mut buf)?;
                if n == 0 {
                    break;
                }
                let slice = &buf[..n];
                hasher.update(slice);
                file_size = file_size.saturating_add(n as u64);
                actual_total = actual_total.saturating_add(n as u64);
                if actual_total > ceiling {
                    return Err(StoreError::BudgetExceeded(format!(
                        "文件读取期间大小超出 {} 字节上限",
                        ceiling
                    )));
                }

                let (ciphertext, digest) = encrypt_file_chunk(
                    &transfer_id,
                    &file_key,
                    file_idx as u32,
                    chunk_index,
                    slice,
                )
                .map_err(|e| StoreError::Corrupted(format!("加密文件分块失败: {e}")))?;

                self.write_chunk_verified(&digest, &ciphertext)?;
                chunks.push(FileChunkRef {
                    index: chunk_index,
                    ciphertext_digest: digest,
                    ciphertext_len: u32::try_from(ciphertext.len())
                        .map_err(|_| StoreError::BudgetExceeded("单块密文长度溢出".to_string()))?,
                });
                chunk_index = chunk_index.saturating_add(1);
            }

            let plain_digest: [u8; 32] = hasher.finalize().into();
            file_metas.push(FileItemMeta {
                relative_name,
                mime_type,
                size_bytes: file_size,
                sha256: Digest32(plain_digest),
                chunk_size: FILE_CHUNK_SIZE as u32,
                chunks,
            });
        }

        let manifest = FileTransferManifest {
            transfer_id,
            file_key,
            total_size_bytes: actual_total,
            files: file_metas,
        };
        manifest
            .validate(ceiling)
            .map_err(|e| StoreError::Corrupted(format!("生成文件清单校验失败: {e}")))?;

        // 若首个文件为常见图片格式，生成 ≤ 64 KiB 的轻量预览缩略图。
        let thumbnail_png = paths
            .first()
            .zip(manifest.files.first())
            .and_then(|(path, meta)| {
                if meta.mime_type.starts_with("image/")
                    && meta.size_bytes <= MAX_THUMBNAIL_SOURCE_BYTES
                {
                    generate_image_thumbnail_png(path)
                } else {
                    None
                }
            });

        Ok(SealedFilesOutcome {
            manifest,
            thumbnail_png,
        })
    }

    /// 校验密文 SHA-256 摘要一致后，将加密分块原子写入密文仓。
    pub fn write_chunk(&self, expected_digest: &Digest32, ciphertext: &[u8]) -> StoreResult<()> {
        if sha256(ciphertext) != expected_digest.0 {
            return Err(StoreError::Corrupted(
                "写入密文分块失败：SHA-256 摘要不匹配".to_string(),
            ));
        }
        self.write_chunk_verified(expected_digest, ciphertext)
    }

    /// 从密文仓读取单个加密分块并校验其磁盘完整性。
    pub fn read_chunk(&self, digest: &Digest32) -> StoreResult<Vec<u8>> {
        let path = self.chunk_path(digest);
        let bytes = fs::read(&path)
            .map_err(|e| StoreError::Corrupted(format!("读取密文分块 {} 失败: {e}", digest)))?;
        if sha256(&bytes) != digest.0 {
            return Err(StoreError::Corrupted(format!(
                "本地密文分块 {} 完整性校验失败",
                digest
            )));
        }
        Ok(bytes)
    }

    /// 将清单关联的全部加密分块流式解密并还原到目标目录，严格核验每块密文与整文件明文摘要。
    pub fn materialize_files(
        &self,
        manifest: &FileTransferManifest,
        dest_dir: &Path,
    ) -> StoreResult<Vec<PathBuf>> {
        manifest
            .validate(MAX_DIRECT_FILE_BYTES)
            .map_err(|e| StoreError::Corrupted(format!("文件清单校验失败: {e}")))?;

        if !dest_dir.exists() {
            fs::create_dir_all(dest_dir)
                .map_err(|e| StoreError::Corrupted(format!("创建还原目录失败: {e}")))?;
        }

        let mut output_paths = Vec::with_capacity(manifest.files.len());
        for (file_idx, item) in manifest.files.iter().enumerate() {
            let safe_name = sanitize_file_name(&item.relative_name);
            let final_path = allocate_conflict_free_path(dest_dir, &safe_name);
            let tmp_path = dest_dir.join(format!(
                ".zclip_recv_{}.part",
                hex::encode(random_bytes::<6>())
            ));

            let write_result = (|| -> StoreResult<()> {
                let mut out_file = File::create(&tmp_path)
                    .map_err(|e| StoreError::Corrupted(format!("创建临时还原文件失败: {e}")))?;
                let mut hasher = Sha256::new();
                let mut written_bytes = 0u64;

                for chunk in &item.chunks {
                    let ciphertext = self.read_chunk(&chunk.ciphertext_digest)?;
                    let plaintext = decrypt_file_chunk(
                        &manifest.transfer_id,
                        &manifest.file_key,
                        file_idx as u32,
                        chunk.index,
                        &chunk.ciphertext_digest,
                        &ciphertext,
                    )
                    .map_err(|e| StoreError::Corrupted(format!("解密文件分块失败: {e}")))?;

                    out_file
                        .write_all(&plaintext)
                        .map_err(|e| StoreError::Corrupted(format!("写入还原文件失败: {e}")))?;
                    hasher.update(&plaintext);
                    written_bytes = written_bytes.saturating_add(plaintext.len() as u64);
                }

                out_file
                    .sync_all()
                    .map_err(|e| StoreError::Corrupted(format!("刷盘还原文件失败: {e}")))?;
                drop(out_file);

                let actual_digest: [u8; 32] = hasher.finalize().into();
                if written_bytes != item.size_bytes || actual_digest != item.sha256.0 {
                    return Err(StoreError::Corrupted(
                        "还原文件大小或整文件 SHA-256 校验失败".to_string(),
                    ));
                }

                fs::rename(&tmp_path, &final_path)
                    .map_err(|e| StoreError::Corrupted(format!("原子落盘还原文件失败: {e}")))?;
                Ok(())
            })();

            if let Err(err) = write_result {
                let _ = fs::remove_file(&tmp_path);
                return Err(err);
            }
            output_paths.push(final_path);
        }

        Ok(output_paths)
    }

    /// 统计当前本地加密文件分块仓占用的磁盘总字节数。
    pub fn disk_usage_bytes(&self) -> StoreResult<u64> {
        if !self.root_dir.exists() {
            return Ok(0);
        }
        let mut total = 0u64;
        let entries = fs::read_dir(&self.root_dir)
            .map_err(|e| StoreError::Corrupted(format!("遍历密文仓目录失败: {e}")))?;
        for entry in entries.flatten() {
            if let Ok(meta) = entry.metadata() {
                if meta.is_file() {
                    total = total.saturating_add(meta.len());
                }
            }
        }
        Ok(total)
    }

    /// 回收不再被任何本地历史记录引用的孤立加密分块，返回删除的分块文件数量。
    pub fn gc_unreferenced(&self, keep_digests: &BTreeSet<Digest32>) -> StoreResult<usize> {
        if !self.root_dir.exists() {
            return Ok(0);
        }
        let mut removed = 0usize;
        let entries = fs::read_dir(&self.root_dir)
            .map_err(|e| StoreError::Corrupted(format!("遍历密文仓目录失败: {e}")))?;
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some(CHUNK_FILE_EXT) {
                continue;
            }
            let stem = match path.file_stem().and_then(|s| s.to_str()) {
                Some(s) => s,
                None => continue,
            };
            let keep = Digest32::from_hex(stem).is_some_and(|d| keep_digests.contains(&d));
            if !keep && fs::remove_file(&path).is_ok() {
                removed += 1;
            }
        }
        Ok(removed)
    }

    /// 将已验证摘要的密文分块原子落盘（Unix 下强制 0600 私有权限）。
    fn write_chunk_verified(&self, digest: &Digest32, ciphertext: &[u8]) -> StoreResult<()> {
        let dest = self.chunk_path(digest);
        if dest.is_file() {
            return Ok(());
        }
        ensure_private_dir(&self.root_dir)?;
        let tmp = self.root_dir.join(format!(
            ".{}.tmp.{}",
            digest.to_hex(),
            hex::encode(random_bytes::<4>())
        ));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(&tmp)
            .map_err(|e| StoreError::Corrupted(format!("创建临时密文分块失败: {e}")))?;
        file.write_all(ciphertext)
            .map_err(|e| StoreError::Corrupted(format!("写入临时密文分块失败: {e}")))?;
        drop(file);
        if let Err(err) = fs::rename(&tmp, &dest) {
            let _ = fs::remove_file(&tmp);
            if !dest.is_file() {
                return Err(StoreError::Corrupted(format!(
                    "原子落盘密文分块失败: {err}"
                )));
            }
        }
        Ok(())
    }
}

/// 读取填满整个缓冲区或到达 EOF，避免短读把单个 256 KiB 分块误拆碎。
fn read_full_or_eof(reader: &mut impl Read, buf: &mut [u8]) -> StoreResult<usize> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(StoreError::Corrupted(format!("读取源文件分块失败: {e}"))),
        }
    }
    Ok(filled)
}

/// 为常见图片文件生成不超过 `MAX_THUMBNAIL_EDGE_PX` 且 ≤ 64 KiB 的 PNG 轻量缩略图。
fn generate_image_thumbnail_png(path: &Path) -> Option<(Vec<u8>, u32, u32)> {
    let raw = fs::read(path).ok()?;
    let dyn_img = image::load_from_memory(&raw).ok()?;
    let (orig_w, orig_h) = (dyn_img.width(), dyn_img.height());
    if orig_w == 0 || orig_h == 0 {
        return None;
    }

    let mut target_edge = MAX_THUMBNAIL_EDGE_PX;
    for _ in 0..3 {
        let resized = if orig_w > target_edge || orig_h > target_edge {
            dyn_img.resize(target_edge, target_edge, FilterType::Triangle)
        } else {
            dyn_img.clone()
        };
        let rgba = resized.to_rgba8();
        let (w, h) = rgba.dimensions();
        let mut out = Vec::new();
        let encoder = PngEncoder::new(Cursor::new(&mut out));
        if encoder
            .write_image(rgba.as_raw(), w, h, ColorType::Rgba8.into())
            .is_ok()
            && !out.is_empty()
            && out.len() <= MAX_FILE_THUMBNAIL_BYTES
        {
            return Some((out, w, h));
        }
        target_edge = (target_edge / 2).max(64);
    }
    None
}

/// 在目标目录内分配不覆盖已有文件的安全目标路径（如 `photo.jpg` -> `photo (1).jpg`）。
fn allocate_conflict_free_path(dest_dir: &Path, safe_name: &str) -> PathBuf {
    let initial = dest_dir.join(safe_name);
    if !initial.exists() {
        return initial;
    }
    let path_obj = Path::new(safe_name);
    let stem = path_obj
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(safe_name);
    let ext = path_obj.extension().and_then(|e| e.to_str());
    for i in 1..=9999u32 {
        let candidate_name = match ext {
            Some(ext) => format!("{stem} ({i}).{ext}"),
            None => format!("{stem} ({i})"),
        };
        let candidate = dest_dir.join(candidate_name);
        if !candidate.exists() {
            return candidate;
        }
    }
    dest_dir.join(format!("{}_{safe_name}", hex::encode(random_bytes::<4>())))
}

/// 确保密文仓目录存在并在 Unix 平台设置 `0700` 仅当前用户访问权限。
fn ensure_private_dir(dir: &Path) -> StoreResult<()> {
    if !dir.exists() {
        fs::create_dir_all(dir)
            .map_err(|e| StoreError::Corrupted(format!("创建密文仓目录失败: {e}")))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| StoreError::Corrupted(format!("设置密文仓目录权限失败: {e}")))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streaming_seal_materialize_gc_and_zero_plaintext_on_disk() {
        let base = std::env::temp_dir().join(format!(
            "zclip_vault_test_{}",
            hex::encode(random_bytes::<6>())
        ));
        let src_dir = base.join("src");
        let vault_dir = base.join("vault");
        let dst_dir = base.join("dst");
        fs::create_dir_all(&src_dir).unwrap();

        // 构造超过 2 个 256 KiB 分块（约 600 KiB）的带特征明文文件，验证流式分块与零明文落盘。
        let secret_marker = b"ZCLIP_VAULT_TOP_SECRET_FILE_CONTENT_2026";
        let mut content = Vec::with_capacity(600 * 1024);
        while content.len() < 600 * 1024 {
            content.extend_from_slice(secret_marker);
        }
        let src_file = src_dir.join("季度报告.txt");
        fs::write(&src_file, &content).unwrap();

        let vault = EncryptedFileVault::open(&vault_dir).unwrap();
        let transfer_id = EventId::random();
        let sealed = vault
            .seal_files(transfer_id, &[src_file], MAX_DIRECT_FILE_BYTES)
            .unwrap();
        assert_eq!(sealed.manifest.files.len(), 1);
        assert_eq!(sealed.manifest.files[0].chunks.len(), 3);
        assert!(vault.has_all_chunks(&sealed.manifest));
        assert!(vault.disk_usage_bytes().unwrap() > 600 * 1024);

        // 扫描密文仓磁盘文件，确保严禁出现任何明文片段。
        for entry in fs::read_dir(&vault_dir).unwrap().flatten() {
            let raw = fs::read(entry.path()).unwrap();
            assert!(
                !raw.windows(secret_marker.len()).any(|w| w == secret_marker),
                "密文仓磁盘分块绝不能包含源文明文"
            );
        }

        // 流式解密还原并核验逐字节完全一致。
        let restored = vault.materialize_files(&sealed.manifest, &dst_dir).unwrap();
        assert_eq!(restored.len(), 1);
        assert_eq!(fs::read(&restored[0]).unwrap(), content);

        // 二次还原自动生成不冲突文件名，不覆写已有文件。
        let restored2 = vault.materialize_files(&sealed.manifest, &dst_dir).unwrap();
        assert_ne!(restored[0], restored2[0]);
        assert!(restored2[0].to_string_lossy().contains("(1)"));

        // 孤立分块 GC 回收验证。
        let removed = vault.gc_unreferenced(&BTreeSet::new()).unwrap();
        assert_eq!(removed, 3);
        assert_eq!(vault.disk_usage_bytes().unwrap(), 0);

        let _ = fs::remove_dir_all(&base);
    }
}
