//! 面向 Swift / Kotlin / C 的安全 C ABI 导出层。
//!
//! 安全与内存契约：
//! - 全部 `extern "C"` 函数统一使用 [`std::panic::catch_unwind`] 拦截 panic，严禁跨 FFI 边界展开导致 UB；
//! - 所有指针入参均先做空指针与 UTF-8 合法性校验，异常时返回结构化 JSON 错误信封 `{"ok":false,"error":"..."}`；
//! - 错误信封严禁泄露剪贴板明文、私钥、中转密码或配对凭据；
//! - 任何返回 `*mut c_char` 的函数均由 Rust 堆分配，调用方必须使用 [`zclip_string_free`] 释放；
//! - 任何非空的 `*mut ZClipMobileHandle` 必须使用 [`zclip_mobile_free`] 释放。

use std::ffi::{c_char, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zclip_protocol::delivery::ContentKind;
use zclip_protocol::types::{EventId, MembershipId, MAX_CIPHERTEXT_BYTES};
use zclip_storage::{HistoryCursor, HistoryPage, HistorySummary};

use crate::mobile_core::{mask_device_id, MobileCore, MobilePlatform};
use crate::share_ext::ShareExtensionBridge;
use crate::{FfiError, FfiResult};

/// 移动端共享内核不透明句柄（C 端仅持有指针，不得解引用内部结构）。
pub struct ZClipMobileHandle {
    /// 底层移动端核心门面实例。
    inner: MobileCore,
}

/// 统一成功 JSON 响应信封。
#[derive(Serialize)]
struct JsonOkEnvelope<T: Serialize> {
    /// 固定为 `true`。
    ok: bool,
    /// 成功业务数据。
    data: T,
}

/// 统一失败 JSON 响应信封（严禁包含任何剪贴板明文、私钥或中转密码）。
#[derive(Serialize)]
struct JsonErrEnvelope<'a> {
    /// 固定为 `false`。
    ok: bool,
    /// 脱敏中文错误说明。
    error: &'a str,
}

/// 发送单条内容成功返回的轻量载荷。
#[derive(Serialize)]
struct SendEventData {
    /// 新生成事件的十六进制标识。
    event_id_hex: String,
}

/// 单项布尔状态变更结果。
#[derive(Serialize)]
struct UpdatedBoolData {
    /// 是否更新成功或当前生效值。
    updated: bool,
}

/// 暂停态更新结果。
#[derive(Serialize)]
struct PausedStateData {
    /// 当前是否处于暂停态。
    paused: bool,
}

/// 远程中转配置更新结果。
#[derive(Serialize)]
struct RelayConfiguredData {
    /// 当前是否已配置远程中转。
    relay_configured: bool,
    /// 已钉扎或 TOFU 锁定的远程中转服务端公钥短指纹（未锁定时为 `null`）。
    relay_server_fingerprint: Option<String>,
}

/// 清空历史返回结构。
#[derive(Serialize)]
struct ClearHistoryData {
    /// 实际删除的历史记录数。
    cleared_count: usize,
    /// 是否保留了收藏置顶项。
    kept_pinned: bool,
}

/// 退组重置返回结构。
#[derive(Serialize)]
struct ExitGroupData {
    /// 重置后的全新单机创世组标识（十六进制）。
    current_group_id_hex: String,
    /// 重置后的本机新入组标识（十六进制）。
    self_membership_id_hex: String,
    /// 联动终止的旧组活跃出站任务数。
    revoked_outbox_tasks: usize,
    /// 是否重置为单机创世组。
    self_reset_to_standalone: bool,
}

/// C ABI 历史查询 JSON 入参 DTO。
#[derive(Debug, Default, Deserialize)]
struct QueryHistoryRequestDto {
    /// 可选内容类型过滤（`"text"` / `"link"` / `"image_png"` / `"file"`）。
    #[serde(default)]
    kind: Option<ContentKind>,
    /// 可选关键字过滤（不区分大小写）。
    #[serde(default)]
    keyword: Option<String>,
    /// 是否仅显示已收藏置顶条目。
    #[serde(default)]
    pinned_only: bool,
    /// 可选分页续扫游标。
    #[serde(default)]
    cursor: Option<HistoryCursorDto>,
    /// 单页最大条数（默认 50）。
    #[serde(default)]
    limit: Option<usize>,
}

/// 面向跨语言 JSON 的游标 DTO（使用十六进制字符串表示 `event_id`）。
#[derive(Debug, Clone, Serialize, Deserialize)]
struct HistoryCursorDto {
    /// 上页最后一条记录的创建时间戳（Unix 毫秒）。
    created_at_ms: u64,
    /// 上页最后一条记录的十六进制事件标识。
    event_id_hex: String,
}

impl HistoryCursorDto {
    /// 转为存储层强类型游标。
    fn into_domain(self) -> FfiResult<HistoryCursor> {
        let event_id = EventId::from_hex(self.event_id_hex.trim())
            .ok_or_else(|| FfiError::InvalidArgument("cursor.event_id_hex 格式非法".to_string()))?;
        Ok(HistoryCursor {
            created_at_ms: self.created_at_ms,
            event_id,
        })
    }

    /// 由存储层强类型游标构造 JSON DTO。
    fn from_domain(cursor: HistoryCursor) -> Self {
        Self {
            created_at_ms: cursor.created_at_ms,
            event_id_hex: cursor.event_id.to_hex(),
        }
    }
}

/// 面向跨语言 JSON 的轻量历史摘要 DTO。
#[derive(Serialize)]
struct HistorySummaryDto {
    /// 事件唯一标识（十六进制）。
    event_id_hex: String,
    /// 创建时间戳（Unix 毫秒）。
    created_at_ms: u64,
    /// 内容类型。
    kind: ContentKind,
    /// 是否已收藏置顶。
    pinned: bool,
    /// 截断后的展示摘要。
    preview_summary: String,
    /// 脱敏后的来源设备标识。
    source_device_id_masked: String,
    /// 来源入组标识（十六进制）。
    source_membership_id_hex: String,
    /// 是否由本机产生。
    is_local: bool,
    /// 是否为启动采集。
    is_startup: bool,
    /// 是否为离线补收。
    is_backfill: bool,
    /// 图片宽度（若为图片）。
    image_width: Option<u32>,
    /// 图片高度（若为图片）。
    image_height: Option<u32>,
    /// 文件条目数（非文件为 0）。
    file_count: usize,
    /// 文件总字节数（非文件为 0）。
    total_file_bytes: u64,
    /// 首个共享文件展示名称（非文件为 `null`）。
    primary_file_name: Option<String>,
    /// 文件分块是否已全部在本地密文仓就绪（非文件恒为 `true`）。
    files_ready_locally: bool,
}

impl HistorySummaryDto {
    /// 由存储层轻量摘要与本地文件仓就绪态构造 JSON DTO（零 N+1 查库）。
    fn from_domain(item: HistorySummary, core: &MobileCore) -> Self {
        let files_ready_locally = core.is_summary_files_ready(&item);
        Self {
            event_id_hex: item.event_id.to_hex(),
            created_at_ms: item.created_at_ms,
            kind: item.kind,
            pinned: item.pinned,
            preview_summary: item.preview_summary,
            source_device_id_masked: mask_device_id(&item.source_device_id),
            source_membership_id_hex: item.source_membership_id.to_hex(),
            is_local: item.is_local,
            is_startup: item.is_startup,
            is_backfill: item.is_backfill,
            image_width: item.image_width,
            image_height: item.image_height,
            file_count: item.file_count,
            total_file_bytes: item.total_file_bytes,
            primary_file_name: item.primary_file_name,
            files_ready_locally,
        }
    }
}

/// 面向跨语言 JSON 的分页历史返回结构。
#[derive(Serialize)]
struct HistoryPageDto {
    /// 本页轻量摘要列表。
    items: Vec<HistorySummaryDto>,
    /// 下一页游标（无更多记录时为 `null`）。
    next_cursor: Option<HistoryCursorDto>,
}

impl HistoryPageDto {
    /// 由存储层分页结果构造 JSON DTO。
    fn from_domain(page: HistoryPage, core: &MobileCore) -> Self {
        Self {
            items: page
                .items
                .into_iter()
                .map(|item| HistorySummaryDto::from_domain(item, core))
                .collect(),
            next_cursor: page.next_cursor.map(HistoryCursorDto::from_domain),
        }
    }
}

/// 打开或初始化移动端核心句柄；任意参数错误或初始化失败返回空指针。
///
/// # Safety
/// - `data_dir_utf8` 与 `display_name_utf8` 必须为合法的以 NUL 结尾的 UTF-8 字符串指针（或为空指针，空指针将安全返回 `NULL`）；
/// - 返回的非空句柄必须在不再使用时交由 [`zclip_mobile_free`] 释放。
#[no_mangle]
pub unsafe extern "C" fn zclip_mobile_open(
    data_dir_utf8: *const c_char,
    platform_code: i32,
    display_name_utf8: *const c_char,
) -> *mut ZClipMobileHandle {
    let result = catch_unwind(AssertUnwindSafe(|| -> FfiResult<*mut ZClipMobileHandle> {
        let data_dir = read_required_utf8(data_dir_utf8, "data_dir_utf8")?;
        let display_name = read_required_utf8(display_name_utf8, "display_name_utf8")?;
        let platform = MobilePlatform::from_code(platform_code)?;
        let core = MobileCore::open(data_dir, platform, display_name)?;
        Ok(Box::into_raw(Box::new(ZClipMobileHandle { inner: core })))
    }));

    match result {
        Ok(Ok(ptr)) => ptr,
        Ok(Err(_)) | Err(_) => std::ptr::null_mut(),
    }
}

/// 释放由 [`zclip_mobile_open`] 创建的移动端核心句柄；传入空指针时安全忽略。
///
/// # Safety
/// - `handle` 必须为空指针，或由 [`zclip_mobile_open`] 返回且尚未释放的有效指针；
/// - 严禁对同一句柄重复调用释放。
#[no_mangle]
pub unsafe extern "C" fn zclip_mobile_free(handle: *mut ZClipMobileHandle) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !handle.is_null() {
            // SAFETY: 调用方保证 handle 为 zclip_mobile_open 分配且仅释放一次。
            let boxed = unsafe { Box::from_raw(handle) };
            drop(boxed);
        }
    }));
}

/// 获取脱敏后的移动端设备与同步摘要 JSON（必须通过 [`zclip_string_free`] 释放返回值）。
///
/// # Safety
/// - `handle` 必须为空指针或由 [`zclip_mobile_open`] 返回的有效句柄指针。
#[no_mangle]
pub unsafe extern "C" fn zclip_mobile_device_summary_json(
    handle: *mut ZClipMobileHandle,
) -> *mut c_char {
    run_json_ffi(|| {
        let core = borrow_handle(handle)?;
        core.device_summary()
    })
}

/// 移动端主动发送纯文本并返回事件标识 JSON（必须通过 [`zclip_string_free`] 释放返回值）。
///
/// # Safety
/// - `handle` 必须为空指针或由 [`zclip_mobile_open`] 返回的有效句柄指针；
/// - `text_utf8` 必须为空指针或合法的以 NUL 结尾的 UTF-8 字符串指针。
#[no_mangle]
pub unsafe extern "C" fn zclip_mobile_send_text_json(
    handle: *mut ZClipMobileHandle,
    text_utf8: *const c_char,
) -> *mut c_char {
    run_json_ffi(|| {
        let core = borrow_handle(handle)?;
        let text = read_required_utf8(text_utf8, "text_utf8")?;
        let event_id = core.send_text(text)?;
        Ok(SendEventData {
            event_id_hex: event_id.to_hex(),
        })
    })
}

/// 移动端主动发送链接并返回事件标识 JSON（必须通过 [`zclip_string_free`] 释放返回值）。
///
/// # Safety
/// - `handle` 必须为空指针或有效句柄；`url_utf8` 必须为空指针或合法的以 NUL 结尾的 UTF-8 字符串。
#[no_mangle]
pub unsafe extern "C" fn zclip_mobile_send_link_json(
    handle: *mut ZClipMobileHandle,
    url_utf8: *const c_char,
) -> *mut c_char {
    run_json_ffi(|| {
        let core = borrow_handle(handle)?;
        let url = read_required_utf8(url_utf8, "url_utf8")?;
        let event_id = core.send_link(url)?;
        Ok(SendEventData {
            event_id_hex: event_id.to_hex(),
        })
    })
}

/// 移动端主动发送 PNG 图片字节并返回事件标识 JSON（必须通过 [`zclip_string_free`] 释放返回值）。
///
/// # Safety
/// - `handle` 必须为空指针或有效句柄；
/// - 当 `png_len > 0` 时，`png_bytes` 必须指向至少 `png_len` 字节可读内存。
#[no_mangle]
pub unsafe extern "C" fn zclip_mobile_send_image_png_json(
    handle: *mut ZClipMobileHandle,
    png_bytes: *const u8,
    png_len: usize,
    width: u32,
    height: u32,
) -> *mut c_char {
    run_json_ffi(|| {
        let core = borrow_handle(handle)?;
        if png_bytes.is_null() || png_len == 0 {
            return Err(FfiError::InvalidArgument(
                "png_bytes 不能为空且 png_len 必须大于 0".to_string(),
            ));
        }
        if png_len > MAX_CIPHERTEXT_BYTES {
            return Err(FfiError::InvalidArgument(format!(
                "PNG 图片大小超出上限（最大 {MAX_CIPHERTEXT_BYTES} 字节）"
            )));
        }
        // SAFETY: 已校验非空与上限，且调用方保证缓冲有效长度为 png_len。
        let bytes = unsafe { std::slice::from_raw_parts(png_bytes, png_len) }.to_vec();
        let event_id = core.send_image_png(bytes, width, height)?;
        Ok(SendEventData {
            event_id_hex: event_id.to_hex(),
        })
    })
}

/// 移动端流式分块加密发送文件列表并返回报告 JSON（`paths_json_utf8` 为 JSON 字符串数组 `["/path/a", ...]`）。
///
/// # Safety
/// - `handle` 必须为空指针或有效句柄；`paths_json_utf8` 必须为空指针或合法 UTF-8 JSON 字符串。
#[no_mangle]
pub unsafe extern "C" fn zclip_mobile_send_files_json(
    handle: *mut ZClipMobileHandle,
    paths_json_utf8: *const c_char,
) -> *mut c_char {
    run_json_ffi(|| {
        let core = borrow_handle(handle)?;
        let raw = read_required_utf8(paths_json_utf8, "paths_json_utf8")?;
        let paths: Vec<PathBuf> = serde_json::from_str::<Vec<String>>(&raw)?
            .into_iter()
            .map(PathBuf::from)
            .collect();
        core.send_files(&paths)
    })
}

/// 按需校验并还原指定文件事件到 `out_dir_utf8`（本地缺失分块时自动从中转按需下载后还原）。
///
/// # Safety
/// - `handle` 必须为空指针或有效句柄；字符串指针必须为空指针或合法 UTF-8 C 字符串。
#[no_mangle]
pub unsafe extern "C" fn zclip_mobile_materialize_file_json(
    handle: *mut ZClipMobileHandle,
    event_id_hex_utf8: *const c_char,
    out_dir_utf8: *const c_char,
) -> *mut c_char {
    run_json_ffi(|| {
        let core = borrow_handle(handle)?;
        let event_id = parse_event_id_ptr(event_id_hex_utf8, "event_id_hex_utf8")?;
        let out_dir = read_required_utf8(out_dir_utf8, "out_dir_utf8")?;
        core.materialize_file(event_id, Path::new(&out_dir))
    })
}

/// 分页查询移动端加密历史摘要列表 JSON（支持 `pinned_only` 过滤，完整暴露文件字段与本地就绪态）。
///
/// `query_json_utf8` 为空指针或空串时使用默认条件（不过滤类型、关键字与收藏态、`limit = 50`）。
///
/// # Safety
/// - `handle` 必须为空指针或由 [`zclip_mobile_open`] 返回的有效句柄指针；
/// - `query_json_utf8` 可为空指针，非空时必须为合法的以 NUL 结尾的 UTF-8 字符串指针。
#[no_mangle]
pub unsafe extern "C" fn zclip_mobile_query_history_json(
    handle: *mut ZClipMobileHandle,
    query_json_utf8: *const c_char,
) -> *mut c_char {
    run_json_ffi(|| {
        let core = borrow_handle(handle)?;
        let req = match read_optional_utf8(query_json_utf8, "query_json_utf8")? {
            Some(raw) if !raw.trim().is_empty() => {
                serde_json::from_str::<QueryHistoryRequestDto>(&raw)?
            }
            _ => QueryHistoryRequestDto::default(),
        };
        let cursor = match req.cursor {
            Some(c) => Some(c.into_domain()?),
            None => None,
        };
        let limit = req.limit.unwrap_or(50);
        let page =
            core.query_history_with_options(req.kind, req.keyword, req.pinned_only, cursor, limit)?;
        Ok(HistoryPageDto::from_domain(page, core))
    })
}

/// 按需解密并获取单条历史完整详情 JSON（必须通过 [`zclip_string_free`] 释放返回值）。
///
/// # Safety
/// - `handle` 必须为空指针或由 [`zclip_mobile_open`] 返回的有效句柄指针；
/// - `event_id_hex_utf8` 必须为空指针或合法的以 NUL 结尾的 UTF-8 字符串指针。
#[no_mangle]
pub unsafe extern "C" fn zclip_mobile_get_detail_json(
    handle: *mut ZClipMobileHandle,
    event_id_hex_utf8: *const c_char,
) -> *mut c_char {
    run_json_ffi(|| {
        let core = borrow_handle(handle)?;
        let event_id = parse_event_id_ptr(event_id_hex_utf8, "event_id_hex_utf8")?;
        core.get_history_detail(event_id)
    })
}

/// 设置或取消单条历史的收藏置顶状态（`pinned != 0` 为收藏）。
///
/// # Safety
/// - `handle` 必须为空指针或有效句柄；`event_id_hex_utf8` 为合法 UTF-8 C 字符串或空指针。
#[no_mangle]
pub unsafe extern "C" fn zclip_mobile_set_history_pinned_json(
    handle: *mut ZClipMobileHandle,
    event_id_hex_utf8: *const c_char,
    pinned: i32,
) -> *mut c_char {
    run_json_ffi(|| {
        let core = borrow_handle(handle)?;
        let event_id = parse_event_id_ptr(event_id_hex_utf8, "event_id_hex_utf8")?;
        let updated = core.set_history_pinned(event_id, pinned != 0)?;
        Ok(UpdatedBoolData { updated })
    })
}

/// 删除单条本地历史记录并同步回收孤立加密文件分块。
///
/// # Safety
/// - `handle` 必须为空指针或有效句柄；`event_id_hex_utf8` 为合法 UTF-8 C 字符串或空指针。
#[no_mangle]
pub unsafe extern "C" fn zclip_mobile_delete_history_json(
    handle: *mut ZClipMobileHandle,
    event_id_hex_utf8: *const c_char,
) -> *mut c_char {
    run_json_ffi(|| {
        let core = borrow_handle(handle)?;
        let event_id = parse_event_id_ptr(event_id_hex_utf8, "event_id_hex_utf8")?;
        let updated = core.delete_history(event_id)?;
        Ok(UpdatedBoolData { updated })
    })
}

/// 清空本地历史记录（`keep_pinned != 0` 保留收藏项）并同步回收孤立分块。
///
/// # Safety
/// - `handle` 必须为空指针或有效句柄。
#[no_mangle]
pub unsafe extern "C" fn zclip_mobile_clear_history_json(
    handle: *mut ZClipMobileHandle,
    keep_pinned: i32,
) -> *mut c_char {
    run_json_ffi(|| {
        let core = borrow_handle(handle)?;
        let keep = keep_pinned != 0;
        let cleared_count = core.clear_history_with_options(keep)?;
        Ok(ClearHistoryData {
            cleared_count,
            kept_pinned: keep,
        })
    })
}

/// 清理超限或过期未收藏历史并执行 `gc_storage` 与密文仓 GC（`max_items < 0` 或 `max_days < 0` 表示不限制对应维度）。
///
/// # Safety
/// - `handle` 必须为空指针或有效句柄。
#[no_mangle]
pub unsafe extern "C" fn zclip_mobile_prune_history_json(
    handle: *mut ZClipMobileHandle,
    max_items: i64,
    max_days: i64,
) -> *mut c_char {
    run_json_ffi(|| {
        let core = borrow_handle(handle)?;
        let max_items_opt = if max_items >= 0 {
            Some(usize::try_from(max_items).unwrap_or(usize::MAX))
        } else {
            None
        };
        let max_age_ms = if max_days >= 0 {
            Some((max_days as u64).saturating_mul(24 * 60 * 60 * 1000))
        } else {
            None
        };
        core.prune_history(max_items_opt, max_age_ms)
    })
}

/// 切换同步暂停或恢复状态（`paused != 0` 为暂停）。
///
/// # Safety
/// - `handle` 必须为空指针或有效句柄。
#[no_mangle]
pub unsafe extern "C" fn zclip_mobile_set_paused_json(
    handle: *mut ZClipMobileHandle,
    paused: i32,
) -> *mut c_char {
    run_json_ffi(|| {
        let core = borrow_handle(handle)?;
        let now_paused = core.set_paused(paused != 0)?;
        Ok(PausedStateData { paused: now_paused })
    })
}

/// 列出当前同步组全部活跃成员与待审批隔离成员。
///
/// # Safety
/// - `handle` 必须为空指针或有效句柄。
#[no_mangle]
pub unsafe extern "C" fn zclip_mobile_list_members_json(
    handle: *mut ZClipMobileHandle,
) -> *mut c_char {
    run_json_ffi(|| {
        let core = borrow_handle(handle)?;
        core.list_members()
    })
}

/// 审批通过处于隔离态的待确认成员。
///
/// # Safety
/// - `handle` 必须为空指针或有效句柄；`membership_id_hex_utf8` 为 32 位十六进制 C 字符串或空指针。
#[no_mangle]
pub unsafe extern "C" fn zclip_mobile_approve_member_json(
    handle: *mut ZClipMobileHandle,
    membership_id_hex_utf8: *const c_char,
) -> *mut c_char {
    run_json_ffi(|| {
        let core = borrow_handle(handle)?;
        let mid = parse_membership_id_ptr(membership_id_hex_utf8, "membership_id_hex_utf8")?;
        core.approve_member(mid)
    })
}

/// 移除同步组内指定成员并终止其活跃出站任务。
///
/// # Safety
/// - `handle` 必须为空指针或有效句柄；`membership_id_hex_utf8` 为 32 位十六进制 C 字符串或空指针。
#[no_mangle]
pub unsafe extern "C" fn zclip_mobile_remove_member_json(
    handle: *mut ZClipMobileHandle,
    membership_id_hex_utf8: *const c_char,
) -> *mut c_char {
    run_json_ffi(|| {
        let core = borrow_handle(handle)?;
        let mid = parse_membership_id_ptr(membership_id_hex_utf8, "membership_id_hex_utf8")?;
        core.remove_member(mid)
    })
}

/// 主动退出当前同步组并重置为全新单机创世组（保留全部本地历史）。
///
/// # Safety
/// - `handle` 必须为空指针或有效句柄。
#[no_mangle]
pub unsafe extern "C" fn zclip_mobile_exit_group_json(
    handle: *mut ZClipMobileHandle,
) -> *mut c_char {
    run_json_ffi(|| {
        let core = borrow_handle(handle)?;
        let outcome = core.exit_group()?;
        Ok(ExitGroupData {
            current_group_id_hex: outcome.current_group_id.to_hex(),
            self_membership_id_hex: outcome.self_membership_id.to_hex(),
            revoked_outbox_tasks: outcome.revoked_outbox_tasks,
            self_reset_to_standalone: outcome.self_reset_to_standalone,
        })
    })
}

/// 配置或清空远程密文中转地址与可选连接密码/注册码（`relay_url_utf8` 为空指针或空串表示清空；
/// `relay_password_utf8` 可为空指针或空串以支持已入白名单设备纯 Ed25519 免密接入）。
///
/// # Safety
/// - `handle` 必须为空指针或有效句柄；`relay_url_utf8` 与 `relay_password_utf8` 可为空指针或合法 UTF-8 C 字符串。
#[no_mangle]
pub unsafe extern "C" fn zclip_mobile_configure_relay_json(
    handle: *mut ZClipMobileHandle,
    relay_url_utf8: *const c_char,
    relay_password_utf8: *const c_char,
) -> *mut c_char {
    run_json_ffi(|| {
        let core = borrow_handle(handle)?;
        let url = read_optional_utf8(relay_url_utf8, "relay_url_utf8")?;
        let password = read_optional_utf8(relay_password_utf8, "relay_password_utf8")?;
        let relay_configured = core.configure_relay(url, password)?;
        Ok(RelayConfiguredData {
            relay_configured,
            relay_server_fingerprint: core.relay_server_fingerprint(),
        })
    })
}

/// 配置或清空远程密文中转地址、可选连接密码/注册码与可选服务端 64 位十六进制 Ed25519 钉扎公钥。
///
/// - `relay_url_utf8` 为空指针或空串表示清空配置；
/// - `relay_password_or_token_utf8` 可为空指针或空串（支持 `allowlist` 模式下白名单设备免密接入）；
/// - `server_pubkey_hex_utf8` 为 64 位十六进制字符串时显式钉扎服务端公钥，为空串时清除既有钉扎，为空指针且 URL 未变时保留既有钉扎。
///
/// # Safety
/// - `handle` 必须为空指针或有效句柄；各字符串指针可为空指针或合法 UTF-8 C 字符串。
#[no_mangle]
pub unsafe extern "C" fn zclip_mobile_configure_relay_pinned_json(
    handle: *mut ZClipMobileHandle,
    relay_url_utf8: *const c_char,
    relay_password_or_token_utf8: *const c_char,
    server_pubkey_hex_utf8: *const c_char,
) -> *mut c_char {
    run_json_ffi(|| {
        let core = borrow_handle(handle)?;
        let url = read_optional_utf8(relay_url_utf8, "relay_url_utf8")?;
        let password =
            read_optional_utf8(relay_password_or_token_utf8, "relay_password_or_token_utf8")?;
        let pubkey_hex = read_optional_utf8(server_pubkey_hex_utf8, "server_pubkey_hex_utf8")?;
        let relay_configured = core.configure_relay_pinned(url, password, pubkey_hex)?;
        Ok(RelayConfiguredData {
            relay_configured,
            relay_server_fingerprint: core.relay_server_fingerprint(),
        })
    })
}

/// 自动识别 `zclip-lan://` 与 `zclip-relay://` 邀请码并完成双签配对入组。
///
/// # Safety
/// - `handle` 必须为空指针或有效句柄；`code_utf8` 为必填 UTF-8 C 字符串，`relay_password_utf8` 可为空指针。
#[no_mangle]
pub unsafe extern "C" fn zclip_mobile_join_pairing_code_json(
    handle: *mut ZClipMobileHandle,
    code_utf8: *const c_char,
    relay_password_utf8: *const c_char,
) -> *mut c_char {
    run_json_ffi(|| {
        let core = borrow_handle(handle)?;
        let code = read_required_utf8(code_utf8, "code_utf8")?;
        let relay_password = read_optional_utf8(relay_password_utf8, "relay_password_utf8")?;
        core.join_pairing_code(&code, relay_password)
    })
}

/// 申请一次性跨网 `zclip-relay://` 配对邀请码并立即返回供界面展示（`ttl_secs == 0` 使用默认 300 秒）。
///
/// # Safety
/// - `handle` 必须为空指针或有效句柄。
#[no_mangle]
pub unsafe extern "C" fn zclip_mobile_create_relay_pairing_invite_json(
    handle: *mut ZClipMobileHandle,
    ttl_secs: u64,
) -> *mut c_char {
    run_json_ffi(|| {
        let core = borrow_handle(handle)?;
        let ttl = if ttl_secs == 0 { None } else { Some(ttl_secs) };
        core.create_relay_pairing_invite(ttl)
    })
}

/// 完成最近一次申请的跨网 `zclip-relay://` 配对邀请握手（`timeout_secs == 0` 使用默认 300 秒）。
///
/// # Safety
/// - `handle` 必须为空指针或有效句柄。
#[no_mangle]
pub unsafe extern "C" fn zclip_mobile_complete_relay_pairing_invite_json(
    handle: *mut ZClipMobileHandle,
    timeout_secs: u64,
) -> *mut c_char {
    run_json_ffi(|| {
        let core = borrow_handle(handle)?;
        let timeout = if timeout_secs == 0 {
            None
        } else {
            Some(timeout_secs)
        };
        core.complete_relay_pairing_invite(timeout)
    })
}

/// 执行一次按需跨设备同步（刷新出站队列 + 分页离线补收 + 提交目标签名回执，永久禁止自动覆写剪贴板）。
///
/// # Safety
/// - `handle` 必须为空指针或有效句柄。
#[no_mangle]
pub unsafe extern "C" fn zclip_mobile_sync_now_json(handle: *mut ZClipMobileHandle) -> *mut c_char {
    run_json_ffi(|| {
        let core = borrow_handle(handle)?;
        core.sync_now()
    })
}

/// 面向 iOS 快捷指令与 Android 快捷磁贴的一键发送入口：加密入库文本/链接并立即执行一次有界快速出站同步。
///
/// # Safety
/// - `handle` 必须为空指针或由 [`zclip_mobile_open`] 返回的有效句柄指针；
/// - `text_utf8` 必须为空指针或合法的以 NUL 结尾的 UTF-8 字符串指针。
#[no_mangle]
pub unsafe extern "C" fn zclip_mobile_quick_push_text_json(
    handle: *mut ZClipMobileHandle,
    text_utf8: *const c_char,
) -> *mut c_char {
    run_json_ffi(|| {
        let core = borrow_handle(handle)?;
        let text = read_required_utf8(text_utf8, "text_utf8")?;
        core.quick_push_text_and_sync(&text)
    })
}

/// 面向 iOS 快捷指令与 Android 快捷磁贴的用户显式拉取入口：
/// 可选先执行一次轻量补收（`sync_first != 0`），再按用户显式动作解密返回最新一条非文件记录。
///
/// 安全约定：绝不自动覆写移动端系统剪贴板，由宿主快捷指令/磁贴在当前用户显式动作内决定是否写入剪贴板。
///
/// # Safety
/// - `handle` 必须为空指针或由 [`zclip_mobile_open`] 返回的有效句柄指针。
#[no_mangle]
pub unsafe extern "C" fn zclip_mobile_quick_pull_latest_json(
    handle: *mut ZClipMobileHandle,
    sync_first: i32,
) -> *mut c_char {
    run_json_ffi(|| {
        let core = borrow_handle(handle)?;
        core.quick_pull_latest_for_explicit_copy(sync_first != 0)
    })
}

/// 极低内存分享扩展文本加密入队入口（执行完毕立即释放句柄与密钥，返回 JSON 需由 [`zclip_string_free`] 释放）。
///
/// # Safety
/// - 全部字符串指针可为空指针（安全返回错误 JSON），非空时必须指向合法的以 NUL 结尾的 UTF-8 字符串。
#[no_mangle]
pub unsafe extern "C" fn zclip_share_enqueue_text_json(
    shared_dir_utf8: *const c_char,
    platform_code: i32,
    display_name_utf8: *const c_char,
    text_utf8: *const c_char,
) -> *mut c_char {
    run_json_ffi(|| {
        let shared_dir = read_required_utf8(shared_dir_utf8, "shared_dir_utf8")?;
        let display_name = read_required_utf8(display_name_utf8, "display_name_utf8")?;
        let text = read_required_utf8(text_utf8, "text_utf8")?;
        let platform = MobilePlatform::from_code(platform_code)?;
        ShareExtensionBridge::enqueue_shared_text(
            Path::new(&shared_dir),
            platform,
            &display_name,
            text,
        )
    })
}

/// 极低内存分享扩展链接加密入队入口（专为 iOS `UTType.url` 与 Android 浏览器链接分享打造）。
///
/// # Safety
/// - 全部字符串指针可为空指针（安全返回错误 JSON），非空时必须指向合法的以 NUL 结尾的 UTF-8 字符串。
#[no_mangle]
pub unsafe extern "C" fn zclip_share_enqueue_link_json(
    shared_dir_utf8: *const c_char,
    platform_code: i32,
    display_name_utf8: *const c_char,
    url_utf8: *const c_char,
) -> *mut c_char {
    run_json_ffi(|| {
        let shared_dir = read_required_utf8(shared_dir_utf8, "shared_dir_utf8")?;
        let display_name = read_required_utf8(display_name_utf8, "display_name_utf8")?;
        let url = read_required_utf8(url_utf8, "url_utf8")?;
        let platform = MobilePlatform::from_code(platform_code)?;
        ShareExtensionBridge::enqueue_shared_link(
            Path::new(&shared_dir),
            platform,
            &display_name,
            url,
        )
    })
}

/// 释放由本库各 `*_json` C ABI 函数分配的 UTF-8 字符串；传入空指针时安全忽略。
///
/// # Safety
/// - `ptr` 必须为空指针，或由本库 `*_json` 函数返回且尚未释放的有效指针；
/// - 严禁对同一指针重复释放。
#[no_mangle]
pub unsafe extern "C" fn zclip_string_free(ptr: *mut c_char) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !ptr.is_null() {
            // SAFETY: 调用方保证 ptr 来自本库 CString::into_raw 且仅释放一次。
            let owned = unsafe { CString::from_raw(ptr) };
            drop(owned);
        }
    }));
}

/// 统一执行返回 JSON 信封的 FFI 逻辑，捕获全部 panic 并转为脱敏错误 JSON。
fn run_json_ffi<T, F>(operation: F) -> *mut c_char
where
    T: Serialize,
    F: FnOnce() -> FfiResult<T>,
{
    let outcome = catch_unwind(AssertUnwindSafe(operation));
    let json = match outcome {
        Ok(Ok(data)) => serde_json::to_string(&JsonOkEnvelope { ok: true, data })
            .unwrap_or_else(|_| r#"{"ok":false,"error":"响应 JSON 序列化失败"}"#.to_string()),
        Ok(Err(err)) => {
            let safe_msg = sanitize_error_message(&err);
            serde_json::to_string(&JsonErrEnvelope {
                ok: false,
                error: &safe_msg,
            })
            .unwrap_or_else(|_| r#"{"ok":false,"error":"错误信封序列化失败"}"#.to_string())
        }
        Err(_) => r#"{"ok":false,"error":"内部发生未预期异常并已被安全拦截"}"#.to_string(),
    };
    into_raw_c_string(json)
}

/// 校验并借用不透明移动端核心句柄。
fn borrow_handle<'a>(handle: *mut ZClipMobileHandle) -> FfiResult<&'a MobileCore> {
    if handle.is_null() {
        return Err(FfiError::InvalidArgument("handle 不能为空指针".to_string()));
    }
    // SAFETY: 非空指针由调用方保证指向有效的 ZClipMobileHandle。
    let wrapper = unsafe { &*handle };
    Ok(&wrapper.inner)
}

/// 从 C 字符串指针解析 32 位十六进制 [`EventId`]。
fn parse_event_id_ptr(ptr: *const c_char, field_name: &str) -> FfiResult<EventId> {
    let hex_str = read_required_utf8(ptr, field_name)?;
    EventId::from_hex(hex_str.trim())
        .ok_or_else(|| FfiError::InvalidArgument(format!("{field_name} 格式非法")))
}

/// 从 C 字符串指针解析 32 位十六进制 [`MembershipId`]。
fn parse_membership_id_ptr(ptr: *const c_char, field_name: &str) -> FfiResult<MembershipId> {
    let hex_str = read_required_utf8(ptr, field_name)?;
    MembershipId::from_hex(hex_str.trim())
        .ok_or_else(|| FfiError::InvalidArgument(format!("{field_name} 格式非法")))
}

/// 读取必需的以 NUL 结尾的 UTF-8 C 字符串，空指针或非法编码均返回明确错误。
fn read_required_utf8(ptr: *const c_char, field_name: &str) -> FfiResult<String> {
    if ptr.is_null() {
        return Err(FfiError::InvalidArgument(format!(
            "{field_name} 不能为空指针"
        )));
    }
    // SAFETY: 已校验非空，且调用方保证字符串以 NUL 结尾。
    let c_str = unsafe { CStr::from_ptr(ptr) };
    c_str
        .to_str()
        .map(ToOwned::to_owned)
        .map_err(|_| FfiError::InvalidArgument(format!("{field_name} 不是合法的 UTF-8 字符串")))
}

/// 读取可选的以 NUL 结尾的 UTF-8 C 字符串（空指针返回 `Ok(None)`）。
fn read_optional_utf8(ptr: *const c_char, field_name: &str) -> FfiResult<Option<String>> {
    if ptr.is_null() {
        return Ok(None);
    }
    read_required_utf8(ptr, field_name).map(Some)
}

/// 将 Rust `String` 转为 C 端堆分配字符串；若意外包含 NUL 字节则降级为固定安全错误 JSON。
fn into_raw_c_string(s: String) -> *mut c_char {
    match CString::new(s) {
        Ok(cs) => cs.into_raw(),
        Err(_) => CString::new(r#"{"ok":false,"error":"输出字符串包含非法空字节"}"#)
            .expect("固定降级错误 JSON 不含空字节")
            .into_raw(),
    }
}

/// 对错误文案做脱敏与长度收敛，确保绝不透出敏感明文、中转密码或超长底层信息。
fn sanitize_error_message(err: &FfiError) -> String {
    let raw = match err {
        // 针对外部反序列化错误只返回精简说明，避免 serde_json 片段意外回显输入正文。
        FfiError::Json(_) => "输入 JSON 格式非法或字段类型不匹配".to_string(),
        other => other.to_string(),
    };
    raw.chars().take(160).collect()
}
