//! 面向 Swift / Kotlin / C 的安全 C ABI 导出层。
//!
//! 安全与内存契约：
//! - 全部 `extern "C"` 函数统一使用 [`std::panic::catch_unwind`] 拦截 panic，严禁跨 FFI 边界展开导致 UB；
//! - 所有指针入参均先做空指针与 UTF-8 合法性校验，异常时返回结构化 JSON 错误信封 `{"ok":false,"error":"..."}`；
//! - 错误信封严禁泄露剪贴板明文、私钥或配对凭据；
//! - 任何返回 `*mut c_char` 的函数均由 Rust 堆分配，调用方必须使用 [`zclip_string_free`] 释放；
//! - 任何非空的 `*mut ZClipMobileHandle` 必须使用 [`zclip_mobile_free`] 释放。

use std::ffi::{c_char, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;

use serde::{Deserialize, Serialize};
use zclip_protocol::delivery::ContentKind;
use zclip_protocol::types::EventId;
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

/// 统一失败 JSON 响应信封（严禁包含任何剪贴板明文或私钥）。
#[derive(Serialize)]
struct JsonErrEnvelope<'a> {
    /// 固定为 `false`。
    ok: bool,
    /// 脱敏中文错误说明。
    error: &'a str,
}

/// 发送文本成功返回的轻量载荷。
#[derive(Serialize)]
struct SendEventData {
    /// 新生成事件的十六进制标识。
    event_id_hex: String,
}

/// C ABI 历史查询 JSON 入参 DTO。
#[derive(Debug, Default, Deserialize)]
struct QueryHistoryRequestDto {
    /// 可选内容类型过滤（`"text"` / `"link"` / `"image_png"`）。
    #[serde(default)]
    kind: Option<ContentKind>,
    /// 可选关键字过滤（不区分大小写）。
    #[serde(default)]
    keyword: Option<String>,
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
}

impl HistorySummaryDto {
    /// 由存储层轻量摘要构造 JSON DTO。
    fn from_domain(item: HistorySummary) -> Self {
        Self {
            event_id_hex: item.event_id.to_hex(),
            created_at_ms: item.created_at_ms,
            kind: item.kind,
            preview_summary: item.preview_summary,
            source_device_id_masked: mask_device_id(&item.source_device_id),
            source_membership_id_hex: item.source_membership_id.to_hex(),
            is_local: item.is_local,
            is_startup: item.is_startup,
            is_backfill: item.is_backfill,
            image_width: item.image_width,
            image_height: item.image_height,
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
    fn from_domain(page: HistoryPage) -> Self {
        Self {
            items: page
                .items
                .into_iter()
                .map(HistorySummaryDto::from_domain)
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

/// 分页查询移动端加密历史摘要列表 JSON（必须通过 [`zclip_string_free`] 释放返回值）。
///
/// `query_json_utf8` 为空指针或空串时使用默认条件（不过滤类型与关键字、`limit = 50`）。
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
        let page = core.query_history(req.kind, req.keyword, cursor, limit)?;
        Ok(HistoryPageDto::from_domain(page))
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
        let event_id_hex = read_required_utf8(event_id_hex_utf8, "event_id_hex_utf8")?;
        let event_id = EventId::from_hex(event_id_hex.trim())
            .ok_or_else(|| FfiError::InvalidArgument("event_id_hex 格式非法".to_string()))?;
        core.get_history_detail(event_id)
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

/// 对错误文案做脱敏与长度收敛，确保绝不透出敏感明文或超长底层信息。
fn sanitize_error_message(err: &FfiError) -> String {
    let raw = match err {
        // 针对外部反序列化错误只返回精简说明，避免 serde_json 片段意外回显输入正文。
        FfiError::Json(_) => "输入 JSON 格式非法或字段类型不匹配".to_string(),
        other => other.to_string(),
    };
    raw.chars().take(160).collect()
}
