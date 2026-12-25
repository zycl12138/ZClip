/**
 * @file zclip_ffi.h
 * @brief ZClip v2 跨平台移动端共享内核与低内存分享扩展 C ABI 头文件。
 *
 * 内存与安全约定：
 * 1. 所有签名与 `v2/crates/zclip-ffi/src/c_api.rs` 保持 100% 一致；
 * 2. 所有返回 `char*` 的函数均返回由 Rust 堆分配的 UTF-8 JSON 字符串，
 *    调用方必须在读取完毕后调用 `zclip_string_free()` 释放内存，防止泄漏；
 * 3. 所有返回非空 `ZClipMobileHandle*` 的句柄必须在结束使用时调用 `zclip_mobile_free()` 释放；
 * 4. 所有 JSON 响应均采用统一信封格式：
 *    - 成功：`{"ok":true,"data":...}`
 *    - 失败：`{"ok":false,"error":"..."}`（错误信息严格脱敏，绝不含私钥或剪贴板明文）；
 * 5. 移动端首版永久禁止自动覆写系统剪贴板，仅在用户主动触发复制时读取详情明文。
 */

#ifndef ZCLIP_FFI_H
#define ZCLIP_FFI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** 移动端平台码：Android。 */
#define ZCLIP_PLATFORM_ANDROID 1

/** 移动端平台码：iOS。 */
#define ZCLIP_PLATFORM_IOS 2

/**
 * @brief ZClip 移动端共享内核不透明句柄。
 *
 * 调用方仅持有指针，严禁尝试解引用或直接 `free()`，必须交由 `zclip_mobile_free()` 释放。
 */
typedef struct ZClipMobileHandle ZClipMobileHandle;

/**
 * @brief 打开或初始化移动端共享数据目录，创建核心句柄。
 *
 * 自动加载或生成目录下的 `identity.key` 与加密 `store.sqlite`。
 *
 * @param data_dir_utf8     共享数据目录绝对路径（以 NUL 结尾的 UTF-8 字符串，不可为 NULL）。
 * @param platform_code     平台码（`ZCLIP_PLATFORM_ANDROID` 或 `ZCLIP_PLATFORM_IOS`）。
 * @param display_name_utf8 本机展示名称（以 NUL 结尾的 UTF-8 字符串，不可为 NULL）。
 * @return 成功返回非空句柄；任意参数错误或初始化失败安全返回 NULL。
 */
ZClipMobileHandle* zclip_mobile_open(
    const char* data_dir_utf8,
    int32_t platform_code,
    const char* display_name_utf8
);

/**
 * @brief 释放由 `zclip_mobile_open()` 创建的核心句柄并自动清零内存中密钥材料。
 *
 * 传入 NULL 时为安全空操作；严禁对同一句柄重复释放。
 *
 * @param handle 待释放的核心句柄指针。
 */
void zclip_mobile_free(ZClipMobileHandle* handle);

/**
 * @brief 查询本机脱敏设备摘要、成员数、暂停状态与待发任务数。
 *
 * @param handle 有效的核心句柄指针。
 * @return UTF-8 JSON 字符串（需调用 `zclip_string_free()` 释放）。
 */
char* zclip_mobile_device_summary_json(ZClipMobileHandle* handle);

/**
 * @brief 移动端主动发送纯文本并原子落盘加密历史与待发任务。
 *
 * @param handle    有效的核心句柄指针。
 * @param text_utf8 待发送的纯文本内容（以 NUL 结尾的 UTF-8 字符串，不可为空串）。
 * @return UTF-8 JSON 字符串（成功包含 `data.event_id_hex`，需调用 `zclip_string_free()` 释放）。
 */
char* zclip_mobile_send_text_json(
    ZClipMobileHandle* handle,
    const char* text_utf8
);

/**
 * @brief 分页查询本地加密历史轻量摘要列表（不含图片原始大字节）。
 *
 * `query_json_utf8` 可传 NULL 或空串以采用默认查询（不限类型与关键字、`limit = 50`）；
 * 非空时格式示例：`{"kind":"text","keyword":"hello","cursor":{"created_at_ms":1700000000000,"event_id_hex":"..."},"limit":20}`。
 *
 * @param handle          有效的核心句柄指针。
 * @param query_json_utf8 可选查询条件 JSON 字符串（以 NUL 结尾的 UTF-8，可为 NULL）。
 * @return UTF-8 JSON 字符串（包含 `data.items` 与 `data.next_cursor`，需调用 `zclip_string_free()` 释放）。
 */
char* zclip_mobile_query_history_json(
    ZClipMobileHandle* handle,
    const char* query_json_utf8
);

/**
 * @brief 按需解密并获取单条历史完整详情（包含全文或 Base64 PNG 图片供用户手动复制）。
 *
 * @param handle            有效的核心句柄指针。
 * @param event_id_hex_utf8 32 位十六进制事件标识字符串（以 NUL 结尾的 UTF-8）。
 * @return UTF-8 JSON 字符串（未命中时 `data` 为 `null`，需调用 `zclip_string_free()` 释放）。
 */
char* zclip_mobile_get_detail_json(
    ZClipMobileHandle* handle,
    const char* event_id_hex_utf8
);

/**
 * @brief 超轻量分享扩展文本加密入队入口（专为 iOS Share Extension 与 Android Share Intent 设计）。
 *
 * 本函数不启动任何后台轮询或网络连接：打开共享容器内的既有密钥与加密数据库 ->
 * 端到端加密原子写入 `history + event_blobs + outbox` -> 立刻释放句柄与密钥内存。
 * 主应用下次启动或唤醒后可直接从同一共享目录接续投递。
 *
 * @param shared_dir_utf8   App Group 或应用共享私有目录路径（以 NUL 结尾的 UTF-8）。
 * @param platform_code     平台码（`ZCLIP_PLATFORM_ANDROID` 或 `ZCLIP_PLATFORM_IOS`）。
 * @param display_name_utf8 本机展示名称（以 NUL 结尾的 UTF-8）。
 * @param text_utf8         分享传入的文本内容（以 NUL 结尾的 UTF-8）。
 * @return UTF-8 JSON 字符串（包含 `data.event_id_hex` 与 `data.queued_targets`，需调用 `zclip_string_free()` 释放）。
 */
char* zclip_share_enqueue_text_json(
    const char* shared_dir_utf8,
    int32_t platform_code,
    const char* display_name_utf8,
    const char* text_utf8
);

/**
 * @brief 释放由本头文件任意 `*_json` 函数返回的堆分配字符串。
 *
 * 传入 NULL 时为安全空操作；严禁对同一指针重复释放。
 *
 * @param ptr 待释放的 C 字符串指针。
 */
void zclip_string_free(char* ptr);

#ifdef __cplusplus
}
#endif

#endif /* ZCLIP_FFI_H */
