/**
 * @file zclip_ffi.h
 * @brief ZClip v2 跨平台移动端共享内核与低内存分享扩展 C11 ABI 头文件。
 *
 * 内存与安全约定：
 * 1. 所有签名与 `v2/crates/zclip-ffi/src/c_api.rs` 保持 100% 一致；
 * 2. 所有返回 `char*` 的函数均返回由 Rust 堆分配的 UTF-8 JSON 字符串，
 *    调用方必须在读取完毕后调用 `zclip_string_free()` 释放内存，防止泄漏；
 * 3. 所有返回非空 `ZClipMobileHandle*` 的句柄必须在结束使用时调用 `zclip_mobile_free()` 释放；
 * 4. 所有 JSON 响应均采用统一信封格式：
 *    - 成功：`{"ok":true,"data":...}`
 *    - 失败：`{"ok":false,"error":"..."}`（错误信息严格脱敏，绝不含私钥、中转密码或剪贴板明文）；
 * 5. 移动端永久禁止自动覆写系统剪贴板，仅在用户主动触发复制时读取详情明文。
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
 * 自动加载或生成目录下的 `identity.key`、加密 `store.sqlite`、`blobs/` 与可选 `mobile_relay.cbor`。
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
 * @brief 查询本机脱敏设备摘要、成员数、文件缓存占用、中转配置态、已锁定服务端公钥短指纹（`relay_server_fingerprint`）、暂停状态与待发任务数。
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
 * @brief 移动端主动发送链接并原子落盘加密历史与待发任务。
 *
 * @param handle   有效的核心句柄指针。
 * @param url_utf8 待发送的链接内容（以 NUL 结尾的 UTF-8 字符串，不可为空串）。
 * @return UTF-8 JSON 字符串（成功包含 `data.event_id_hex`，需调用 `zclip_string_free()` 释放）。
 */
char* zclip_mobile_send_link_json(
    ZClipMobileHandle* handle,
    const char* url_utf8
);

/**
 * @brief 移动端主动发送 PNG 图片字节并原子落盘加密历史与待发任务。
 *
 * @param handle    有效的核心句柄指针。
 * @param png_bytes PNG 图片原始字节缓冲区指针（不可为 NULL）。
 * @param png_len   PNG 图片字节长度（必须大于 0）。
 * @param width     图片像素宽度（必须大于 0）。
 * @param height    图片像素高度（必须大于 0）。
 * @return UTF-8 JSON 字符串（成功包含 `data.event_id_hex`，需调用 `zclip_string_free()` 释放）。
 */
char* zclip_mobile_send_image_png_json(
    ZClipMobileHandle* handle,
    const uint8_t* png_bytes,
    size_t png_len,
    uint32_t width,
    uint32_t height
);

/**
 * @brief 移动端流式分块加密发送一个或多个本地文件（可选自动预上传至已配置中转）。
 *
 * @param handle          有效的核心句柄指针。
 * @param paths_json_utf8 文件绝对路径列表的 UTF-8 JSON 数组（例如 `["/tmp/a.pdf"]`）。
 * @return UTF-8 JSON 字符串（包含文件摘要、分块数与上传状态，需调用 `zclip_string_free()` 释放）。
 */
char* zclip_mobile_send_files_json(
    ZClipMobileHandle* handle,
    const char* paths_json_utf8
);

/**
 * @brief 校验并还原指定文件事件到本地目录（本地缺失分块时自动从远程中转按需下载后校验还原）。
 *
 * @param handle            有效的核心句柄指针。
 * @param event_id_hex_utf8 32 位十六进制文件事件标识（UTF-8）。
 * @param out_dir_utf8      还原输出目录路径（UTF-8）。
 * @return UTF-8 JSON 字符串（包含还原路径与下载分块数，需调用 `zclip_string_free()` 释放）。
 */
char* zclip_mobile_materialize_file_json(
    ZClipMobileHandle* handle,
    const char* event_id_hex_utf8,
    const char* out_dir_utf8
);

/**
 * @brief 分页查询本地加密历史轻量摘要列表（不含图片原始大字节）。
 *
 * `query_json_utf8` 可传 NULL 或空串以采用默认查询；非空时支持 `kind`、`keyword`、`pinned_only`、`cursor`、`limit`。
 * 每条摘要完整暴露 `pinned`、`file_count`、`total_file_bytes`、`primary_file_name`、`files_ready_locally`。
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
 * @brief 按需解密并获取单条历史完整详情（包含全文、Base64 PNG 或文件清单供用户手动复制/导出）。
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
 * @brief 设置或取消单条历史记录的收藏置顶状态。
 *
 * @param handle            有效的核心句柄指针。
 * @param event_id_hex_utf8 32 位十六进制事件标识字符串（UTF-8）。
 * @param pinned            非 0 表示收藏置顶，0 表示取消收藏。
 * @return UTF-8 JSON 字符串（需调用 `zclip_string_free()` 释放）。
 */
char* zclip_mobile_set_history_pinned_json(
    ZClipMobileHandle* handle,
    const char* event_id_hex_utf8,
    int32_t pinned
);

/**
 * @brief 删除单条本地历史记录并同步回收孤立加密文件分块与无引用存储。
 *
 * @param handle            有效的核心句柄指针。
 * @param event_id_hex_utf8 32 位十六进制事件标识字符串（UTF-8）。
 * @return UTF-8 JSON 字符串（需调用 `zclip_string_free()` 释放）。
 */
char* zclip_mobile_delete_history_json(
    ZClipMobileHandle* handle,
    const char* event_id_hex_utf8
);

/**
 * @brief 清空本地历史记录并同步回收孤立加密文件分块。
 *
 * @param handle      有效的核心句柄指针。
 * @param keep_pinned 非 0 表示保留已收藏条目，0 表示清空全部历史。
 * @return UTF-8 JSON 字符串（需调用 `zclip_string_free()` 释放）。
 */
char* zclip_mobile_clear_history_json(
    ZClipMobileHandle* handle,
    int32_t keep_pinned
);

/**
 * @brief 按最大保留条数与最长天数清理过期未收藏历史，并执行 `gc_storage` 与密文仓 GC。
 *
 * @param handle    有效的核心句柄指针。
 * @param max_items 最大保留未收藏条数（小于 0 表示不限制条数）。
 * @param max_days  最长保留天数（小于 0 表示不限制天数）。
 * @return UTF-8 JSON 字符串（需调用 `zclip_string_free()` 释放）。
 */
char* zclip_mobile_prune_history_json(
    ZClipMobileHandle* handle,
    int64_t max_items,
    int64_t max_days
);

/**
 * @brief 切换同步暂停或恢复状态。
 *
 * @param handle 有效的核心句柄指针。
 * @param paused 非 0 表示暂停同步，0 表示恢复同步。
 * @return UTF-8 JSON 字符串（需调用 `zclip_string_free()` 释放）。
 */
char* zclip_mobile_set_paused_json(
    ZClipMobileHandle* handle,
    int32_t paused
);

/**
 * @brief 列出当前同步组活跃成员与待审批隔离成员列表。
 *
 * @param handle 有效的核心句柄指针。
 * @return UTF-8 JSON 字符串（需调用 `zclip_string_free()` 释放）。
 */
char* zclip_mobile_list_members_json(ZClipMobileHandle* handle);

/**
 * @brief 审批通过处于隔离态的待确认成员。
 *
 * @param handle                 有效的核心句柄指针。
 * @param membership_id_hex_utf8 32 位十六进制入组标识（UTF-8）。
 * @return UTF-8 JSON 字符串（需调用 `zclip_string_free()` 释放）。
 */
char* zclip_mobile_approve_member_json(
    ZClipMobileHandle* handle,
    const char* membership_id_hex_utf8
);

/**
 * @brief 移除同步组内指定成员并终止其活跃待发任务。
 *
 * @param handle                 有效的核心句柄指针。
 * @param membership_id_hex_utf8 32 位十六进制入组标识（UTF-8）。
 * @return UTF-8 JSON 字符串（需调用 `zclip_string_free()` 释放）。
 */
char* zclip_mobile_remove_member_json(
    ZClipMobileHandle* handle,
    const char* membership_id_hex_utf8
);

/**
 * @brief 主动退出当前同步组并重置为单机创世组（100% 保留本地历史）。
 *
 * @param handle 有效的核心句柄指针。
 * @return UTF-8 JSON 字符串（需调用 `zclip_string_free()` 释放）。
 */
char* zclip_mobile_exit_group_json(ZClipMobileHandle* handle);

/**
 * @brief 配置或清空远程密文中转服务地址与可选连接密码/注册码（加密落盘，绝不留明文密码）。
 *
 * - `relay_url_utf8` 传 NULL 或空串表示清除中转配置；
 * - `relay_password_utf8` 可传 NULL 或空串，支持 `allowlist` 模式下已入白名单设备纯 Ed25519 免密认证；
 * - 若 URL 未变化，自动保留此前已钉扎或 TOFU 锁定的服务端公钥指纹。
 *
 * @param handle              有效的核心句柄指针。
 * @param relay_url_utf8      中转基础地址（UTF-8，可为 NULL）。
 * @param relay_password_utf8 可选中转连接密码或一次性注册码（UTF-8，可为 NULL 或空串）。
 * @return UTF-8 JSON 字符串（包含 `relay_configured` 与 `relay_server_fingerprint`，需调用 `zclip_string_free()` 释放）。
 */
char* zclip_mobile_configure_relay_json(
    ZClipMobileHandle* handle,
    const char* relay_url_utf8,
    const char* relay_password_utf8
);

/**
 * @brief 配置或清空远程密文中转地址、可选连接密码/注册码与可选服务端 64 位十六进制 Ed25519 钉扎公钥。
 *
 * - `relay_url_utf8` 传 NULL 或空串表示清除中转配置；
 * - `relay_password_or_token_utf8` 可传 NULL 或空串（支持白名单设备免密接入或传入一次性注册码）；
 * - `server_pubkey_hex_utf8` 传 64 位十六进制公钥时显式钉扎，传空串时清除既有钉扎，传 NULL 且 URL 未变时保留既有钉扎。
 *
 * @param handle                       有效的核心句柄指针。
 * @param relay_url_utf8               中转基础地址（UTF-8，可为 NULL）。
 * @param relay_password_or_token_utf8 可选中转连接密码或一次性注册码（UTF-8，可为 NULL）。
 * @param server_pubkey_hex_utf8       可选服务端 64 位十六进制 Ed25519 公钥（UTF-8，可为 NULL）。
 * @return UTF-8 JSON 字符串（包含 `relay_configured` 与 `relay_server_fingerprint`，需调用 `zclip_string_free()` 释放）。
 */
char* zclip_mobile_configure_relay_pinned_json(
    ZClipMobileHandle* handle,
    const char* relay_url_utf8,
    const char* relay_password_or_token_utf8,
    const char* server_pubkey_hex_utf8
);

/**
 * @brief 自动识别 `zclip-lan://` 与 `zclip-relay://` 配对邀请码并执行双签配对入组。
 *
 * 跨网配对支持无密码 `PairingGrant` 自动准入，并自动将邀请码携带的服务端公钥钉扎持久化。
 *
 * @param handle              有效的核心句柄指针。
 * @param code_utf8           完整配对邀请码（UTF-8，不可为 NULL）。
 * @param relay_password_utf8 可选跨网中转连接密码（UTF-8，可为 NULL，未传时自动使用 `PairingGrant` 免密准入）。
 * @return UTF-8 JSON 字符串（需调用 `zclip_string_free()` 释放）。
 */
char* zclip_mobile_join_pairing_code_json(
    ZClipMobileHandle* handle,
    const char* code_utf8,
    const char* relay_password_utf8
);

/**
 * @brief 申请一次性跨网 `zclip-relay://` 配对邀请码并立即返回供界面展示。
 *
 * @param handle   有效的核心句柄指针。
 * @param ttl_secs 邀请有效期秒数（传 0 表示使用默认 300 秒）。
 * @return UTF-8 JSON 字符串（包含 `invite_code` 与 `short_code`，需调用 `zclip_string_free()` 释放）。
 */
char* zclip_mobile_create_relay_pairing_invite_json(
    ZClipMobileHandle* handle,
    uint64_t ttl_secs
);

/**
 * @brief 完成最近一次申请的跨网 `zclip-relay://` 配对邀请握手并合入新成员。
 *
 * @param handle       有效的核心句柄指针。
 * @param timeout_secs 等待超时秒数（传 0 表示使用默认 300 秒）。
 * @return UTF-8 JSON 字符串（包含新成员摘要，需调用 `zclip_string_free()` 释放）。
 */
char* zclip_mobile_complete_relay_pairing_invite_json(
    ZClipMobileHandle* handle,
    uint64_t timeout_secs
);

/**
 * @brief 执行一次按需跨设备同步（刷新出站队列 + 分页离线补收 + 提交目标签名回执）。
 *
 * 永久严守不自动覆写移动端系统剪贴板红线；同步完成后立即释放临时异步运行时，零闲置线程驻留。
 *
 * @param handle 有效的核心句柄指针。
 * @return UTF-8 JSON 字符串（需调用 `zclip_string_free()` 释放）。
 */
char* zclip_mobile_sync_now_json(ZClipMobileHandle* handle);

/**
 * @brief 面向 iOS 快捷指令与 Android 快捷磁贴的一键加密推送并快速出站同步入口。
 *
 * 自动识别链接或纯文本并原子加密入库；存在对端成员时立即执行一次有界快速出站同步，
 * 返回脱敏推送报告（绝不回显明文），完成后立即释放临时异步运行时。
 *
 * @param handle    有效的核心句柄指针。
 * @param text_utf8 待推送的文本或链接内容（以 NUL 结尾的 UTF-8 字符串，不可为空串）。
 * @return UTF-8 JSON 字符串（需调用 `zclip_string_free()` 释放）。
 */
char* zclip_mobile_quick_push_text_json(
    ZClipMobileHandle* handle,
    const char* text_utf8
);

/**
 * @brief 面向 iOS 快捷指令与 Android 快捷磁贴的用户显式拉取最新非文件记录入口。
 *
 * 可选在拉取前先执行一次轻量远程补收（`sync_first != 0`），随后按用户显式请求解密返回最新一条
 * 非文件记录的展示摘要与正文（响应体包含 `explicit_user_action: true`）；无可用记录时 `data` 为 `null`。
 * 安全约定：本函数绝不自动覆写移动端系统剪贴板，仅在用户主动触发快捷指令/磁贴时由宿主显式写入。
 *
 * @param handle     有效的核心句柄指针。
 * @param sync_first 非 0 表示拉取前先执行轻量补收，0 表示仅读取本地最新非文件记录。
 * @return UTF-8 JSON 字符串（需调用 `zclip_string_free()` 释放）。
 */
char* zclip_mobile_quick_pull_latest_json(
    ZClipMobileHandle* handle,
    int32_t sync_first
);

/**
 * @brief 超轻量分享扩展文本加密入队入口（专为 iOS Share Extension 与 Android Share Intent 设计）。
 *
 * 本函数不启动任何后台轮询或网络连接：打开共享容器内的既有密钥与加密数据库 ->
 * 端到端加密原子写入 `history + event_blobs + outbox` -> 立刻释放句柄与密钥内存。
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
 * @brief 超轻量分享扩展链接加密入队入口（专为 iOS `UTType.url` 与 Android 链接分享设计）。
 *
 * @param shared_dir_utf8   App Group 或应用共享私有目录路径（以 NUL 结尾的 UTF-8）。
 * @param platform_code     平台码（`ZCLIP_PLATFORM_ANDROID` 或 `ZCLIP_PLATFORM_IOS`）。
 * @param display_name_utf8 本机展示名称（以 NUL 结尾的 UTF-8）。
 * @param url_utf8          分享传入的链接字符串（以 NUL 结尾的 UTF-8）。
 * @return UTF-8 JSON 字符串（包含 `data.event_id_hex` 与 `data.queued_targets`，需调用 `zclip_string_free()` 释放）。
 */
char* zclip_share_enqueue_link_json(
    const char* shared_dir_utf8,
    int32_t platform_code,
    const char* display_name_utf8,
    const char* url_utf8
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
