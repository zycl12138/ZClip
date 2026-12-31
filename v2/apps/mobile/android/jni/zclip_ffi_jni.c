/**
 * @file zclip_ffi_jni.c
 * @brief ZClip v2 Android JNI 极薄 C11 胶水层，桥接 `ZClipNativeFfi` 与 `zclip_ffi.h`。
 *
 * 内存与安全约定：
 * 1. 所有从 Rust 返回的 `char*` JSON 均在转换为 `jstring` 后立刻调用 `zclip_string_free()` 释放；
 * 2. 所有通过 `GetStringUTFChars` / `GetByteArrayElements` 获取的原生缓冲在全部退出路径成对释放；
 * 3. 不在 JNI 层打印任何用户剪贴板明文、私钥或中转密码；
 * 4. 所有方法签名与 `dev.zclip.mobile.share.ZClipNativeFfi`（`@JvmStatic external fun`）100% 对齐。
 */

#include <jni.h>
#include <stddef.h>
#include <stdint.h>

#include "zclip_ffi.h"

/**
 * @brief 将 Rust 堆分配的 UTF-8 JSON 字符串转为 JVM `jstring` 并立刻调用 `zclip_string_free()` 释放。
 */
static jstring consume_rust_json_to_jstring(JNIEnv* env, char* raw_json) {
    if (raw_json == NULL) {
        return (*env)->NewStringUTF(
            env,
            "{\"ok\":false,\"error\":\"内核返回空响应\"}"
        );
    }
    jstring jstr = (*env)->NewStringUTF(env, raw_json);
    zclip_string_free(raw_json);
    return jstr;
}

/**
 * @brief 将 JVM `jlong` 句柄值安全还原为不透明 `ZClipMobileHandle*` 指针。
 */
static ZClipMobileHandle* jlong_to_handle(jlong raw_handle) {
    return (ZClipMobileHandle*)(intptr_t)raw_handle;
}

/**
 * @brief 释放可选的 JNI UTF-8 字符串指针。
 */
static void release_optional_utf8(JNIEnv* env, jstring jstr, const char* chars) {
    if (jstr != NULL && chars != NULL) {
        (*env)->ReleaseStringUTFChars(env, jstr, chars);
    }
}

/**
 * @brief 打开或初始化移动端共享核心句柄，失败时返回 0。
 */
JNIEXPORT jlong JNICALL
Java_dev_zclip_mobile_share_ZClipNativeFfi_open(
    JNIEnv* env,
    jclass clazz,
    jstring data_dir,
    jint platform_code,
    jstring display_name
) {
    (void)clazz;
    const char* dir_c = (data_dir != NULL) ? (*env)->GetStringUTFChars(env, data_dir, NULL) : NULL;
    const char* name_c = (display_name != NULL) ? (*env)->GetStringUTFChars(env, display_name, NULL) : NULL;

    ZClipMobileHandle* handle = zclip_mobile_open(dir_c, (int32_t)platform_code, name_c);

    release_optional_utf8(env, display_name, name_c);
    release_optional_utf8(env, data_dir, dir_c);
    return (jlong)(intptr_t)handle;
}

/**
 * @brief 释放移动端共享核心句柄（传入 0 安全忽略）。
 */
JNIEXPORT void JNICALL
Java_dev_zclip_mobile_share_ZClipNativeFfi_close(
    JNIEnv* env,
    jclass clazz,
    jlong handle
) {
    (void)env;
    (void)clazz;
    zclip_mobile_free(jlong_to_handle(handle));
}

/**
 * @brief 查询本机脱敏设备与同步状态摘要 JSON。
 */
JNIEXPORT jstring JNICALL
Java_dev_zclip_mobile_share_ZClipNativeFfi_status(
    JNIEnv* env,
    jclass clazz,
    jlong handle
) {
    (void)clazz;
    char* raw = zclip_mobile_device_summary_json(jlong_to_handle(handle));
    return consume_rust_json_to_jstring(env, raw);
}

/**
 * @brief 分页查询加密历史摘要 JSON（`query_json` 可为 null）。
 */
JNIEXPORT jstring JNICALL
Java_dev_zclip_mobile_share_ZClipNativeFfi_queryHistory(
    JNIEnv* env,
    jclass clazz,
    jlong handle,
    jstring query_json
) {
    (void)clazz;
    const char* query_c = (query_json != NULL) ? (*env)->GetStringUTFChars(env, query_json, NULL) : NULL;
    char* raw = zclip_mobile_query_history_json(jlong_to_handle(handle), query_c);
    release_optional_utf8(env, query_json, query_c);
    return consume_rust_json_to_jstring(env, raw);
}

/**
 * @brief 按需解密并获取单条历史完整详情 JSON。
 */
JNIEXPORT jstring JNICALL
Java_dev_zclip_mobile_share_ZClipNativeFfi_getDetail(
    JNIEnv* env,
    jclass clazz,
    jlong handle,
    jstring event_id_hex
) {
    (void)clazz;
    const char* id_c = (event_id_hex != NULL) ? (*env)->GetStringUTFChars(env, event_id_hex, NULL) : NULL;
    char* raw = zclip_mobile_get_detail_json(jlong_to_handle(handle), id_c);
    release_optional_utf8(env, event_id_hex, id_c);
    return consume_rust_json_to_jstring(env, raw);
}

/**
 * @brief 主动发送纯文本并返回事件标识 JSON。
 */
JNIEXPORT jstring JNICALL
Java_dev_zclip_mobile_share_ZClipNativeFfi_sendText(
    JNIEnv* env,
    jclass clazz,
    jlong handle,
    jstring text
) {
    (void)clazz;
    const char* text_c = (text != NULL) ? (*env)->GetStringUTFChars(env, text, NULL) : NULL;
    char* raw = zclip_mobile_send_text_json(jlong_to_handle(handle), text_c);
    release_optional_utf8(env, text, text_c);
    return consume_rust_json_to_jstring(env, raw);
}

/**
 * @brief 主动发送链接并返回事件标识 JSON。
 */
JNIEXPORT jstring JNICALL
Java_dev_zclip_mobile_share_ZClipNativeFfi_sendLink(
    JNIEnv* env,
    jclass clazz,
    jlong handle,
    jstring url
) {
    (void)clazz;
    const char* url_c = (url != NULL) ? (*env)->GetStringUTFChars(env, url, NULL) : NULL;
    char* raw = zclip_mobile_send_link_json(jlong_to_handle(handle), url_c);
    release_optional_utf8(env, url, url_c);
    return consume_rust_json_to_jstring(env, raw);
}

/**
 * @brief 主动发送 PNG 图片字节并返回事件标识 JSON。
 */
JNIEXPORT jstring JNICALL
Java_dev_zclip_mobile_share_ZClipNativeFfi_sendImagePng(
    JNIEnv* env,
    jclass clazz,
    jlong handle,
    jbyteArray png_bytes,
    jint width,
    jint height
) {
    (void)clazz;
    jbyte* buf = NULL;
    size_t len = 0;
    if (png_bytes != NULL) {
        jsize arr_len = (*env)->GetArrayLength(env, png_bytes);
        if (arr_len > 0) {
            buf = (*env)->GetByteArrayElements(env, png_bytes, NULL);
            if (buf != NULL) {
                len = (size_t)arr_len;
            }
        }
    }

    uint32_t w = (width > 0) ? (uint32_t)width : 0u;
    uint32_t h = (height > 0) ? (uint32_t)height : 0u;
    char* raw = zclip_mobile_send_image_png_json(
        jlong_to_handle(handle),
        (const uint8_t*)buf,
        len,
        w,
        h
    );

    if (png_bytes != NULL && buf != NULL) {
        (*env)->ReleaseByteArrayElements(env, png_bytes, buf, JNI_ABORT);
    }
    return consume_rust_json_to_jstring(env, raw);
}

/**
 * @brief 流式分块加密发送文件（`paths_json` 为路径列表 JSON 数组）。
 */
JNIEXPORT jstring JNICALL
Java_dev_zclip_mobile_share_ZClipNativeFfi_sendFile(
    JNIEnv* env,
    jclass clazz,
    jlong handle,
    jstring paths_json
) {
    (void)clazz;
    const char* paths_c = (paths_json != NULL) ? (*env)->GetStringUTFChars(env, paths_json, NULL) : NULL;
    char* raw = zclip_mobile_send_files_json(jlong_to_handle(handle), paths_c);
    release_optional_utf8(env, paths_json, paths_c);
    return consume_rust_json_to_jstring(env, raw);
}

/**
 * @brief 校验并按需从中转下载分块后还原文件至目标目录。
 */
JNIEXPORT jstring JNICALL
Java_dev_zclip_mobile_share_ZClipNativeFfi_materializeFile(
    JNIEnv* env,
    jclass clazz,
    jlong handle,
    jstring event_id_hex,
    jstring out_dir
) {
    (void)clazz;
    const char* id_c = (event_id_hex != NULL) ? (*env)->GetStringUTFChars(env, event_id_hex, NULL) : NULL;
    const char* out_c = (out_dir != NULL) ? (*env)->GetStringUTFChars(env, out_dir, NULL) : NULL;
    char* raw = zclip_mobile_materialize_file_json(jlong_to_handle(handle), id_c, out_c);
    release_optional_utf8(env, out_dir, out_c);
    release_optional_utf8(env, event_id_hex, id_c);
    return consume_rust_json_to_jstring(env, raw);
}

/**
 * @brief 设置或取消单条历史记录的收藏置顶态。
 */
JNIEXPORT jstring JNICALL
Java_dev_zclip_mobile_share_ZClipNativeFfi_setHistoryPinned(
    JNIEnv* env,
    jclass clazz,
    jlong handle,
    jstring event_id_hex,
    jboolean pinned
) {
    (void)clazz;
    const char* id_c = (event_id_hex != NULL) ? (*env)->GetStringUTFChars(env, event_id_hex, NULL) : NULL;
    char* raw = zclip_mobile_set_history_pinned_json(
        jlong_to_handle(handle),
        id_c,
        (pinned == JNI_TRUE) ? 1 : 0
    );
    release_optional_utf8(env, event_id_hex, id_c);
    return consume_rust_json_to_jstring(env, raw);
}

/**
 * @brief 删除单条本地历史并回收孤立密文分块。
 */
JNIEXPORT jstring JNICALL
Java_dev_zclip_mobile_share_ZClipNativeFfi_deleteHistory(
    JNIEnv* env,
    jclass clazz,
    jlong handle,
    jstring event_id_hex
) {
    (void)clazz;
    const char* id_c = (event_id_hex != NULL) ? (*env)->GetStringUTFChars(env, event_id_hex, NULL) : NULL;
    char* raw = zclip_mobile_delete_history_json(jlong_to_handle(handle), id_c);
    release_optional_utf8(env, event_id_hex, id_c);
    return consume_rust_json_to_jstring(env, raw);
}

/**
 * @brief 清空本地历史（可选保留收藏项）并回收孤立分块。
 */
JNIEXPORT jstring JNICALL
Java_dev_zclip_mobile_share_ZClipNativeFfi_clearHistory(
    JNIEnv* env,
    jclass clazz,
    jlong handle,
    jboolean keep_pinned
) {
    (void)clazz;
    char* raw = zclip_mobile_clear_history_json(
        jlong_to_handle(handle),
        (keep_pinned == JNI_TRUE) ? 1 : 0
    );
    return consume_rust_json_to_jstring(env, raw);
}

/**
 * @brief 清理超限/过期未收藏历史并执行存储与文件仓 GC。
 */
JNIEXPORT jstring JNICALL
Java_dev_zclip_mobile_share_ZClipNativeFfi_pruneHistory(
    JNIEnv* env,
    jclass clazz,
    jlong handle,
    jlong max_items,
    jlong max_days
) {
    (void)clazz;
    char* raw = zclip_mobile_prune_history_json(
        jlong_to_handle(handle),
        (int64_t)max_items,
        (int64_t)max_days
    );
    return consume_rust_json_to_jstring(env, raw);
}

/**
 * @brief 切换同步暂停或恢复状态。
 */
JNIEXPORT jstring JNICALL
Java_dev_zclip_mobile_share_ZClipNativeFfi_setPaused(
    JNIEnv* env,
    jclass clazz,
    jlong handle,
    jboolean paused
) {
    (void)clazz;
    char* raw = zclip_mobile_set_paused_json(
        jlong_to_handle(handle),
        (paused == JNI_TRUE) ? 1 : 0
    );
    return consume_rust_json_to_jstring(env, raw);
}

/**
 * @brief 列出当前同步组活跃成员与待审批隔离成员。
 */
JNIEXPORT jstring JNICALL
Java_dev_zclip_mobile_share_ZClipNativeFfi_listMembers(
    JNIEnv* env,
    jclass clazz,
    jlong handle
) {
    (void)clazz;
    char* raw = zclip_mobile_list_members_json(jlong_to_handle(handle));
    return consume_rust_json_to_jstring(env, raw);
}

/**
 * @brief 审批通过处于隔离态的待确认成员。
 */
JNIEXPORT jstring JNICALL
Java_dev_zclip_mobile_share_ZClipNativeFfi_approveMember(
    JNIEnv* env,
    jclass clazz,
    jlong handle,
    jstring membership_id_hex
) {
    (void)clazz;
    const char* mid_c = (membership_id_hex != NULL)
        ? (*env)->GetStringUTFChars(env, membership_id_hex, NULL)
        : NULL;
    char* raw = zclip_mobile_approve_member_json(jlong_to_handle(handle), mid_c);
    release_optional_utf8(env, membership_id_hex, mid_c);
    return consume_rust_json_to_jstring(env, raw);
}

/**
 * @brief 移除同步组内指定成员。
 */
JNIEXPORT jstring JNICALL
Java_dev_zclip_mobile_share_ZClipNativeFfi_removeMember(
    JNIEnv* env,
    jclass clazz,
    jlong handle,
    jstring membership_id_hex
) {
    (void)clazz;
    const char* mid_c = (membership_id_hex != NULL)
        ? (*env)->GetStringUTFChars(env, membership_id_hex, NULL)
        : NULL;
    char* raw = zclip_mobile_remove_member_json(jlong_to_handle(handle), mid_c);
    release_optional_utf8(env, membership_id_hex, mid_c);
    return consume_rust_json_to_jstring(env, raw);
}

/**
 * @brief 主动退出当前同步组并重置为单机创世组。
 */
JNIEXPORT jstring JNICALL
Java_dev_zclip_mobile_share_ZClipNativeFfi_exitGroup(
    JNIEnv* env,
    jclass clazz,
    jlong handle
) {
    (void)clazz;
    char* raw = zclip_mobile_exit_group_json(jlong_to_handle(handle));
    return consume_rust_json_to_jstring(env, raw);
}

/**
 * @brief 配置或清空远程密文中转地址与可选密码/注册码（`relay_url` 传 null 清空，`relay_password` 可为 null 支持白名单免密）。
 */
JNIEXPORT jstring JNICALL
Java_dev_zclip_mobile_share_ZClipNativeFfi_configureRelay(
    JNIEnv* env,
    jclass clazz,
    jlong handle,
    jstring relay_url,
    jstring relay_password
) {
    (void)clazz;
    const char* url_c = (relay_url != NULL) ? (*env)->GetStringUTFChars(env, relay_url, NULL) : NULL;
    const char* pw_c = (relay_password != NULL) ? (*env)->GetStringUTFChars(env, relay_password, NULL) : NULL;
    char* raw = zclip_mobile_configure_relay_json(jlong_to_handle(handle), url_c, pw_c);
    release_optional_utf8(env, relay_password, pw_c);
    release_optional_utf8(env, relay_url, url_c);
    return consume_rust_json_to_jstring(env, raw);
}

/**
 * @brief 配置或清空远程密文中转地址、可选密码/注册码与服务端 64 位十六进制 Ed25519 钉扎公钥。
 */
JNIEXPORT jstring JNICALL
Java_dev_zclip_mobile_share_ZClipNativeFfi_configureRelayPinned(
    JNIEnv* env,
    jclass clazz,
    jlong handle,
    jstring relay_url,
    jstring relay_password_or_token,
    jstring server_pubkey_hex
) {
    (void)clazz;
    const char* url_c = (relay_url != NULL) ? (*env)->GetStringUTFChars(env, relay_url, NULL) : NULL;
    const char* pw_c = (relay_password_or_token != NULL)
        ? (*env)->GetStringUTFChars(env, relay_password_or_token, NULL)
        : NULL;
    const char* pk_c = (server_pubkey_hex != NULL)
        ? (*env)->GetStringUTFChars(env, server_pubkey_hex, NULL)
        : NULL;
    char* raw = zclip_mobile_configure_relay_pinned_json(
        jlong_to_handle(handle),
        url_c,
        pw_c,
        pk_c
    );
    release_optional_utf8(env, server_pubkey_hex, pk_c);
    release_optional_utf8(env, relay_password_or_token, pw_c);
    release_optional_utf8(env, relay_url, url_c);
    return consume_rust_json_to_jstring(env, raw);
}

/**
 * @brief 自动识别 `zclip-lan://` 与 `zclip-relay://` 邀请码并执行双签配对入组。
 */
JNIEXPORT jstring JNICALL
Java_dev_zclip_mobile_share_ZClipNativeFfi_joinPairing(
    JNIEnv* env,
    jclass clazz,
    jlong handle,
    jstring code,
    jstring relay_password
) {
    (void)clazz;
    const char* code_c = (code != NULL) ? (*env)->GetStringUTFChars(env, code, NULL) : NULL;
    const char* pw_c = (relay_password != NULL) ? (*env)->GetStringUTFChars(env, relay_password, NULL) : NULL;
    char* raw = zclip_mobile_join_pairing_code_json(jlong_to_handle(handle), code_c, pw_c);
    release_optional_utf8(env, relay_password, pw_c);
    release_optional_utf8(env, code, code_c);
    return consume_rust_json_to_jstring(env, raw);
}

/**
 * @brief 申请一次性跨网 `zclip-relay://` 配对邀请码。
 */
JNIEXPORT jstring JNICALL
Java_dev_zclip_mobile_share_ZClipNativeFfi_createRelayPairingInvite(
    JNIEnv* env,
    jclass clazz,
    jlong handle,
    jlong ttl_secs
) {
    (void)clazz;
    uint64_t ttl = (ttl_secs > 0) ? (uint64_t)ttl_secs : 0u;
    char* raw = zclip_mobile_create_relay_pairing_invite_json(jlong_to_handle(handle), ttl);
    return consume_rust_json_to_jstring(env, raw);
}

/**
 * @brief 完成最近一次申请的跨网 `zclip-relay://` 配对邀请握手。
 */
JNIEXPORT jstring JNICALL
Java_dev_zclip_mobile_share_ZClipNativeFfi_completeRelayPairingInvite(
    JNIEnv* env,
    jclass clazz,
    jlong handle,
    jlong timeout_secs
) {
    (void)clazz;
    uint64_t timeout = (timeout_secs > 0) ? (uint64_t)timeout_secs : 0u;
    char* raw = zclip_mobile_complete_relay_pairing_invite_json(jlong_to_handle(handle), timeout);
    return consume_rust_json_to_jstring(env, raw);
}

/**
 * @brief 执行一次按需跨设备同步（刷新出站 + 分页离线补收 + 目标签名回执）。
 */
JNIEXPORT jstring JNICALL
Java_dev_zclip_mobile_share_ZClipNativeFfi_syncNow(
    JNIEnv* env,
    jclass clazz,
    jlong handle
) {
    (void)clazz;
    char* raw = zclip_mobile_sync_now_json(jlong_to_handle(handle));
    return consume_rust_json_to_jstring(env, raw);
}

/**
 * @brief 快捷磁贴 / 快捷操作一键加密推送文本或链接并立即执行有界快速出站同步。
 */
JNIEXPORT jstring JNICALL
Java_dev_zclip_mobile_share_ZClipNativeFfi_quickPushText(
    JNIEnv* env,
    jclass clazz,
    jlong handle,
    jstring text
) {
    (void)clazz;
    const char* text_c = (text != NULL) ? (*env)->GetStringUTFChars(env, text, NULL) : NULL;
    char* raw = zclip_mobile_quick_push_text_json(jlong_to_handle(handle), text_c);
    release_optional_utf8(env, text, text_c);
    return consume_rust_json_to_jstring(env, raw);
}

/**
 * @brief 快捷磁贴 / 快捷操作按用户显式触发拉取最新非文件记录（可选先执行轻量补收）。
 */
JNIEXPORT jstring JNICALL
Java_dev_zclip_mobile_share_ZClipNativeFfi_quickPullLatest(
    JNIEnv* env,
    jclass clazz,
    jlong handle,
    jboolean sync_first
) {
    (void)clazz;
    char* raw = zclip_mobile_quick_pull_latest_json(
        jlong_to_handle(handle),
        (sync_first == JNI_TRUE) ? 1 : 0
    );
    return consume_rust_json_to_jstring(env, raw);
}

/**
 * @brief 极低内存分享扩展文本加密入队入口。
 */
JNIEXPORT jstring JNICALL
Java_dev_zclip_mobile_share_ZClipNativeFfi_shareEnqueueTextJson(
    JNIEnv* env,
    jclass clazz,
    jstring shared_dir,
    jint platform_code,
    jstring display_name,
    jstring text
) {
    (void)clazz;
    const char* dir_c = (shared_dir != NULL) ? (*env)->GetStringUTFChars(env, shared_dir, NULL) : NULL;
    const char* name_c = (display_name != NULL) ? (*env)->GetStringUTFChars(env, display_name, NULL) : NULL;
    const char* text_c = (text != NULL) ? (*env)->GetStringUTFChars(env, text, NULL) : NULL;

    char* raw = zclip_share_enqueue_text_json(dir_c, (int32_t)platform_code, name_c, text_c);

    release_optional_utf8(env, text, text_c);
    release_optional_utf8(env, display_name, name_c);
    release_optional_utf8(env, shared_dir, dir_c);
    return consume_rust_json_to_jstring(env, raw);
}

/**
 * @brief 极低内存分享扩展链接加密入队入口。
 */
JNIEXPORT jstring JNICALL
Java_dev_zclip_mobile_share_ZClipNativeFfi_shareEnqueueLinkJson(
    JNIEnv* env,
    jclass clazz,
    jstring shared_dir,
    jint platform_code,
    jstring display_name,
    jstring url
) {
    (void)clazz;
    const char* dir_c = (shared_dir != NULL) ? (*env)->GetStringUTFChars(env, shared_dir, NULL) : NULL;
    const char* name_c = (display_name != NULL) ? (*env)->GetStringUTFChars(env, display_name, NULL) : NULL;
    const char* url_c = (url != NULL) ? (*env)->GetStringUTFChars(env, url, NULL) : NULL;

    char* raw = zclip_share_enqueue_link_json(dir_c, (int32_t)platform_code, name_c, url_c);

    release_optional_utf8(env, url, url_c);
    release_optional_utf8(env, display_name, name_c);
    release_optional_utf8(env, shared_dir, dir_c);
    return consume_rust_json_to_jstring(env, raw);
}
