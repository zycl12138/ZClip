// ZClipShareBridge.kt
// ZClip v2 Android 主应用与 Share Intent (`ACTION_SEND`) 轻量桥接模板。
//
// 设计原则：
// 1. Android 端接收系统 `Intent.ACTION_SEND`（`text/plain`）后，直接将文本或链接写入应用私有共享目录
//    （`filesDir/zclip_data`），与主应用复用同一套 `identity.key` 与加密 `store.sqlite`；
// 2. 通过 `jni/zclip_ffi_jni.c` 编译生成的 `libzclip_ffi_jni.so` 桥接 `libzclip_ffi.so` 导出的全套 C ABI，
//    底层 C 胶水拷贝完返回字符串后立刻调用 `zclip_string_free` 释放，杜绝内存泄漏；
// 3. 移动端永久不自动覆写 Android 系统剪贴板，仅在用户主动点按历史记录时写入系统剪贴板。

package dev.zclip.mobile.share

import android.content.Context
import android.content.Intent
import android.os.Build
import org.json.JSONObject
import java.io.File

/**
 * Android 分享入队结果模型。
 *
 * @property ok 是否成功入队。
 * @property eventIdHex 成功时生成的 32 位十六进制事件标识。
 * @property queuedTargets 本次写入 `outbox` 的待发对端设备数。
 * @property error 失败时的脱敏中文错误说明（不含任何剪贴板明文）。
 */
data class ZClipShareResult(
    val ok: Boolean,
    val eventIdHex: String? = null,
    val queuedTargets: Int = 0,
    val error: String? = null,
)

/**
 * Android 快捷磁贴 / 一键推送结果模型（不含剪贴板明文）。
 *
 * @property ok 是否执行成功。
 * @property eventIdHex 成功时生成的 32 位十六进制事件标识。
 * @property kind 识别的内容类型（`text` 或 `link`）。
 * @property queuedTargets 写入待发队列的对端设备数。
 * @property synced 是否执行了有界快速出站同步。
 * @property delivered 已获对端签收送达的任务数。
 * @property stagedOnServer 已暂存至远程中转的任务数。
 * @property retryableFailed 需后续重试的任务数。
 * @property error 失败时的脱敏中文错误说明。
 */
data class ZClipQuickPushResult(
    val ok: Boolean,
    val eventIdHex: String? = null,
    val kind: String? = null,
    val queuedTargets: Int = 0,
    val synced: Boolean = false,
    val delivered: Int = 0,
    val stagedOnServer: Int = 0,
    val retryableFailed: Int = 0,
    val error: String? = null,
)

/**
 * Android 快捷磁贴按用户显式触发拉取最新非文件记录的结果模型。
 *
 * 注意：覆写 `toString()` 隐藏明文与图片数据，防止日志意外泄露敏感内容。
 *
 * @property ok 是否执行成功。
 * @property hasRecord 是否命中可用的非文件历史记录。
 * @property eventIdHex 命中记录的 32 位十六进制事件标识。
 * @property kind 内容类型（`text` / `link` / `image_png`）。
 * @property previewSummary 脱敏截断摘要。
 * @property text 解密后的文本或链接正文（仅用于用户本次显式复制，严禁写入日志或 Toast）。
 * @property imagePngBase64 图片类型对应的 Base64 PNG 数据。
 * @property explicitUserAction 显式用户操作标记（来自 Rust 内核，恒为 true 才允许宿主写剪贴板）。
 * @property syncedBeforePull 拉取前是否成功执行了轻量补收。
 * @property backfilledCount 本次补收新增落盘条数。
 * @property error 失败时的脱敏中文错误说明。
 */
data class ZClipQuickPullResult(
    val ok: Boolean,
    val hasRecord: Boolean = false,
    val eventIdHex: String? = null,
    val kind: String? = null,
    val previewSummary: String? = null,
    val text: String? = null,
    val imagePngBase64: String? = null,
    val explicitUserAction: Boolean = false,
    val syncedBeforePull: Boolean = false,
    val backfilledCount: Int = 0,
    val error: String? = null,
) {
    override fun toString(): String =
        "ZClipQuickPullResult(ok=$ok, hasRecord=$hasRecord, kind=$kind, " +
            "explicitUserAction=$explicitUserAction, syncedBeforePull=$syncedBeforePull, " +
            "backfilledCount=$backfilledCount, hasText=${!text.isNullOrEmpty()})"
}

/**
 * Android 原生 `libzclip_ffi_jni.so` JNI 绑定声明（与 `jni/zclip_ffi_jni.c` 100% 符号对齐）。
 */
object ZClipNativeFfi {
    /** 移动端平台码：Android（与 `zclip_ffi.h` 中 `ZCLIP_PLATFORM_ANDROID` 一致）。 */
    const val PLATFORM_ANDROID: Int = 1

    init {
        // 加载 JNI 胶水共享库（自动依赖同 ABI 目录下的 libzclip_ffi.so）。
        System.loadLibrary("zclip_ffi_jni")
    }

    /** 打开或初始化共享数据目录，返回不透明原生句柄（0 表示打开失败）。 */
    @JvmStatic
    external fun open(
        dataDir: String,
        platformCode: Int,
        displayName: String,
    ): Long

    /** 释放原生核心句柄并自动清零内存中密钥材料。 */
    @JvmStatic
    external fun close(handle: Long)

    /** 查询本机脱敏设备、同步组、文件缓存与待发任务摘要 JSON。 */
    @JvmStatic
    external fun status(handle: Long): String

    /** 分页查询加密历史轻量摘要 JSON（`queryJson` 可为 null）。 */
    @JvmStatic
    external fun queryHistory(handle: Long, queryJson: String?): String

    /** 按需解密并获取单条历史完整详情 JSON。 */
    @JvmStatic
    external fun getDetail(handle: Long, eventIdHex: String): String

    /** 主动发送纯文本并返回事件标识 JSON。 */
    @JvmStatic
    external fun sendText(handle: Long, text: String): String

    /** 主动发送链接并返回事件标识 JSON。 */
    @JvmStatic
    external fun sendLink(handle: Long, url: String): String

    /** 主动发送 PNG 图片字节并返回事件标识 JSON。 */
    @JvmStatic
    external fun sendImagePng(
        handle: Long,
        pngBytes: ByteArray,
        width: Int,
        height: Int,
    ): String

    /** 流式分块加密发送文件列表（`pathsJson` 为文件路径 JSON 数组，如 `["/path/a.pdf"]`）。 */
    @JvmStatic
    external fun sendFile(handle: Long, pathsJson: String): String

    /** 校验并还原文件到指定目录（本地缺失分块时自动从中转按需下载后还原）。 */
    @JvmStatic
    external fun materializeFile(
        handle: Long,
        eventIdHex: String,
        outDir: String,
    ): String

    /** 设置或取消单条历史的收藏置顶状态。 */
    @JvmStatic
    external fun setHistoryPinned(
        handle: Long,
        eventIdHex: String,
        pinned: Boolean,
    ): String

    /** 删除单条本地历史记录并同步回收孤立加密文件分块。 */
    @JvmStatic
    external fun deleteHistory(handle: Long, eventIdHex: String): String

    /** 清空本地历史（`keepPinned = true` 保留收藏项）并回收孤立分块。 */
    @JvmStatic
    external fun clearHistory(handle: Long, keepPinned: Boolean): String

    /** 按最大条数与天数清理过期未收藏历史并执行存储与文件仓 GC（负数表示不限制）。 */
    @JvmStatic
    external fun pruneHistory(handle: Long, maxItems: Long, maxDays: Long): String

    /** 切换同步暂停或恢复状态。 */
    @JvmStatic
    external fun setPaused(handle: Long, paused: Boolean): String

    /** 列出当前同步组活跃成员与待审批隔离成员。 */
    @JvmStatic
    external fun listMembers(handle: Long): String

    /** 审批通过处于隔离态的待确认成员。 */
    @JvmStatic
    external fun approveMember(handle: Long, membershipIdHex: String): String

    /** 移除同步组内指定成员。 */
    @JvmStatic
    external fun removeMember(handle: Long, membershipIdHex: String): String

    /** 主动退出当前同步组并重置为单机创世组（保留本地历史）。 */
    @JvmStatic
    external fun exitGroup(handle: Long): String

    /** 配置或清空远程密文中转（`relayUrl` 传 null 表示清空；`relayPassword` 可为 null 以支持白名单免密）。 */
    @JvmStatic
    external fun configureRelay(
        handle: Long,
        relayUrl: String?,
        relayPassword: String?,
    ): String

    /** 配置或清空远程密文中转及可选服务端 64 位十六进制 Ed25519 钉扎公钥。 */
    @JvmStatic
    external fun configureRelayPinned(
        handle: Long,
        relayUrl: String?,
        relayPasswordOrToken: String?,
        serverPubkeyHex: String?,
    ): String

    /** 自动识别 `zclip-lan://` 与 `zclip-relay://` 邀请码并执行双签配对入组。 */
    @JvmStatic
    external fun joinPairing(
        handle: Long,
        code: String,
        relayPassword: String?,
    ): String

    /** 申请一次性跨网 `zclip-relay://` 配对邀请码（`ttlSecs = 0` 使用默认 300 秒）。 */
    @JvmStatic
    external fun createRelayPairingInvite(handle: Long, ttlSecs: Long): String

    /** 完成最近一次跨网配对邀请握手（`timeoutSecs = 0` 使用默认 300 秒）。 */
    @JvmStatic
    external fun completeRelayPairingInvite(handle: Long, timeoutSecs: Long): String

    /** 执行一次按需跨设备同步（刷新出站 + 分页补收 + 签名回执，绝不自动覆写剪贴板）。 */
    @JvmStatic
    external fun syncNow(handle: Long): String

    /** 面向快捷磁贴的一键加密推送并执行有界快速出站同步。 */
    @JvmStatic
    external fun quickPushText(handle: Long, text: String): String

    /** 面向快捷磁贴的用户显式拉取最新非文件记录（可选先执行一次轻量远程补收）。 */
    @JvmStatic
    external fun quickPullLatest(handle: Long, syncFirst: Boolean): String

    /**
     * 调用原生 `zclip_share_enqueue_text_json` 完成一次性端到端加密纯文本入队。
     *
     * @param sharedDir 应用私有共享目录绝对路径。
     * @param platformCode 平台码（固定传 `PLATFORM_ANDROID`）。
     * @param displayName 本机展示名称。
     * @param text 分享传入的纯文本正文。
     * @return 统一 JSON 信封字符串。
     */
    @JvmStatic
    external fun shareEnqueueTextJson(
        sharedDir: String,
        platformCode: Int,
        displayName: String,
        text: String,
    ): String

    /**
     * 调用原生 `zclip_share_enqueue_link_json` 完成一次性端到端加密链接入队。
     *
     * @param sharedDir 应用私有共享目录绝对路径。
     * @param platformCode 平台码（固定传 `PLATFORM_ANDROID`）。
     * @param displayName 本机展示名称。
     * @param url 分享传入的链接字符串。
     * @return 统一 JSON 信封字符串。
     */
    @JvmStatic
    external fun shareEnqueueLinkJson(
        sharedDir: String,
        platformCode: Int,
        displayName: String,
        url: String,
    ): String
}

/**
 * Android `ACTION_SEND` 分享入口轻壳处理器。
 */
object ZClipShareBridge {
    /** 与 Android 主应用共用的私有数据子目录名。 */
    private const val SHARED_DATA_SUBDIR = "zclip_data"

    /**
     * 处理来自系统分享面板的 `Intent`，将纯文本或链接加密写入本地共享容器与待发队列。
     *
     * 注意：绝不将剪贴板明文输出到 Logcat，也绝不自动覆写 Android 系统剪贴板。
     *
     * @param context Android 上下文（建议使用 `applicationContext` 避免持有 Activity 引用）。
     * @param intent 系统传入的分享意图。
     * @return 解析后的结构化入队结果。
     */
    fun handleShareIntent(context: Context, intent: Intent?): ZClipShareResult {
        if (intent == null || intent.action != Intent.ACTION_SEND) {
            return ZClipShareResult(ok = false, error = "不支持的分享 Intent 动作")
        }

        val mimeType = intent.type.orEmpty()
        if (!mimeType.startsWith("text/")) {
            return ZClipShareResult(ok = false, error = "当前轻壳示例仅处理 text/* 分享内容")
        }

        val sharedText = intent.getStringExtra(Intent.EXTRA_TEXT).orEmpty()
        if (sharedText.isEmpty()) {
            return ZClipShareResult(ok = false, error = "分享文本为空")
        }

        val sharedDir = File(context.applicationContext.filesDir, SHARED_DATA_SUBDIR).apply {
            if (!exists()) {
                mkdirs()
            }
        }
        val displayName = Build.MODEL?.takeIf { it.isNotBlank() } ?: "Android-Device"
        val trimmed = sharedText.trim()
        val isHttpLink = (trimmed.startsWith("http://") || trimmed.startsWith("https://")) &&
            !trimmed.any { it.isWhitespace() }

        val rawJson = if (isHttpLink) {
            ZClipNativeFfi.shareEnqueueLinkJson(
                sharedDir = sharedDir.absolutePath,
                platformCode = ZClipNativeFfi.PLATFORM_ANDROID,
                displayName = displayName,
                url = trimmed,
            )
        } else {
            ZClipNativeFfi.shareEnqueueTextJson(
                sharedDir = sharedDir.absolutePath,
                platformCode = ZClipNativeFfi.PLATFORM_ANDROID,
                displayName = displayName,
                text = sharedText,
            )
        }
        return parseResultJson(rawJson)
    }

    /**
     * 面向 Android 快捷磁贴与界面一键按钮的极低内存推送封装：
     * 单次打开共享目录句柄 -> 加密入库并快速出站同步 -> 在 `finally` 中立即释放句柄与密钥内存。
     *
     * @param context Android 上下文（内部自动转为 `applicationContext` 避免内存泄漏）。
     * @param text 用户显式触发发送的文本或链接内容。
     * @return 解析后的脱敏推送报告。
     */
    fun quickPushText(context: Context, text: String): ZClipQuickPushResult {
        if (text.isBlank()) {
            return ZClipQuickPushResult(ok = false, error = "当前剪贴板内容为空")
        }
        val handle = openSharedHandle(context)
        if (handle == 0L) {
            return ZClipQuickPushResult(ok = false, error = "初始化 ZClip 加密内核失败")
        }
        return try {
            val rawJson = ZClipNativeFfi.quickPushText(handle, text)
            parseQuickPushJson(rawJson)
        } finally {
            ZClipNativeFfi.close(handle)
        }
    }

    /**
     * 面向 Android 快捷磁贴与界面一键按钮的用户显式拉取封装：
     * 单次打开共享目录句柄 -> 可选先轻量补收并解密最新一条非文件记录 -> 在 `finally` 中立即释放句柄。
     *
     * 安全约定：本方法绝不写入 Android 系统剪贴板；仅当返回 `explicitUserAction == true` 时，
     * 由发起本次用户显式交互的 Activity / UI 决定写入剪贴板。
     *
     * @param context Android 上下文。
     * @param syncFirst 是否在拉取前先执行一次轻量远程补收（默认 `true`）。
     * @return 解析后的拉取结果。
     */
    fun quickPullLatest(context: Context, syncFirst: Boolean = true): ZClipQuickPullResult {
        val handle = openSharedHandle(context)
        if (handle == 0L) {
            return ZClipQuickPullResult(ok = false, error = "初始化 ZClip 加密内核失败")
        }
        return try {
            val rawJson = ZClipNativeFfi.quickPullLatest(handle, syncFirst)
            parseQuickPullJson(rawJson)
        } finally {
            ZClipNativeFfi.close(handle)
        }
    }

    /**
     * 打开与主应用共享的私有数据目录原生内核句柄（调用方必须在 `finally` 中调用 `ZClipNativeFfi.close`）。
     */
    private fun openSharedHandle(context: Context): Long {
        val sharedDir = File(context.applicationContext.filesDir, SHARED_DATA_SUBDIR).apply {
            if (!exists()) {
                mkdirs()
            }
        }
        val displayName = Build.MODEL?.takeIf { it.isNotBlank() } ?: "Android-Device"
        return ZClipNativeFfi.open(
            dataDir = sharedDir.absolutePath,
            platformCode = ZClipNativeFfi.PLATFORM_ANDROID,
            displayName = displayName,
        )
    }

    /**
     * 解析 `quickPushText` 返回的统一 JSON 信封。
     */
    private fun parseQuickPushJson(rawJson: String): ZClipQuickPushResult {
        return try {
            val root = JSONObject(rawJson)
            if (root.optBoolean("ok", false)) {
                val data = root.optJSONObject("data")
                ZClipQuickPushResult(
                    ok = true,
                    eventIdHex = data?.optString("event_id_hex"),
                    kind = data?.optString("kind"),
                    queuedTargets = data?.optInt("queued_targets", 0) ?: 0,
                    synced = data?.optBoolean("synced", false) ?: false,
                    delivered = data?.optInt("delivered", 0) ?: 0,
                    stagedOnServer = data?.optInt("staged_on_server", 0) ?: 0,
                    retryableFailed = data?.optInt("retryable_failed", 0) ?: 0,
                )
            } else {
                ZClipQuickPushResult(
                    ok = false,
                    error = root.optString("error", "快捷推送失败"),
                )
            }
        } catch (_: Exception) {
            ZClipQuickPushResult(ok = false, error = "解析推送响应 JSON 失败")
        }
    }

    /**
     * 解析 `quickPullLatest` 返回的统一 JSON 信封。
     */
    private fun parseQuickPullJson(rawJson: String): ZClipQuickPullResult {
        return try {
            val root = JSONObject(rawJson)
            if (!root.optBoolean("ok", false)) {
                return ZClipQuickPullResult(
                    ok = false,
                    error = root.optString("error", "拉取最新同步记录失败"),
                )
            }
            if (root.isNull("data")) {
                return ZClipQuickPullResult(ok = true, hasRecord = false)
            }
            val data = root.optJSONObject("data")
                ?: return ZClipQuickPullResult(ok = true, hasRecord = false)
            ZClipQuickPullResult(
                ok = true,
                hasRecord = true,
                eventIdHex = data.optString("event_id_hex").takeIf { it.isNotEmpty() },
                kind = data.optString("kind").takeIf { it.isNotEmpty() },
                previewSummary = data.optString("preview_summary").takeIf { it.isNotEmpty() },
                text = if (data.isNull("text")) null else data.optString("text"),
                imagePngBase64 = if (data.isNull("image_png_base64")) {
                    null
                } else {
                    data.optString("image_png_base64")
                },
                explicitUserAction = data.optBoolean("explicit_user_action", false),
                syncedBeforePull = data.optBoolean("synced_before_pull", false),
                backfilledCount = data.optInt("backfilled_count", 0),
            )
        } catch (_: Exception) {
            ZClipQuickPullResult(ok = false, error = "解析拉取响应 JSON 失败")
        }
    }

    /**
     * 解析 Rust C ABI 返回的统一 JSON 信封。
     *
     * @param rawJson 原始 JSON 字符串。
     * @return 结构化入队结果对象。
     */
    private fun parseResultJson(rawJson: String): ZClipShareResult {
        return try {
            val root = JSONObject(rawJson)
            val ok = root.optBoolean("ok", false)
            if (ok) {
                val data = root.optJSONObject("data")
                ZClipShareResult(
                    ok = true,
                    eventIdHex = data?.optString("event_id_hex"),
                    queuedTargets = data?.optInt("queued_targets", 0) ?: 0,
                )
            } else {
                ZClipShareResult(
                    ok = false,
                    error = root.optString("error", "分享入队失败"),
                )
            }
        } catch (_: Exception) {
            ZClipShareResult(ok = false, error = "解析内核响应 JSON 失败")
        }
    }
}
