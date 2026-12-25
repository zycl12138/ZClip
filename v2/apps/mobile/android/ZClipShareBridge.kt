// ZClipShareBridge.kt
// ZClip v2 Android Share Intent (`ACTION_SEND`) 轻量桥接模板。
//
// 设计原则：
// 1. Android 端接收系统 `Intent.ACTION_SEND`（`text/plain`）后，直接将文本写入应用私有共享目录
//    （`filesDir/zclip_data`），与主应用复用同一套 `identity.key` 与加密 `store.sqlite`；
// 2. 通过极薄的 JNI/C 适配层调用 `libzclip_ffi.so` 导出的 `zclip_share_enqueue_text_json`，
//    在底层 C 胶水中拷贝完返回字符串后立刻调用 `zclip_string_free` 释放；
// 3. 移动端首版永久不自动覆写 Android 系统剪贴板，仅在用户主动点按历史记录时写入系统剪贴板。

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
 * Android 原生 `libzclip_ffi.so` 轻量 JNI 绑定声明。
 *
 * 打包 Android 真机时，在 C/C++ JNI 适配层中将各 `external fun` 转发至 `zclip_ffi.h`
 * 对应函数，并在返回 `jstring` 前立刻调用 `zclip_string_free()` 释放原生内存。
 */
object ZClipNativeFfi {
    /** 移动端平台码：Android（与 `zclip_ffi.h` 中 `ZCLIP_PLATFORM_ANDROID` 一致）。 */
    const val PLATFORM_ANDROID: Int = 1

    init {
        // 加载交叉编译生成的 Rust 共享库（与薄 JNI 胶水一同打包在 jniLibs/<abi>/ 下）。
        System.loadLibrary("zclip_ffi_jni")
    }

    /**
     * 调用原生 `zclip_share_enqueue_text_json` 完成一次性端到端加密入队。
     *
     * @param sharedDir 应用私有共享目录绝对路径。
     * @param platformCode 平台码（固定传 `PLATFORM_ANDROID`）。
     * @param displayName 本机展示名称。
     * @param text 分享传入的纯文本正文。
     * @return 统一 JSON 信封字符串（`{"ok":true,"data":{...}}` 或 `{"ok":false,"error":"..."}`）。
     */
    external fun shareEnqueueTextJson(
        sharedDir: String,
        platformCode: Int,
        displayName: String,
        text: String,
    ): String
}

/**
 * Android `ACTION_SEND` 分享入口轻壳处理器。
 */
object ZClipShareBridge {
    /** 与 Android 主应用共用的私有数据子目录名。 */
    private const val SHARED_DATA_SUBDIR = "zclip_data"

    /**
     * 处理来自系统分享面板的 `Intent`，将纯文本加密写入本地共享容器与待发队列。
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

        val rawJson = ZClipNativeFfi.shareEnqueueTextJson(
            sharedDir = sharedDir.absolutePath,
            platformCode = ZClipNativeFfi.PLATFORM_ANDROID,
            displayName = displayName,
            text = sharedText,
        )
        return parseResultJson(rawJson)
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
