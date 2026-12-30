// ZClipQuickTileService.kt
// ZClip v2 Android 下拉状态栏快捷磁贴服务（Quick Settings Tile）与透明前台中转 Activity 模板。
//
// 设计原则与安全不变量：
// 1. 全程零后台轮询、零常驻线程池：仅在用户主动下拉状态栏点击「ZClip 同步」磁贴时唤醒；
// 2. Android 10+ 严格限制后台进程读取系统剪贴板，因此磁贴点击后启动极简透明前台中转 Activity
//    （`ZClipQuickActionActivity`），在获得前台窗口焦点后由用户显式选择：
//    - 「发送本机剪贴板到 ZClip」：显式读取剪贴板并调用 `ZClipShareBridge.quickPushText` 加密发送与同步；
//    - 「拉取最新同步内容到剪贴板」：调用 `ZClipShareBridge.quickPullLatest(syncFirst = true)` 端到端拉取解密，
//      并在确认 `explicitUserAction == true` 后按用户本次显式点击写入 `ClipboardManager`；
// 3. 绝不自动覆写 Android 系统剪贴板，且全部 Toast 反馈文案严格脱敏，严禁展示任何剪贴板正文。

package dev.zclip.mobile.tile

import android.app.Activity
import android.app.AlertDialog
import android.app.PendingIntent
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.widget.Toast
import androidx.annotation.RequiresApi
import dev.zclip.mobile.share.ZClipShareBridge
import java.util.concurrent.Executors

/**
 * Android 下拉状态栏「ZClip 同步」快捷磁贴服务。
 *
 * 需在 `AndroidManifest.xml` 中以 `android.permission.BIND_QUICK_SETTINGS_TILE` 权限声明本服务，
 * 并同时声明透明主题的 [`ZClipQuickActionActivity`]。
 */
@RequiresApi(Build.VERSION_CODES.N)
class ZClipQuickTileService : TileService() {

    /** 磁贴进入可见状态时刷新标题与就绪外观（不执行任何网络或剪贴板访问）。 */
    override fun onStartListening() {
        super.onStartListening()
        qsTile?.apply {
            label = "ZClip 同步"
            state = Tile.STATE_INACTIVE
            updateTile()
        }
    }

    /** 用户显式点击下拉磁贴时收起状态栏并拉起极简透明前台中转页执行用户选定动作。 */
    override fun onClick() {
        super.onClick()
        val intent = Intent(this, ZClipQuickActionActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
        }

        // Android 14 (API 34) 起要求通过 PendingIntent 启动并收起下拉状态栏。
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val pendingIntent = PendingIntent.getActivity(
                this,
                REQUEST_CODE_QUICK_ACTION,
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            startActivityAndCollapse(pendingIntent)
        } else {
            @Suppress("DEPRECATION")
            startActivityAndCollapse(intent)
        }
    }

    companion object {
        /** 快捷磁贴拉起透明中转 Activity 使用的 PendingIntent 请求码。 */
        private const val REQUEST_CODE_QUICK_ACTION = 0x5A43
    }
}

/**
 * 极简透明前台中转 Activity：
 * 规避 Android 10+ 后台剪贴板读取限制，仅在用户主动点击快捷磁贴后弹出原生双选项对话框，
 * 完成一次用户显式触发的「推送剪贴板」或「拉取最新内容并复制」后立即销毁。
 */
class ZClipQuickActionActivity : Activity() {

    /** 防止窗口焦点重复回调导致多次弹窗。 */
    private var dialogShown: Boolean = false

    /** 防止在执行异步动作期间重复触发或提前销毁。 */
    private var actionInFlight: Boolean = false

    /** 当前展示的原生选择对话框引用，退出时及时关闭防止 WindowLeaked。 */
    private var actionDialog: AlertDialog? = null

    /** 创建透明中转页（不加载复杂布局，将内存占用压至最低）。 */
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
    }

    /** 等待窗口真正获得前台焦点后再弹出操作菜单，确保符合 Android 10+ 剪贴板焦点策略。 */
    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus && !dialogShown && !isFinishing) {
            dialogShown = true
            showExplicitActionChooser()
        }
    }

    /** 释放对话框引用，杜绝窗口句柄泄漏。 */
    override fun onDestroy() {
        actionDialog?.dismiss()
        actionDialog = null
        super.onDestroy()
    }

    /** 向用户展示显式二选一操作弹窗（取消时立即退出透明页面，不访问剪贴板）。 */
    private fun showExplicitActionChooser() {
        val options = arrayOf(
            "发送本机剪贴板到 ZClip",
            "拉取最新同步内容到剪贴板",
        )
        actionDialog = AlertDialog.Builder(this)
            .setTitle("ZClip 快捷同步")
            .setItems(options) { _, which ->
                when (which) {
                    0 -> executeExplicitPushClipboard()
                    1 -> executeExplicitPullLatest()
                }
            }
            .setNegativeButton("取消") { _, _ ->
                finishQuietly()
            }
            .setOnCancelListener {
                if (!actionInFlight) {
                    finishQuietly()
                }
            }
            .create()
            .also { it.show() }
    }

    /** 用户显式点击「发送本机剪贴板到 ZClip」：在前台焦点下读取文本并交由单次后台线程加密发送。 */
    private fun executeExplicitPushClipboard() {
        if (actionInFlight) return
        actionInFlight = true

        val clipboardText = readPrimaryClipboardText()
        if (clipboardText.isNullOrBlank()) {
            showSanitizedToast("当前剪贴板无文本可发送")
            finishQuietly()
            return
        }

        val appContext = applicationContext
        runSingleShotBackground {
            val result = ZClipShareBridge.quickPushText(appContext, clipboardText)
            val toastText = when {
                !result.ok -> result.error ?: "发送失败，请稍后重试"
                result.queuedTargets == 0 -> "已加密保存到本地 ZClip 历史"
                result.delivered > 0 || result.stagedOnServer > 0 -> "已端到端加密发送并同步"
                else -> "已加密入库，待网络恢复后自动同步"
            }
            runOnUiThread {
                showSanitizedToast(toastText)
                finishQuietly()
            }
        }
    }

    /** 用户显式点击「拉取最新同步内容到剪贴板」：单次后台线程补收解密，校验标记后显式写入剪贴板。 */
    private fun executeExplicitPullLatest() {
        if (actionInFlight) return
        actionInFlight = true

        val appContext = applicationContext
        runSingleShotBackground {
            val result = ZClipShareBridge.quickPullLatest(appContext, syncFirst = true)
            runOnUiThread {
                when {
                    !result.ok -> showSanitizedToast(result.error ?: "拉取最新同步记录失败")
                    !result.hasRecord -> showSanitizedToast("暂无可复制的同步记录")
                    !result.explicitUserAction -> showSanitizedToast("安全校验未通过，已阻止写入剪贴板")
                    !result.text.isNullOrEmpty() -> {
                        writeClipboardTextExplicitly(result.text)
                        val label = if (result.kind == "link") "最新链接" else "最新文本"
                        showSanitizedToast("已将 ZClip ${label}写入剪贴板")
                    }
                    result.kind == "image_png" -> {
                        showSanitizedToast("最新记录为图片，请在 ZClip 主界面手动复制")
                    }
                    else -> showSanitizedToast("最新记录无可写入剪贴板的文本内容")
                }
                finishQuietly()
            }
        }
    }

    /** 在获得前台焦点时读取系统主剪贴板文本（严禁记录日志）。 */
    private fun readPrimaryClipboardText(): String? {
        val manager = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return null
        val clip = manager.primaryClip ?: return null
        if (clip.itemCount <= 0) return null
        return clip.getItemAt(0)?.coerceToText(this)?.toString()
    }

    /** 仅在用户显式点击「拉取」并完成安全校验后写入系统剪贴板。 */
    private fun writeClipboardTextExplicitly(plainText: String) {
        val manager = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
        manager.setPrimaryClip(ClipData.newPlainText("ZClip", plainText))
    }

    /** 使用一次性单线程执行器运行单次 FFI 同步并在任务结束后立即关闭线程，杜绝常驻线程。 */
    private fun runSingleShotBackground(task: () -> Unit) {
        val executor = Executors.newSingleThreadExecutor { runnable ->
            Thread(runnable, "zclip-quick-tile").apply { isDaemon = true }
        }
        executor.execute {
            try {
                task()
            } finally {
                executor.shutdown()
            }
        }
    }

    /** 展示严格脱敏的短时状态 Toast（绝不包含任何剪贴板明文）。 */
    private fun showSanitizedToast(message: String) {
        Toast.makeText(applicationContext, message, Toast.LENGTH_SHORT).show()
    }

    /** 无闪烁关闭透明中转页面。 */
    private fun finishQuietly() {
        actionInFlight = false
        if (!isFinishing) {
            finish()
            @Suppress("DEPRECATION")
            overridePendingTransition(0, 0)
        }
    }
}
