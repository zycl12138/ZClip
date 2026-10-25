import Cocoa
import FlutterMacOS

/// 接收系统应用生命周期事件并交给 Flutter。
@main
class AppDelegate: FlutterAppDelegate {
  /// 保留唯一原生能力入口。
  var bridge: NativeBridge?
  /// 关闭主窗口后保留菜单栏及同步核心。
  override func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
    return false
  }

  /// 显式退出先停止同步并完成持久化。
  override func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
    return bridge?.requestTermination() ?? .terminateNow
  }

  /// 从 Dock 唤回现有主窗口。
  override func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
    bridge?.desktop.showMain()
    return true
  }

  /// 清理菜单栏、快捷键和本机监听。
  override func applicationWillTerminate(_ notification: Notification) {
    bridge?.shutdown()
    super.applicationWillTerminate(notification)
  }

  /// 声明应用支持系统安全状态恢复。
  override func applicationSupportsSecureRestorableState(_ app: NSApplication) -> Bool {
    return true
  }
}
