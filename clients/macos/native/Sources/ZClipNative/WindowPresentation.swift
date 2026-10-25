import AppKit

/// 主窗口展示所需的最小系统边界，测试使用内存窗口替身。
public protocol WindowPresentationTarget: AnyObject {
    /// 当前是否位于系统最小化状态。
    var isMiniaturized: Bool { get }
    /// 取消系统最小化。
    func deminiaturize(_ sender: Any?)
    /// 将现有窗口置前并取得键盘焦点。
    func makeKeyAndOrderFront(_ sender: Any?)
}

extension NSWindow: WindowPresentationTarget {}

/// Dock、设置和菜单栏共用的主窗口恢复规则。
public enum WindowPresentation {
    /// 恢复后展示同一个窗口，不重建正文或引擎。
    public static func show(_ window: WindowPresentationTarget) {
        if window.isMiniaturized { window.deminiaturize(nil) }
        window.makeKeyAndOrderFront(nil)
    }
}
