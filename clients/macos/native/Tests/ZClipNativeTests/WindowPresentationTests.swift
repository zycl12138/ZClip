import XCTest
@testable import ZClipNative

/// 窗口替身保留最小化的系统前置条件，不创建真实窗口。
private final class MemoryWindow: WindowPresentationTarget {
    var isMiniaturized: Bool
    var visible = false
    var restores = 0

    /// 创建隐藏或最小化窗口。
    init(minimized: Bool) { isMiniaturized = minimized }

    /// 模拟系统取消最小化后才能展示窗口。
    func deminiaturize(_ sender: Any?) { isMiniaturized = false; restores += 1 }

    /// 单纯置前不能恢复最小化窗口。
    func makeKeyAndOrderFront(_ sender: Any?) { visible = !isMiniaturized }
}

/// 隐藏与最小化均恢复现有窗口，不依赖数据库或窗口服务器。
final class WindowPresentationTests: XCTestCase {
    /// 最小化后从任意入口恢复，并保留后续重复唤回的幂等性。
    func testRestoresMinimizedWindowBeforeShowing() {
        let window = MemoryWindow(minimized: true)
        WindowPresentation.show(window)
        XCTAssertTrue(window.visible)
        XCTAssertFalse(window.isMiniaturized)
        WindowPresentation.show(window)
        XCTAssertTrue(window.visible)
        XCTAssertEqual(window.restores, 1)
    }

    /// 仅隐藏的窗口直接显示，不额外取消最小化或更换实例。
    func testShowsHiddenWindowWithoutRestore() {
        let window = MemoryWindow(minimized: false)
        WindowPresentation.show(window)
        XCTAssertTrue(window.visible)
        XCTAssertEqual(window.restores, 0)
    }
}
