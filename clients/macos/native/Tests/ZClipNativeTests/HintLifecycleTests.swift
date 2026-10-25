import AppKit
import XCTest
@testable import ZClipNative

/// N01/N02/N03 的行为测试：使用注入的指针与时长，不创建真实窗口。
final class HintLifecycleTests: XCTestCase {
    /// 原生控件需要 AppKit 字体服务，不打开任何窗口。
    override func setUp() { super.setUp(); _ = NSApplication.shared }

    /// N03：固定浮窗成功反馈的原生保护时长必须覆盖界面 1200ms 展示期。
    func testN03PinnedHoldCoversFullUiFeedbackWindow() {
        XCTAssertGreaterThanOrEqual(CopyFeedbackState.pinnedHoldInterval, 1.2,
            "固定浮窗的保护时长应不小于界面已复制展示期 1200ms")
    }

    /// N02：标题栏提示锚点必须使用屏幕逻辑坐标的当前指针位置。
    func testN02HeaderHintAnchorsAtInjectedScreenPointer() {
        let header = QuickHeaderView(frame: NSRect(x: 0, y: 0, width: 380, height: 44))
        header.pointerLocation = { CGPoint(x: 700, y: 500) }
        var received: [NSRect] = []
        header.showHint = { _, rect in received.append(rect) }
        // 直接驱动悬停路径：进入设置按钮。
        let button = header.settingsButton
        header.layoutSubtreeIfNeeded()
        let center = CGPoint(x: button.frame.midX, y: button.frame.midY)
        header.handleHover(at: center)
        let exp = expectation(description: "hint shown")
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.6) { exp.fulfill() }
        wait(for: [exp], timeout: 2)
        guard received.count == 1 else {
            XCTFail("悬停 500ms 后应显示一次提示；实际 \(received.count) 次")
            return
        }
        // 锚点应位于注入的屏幕坐标（700,500），而不是按钮矩形或错误转换结果。
        XCTAssertEqual(received.first!.midX, 700, accuracy: 0.5)
        XCTAssertEqual(received.first!.midY, 500, accuracy: 0.5)
    }

    /// N01：标题栏提示显示后，同按钮内移动必须更新位置且不重新等待。
    func testN01HeaderHintMoveUpdatesAfterDisplay() {
        let header = QuickHeaderView(frame: NSRect(x: 0, y: 0, width: 380, height: 44))
        header.pointerLocation = { CGPoint(x: 100, y: 100) }
        var received: [NSRect] = []
        header.showHint = { _, rect in received.append(rect) }
        let button = header.closeButton
        header.layoutSubtreeIfNeeded()
        let enter = CGPoint(x: button.frame.midX, y: button.frame.midY)
        header.handleHover(at: enter)
        let exp = expectation(description: "shown")
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.6) { exp.fulfill() }
        wait(for: [exp], timeout: 2)
        // 显示后同一按钮内移动两次：位置应跟随注入指针更新。
        header.pointerLocation = { CGPoint(x: 120, y: 100) }
        header.handleHover(at: enter)
        header.pointerLocation = { CGPoint(x: 140, y: 100) }
        header.handleHover(at: enter)
        guard received.count == 3 else {
            XCTFail("显示后同目标移动只更新位置，不重新等待 500ms；实际更新次数 \(received.count)")
            return
        }
        XCTAssertEqual(received[1].midX, 120, accuracy: 0.5)
        XCTAssertEqual(received[2].midX, 140, accuracy: 0.5)
    }
}
