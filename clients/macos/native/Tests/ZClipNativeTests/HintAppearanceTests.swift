import AppKit
import XCTest
@testable import ZClipNative

/// 帮助标签只验证内存视图，不显示窗口、不读取数据库或业务内容。
final class HintAppearanceTests: XCTestCase {
    /// 字体与语义颜色需要 AppKit 初始化。
    override func setUp() { super.setUp(); _ = NSApplication.shared }

    /// 提示使用系统专属材质，且装饰层始终不改变窗口焦点和鼠标命中。
    func testUsesSystemHelpMaterialWithoutTakingInput() throws {
        let panel = PassiveHintPanel()
        let surface = try XCTUnwrap(panel.contentView as? NSVisualEffectView)
        XCTAssertEqual(surface.material, .toolTip)
        XCTAssertTrue(panel.ignoresMouseEvents)
        XCTAssertFalse(panel.canBecomeKey)
        XCTAssertFalse(panel.canBecomeMain)
        XCTAssertFalse(panel.isVisible)
    }

    /// 浅色文字为深色、深色文字为浅色，不能继续使用反相背景的文字颜色。
    func testHelpTextFollowsLightAndDarkAppearances() throws {
        let panel = PassiveHintPanel()
        let label = try XCTUnwrap(panel.contentView?.subviews.compactMap { $0 as? NSTextField }.first)
        for (name, dark) in [(NSAppearance.Name.aqua, false), (.darkAqua, true)] {
            let appearance = try XCTUnwrap(NSAppearance(named: name))
            panel.appearance = appearance
            var white: CGFloat = 0
            appearance.performAsCurrentDrawingAppearance {
                white = label.textColor!.usingColorSpace(.genericGray)!.whiteComponent
            }
            if dark { XCTAssertGreaterThan(white, 0.7) }
            else { XCTAssertLessThan(white, 0.3) }
        }
    }
}
