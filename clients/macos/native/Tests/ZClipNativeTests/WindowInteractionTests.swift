import AppKit
import XCTest
@testable import ZClipNative

/// 仅创建内存 AppKit 视图和模拟回调，不启动业务核心或数据库。
final class WindowInteractionTests: XCTestCase {
    /// 反复挂载、切材质和收起后，父子控制器、顶部栏及表面均可真正释放。
    func testSurfacesReleaseAfterRepeatedCycles() {
        for _ in 0..<100 {
            weak var releasedHost: WindowSurfaceController?
            weak var releasedChild: NSViewController?
            weak var releasedHeader: QuickHeaderView?
            weak var releasedView: NSView?
            autoreleasepool {
                let child = NSViewController()
                child.view = NSView()
                let header = QuickHeaderView(frame: .zero)
                let host = WindowSurfaceController(content: child, header: header, floating: true)
                host.view.frame = NSRect(x: 0, y: 0, width: 380, height: 510)
                releasedHost = host
                releasedChild = child
                releasedHeader = header
                releasedView = host.view
                host.apply(frosted: true, appearance: nil)
                host.pulse(edge: "left", reduceMotion: false)
                host.setHandle(NSView())
                host.view.frame.size = NSSize(width: 8, height: 70)
                host.view.frame.size = NSSize(width: 380, height: 510)
                host.setHandle(nil)
                host.apply(frosted: false, appearance: nil)
            }
            XCTAssertNil(releasedHost)
            XCTAssertNil(releasedChild)
            XCTAssertNil(releasedHeader)
            XCTAssertNil(releasedView)
        }
    }

    /// 原生控件需要 AppKit 字体服务，不打开任何窗口。
    override func setUp() { super.setUp(); _ = NSApplication.shared }

    /// 缩放、切换材质及反复收起后，按钮仍是真实命中目标。
    func testButtonsAfterCollapseResizeAndMaterialChange() {
        let child = NSViewController()
        child.view = NSView()
        child.view.autoresizingMask = [.width, .height]
        let header = QuickHeaderView(frame: .zero)
        let host = WindowSurfaceController(content: child, header: header, floating: true)
        var settings = 0
        var closes = 0
        header.openSettings = { settings += 1 }
        header.close = { closes += 1 }
        var requested: Bool?
        header.requestPin = { value, complete in requested = value; complete(nil) }
        for width in [CGFloat(300), 380, 560] {
            host.view.frame = NSRect(x: 0, y: 0, width: width, height: 510)
            host.apply(frosted: true, appearance: nil)
            let original = child.view.frame
            for _ in 0..<3 {
                host.setHandle(NSView())
                host.view.frame = NSRect(x: 0, y: 0, width: 8, height: 70)
                host.view.layoutSubtreeIfNeeded()
                XCTAssertEqual(child.parent, host)
                XCTAssertEqual(child.view.frame, original)
                host.view.frame = NSRect(x: 0, y: 0, width: width, height: 510)
                host.setHandle(nil)
            }
            host.apply(frosted: false, appearance: NSAppearance(named: .darkAqua))
            header.layoutSubtreeIfNeeded()
            for button in [header.pinButton, header.settingsButton, header.closeButton] {
                let center = NSPoint(x: button.frame.midX, y: button.frame.midY)
                XCTAssertTrue(header.hitTest(center) === button)
                button.performClick(nil)
            }
        }
        XCTAssertNotNil(requested)
        XCTAssertEqual(settings, 3)
        XCTAssertEqual(closes, 3)
    }

    /// 存储失败不改固定状态，设置和关闭不会被请求禁用。
    func testPinFailureAndIndependentButtons() {
        let header = QuickHeaderView(frame: NSRect(x: 0, y: 0, width: 380, height: 44))
        header.apply(pinned: false)
        var finish: ((String?) -> Void)?
        header.requestPin = { _, done in finish = done }
        header.pinButton.performClick(nil)
        XCTAssertFalse(header.pinButton.isEnabled)
        XCTAssertTrue(header.settingsButton.isEnabled)
        XCTAssertTrue(header.closeButton.isEnabled)
        finish?("模拟磁盘保存失败")
        XCTAssertTrue(header.pinButton.isEnabled)
        XCTAssertEqual(header.pinButton.state, .off)
        XCTAssertEqual(header.lastError, "模拟磁盘保存失败")
    }

    /// Esc 不按固定状态分支；组词和顶层弹窗保留优先权。
    func testEscapePriority() {
        XCTAssertTrue(FloatingKeyboardPolicy.closes(composing: false, modal: false))
        XCTAssertFalse(FloatingKeyboardPolicy.closes(composing: true, modal: false))
        XCTAssertFalse(FloatingKeyboardPolicy.closes(composing: false, modal: true))
    }

    /// 实际接触只触发一次，取消和旧回调都不能补振或结束新动画。
    func testContactTicketAndCancellation() {
        var transition = DockingTransition()
        let first = transition.begin()
        XCTAssertFalse(transition.contact(first, aligned: false, haptics: true))
        XCTAssertTrue(transition.contact(first, aligned: true, haptics: true))
        XCTAssertFalse(transition.contact(first, aligned: true, haptics: true))
        transition.cancel()
        let next = transition.begin()
        XCTAssertFalse(transition.finish(first))
        XCTAssertFalse(transition.contact(first, aligned: true, haptics: true))
        XCTAssertFalse(transition.contact(next, aligned: true, haptics: false))
        XCTAssertFalse(transition.contact(next, aligned: true, haptics: true))
        XCTAssertTrue(transition.finish(next))
        var state = FloatingState()
        state.beginSnap()
        state.advance(at: 9000, inside: false, enabled: true, blocked: false)
        XCTAssertEqual(state.phase, .snapping)
        state.reset()
        state.advance(at: 9000, inside: false, enabled: true, blocked: false)
        XCTAssertEqual(state.phase, .waitingCollapse)
    }

    /// 四边水滴形状使用同一几何，装饰视图始终穿透点击。
    func testLiquidShapeAndPassThrough() {
        let work = CGRect(x: 0, y: 0, width: 1400, height: 900)
        for edge in ["left", "right", "top", "bottom"] {
            let frame = FloatingGeometry.aligned(CGRect(x: 100, y: 100, width: 380, height: 510), edge: edge, in: work)
            let path = LiquidDocking.bridge(frame: frame, edge: edge, work: work)
            XCTAssertFalse(path.isEmpty)
            XCTAssertTrue(work.contains(path.boundingBoxOfPath))
        }
        XCTAssertTrue(FloatingGeometry.isAligned(CGRect(x: 0, y: 100, width: 380, height: 510), edge: "left", in: work))
        XCTAssertFalse(FloatingGeometry.isAligned(CGRect(x: 1, y: 100, width: 380, height: 510), edge: "left", in: work))
        let effect = LiquidDockingView(frame: work)
        XCTAssertNil(effect.hitTest(NSPoint(x: 5, y: 5)))
    }

    /// 完全贴齐后仍有可见的颈部与肩部差异，不能只有被窗口遮住的连接层。
    func testLiquidShellDeformsVisibleContourOnAllEdges() {
        let bounds = CGRect(x: 0, y: 0, width: 380, height: 510)
        let samples: [(String, CGPoint, CGPoint)] = [
            ("left", CGPoint(x: 2, y: 50), CGPoint(x: 2, y: 255)),
            ("right", CGPoint(x: 378, y: 50), CGPoint(x: 378, y: 255)),
            ("top", CGPoint(x: 50, y: 2), CGPoint(x: 190, y: 2)),
            ("bottom", CGPoint(x: 50, y: 508), CGPoint(x: 190, y: 508)),
        ]
        for (edge, shoulder, neck) in samples {
            let rest = LiquidDocking.shell(bounds: bounds, edge: edge, amount: 0)
            let joined = LiquidDocking.shell(bounds: bounds, edge: edge, amount: 1)
            XCTAssertTrue(rest.contains(shoulder))
            XCTAssertFalse(joined.contains(shoulder))
            XCTAssertTrue(joined.contains(neck))
            XCTAssertTrue(joined.contains(CGPoint(x: 20, y: 20)))
            XCTAssertEqual(joined.boundingBoxOfPath, bounds)
        }
    }

    /// 动画不缩放正文，取消、收起和减少动态效果均不留下活动遮罩。
    func testLiquidAnimationPreservesContentAndCancels() {
        let child = NSViewController()
        child.view = NSView()
        let header = QuickHeaderView(frame: .zero)
        let host = WindowSurfaceController(content: child, header: header, floating: true)
        host.view.frame = NSRect(x: 0, y: 0, width: 380, height: 510)
        host.apply(frosted: true, appearance: nil)
        let body = child.view.frame
        let bar = header.frame
        host.pulse(edge: "right", reduceMotion: false)
        XCTAssertNotNil(host.view.layer?.mask)
        XCTAssertEqual(child.view.frame, body)
        XCTAssertEqual(header.frame, bar)
        XCTAssertTrue(CATransform3DIsIdentity(child.view.layer?.transform ?? CATransform3DIdentity))
        host.cancelPulse()
        XCTAssertNil(host.view.layer?.mask)
        host.pulse(edge: "top", reduceMotion: true)
        XCTAssertNil(host.view.layer?.mask)
        host.pulse(edge: "bottom", reduceMotion: false)
        host.setHandle(NSView())
        XCTAssertNil(host.view.layer?.mask)
        XCTAssertEqual(child.view.frame, body)
    }
    /// 圆角裁剪同时覆盖不透明和透明材质，全屏重排不重新出现圆角。
    func testSharedSurfaceCornersAndFullScreen() {
        let body = NSViewController()
        body.view = NSView()
        let host = WindowSurfaceController(content: body)
        host.apply(frosted: true, appearance: nil)
        XCTAssertEqual(host.view.layer?.cornerRadius, 16)
        XCTAssertEqual(host.view.layer?.masksToBounds, true)
        host.apply(frosted: false, appearance: NSAppearance(named: .darkAqua))
        XCTAssertEqual(host.view.layer?.cornerRadius, 16)
        host.setFullScreen(true)
        host.arrange()
        XCTAssertEqual(host.view.layer?.cornerRadius, 0)
        host.setFullScreen(false)
        XCTAssertEqual(host.view.layer?.cornerRadius, 16)
        XCTAssertEqual(body.parent, host)
    }

    /// 主快照与保存回调交错时仍以真实保存结果为准。
    func testPinCommitAndSnapshotOrdering() {
        var pin = PinRequestState()
        XCTAssertEqual(pin.begin(), true)
        XCTAssertNil(pin.begin())
        pin.update(true)
        pin.complete(success: true)
        XCTAssertTrue(pin.pinned)
        XCTAssertEqual(pin.begin(), false)
        pin.complete(success: false)
        XCTAssertTrue(pin.pinned)
        XCTAssertNil(pin.requested)
    }

    /// 材质关闭后系统外观变化也刷新背景，不依赖重新打开窗口。
    func testOpaqueBackgroundFollowsEffectiveAppearance() {
        let body = NSViewController()
        body.view = NSView()
        let host = WindowSurfaceController(content: body)
        host.apply(frosted: false, appearance: NSAppearance(named: .darkAqua))
        let dark = host.view.layer!.backgroundColor!
        host.view.appearance = NSAppearance(named: .aqua)
        host.view.viewDidChangeEffectiveAppearance()
        let light = host.view.layer!.backgroundColor!
        XCTAssertFalse(CFEqual(dark, light))
        XCTAssertEqual(host.view.layer?.cornerRadius, 16)
    }

    /// 真实动画与减少动态效果共用虚拟时间，位移不缩放正文尺寸。
    func testMotionSamplingAndReducedFallback() {
        let from = CGRect(x: 24, y: 100, width: 380, height: 510)
        let target = from.offsetBy(dx: -24, dy: 0)
        let moving = DockingTransition.sample(from: from, to: target, elapsed: 70, reduceMotion: false)
        XCTAssertGreaterThan(moving.frame.minX, target.minX)
        XCTAssertLessThan(moving.frame.minX, from.minX)
        XCTAssertEqual(moving.frame.size, from.size)
        XCTAssertFalse(moving.contact)
        let contact = DockingTransition.sample(from: from, to: target, elapsed: 140, reduceMotion: false)
        XCTAssertEqual(contact.frame, target)
        XCTAssertTrue(contact.contact)
        XCTAssertFalse(contact.finished)
        XCTAssertTrue(DockingTransition.sample(from: from, to: target, elapsed: 260, reduceMotion: false).finished)
        let reduced = DockingTransition.sample(from: from, to: target, elapsed: 0, reduceMotion: true)
        XCTAssertEqual(reduced.frame, target)
        XCTAssertTrue(reduced.contact)
        XCTAssertFalse(reduced.finished)
        XCTAssertTrue(DockingTransition.sample(from: from, to: target, elapsed: 120, reduceMotion: true).finished)
    }

}

    /// 通透度遮罩只调节背景：0% 完全不透明，100% 保持原材质外观。
    func testTranslucencyVeilAdjustsBackgroundOnly() {
        let body = NSViewController()
        body.view = NSView()
        let host = WindowSurfaceController(content: body)
        host.apply(frosted: true, appearance: NSAppearance(named: .aqua), translucency: 50)
        XCTAssertEqual(host.view.layer?.backgroundColor, NSColor.clear.cgColor)
        // 中间值时材质可见，遮罩以主题背景色按比例遮挡。
        let veil = host.view.subviews.first { $0 is TranslucencyVeilView } as? TranslucencyVeilView
        XCTAssertNotNil(veil)
        XCTAssertFalse(veil!.isHidden)
        XCTAssertEqual(veil!.layer!.opacity, 0.5, accuracy: 0.001)
        // 0% 隐藏被完全遮挡的材质，背景实际不透明。
        host.apply(frosted: true, appearance: nil, translucency: 0)
        XCTAssertTrue(veil!.isHidden)
        XCTAssertFalse(CFEqual(host.view.layer!.backgroundColor!, NSColor.clear.cgColor))
        // 100% 遮罩不可见，材质保持系统最大通透效果。
        host.apply(frosted: true, appearance: nil, translucency: 100)
        XCTAssertTrue(veil!.isHidden)
        XCTAssertEqual(host.view.layer?.backgroundColor, NSColor.clear.cgColor)
        // 原有三参调用缺省按 100% 处理。
        host.apply(frosted: true, appearance: nil)
        XCTAssertTrue(veil!.isHidden)
        // 材质关闭时始终不透明，滑杆状态不影响遮罩结果。
        host.apply(frosted: false, appearance: nil, translucency: 100)
        XCTAssertFalse(CFEqual(host.view.layer!.backgroundColor!, NSColor.clear.cgColor))
        XCTAssertTrue(veil!.isHidden)
    }

    /// 收起把手状态下遮罩与材质一起隐藏，展开后恢复。
    func testVeilHiddenWithHandle() {
        let body = NSViewController()
        body.view = NSView()
        let host = WindowSurfaceController(content: body)
        host.apply(frosted: true, appearance: nil, translucency: 50)
        let veil = host.view.subviews.first { $0 is TranslucencyVeilView } as? TranslucencyVeilView
        host.setHandle(NSView())
        XCTAssertTrue(veil!.isHidden)
        host.setHandle(nil)
        XCTAssertFalse(veil!.isHidden)
    }

    /// 提示定位在四边翻转并保持边距，同一锚点结果稳定。
    func testHintPlacementFlipsOnAllEdges() {
        let work = CGRect(x: 0, y: 0, width: 800, height: 600)
        let size = CGSize(width: 120, height: 30)
        // 右下角锚点：翻转到左侧并限制在工作区内。
        let bottomRight = HintPlacement.pointer(anchor: CGPoint(x: 795, y: 10), size: size, work: work)
        XCTAssertLessThanOrEqual(bottomRight.maxX, work.maxX - 8)
        XCTAssertGreaterThanOrEqual(bottomRight.minX, 8)
        // 右上角锚点：翻转后仍完整可见。
        let topRight = HintPlacement.pointer(anchor: CGPoint(x: 790, y: 590), size: size, work: work)
        XCTAssertTrue(work.insetBy(dx: 8, dy: 8).contains(topRight))
        // 居中锚点：默认右下方向。
        let center = HintPlacement.pointer(anchor: CGPoint(x: 300, y: 300), size: size, work: work)
        XCTAssertEqual(center.minX, 300 + 12, accuracy: 0.001)
        XCTAssertLessThanOrEqual(center.maxY, work.maxY - 8)
        // 同一输入得到同一结果。
        let repeat_ = HintPlacement.pointer(anchor: CGPoint(x: 300, y: 300), size: size, work: work)
        XCTAssertEqual(center, repeat_)
    }

    /// 复制反馈期间固定浮窗暂停自动收起，结束后恢复判断。
    func testCopyFeedbackBlocksAutoCollapseThenResumes() {
        var state = FloatingState()
        state.reveal(at: 0)
        state.advance(at: 1000, inside: false, enabled: true, blocked: false)
        XCTAssertEqual(state.phase, .waitingCollapse)
        // 反馈期间 blocked：不进入收起。
        state.advance(at: 2000, inside: false, enabled: true, blocked: true)
        XCTAssertEqual(state.phase, .expanded)
        // 反馈结束后恢复倒计时。
        state.advance(at: 3000, inside: false, enabled: true, blocked: false)
        XCTAssertEqual(state.phase, .waitingCollapse)
    }
