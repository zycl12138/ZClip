import XCTest
@testable import ZClipNative

/// 所有窗口与剪贴板代次测试仅使用内存和虚拟时间。
final class WindowStateTests: XCTestCase {
    /// 没有吸附任务时零指针采样，稳定贴边及收起状态保留悬停检查。
    func testPointerPollingDemand() {
        var state = FloatingState()
        XCTAssertTrue(state.needsPointerPolling(visible: true, pinned: true, autoEdge: true, attached: true))
        XCTAssertFalse(state.needsPointerPolling(visible: false, pinned: true, autoEdge: true, attached: true))
        XCTAssertFalse(state.needsPointerPolling(visible: true, pinned: false, autoEdge: true, attached: true))
        XCTAssertFalse(state.needsPointerPolling(visible: true, pinned: true, autoEdge: false, attached: true))
        XCTAssertFalse(state.needsPointerPolling(visible: true, pinned: true, autoEdge: true, attached: false))
        state.beginDrag()
        XCTAssertFalse(state.needsPointerPolling(visible: true, pinned: true, autoEdge: true, attached: true))
        state.beginSnap()
        XCTAssertFalse(state.needsPointerPolling(visible: true, pinned: true, autoEdge: true, attached: true))
        state.reset(collapsed: true)
        XCTAssertTrue(state.needsPointerPolling(visible: true, pinned: true, autoEdge: true, attached: true))
    }

    /// 沿角落换边时原边必须解除，即使整个拖动过程始终靠近某一条边。
    func testReleasesOriginalEdgeAtCorners() {
        let work = CGRect(x: 0, y: 0, width: 1440, height: 900)
        let cases: [(String, CGRect)] = [
            ("left", CGRect(x: 37, y: 390, width: 380, height: 510)),
            ("right", CGRect(x: 1023, y: 390, width: 380, height: 510)),
            ("top", CGRect(x: 0, y: 353, width: 380, height: 510)),
            ("bottom", CGRect(x: 0, y: 37, width: 380, height: 510)),
        ]
        for (edge, frame) in cases {
            XCTAssertTrue(FloatingGeometry.isReleased(frame, from: edge, in: work))
            XCTAssertNotNil(FloatingGeometry.nearestEdge(frame, in: work))
            let aligned = FloatingGeometry.aligned(frame, edge: edge, in: work)
            XCTAssertFalse(FloatingGeometry.isReleased(aligned, from: edge, in: work))
        }
    }

    /// 已贴边窗口显式唤出时获得一秒保护，旧收起等待不能立即重新关闭它。
    func testExplicitRevealProtection() {
        var state = FloatingState()
        state.advance(at: 0, inside: false, enabled: true, blocked: false)
        state.advance(at: 220, inside: false, enabled: true, blocked: false)
        XCTAssertEqual(state.phase, .collapsed)
        state.reveal(at: 300)
        state.advance(at: 300, inside: false, enabled: true, blocked: false)
        state.advance(at: 520, inside: false, enabled: true, blocked: false)
        XCTAssertEqual(state.phase, .expanded)
        state.advance(at: 1299, inside: false, enabled: true, blocked: false)
        XCTAssertEqual(state.phase, .expanded)
        state.advance(at: 1300, inside: false, enabled: true, blocked: false)
        XCTAssertEqual(state.phase, .waitingCollapse)
        state.reveal(at: 1400)
        state.advance(at: 1520, inside: false, enabled: true, blocked: false)
        XCTAssertEqual(state.phase, .expanded)
        state.advance(at: 2400, inside: false, enabled: true, blocked: false)
        state.advance(at: 2620, inside: false, enabled: true, blocked: false)
        XCTAssertEqual(state.phase, .collapsed)
    }

    /// 快速进入退出会取消旧计时，展开与收起使用独立期限。
    func testHoverAndCancellation() {
        var state = FloatingState()
        state.advance(at: 0, inside: false, enabled: true, blocked: false)
        XCTAssertEqual(state.phase, .waitingCollapse)
        state.advance(at: 200, inside: true, enabled: true, blocked: false)
        state.advance(at: 221, inside: false, enabled: true, blocked: false)
        XCTAssertEqual(state.phase, .waitingCollapse)
        state.advance(at: 441, inside: false, enabled: true, blocked: false)
        XCTAssertEqual(state.phase, .collapsed)
        state.advance(at: 450, inside: true, enabled: true, blocked: false)
        state.advance(at: 520, inside: false, enabled: true, blocked: false)
        XCTAssertEqual(state.phase, .collapsed)
        state.advance(at: 600, inside: true, enabled: true, blocked: false)
        state.advance(at: 680, inside: true, enabled: true, blocked: false)
        XCTAssertEqual(state.phase, .expanded)
    }

    /// 焦点不参与保护；真实输入、组词、弹窗和拖动才阻止收起。
    func testActivityCompositionAndDrag() {
        var state = FloatingState()
        state.activity(at: 0)
        state.advance(at: 999, inside: false, enabled: true, blocked: false)
        XCTAssertEqual(state.phase, .expanded)
        state.advance(at: 1000, inside: false, enabled: true, blocked: false)
        state.advance(at: 1220, inside: false, enabled: true, blocked: true)
        XCTAssertEqual(state.phase, .expanded)
        state.beginDrag()
        state.advance(at: 9000, inside: false, enabled: true, blocked: false)
        XCTAssertEqual(state.phase, .dragging)
        state.reset()
        state.advance(at: 9001, inside: false, enabled: true, blocked: false)
        state.advance(at: 9221, inside: false, enabled: true, blocked: false)
        XCTAssertEqual(state.phase, .collapsed)
        state.advance(at: 9222, inside: false, enabled: false, blocked: false)
        XCTAssertEqual(state.phase, .expanded)
    }

    /// 四边吸附不依赖固定状态，释放阈值与进入阈值分离。
    func testMagneticThresholdAndHandle() {
        let work = CGRect(x: 0, y: 0, width: 1440, height: 900)
        XCTAssertEqual(FloatingGeometry.dockingEdge(CGRect(x: 24, y: 100, width: 380, height: 510), in: work, previous: nil), "left")
        XCTAssertNil(FloatingGeometry.dockingEdge(CGRect(x: 25, y: 100, width: 380, height: 510), in: work, previous: nil))
        XCTAssertEqual(FloatingGeometry.dockingEdge(CGRect(x: 36, y: 100, width: 380, height: 510), in: work, previous: "left"), "left")
        XCTAssertNil(FloatingGeometry.dockingEdge(CGRect(x: 37, y: 100, width: 380, height: 510), in: work, previous: "left"))
        for edge in ["left", "right", "top", "bottom"] {
            let frame = FloatingGeometry.aligned(CGRect(x: 100, y: 100, width: 380, height: 510), edge: edge, in: work)
            XCTAssertEqual(FloatingGeometry.nearestEdge(frame, in: work), edge)
        }
        let handle = CGRect(x: 0, y: 300, width: 8, height: 70)
        XCTAssertTrue(FloatingGeometry.hoverRegion(handle, edge: "left").contains(CGPoint(x: 23, y: 320)))
        XCTAssertFalse(FloatingGeometry.hoverRegion(handle, edge: "left").contains(CGPoint(x: 25, y: 320)))
    }

    /// 默认材质开启，系统辅助设置覆盖实际透明度。
    func testMaterialPolicy() {
        XCTAssertTrue(FloatingMaterial.enabled(preference: nil, reduceTransparency: false))
        XCTAssertFalse(FloatingMaterial.enabled(preference: false, reduceTransparency: false))
        XCTAssertFalse(FloatingMaterial.enabled(preference: true, reduceTransparency: true))
    }

    /// 图片转换竞争、暂停恢复与重新复制都不能接纳迟到快照。
    func testLateSnapshot() {
        XCTAssertTrue(CaptureSnapshot.valid(generation: 1, currentGeneration: 1, count: 9, currentCount: 9, enabled: true))
        XCTAssertFalse(CaptureSnapshot.valid(generation: 1, currentGeneration: 1, count: 9, currentCount: 10, enabled: true))
        XCTAssertFalse(CaptureSnapshot.valid(generation: 1, currentGeneration: 3, count: 9, currentCount: 9, enabled: true))
        XCTAssertFalse(CaptureSnapshot.valid(generation: 1, currentGeneration: 1, count: 9, currentCount: 9, enabled: false))
    }
}
