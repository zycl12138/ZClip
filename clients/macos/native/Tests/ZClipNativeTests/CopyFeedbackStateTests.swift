import XCTest
@testable import ZClipNative

/// 复制反馈请求绑定与展示代次的纯状态测试，不创建窗口或计时器。
final class CopyFeedbackStateTests: XCTestCase {
    /// 缺少有效阶段或未开始的请求不产生任何动作。
    func testUnknownPhaseAndIdleState() {
        var state = CopyFeedbackState()
        XCTAssertEqual(state.handle(requestId: "a", phase: "succeeded", pinned: false, visible: true), .none)
        XCTAssertEqual(state.handle(requestId: "a", phase: "unknown", pinned: false, visible: true), .none)
        XCTAssertFalse(state.protecting)
    }

    /// begin 建立保护；succeeded 对临时浮窗返回关闭动作。
    func testBeginAndSucceededTemporary() {
        var state = CopyFeedbackState()
        _ = state.handle(requestId: "a", phase: "begin", pinned: false, visible: true)
        XCTAssertTrue(state.protecting)
        XCTAssertEqual(state.handle(requestId: "a", phase: "succeeded", pinned: false, visible: true), .closePanel)
    }

    /// 固定浮窗成功后保留窗口，保护完整反馈展示期。
    func testSucceededPinnedHolds() {
        var state = CopyFeedbackState()
        _ = state.handle(requestId: "a", phase: "begin", pinned: true, visible: true)
        XCTAssertEqual(state.handle(requestId: "a", phase: "succeeded", pinned: true, visible: true), .holdThenRelease)
        XCTAssertTrue(state.protecting)
        state.releaseProtection()
        XCTAssertFalse(state.protecting)
    }

    /// 旧请求的 succeeded/failed 不得结束或关闭新请求；begin B 后 A 的任何阶段均无效。
    func testStaleRequestCannotAffectNewOne() {
        var state = CopyFeedbackState()
        _ = state.handle(requestId: "a", phase: "begin", pinned: false, visible: true)
        _ = state.handle(requestId: "b", phase: "begin", pinned: false, visible: true)
        XCTAssertEqual(state.handle(requestId: "a", phase: "succeeded", pinned: false, visible: true), .none)
        XCTAssertEqual(state.handle(requestId: "a", phase: "failed", pinned: false, visible: true), .none)
        XCTAssertTrue(state.protecting)
        XCTAssertEqual(state.activeRequest, "b")
        // 新请求自身仍可正常结束。
        _ = state.handle(requestId: "b", phase: "failed", pinned: false, visible: true)
        XCTAssertFalse(state.protecting)
    }

    /// 慢 A → 关闭重开（失效）→ A 晚到 succeeded：不关闭新窗口、不恢复旧保护。
    func testInvalidateOnRevealKillsStaleSucceeded() {
        var state = CopyFeedbackState()
        _ = state.handle(requestId: "a", phase: "begin", pinned: false, visible: true)
        let generation = state.generation
        state.invalidate()
        XCTAssertEqual(state.handle(requestId: "a", phase: "succeeded", pinned: false, visible: true), .none)
        XCTAssertNil(state.activeRequest)
        // 旧代次的延迟关闭同样不匹配。
        XCTAssertFalse(state.delayedCloseMatches(requestId: "a", generation: generation, pinned: false))
    }

    /// 延迟关闭到期前重新核对固定状态：切换为固定则保留窗口。
    func testDelayedCloseRechecksPinned() {
        var state = CopyFeedbackState()
        _ = state.handle(requestId: "a", phase: "begin", pinned: false, visible: true)
        let generation = state.generation
        // 等待期间用户切换为固定。
        XCTAssertFalse(state.delayedCloseMatches(requestId: "a", generation: generation, pinned: true))
        XCTAssertNil(state.activeRequest)
        XCTAssertFalse(state.protecting)
    }

    /// 延迟关闭到期时请求已被新请求替换：不关闭。
    func testDelayedCloseRejectedAfterNewRequest() {
        var state = CopyFeedbackState()
        _ = state.handle(requestId: "a", phase: "begin", pinned: false, visible: true)
        let generation = state.generation
        _ = state.handle(requestId: "b", phase: "begin", pinned: false, visible: true)
        XCTAssertFalse(state.delayedCloseMatches(requestId: "a", generation: generation, pinned: false))
        XCTAssertEqual(state.activeRequest, "b")
    }

    /// failed 清理保护且不关闭窗口；cancelled 只清理匹配请求。
    func testFailedAndCancelled() {
        var state = CopyFeedbackState()
        _ = state.handle(requestId: "a", phase: "begin", pinned: false, visible: true)
        XCTAssertEqual(state.handle(requestId: "a", phase: "failed", pinned: false, visible: true), .none)
        XCTAssertFalse(state.protecting)
        XCTAssertNil(state.activeRequest)

        _ = state.handle(requestId: "b", phase: "begin", pinned: false, visible: true)
        _ = state.handle(requestId: "c", phase: "cancelled", pinned: false, visible: true)
        XCTAssertEqual(state.activeRequest, "b")
        _ = state.handle(requestId: "b", phase: "cancelled", pinned: false, visible: true)
        XCTAssertNil(state.activeRequest)
    }
}
