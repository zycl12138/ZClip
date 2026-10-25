import Foundation
import XCTest
@testable import ZClipNative

/// 使用模拟显示器验证四边和工作区规则，不创建窗口。
final class FloatingTests: XCTestCase {
    /// 四边吸附边界为包含 24px，超过后不吸附。
    func testFourEdgesAndThreshold() {
        let work = CGRect(x: 0, y: 0, width: 1400, height: 900)
        for (frame, expected) in [
            (CGRect(x: 24, y: 200, width: 380, height: 510), "left"),
            (CGRect(x: 996, y: 200, width: 380, height: 510), "right"),
            (CGRect(x: 400, y: 366, width: 380, height: 510), "top"),
            (CGRect(x: 400, y: 24, width: 380, height: 510), "bottom"),
        ] {
            XCTAssertEqual(FloatingGeometry.nearestEdge(frame, in: work), expected)
        }
        XCTAssertNil(FloatingGeometry.nearestEdge(CGRect(x: 25, y: 200, width: 380, height: 510), in: work))
    }

    /// 断开显示器后原有不可见坐标会落回可用区域，尺寸受工作区约束。
    func testDisconnectedAndSmallDisplays() {
        let work = CGRect(x: -1200, y: 40, width: 1000, height: 700)
        let frame = FloatingGeometry.clamped(CGRect(x: 9000, y: -9000, width: 900, height: 900), to: work)
        XCTAssertTrue(work.contains(frame))
        XCTAssertEqual(frame.size, CGSize(width: 560, height: 700))
        let tiny = CGRect(x: 0, y: 0, width: 250, height: 200)
        XCTAssertEqual(FloatingGeometry.clamped(frame, to: tiny), tiny)
    }
}
