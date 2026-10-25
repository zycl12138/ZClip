import Foundation
import XCTest
@testable import ZClipNative

/// 在内存中验证分帧、粘包与资源上限。
final class FrameTests: XCTestCase {
    /// 任意分片和粘连的消息保持原始顺序。
    func testFragmentedAndJoinedFrames() throws {
        let first = Data("模拟消息一".utf8)
        let second = Data("模拟消息二".utf8)
        let encoded = try FrameDecoder.encode(first) + FrameDecoder.encode(second)
        var decoder = FrameDecoder()
        XCTAssertTrue(try decoder.append(encoded.prefix(3)).isEmpty)
        XCTAssertEqual(try decoder.append(encoded.dropFirst(3)), [first, second])
    }

    /// 非法长度在分配载荷前被拒绝。
    func testInvalidLengthsFailBeforeAllocation() throws {
        var empty = FrameDecoder()
        XCTAssertThrowsError(try empty.append(Data([0, 0, 0, 0])))
        var oversized = FrameDecoder()
        XCTAssertThrowsError(try oversized.append(Data([127, 255, 255, 255])))
        XCTAssertThrowsError(try FrameDecoder.encode(Data()))
    }
}
