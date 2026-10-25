import Foundation
import XCTest
@testable import ZClipNative

/// 使用内存图片验证真实标准化，不读取系统剪贴板或文件。
final class ClipboardTests: XCTestCase {
    /// 有效图片经过 ImageIO 转换后仍是 PNG。
    func testNormalizesSmallPNGInMemory() throws {
        let source = Data(base64Encoded:
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGP4z8AAAAMBAQDJ/pLvAAAAAElFTkSuQmCC")!
        let normalized = try ClipboardService.png(source, limit: 1024 * 1024)
        XCTAssertEqual(normalized.prefix(8), Data([137, 80, 78, 71, 13, 10, 26, 10]))
        XCTAssertGreaterThan(normalized.count, 8)
    }

    /// 格式错误和转换后超限不能被当作成功图片接纳。
    func testRejectsInvalidOrOversizedImage() throws {
        XCTAssertThrowsError(try ClipboardService.png(Data("模拟非图片".utf8), limit: 1024))
        let source = Data(base64Encoded:
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGP4z8AAAAMBAQDJ/pLvAAAAAElFTkSuQmCC")!
        XCTAssertThrowsError(try ClipboardService.png(source, limit: 8))
    }
}
