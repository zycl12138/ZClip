import XCTest
@testable import ZClipNative

/// 纯内存加密存储扫描、游标校验与作用域取消测试，不创建任何 SQLite 数据库。
final class EncryptedStoreSearchTests: XCTestCase {
    private struct SyntheticRow {
        let id: String
        let created: Int64
        let payload: [String: Any]
    }

    /// 模拟按 `(created DESC, id ASC)` 索引与游标筛选后的扫描计数。
    private func runInMemoryScan(
        rows: [SyntheticRow],
        offset: Int = 0,
        limit: Int = 100,
        query: String = "",
        kind: String? = nil,
        beforeCreated: Int64? = nil,
        beforeId: String? = nil,
        shouldCancel: () -> Bool = { false }
    ) throws -> (items: [[String: Any]], decryptCount: Int) {
        let hasCursor = try EncryptedStore.validateCursor(
            beforeCreated: beforeCreated,
            beforeId: beforeId
        )
        let ordered = rows.sorted { lhs, rhs in
            if lhs.created != rhs.created { return lhs.created > rhs.created }
            return lhs.id < rhs.id
        }.filter { row in
            guard hasCursor, let beforeCreated, let beforeId else { return true }
            return row.created < beforeCreated || (row.created == beforeCreated && row.id > beforeId)
        }
        let sqlPaged = query.isEmpty && (kind?.isEmpty ?? true)
        let slice: ArraySlice<SyntheticRow>
        if sqlPaged {
            let start = min(offset, ordered.count)
            let end = min(start + limit, ordered.count)
            slice = ordered[start..<end]
        } else {
            slice = ordered[...]
        }
        var index = slice.startIndex
        var decryptCount = 0
        let items = try EncryptedStore.scanRows(
            collection: "history",
            offset: offset,
            limit: limit,
            query: query,
            kind: kind,
            sqlPaged: sqlPaged,
            shouldCancel: shouldCancel
        ) {
            guard index < slice.endIndex else { return nil }
            let current = slice[index]
            index += 1
            return (id: current.id, decode: {
                decryptCount += 1
                return current.payload
            })
        }
        return (items, decryptCount)
    }

    /// 按类型和关键字组合分页，第二页携带游标不重复解密第一页，且兼容缺顶层 kind 的旧记录。
    func testKindQueryCursorPaginationAndLegacyRecordCompatibility() throws {
        let rows = [
            SyntheticRow(id: "r1", created: 10, payload: [
                "created": Int64(10),
                "title": "Alpha old",
                "content": ["kind": "link", "text": "https://old.example"],
            ]),
            SyntheticRow(id: "r2", created: 20, payload: [
                "created": Int64(20),
                "kind": "text",
                "title": "Alpha text",
                "content": ["kind": "text", "text": "alpha note"],
            ]),
            SyntheticRow(id: "r3", created: 20, payload: [
                "created": Int64(20),
                "kind": "link",
                "title": "Alpha b",
                "content": ["kind": "link", "text": "https://b.example"],
            ]),
            SyntheticRow(id: "r4", created: 20, payload: [
                "created": Int64(20),
                "kind": "link",
                "title": "Alpha a",
                "content": ["kind": "link", "text": "https://a.example"],
            ]),
            SyntheticRow(id: "r5", created: 30, payload: [
                "created": Int64(30),
                "kind": "link",
                "title": "Alpha top",
                "content": ["kind": "link", "text": "https://top.example"],
            ]),
        ]

        // 第一页取 2 条 link + alpha：命中 r5 后跳过 r2，命中 r3 立即停止，不解密 r4 与 r1。
        let first = try runInMemoryScan(rows: rows, limit: 2, query: "alpha", kind: "link")
        XCTAssertEqual(first.items.compactMap { $0["id"] as? String }, ["r5", "r3"])
        XCTAssertEqual(first.decryptCount, 3)
        XCTAssertTrue(first.items.allSatisfy { $0["content"] == nil })

        // 第二页按 r3 游标续扫：跳过前页全部记录，仅解密 r4 和旧记录 r1，并补齐摘要 kind。
        let second = try runInMemoryScan(
            rows: rows,
            limit: 2,
            query: "alpha",
            kind: "link",
            beforeCreated: 20,
            beforeId: "r3"
        )
        XCTAssertEqual(second.items.compactMap { $0["id"] as? String }, ["r4", "r1"])
        XCTAssertEqual(second.decryptCount, 2)
        XCTAssertEqual(second.items.last?["kind"] as? String, "link")
        XCTAssertNil(second.items.last?["content"])
    }

    /// 空查询下推分页时只解密当前页，不解密被跳过的记录。
    func testEmptyQueryOnlyDecryptsRequestedPage() throws {
        let rows = (1...20).map { i in
            SyntheticRow(id: String(format: "h%02d", i), created: Int64(i), payload: [
                "created": Int64(i),
                "kind": "text",
                "title": "条目 \(i)",
                "content": ["kind": "text", "text": "正文 \(i)"],
            ])
        }
        let page = try runInMemoryScan(rows: rows, offset: 5, limit: 3)
        XCTAssertEqual(page.items.compactMap { $0["id"] as? String }, ["h15", "h14", "h13"])
        XCTAssertEqual(page.decryptCount, 3)
    }

    /// 过期查询在扫描中途立即停止，主副窗作用域互不串扰。
    func testMidScanCancellationAndScopeIsolation() throws {
        let tracker = SearchCancellationTracker()
        let mainFirst = tracker.begin(scope: "main")
        let floatingFirst = tracker.begin(scope: "floating")
        XCTAssertFalse(tracker.isCancelled(scope: "main", token: mainFirst))
        XCTAssertFalse(tracker.isCancelled(scope: "floating", token: floatingFirst))

        let rows = (1...30).map { i in
            SyntheticRow(id: "r\(i)", created: Int64(i), payload: [
                "created": Int64(i),
                "kind": "text",
                "title": "不匹配 \(i)",
                "content": ["kind": "text", "text": "无关键字"],
            ])
        }
        var checks = 0
        let cancelled = try runInMemoryScan(
            rows: rows,
            limit: 10,
            query: "target",
            shouldCancel: {
                checks += 1
                if checks == 4 {
                    // 主窗发起新查询使 mainFirst 过期，但不影响 floatingFirst。
                    _ = tracker.begin(scope: "main")
                }
                return tracker.isCancelled(scope: "main", token: mainFirst)
            }
        )
        XCTAssertTrue(cancelled.items.isEmpty)
        XCTAssertEqual(cancelled.decryptCount, 3)
        XCTAssertFalse(tracker.isCancelled(scope: "floating", token: floatingFirst))

        // 仅取消 floating 作用域不会影响主窗最新代次。
        let mainLatest = tracker.begin(scope: "main")
        tracker.cancel(scope: "floating")
        XCTAssertTrue(tracker.isCancelled(scope: "floating", token: floatingFirst))
        XCTAssertFalse(tracker.isCancelled(scope: "main", token: mainLatest))
    }

    /// 校验不完整游标与非法分页参数抛出受控错误。
    func testRejectsInvalidCursorAndBounds() {
        XCTAssertThrowsError(try EncryptedStore.validateCursor(beforeCreated: 10, beforeId: nil))
        XCTAssertThrowsError(try EncryptedStore.validateCursor(beforeCreated: nil, beforeId: "id"))
        XCTAssertThrowsError(try EncryptedStore.validateCursor(beforeCreated: 10, beforeId: ""))
        XCTAssertThrowsError(try EncryptedStore.scanRows(
            collection: "history",
            offset: -1,
            limit: 10,
            query: "",
            nextRow: { nil }
        ))
        XCTAssertThrowsError(try EncryptedStore.scanRows(
            collection: "history",
            offset: 0,
            limit: 0,
            query: "",
            nextRow: { nil }
        ))
    }
}
