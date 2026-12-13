import Foundation
import Crypto
import SQLite3
import Darwin

/// 按窗口作用域维护搜索代次，确保同作用域的新查询或取消尽早中止旧扫描，且主副窗互不串扰。
public final class SearchCancellationTracker {
    private let lock = NSLock()
    private var generations: [String: UInt64] = [:]

    /// 创建空的跨线程作用域取消跟踪器。
    public init() {}

    /// 为作用域登记新一轮查询并返回单调递增代次。
    public func begin(scope: String) -> UInt64 {
        lock.lock()
        defer { lock.unlock() }
        let next = (generations[scope] ?? 0) &+ 1
        generations[scope] = next
        return next
    }

    /// 主动使指定作用域当前在途查询失效。
    public func cancel(scope: String) {
        _ = begin(scope: scope)
    }

    /// 检查指定作用域和代次的查询是否已被更新请求或取消替代。
    public func isCancelled(scope: String, token: UInt64) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return generations[scope] != token
    }
}

/// 单表分集合保存业务对象；所有值和内容索引都经过认证加密。
public final class EncryptedStore {
    private var database: OpaquePointer?
    private let key: SymmetricKey
    private static let collections: Set<String> = ["history", "tasks", "envelopes", "meta", "watermarks", "receipts"]
    private static let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

    /// 打开应用私有数据库；已有数据库缺少密钥时严格失败。
    public init(url: URL, crypto: CryptoService) throws {
        let existing = FileManager.default.fileExists(atPath: url.path)
        key = SymmetricKey(data: try crypto.material("local.database", create: !existing))
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(),
            withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        // 先以私有权限创建空库，使 SQLite 新建的 WAL 和共享内存也继承私有权限。
        if !existing {
            let fd = Darwin.open(url.path, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0o600)
            guard fd >= 0 else { throw NativeFailure.storage }
            Darwin.close(fd)
        }
        guard sqlite3_open_v2(url.path, &database,
            SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX | SQLITE_OPEN_NOFOLLOW, nil) == SQLITE_OK else {
            throw NativeFailure.storage
        }
        try execute("PRAGMA journal_mode=WAL")
        try execute("PRAGMA synchronous=FULL")
        try execute("PRAGMA secure_delete=ON")
        try execute("PRAGMA busy_timeout=3000")
        try execute("CREATE TABLE IF NOT EXISTS records (collection TEXT NOT NULL, id TEXT NOT NULL, created INTEGER NOT NULL, value BLOB NOT NULL, PRIMARY KEY(collection,id))")
        try execute("CREATE INDEX IF NOT EXISTS records_order ON records(collection,created DESC,id)")
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }

    /// 关闭数据库连接。
    deinit {
        sqlite3_close(database)
    }

    /// 读取完整对象并核对对象身份绑定。
    public func get(collection: String, id: String) throws -> [String: Any]? {
        try validate(collection, id)
        let statement = try prepare("SELECT value FROM records WHERE collection=? AND id=?")
        defer { sqlite3_finalize(statement) }
        try bind(collection, to: statement, at: 1)
        try bind(id, to: statement, at: 2)
        let status = sqlite3_step(statement)
        if status == SQLITE_DONE { return nil }
        guard status == SQLITE_ROW else { throw NativeFailure.storage }
        return try decrypt(value(statement, column: 0), collection: collection, id: id)
    }

    /// 校验分页游标参数必须成对出现且标识合法。
    public static func validateCursor(beforeCreated: Int64?, beforeId: String?) throws -> Bool {
        switch (beforeCreated, beforeId) {
        case (nil, nil):
            return false
        case (.some, .some(let id)) where !id.isEmpty && id.utf8.count <= 512:
            return true
        default:
            throw NativeFailure.invalid
        }
    }

    /// 读取记录的内容类型，兼容旧历史仅在加密 content 内保存 kind 的格式。
    public static func rowKind(_ row: [String: Any]) -> String? {
        if let kind = row["kind"] as? String, !kind.isEmpty { return kind }
        if let content = row["content"] as? [String: Any],
           let kind = content["kind"] as? String, !kind.isEmpty {
            return kind
        }
        return nil
    }

    /// 判断解密记录的标题、来源或正文是否包含目标关键字（不区分大小写）。
    public static func matchesQuery(_ row: [String: Any], query: String) -> Bool {
        if query.isEmpty { return true }
        let content = row["content"] as? [String: Any] ?? [:]
        let search = [row["title"], row["sourceName"], content["text"]]
            .compactMap { $0 as? String }.joined(separator: "\n")
        return search.localizedCaseInsensitiveContains(query)
    }

    /// 供真实 SQLite 游标与纯内存单元测试共用的有界扫描核心：支持类型与关键字组合、旧记录兼容及提前取消。
    public static func scanRows(
        collection: String,
        offset: Int,
        limit: Int,
        query: String,
        kind: String? = nil,
        sqlPaged: Bool = false,
        shouldCancel: () -> Bool = { false },
        nextRow: () throws -> (id: String, decode: () throws -> [String: Any])?
    ) throws -> [[String: Any]] {
        guard Self.collections.contains(collection),
              offset >= 0, limit > 0, limit <= Int32.max else {
            throw NativeFailure.invalid
        }
        let normalizedKind = kind?.isEmpty == false ? kind : nil
        if let normalizedKind, normalizedKind.utf8.count > 32 {
            throw NativeFailure.invalid
        }
        var result: [[String: Any]] = []
        result.reserveCapacity(min(limit, 256))
        let skip = sqlPaged ? 0 : offset
        var matched = 0
        while true {
            if shouldCancel() { return [] }
            guard let entry = try nextRow() else { break }
            var row: [String: Any]
            if collection == "envelopes" {
                row = ["id": entry.id]
            } else {
                row = try entry.decode()
            }
            let effectiveKind = Self.rowKind(row)
            if let normalizedKind, effectiveKind != normalizedKind { continue }
            if !query.isEmpty, !Self.matchesQuery(row, query: query) { continue }
            if matched < skip {
                matched += 1
                continue
            }
            if collection == "history" {
                if row["kind"] == nil, let effectiveKind {
                    row["kind"] = effectiveKind
                }
                row.removeValue(forKey: "content")
            }
            if row["id"] == nil { row["id"] = entry.id }
            result.append(row)
            if result.count == limit { break }
        }
        return result
    }

    /// 使用既有索引分页扫描；无类型与关键字过滤时将分页下推 SQL，支持游标续扫和提前取消。
    public func list(
        collection: String,
        offset: Int,
        limit: Int,
        query: String,
        kind: String? = nil,
        beforeCreated: Int64? = nil,
        beforeId: String? = nil,
        shouldCancel: () -> Bool = { false }
    ) throws -> [[String: Any]] {
        try validate(collection, "")
        guard offset >= 0, limit > 0, limit <= Int32.max else { throw NativeFailure.invalid }
        let normalizedKind = kind?.isEmpty == false ? kind : nil
        if let normalizedKind, normalizedKind.utf8.count > 32 {
            throw NativeFailure.invalid
        }
        let hasCursor = try Self.validateCursor(beforeCreated: beforeCreated, beforeId: beforeId)
        if shouldCancel() { return [] }
        let envelopes = collection == "envelopes"
        let sqlPaged = query.isEmpty && normalizedKind == nil
        let sql: String
        switch (envelopes, hasCursor, sqlPaged) {
        case (false, false, false):
            sql = "SELECT id,value FROM records WHERE collection=? ORDER BY created DESC,id"
        case (false, false, true):
            sql = "SELECT id,value FROM records WHERE collection=? ORDER BY created DESC,id LIMIT ? OFFSET ?"
        case (false, true, false):
            sql = "SELECT id,value FROM records WHERE collection=? AND created<=? AND (created<? OR id>?) ORDER BY created DESC,id"
        case (false, true, true):
            sql = "SELECT id,value FROM records WHERE collection=? AND created<=? AND (created<? OR id>?) ORDER BY created DESC,id LIMIT ? OFFSET ?"
        case (true, false, false):
            sql = "SELECT id FROM records WHERE collection=? ORDER BY created DESC,id"
        case (true, false, true):
            sql = "SELECT id FROM records WHERE collection=? ORDER BY created DESC,id LIMIT ? OFFSET ?"
        case (true, true, false):
            sql = "SELECT id FROM records WHERE collection=? AND created<=? AND (created<? OR id>?) ORDER BY created DESC,id"
        case (true, true, true):
            sql = "SELECT id FROM records WHERE collection=? AND created<=? AND (created<? OR id>?) ORDER BY created DESC,id LIMIT ? OFFSET ?"
        }
        let statement = try prepare(sql)
        defer { sqlite3_finalize(statement) }
        try bind(collection, to: statement, at: 1)
        var nextIndex: Int32 = 2
        if hasCursor, let beforeCreated, let beforeId {
            guard sqlite3_bind_int64(statement, nextIndex, beforeCreated) == SQLITE_OK,
                  sqlite3_bind_int64(statement, nextIndex + 1, beforeCreated) == SQLITE_OK else {
                throw NativeFailure.storage
            }
            try bind(beforeId, to: statement, at: nextIndex + 2)
            nextIndex += 3
        }
        if sqlPaged {
            guard sqlite3_bind_int64(statement, nextIndex, Int64(limit)) == SQLITE_OK,
                  sqlite3_bind_int64(statement, nextIndex + 1, Int64(offset)) == SQLITE_OK else {
                throw NativeFailure.storage
            }
        }
        return try Self.scanRows(
            collection: collection,
            offset: offset,
            limit: limit,
            query: query,
            kind: normalizedKind,
            sqlPaged: sqlPaged,
            shouldCancel: shouldCancel
        ) {
            let status = sqlite3_step(statement)
            if status == SQLITE_DONE { return nil }
            guard status == SQLITE_ROW, let raw = sqlite3_column_text(statement, 0) else {
                throw NativeFailure.storage
            }
            let id = String(cString: raw)
            return (id: id, decode: {
                try self.decrypt(self.value(statement, column: 1), collection: collection, id: id)
            })
        }
    }

    /// 事务前完成序列化与加密，事务中只执行短暂的参数化写入。
    public func commit(_ mutations: [[String: Any]]) throws {
        let prepared: [(String, String, Int64, Data?)] = try mutations.map { change in
            guard let collection = change["collection"] as? String, let id = change["id"] as? String else {
                throw NativeFailure.invalid
            }
            try validate(collection, id)
            guard let object = change["value"] as? [String: Any] else { return (collection, id, 0, nil) }
            let plain = try CryptoService.encode(object)
            let ciphertext = try ChaChaPoly.seal(plain, using: key, authenticating: context(collection, id)).combined
            let created = (object["created"] as? NSNumber)?.int64Value ?? 0
            return (collection, id, created, ciphertext)
        }
        try execute("BEGIN IMMEDIATE")
        do {
            let upsert = try prepare("INSERT INTO records(collection,id,created,value) VALUES(?,?,?,?) ON CONFLICT(collection,id) DO UPDATE SET created=excluded.created,value=excluded.value")
            defer { sqlite3_finalize(upsert) }
            let deletion = try prepare("DELETE FROM records WHERE collection=? AND id=?")
            defer { sqlite3_finalize(deletion) }
            for (collection, id, created, ciphertext) in prepared {
                let statement = ciphertext == nil ? deletion : upsert
                sqlite3_reset(statement)
                sqlite3_clear_bindings(statement)
                try bind(collection, to: statement, at: 1)
                try bind(id, to: statement, at: 2)
                if let ciphertext {
                    guard sqlite3_bind_int64(statement, 3, created) == SQLITE_OK else { throw NativeFailure.storage }
                    let status = ciphertext.withUnsafeBytes {
                        sqlite3_bind_blob(statement, 4, $0.baseAddress, Int32(ciphertext.count), Self.transient)
                    }
                    guard status == SQLITE_OK else { throw NativeFailure.storage }
                }
                guard sqlite3_step(statement) == SQLITE_DONE else { throw NativeFailure.storage }
            }
            try execute("COMMIT")
        } catch {
            try? execute("ROLLBACK")
            throw error
        }
    }

    /// 核对允许的业务集合，阻止任意 SQL 或文件访问。
    private func validate(_ collection: String, _ id: String) throws {
        guard Self.collections.contains(collection), id.utf8.count <= 512 else { throw NativeFailure.invalid }
    }

    /// 生成密文绑定的集合与记录身份。
    private func context(_ collection: String, _ id: String) -> Data {
        Data(("zclip.local.v1|" + collection + "|" + id).utf8)
    }

    /// 验证认证标签后恢复对象。
    private func decrypt(_ value: Data, collection: String, id: String) throws -> [String: Any] {
        let plain = try ChaChaPoly.open(.init(combined: value), using: key, authenticating: context(collection, id))
        return try CryptoService.object(plain)
    }

    /// 执行固定数据库语句，不暴露数据库内容或错误详情。
    private func execute(_ sql: String) throws {
        guard sqlite3_exec(database, sql, nil, nil, nil) == SQLITE_OK else { throw NativeFailure.storage }
    }

    /// 准备固定参数化语句。
    private func prepare(_ sql: String) throws -> OpaquePointer {
        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(database, sql, -1, &statement, nil) == SQLITE_OK, let statement else {
            throw NativeFailure.storage
        }
        return statement
    }

    /// 绑定字符串参数，不拼接用户数据。
    private func bind(_ value: String, to statement: OpaquePointer, at index: Int32) throws {
        guard sqlite3_bind_text(statement, index, value, -1, Self.transient) == SQLITE_OK else {
            throw NativeFailure.storage
        }
    }

    /// 复制密文字节，避免引用游标生命周期之外的内存。
    private func value(_ statement: OpaquePointer, column: Int32) -> Data {
        guard let bytes = sqlite3_column_blob(statement, column) else { return Data() }
        return Data(bytes: bytes, count: Int(sqlite3_column_bytes(statement, column)))
    }
}
