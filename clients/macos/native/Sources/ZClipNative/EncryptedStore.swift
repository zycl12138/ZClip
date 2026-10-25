import Foundation
import Crypto
import SQLite3
import Darwin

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

    /// 使用单一查询游标扫描，历史搜索在内存中逐条解密匹配。
    public func list(collection: String, offset: Int, limit: Int, query: String) throws -> [[String: Any]] {
        try validate(collection, "")
        guard offset >= 0, limit > 0, limit <= Int32.max else { throw NativeFailure.invalid }
        let statement = try prepare(collection == "envelopes"
            ? "SELECT id FROM records WHERE collection=? ORDER BY created DESC,id"
            : "SELECT id,value FROM records WHERE collection=? ORDER BY created DESC,id")
        defer { sqlite3_finalize(statement) }
        try bind(collection, to: statement, at: 1)
        var result: [[String: Any]] = []
        var matched = 0
        while true {
            let status = sqlite3_step(statement)
            if status == SQLITE_DONE { break }
            guard status == SQLITE_ROW, let raw = sqlite3_column_text(statement, 0) else {
                throw NativeFailure.storage
            }
            let id = String(cString: raw)
            var row = collection == "envelopes" ? ["id": id] as [String: Any]
                : try decrypt(value(statement, column: 1), collection: collection, id: id)
            if !query.isEmpty {
                let content = row["content"] as? [String: Any] ?? [:]
                let search = [row["title"], row["sourceName"], content["text"]]
                    .compactMap { $0 as? String }.joined(separator: "\n")
                if !search.localizedCaseInsensitiveContains(query) { continue }
            }
            matched += 1
            if matched <= offset { continue }
            if collection == "history" { row.removeValue(forKey: "content") }
            if row["id"] == nil { row["id"] = id }
            result.append(row)
            if result.count == limit { break }
        }
        return result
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
