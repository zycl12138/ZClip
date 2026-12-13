#include "zclip/native/encrypted_store.h"

#include <windows.h>

#include <winnls.h>

#include <sqlite3.h>

#include <algorithm>
#include <cstdint>
#include <limits>
#include <memory>
#include <utility>

#include "zclip/native/error.h"
#include "zclip/native/platform_util.h"

namespace zclip::native {
namespace {

/// 管理 SQLite 语句生命周期。
struct StatementDeleter {
  void operator()(sqlite3_stmt* statement) const {
    if (statement != nullptr) sqlite3_finalize(statement);
  }
};
using StatementPtr = std::unique_ptr<sqlite3_stmt, StatementDeleter>;

/// 管理 SQLite 连接生命周期。
struct DatabaseDeleter {
  void operator()(sqlite3* database) const {
    if (database != nullptr) sqlite3_close(database);
  }
};
using DatabasePtr = std::unique_ptr<sqlite3, DatabaseDeleter>;

/// 校验业务集合名称，阻止任意表访问。
bool AllowedCollection(const std::string& collection) {
  return collection == "history" || collection == "tasks" ||
         collection == "envelopes" || collection == "meta" ||
         collection == "watermarks" || collection == "receipts";
}

/// 准备固定参数化语句。
StatementPtr Prepare(sqlite3* database, const char* sql) {
  sqlite3_stmt* raw = nullptr;
  if (sqlite3_prepare_v2(database, sql, -1, &raw, nullptr) != SQLITE_OK ||
      raw == nullptr) {
    Fail(ErrorCode::kStorage, "无法准备本机存储语句");
  }
  return StatementPtr(raw);
}

/// 绑定文本参数，生命周期由 SQLite 复制。
void BindText(sqlite3_stmt* statement, int index, const std::string& value) {
  if (sqlite3_bind_text(statement, index, value.c_str(), -1, SQLITE_TRANSIENT) !=
      SQLITE_OK) {
    Fail(ErrorCode::kStorage, "无法绑定本机存储参数");
  }
}

/// 读取文本列。
std::string ColumnText(sqlite3_stmt* statement, int column) {
  const auto* text = sqlite3_column_text(statement, column);
  return text == nullptr ? std::string()
                         : std::string(reinterpret_cast<const char*>(text));
}

/// 读取二进制列并复制到独立内存。
Bytes ColumnBlob(sqlite3_stmt* statement, int column) {
  const void* data = sqlite3_column_blob(statement, column);
  const int size = sqlite3_column_bytes(statement, column);
  if (data == nullptr || size <= 0) return {};
  const auto* bytes = static_cast<const std::uint8_t*>(data);
  return Bytes(bytes, bytes + size);
}

/// 使用系统序数比较做不区分大小写的子串匹配。
bool ContainsIgnoreCase(const std::string& source, const std::string& query) {
  if (query.empty()) return true;
  if (source.empty()) return false;
  try {
    const std::wstring wide_source = WideFromUtf8(source);
    const std::wstring wide_query = WideFromUtf8(query);
    return FindStringOrdinal(FIND_FROMSTART, wide_source.c_str(),
                             static_cast<int>(wide_source.size()),
                             wide_query.c_str(),
                             static_cast<int>(wide_query.size()), TRUE) >= 0;
  } catch (const NativeError&) {
    return false;
  }
}

/// 创建不覆盖的数据库文件，随后设置私有 ACL。
void CreateDatabaseFile(const std::filesystem::path& path) {
  HANDLE handle =
      CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                  FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
  if (handle == INVALID_HANDLE_VALUE) {
    Fail(ErrorCode::kStorage, "无法创建本机数据库文件");
  }
  CloseHandle(handle);
  SecurePrivateFile(path);
}

/// 校验并加固 SQLite 的 -wal/-shm 伴随文件；不存在时跳过。
/// 伴随文件同样承载记录页，必须与主库一样拒绝链接、硬链接和其他所有者。
void SecureSidecarFiles(const std::filesystem::path& path) {
  for (const wchar_t* suffix : {L"-wal", L"-shm"}) {
    std::filesystem::path sidecar = path;
    sidecar += suffix;
    // 重解析点按“存在”处理，交给 SecurePrivateFile 失败关闭。
    std::error_code error;
    const auto status = std::filesystem::symlink_status(sidecar, error);
    if (error || !std::filesystem::exists(status)) continue;
    SecurePrivateFile(sidecar);
  }
}

}  // namespace

EncryptedStore::EncryptedStore(std::filesystem::path path, CryptoService& crypto) {
  try {
    EnsurePrivateDirectory(path.parent_path());
    const bool existing = std::filesystem::exists(path);
    if (existing) {
      SecurePrivateFile(path);
      SecureSidecarFiles(path);
    }
    key_ = crypto.Material("local.database", !existing);
    if (!existing) CreateDatabaseFile(path);

    sqlite3* raw = nullptr;
    const std::string database_path = Utf8FromWide(path.wstring());
    if (sqlite3_open_v2(
            database_path.c_str(), &raw,
            SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX |
                SQLITE_OPEN_NOFOLLOW,
            nullptr) != SQLITE_OK ||
        raw == nullptr) {
      if (raw != nullptr) sqlite3_close(raw);
      Fail(ErrorCode::kStorage, "无法打开本机加密数据库");
    }
    DatabasePtr database(raw);
    sqlite3* db = database.get();
    const auto execute = [db](const char* sql) {
      if (sqlite3_exec(db, sql, nullptr, nullptr, nullptr) != SQLITE_OK) {
        Fail(ErrorCode::kStorage, "本机存储语句执行失败");
      }
    };
    sqlite3_busy_timeout(db, 3000);
    execute("PRAGMA journal_mode=WAL");
    execute("PRAGMA synchronous=FULL");
    execute("PRAGMA secure_delete=ON");
    execute("PRAGMA temp_store=MEMORY");
    execute(
        "CREATE TABLE IF NOT EXISTS records ("
        "collection TEXT NOT NULL,"
        "id TEXT NOT NULL,"
        "created INTEGER NOT NULL,"
        "value BLOB NOT NULL,"
        "PRIMARY KEY(collection,id))");
    execute(
        "CREATE INDEX IF NOT EXISTS records_order "
        "ON records(collection,created DESC,id)");
    database_ = database.release();
    SecurePrivateFile(path);
    SecureSidecarFiles(path);
  } catch (...) {
    if (database_ != nullptr) {
      sqlite3_close(database_);
      database_ = nullptr;
    }
    WipeBytes(key_);
    throw;
  }
}

EncryptedStore::~EncryptedStore() {
  if (database_ != nullptr) sqlite3_close(database_);
  WipeBytes(key_);
}

void EncryptedStore::Validate(const std::string& collection, const std::string& id,
                              bool allow_empty_id) {
  if (!AllowedCollection(collection) || id.size() > 512 ||
      (!allow_empty_id && id.empty())) {
    Fail(ErrorCode::kInvalid, "本机存储集合或标识无效");
  }
}

Bytes EncryptedStore::Context(const std::string& collection, const std::string& id) {
  return StringBytes("zclip.local.v1|" + collection + "|" + id);
}

Json EncryptedStore::Decrypt(const Bytes& ciphertext, const std::string& collection,
                             const std::string& id) {
  if (ciphertext.empty()) Fail(ErrorCode::kStorage, "本机记录密文缺失");
  const Bytes plaintext =
      CryptoService::Decrypt(key_, ciphertext, Context(collection, id));
  return ParseJsonObject(BytesString(plaintext));
}

std::optional<Json> EncryptedStore::Get(const std::string& collection,
                                        const std::string& id) {
  Validate(collection, id, false);
  StatementPtr statement =
      Prepare(database_, "SELECT value FROM records WHERE collection=? AND id=?");
  BindText(statement.get(), 1, collection);
  BindText(statement.get(), 2, id);
  const int status = sqlite3_step(statement.get());
  if (status == SQLITE_DONE) return std::nullopt;
  if (status != SQLITE_ROW) Fail(ErrorCode::kStorage, "读取本机记录失败");
  const Bytes ciphertext = ColumnBlob(statement.get(), 0);
  return Decrypt(ciphertext, collection, id);
}

bool EncryptedStore::ValidateCursor(
    std::optional<std::int64_t> before_created,
    const std::optional<std::string>& before_id) {
  const bool has_cursor = before_created.has_value() || before_id.has_value();
  if (has_cursor &&
      (!before_created.has_value() || !before_id.has_value() ||
       before_id->empty() || before_id->size() > 512)) {
    Fail(ErrorCode::kInvalid, "分页游标参数无效");
  }
  return has_cursor;
}

bool EncryptedStore::AfterCursor(std::int64_t created, const std::string& id,
                                 std::int64_t before_created,
                                 const std::string& before_id) {
  return created < before_created ||
         (created == before_created && id > before_id);
}

std::string EncryptedStore::RowKind(const Json& row) {
  const auto top = row.find("kind");
  if (top != row.end() && top->is_string()) {
    const std::string value = top->get<std::string>();
    if (!value.empty()) return value;
  }
  const auto content = row.find("content");
  if (content != row.end() && content->is_object()) {
    const auto nested = content->find("kind");
    if (nested != content->end() && nested->is_string()) {
      const std::string value = nested->get<std::string>();
      if (!value.empty()) return value;
    }
  }
  return {};
}

bool EncryptedStore::MatchesSearch(const Json& row, const std::string& query) {
  if (query.empty()) return true;
  std::string text;
  if (row.contains("title") && row["title"].is_string()) {
    text += row["title"].get<std::string>();
  }
  if (row.contains("sourceName") && row["sourceName"].is_string()) {
    text += "\n" + row["sourceName"].get<std::string>();
  }
  if (row.contains("content") && row["content"].is_object()) {
    const auto& content = row["content"];
    if (content.contains("text") && content["text"].is_string()) {
      text += "\n" + content["text"].get<std::string>();
    }
  }
  return ContainsIgnoreCase(text, query);
}

std::vector<Json> EncryptedStore::ScanRows(
    const std::string& collection, const ScanOptions& options,
    const std::function<bool()>& should_cancel,
    const std::function<std::optional<ScannedRow>()>& next_row) {
  Validate(collection, "", true);
  if (options.offset < 0 || options.limit <= 0 ||
      options.limit > std::numeric_limits<std::int32_t>::max()) {
    Fail(ErrorCode::kInvalid, "分页参数无效");
  }
  if (options.kind.size() > 32) {
    Fail(ErrorCode::kInvalid, "内容类型参数无效");
  }
  const bool has_cursor =
      ValidateCursor(options.before_created, options.before_id);
  if (should_cancel && should_cancel()) return {};
  const bool envelopes = collection == "envelopes";
  // SQL 已经跳过 offset 时不再在内存中重复跳过。
  const int skip = options.sql_paged ? 0 : options.offset;
  std::vector<Json> result;
  result.reserve(static_cast<std::size_t>(std::min(options.limit, 256)));
  int matched = 0;
  while (true) {
    if (should_cancel && should_cancel()) return {};
    std::optional<ScannedRow> entry = next_row();
    if (!entry.has_value()) break;
    if (entry->id.empty()) Fail(ErrorCode::kStorage, "本机记录标识损坏");
    if (has_cursor && !options.sql_cursor &&
        !AfterCursor(entry->created, entry->id, *options.before_created,
                     *options.before_id)) {
      continue;
    }
    if (!envelopes && !entry->decode) {
      Fail(ErrorCode::kStorage, "本机记录解码回调缺失");
    }
    Json row = envelopes ? Json{{"id", entry->id}} : entry->decode();
    const std::string effective_kind = RowKind(row);
    if (!options.kind.empty() && effective_kind != options.kind) continue;
    if (!MatchesSearch(row, options.query)) continue;
    if (matched < skip) {
      ++matched;
      continue;
    }
    if (collection == "history") {
      if (!row.contains("kind") && !effective_kind.empty()) {
        row["kind"] = effective_kind;
      }
      row.erase("content");
    }
    if (!row.contains("id")) row["id"] = entry->id;
    result.push_back(std::move(row));
    if (static_cast<int>(result.size()) == options.limit) break;
  }
  return result;
}

std::vector<Json> EncryptedStore::List(
    const std::string& collection, int offset, int limit,
    const std::string& query, const std::string& kind,
    std::optional<std::int64_t> before_created,
    std::optional<std::string> before_id,
    const std::function<bool()>& should_cancel) {
  Validate(collection, "", true);
  if (offset < 0 || limit <= 0 ||
      limit > std::numeric_limits<std::int32_t>::max()) {
    Fail(ErrorCode::kInvalid, "分页参数无效");
  }
  if (kind.size() > 32) {
    Fail(ErrorCode::kInvalid, "内容类型参数无效");
  }
  const bool has_cursor = ValidateCursor(before_created, before_id);
  if (should_cancel && should_cancel()) return {};
  const bool envelopes = collection == "envelopes";
  // 无搜索词且无类型过滤时由 SQLite 直接按既有索引跳过 offset，避免无谓解密。
  const bool paged = query.empty() && kind.empty();
  static constexpr const char* kSql[2][2][2] = {
      {
          {"SELECT id,value FROM records WHERE collection=? "
           "ORDER BY created DESC,id",
           "SELECT id,value FROM records WHERE collection=? "
           "ORDER BY created DESC,id LIMIT ? OFFSET ?"},
          {"SELECT id,value FROM records WHERE collection=? "
           "AND created<=? AND (created<? OR id>?) "
           "ORDER BY created DESC,id",
           "SELECT id,value FROM records WHERE collection=? "
           "AND created<=? AND (created<? OR id>?) "
           "ORDER BY created DESC,id LIMIT ? OFFSET ?"},
      },
      {
          {"SELECT id FROM records WHERE collection=? ORDER BY created DESC,id",
           "SELECT id FROM records WHERE collection=? ORDER BY created DESC,id "
           "LIMIT ? OFFSET ?"},
          {"SELECT id FROM records WHERE collection=? "
           "AND created<=? AND (created<? OR id>?) "
           "ORDER BY created DESC,id",
           "SELECT id FROM records WHERE collection=? "
           "AND created<=? AND (created<? OR id>?) "
           "ORDER BY created DESC,id LIMIT ? OFFSET ?"},
      },
  };
  StatementPtr statement = Prepare(
      database_, kSql[envelopes ? 1 : 0][has_cursor ? 1 : 0][paged ? 1 : 0]);
  BindText(statement.get(), 1, collection);
  int next_index = 2;
  if (has_cursor) {
    if (sqlite3_bind_int64(statement.get(), next_index, *before_created) !=
            SQLITE_OK ||
        sqlite3_bind_int64(statement.get(), next_index + 1, *before_created) !=
            SQLITE_OK) {
      Fail(ErrorCode::kStorage, "无法绑定分页游标参数");
    }
    BindText(statement.get(), next_index + 2, *before_id);
    next_index += 3;
  }
  if (paged &&
      (sqlite3_bind_int64(statement.get(), next_index, limit) != SQLITE_OK ||
       sqlite3_bind_int64(statement.get(), next_index + 1, offset) !=
           SQLITE_OK)) {
    Fail(ErrorCode::kStorage, "无法绑定分页参数");
  }
  ScanOptions options;
  options.offset = offset;
  options.limit = limit;
  options.query = query;
  options.kind = kind;
  options.before_created = before_created;
  options.before_id = before_id;
  options.sql_paged = paged;
  options.sql_cursor = has_cursor;
  return ScanRows(collection, options, should_cancel,
                  [&]() -> std::optional<ScannedRow> {
                    const int status = sqlite3_step(statement.get());
                    if (status == SQLITE_DONE) return std::nullopt;
                    if (status != SQLITE_ROW) {
                      Fail(ErrorCode::kStorage, "扫描本机记录失败");
                    }
                    std::string id = ColumnText(statement.get(), 0);
                    if (id.empty()) Fail(ErrorCode::kStorage, "本机记录标识损坏");
                    ScannedRow row;
                    row.id = id;
                    if (!envelopes) {
                      row.decode = [this, raw = statement.get(), &collection,
                                    id = std::move(id)]() {
                        return Decrypt(ColumnBlob(raw, 1), collection, id);
                      };
                    }
                    return row;
                  });
}

void EncryptedStore::Commit(const Json& mutations) {
  if (!mutations.is_array()) Fail(ErrorCode::kInvalid, "存储变更必须是数组");
  struct PreparedMutation {
    std::string collection;
    std::string id;
    std::int64_t created = 0;
    std::optional<Bytes> ciphertext;
  };
  std::vector<PreparedMutation> prepared;
  prepared.reserve(mutations.size());
  for (const auto& change : mutations) {
    if (!change.is_object()) Fail(ErrorCode::kInvalid, "存储变更格式无效");
    const std::string collection = RequiredString(change, "collection");
    const std::string id = RequiredString(change, "id");
    Validate(collection, id, false);
    const auto value = change.find("value");
    if (value == change.end() || value->is_null()) {
      prepared.push_back({collection, id, 0, std::nullopt});
      continue;
    }
    if (!value->is_object()) Fail(ErrorCode::kInvalid, "存储值必须是对象");
    const Bytes plaintext = CanonicalBytes(*value);
    std::int64_t created = 0;
    const auto created_value = value->find("created");
    if (created_value != value->end() && created_value->is_number_integer() &&
        !created_value->is_number_float()) {
      created = created_value->get<std::int64_t>();
    }
    prepared.push_back({collection, id, created,
                        CryptoService::Encrypt(key_, plaintext,
                                               Context(collection, id))});
  }
  if (prepared.empty()) return;

  Execute("BEGIN IMMEDIATE");
  try {
    {
      StatementPtr upsert = Prepare(
          database_,
          "INSERT INTO records(collection,id,created,value) VALUES(?,?,?,?) "
          "ON CONFLICT(collection,id) DO UPDATE SET "
          "created=excluded.created,value=excluded.value");
      StatementPtr deletion =
          Prepare(database_, "DELETE FROM records WHERE collection=? AND id=?");
      for (const auto& mutation : prepared) {
        sqlite3_stmt* statement =
            mutation.ciphertext.has_value() ? upsert.get() : deletion.get();
        sqlite3_reset(statement);
        sqlite3_clear_bindings(statement);
        BindText(statement, 1, mutation.collection);
        BindText(statement, 2, mutation.id);
        if (mutation.ciphertext.has_value()) {
          if (sqlite3_bind_int64(statement, 3, mutation.created) != SQLITE_OK) {
            Fail(ErrorCode::kStorage, "无法绑定记录时间");
          }
          const Bytes& ciphertext = *mutation.ciphertext;
          if (sqlite3_bind_blob(statement, 4, ciphertext.data(),
                                static_cast<int>(ciphertext.size()),
                                SQLITE_TRANSIENT) != SQLITE_OK) {
            Fail(ErrorCode::kStorage, "无法绑定记录密文");
          }
        }
        if (sqlite3_step(statement) != SQLITE_DONE) {
          Fail(ErrorCode::kStorage, "写入本机记录失败");
        }
      }
    }
    Execute("COMMIT");
  } catch (...) {
    sqlite3_exec(database_, "ROLLBACK", nullptr, nullptr, nullptr);
    throw;
  }
}

void EncryptedStore::Execute(const char* sql) {
  if (sqlite3_exec(database_, sql, nullptr, nullptr, nullptr) != SQLITE_OK) {
    Fail(ErrorCode::kStorage, "本机存储语句执行失败");
  }
}

}  // namespace zclip::native
