#include "zclip/native/encrypted_store.h"

#include <windows.h>

#include <aclapi.h>
#include <gtest/gtest.h>
#include <sqlite3.h>

#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include "zclip/native/crypto_service.h"
#include "zclip/native/error.h"
#include "zclip/native/platform_util.h"
#include "zclip/native/secret_vault.h"

namespace zclip::native {
namespace {

/// 内存密钥文件替身；数据库密钥只存在于测试进程内存。
class MemoryFiles : public SecretFileAccess {
 public:
  /// 读取测试文件。
  std::optional<Bytes> Read(const std::string& name) override {
    const auto item = files.find(name);
    if (item == files.end()) return std::nullopt;
    return item->second;
  }

  /// 以不允许覆盖的语义创建文件。
  void Create(const std::string& name, const Bytes& data) override {
    if (files.count(name) > 0) {
      throw NativeError(ErrorCode::kSecurity, "测试文件已存在");
    }
    files.emplace(name, data);
  }

  /// 测试文件表。
  std::map<std::string, Bytes> files;
};

/// 直接打开测试数据库执行固定语句，仅用于构造篡改与故障场景。
void ExecuteRaw(const std::filesystem::path& path, const char* sql) {
  sqlite3* raw = nullptr;
  const std::string utf8 = Utf8FromWide(path.wstring());
  ASSERT_EQ(sqlite3_open_v2(utf8.c_str(), &raw, SQLITE_OPEN_READWRITE, nullptr),
            SQLITE_OK);
  sqlite3_busy_timeout(raw, 3000);
  const int status = sqlite3_exec(raw, sql, nullptr, nullptr, nullptr);
  sqlite3_close(raw);
  ASSERT_EQ(status, SQLITE_OK);
}

/// 构造一条历史记录变更。
Json HistoryChange(const std::string& id, std::int64_t created,
                   const std::string& title) {
  return Json{{"collection", "history"},
              {"id", id},
              {"value",
               {{"created", created},
                {"title", title},
                {"content", {{"kind", "text"}, {"text", "正文-" + id}}}}}};
}

/// 使用独立临时目录和内存密钥运行存储测试，结束时删除整个目录。
class EncryptedStoreTest : public testing::Test {
 protected:
  /// 创建唯一临时目录和内存密钥服务。
  void SetUp() override {
    directory_ = std::filesystem::temp_directory_path() /
                 ("zclip-store-test-" + RandomHex(8));
    path_ = directory_ / "records.db";
    vault_ = std::make_unique<SecretVault>(std::make_unique<MemoryFiles>());
    crypto_ = std::make_unique<CryptoService>(*vault_);
  }

  /// 先关闭数据库再删除临时目录，不残留任何文件。
  void TearDown() override {
    crypto_.reset();
    vault_.reset();
    std::error_code error;
    std::filesystem::remove_all(directory_, error);
  }

  /// 打开当前测试数据库。
  std::unique_ptr<EncryptedStore> Open() {
    return std::make_unique<EncryptedStore>(path_, *crypto_);
  }

  std::filesystem::path directory_;
  std::filesystem::path path_;
  std::unique_ptr<SecretVault> vault_;
  std::unique_ptr<CryptoService> crypto_;
};

/// 单表按集合隔离读写，删除后不可再读到。
TEST_F(EncryptedStoreTest, ReadsWritesAndDeletesByCollection) {
  auto store = Open();
  store->Commit(Json::array({
      Json{{"collection", "tasks"}, {"id", "t1"}, {"value", {{"step", 1}}}},
      Json{{"collection", "meta"}, {"id", "t1"}, {"value", {{"step", 2}}}},
  }));
  const auto task = store->Get("tasks", "t1");
  ASSERT_TRUE(task.has_value());
  EXPECT_EQ((*task)["step"], 1);
  EXPECT_EQ((*store->Get("meta", "t1"))["step"], 2);
  EXPECT_FALSE(store->Get("tasks", "missing").has_value());

  store->Commit(Json::array({Json{{"collection", "tasks"}, {"id", "t1"}}}));
  EXPECT_FALSE(store->Get("tasks", "t1").has_value());
  EXPECT_TRUE(store->Get("meta", "t1").has_value());
  EXPECT_THROW(store->Get("unknown", "t1"), NativeError);
}

/// 空查询按创建时间倒序分页，跳过的记录不解密，摘要不含正文。
TEST_F(EncryptedStoreTest, PushesEmptyQueryPaginationIntoSql) {
  auto store = Open();
  Json changes = Json::array();
  for (int index = 1; index <= 5; ++index) {
    changes.push_back(HistoryChange("h" + std::to_string(index), index,
                                    "标题" + std::to_string(index)));
  }
  store->Commit(changes);
  store.reset();
  // 篡改最新一条：若分页仍在内存中逐条解密跳过，读取第二页会因认证失败而抛错。
  ExecuteRaw(path_,
             "UPDATE records SET value=zeroblob(length(value)) "
             "WHERE collection='history' AND id='h5'");
  store = Open();
  const auto page = store->List("history", 1, 2, "");
  ASSERT_EQ(page.size(), 2u);
  EXPECT_EQ(page[0]["id"], "h4");
  EXPECT_EQ(page[1]["id"], "h3");
  EXPECT_FALSE(page[0].contains("content"));
  EXPECT_TRUE(store->List("history", 10, 2, "").empty());
  EXPECT_THROW(store->List("history", 0, 1, ""), NativeError);
  EXPECT_THROW(store->List("history", -1, 1, ""), NativeError);
  EXPECT_THROW(store->List("history", 0, 0, ""), NativeError);
}

/// 信封集合只返回标识，同样遵守排序与分页边界。
TEST_F(EncryptedStoreTest, PaginatesEnvelopeIdsWithSameOrdering) {
  auto store = Open();
  store->Commit(Json::array({
      Json{{"collection", "envelopes"}, {"id", "e1"}, {"value", {{"created", 1}}}},
      Json{{"collection", "envelopes"}, {"id", "e2"}, {"value", {{"created", 2}}}},
      Json{{"collection", "envelopes"}, {"id", "e3"}, {"value", {{"created", 3}}}},
  }));
  const auto page = store->List("envelopes", 1, 5, "");
  ASSERT_EQ(page.size(), 2u);
  EXPECT_EQ(page[0], Json({{"id", "e2"}}));
  EXPECT_EQ(page[1], Json({{"id", "e1"}}));
}

/// 关键字搜索大小写无关，命中标题或正文后再分页。
TEST_F(EncryptedStoreTest, SearchesDecryptedFieldsBeforePaging) {
  auto store = Open();
  store->Commit(Json::array({
      HistoryChange("a", 1, "Alpha note"),
      HistoryChange("b", 2, "beta NOTE"),
      HistoryChange("c", 3, "gamma"),
  }));
  const auto notes = store->List("history", 0, 10, "note");
  ASSERT_EQ(notes.size(), 2u);
  EXPECT_EQ(notes[0]["id"], "b");
  EXPECT_EQ(notes[1]["id"], "a");
  const auto second = store->List("history", 1, 10, "NOTE");
  ASSERT_EQ(second.size(), 1u);
  EXPECT_EQ(second[0]["id"], "a");
  const auto body = store->List("history", 0, 10, "正文-c");
  ASSERT_EQ(body.size(), 1u);
  EXPECT_EQ(body[0]["id"], "c");
  EXPECT_TRUE(store->List("history", 0, 10, "missing").empty());
}

/// 纯内存扫描回归：复用真实过滤、游标续扫、旧记录回退与提前取消逻辑，不操作任何数据库或文件。
TEST(EncryptedStoreScanTest, CombinesKindQueryCursorLegacyAndCancellation) {
  struct MemoryRecord {
    std::string id;
    std::int64_t created;
    Json payload;
    bool fail_decode = false;
  };
  // 按真实 records_order 索引顺序（created DESC, id ASC）构造纯内存测试数据。
  std::vector<MemoryRecord> records = {
      {"h4",
       30,
       Json{{"created", 30},
            {"kind", "link"},
            {"title", "alpha latest"},
            {"content", {{"kind", "link"}, {"text", "https://c.example"}}}},
       false},
      {"h2",
       20,
       Json{{"created", 20},
            {"kind", "text"},
            {"title", "alpha text"},
            {"content", {{"kind", "text"}, {"text", "alpha body"}}}},
       false},
      {"h3",
       20,
       Json{{"created", 20},
            {"kind", "link"},
            {"title", "alpha link"},
            {"content", {{"kind", "link"}, {"text", "https://b.example"}}}},
       false},
      // 模拟旧记录：顶层缺少 kind，仅加密 content 中存在 kind。
      {"h1",
       10,
       Json{{"created", 10},
            {"title", "alpha legacy"},
            {"content", {{"kind", "link"}, {"text", "https://a.example"}}}},
       false},
  };

  auto run_scan = [&](const ScanOptions& options,
                      const std::function<bool()>& should_cancel,
                      std::vector<std::string>& decoded_ids) {
    std::size_t index = 0;
    return EncryptedStore::ScanRows(
        "history", options, should_cancel,
        [&]() -> std::optional<ScannedRow> {
          if (index >= records.size()) return std::nullopt;
          const auto& item = records[index++];
          ScannedRow row;
          row.id = item.id;
          row.created = item.created;
          row.decode = [&item, &decoded_ids]() {
            decoded_ids.push_back(item.id);
            if (item.fail_decode) {
              throw NativeError(ErrorCode::kSecurity, "模拟密文已损坏");
            }
            return item.payload;
          };
          return row;
        });
  };

  // 第一页命中 limit=1 后立即停止，不再解码后续记录。
  ScanOptions first_options;
  first_options.limit = 1;
  first_options.query = "ALPHA";
  first_options.kind = "link";
  std::vector<std::string> first_decoded;
  const auto first = run_scan(first_options, {}, first_decoded);
  ASSERT_EQ(first.size(), 1u);
  EXPECT_EQ(first[0]["id"], "h4");
  EXPECT_FALSE(first[0].contains("content"));
  EXPECT_EQ(first_decoded, std::vector<std::string>({"h4"}));

  // 标记第一页末项解码会抛错：第二页按游标续扫不得再次解码 h4，并兼容旧记录 kind 回退。
  records[0].fail_decode = true;
  ScanOptions second_options;
  second_options.limit = 2;
  second_options.query = "alpha";
  second_options.kind = "link";
  second_options.before_created = 30;
  second_options.before_id = "h4";
  std::vector<std::string> second_decoded;
  const auto second = run_scan(second_options, {}, second_decoded);
  ASSERT_EQ(second.size(), 2u);
  EXPECT_EQ(second[0]["id"], "h3");
  EXPECT_EQ(second[1]["id"], "h1");
  EXPECT_EQ(second[1]["kind"], "link");
  EXPECT_FALSE(second[1].contains("content"));
  EXPECT_EQ(second_decoded, std::vector<std::string>({"h2", "h3", "h1"}));

  // 同时间戳游标按 id ASC 严格推进，不重复返回 h2。
  EXPECT_TRUE(EncryptedStore::AfterCursor(20, "h3", 20, "h2"));
  EXPECT_FALSE(EncryptedStore::AfterCursor(20, "h2", 20, "h2"));
  EXPECT_FALSE(EncryptedStore::AfterCursor(30, "h4", 20, "h2"));
  EXPECT_EQ(EncryptedStore::RowKind(records[3].payload), "link");
  EXPECT_TRUE(EncryptedStore::MatchesSearch(records[3].payload, "LEGACY"));

  // 扫描中途取消应立即返回空列表，不继续解码剩余记录。
  records[0].fail_decode = false;
  ScanOptions cancel_options;
  cancel_options.limit = 10;
  cancel_options.query = "alpha";
  std::vector<std::string> cancel_decoded;
  const auto cancelled = run_scan(
      cancel_options, [&]() { return !cancel_decoded.empty(); },
      cancel_decoded);
  EXPECT_TRUE(cancelled.empty());
  EXPECT_EQ(cancel_decoded, std::vector<std::string>({"h4"}));

  // 不完整游标与非法分页边界返回受控错误。
  ScanOptions bad_cursor;
  bad_cursor.limit = 10;
  bad_cursor.before_created = 30;
  std::vector<std::string> unused_decoded;
  EXPECT_THROW(run_scan(bad_cursor, {}, unused_decoded), NativeError);
  EXPECT_THROW(
      EncryptedStore::ValidateCursor(std::nullopt, std::string("h4")),
      NativeError);
  EXPECT_THROW(EncryptedStore::ValidateCursor(30, std::string()), NativeError);

  ScanOptions bad_limit;
  bad_limit.limit = 0;
  EXPECT_THROW(run_scan(bad_limit, {}, unused_decoded), NativeError);
}

/// 事务中任一写入失败时整体回滚，之前的写入不会残留。
TEST_F(EncryptedStoreTest, RollsBackWholeCommitOnFailure) {
  Open().reset();
  ExecuteRaw(path_,
             "CREATE TRIGGER reject_bad BEFORE INSERT ON records "
             "WHEN NEW.id='bad' BEGIN SELECT RAISE(ABORT,'rejected'); END");
  auto store = Open();
  EXPECT_THROW(store->Commit(Json::array({
                   Json{{"collection", "tasks"}, {"id", "good"}, {"value", {{"v", 1}}}},
                   Json{{"collection", "tasks"}, {"id", "bad"}, {"value", {{"v", 2}}}},
               })),
               NativeError);
  EXPECT_FALSE(store->Get("tasks", "good").has_value());
  // 回滚后连接可继续正常提交，证明事务没有悬挂。
  store->Commit(Json::array(
      {Json{{"collection", "tasks"}, {"id", "good"}, {"value", {{"v", 3}}}}}));
  EXPECT_EQ((*store->Get("tasks", "good"))["v"], 3);
}

/// 密文被篡改或挪到其他记录时认证失败，拒绝返回内容。
TEST_F(EncryptedStoreTest, RejectsTamperedOrMovedCiphertext) {
  auto store = Open();
  store->Commit(Json::array({
      Json{{"collection", "tasks"}, {"id", "x"}, {"value", {{"v", 1}}}},
      Json{{"collection", "tasks"}, {"id", "y"}, {"value", {{"v", 2}}}},
  }));
  store.reset();
  ExecuteRaw(path_,
             "UPDATE records SET value=(SELECT value FROM records "
             "WHERE collection='tasks' AND id='x') "
             "WHERE collection='tasks' AND id='y'");
  // 整段清零必然破坏认证标签，避免随机字节恰好不变导致测试偶发通过。
  ExecuteRaw(path_,
             "UPDATE records SET value=zeroblob(length(value)) "
             "WHERE collection='tasks' AND id='x'");
  store = Open();
  EXPECT_THROW(store->Get("tasks", "x"), NativeError);
  EXPECT_THROW(store->Get("tasks", "y"), NativeError);
  EXPECT_THROW(store->List("tasks", 0, 10, ""), NativeError);
}

/// 伴随 WAL 文件是硬链接时打开失败，且不会修改链接目标的访问控制。
TEST_F(EncryptedStoreTest, RejectsHardLinkedWalWithoutTouchingTargetAcl) {
  Open().reset();
  const std::filesystem::path decoy = directory_ / "decoy.bin";
  {
    std::ofstream file(decoy, std::ios::binary);
    file << "decoy";
  }
  std::filesystem::path wal = path_;
  wal += L"-wal";
  std::error_code error;
  std::filesystem::remove(wal, error);
  ASSERT_TRUE(CreateHardLinkW(wal.c_str(), decoy.c_str(), nullptr) != 0);
  EXPECT_THROW(Open(), NativeError);

  // 新建文件继承目录权限，未被改成受保护 DACL 即说明校验先于修改权限。
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  ASSERT_EQ(GetNamedSecurityInfoW(const_cast<LPWSTR>(decoy.c_str()), SE_FILE_OBJECT,
                                  DACL_SECURITY_INFORMATION, nullptr, nullptr,
                                  nullptr, nullptr, &descriptor),
            static_cast<DWORD>(ERROR_SUCCESS));
  SECURITY_DESCRIPTOR_CONTROL control = 0;
  DWORD revision = 0;
  const bool read = GetSecurityDescriptorControl(descriptor, &control, &revision) != 0;
  LocalFree(descriptor);
  ASSERT_TRUE(read);
  EXPECT_EQ(control & SE_DACL_PROTECTED, 0);
  std::filesystem::remove(wal, error);
}

}  // namespace
}  // namespace zclip::native
