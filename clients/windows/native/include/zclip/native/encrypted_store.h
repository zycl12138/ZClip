#ifndef ZCLIP_NATIVE_ENCRYPTED_STORE_H_
#define ZCLIP_NATIVE_ENCRYPTED_STORE_H_

#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "zclip/native/crypto_service.h"
#include "zclip/native/json_util.h"

struct sqlite3;

namespace zclip::native {

/// 待扫描的单条存储行句柄；解密延迟到通过游标过滤且未取消后执行。
struct ScannedRow {
  /// 记录标识。
  std::string id;
  /// 记录创建时间，用于纯内存游标续扫顺序校验。
  std::int64_t created = 0;
  /// 延迟解码回调；信封集合或游标之前的记录不会触发解码。
  std::function<Json()> decode;
};

/// 分页扫描参数，供 SQLite 查询与纯内存单元测试复用同一过滤和取消实现。
struct ScanOptions {
  /// 跳过的匹配条数。
  int offset = 0;
  /// 最多返回的匹配条数。
  int limit = 10000;
  /// 关键字过滤串，空字符串表示不按文本筛选。
  std::string query;
  /// 内容类型过滤串，空字符串表示不按类型筛选。
  std::string kind;
  /// 游标上一页末项创建时间。
  std::optional<std::int64_t> before_created;
  /// 游标上一页末项记录标识。
  std::optional<std::string> before_id;
  /// 是否已由 SQL 层完成 LIMIT/OFFSET 分页。
  bool sql_paged = false;
  /// 是否已由 SQL 层完成游标区间过滤。
  bool sql_cursor = false;
};

/// 单表分集合保存业务对象；所有值经过认证加密。
class EncryptedStore {
 public:
  /// 打开应用私有数据库；已有数据库缺少密钥时失败关闭。
  EncryptedStore(std::filesystem::path path, CryptoService& crypto);

  /// 关闭数据库并覆盖保护密钥。
  ~EncryptedStore();

  EncryptedStore(const EncryptedStore&) = delete;
  EncryptedStore& operator=(const EncryptedStore&) = delete;

  /// 校验分页游标必须成对出现且标识合法；返回是否启用游标。
  static bool ValidateCursor(std::optional<std::int64_t> before_created,
                             const std::optional<std::string>& before_id);

  /// 判断记录是否严格位于游标之后（与 created DESC, id ASC 一致）。
  static bool AfterCursor(std::int64_t created, const std::string& id,
                          std::int64_t before_created,
                          const std::string& before_id);

  /// 读取记录内容类型，兼容旧存储仅在加密 content 中保存 kind 的格式。
  static std::string RowKind(const Json& row);

  /// 判断解密记录的标题、来源或正文是否包含目标关键字（不区分大小写）。
  static bool MatchesSearch(const Json& row, const std::string& query);

  /// 供真实 SQLite 游标与纯内存测试共用的有界扫描核心，支持组合过滤、游标、旧记录与提前取消。
  static std::vector<Json> ScanRows(
      const std::string& collection, const ScanOptions& options,
      const std::function<bool()>& should_cancel,
      const std::function<std::optional<ScannedRow>()>& next_row);

  /// 读取完整对象并核对认证标签。
  std::optional<Json> Get(const std::string& collection, const std::string& id);

  /// 分页扫描；无过滤条件时分页下推到 SQL，支持类型与关键字组合、游标续扫及提前取消，历史摘要移除完整载荷。
  std::vector<Json> List(
      const std::string& collection, int offset, int limit,
      const std::string& query, const std::string& kind = {},
      std::optional<std::int64_t> before_created = std::nullopt,
      std::optional<std::string> before_id = std::nullopt,
      const std::function<bool()>& should_cancel = {});

  /// 事务前完成序列化与加密，事务内只执行参数化写入。
  void Commit(const Json& mutations);

 private:
  /// 校验允许的业务集合和标识长度。
  static void Validate(const std::string& collection, const std::string& id,
                       bool allow_empty_id);

  /// 执行固定数据库语句。
  void Execute(const char* sql);

  /// 生成绑定集合和记录的认证附加数据。
  static Bytes Context(const std::string& collection, const std::string& id);

  /// 验证并解密单条记录。
  Json Decrypt(const Bytes& ciphertext, const std::string& collection,
               const std::string& id);

  sqlite3* database_ = nullptr;
  Bytes key_;
};

}  // namespace zclip::native

#endif  // ZCLIP_NATIVE_ENCRYPTED_STORE_H_
