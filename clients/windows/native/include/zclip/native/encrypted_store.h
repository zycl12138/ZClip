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

/// 单表分集合保存业务对象；所有值经过认证加密。
class EncryptedStore {
 public:
  /// 打开应用私有数据库；已有数据库缺少密钥时失败关闭。
  EncryptedStore(std::filesystem::path path, CryptoService& crypto);

  /// 关闭数据库并覆盖保护密钥。
  ~EncryptedStore();

  EncryptedStore(const EncryptedStore&) = delete;
  EncryptedStore& operator=(const EncryptedStore&) = delete;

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
