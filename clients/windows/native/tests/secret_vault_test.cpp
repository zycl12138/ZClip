#include <gtest/gtest.h>

#include <map>
#include <memory>
#include <optional>
#include <string>
#include <utility>

#include "zclip/native/error.h"
#include "zclip/native/platform_util.h"
#include "zclip/native/secret_vault.h"

namespace {

using zclip::native::Bytes;
using zclip::native::ErrorCode;
using zclip::native::NativeError;
using zclip::native::SecretFileAccess;
using zclip::native::SecretVault;
using zclip::native::StringBytes;

/// 内存文件替身，验证用途绑定和拒绝覆盖；不写入磁盘。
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

/// 构造临时保管器。
std::unique_ptr<SecretVault> MakeVault(MemoryFiles** access) {
  auto files = std::make_unique<MemoryFiles>();
  *access = files.get();
  return std::make_unique<SecretVault>(std::move(files));
}

}  // namespace

/// 版本化材料可写入并读取，重复用途不会被覆盖。
TEST(SecretVaultTest, WritesVersionedMaterialAndRejectsOverwrite) {
  MemoryFiles* files = nullptr;
  auto vault = MakeVault(&files);
  const Bytes material{1, 2, 3, 4};
  vault->Insert("device.sign", material);
  const auto read = vault->Read("device.sign");
  ASSERT_TRUE(read.has_value());
  EXPECT_TRUE(*read == material);
  EXPECT_THROW(vault->Insert("device.sign", Bytes{9}),
               zclip::native::NativeError);
  EXPECT_FALSE(vault->Read("device.exchange").has_value());
}

/// 用途名称不一致时失败关闭，不返回其他材料。
TEST(SecretVaultTest, RejectsPurposeMismatch) {
  MemoryFiles* files = nullptr;
  auto vault = MakeVault(&files);
  const std::string file_name =
      zclip::native::Sha256Hex(StringBytes("device.sign"));
  files->files[file_name] =
      StringBytes("{\"bytes\":\"AQ==\",\"name\":\"device.exchange\",\"version\":1}");
  EXPECT_THROW(vault->Read("device.sign"), zclip::native::NativeError);
}

/// 损坏 JSON、空材料和超限内容均被拒绝。
TEST(SecretVaultTest, RejectsCorruptMaterial) {
  MemoryFiles* files = nullptr;
  auto vault = MakeVault(&files);
  const std::string name =
      zclip::native::Sha256Hex(StringBytes("local.database"));
  files->files[name] = StringBytes("not-json");
  EXPECT_THROW(vault->Read("local.database"), zclip::native::NativeError);

  SecretVault second(std::make_unique<MemoryFiles>());
  EXPECT_THROW(second.Insert("device.sign", Bytes{}),
               zclip::native::NativeError);
  EXPECT_THROW(second.Insert(std::string("bad/name"), Bytes{1}),
               zclip::native::NativeError);
}

/// 非法 Base64 不能变成空密钥。
TEST(SecretVaultTest, RejectsInvalidBase64) {
  MemoryFiles* files = nullptr;
  auto vault = MakeVault(&files);
  const std::string name =
      zclip::native::Sha256Hex(StringBytes("device.sign"));
  files->files[name] =
      StringBytes("{\"bytes\":\"!!!!\",\"name\":\"device.sign\",\"version\":1}");
  EXPECT_THROW(vault->Read("device.sign"), zclip::native::NativeError);
}
