#include <gtest/gtest.h>

#include <map>
#include <memory>
#include <optional>
#include <string>
#include <utility>

#include "zclip/native/crypto_service.h"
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

/// 统计读取次数的内存替身，用于验证证书缓存不重复访问私有文件。
class CountingFiles : public MemoryFiles {
 public:
  /// 记录读取次数后委托内存文件表。
  std::optional<Bytes> Read(const std::string& name) override {
    ++reads;
    return MemoryFiles::Read(name);
  }

  /// 累计读取次数。
  int reads = 0;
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

/// 本机证书首次加载后缓存，重复读取不再访问私有文件且内容保持一致。
TEST(SecretVaultTest, CachesCertificateAfterFirstLoad) {
  auto files = std::make_unique<CountingFiles>();
  CountingFiles* counter = files.get();
  SecretVault vault(std::move(files));
  zclip::native::CryptoService crypto(vault);
  const Bytes first = crypto.CertificateDer();
  const int reads = counter->reads;
  EXPECT_GT(reads, 0);
  for (int round = 0; round < 3; ++round) {
    EXPECT_TRUE(crypto.CertificateDer() == first);
  }
  EXPECT_EQ(counter->reads, reads);
  EXPECT_EQ(crypto.TlsPin(), zclip::native::Sha256Hex(first));
  EXPECT_EQ(counter->reads, reads);
}

/// 新实例从同一保管器读取既有证书，不重新生成。
TEST(SecretVaultTest, ReloadsPersistedCertificateInNewService) {
  auto files = std::make_unique<MemoryFiles>();
  SecretVault vault(std::move(files));
  Bytes first;
  {
    zclip::native::CryptoService crypto(vault);
    first = crypto.CertificateDer();
  }
  zclip::native::CryptoService reloaded(vault);
  EXPECT_TRUE(reloaded.CertificateDer() == first);
}

/// 复用算法对象后多次加解密仍正确，且清零临时缓冲不影响调用方的密钥。
TEST(SecretVaultTest, ReusedCipherRoundTripsRepeatedly) {
  const Bytes key(32, 7);
  const Bytes aad = StringBytes("aad");
  for (int round = 0; round < 4; ++round) {
    const Bytes plaintext = StringBytes("round-" + std::to_string(round));
    const Bytes sealed = zclip::native::CryptoService::Encrypt(key, plaintext, aad);
    EXPECT_TRUE(zclip::native::CryptoService::Decrypt(key, sealed, aad) == plaintext);
  }
  EXPECT_EQ(key.size(), 32u);
  EXPECT_EQ(key[0], 7);
}

/// WipeBytes 覆盖并释放敏感缓冲，空缓冲保持安全。
TEST(SecretVaultTest, WipeBytesClearsSensitiveBuffers) {
  Bytes secret(32, 0xAB);
  zclip::native::WipeBytes(secret);
  EXPECT_TRUE(secret.empty());
  Bytes empty;
  zclip::native::WipeBytes(empty);
  EXPECT_TRUE(empty.empty());
}

/// 签名后设备私钥仍可重复使用，验证签名路径清零的是临时副本而不是缓存。
TEST(SecretVaultTest, SigningWipesOnlyTemporaryKeyCopies) {
  SecretVault vault(std::make_unique<MemoryFiles>());
  zclip::native::CryptoService crypto(vault);
  const auto identity = crypto.Identity();
  const std::string public_key = identity["signingKey"].get<std::string>();
  const Bytes message = StringBytes("payload");
  for (int round = 0; round < 3; ++round) {
    const std::string signature = crypto.Sign(message);
    EXPECT_TRUE(crypto.Verify(message, signature, public_key));
  }
}
