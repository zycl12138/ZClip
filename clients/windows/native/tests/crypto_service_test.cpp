#include <gtest/gtest.h>

#include <map>
#include <memory>
#include <optional>
#include <string>

#include "zclip/native/crypto_service.h"
#include "zclip/native/error.h"
#include "zclip/native/json_util.h"
#include "zclip/native/platform_util.h"
#include "zclip/native/secret_vault.h"

namespace {

using zclip::native::Bytes;
using zclip::native::CryptoService;
using zclip::native::Json;
using zclip::native::NativeError;
using zclip::native::SecretFileAccess;
using zclip::native::SecretVault;
using zclip::native::StringBytes;

/// 内存密钥文件替身，不写入磁盘。
class MemoryFiles : public SecretFileAccess {
 public:
  std::optional<Bytes> Read(const std::string& name) override {
    const auto item = files.find(name);
    if (item == files.end()) return std::nullopt;
    return item->second;
  }

  void Create(const std::string& name, const Bytes& data) override {
    if (files.count(name) > 0) {
      throw NativeError(zclip::native::ErrorCode::kSecurity, "测试文件已存在");
    }
    files.emplace(name, data);
  }

  std::map<std::string, Bytes> files;
};

/// 解析十六进制测试向量。
Bytes FromHex(const std::string& text) {
  Bytes bytes;
  bytes.reserve(text.size() / 2);
  for (std::size_t index = 0; index + 1 < text.size(); index += 2) {
    bytes.push_back(static_cast<std::uint8_t>(
        std::stoul(text.substr(index, 2), nullptr, 16)));
  }
  return bytes;
}

/// 建立独立测试设备。
std::unique_ptr<SecretVault> MakeVault() {
  return std::make_unique<SecretVault>(std::make_unique<MemoryFiles>());
}

}  // namespace

/// RFC 8032 Ed25519 固定向量验证签名字节布局。
TEST(CryptoServiceTest, MatchesRfc8032SignatureVector) {
  const std::string seed_hex =
      "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
  const std::string public_hex =
      "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
  const std::string signature_hex =
      "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
      "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";
  auto vault = MakeVault();
  vault->Insert("device.sign", FromHex(seed_hex));
  CryptoService crypto(*vault);
  const Json identity = crypto.Identity();
  const Bytes public_key =
      zclip::native::Base64Decode(identity["signingKey"].get<std::string>());
  EXPECT_EQ(zclip::native::HexEncode(public_key), public_hex);
  const std::string signature = crypto.Sign(Bytes{});
  const Bytes raw_signature = zclip::native::Base64Decode(signature);
  EXPECT_EQ(zclip::native::HexEncode(raw_signature), signature_hex);
  EXPECT_TRUE(crypto.Verify(Bytes{}, signature,
                            zclip::native::Base64Encode(FromHex(public_hex))));
  EXPECT_FALSE(crypto.Verify(StringBytes("changed"), signature,
                             zclip::native::Base64Encode(FromHex(public_hex))));
}

/// 设备公开身份和 TLS 指纹稳定且不包含私钥。
TEST(CryptoServiceTest, IdentityAndCertificateAreStable) {
  auto vault = MakeVault();
  CryptoService crypto(*vault);
  const Json first = crypto.Identity();
  const Json second = crypto.Identity();
  EXPECT_EQ(first["id"].get<std::string>(), second["id"].get<std::string>());
  EXPECT_EQ(first["signingKey"].get<std::string>(),
            second["signingKey"].get<std::string>());
  EXPECT_EQ(first["exchangeKey"].get<std::string>(),
            second["exchangeKey"].get<std::string>());
  EXPECT_EQ(first["tlsPin"].get<std::string>(), second["tlsPin"].get<std::string>());
  EXPECT_EQ(first["id"].get<std::string>().size(), 32u);
  const Bytes certificate = crypto.CertificateDer();
  EXPECT_GT(certificate.size(), 100u);
  EXPECT_EQ(crypto.TlsPin(), zclip::native::Sha256Hex(certificate));
  EXPECT_GT(crypto.TlsPrivateKeyDer().size(), 32u);
}

/// 逐目标封装只能由目标设备解封，并拒绝篡改。
TEST(CryptoServiceTest, SealsForTargetAndRejectsTampering) {
  auto source_vault = MakeVault();
  auto target_vault = MakeVault();
  CryptoService source(*source_vault);
  CryptoService target(*target_vault);
  const Json source_identity = source.Identity();
  const Json target_identity = target.Identity();
  const Json header = {
      {"version", 1},
      {"id", "event-1"},
      {"groupId", "group-1"},
      {"source", source_identity["id"]},
      {"sequence", 1},
      {"created", 1000},
      {"expires", 2000},
      {"tick", 1000},
      {"targets", Json::array({target_identity["id"]})},
  };
  const Bytes header_bytes = zclip::native::CanonicalBytes(header);
  const Bytes plaintext =
      StringBytes("{\"kind\":\"text\",\"text\":\"跨端中文 😀\"}");
  const Json recipients = Json::array({{
      {"id", target_identity["id"]},
      {"exchangeKey", target_identity["exchangeKey"]},
  }});
  const Json envelope =
      source.Seal(header, header_bytes, plaintext, recipients);
  EXPECT_TRUE(envelope.contains("signature"));
  EXPECT_EQ(envelope["headerBytes"].get<std::string>(),
            zclip::native::Base64Encode(header_bytes));
  const Bytes opened =
      target.Open(envelope, source_identity["signingKey"].get<std::string>(),
                  target_identity["id"].get<std::string>());
  EXPECT_TRUE(opened == plaintext);
  (void)plaintext;

  Json tampered = envelope;
  tampered["body"] = zclip::native::Base64Encode(Bytes{1, 2, 3, 4});
  EXPECT_THROW(target.Open(tampered,
                           source_identity["signingKey"].get<std::string>(),
                           target_identity["id"].get<std::string>()),
               NativeError);
  EXPECT_THROW(target.Open(envelope,
                           target_identity["signingKey"].get<std::string>(),
                           target_identity["id"].get<std::string>()),
               NativeError);
  EXPECT_THROW(target.Open(envelope,
                           source_identity["signingKey"].get<std::string>(),
                           "another-target"),
               NativeError);
}

/// 本地记录加密使用独立随机 nonce，并能检测密文损坏。
TEST(CryptoServiceTest, LocalEncryptionRoundTripAndTamper) {
  const Bytes key = zclip::native::RandomBytes(32);
  const Bytes aad = StringBytes("zclip.local.v1|history|row");
  const Bytes plaintext = StringBytes("{\"text\":\"本地内容\"}");
  const Bytes ciphertext = CryptoService::Encrypt(key, plaintext, aad);
  EXPECT_TRUE(CryptoService::Decrypt(key, ciphertext, aad) == plaintext);
  const Bytes second = CryptoService::Encrypt(key, plaintext, aad);
  EXPECT_FALSE(second == ciphertext);
  Bytes tampered = ciphertext;
  tampered.back() ^= 0xFF;
  EXPECT_THROW(CryptoService::Decrypt(key, tampered, aad), NativeError);
}

/// 保存的管理身份与设备身份分离。
TEST(CryptoServiceTest, CreatesIndependentAdminKey) {
  auto vault = MakeVault();
  CryptoService crypto(*vault);
  const std::string admin = crypto.AdminKey("group-1");
  EXPECT_FALSE(admin.empty());
  const std::string signature =
      crypto.Sign(StringBytes("member-body"), std::string("group-1"));
  EXPECT_TRUE(crypto.Verify(StringBytes("member-body"), signature, admin));
  EXPECT_FALSE(crypto.Verify(StringBytes("other"), signature, admin));
}
