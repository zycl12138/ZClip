#include <gtest/gtest.h>

#include <map>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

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

/// 跨端多目标交叉向量：覆盖 02aaa/10aaa/2aaa 真实长度十六进制 ID 的规范签名、旧版 macOS 兼容与严格阻断。
TEST(CryptoServiceTest, CrossPlatformMultiTargetVectorAndLegacySignature) {
  const std::string id02 = "02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
  const std::string id10 = "10aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
  const std::string id2 = "2aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
  const std::string source_id = "21fe31dfa154a261626bf854046fd227";
  const std::string source_key =
      "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";
  const std::string header_bytes_b64 =
      "eyJjcmVhdGVkIjoxNzAwMDAwMDAwMDAwLCJleHBpcmVzIjoxNzAwNjA0ODAwMDAwLCJncm91"
      "cElkIjoiZ3JvdXAtY3Jvc3MtdjEiLCJpZCI6ImV2dC1jcm9zcy0xIiwic2VxdWVuY2UiOjcs"
      "InNvdXJjZSI6IjIxZmUzMWRmYTE1NGEyNjE2MjZiZjg1NDA0NmZkMjI3IiwidGFyZ2V0cyI6"
      "WyIwMmFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYSIsIjEwYWFhYWFhYWFhYWFhYWFh"
      "YWFhYWFhYWFhYWFhYWFhIiwiMmFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWEiXSwi"
      "dGljayI6NDIwMDAsInZlcnNpb24iOjF9";
  const Bytes expected_plaintext =
      StringBytes("{\"kind\":\"text\",\"text\":\"跨端中文/😀\"}");

  const Json header = {
      {"version", 1},
      {"id", "evt-cross-1"},
      {"groupId", "group-cross-v1"},
      {"source", source_id},
      {"sequence", 7},
      {"created", 1700000000000LL},
      {"expires", 1700604800000LL},
      {"tick", 42000},
      {"targets", Json::array({id02, id10, id2})},
  };
  EXPECT_EQ(zclip::native::Base64Encode(zclip::native::CanonicalBytes(header)),
            header_bytes_b64);

  const Json base_envelope = {
      {"header", header},
      {"headerBytes", header_bytes_b64},
      {"body",
       "ERERERERERERERERPysJCvtX5qJcdQy/gMP+X6UMdlxaO0ow0vcO+7bTrHxyxHBH/"
       "nM6bZjczpqCAGDVqgsFagw0nfHaNg=="},
      {"ephemeral", "E75P6uryBMf9M1j8nAByGIHRdCeBKCJ+xnTzf3/pe20="},
      {"keys",
       {
           {id2,
            "IyMjIyMjIyMjIyMjkCWAl+gMpKTxVQbjVwYzcvrTmTlp0CtEu7zur78wgYz2Q+LKJb"
            "rvgggcuS0LwH2p"},
           {id10,
            "IiIiIiIiIiIiIiIi2QFtufVguRSMvsYGZVLaep3wboJJuPBEMi6rLc5YzqoOePvcYM"
            "X0D8KE6PCpKkwQ"},
           {id02,
            "ISEhISEhISEhISEhEkSkXft9GxIYF8uYAz2ukxIFfYMfv/RdSdgrofoEqwT3FWvMY+"
            "1X/fAt/rKaeY43"},
       }},
  };

  // 验证规范字节按 UTF-8 字典序（02 < 10 < 2），旧版 Apple 字节按数字序（02 < 2 < 10）。
  const Bytes canonical = zclip::native::CanonicalBytes(base_envelope);
  const auto legacy = zclip::native::LegacyAppleEnvelopeBytes(base_envelope);
  ASSERT_TRUE(legacy.has_value());
  EXPECT_NE(canonical, *legacy);
  const std::string canonical_text = zclip::native::BytesString(canonical);
  const std::string legacy_text = zclip::native::BytesString(*legacy);
  EXPECT_LT(canonical_text.find("\"" + id10 + "\":"),
            canonical_text.find("\"" + id2 + "\":"));
  EXPECT_LT(legacy_text.find("\"" + id2 + "\":"),
            legacy_text.find("\"" + id10 + "\":"));

  // 验证超 UInt64 长数字串键与 macOS Foundation 真实旧排序完全一致（回绕值 0 排在 UInt64 最大值前）。
  const std::string u64_max_key = "18446744073709551615aaaaaaaaaaaa";
  const std::string u64_wrap_key = "18446744073709551616aaaaaaaaaaaa";
  const Json long_digit_envelope = {
      {"header", header},
      {"headerBytes", header_bytes_b64},
      {"body", "AQ=="},
      {"ephemeral", "AQ=="},
      {"keys", {{u64_max_key, "m"}, {u64_wrap_key, "w"}}},
  };
  const std::string long_canonical =
      zclip::native::BytesString(zclip::native::CanonicalBytes(long_digit_envelope));
  const auto long_legacy =
      zclip::native::LegacyAppleEnvelopeBytes(long_digit_envelope);
  ASSERT_TRUE(long_legacy.has_value());
  const std::string long_legacy_text = zclip::native::BytesString(*long_legacy);
  EXPECT_LT(long_canonical.find("\"" + u64_max_key + "\":"),
            long_canonical.find("\"" + u64_wrap_key + "\":"));
  EXPECT_LT(long_legacy_text.find("\"" + u64_wrap_key + "\":"),
            long_legacy_text.find("\"" + u64_max_key + "\":"));

  Json canonical_envelope = base_envelope;
  canonical_envelope["signature"] =
      "2qc3RDAxM32FqZ2t7d8akW72bjvwLpD6dw73hOStu0VYzBYN3bNof1341aRJOSqyuymbTEHG"
      "9XSR9L0TpaVWBA==";
  Json legacy_envelope = base_envelope;
  legacy_envelope["signature"] =
      "SwsVxzpos8hmee0N4gX+rAgJiX3lT7bNo7KSmsn4ztdZcKulbwkBgBByl0boUaztYJCwq1Nj"
      "JTyu65mMff0VDA==";

  const std::vector<std::pair<std::string, std::uint8_t>> targets = {
      {id2, 0x01},
      {id10, 0x02},
      {id02, 0x03},
  };
  for (const auto& [target_id, fill_byte] : targets) {
    auto vault = MakeVault();
    vault->Insert("device.exchange", Bytes(32, fill_byte));
    CryptoService receiver(*vault);
    EXPECT_EQ(receiver.Open(canonical_envelope, source_key, target_id),
              expected_plaintext);
    EXPECT_EQ(receiver.Open(legacy_envelope, source_key, target_id),
              expected_plaintext);
  }

  // 新端 Seal 必须按统一规范字节签名，不退回旧版 Apple 数字排序。
  auto sender_vault = MakeVault();
  sender_vault->Insert(
      "device.sign",
      FromHex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"));
  CryptoService sender(*sender_vault);
  auto rec1_vault = MakeVault();
  auto rec2_vault = MakeVault();
  CryptoService rec1(*rec1_vault);
  CryptoService rec2(*rec2_vault);
  const Json sealed_header = {
      {"version", 1},
      {"id", "evt-win-seal"},
      {"groupId", "group-cross-v1"},
      {"source", source_id},
      {"sequence", 8},
      {"created", 1700000001000LL},
      {"expires", 1700604801000LL},
      {"tick", 43000},
      {"targets", Json::array({id10, id2})},
  };
  const Json sealed = sender.Seal(
      sealed_header, zclip::native::CanonicalBytes(sealed_header),
      expected_plaintext,
      Json::array({
          {{"id", id2}, {"exchangeKey", rec1.Identity()["exchangeKey"]}},
          {{"id", id10}, {"exchangeKey", rec2.Identity()["exchangeKey"]}},
      }));
  Json signed_only = sealed;
  const std::string sealed_sig = signed_only["signature"].get<std::string>();
  signed_only.erase("signature");
  EXPECT_TRUE(sender.Verify(zclip::native::CanonicalBytes(signed_only),
                            sealed_sig, source_key));
  const auto sealed_legacy =
      zclip::native::LegacyAppleEnvelopeBytes(signed_only);
  ASSERT_TRUE(sealed_legacy.has_value());
  EXPECT_FALSE(sender.Verify(*sealed_legacy, sealed_sig, source_key));
  EXPECT_EQ(rec1.Open(sealed, source_key, id2), expected_plaintext);
  EXPECT_EQ(rec2.Open(sealed, source_key, id10), expected_plaintext);

  // 篡改密文、替换错误公钥或向旧签名信封注入未知字段均必须阻断，严禁绕过签名校验。
  auto check_vault = MakeVault();
  check_vault->Insert("device.exchange", Bytes(32, 0x01));
  CryptoService receiver2(*check_vault);
  Json tampered = legacy_envelope;
  tampered["body"] = zclip::native::Base64Encode(Bytes{9, 8, 7, 6});
  EXPECT_THROW(receiver2.Open(tampered, source_key, id2), NativeError);
  Json injected = legacy_envelope;
  injected["extra"] = "unexpected";
  EXPECT_THROW(receiver2.Open(injected, source_key, id2), NativeError);
  EXPECT_FALSE(zclip::native::LegacyAppleEnvelopeBytes(injected).has_value());
}
