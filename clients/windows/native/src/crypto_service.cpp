#include "zclip/native/crypto_service.h"

#include <openssl/asn1.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <cstdint>
#include <memory>
#include <utility>
#include <vector>

#include "zclip/native/error.h"
#include "zclip/native/platform_util.h"

namespace zclip::native {
namespace {

/// 管理 OpenSSL 私钥生命周期。
struct PkeyDeleter {
  void operator()(EVP_PKEY* key) const {
    if (key != nullptr) EVP_PKEY_free(key);
  }
};
using PkeyPtr = std::unique_ptr<EVP_PKEY, PkeyDeleter>;

/// 管理 OpenSSL 上下文生命周期。
struct MdCtxDeleter {
  void operator()(EVP_MD_CTX* context) const {
    if (context != nullptr) EVP_MD_CTX_free(context);
  }
};
using MdCtxPtr = std::unique_ptr<EVP_MD_CTX, MdCtxDeleter>;

/// 管理 OpenSSL 证书生命周期。
struct X509Deleter {
  void operator()(X509* value) const {
    if (value != nullptr) X509_free(value);
  }
};
using X509Ptr = std::unique_ptr<X509, X509Deleter>;

/// 管理 OpenSSL X509 扩展生命周期。
struct ExtensionDeleter {
  void operator()(X509_EXTENSION* value) const {
    if (value != nullptr) X509_EXTENSION_free(value);
  }
};
using ExtensionPtr = std::unique_ptr<X509_EXTENSION, ExtensionDeleter>;

/// 管理 OpenSSL 名称生命周期。
struct NameDeleter {
  void operator()(X509_NAME* value) const {
    if (value != nullptr) X509_NAME_free(value);
  }
};
using NamePtr = std::unique_ptr<X509_NAME, NameDeleter>;

/// 管理 OpenSSL PKCS#8 结构生命周期。
struct Pkcs8Deleter {
  void operator()(PKCS8_PRIV_KEY_INFO* value) const {
    if (value != nullptr) PKCS8_PRIV_KEY_INFO_free(value);
  }
};
using Pkcs8Ptr = std::unique_ptr<PKCS8_PRIV_KEY_INFO, Pkcs8Deleter>;

/// 管理 OpenSSL 派生上下文生命周期。
struct PkeyCtxDeleter {
  void operator()(EVP_PKEY_CTX* value) const {
    if (value != nullptr) EVP_PKEY_CTX_free(value);
  }
};
using PkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, PkeyCtxDeleter>;

/// 管理 AEAD 上下文生命周期。
struct CipherCtxDeleter {
  void operator()(EVP_CIPHER_CTX* value) const {
    if (value != nullptr) EVP_CIPHER_CTX_free(value);
  }
};
using CipherCtxPtr = std::unique_ptr<EVP_CIPHER_CTX, CipherCtxDeleter>;

/// 管理 OpenSSL 算法对象生命周期。
struct CipherDeleter {
  void operator()(EVP_CIPHER* value) const {
    if (value != nullptr) EVP_CIPHER_free(value);
  }
};
using CipherPtr = std::unique_ptr<EVP_CIPHER, CipherDeleter>;

/// 返回进程内复用的 ChaCha20-Poly1305 算法对象；只获取一次，进程退出时释放。
const EVP_CIPHER* Chacha20Poly1305() {
  // 函数内静态对象由 C++ 保证线程安全的一次性初始化。
  static const CipherPtr cipher(
      EVP_CIPHER_fetch(nullptr, "ChaCha20-Poly1305", nullptr));
  return cipher.get();
}

/// 从 Ed25519 原始私钥取得公钥。
Bytes SigningPublic(const Bytes& private_key) {
  PkeyPtr key(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr,
                                           private_key.data(), private_key.size()));
  if (!key) Fail(ErrorCode::kSecurity, "设备签名私钥无效");
  std::size_t size = 0;
  if (EVP_PKEY_get_raw_public_key(key.get(), nullptr, &size) != 1 || size != 32) {
    Fail(ErrorCode::kSecurity, "无法读取设备公钥");
  }
  Bytes public_key(size);
  if (EVP_PKEY_get_raw_public_key(key.get(), public_key.data(), &size) != 1) {
    Fail(ErrorCode::kSecurity, "无法读取设备公钥");
  }
  return public_key;
}

/// 从 X25519 原始私钥取得公钥。
Bytes ExchangePublic(const Bytes& private_key) {
  PkeyPtr key(EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr,
                                           private_key.data(), private_key.size()));
  if (!key) Fail(ErrorCode::kSecurity, "设备交换私钥无效");
  std::size_t size = 0;
  if (EVP_PKEY_get_raw_public_key(key.get(), nullptr, &size) != 1 || size != 32) {
    Fail(ErrorCode::kSecurity, "无法读取设备交换公钥");
  }
  Bytes public_key(size);
  if (EVP_PKEY_get_raw_public_key(key.get(), public_key.data(), &size) != 1) {
    Fail(ErrorCode::kSecurity, "无法读取设备交换公钥");
  }
  return public_key;
}

/// 计算 X25519 共享秘密。
Bytes SharedSecret(const Bytes& private_key, const Bytes& peer_public) {
  PkeyPtr own(EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr,
                                            private_key.data(), private_key.size()));
  PkeyPtr peer(EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr,
                                            peer_public.data(), peer_public.size()));
  if (!own || !peer) Fail(ErrorCode::kSecurity, "交换公钥无效");
  PkeyCtxPtr context(EVP_PKEY_CTX_new(own.get(), nullptr));
  if (!context || EVP_PKEY_derive_init(context.get()) != 1 ||
      EVP_PKEY_derive_set_peer(context.get(), peer.get()) != 1) {
    Fail(ErrorCode::kSecurity, "无法建立共享密钥");
  }
  std::size_t size = 0;
  if (EVP_PKEY_derive(context.get(), nullptr, &size) != 1 || size != 32) {
    Fail(ErrorCode::kSecurity, "无法建立共享密钥");
  }
  Bytes secret(size);
  if (EVP_PKEY_derive(context.get(), secret.data(), &size) != 1) {
    Fail(ErrorCode::kSecurity, "无法建立共享密钥");
  }
  return secret;
}

/// 使用 HKDF-SHA256 派生 32 字节密钥。
Bytes Hkdf(const Bytes& secret, const Bytes& salt, const Bytes& info) {
  PkeyCtxPtr context(EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr));
  if (!context || EVP_PKEY_derive_init(context.get()) != 1 ||
      EVP_PKEY_CTX_set_hkdf_md(context.get(), EVP_sha256()) != 1 ||
      EVP_PKEY_CTX_set1_hkdf_key(context.get(), secret.data(),
                                 static_cast<int>(secret.size())) != 1 ||
      EVP_PKEY_CTX_set1_hkdf_salt(context.get(), salt.data(),
                                 static_cast<int>(salt.size())) != 1 ||
      EVP_PKEY_CTX_add1_hkdf_info(context.get(), info.data(),
                                  static_cast<int>(info.size())) != 1) {
    Fail(ErrorCode::kSecurity, "密钥派生失败");
  }
  Bytes output(32);
  std::size_t size = output.size();
  if (EVP_PKEY_derive(context.get(), output.data(), &size) != 1) {
    Fail(ErrorCode::kSecurity, "密钥派生失败");
  }
  return output;
}

/// 把 DER 证书转为字节。
Bytes DerFromCertificate(X509* certificate) {
  unsigned char* data = nullptr;
  const int length = i2d_X509(certificate, &data);
  if (length <= 0 || data == nullptr) Fail(ErrorCode::kSecurity, "无法编码证书");
  Bytes output(data, data + length);
  OPENSSL_free(data);
  return output;
}

/// 把 PKCS#8 结构转为字节。
Bytes DerFromPkcs8(PKCS8_PRIV_KEY_INFO* info) {
  unsigned char* data = nullptr;
  const int length = i2d_PKCS8_PRIV_KEY_INFO(info, &data);
  if (length <= 0 || data == nullptr) Fail(ErrorCode::kSecurity, "无法编码私钥");
  Bytes output(data, data + length);
  OPENSSL_free(data);
  return output;
}

/// 从 PKCS#8 DER 恢复 P-256 私钥。
PkeyPtr LoadTlsKey(const Bytes& der) {
  const unsigned char* pointer = der.data();
  Pkcs8Ptr info(d2i_PKCS8_PRIV_KEY_INFO(nullptr, &pointer,
                                              static_cast<long>(der.size())));
  if (!info) Fail(ErrorCode::kSecurity, "TLS 私钥格式无效");
  EVP_PKEY* raw = EVP_PKCS82PKEY(info.get());
  if (raw == nullptr) Fail(ErrorCode::kSecurity, "TLS 私钥无法解析");
  return PkeyPtr(raw);
}

/// 添加一个必需的 X509 扩展。
void AddExtension(X509* certificate, X509V3_CTX* context, int nid,
                  const char* value) {
  ExtensionPtr extension(X509V3_EXT_conf_nid(nullptr, context, nid, value));
  if (!extension || X509_add_ext(certificate, extension.get(), -1) != 1) {
    Fail(ErrorCode::kSecurity, "无法生成证书扩展");
  }
}

}  // namespace

CryptoService::CryptoService(SecretVault& vault) : vault_(vault) {}

CryptoService::~CryptoService() {
  for (auto& item : cache_) WipeBytes(item.second);
  cache_.clear();
}

std::optional<Bytes> CryptoService::Cached(const std::string& name) {
  const auto item = cache_.find(name);
  if (item == cache_.end()) return std::nullopt;
  return item->second;
}

Bytes CryptoService::Material(const std::string& name, bool create,
                              std::size_t count) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (const auto cached = Cached(name); cached.has_value()) return *cached;
  if (const auto existing = vault_.Read(name); existing.has_value()) {
    cache_[name] = *existing;
    return *existing;
  }
  if (!create) Fail(ErrorCode::kSecurity, "既有本机密钥缺失，已停止安全操作");
  Bytes generated = RandomBytes(count);
  vault_.Insert(name, generated);
  cache_[name] = generated;
  return generated;
}

Json CryptoService::Identity() {
  const Bytes signing = Material("device.sign", true);
  const Bytes exchange = Material("device.exchange", true);
  const Bytes signing_public = SigningPublic(signing);
  const Bytes exchange_public = ExchangePublic(exchange);
  const std::string id = Sha256Hex(signing_public).substr(0, 32);
  return {
      {"id", id},
      {"signingKey", Base64Encode(signing_public)},
      {"exchangeKey", Base64Encode(exchange_public)},
      {"tlsPin", TlsPin()},
  };
}

std::string CryptoService::AdminKey(const std::string& group_id) {
  if (group_id.empty()) Fail(ErrorCode::kInvalid, "同步组标识无效");
  const Bytes key = Material("admin." + group_id, true);
  return Base64Encode(SigningPublic(key));
}

std::string CryptoService::Sign(const Bytes& bytes,
                                const std::optional<std::string>& group_id) {
  const std::string name =
      group_id.has_value() ? "admin." + *group_id : "device.sign";
  Bytes private_key = Material(name, false);
  const ScopedWipe private_wipe(private_key);
  PkeyPtr key(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr,
                                           private_key.data(), private_key.size()));
  if (!key) Fail(ErrorCode::kSecurity, "签名私钥无效");
  MdCtxPtr context(EVP_MD_CTX_new());
  if (!context ||
      EVP_DigestSignInit(context.get(), nullptr, nullptr, nullptr, key.get()) != 1) {
    Fail(ErrorCode::kSecurity, "无法初始化签名");
  }
  const unsigned char* data =
      bytes.empty() ? reinterpret_cast<const unsigned char*>("") : bytes.data();
  std::size_t size = 0;
  if (EVP_DigestSign(context.get(), nullptr, &size, data, bytes.size()) != 1) {
    Fail(ErrorCode::kSecurity, "签名失败");
  }
  Bytes signature(size);
  if (EVP_DigestSign(context.get(), signature.data(), &size, data, bytes.size()) !=
      1) {
    Fail(ErrorCode::kSecurity, "签名失败");
  }
  signature.resize(size);
  return Base64Encode(signature);
}

bool CryptoService::Verify(const Bytes& bytes, const std::string& signature,
                           const std::string& public_key) {
  try {
    const Bytes raw_public = Base64Decode(public_key);
    const Bytes raw_signature = Base64Decode(signature);
    if (raw_public.size() != 32 || raw_signature.size() != 64) return false;
    PkeyPtr key(EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr,
                                            raw_public.data(), raw_public.size()));
    if (!key) return false;
    MdCtxPtr context(EVP_MD_CTX_new());
    if (!context || EVP_DigestVerifyInit(context.get(), nullptr, nullptr, nullptr,
                                         key.get()) != 1) {
      return false;
    }
    const unsigned char* data =
        bytes.empty() ? reinterpret_cast<const unsigned char*>("") : bytes.data();
    return EVP_DigestVerify(context.get(), raw_signature.data(),
                            raw_signature.size(), data, bytes.size()) == 1;
  } catch (...) {
    return false;
  }
}

Json CryptoService::Seal(const Json& header, const Bytes& header_bytes,
                         const Bytes& plaintext, const Json& recipients) {
  if (!header.is_object() || !recipients.is_array() || recipients.empty()) {
    Fail(ErrorCode::kInvalid, "加密参数无效");
  }
  if (CanonicalBytes(header) != header_bytes) {
    Fail(ErrorCode::kInvalid, "事件头字节与对象不一致");
  }
  Bytes content_key = RandomBytes(32);
  const ScopedWipe content_wipe(content_key);
  Bytes ephemeral_private = RandomBytes(32);
  const ScopedWipe ephemeral_wipe(ephemeral_private);
  const Bytes ephemeral_public = ExchangePublic(ephemeral_private);
  const Bytes body = Encrypt(content_key, plaintext, header_bytes);
  Json keys = Json::object();
  for (const auto& recipient : recipients) {
    if (!recipient.is_object()) Fail(ErrorCode::kInvalid, "目标资料无效");
    const std::string id = RequiredString(recipient, "id");
    const Bytes public_key = Base64Decode(RequiredString(recipient, "exchangeKey"));
    if (public_key.size() != 32 || id.empty()) {
      Fail(ErrorCode::kInvalid, "目标交换公钥无效");
    }
    Bytes shared = SharedSecret(ephemeral_private, public_key);
    const ScopedWipe shared_wipe(shared);
    Bytes wrapping =
        Hkdf(shared, header_bytes, StringBytes("zclip.wrap.v1." + id));
    const ScopedWipe wrapping_wipe(wrapping);
    Bytes context = header_bytes;
    const Bytes id_bytes = StringBytes(id);
    context.insert(context.end(), id_bytes.begin(), id_bytes.end());
    keys[id] = Base64Encode(Encrypt(wrapping, content_key, context));
  }
  Json envelope = {
      {"header", header},
      {"headerBytes", Base64Encode(header_bytes)},
      {"body", Base64Encode(body)},
      {"ephemeral", Base64Encode(ephemeral_public)},
      {"keys", keys},
  };
  envelope["signature"] = Sign(CanonicalBytes(envelope));
  return envelope;
}

Bytes CryptoService::Open(const Json& envelope, const std::string& source_signing_key,
                          const std::string& own_id) {
  if (!envelope.is_object()) Fail(ErrorCode::kSecurity, "信封格式无效");
  Json signed_envelope = envelope;
  if (!signed_envelope.contains("signature") ||
      !signed_envelope["signature"].is_string()) {
    Fail(ErrorCode::kSecurity, "信封缺少签名");
  }
  const std::string signature = signed_envelope["signature"].get<std::string>();
  signed_envelope.erase("signature");
  const Bytes canonical = CanonicalBytes(signed_envelope);
  bool signature_valid = Verify(canonical, signature, source_signing_key);
  if (!signature_valid) {
    // 兼容旧版 macOS 以数字键顺序签发的历史队列或旧端信封，严格限制已知五字段结构且不绕过验签。
    const auto legacy = LegacyAppleEnvelopeBytes(signed_envelope);
    if (legacy.has_value() && *legacy != canonical) {
      signature_valid = Verify(*legacy, signature, source_signing_key);
    }
  }
  if (!signature_valid) {
    Fail(ErrorCode::kSecurity, "信封签名校验失败");
  }
  if (!envelope.contains("header") || !envelope["header"].is_object() ||
      !envelope.contains("headerBytes") || !envelope["headerBytes"].is_string() ||
      !envelope.contains("body") || !envelope["body"].is_string() ||
      !envelope.contains("ephemeral") || !envelope["ephemeral"].is_string() ||
      !envelope.contains("keys") || !envelope["keys"].is_object()) {
    Fail(ErrorCode::kSecurity, "信封字段不完整");
  }
  const Json header = envelope["header"];
  const Bytes header_bytes = Base64Decode(envelope["headerBytes"].get<std::string>());
  if (CanonicalBytes(header) != header_bytes) {
    Fail(ErrorCode::kSecurity, "事件头字节不一致");
  }
  bool targeted = false;
  if (header.contains("targets") && header["targets"].is_array()) {
    for (const auto& target : header["targets"]) {
      if (target.is_string() && target.get<std::string>() == own_id) {
        targeted = true;
        break;
      }
    }
  }
  if (!targeted) Fail(ErrorCode::kSecurity, "信封未绑定本机目标");
  const auto wrapped = envelope["keys"].find(own_id);
  if (wrapped == envelope["keys"].end() || !wrapped->is_string()) {
    Fail(ErrorCode::kSecurity, "缺少本机目标密钥");
  }
  const Bytes ephemeral = Base64Decode(envelope["ephemeral"].get<std::string>());
  if (ephemeral.size() != 32) Fail(ErrorCode::kSecurity, "临时公钥无效");
  Bytes own_private = Material("device.exchange", false);
  const ScopedWipe private_wipe(own_private);
  Bytes shared = SharedSecret(own_private, ephemeral);
  const ScopedWipe shared_wipe(shared);
  Bytes wrapping =
      Hkdf(shared, header_bytes, StringBytes("zclip.wrap.v1." + own_id));
  const ScopedWipe wrapping_wipe(wrapping);
  Bytes context = header_bytes;
  const Bytes id_bytes = StringBytes(own_id);
  context.insert(context.end(), id_bytes.begin(), id_bytes.end());
  Bytes content_key =
      Decrypt(wrapping, Base64Decode(wrapped->get<std::string>()), context);
  const ScopedWipe content_wipe(content_key);
  if (content_key.size() != 32) Fail(ErrorCode::kSecurity, "内容密钥长度无效");
  return Decrypt(content_key, Base64Decode(envelope["body"].get<std::string>()),
                 header_bytes);
}

Bytes CryptoService::GenerateTlsKey() {
  PkeyCtxPtr context(EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr));
  if (!context || EVP_PKEY_keygen_init(context.get()) != 1 ||
      EVP_PKEY_CTX_set_ec_paramgen_curve_nid(context.get(),
                                             NID_X9_62_prime256v1) != 1) {
    Fail(ErrorCode::kSecurity, "无法生成 TLS 私钥");
  }
  EVP_PKEY* raw = nullptr;
  if (EVP_PKEY_keygen(context.get(), &raw) != 1 || raw == nullptr) {
    Fail(ErrorCode::kSecurity, "无法生成 TLS 私钥");
  }
  PkeyPtr key(raw);
  Pkcs8Ptr info(EVP_PKEY2PKCS8(key.get()));
  if (!info) Fail(ErrorCode::kSecurity, "无法编码 TLS 私钥");
  return DerFromPkcs8(info.get());
}

Bytes CryptoService::CreateCertificate(const Bytes& private_key) {
  PkeyPtr key = LoadTlsKey(private_key);
  X509Ptr certificate(X509_new());
  if (!certificate || X509_set_version(certificate.get(), 2) != 1) {
    Fail(ErrorCode::kSecurity, "无法创建 TLS 证书");
  }
  const Bytes serial_bytes = RandomBytes(4);
  std::uint32_t serial_value = 0;
  for (const auto byte : serial_bytes) serial_value = (serial_value << 8) | byte;
  serial_value &= 0x7FFFFFFFU;
  if (serial_value == 0) serial_value = 1;
  ASN1_INTEGER* serial = X509_get_serialNumber(certificate.get());
  if (serial == nullptr || ASN1_INTEGER_set(serial, serial_value) != 1) {
    Fail(ErrorCode::kSecurity, "无法创建证书序列号");
  }
  if (X509_gmtime_adj(X509_getm_notBefore(certificate.get()), -86400) == nullptr ||
      X509_gmtime_adj(X509_getm_notAfter(certificate.get()),
                      static_cast<long>(10 * 365 * 86400)) == nullptr) {
    Fail(ErrorCode::kSecurity, "无法设置证书有效期");
  }
  if (X509_set_pubkey(certificate.get(), key.get()) != 1) {
    Fail(ErrorCode::kSecurity, "无法设置证书公钥");
  }
  NamePtr name(X509_NAME_new());
  if (!name ||
      X509_NAME_add_entry_by_txt(name.get(), "CN", MBSTRING_UTF8,
                                 reinterpret_cast<const unsigned char*>(
                                     "ZClip local device"),
                                 -1, -1, 0) != 1 ||
      X509_set_subject_name(certificate.get(), name.get()) != 1 ||
      X509_set_issuer_name(certificate.get(), name.get()) != 1) {
    Fail(ErrorCode::kSecurity, "无法设置证书主体");
  }
  X509V3_CTX context{};
  X509V3_set_ctx_nodb(&context);
  X509V3_set_ctx(&context, certificate.get(), certificate.get(), nullptr, nullptr, 0);
  AddExtension(certificate.get(), &context, NID_basic_constraints, "critical,CA:FALSE");
  AddExtension(certificate.get(), &context, NID_key_usage,
               "critical,digitalSignature");
  AddExtension(certificate.get(), &context, NID_ext_key_usage,
               "serverAuth,clientAuth");
  if (X509_sign(certificate.get(), key.get(), EVP_sha256()) <= 0) {
    Fail(ErrorCode::kSecurity, "无法签署 TLS 证书");
  }
  return DerFromCertificate(certificate.get());
}

Bytes CryptoService::CertificateDer() {
  std::lock_guard<std::mutex> lock(certificate_mutex_);
  // 证书为公开数据，首次读取或生成后缓存，后续不再访问磁盘与 ACL。
  if (certificate_.has_value()) return *certificate_;
  if (const auto existing = vault_.Read("tls.certificate"); existing.has_value()) {
    certificate_ = *existing;
    return *certificate_;
  }
  Bytes private_key;
  const ScopedWipe private_wipe(private_key);
  if (const auto existing = vault_.Read("tls.key"); existing.has_value()) {
    private_key = *existing;
  } else {
    private_key = GenerateTlsKey();
    vault_.Insert("tls.key", private_key);
  }
  const Bytes certificate = CreateCertificate(private_key);
  vault_.Insert("tls.certificate", certificate);
  certificate_ = certificate;
  return certificate;
}

Bytes CryptoService::TlsPrivateKeyDer() { return Material("tls.key", false); }

std::string CryptoService::TlsPin() {
  return Sha256Hex(CertificateDer());
}

Bytes CryptoService::Encrypt(const Bytes& key, const Bytes& plaintext,
                             const Bytes& aad) {
  if (key.size() != 32) Fail(ErrorCode::kSecurity, "本地密钥长度无效");
  const EVP_CIPHER* cipher = Chacha20Poly1305();
  CipherCtxPtr context(EVP_CIPHER_CTX_new());
  if (cipher == nullptr || !context) Fail(ErrorCode::kSecurity, "无法初始化加密");
  const Bytes nonce = RandomBytes(12);
  if (EVP_EncryptInit_ex(context.get(), cipher, nullptr, nullptr, nullptr) != 1 ||
      EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_AEAD_SET_IVLEN,
                          static_cast<int>(nonce.size()), nullptr) != 1 ||
      EVP_EncryptInit_ex(context.get(), nullptr, nullptr, key.data(), nonce.data()) !=
          1) {
    Fail(ErrorCode::kSecurity, "无法初始化加密");
  }
  int length = 0;
  if (!aad.empty() &&
      EVP_EncryptUpdate(context.get(), nullptr, &length, aad.data(),
                        static_cast<int>(aad.size())) != 1) {
    Fail(ErrorCode::kSecurity, "加密附加数据失败");
  }
  Bytes output(nonce.size() + plaintext.size() + 16);
  std::copy(nonce.begin(), nonce.end(), output.begin());
  int cipher_length = 0;
  if (!plaintext.empty() &&
      EVP_EncryptUpdate(context.get(), output.data() + nonce.size(), &cipher_length,
                        plaintext.data(),
                        static_cast<int>(plaintext.size())) != 1) {
    Fail(ErrorCode::kSecurity, "加密失败");
  }
  int final_length = 0;
  if (EVP_EncryptFinal_ex(context.get(),
                          output.data() + nonce.size() + cipher_length,
                          &final_length) != 1) {
    Fail(ErrorCode::kSecurity, "加密失败");
  }
  const std::size_t tag_offset = nonce.size() + cipher_length + final_length;
  if (tag_offset + 16 != output.size() ||
      EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_AEAD_GET_TAG, 16,
                          output.data() + tag_offset) != 1) {
    Fail(ErrorCode::kSecurity, "无法取得认证标签");
  }
  return output;
}

Bytes CryptoService::Decrypt(const Bytes& key, const Bytes& combined,
                             const Bytes& aad) {
  if (key.size() != 32) Fail(ErrorCode::kSecurity, "本地密钥长度无效");
  if (combined.size() < 12 + 16) Fail(ErrorCode::kSecurity, "密文长度无效");
  const EVP_CIPHER* cipher = Chacha20Poly1305();
  CipherCtxPtr context(EVP_CIPHER_CTX_new());
  if (cipher == nullptr || !context) Fail(ErrorCode::kSecurity, "无法初始化解密");
  if (EVP_DecryptInit_ex(context.get(), cipher, nullptr, nullptr, nullptr) != 1 ||
      EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_AEAD_SET_IVLEN, 12, nullptr) != 1 ||
      EVP_DecryptInit_ex(context.get(), nullptr, nullptr, key.data(),
                         combined.data()) != 1) {
    Fail(ErrorCode::kSecurity, "无法初始化解密");
  }
  int length = 0;
  if (!aad.empty() &&
      EVP_DecryptUpdate(context.get(), nullptr, &length, aad.data(),
                        static_cast<int>(aad.size())) != 1) {
    Fail(ErrorCode::kSecurity, "验证附加数据失败");
  }
  const std::size_t cipher_length = combined.size() - 12 - 16;
  Bytes output(cipher_length + 16);
  int plain_length = 0;
  if (cipher_length > 0 &&
      EVP_DecryptUpdate(context.get(), output.data(), &plain_length,
                        combined.data() + 12,
                        static_cast<int>(cipher_length)) != 1) {
    Fail(ErrorCode::kSecurity, "解密失败");
  }
  if (EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_AEAD_SET_TAG, 16,
                          const_cast<std::uint8_t*>(combined.data() + 12 +
                                                    cipher_length)) != 1) {
    Fail(ErrorCode::kSecurity, "认证标签无效");
  }
  int final_length = 0;
  if (EVP_DecryptFinal_ex(context.get(), output.data() + plain_length,
                          &final_length) != 1) {
    Fail(ErrorCode::kSecurity, "密文完整性校验失败");
  }
  output.resize(static_cast<std::size_t>(plain_length + final_length));
  return output;
}

}  // namespace zclip::native
