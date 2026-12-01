#ifndef ZCLIP_NATIVE_CRYPTO_SERVICE_H_
#define ZCLIP_NATIVE_CRYPTO_SERVICE_H_

#include <map>
#include <mutex>
#include <optional>
#include <string>

#include "zclip/native/json_util.h"
#include "zclip/native/secret_vault.h"

namespace zclip::native {

/// 成熟密码库的薄封装；设备私钥只存在于本机文件与受控原生内存。
class CryptoService {
 public:
  /// 注入应用私有密钥保管器。
  explicit CryptoService(SecretVault& vault);

  /// 销毁时覆盖缓存的私钥材料。
  ~CryptoService();

  CryptoService(const CryptoService&) = delete;
  CryptoService& operator=(const CryptoService&) = delete;

  /// 读取或按需生成指定用途材料。
  Bytes Material(const std::string& name, bool create, std::size_t count = 32);

  /// 返回本机公开身份与证书指纹。
  Json Identity();

  /// 建立或读取独立管理身份，返回公钥 Base64。
  std::string AdminKey(const std::string& group_id);

  /// 使用设备或管理私钥签名，返回原始签名 Base64。
  std::string Sign(const Bytes& bytes, const std::optional<std::string>& group_id = std::nullopt);

  /// 验证不可信来源的签名；格式错误返回 false。
  bool Verify(const Bytes& bytes, const std::string& signature, const std::string& public_key);

  /// 加密一次内容并为每个目标封装内容密钥。
  Json Seal(const Json& header, const Bytes& header_bytes, const Bytes& plaintext,
            const Json& recipients);

  /// 验证来源与目标绑定后解开内容。
  Bytes Open(const Json& envelope, const std::string& source_signing_key,
             const std::string& own_id);

  /// 返回或创建本机 TLS 证书 DER。
  Bytes CertificateDer();

  /// 返回 TLS 私钥的 PKCS#8 DER 编码。
  Bytes TlsPrivateKeyDer();

  /// 返回 DER 证书 SHA-256 小写十六进制。
  std::string TlsPin();

  /// 使用 ChaCha20-Poly1305 加密，返回 nonce||密文||tag。
  static Bytes Encrypt(const Bytes& key, const Bytes& plaintext, const Bytes& aad);

  /// 验证并解密 ChaCha20-Poly1305 组合密文。
  static Bytes Decrypt(const Bytes& key, const Bytes& combined, const Bytes& aad);

 private:
  /// 读取托管材料或返回空。
  std::optional<Bytes> Cached(const std::string& name);

  /// 生成 P-256 私钥并返回 PKCS#8 DER。
  static Bytes GenerateTlsKey();

  /// 由 TLS 私钥创建自签名证书 DER。
  static Bytes CreateCertificate(const Bytes& private_key);

  SecretVault& vault_;
  std::mutex mutex_;
  std::mutex certificate_mutex_;
  std::map<std::string, Bytes> cache_;
  /// 已加载的本机证书 DER（公开数据），避免重复读取磁盘与校验 ACL。
  std::optional<Bytes> certificate_;
};

}  // namespace zclip::native

#endif  // ZCLIP_NATIVE_CRYPTO_SERVICE_H_
