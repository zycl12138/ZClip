#ifndef ZCLIP_NATIVE_SECRET_VAULT_H_
#define ZCLIP_NATIVE_SECRET_VAULT_H_

#include <filesystem>
#include <memory>
#include <optional>
#include <string>

#include "zclip/native/json_util.h"

namespace zclip::native {

/// 可替换的私有文件边界，单元测试使用内存替身。
class SecretFileAccess {
 public:
  /// 允许测试替身安全销毁。
  virtual ~SecretFileAccess() = default;

  /// 读取私有文件；不存在时返回空。
  virtual std::optional<Bytes> Read(const std::string& name) = 0;

  /// 以不覆盖方式原子创建私有文件。
  virtual void Create(const std::string& name, const Bytes& data) = 0;
};

/// Windows 私有文件访问：保护 DACL、拒绝链接、刷新后不覆盖提交。
class WindowsSecretFiles : public SecretFileAccess {
 public:
  /// 使用应用私有目录创建访问对象。
  explicit WindowsSecretFiles(std::filesystem::path directory);

  /// 读取同用户单链接常规文件。
  std::optional<Bytes> Read(const std::string& name) override;

  /// 创建临时私有文件，刷新后原子提交且拒绝覆盖。
  void Create(const std::string& name, const Bytes& data) override;

 private:
  std::filesystem::path directory_;
};

/// 版本化密钥文件边界，验证用途绑定并拒绝损坏材料。
class SecretVault {
 public:
  /// 注入文件访问实现。
  explicit SecretVault(std::unique_ptr<SecretFileAccess> files);

  /// 读取指定用途材料；不存在时返回空。
  std::optional<Bytes> Read(const std::string& name);

  /// 创建指定用途材料；已有文件拒绝覆盖。
  void Insert(const std::string& name, const Bytes& data);

 private:
  std::unique_ptr<SecretFileAccess> files_;
};

}  // namespace zclip::native

#endif  // ZCLIP_NATIVE_SECRET_VAULT_H_
