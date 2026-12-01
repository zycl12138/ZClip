#ifndef ZCLIP_NATIVE_PLATFORM_UTIL_H_
#define ZCLIP_NATIVE_PLATFORM_UTIL_H_

#include <cstdint>
#include <filesystem>
#include <string>

#include "zclip/native/json_util.h"

namespace zclip::native {

/// 返回 `%LOCALAPPDATA%\ZClip\Local-v1` 数据目录。
std::filesystem::path DefaultDataRoot();

/// 返回私有密钥目录。
std::filesystem::path DefaultSecretsDirectory();

/// 将 UTF-16 转换为 UTF-8。
std::string Utf8FromWide(const std::wstring& value);

/// 将 UTF-8 转换为 UTF-16。
std::wstring WideFromUtf8(const std::string& value);

/// 创建受保护目录：所有者当前用户，保护 DACL 仅授权当前用户和 SYSTEM。
void EnsurePrivateDirectory(const std::filesystem::path& path);

/// 为已存在文件设置仅当前用户和 SYSTEM 的保护 DACL。
void SecurePrivateFile(const std::filesystem::path& path);

/// 校验路径所有者、DACL、重解析点和文件类型；失败关闭。
void VerifyPrivatePath(const std::filesystem::path& path, bool directory);

/// 计算 SHA-256 原始摘要。
Bytes Sha256(const Bytes& data);

/// 计算 SHA-256 小写十六进制摘要。
std::string Sha256Hex(const Bytes& data);

/// 生成加密安全的随机字节。
Bytes RandomBytes(std::size_t count);

/// 生成随机十六进制标识。
std::string RandomHex(std::size_t count);

/// 使用系统不透明随机源生成 UUID 风格操作标识。
std::string NewId();

/// 返回进程启动后单调递增的毫秒数。
std::int64_t MonotonicMillis();

/// 返回墙上时钟毫秒数。
std::int64_t WallClockMillis();

/// 覆盖敏感内存后释放。
void WipeBytes(Bytes& bytes);

/// 作用域结束时清零敏感缓冲，覆盖正常返回与异常路径。
class ScopedWipe {
 public:
  /// 绑定需要清零的缓冲。
  explicit ScopedWipe(Bytes& bytes) : bytes_(bytes) {}

  /// 离开作用域时覆盖并释放缓冲。
  ~ScopedWipe() { WipeBytes(bytes_); }

  ScopedWipe(const ScopedWipe&) = delete;
  ScopedWipe& operator=(const ScopedWipe&) = delete;

 private:
  Bytes& bytes_;
};

}  // namespace zclip::native

#endif  // ZCLIP_NATIVE_PLATFORM_UTIL_H_
