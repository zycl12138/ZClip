#include "zclip/native/secret_vault.h"

#include <windows.h>

#include <algorithm>
#include <utility>

#include "zclip/native/error.h"
#include "zclip/native/platform_util.h"

namespace zclip::native {
namespace {

/// 读取文件全部内容，超限或短读均失败。
Bytes ReadAll(HANDLE handle, std::size_t maximum) {
  LARGE_INTEGER size{};
  if (!GetFileSizeEx(handle, &size) || size.QuadPart <= 0 ||
      static_cast<std::uint64_t>(size.QuadPart) > maximum) {
    Fail(ErrorCode::kStorage, "私有文件大小无效");
  }
  Bytes data(static_cast<std::size_t>(size.QuadPart));
  std::size_t offset = 0;
  while (offset < data.size()) {
    DWORD read = 0;
    const DWORD request = static_cast<DWORD>(
        std::min<std::size_t>(data.size() - offset, 1024 * 1024));
    if (!ReadFile(handle, data.data() + offset, request, &read, nullptr) || read == 0) {
      Fail(ErrorCode::kStorage, "读取私有文件失败");
    }
    offset += read;
  }
  return data;
}

/// 写入全部字节并刷新到磁盘。
void WriteAll(HANDLE handle, const Bytes& data) {
  std::size_t offset = 0;
  while (offset < data.size()) {
    DWORD written = 0;
    const DWORD request = static_cast<DWORD>(
        std::min<std::size_t>(data.size() - offset, 1024 * 1024));
    if (!WriteFile(handle, data.data() + offset, request, &written, nullptr) ||
        written == 0) {
      Fail(ErrorCode::kStorage, "写入私有文件失败");
    }
    offset += written;
  }
  if (!FlushFileBuffers(handle)) Fail(ErrorCode::kStorage, "刷新私有文件失败");
}

/// 校验文件用途名称不含路径分隔符。
void ValidateName(const std::string& name) {
  if (name.empty() || name.size() > 128 ||
      name.find('/') != std::string::npos || name.find('\\') != std::string::npos ||
      name.find("..") != std::string::npos) {
    Fail(ErrorCode::kInvalid, "密钥用途名称无效");
  }
}

}  // namespace

WindowsSecretFiles::WindowsSecretFiles(std::filesystem::path directory)
    : directory_(std::move(directory)) {
  EnsurePrivateDirectory(directory_);
}

std::optional<Bytes> WindowsSecretFiles::Read(const std::string& name) {
  ValidateName(name);
  const auto path = directory_ / WideFromUtf8(name);
  if (GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES) {
    const DWORD error = GetLastError();
    if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) {
      return std::nullopt;
    }
    Fail(ErrorCode::kStorage, "无法读取私有文件状态");
  }
  VerifyPrivatePath(path, false);
  HANDLE handle =
      CreateFileW(path.c_str(), GENERIC_READ,
                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                  OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
  if (handle == INVALID_HANDLE_VALUE) {
    const DWORD error = GetLastError();
    if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) {
      return std::nullopt;
    }
    Fail(ErrorCode::kStorage, "无法打开私有文件");
  }
  try {
    Bytes data = ReadAll(handle, 65536);
    CloseHandle(handle);
    return data;
  } catch (...) {
    CloseHandle(handle);
    throw;
  }
}

void WindowsSecretFiles::Create(const std::string& name, const Bytes& data) {
  ValidateName(name);
  const auto final_path = directory_ / WideFromUtf8(name);
  const std::wstring temporary_name = L".tmp-" + WideFromUtf8(NewId());
  const auto temporary_path = directory_ / temporary_name;
  HANDLE handle =
      CreateFileW(temporary_path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                  FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
  if (handle == INVALID_HANDLE_VALUE) {
    Fail(ErrorCode::kStorage, "无法创建私有临时文件");
  }
  bool committed = false;
  try {
    CloseHandle(handle);
    handle = INVALID_HANDLE_VALUE;
    SecurePrivateFile(temporary_path);
    handle = CreateFileW(temporary_path.c_str(), GENERIC_WRITE, 0, nullptr,
                         OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
      Fail(ErrorCode::kStorage, "无法写入私有临时文件");
    }
    WriteAll(handle, data);
    CloseHandle(handle);
    handle = INVALID_HANDLE_VALUE;
    // 不带 REPLACE_EXISTING 的原子移动保证任何既有身份都不会被覆盖。
    if (!MoveFileExW(temporary_path.c_str(), final_path.c_str(),
                     MOVEFILE_WRITE_THROUGH)) {
      Fail(ErrorCode::kSecurity, "私有材料已存在或无法提交");
    }
    committed = true;
    VerifyPrivatePath(final_path, false);
  } catch (...) {
    if (handle != INVALID_HANDLE_VALUE) CloseHandle(handle);
    if (!committed) DeleteFileW(temporary_path.c_str());
    throw;
  }
}

SecretVault::SecretVault(std::unique_ptr<SecretFileAccess> files)
    : files_(std::move(files)) {}

std::optional<Bytes> SecretVault::Read(const std::string& name) {
  ValidateName(name);
  const std::string file_name = Sha256Hex(StringBytes(name));
  const auto encoded = files_->Read(file_name);
  if (!encoded.has_value()) return std::nullopt;
  Json value = ParseJsonObject(BytesString(*encoded));
  if (!value.contains("version") || !value["version"].is_number_integer() ||
      value["version"].get<int>() != 1 || !value.contains("name") ||
      !value["name"].is_string() || value["name"].get<std::string>() != name ||
      !value.contains("bytes") || !value["bytes"].is_string()) {
    Fail(ErrorCode::kSecurity, "密钥文件格式或用途绑定无效");
  }
  Bytes bytes = Base64Decode(value["bytes"].get<std::string>());
  if (bytes.empty() || bytes.size() > 32768) {
    Fail(ErrorCode::kSecurity, "密钥材料大小无效");
  }
  return bytes;
}

void SecretVault::Insert(const std::string& name, const Bytes& data) {
  ValidateName(name);
  if (data.empty() || data.size() > 32768) {
    Fail(ErrorCode::kInvalid, "密钥材料大小无效");
  }
  const Json value = {
      {"version", 1},
      {"name", name},
      {"bytes", Base64Encode(data)},
  };
  const std::string encoded = StableJson(value);
  files_->Create(Sha256Hex(StringBytes(name)), StringBytes(encoded));
}

}  // namespace zclip::native
