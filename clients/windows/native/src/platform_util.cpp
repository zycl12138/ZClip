#include "zclip/native/platform_util.h"

#include <windows.h>

#include <aclapi.h>
#include <knownfolders.h>
#include <objbase.h>
#include <sddl.h>
#include <shlobj.h>

#include <openssl/evp.h>
#include <openssl/rand.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <memory>
#include <vector>

#include "zclip/native/error.h"

namespace zclip::native {
namespace {

/// 释放本地分配的安全描述符或 SID。
struct LocalFreer {
  void operator()(void* value) const {
    if (value != nullptr) LocalFree(value);
  }
};

using LocalPtr = std::unique_ptr<void, LocalFreer>;

/// 读取当前进程用户的 SID 副本。
Bytes CurrentUserSid() {
  HANDLE token = nullptr;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
    Fail(ErrorCode::kSecurity, "无法读取当前进程身份");
  }
  DWORD size = 0;
  GetTokenInformation(token, TokenUser, nullptr, 0, &size);
  std::vector<std::uint8_t> buffer(size);
  if (size == 0 ||
      !GetTokenInformation(token, TokenUser, buffer.data(), size, &size)) {
    CloseHandle(token);
    Fail(ErrorCode::kSecurity, "无法读取当前进程身份");
  }
  CloseHandle(token);
  const auto* user = reinterpret_cast<const TOKEN_USER*>(buffer.data());
  const DWORD sid_size = GetLengthSid(user->User.Sid);
  const auto* start = reinterpret_cast<const std::uint8_t*>(user->User.Sid);
  return Bytes(start, start + sid_size);
}

/// 获取 SYSTEM 的固定 SID。
Bytes SystemSid() {
  PSID sid = nullptr;
  if (!ConvertStringSidToSidW(L"S-1-5-18", &sid)) {
    Fail(ErrorCode::kSecurity, "无法读取系统身份");
  }
  LocalPtr holder(sid);
  const DWORD size = GetLengthSid(sid);
  const auto* start = reinterpret_cast<const std::uint8_t*>(sid);
  return Bytes(start, start + size);
}

/// 校验路径不是重解析点，防止链接绕过私有目录边界。
void RejectReparsePoint(const std::filesystem::path& path) {
  const DWORD attributes = GetFileAttributesW(path.c_str());
  if (attributes == INVALID_FILE_ATTRIBUTES) {
    Fail(ErrorCode::kStorage, "路径不可访问");
  }
  if ((attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
    Fail(ErrorCode::kSecurity, "私有路径不能是链接或重解析点");
  }
}

/// 不跟随链接读取路径句柄信息，并校验类型、重解析点和普通文件的硬链接数。
/// 修改权限前和最终校验都复用这里，保证不会对链接目标授予访问权。
void VerifyPathIdentity(const std::filesystem::path& path, bool directory) {
  RejectReparsePoint(path);
  HANDLE handle = CreateFileW(
      path.c_str(), FILE_READ_ATTRIBUTES,
      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
      FILE_FLAG_OPEN_REPARSE_POINT | (directory ? FILE_FLAG_BACKUP_SEMANTICS : 0),
      nullptr);
  if (handle == INVALID_HANDLE_VALUE) {
    Fail(ErrorCode::kStorage, "无法打开私有路径");
  }
  BY_HANDLE_FILE_INFORMATION info{};
  const bool ready = GetFileInformationByHandle(handle, &info) != 0;
  CloseHandle(handle);
  if (!ready) Fail(ErrorCode::kStorage, "无法读取私有路径信息");
  if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
    Fail(ErrorCode::kSecurity, "私有路径不能是重解析点");
  }
  const bool is_directory = (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
  if (is_directory != directory) Fail(ErrorCode::kSecurity, "私有路径类型不符");
  if (!directory && info.nNumberOfLinks != 1) {
    Fail(ErrorCode::kSecurity, "私有文件不能是硬链接");
  }
}

/// 使用当前用户 SID 构建受保护 DACL，可选目录继承。
void ApplyAcl(const std::filesystem::path& path, bool directory) {
  const Bytes user = CurrentUserSid();
  const Bytes system = SystemSid();
  EXPLICIT_ACCESSW entries[2] = {};
  const DWORD inheritance = directory
                                ? (SUB_CONTAINERS_AND_OBJECTS_INHERIT |
                                   OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE)
                                : NO_INHERITANCE;
  for (int index = 0; index < 2; ++index) {
    entries[index].grfAccessPermissions = GENERIC_ALL;
    entries[index].grfAccessMode = SET_ACCESS;
    entries[index].grfInheritance = inheritance;
    entries[index].Trustee.TrusteeForm = TRUSTEE_IS_SID;
    entries[index].Trustee.TrusteeType = TRUSTEE_IS_USER;
    entries[index].Trustee.ptstrName =
        reinterpret_cast<LPWSTR>(index == 0 ? const_cast<Bytes&>(user).data()
                                            : const_cast<Bytes&>(system).data());
  }
  PACL acl = nullptr;
  if (SetEntriesInAclW(2, entries, nullptr, &acl) != ERROR_SUCCESS) {
    Fail(ErrorCode::kSecurity, "无法构建私有目录访问控制");
  }
  LocalPtr acl_holder(acl);
  const DWORD status = SetNamedSecurityInfoW(
      const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT,
      OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION |
          PROTECTED_DACL_SECURITY_INFORMATION,
      const_cast<Bytes&>(user).data(), nullptr, acl, nullptr);
  if (status != ERROR_SUCCESS) {
    Fail(ErrorCode::kSecurity, "无法应用私有目录访问控制");
  }
}

/// 比较 ACE 中的 SID 是否属于允许的当前用户或 SYSTEM。
bool AllowedSid(PSID sid, const Bytes& user, const Bytes& system) {
  return EqualSid(sid, const_cast<Bytes&>(user).data()) ||
         EqualSid(sid, const_cast<Bytes&>(system).data());
}

/// 校验保护 DACL 仅包含当前用户和 SYSTEM 的允许项。
void VerifyDacl(PACL acl, const Bytes& user, const Bytes& system) {
  if (acl == nullptr) Fail(ErrorCode::kSecurity, "私有路径缺少访问控制");
  ACL_SIZE_INFORMATION info{};
  if (!GetAclInformation(acl, &info, sizeof(info), AclSizeInformation)) {
    Fail(ErrorCode::kSecurity, "无法读取访问控制");
  }
  for (DWORD index = 0; index < info.AceCount; ++index) {
    void* raw = nullptr;
    if (!GetAce(acl, index, &raw)) {
      Fail(ErrorCode::kSecurity, "无法读取访问控制项");
    }
    const auto* header = static_cast<const ACE_HEADER*>(raw);
    if (header->AceType == ACCESS_DENIED_ACE_TYPE) {
      Fail(ErrorCode::kSecurity, "私有路径包含拒绝访问项");
    }
    if (header->AceType != ACCESS_ALLOWED_ACE_TYPE) continue;
    const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(raw);
    if (!AllowedSid(const_cast<PSID>(static_cast<const void*>(&ace->SidStart)),
                    user, system)) {
      Fail(ErrorCode::kSecurity, "私有路径授权了其他账户");
    }
  }
}

}  // namespace

std::filesystem::path DefaultDataRoot() {
  PWSTR path = nullptr;
  if (FAILED(SHGetKnownFolderPath(FOLDERID_LocalAppData, KF_FLAG_CREATE, nullptr,
                                  &path))) {
    Fail(ErrorCode::kStorage, "无法定位本机应用数据目录");
  }
  std::filesystem::path root(path);
  CoTaskMemFree(path);
  return root / L"ZClip" / L"Local-v1";
}

std::filesystem::path DefaultSecretsDirectory() {
  return DefaultDataRoot() / L"Secrets";
}

std::string Utf8FromWide(const std::wstring& value) {
  if (value.empty()) return {};
  const int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
                                       static_cast<int>(value.size()), nullptr, 0,
                                       nullptr, nullptr);
  if (size <= 0) Fail(ErrorCode::kInvalid, "文本编码无效");
  std::string output(static_cast<size_t>(size), '\0');
  WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
                      static_cast<int>(value.size()), output.data(), size, nullptr,
                      nullptr);
  return output;
}

std::wstring WideFromUtf8(const std::string& value) {
  if (value.empty()) return {};
  const int size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
                                       static_cast<int>(value.size()), nullptr, 0);
  if (size <= 0) Fail(ErrorCode::kInvalid, "文本编码无效");
  std::wstring output(static_cast<size_t>(size), L'\0');
  MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
                      static_cast<int>(value.size()), output.data(), size);
  return output;
}

void EnsurePrivateDirectory(const std::filesystem::path& path) {
  std::error_code error;
  std::filesystem::create_directories(path, error);
  if (error) Fail(ErrorCode::kStorage, "无法创建私有目录");
  if (!std::filesystem::is_directory(path, error)) {
    Fail(ErrorCode::kStorage, "私有路径不是目录");
  }
  RejectReparsePoint(path);
  ApplyAcl(path, true);
  VerifyPrivatePath(path, true);
}

void SecurePrivateFile(const std::filesystem::path& path) {
  // 先确认不是链接或硬链接再改权限，避免把访问权授予链接背后的其他文件。
  VerifyPathIdentity(path, false);
  ApplyAcl(path, false);
  VerifyPrivatePath(path, false);
}

void VerifyPrivatePath(const std::filesystem::path& path, bool directory) {
  VerifyPathIdentity(path, directory);

  PSID owner = nullptr;
  PACL dacl = nullptr;
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  if (GetNamedSecurityInfoW(const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT,
                             OWNER_SECURITY_INFORMATION |
                                 DACL_SECURITY_INFORMATION,
                             &owner, nullptr, &dacl, nullptr, &descriptor) !=
      ERROR_SUCCESS) {
    Fail(ErrorCode::kSecurity, "无法读取私有路径访问控制");
  }
  LocalPtr holder(descriptor);
  const Bytes user = CurrentUserSid();
  const Bytes system = SystemSid();
  if (owner == nullptr || !EqualSid(owner, const_cast<Bytes&>(user).data())) {
    Fail(ErrorCode::kSecurity, "私有路径所有者不是当前账户");
  }
  SECURITY_DESCRIPTOR_CONTROL control = 0;
  DWORD revision = 0;
  if (!GetSecurityDescriptorControl(descriptor, &control, &revision) ||
      (control & SE_DACL_PROTECTED) == 0) {
    Fail(ErrorCode::kSecurity, "私有路径未使用保护 DACL");
  }
  VerifyDacl(dacl, user, system);
}

Bytes Sha256(const Bytes& data) {
  Bytes digest(EVP_MAX_MD_SIZE);
  unsigned int length = 0;
  EVP_MD_CTX* context = EVP_MD_CTX_new();
  if (context == nullptr) Fail(ErrorCode::kSecurity, "无法初始化摘要计算");
  const bool ok = EVP_DigestInit_ex(context, EVP_sha256(), nullptr) == 1 &&
                  EVP_DigestUpdate(context, data.data(), data.size()) == 1 &&
                  EVP_DigestFinal_ex(context, digest.data(), &length) == 1;
  EVP_MD_CTX_free(context);
  if (!ok) Fail(ErrorCode::kSecurity, "摘要计算失败");
  digest.resize(length);
  return digest;
}

std::string Sha256Hex(const Bytes& data) { return HexEncode(Sha256(data)); }

Bytes RandomBytes(std::size_t count) {
  if (count == 0 || count > 65536) Fail(ErrorCode::kInvalid, "随机数据长度无效");
  Bytes output(count);
  if (RAND_bytes(output.data(), static_cast<int>(count)) != 1) {
    Fail(ErrorCode::kSecurity, "无法获取系统随机数");
  }
  return output;
}

std::string RandomHex(std::size_t count) {
  return HexEncode(RandomBytes(count));
}

std::string NewId() { return RandomHex(16); }

std::int64_t MonotonicMillis() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

std::int64_t WallClockMillis() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

void WipeBytes(Bytes& bytes) {
  if (!bytes.empty()) {
    OPENSSL_cleanse(bytes.data(), bytes.size());
    bytes.clear();
    bytes.shrink_to_fit();
  }
}

}  // namespace zclip::native
