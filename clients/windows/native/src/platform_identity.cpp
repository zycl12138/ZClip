#include "zclip/native/platform_identity.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <comdef.h>
#include <wbemidl.h>

#include <wrl/client.h>

#include <cstdint>
#include <cstdio>
#include <cwchar>
#include <ctime>
#include <iomanip>
#include <sstream>
#include <string>

#include "zclip/native/error.h"
#include "zclip/native/platform_util.h"

namespace zclip::native {
namespace {

using Microsoft::WRL::ComPtr;

/// 管理 BSTR 生命周期。
class Bstr {
 public:
  /// 从宽字符串分配 BSTR。
  explicit Bstr(const wchar_t* value) : value_(SysAllocString(value)) {
    if (value_ == nullptr) Fail(ErrorCode::kCaptureIdentity, "无法分配系统查询字符串");
  }

  /// 释放 BSTR。
  ~Bstr() {
    if (value_ != nullptr) SysFreeString(value_);
  }

  Bstr(const Bstr&) = delete;
  Bstr& operator=(const Bstr&) = delete;

  /// 返回 BSTR。
  BSTR get() const { return value_; }

 private:
  BSTR value_;
};

/// 读取用户对象名称，窗口站与桌面都使用同一 API。
std::wstring ObjectName(HANDLE object) {
  DWORD size = 0;
  GetUserObjectInformationW(object, UOI_NAME, nullptr, 0, &size);
  if (size < sizeof(wchar_t)) {
    Fail(ErrorCode::kCaptureIdentity, "无法读取窗口站或桌面名称");
  }
  std::wstring value(size / sizeof(wchar_t), L'\0');
  if (!GetUserObjectInformationW(object, UOI_NAME, value.data(), size, &size)) {
    Fail(ErrorCode::kCaptureIdentity, "无法读取窗口站或桌面名称");
  }
  while (!value.empty() && value.back() == L'\0') value.pop_back();
  return value;
}

/// 将 WMI CIM 时间转换为 UTC 秒。
std::int64_t ParseCimTime(const std::wstring& value) {
  std::wstring digits;
  std::size_t index = 0;
  while (index < value.size() && digits.size() < 14) {
    if (value[index] >= L'0' && value[index] <= L'9') {
      digits.push_back(value[index]);
    } else if (!digits.empty()) {
      break;
    }
    ++index;
  }
  if (digits.size() < 14) Fail(ErrorCode::kCaptureIdentity, "系统启动时间格式无效");
  const int year = std::stoi(digits.substr(0, 4));
  const int month = std::stoi(digits.substr(4, 2));
  const int day = std::stoi(digits.substr(6, 2));
  const int hour = std::stoi(digits.substr(8, 2));
  const int minute = std::stoi(digits.substr(10, 2));
  const int second = std::stoi(digits.substr(12, 2));
  while (index < value.size() && value[index] != L'+' && value[index] != L'-') {
    ++index;
  }
  int offset_minutes = 0;
  if (index < value.size()) {
    const int sign = value[index] == L'-' ? -1 : 1;
    ++index;
    int offset = 0;
    while (index < value.size() && value[index] >= L'0' &&
           value[index] <= L'9') {
      offset = offset * 10 + (value[index] - L'0');
      ++index;
    }
    offset_minutes = sign * offset;
  }
  std::tm local{};
  local.tm_year = year - 1900;
  local.tm_mon = month - 1;
  local.tm_mday = day;
  local.tm_hour = hour;
  local.tm_min = minute;
  local.tm_sec = second;
  const std::time_t local_epoch = _mkgmtime(&local);
  if (local_epoch < 0) Fail(ErrorCode::kCaptureIdentity, "系统启动时间换算失败");
  return static_cast<std::int64_t>(local_epoch) - offset_minutes * 60;
}

/// 查询 WMI 上次启动时间。
std::int64_t QueryLastBootTime() {
  ComPtr<IWbemLocator> locator;
  if (FAILED(CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER,
                              IID_PPV_ARGS(&locator)))) {
    Fail(ErrorCode::kCaptureIdentity, "无法连接系统启动信息");
  }
  ComPtr<IWbemServices> services;
  Bstr ns(L"ROOT\\CIMV2");
  if (FAILED(locator->ConnectServer(ns.get(), nullptr, nullptr, nullptr, 0, 0, 0,
                                    &services))) {
    Fail(ErrorCode::kCaptureIdentity, "无法查询系统启动信息");
  }
  if (FAILED(CoSetProxyBlanket(services.Get(), RPC_C_AUTHN_WINNT,
                               RPC_C_AUTHZ_NONE, nullptr, RPC_C_AUTHN_LEVEL_CALL,
                               RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE))) {
    Fail(ErrorCode::kCaptureIdentity, "无法初始化系统启动信息查询");
  }
  Bstr language(L"WQL");
  Bstr query(L"SELECT LastBootUpTime FROM Win32_OperatingSystem");
  ComPtr<IEnumWbemClassObject> enumerator;
  if (FAILED(services->ExecQuery(
          language.get(), query.get(),
          WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, nullptr,
          &enumerator))) {
    Fail(ErrorCode::kCaptureIdentity, "无法读取系统启动时间");
  }
  ComPtr<IWbemClassObject> object;
  ULONG returned = 0;
  if (FAILED(enumerator->Next(WBEM_INFINITE, 1, &object, &returned)) ||
      returned != 1) {
    Fail(ErrorCode::kCaptureIdentity, "系统未返回启动时间");
  }
  VARIANT value;
  VariantInit(&value);
  const HRESULT status = object->Get(L"LastBootUpTime", 0, &value, nullptr, nullptr);
  if (FAILED(status) || value.vt != VT_BSTR || value.bstrVal == nullptr) {
    VariantClear(&value);
    Fail(ErrorCode::kCaptureIdentity, "系统启动时间不可用");
  }
  const std::wstring text(value.bstrVal, SysStringLen(value.bstrVal));
  VariantClear(&value);
  return ParseCimTime(text);
}

/// 读取当前进程令牌的登录身份 LUID。
std::wstring AuthenticationId() {
  HANDLE token = nullptr;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
    Fail(ErrorCode::kCaptureIdentity, "无法读取登录身份");
  }
  TOKEN_STATISTICS statistics{};
  DWORD size = 0;
  const bool ok = GetTokenInformation(token, TokenStatistics, &statistics,
                                      sizeof(statistics), &size) != 0;
  CloseHandle(token);
  if (!ok) Fail(ErrorCode::kCaptureIdentity, "无法读取登录身份");
  wchar_t text[32] = {};
  std::swprintf(text, sizeof(text) / sizeof(text[0]), L"%08lX%08lX",
                static_cast<unsigned long>(statistics.AuthenticationId.HighPart),
                static_cast<unsigned long>(statistics.AuthenticationId.LowPart));
  return text;
}

}  // namespace

std::string SystemBootIdentity() {
  const std::int64_t boot_epoch = QueryLastBootTime();
  const std::wstring authentication = AuthenticationId();
  DWORD session = 0;
  if (!ProcessIdToSessionId(GetCurrentProcessId(), &session)) {
    Fail(ErrorCode::kCaptureIdentity, "无法读取当前会话标识");
  }
  const std::wstring station = ObjectName(GetProcessWindowStation());
  const std::wstring desktop = ObjectName(GetThreadDesktop(GetCurrentThreadId()));
  std::wostringstream combined;
  combined << boot_epoch << L'|' << authentication << L'|' << session << L'|'
           << station << L'|' << desktop;
  return Sha256Hex(StringBytes(Utf8FromWide(combined.str())));
}

}  // namespace zclip::native
