#include "zclip/native/clipboard_formats.h"

#include <windows.h>
#include <winhttp.h>

#include <algorithm>
#include <cwctype>
#include <limits>

#include "zclip/native/error.h"

namespace zclip::native {

std::wstring DecodeClipboardText(const wchar_t* data, std::size_t byte_size,
                                 std::size_t maximum_units) {
  if (data == nullptr || byte_size < sizeof(wchar_t) ||
      byte_size % sizeof(wchar_t) != 0) {
    Fail(ErrorCode::kInvalid, "剪贴板文本格式无效");
  }
  const std::size_t units = byte_size / sizeof(wchar_t);
  const std::size_t scanned = maximum_units < units ? maximum_units + 1 : units;
  const auto* end = std::find(data, data + scanned, L'\0');
  if (end == data + scanned) {
    Fail(ErrorCode::kInvalid, "剪贴板文本未终止或超过当前限制");
  }
  return std::wstring(data, end);
}

bool IsHttpLink(const std::wstring& value) {
  if (value.empty() || value.size() > std::numeric_limits<DWORD>::max()) {
    return false;
  }
  for (const wchar_t character : value) {
    if (iswspace(character) || iswcntrl(character)) return false;
  }
  URL_COMPONENTS parts{};
  parts.dwStructSize = sizeof(parts);
  parts.dwHostNameLength = static_cast<DWORD>(-1);
  if (!WinHttpCrackUrl(value.c_str(), static_cast<DWORD>(value.size()), 0,
                       &parts)) {
    return false;
  }
  return (parts.nScheme == INTERNET_SCHEME_HTTP ||
          parts.nScheme == INTERNET_SCHEME_HTTPS) &&
         parts.dwHostNameLength > 0;
}

}  // namespace zclip::native
