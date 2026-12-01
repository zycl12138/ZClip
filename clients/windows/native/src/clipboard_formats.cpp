#include "zclip/native/clipboard_formats.h"

#include <windows.h>
#include <winhttp.h>

#include <algorithm>
#include <cwctype>
#include <limits>

#include "zclip/native/error.h"

namespace zclip::native {

ClipboardTextCheck CheckClipboardText(const wchar_t* data, std::size_t byte_size,
                                      std::size_t maximum_units,
                                      std::size_t* length) {
  if (data == nullptr || byte_size < sizeof(wchar_t) ||
      byte_size % sizeof(wchar_t) != 0) {
    return ClipboardTextCheck::kInvalid;
  }
  const std::size_t units = byte_size / sizeof(wchar_t);
  const std::size_t scanned = maximum_units < units ? maximum_units + 1 : units;
  const auto* end = std::find(data, data + scanned, L'\0');
  if (end != data + scanned) {
    if (length != nullptr) *length = static_cast<std::size_t>(end - data);
    return ClipboardTextCheck::kValid;
  }
  if (scanned == units) return ClipboardTextCheck::kInvalid;
  // 上限内没有终止符时只扫描剩余部分：找到即为超限文本，否则缓冲未终止。
  const auto* tail = std::find(data + scanned, data + units, L'\0');
  return tail == data + units ? ClipboardTextCheck::kInvalid
                              : ClipboardTextCheck::kTooLarge;
}

std::wstring DecodeClipboardText(const wchar_t* data, std::size_t byte_size,
                                 std::size_t maximum_units) {
  if (data == nullptr || byte_size < sizeof(wchar_t) ||
      byte_size % sizeof(wchar_t) != 0) {
    Fail(ErrorCode::kInvalid, "剪贴板文本格式无效");
  }
  std::size_t length = 0;
  if (CheckClipboardText(data, byte_size, maximum_units, &length) !=
      ClipboardTextCheck::kValid) {
    Fail(ErrorCode::kInvalid, "剪贴板文本未终止或超过当前限制");
  }
  return std::wstring(data, data + length);
}

std::optional<std::size_t> ClampClipboardLimit(std::int64_t requested,
                                               std::size_t maximum) {
  if (requested <= 0) return std::nullopt;
  const auto value = static_cast<std::uint64_t>(requested);
  return value > maximum ? maximum : static_cast<std::size_t>(value);
}

bool UsesDibColorMasks(bool bitfields, std::uint32_t red, std::uint32_t green,
                       std::uint32_t blue, std::uint32_t alpha) {
  if (alpha == 0) return false;
  return bitfields || (red != 0 && green != 0 && blue != 0);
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
