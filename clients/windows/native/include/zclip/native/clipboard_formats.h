#ifndef ZCLIP_NATIVE_CLIPBOARD_FORMATS_H_
#define ZCLIP_NATIVE_CLIPBOARD_FORMATS_H_

#include <cstddef>
#include <string>

namespace zclip::native {

/// 判断带有有效主机名的完整 HTTP/HTTPS 链接，不修改原始文本。
bool IsHttpLink(const std::wstring& value);

/// 有界读取以空字符结束的剪贴板文本，忽略终止符之后的分配余量。
std::wstring DecodeClipboardText(const wchar_t* data, std::size_t byte_size,
                                 std::size_t maximum_units);

}  // namespace zclip::native

#endif  // ZCLIP_NATIVE_CLIPBOARD_FORMATS_H_
