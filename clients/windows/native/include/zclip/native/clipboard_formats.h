#ifndef ZCLIP_NATIVE_CLIPBOARD_FORMATS_H_
#define ZCLIP_NATIVE_CLIPBOARD_FORMATS_H_

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>

namespace zclip::native {

/// 文本采集与写入的硬上限：4 MiB UTF-8 字节。
constexpr std::size_t kMaximumTextBytes = 4 * 1024 * 1024;

/// 图片采集与写入的硬上限：24 MiB PNG 字节。
constexpr std::size_t kMaximumImageBytes = 24 * 1024 * 1024;

/// 剪贴板文本缓冲的检查结果。
enum class ClipboardTextCheck {
  /// 在上限内找到终止符。
  kValid,
  /// 终止符位于上限之后，属于超限文本而不是读取失败。
  kTooLarge,
  /// 缓冲无效或整个缓冲都没有终止符。
  kInvalid,
};

/// 判断带有有效主机名的完整 HTTP/HTTPS 链接，不修改原始文本。
bool IsHttpLink(const std::wstring& value);

/// 检查以空字符结束的剪贴板文本；有效时通过 length 返回字符数。
/// 仅在上限内未找到终止符时继续扫描剩余缓冲，以区分超限与损坏，不额外分配内存。
ClipboardTextCheck CheckClipboardText(const wchar_t* data, std::size_t byte_size,
                                      std::size_t maximum_units,
                                      std::size_t* length);

/// 有界读取以空字符结束的剪贴板文本，忽略终止符之后的分配余量。
std::wstring DecodeClipboardText(const wchar_t* data, std::size_t byte_size,
                                 std::size_t maximum_units);

/// 将调用方请求的容量钳制到硬上限；非正数返回空表示忽略本次设置。
std::optional<std::size_t> ClampClipboardLimit(std::int64_t requested,
                                               std::size_t maximum);

/// 判断 V4/V5 DIB 是否应按自定义颜色掩码直接转换透明通道。
/// 只有 BI_BITFIELDS，或 BI_RGB 但 RGB 与 Alpha 掩码都明确给出时才使用掩码；
/// 合法 BI_RGB 位图的 RGB 掩码可以为 0，此时交给系统默认布局处理。
bool UsesDibColorMasks(bool bitfields, std::uint32_t red, std::uint32_t green,
                       std::uint32_t blue, std::uint32_t alpha);

}  // namespace zclip::native

#endif  // ZCLIP_NATIVE_CLIPBOARD_FORMATS_H_
