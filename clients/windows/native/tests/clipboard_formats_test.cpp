#include "zclip/native/clipboard_formats.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <optional>

#include "zclip/native/error.h"

namespace zclip::native {

/// Windows 分配余量中的非零字符不能被当成剪贴板正文。
TEST(ClipboardFormatsTest, StopsTextAtFirstTerminator) {
  const wchar_t data[] = {L'中', L'文', L'\0', L'x', L'y'};
  EXPECT_EQ(DecodeClipboardText(data, sizeof(data), 2), L"中文");
  EXPECT_EQ(DecodeClipboardText(data + 2, sizeof(wchar_t), 0), L"");
}

/// 未终止和超过字符上限的文本在分配完整字符串之前拒绝。
TEST(ClipboardFormatsTest, RejectsUnterminatedAndOversizedText) {
  const wchar_t data[] = {L'a', L'b', L'c', L'\0'};
  EXPECT_THROW(DecodeClipboardText(data, sizeof(data), 2), NativeError);
  EXPECT_THROW(DecodeClipboardText(data, sizeof(data) - sizeof(wchar_t), 8),
               NativeError);
  EXPECT_EQ(DecodeClipboardText(data, sizeof(data), 3), L"abc");
}

/// 空指针和被截断的 UTF-16 字节不进入解码流程。
TEST(ClipboardFormatsTest, RejectsInvalidTextBuffer) {
  const wchar_t data[] = L"a";
  EXPECT_THROW(DecodeClipboardText(nullptr, sizeof(data), 8), NativeError);
  EXPECT_THROW(DecodeClipboardText(data, 1, 8), NativeError);
  EXPECT_THROW(DecodeClipboardText(data, sizeof(data) - 1, 8), NativeError);
}

/// 空主机、相对链接、文件与带空白的文字必须保持文本类型。
TEST(ClipboardFormatsTest, RejectsMissingHostAndNonHttpText) {
  for (const auto *value :
       {L"", L"https://", L"http://", L"https:///path", L"https://?query",
        L"https://#fragment", L"/path", L"file:///C:/a",
        L"https://example.com some text"}) {
    EXPECT_FALSE(IsHttpLink(value));
  }
}

/// 正常链接兼容大小写、端口、IPv6、中文与查询参数。
TEST(ClipboardFormatsTest, RecognizesHttpHostsWithoutChangingText) {
  for (const auto *value :
       {L"https://example.com", L"HTTP://localhost:8080/a",
        L"https://[::1]:8443/a?q=1#part", L"https://例子.测试/路径"}) {
    EXPECT_TRUE(IsHttpLink(value));
  }
}

/// 终止符位于上限之后时识别为超限文本，而不是读取失败。
TEST(ClipboardFormatsTest, DistinguishesOversizedFromInvalidText) {
  const wchar_t oversized[] = {L'a', L'b', L'c', L'd', L'\0', L'x'};
  std::size_t length = 99;
  EXPECT_EQ(CheckClipboardText(oversized, sizeof(oversized), 2, &length),
            ClipboardTextCheck::kTooLarge);
  EXPECT_EQ(length, 99u);
  const wchar_t unterminated[] = {L'a', L'b', L'c', L'd'};
  EXPECT_EQ(CheckClipboardText(unterminated, sizeof(unterminated), 2, &length),
            ClipboardTextCheck::kInvalid);
  EXPECT_EQ(CheckClipboardText(unterminated, sizeof(unterminated), 8, &length),
            ClipboardTextCheck::kInvalid);
  EXPECT_EQ(CheckClipboardText(nullptr, 8, 2, &length),
            ClipboardTextCheck::kInvalid);
  EXPECT_EQ(CheckClipboardText(oversized, 3, 2, &length),
            ClipboardTextCheck::kInvalid);
}

/// 上限内的文本返回真实长度，恰好等于上限也算有效。
TEST(ClipboardFormatsTest, ReportsTextLengthWithinLimit) {
  const wchar_t data[] = {L'a', L'b', L'\0', L'z'};
  std::size_t length = 0;
  EXPECT_EQ(CheckClipboardText(data, sizeof(data), 2, &length),
            ClipboardTextCheck::kValid);
  EXPECT_EQ(length, 2u);
  EXPECT_EQ(CheckClipboardText(data, sizeof(data), 1, &length),
            ClipboardTextCheck::kTooLarge);
  EXPECT_EQ(CheckClipboardText(data, sizeof(data), 2, nullptr),
            ClipboardTextCheck::kValid);
}

/// 容量设置被钳制在 4 MiB 文本与 24 MiB 图片硬上限内，非正数忽略。
TEST(ClipboardFormatsTest, ClampsLimitsToHardMaximum) {
  EXPECT_EQ(kMaximumTextBytes, 4u * 1024 * 1024);
  EXPECT_EQ(kMaximumImageBytes, 24u * 1024 * 1024);
  EXPECT_EQ(ClampClipboardLimit(1024, kMaximumTextBytes), std::optional<std::size_t>(1024));
  EXPECT_EQ(ClampClipboardLimit(64LL * 1024 * 1024, kMaximumTextBytes),
            std::optional<std::size_t>(kMaximumTextBytes));
  EXPECT_EQ(ClampClipboardLimit(1LL << 40, kMaximumImageBytes),
            std::optional<std::size_t>(kMaximumImageBytes));
  EXPECT_EQ(ClampClipboardLimit(static_cast<std::int64_t>(kMaximumImageBytes),
                                kMaximumImageBytes),
            std::optional<std::size_t>(kMaximumImageBytes));
  EXPECT_FALSE(ClampClipboardLimit(0, kMaximumTextBytes).has_value());
  EXPECT_FALSE(ClampClipboardLimit(-5, kMaximumTextBytes).has_value());
}

/// BI_RGB 的 V4/V5 头 RGB 掩码为 0 时不走自定义掩码，BI_BITFIELDS 或完整掩码才走。
TEST(ClipboardFormatsTest, UsesColorMasksOnlyWhenDeclared) {
  EXPECT_FALSE(UsesDibColorMasks(false, 0, 0, 0, 0xFF000000));
  EXPECT_FALSE(UsesDibColorMasks(false, 0x00FF0000, 0, 0x000000FF, 0xFF000000));
  EXPECT_TRUE(UsesDibColorMasks(false, 0x00FF0000, 0x0000FF00, 0x000000FF,
                                0xFF000000));
  EXPECT_TRUE(UsesDibColorMasks(true, 0x00FF0000, 0x0000FF00, 0x000000FF,
                                0xFF000000));
  EXPECT_FALSE(UsesDibColorMasks(true, 0x00FF0000, 0x0000FF00, 0x000000FF, 0));
}

}  // namespace zclip::native
