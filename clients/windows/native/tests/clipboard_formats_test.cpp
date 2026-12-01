#include "zclip/native/clipboard_formats.h"

#include <gtest/gtest.h>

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

}  // namespace zclip::native
