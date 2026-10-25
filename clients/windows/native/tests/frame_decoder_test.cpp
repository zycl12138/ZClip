#include <gtest/gtest.h>

#include <algorithm>
#include <vector>

#include "zclip/native/error.h"
#include "zclip/native/frame_decoder.h"

namespace {

using zclip::native::Bytes;
using zclip::native::FrameDecoder;

/// 生成指定长度的顺序字节。
Bytes Pattern(std::size_t size, std::uint8_t seed = 0) {
  Bytes data(size);
  for (std::size_t index = 0; index < size; ++index) {
    data[index] = static_cast<std::uint8_t>((seed + index) & 0xFF);
  }
  return data;
}

}  // namespace

/// 验证帧编码、任意分片和非法长度阻断。
TEST(FrameDecoderTest, DecodesFramesAcrossChunks) {
  const Bytes first = Pattern(70000, 1);
  const Bytes second = Pattern(100, 2);
  Bytes stream = FrameDecoder::Encode(first);
  const Bytes encoded_second = FrameDecoder::Encode(second);
  stream.insert(stream.end(), encoded_second.begin(), encoded_second.end());

  FrameDecoder decoder;
  std::vector<Bytes> frames;
  for (std::size_t offset = 0; offset < stream.size(); offset += 65536) {
    const std::size_t end = std::min(offset + 65536, stream.size());
    const auto batch = decoder.Append(stream.data() + offset, end - offset);
    frames.insert(frames.end(), batch.begin(), batch.end());
  }
  ASSERT_EQ(frames.size(), 2u);
  EXPECT_TRUE(frames[0] == first);
  EXPECT_TRUE(frames[1] == second);
  EXPECT_EQ(decoder.buffered(), 0u);
}

/// 零长度、超限长度和超大分片均被拒绝。
TEST(FrameDecoderTest, RejectsInvalidLengths) {
  const std::uint8_t zero[4] = {0, 0, 0, 0};
  FrameDecoder decoder;
  EXPECT_THROW(decoder.Append(zero, 4), zclip::native::NativeError);

  const std::uint8_t oversized[4] = {0x03, 0x00, 0x00, 0x01};
  EXPECT_THROW(decoder.Append(oversized, 4), zclip::native::NativeError);

  const Bytes chunk(65537, 0);
  EXPECT_THROW(decoder.Append(chunk.data(), chunk.size()),
               zclip::native::NativeError);
}

/// 空消息和超过协议上限的消息不能编码。
TEST(FrameDecoderTest, RejectsInvalidEncoding) {
  EXPECT_THROW(FrameDecoder::Encode(Bytes{}), zclip::native::NativeError);
  EXPECT_THROW(FrameDecoder::Encode(Bytes(48 * 1024 * 1024 + 1)),
               zclip::native::NativeError);
}
