#include "zclip/native/frame_decoder.h"

#include <algorithm>
#include <limits>

#include "zclip/native/error.h"

namespace zclip::native {

std::vector<Bytes> FrameDecoder::Append(const std::uint8_t* data, std::size_t size) {
  if (data == nullptr || size == 0 || size > kMaximumChunk ||
      buffer_.size() + size > kMaximumFrame + kMaximumChunk + 4) {
    Fail(ErrorCode::kInvalid, "协议接收块无效或超限");
  }
  buffer_.insert(buffer_.end(), data, data + size);
  std::vector<Bytes> frames;
  std::size_t consumed = 0;
  while (buffer_.size() - consumed >= 4) {
    const std::size_t length =
        (static_cast<std::size_t>(buffer_[consumed]) << 24) |
        (static_cast<std::size_t>(buffer_[consumed + 1]) << 16) |
        (static_cast<std::size_t>(buffer_[consumed + 2]) << 8) |
        static_cast<std::size_t>(buffer_[consumed + 3]);
    if (length == 0 || length > kMaximumFrame) {
      Fail(ErrorCode::kInvalid, "协议帧长度无效");
    }
    if (buffer_.size() - consumed < length + 4) break;
    frames.emplace_back(buffer_.begin() + static_cast<std::ptrdiff_t>(consumed + 4),
                        buffer_.begin() +
                            static_cast<std::ptrdiff_t>(consumed + 4 + length));
    consumed += length + 4;
  }
  if (consumed > 0) {
    buffer_.erase(buffer_.begin(),
                  buffer_.begin() + static_cast<std::ptrdiff_t>(consumed));
  }
  return frames;
}

Bytes FrameDecoder::Encode(const Bytes& message) {
  if (message.empty() || message.size() > kMaximumFrame) {
    Fail(ErrorCode::kInvalid, "协议消息大小无效");
  }
  const std::uint32_t length = static_cast<std::uint32_t>(message.size());
  Bytes frame;
  frame.reserve(message.size() + 4);
  frame.push_back(static_cast<std::uint8_t>((length >> 24) & 0xFF));
  frame.push_back(static_cast<std::uint8_t>((length >> 16) & 0xFF));
  frame.push_back(static_cast<std::uint8_t>((length >> 8) & 0xFF));
  frame.push_back(static_cast<std::uint8_t>(length & 0xFF));
  frame.insert(frame.end(), message.begin(), message.end());
  return frame;
}

}  // namespace zclip::native
