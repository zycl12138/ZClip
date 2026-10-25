#ifndef ZCLIP_NATIVE_FRAME_DECODER_H_
#define ZCLIP_NATIVE_FRAME_DECODER_H_

#include <cstddef>
#include <cstdint>
#include <vector>

#include "zclip/native/json_util.h"

namespace zclip::native {

/// 有界的四字节大端长度前缀解码器，支持任意 TCP 分片。
class FrameDecoder {
 public:
  /// 单帧最大字节数，与协议 v1 一致。
  static constexpr std::size_t kMaximumFrame = 48 * 1024 * 1024;

  /// 单次接收块最大字节数。
  static constexpr std::size_t kMaximumChunk = 64 * 1024;

  /// 创建空解码器。
  FrameDecoder() = default;

  /// 追加一个接收块并提取完整帧；长度非法时抛出受控错误。
  std::vector<Bytes> Append(const std::uint8_t* data, std::size_t size);

  /// 返回尚未组成完整帧的缓冲字节数。
  std::size_t buffered() const { return buffer_.size(); }

  /// 为有效消息添加四字节大端长度前缀。
  static Bytes Encode(const Bytes& message);

 private:
  Bytes buffer_;
};

}  // namespace zclip::native

#endif  // ZCLIP_NATIVE_FRAME_DECODER_H_
