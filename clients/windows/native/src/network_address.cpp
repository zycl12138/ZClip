#include "zclip/native/network_address.h"

#include "zclip/native/error.h"

namespace zclip::native {

sockaddr_storage ServiceAddress(const sockaddr_storage &source, int length,
                                std::uint16_t port) {
  if (port == 0) Fail(ErrorCode::kNetwork, "设备尚未发布有效服务端口");
  sockaddr_storage result = source;
  if (source.ss_family == AF_INET && length == sizeof(sockaddr_in)) {
    reinterpret_cast<sockaddr_in *>(&result)->sin_port = htons(port);
  } else if (source.ss_family == AF_INET6 && length == sizeof(sockaddr_in6)) {
    reinterpret_cast<sockaddr_in6 *>(&result)->sin6_port = htons(port);
  } else {
    Fail(ErrorCode::kNetwork, "设备服务地址无效");
  }
  return result;
}

}  // namespace zclip::native
