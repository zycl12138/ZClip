#ifndef ZCLIP_NATIVE_NETWORK_ADDRESS_H_
#define ZCLIP_NATIVE_NETWORK_ADDRESS_H_

#include <winsock2.h>
#include <ws2tcpip.h>

#include <cstdint>

namespace zclip::native {

/// 将发现来源地址与 SRV 服务端口组合，保留 IPv6 网卡作用域。
sockaddr_storage ServiceAddress(const sockaddr_storage &source, int length,
                                std::uint16_t port);

}  // namespace zclip::native

#endif  // ZCLIP_NATIVE_NETWORK_ADDRESS_H_
