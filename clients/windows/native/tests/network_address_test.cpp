#include "zclip/native/network_address.h"

#include <gtest/gtest.h>

#include "zclip/native/error.h"

namespace zclip::native {

/// IPv4 来源的 mDNS 端口不能作为真实业务连接端口。
TEST(NetworkAddressTest, UsesIpv4SrvPortWithoutChangingDiscoveryAddress) {
  sockaddr_storage source{};
  auto *address = reinterpret_cast<sockaddr_in *>(&source);
  address->sin_family = AF_INET;
  address->sin_port = htons(5353);
  address->sin_addr.s_addr = htonl(0x7f000001);
  const auto result = ServiceAddress(source, sizeof(sockaddr_in), 42123);
  const auto *endpoint = reinterpret_cast<const sockaddr_in *>(&result);
  EXPECT_EQ(ntohs(endpoint->sin_port), 42123);
  EXPECT_EQ(endpoint->sin_addr.s_addr, address->sin_addr.s_addr);
  EXPECT_EQ(ntohs(address->sin_port), 5353);
}

/// IPv6 替换服务端口时保留链路本地地址的网卡作用域。
TEST(NetworkAddressTest, PreservesIpv6ScopeAndAddress) {
  sockaddr_storage source{};
  auto *address = reinterpret_cast<sockaddr_in6 *>(&source);
  address->sin6_family = AF_INET6;
  address->sin6_port = htons(5353);
  address->sin6_scope_id = 7;
  address->sin6_addr.s6_addr[15] = 1;
  const auto result = ServiceAddress(source, sizeof(sockaddr_in6), 49876);
  const auto *endpoint = reinterpret_cast<const sockaddr_in6 *>(&result);
  EXPECT_EQ(ntohs(endpoint->sin6_port), 49876);
  EXPECT_EQ(endpoint->sin6_scope_id, 7u);
  EXPECT_EQ(endpoint->sin6_addr.s6_addr[15], 1);
}

/// 缺少服务端口或地址被截断时不得尝试连接来源端口。
TEST(NetworkAddressTest, RejectsMissingPortAndInvalidAddress) {
  sockaddr_storage source{};
  source.ss_family = AF_INET;
  EXPECT_THROW(ServiceAddress(source, sizeof(sockaddr_in), 0), NativeError);
  EXPECT_THROW(ServiceAddress(source, 2, 42), NativeError);
  source.ss_family = AF_UNSPEC;
  EXPECT_THROW(ServiceAddress(source, sizeof(source), 42), NativeError);
}

}  // namespace zclip::native
