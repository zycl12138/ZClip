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

namespace {

/// 构造 IPv4 套接字地址。
sockaddr_in Ipv4(std::uint32_t host_order, std::uint16_t port) {
  sockaddr_in address{};
  address.sin_family = AF_INET;
  address.sin_port = htons(port);
  address.sin_addr.s_addr = htonl(host_order);
  return address;
}

/// 构造链路本地 IPv6 套接字地址。
sockaddr_in6 LinkLocal(std::uint8_t last, std::uint32_t scope) {
  sockaddr_in6 address{};
  address.sin6_family = AF_INET6;
  address.sin6_addr.s6_addr[0] = 0xfe;
  address.sin6_addr.s6_addr[1] = 0x80;
  address.sin6_addr.s6_addr[15] = last;
  address.sin6_scope_id = scope;
  return address;
}

}  // namespace

/// 服务类型后缀大小写无关并归一化末尾点，实例键保留原始大小写。
TEST(NetworkAddressTest, ExtractsInstanceKeyCaseInsensitively) {
  const std::string service = "_zclip._tcp.local.";
  EXPECT_EQ(ServiceInstanceKey("Device01._zclip._tcp.local.", service), "Device01");
  EXPECT_EQ(ServiceInstanceKey("abc._ZCLIP._TCP.LOCAL", service), "abc");
  EXPECT_EQ(ServiceInstanceKey("abc._zclip._tcp.local..", service), "abc");
  EXPECT_EQ(ServiceInstanceKey("abc._zclip._tcp.local", "_zclip._tcp.local"), "abc");
}

/// 缺少 "." 分隔、实例为空或服务类型不同的名称一律拒绝。
TEST(NetworkAddressTest, RejectsInstanceWithoutSeparatorOrOtherService) {
  const std::string service = "_zclip._tcp.local.";
  EXPECT_EQ(ServiceInstanceKey("abc_zclip._tcp.local.", service), "");
  EXPECT_EQ(ServiceInstanceKey("._zclip._tcp.local.", service), "");
  EXPECT_EQ(ServiceInstanceKey("_zclip._tcp.local.", service), "");
  EXPECT_EQ(ServiceInstanceKey("abc._other._tcp.local.", service), "");
  EXPECT_EQ(ServiceInstanceKey("", service), "");
}

/// DNS 名称归一化只处理 ASCII 大小写与末尾点。
TEST(NetworkAddressTest, NormalizesDnsNames) {
  EXPECT_EQ(NormalizeDnsName("Host-01.Local."), "host-01.local");
  EXPECT_EQ(NormalizeDnsName("a.."), "a");
  EXPECT_EQ(NormalizeDnsName(""), "");
}

/// 双栈报文按族分别记录来源，后到的 IPv6 不会覆盖 IPv4。
TEST(NetworkAddressTest, KeepsDualStackSourcesSeparately) {
  DiscoveredEndpoints endpoints;
  const sockaddr_in ipv4 = Ipv4(0xC0A80102, 5353);
  const sockaddr_in6 ipv6 = LinkLocal(9, 4);
  RecordSourceAddress(endpoints, reinterpret_cast<const sockaddr *>(&ipv4),
                      sizeof(ipv4));
  RecordSourceAddress(endpoints, reinterpret_cast<const sockaddr *>(&ipv6),
                      sizeof(ipv6));
  ASSERT_TRUE(endpoints.source_ipv4.has_value());
  ASSERT_TRUE(endpoints.source_ipv6.has_value());
  EXPECT_EQ(endpoints.source_ipv4->sin_addr.s_addr, ipv4.sin_addr.s_addr);
  EXPECT_EQ(endpoints.source_ipv6->sin6_scope_id, 4u);
  // 截断长度不能写入任何来源。
  DiscoveredEndpoints truncated;
  RecordSourceAddress(truncated, reinterpret_cast<const sockaddr *>(&ipv4), 2);
  RecordSourceAddress(truncated, nullptr, sizeof(ipv4));
  EXPECT_FALSE(truncated.source_ipv4.has_value());
}

/// 连接地址优先使用 A/AAAA 记录，缺失时才回退报文来源。
TEST(NetworkAddressTest, PrefersAddressRecordsOverPacketSource) {
  DiscoveredEndpoints endpoints;
  sockaddr_storage selected{};
  int length = 0;
  EXPECT_FALSE(SelectDiscoveredAddress(endpoints, selected, length));
  EXPECT_EQ(length, 0);

  endpoints.source_ipv6 = LinkLocal(1, 3);
  ASSERT_TRUE(SelectDiscoveredAddress(endpoints, selected, length));
  EXPECT_EQ(selected.ss_family, AF_INET6);
  endpoints.source_ipv4 = Ipv4(0x0A000001, 5353);
  ASSERT_TRUE(SelectDiscoveredAddress(endpoints, selected, length));
  EXPECT_EQ(selected.ss_family, AF_INET);
  endpoints.record_ipv6 = LinkLocal(2, 3);
  ASSERT_TRUE(SelectDiscoveredAddress(endpoints, selected, length));
  EXPECT_EQ(selected.ss_family, AF_INET6);
  EXPECT_EQ(length, static_cast<int>(sizeof(sockaddr_in6)));
  endpoints.record_ipv4 = Ipv4(0xC0A80105, 0);
  ASSERT_TRUE(SelectDiscoveredAddress(endpoints, selected, length));
  EXPECT_EQ(length, static_cast<int>(sizeof(sockaddr_in)));
  EXPECT_EQ(reinterpret_cast<const sockaddr_in *>(&selected)->sin_addr.s_addr,
            htonl(0xC0A80105));
}

/// AAAA 链路本地地址从 IPv6 来源补齐作用域，无法确定时拒绝。
TEST(NetworkAddressTest, ResolvesLinkLocalScopeFromSource) {
  sockaddr_in6 record = LinkLocal(7, 0);
  const sockaddr_in6 source = LinkLocal(8, 12);
  ASSERT_TRUE(ResolveIpv6Scope(record, reinterpret_cast<const sockaddr *>(&source),
                               sizeof(source)));
  EXPECT_EQ(record.sin6_scope_id, 12u);

  sockaddr_in6 unscoped = LinkLocal(7, 0);
  const sockaddr_in ipv4 = Ipv4(0x0A000001, 5353);
  EXPECT_FALSE(ResolveIpv6Scope(unscoped,
                                reinterpret_cast<const sockaddr *>(&ipv4),
                                sizeof(ipv4)));

  // 全局地址不依赖作用域。
  sockaddr_in6 global{};
  global.sin6_family = AF_INET6;
  global.sin6_addr.s6_addr[0] = 0x20;
  global.sin6_addr.s6_addr[15] = 1;
  EXPECT_TRUE(ResolveIpv6Scope(global, nullptr, 0));
}

/// 地址指纹与枚举顺序无关，地址或网卡作用域变化即视为切网。
TEST(NetworkAddressTest, FingerprintDetectsNetworkChanges) {
  const std::vector<sockaddr_in> first{Ipv4(0x0A000001, 0), Ipv4(0xC0A80001, 0)};
  const std::vector<sockaddr_in> reordered{first[1], first[0]};
  const std::vector<sockaddr_in6> ipv6{LinkLocal(1, 5)};
  EXPECT_EQ(AddressFingerprint(first, ipv6), AddressFingerprint(reordered, ipv6));
  const std::vector<sockaddr_in> moved{Ipv4(0x0A000002, 0), first[1]};
  EXPECT_NE(AddressFingerprint(first, ipv6), AddressFingerprint(moved, ipv6));
  EXPECT_NE(AddressFingerprint(first, ipv6),
            AddressFingerprint(first, {LinkLocal(1, 6)}));
  EXPECT_NE(AddressFingerprint(first, ipv6), AddressFingerprint(first, {}));
}

}  // namespace zclip::native
