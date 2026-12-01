#ifndef ZCLIP_NATIVE_NETWORK_ADDRESS_H_
#define ZCLIP_NATIVE_NETWORK_ADDRESS_H_

#include <winsock2.h>
#include <ws2tcpip.h>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace zclip::native {

/// 将发现来源地址与 SRV 服务端口组合，保留 IPv6 网卡作用域。
sockaddr_storage ServiceAddress(const sockaddr_storage &source, int length,
                                std::uint16_t port);

/// 归一化 DNS 名称：去掉末尾点并转为 ASCII 小写，用于大小写无关比较。
std::string NormalizeDnsName(const std::string &name);

/// 从完整实例名提取实例键：服务类型后缀大小写无关、忽略末尾点，
/// 且实例键与服务类型之间必须由 "." 分隔；不匹配时返回空串。
std::string ServiceInstanceKey(const std::string &full_name,
                               const std::string &service_type);

/// 一个发现候选的地址来源；记录地址来自 A/AAAA，来源地址来自 UDP 报文。
struct DiscoveredEndpoints {
  /// A 记录给出的 IPv4 地址。
  std::optional<sockaddr_in> record_ipv4;
  /// AAAA 记录给出的 IPv6 地址（链路本地已补齐作用域）。
  std::optional<sockaddr_in6> record_ipv6;
  /// IPv4 报文来源地址，仅作兜底。
  std::optional<sockaddr_in> source_ipv4;
  /// IPv6 报文来源地址，仅作兜底。
  std::optional<sockaddr_in6> source_ipv6;
};

/// 按地址族记录 UDP 来源，双栈报文分别保存而不互相覆写。
void RecordSourceAddress(DiscoveredEndpoints &endpoints, const sockaddr *from,
                         std::size_t length);

/// 为 AAAA 记录补齐链路本地作用域；作用域无法从来源确定时返回 false。
bool ResolveIpv6Scope(sockaddr_in6 &address, const sockaddr *from,
                      std::size_t length);

/// 选择连接地址：A 记录、AAAA 记录、IPv4 来源、IPv6 来源依次兜底。
bool SelectDiscoveredAddress(const DiscoveredEndpoints &endpoints,
                             sockaddr_storage &address, int &length);

/// 生成与顺序无关的本机网卡地址指纹，用于判断是否切换网络。
std::vector<std::string> AddressFingerprint(
    const std::vector<sockaddr_in> &ipv4,
    const std::vector<sockaddr_in6> &ipv6);

}  // namespace zclip::native

#endif  // ZCLIP_NATIVE_NETWORK_ADDRESS_H_
