#include "zclip/native/network_address.h"

#include <algorithm>
#include <cstring>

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

std::string NormalizeDnsName(const std::string &name) {
  std::string value = name;
  while (!value.empty() && value.back() == '.') value.pop_back();
  // DNS 标签只按 ASCII 比较大小写，非 ASCII 字节保持原样。
  for (char &character : value) {
    if (character >= 'A' && character <= 'Z') {
      character = static_cast<char>(character - 'A' + 'a');
    }
  }
  return value;
}

std::string ServiceInstanceKey(const std::string &full_name,
                               const std::string &service_type) {
  std::string value = full_name;
  while (!value.empty() && value.back() == '.') value.pop_back();
  const std::string suffix = "." + NormalizeDnsName(service_type);
  if (suffix.size() <= 1 || value.size() <= suffix.size()) return {};
  const std::size_t split = value.size() - suffix.size();
  if (NormalizeDnsName(value.substr(split)) != suffix) return {};
  // 实例键保留原始大小写，便于与成员标识精确对应。
  return value.substr(0, split);
}

void RecordSourceAddress(DiscoveredEndpoints &endpoints, const sockaddr *from,
                         std::size_t length) {
  if (from == nullptr) return;
  if (from->sa_family == AF_INET && length == sizeof(sockaddr_in)) {
    sockaddr_in address{};
    std::memcpy(&address, from, sizeof(address));
    endpoints.source_ipv4 = address;
  } else if (from->sa_family == AF_INET6 && length == sizeof(sockaddr_in6)) {
    sockaddr_in6 address{};
    std::memcpy(&address, from, sizeof(address));
    endpoints.source_ipv6 = address;
  }
}

bool ResolveIpv6Scope(sockaddr_in6 &address, const sockaddr *from,
                      std::size_t length) {
  if (!IN6_IS_ADDR_LINKLOCAL(&address.sin6_addr)) return true;
  if (address.sin6_scope_id != 0) return true;
  if (from == nullptr || from->sa_family != AF_INET6 ||
      length != sizeof(sockaddr_in6)) {
    return false;
  }
  // 链路本地地址只能沿收到报文的网卡连接，作用域取自 IPv6 来源。
  sockaddr_in6 source{};
  std::memcpy(&source, from, sizeof(source));
  if (source.sin6_scope_id == 0) return false;
  address.sin6_scope_id = source.sin6_scope_id;
  return true;
}

bool SelectDiscoveredAddress(const DiscoveredEndpoints &endpoints,
                             sockaddr_storage &address, int &length) {
  address = sockaddr_storage{};
  const auto assign = [&address, &length](const auto &value) {
    std::memcpy(&address, &value, sizeof(value));
    length = static_cast<int>(sizeof(value));
    return true;
  };
  if (endpoints.record_ipv4.has_value()) return assign(*endpoints.record_ipv4);
  if (endpoints.record_ipv6.has_value()) return assign(*endpoints.record_ipv6);
  if (endpoints.source_ipv4.has_value()) return assign(*endpoints.source_ipv4);
  if (endpoints.source_ipv6.has_value()) return assign(*endpoints.source_ipv6);
  length = 0;
  return false;
}

std::vector<std::string> AddressFingerprint(
    const std::vector<sockaddr_in> &ipv4,
    const std::vector<sockaddr_in6> &ipv6) {
  std::vector<std::string> result;
  result.reserve(ipv4.size() + ipv6.size());
  for (const auto &address : ipv4) {
    const auto *bytes = reinterpret_cast<const char *>(&address.sin_addr);
    result.push_back("4:" + std::string(bytes, sizeof(address.sin_addr)));
  }
  for (const auto &address : ipv6) {
    const auto *bytes = reinterpret_cast<const char *>(&address.sin6_addr);
    std::string item = "6:" + std::string(bytes, sizeof(address.sin6_addr));
    // 同一链路本地地址出现在不同网卡上也视为不同网络。
    item += "%" + std::to_string(address.sin6_scope_id);
    result.push_back(std::move(item));
  }
  std::sort(result.begin(), result.end());
  return result;
}

}  // namespace zclip::native
