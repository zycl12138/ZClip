#ifndef ZCLIP_NATIVE_NETWORK_WAIT_H_
#define ZCLIP_NATIVE_NETWORK_WAIT_H_

#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

namespace zclip::native {

/// TLS 操作下一次需要的套接字事件；未等待时允许首次尝试。
enum class TlsWait { kNone, kRead, kWrite };

/// 一个会话实际需要订阅的套接字读写事件。
struct SessionInterest {
  bool read = false;
  bool write = false;
};

/// 根据 TLS 背压方向选择事件，避免握手等待读取时被可写事件反复唤醒。
SessionInterest ComputeSessionInterest(bool connecting, bool handshaking,
                                       bool pending_write, TlsWait handshake,
                                       TlsWait reading, TlsWait writing);

/// 网络线程本轮等待所需的纯状态输入，时间统一为单调毫秒。
struct NetworkWaitInputs {
  /// 是否启用发现和发布。
  bool discover = false;
  /// 是否已创建 TCP 监听。
  bool has_listener = false;
  /// mDNS 套接字数量。
  std::size_t mdns_sockets = 0;
  /// 当前连接数量。
  std::size_t sessions = 0;
  /// 待执行重试数量。
  std::size_t retries = 0;
  /// 上次发现查询时间。
  std::int64_t last_query = 0;
  /// 上次发布公告时间。
  std::int64_t last_announce = 0;
  /// 上次候选清理时间。
  std::int64_t last_purge = 0;
  /// 额外绝对截止时间，例如握手超时和重试到期。
  std::vector<std::int64_t> deadlines;
};

/// 网络等待决策。
struct NetworkWaitDecision {
  /// 是否存在需要 select 监听的网络活动。
  bool active = false;
  /// 最近真实截止时间；空值表示只等待套接字或唤醒信号。
  std::optional<std::int64_t> deadline;
};

/// 计算无固定轮询的最近等待截止时间；空闲时返回 active=false。
NetworkWaitDecision ComputeNetworkWait(const NetworkWaitInputs &inputs,
                                       std::int64_t now);

}  // namespace zclip::native

#endif  // ZCLIP_NATIVE_NETWORK_WAIT_H_
