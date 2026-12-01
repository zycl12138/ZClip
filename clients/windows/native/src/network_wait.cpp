#include "zclip/native/network_wait.h"

#include <algorithm>

namespace zclip::native {

SessionInterest ComputeSessionInterest(bool connecting, bool handshaking,
                                       bool pending_write, TlsWait handshake,
                                       TlsWait reading, TlsWait writing) {
  if (connecting) return {false, true};
  if (handshaking) {
    return {handshake == TlsWait::kRead, handshake != TlsWait::kRead};
  }
  return {reading != TlsWait::kWrite ||
              (pending_write && writing == TlsWait::kRead),
          reading == TlsWait::kWrite ||
              (pending_write && writing != TlsWait::kRead)};
}

NetworkWaitDecision ComputeNetworkWait(const NetworkWaitInputs &inputs,
                                       std::int64_t now) {
  const bool active = inputs.discover || inputs.has_listener ||
                      inputs.mdns_sockets > 0 || inputs.sessions > 0 ||
                      inputs.retries > 0;
  if (!active) return NetworkWaitDecision{false, std::nullopt};
  std::optional<std::int64_t> deadline;
  const auto consider = [&deadline](std::int64_t value) {
    if (!deadline.has_value() || value < *deadline) deadline = value;
  };
  for (const std::int64_t value : inputs.deadlines) consider(value);
  if (inputs.discover) {
    consider(inputs.last_query + 5000);
    consider(inputs.last_announce + 60000);
    consider(inputs.last_purge + 1000);
  }
  if (deadline.has_value() && *deadline <= now) deadline = now;
  return NetworkWaitDecision{true, deadline};
}

ConnectProgress DecideConnectProgress(int ready, bool writable, bool exceptional,
                                      bool error_readable, int socket_error,
                                      bool expired) {
  if (ready < 0) return ConnectProgress::kFailed;
  if (ready > 0 && (writable || exceptional)) {
    // 异常集合就绪即代表连接失败；可写时仍需 SO_ERROR 为 0 才算成功。
    if (exceptional || !error_readable || socket_error != 0) {
      return ConnectProgress::kFailed;
    }
    return ConnectProgress::kConnected;
  }
  return expired ? ConnectProgress::kFailed : ConnectProgress::kPending;
}

bool IsPeerAuthorized(bool approved, bool pairing_session, bool outgoing,
                      bool pairing_allowed) {
  return approved || pairing_session || (!outgoing && pairing_allowed);
}

bool ShouldRevokeSession(const SessionRevocationInput &input) {
  if (input.has_pin) {
    // 已知指纹以批准列表为准；未知指纹只在配对窗口内保留配对或入站会话。
    if (input.approved) return false;
    return !(input.pairing_allowed &&
             (input.pairing_session || !input.outgoing));
  }
  if (input.pairing_allowed) return false;
  // 配对窗口关闭后，未取得指纹的主动配对连接不能继续完成握手。
  if (input.pairing_session) return true;
  // 主动重连目标被撤销或阻断时立即断开；入站握手由证书回调按最新列表校验。
  return input.outgoing && !input.member_active;
}

std::size_t FdSetBudget(std::size_t capacity, std::size_t reserved,
                        std::size_t requested) {
  const std::size_t available = capacity > reserved ? capacity - reserved : 0;
  return std::min(requested, available);
}

}  // namespace zclip::native
