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

}  // namespace zclip::native
