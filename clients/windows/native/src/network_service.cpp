#include "zclip/native/network_service.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winnls.h>
#include <iphlpapi.h>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <cstring>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <exception>
#include <future>
#include <iterator>
#include <map>
#include <mutex>
#include <optional>
#include <random>
#include <set>
#include <string>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

#include "mdns.h"
#include "zclip/native/error.h"
#include "zclip/native/frame_decoder.h"
#include "zclip/native/network_address.h"
#include "zclip/native/network_wait.h"
#include "zclip/native/platform_util.h"

namespace zclip::native {
namespace {

/// 最大并发会话数。
constexpr std::size_t kMaximumSessions = 16;
/// 全局发送与接收在途缓冲上限。
constexpr std::size_t kMaximumInflight = 64 * 1024 * 1024;
/// 单次协议收发块大小。
constexpr std::size_t kChunkBytes = 64 * 1024;
/// 配对核对码导出标签。
constexpr char kExporterLabel[] = "EXPORTER-ZClip-pairing-v1";
/// 发现候选上限，防止伪造发现包无限占用内存。
constexpr std::size_t kMaximumCandidates = 128;
/// mDNS 主机地址缓存上限，与候选上限一致。
constexpr std::size_t kMaximumHosts = 128;
/// select 等待集合中为唤醒套接字与监听套接字保留的位置。
constexpr std::size_t kReservedWaitSockets = 2;

/// 管理 OpenSSL 上下文。
struct SslCtxDeleter {
  void operator()(SSL_CTX* value) const {
    if (value != nullptr) SSL_CTX_free(value);
  }
};
using SslCtxPtr = std::unique_ptr<SSL_CTX, SslCtxDeleter>;

/// 管理 OpenSSL 会话。
struct SslDeleter {
  void operator()(SSL* value) const {
    if (value != nullptr) SSL_free(value);
  }
};
using SslPtr = std::unique_ptr<SSL, SslDeleter>;

/// 管理证书。
struct X509Deleter {
  void operator()(X509* value) const {
    if (value != nullptr) X509_free(value);
  }
};
using X509Ptr = std::unique_ptr<X509, X509Deleter>;

/// 管理 PKEY。
struct PkeyDeleter {
  void operator()(EVP_PKEY* value) const {
    if (value != nullptr) EVP_PKEY_free(value);
  }
};
using PkeyPtr = std::unique_ptr<EVP_PKEY, PkeyDeleter>;

/// 将套接字设为非阻塞。
bool SetNonBlocking(SOCKET socket) {
  u_long mode = 1;
  return ioctlsocket(socket, FIONBIO, &mode) == 0;
}

/// 关闭 Winsock 套接字。
void CloseSocket(SOCKET& socket) {
  if (socket != INVALID_SOCKET) {
    closesocket(socket);
    socket = INVALID_SOCKET;
  }
}

/// 忽略大小写比较 DNS 名称，并忽略末尾点。
bool EqualsName(const std::string& left, const std::string& right) {
  auto trim = [](std::string value) {
    while (!value.empty() && value.back() == '.') value.pop_back();
    return value;
  };
  const std::wstring a = WideFromUtf8(trim(left));
  const std::wstring b = WideFromUtf8(trim(right));
  return CompareStringOrdinal(a.c_str(), static_cast<int>(a.size()), b.c_str(),
                              static_cast<int>(b.size()), TRUE) == CSTR_EQUAL;
}

/// 计算带抖动和上限的退避时长。
std::int64_t BackoffMillis(int attempt) {
  const int capped = std::min(attempt, 5);
  const double base = std::min(std::pow(2.0, capped), 30.0);
  double jitter = 1.0;
  try {
    const Bytes jitter_bytes = RandomBytes(1);
    jitter = 0.8 + (static_cast<double>(jitter_bytes[0]) / 255.0) * 0.4;
  } catch (...) {
    // 随机源不可用时使用无抖动退避，不阻断网络状态机。
  }
  return static_cast<std::int64_t>(base * jitter * 1000.0);
}

}  // namespace

struct NetworkService::Impl {
  /// 建立 Winsock 和唯一网络线程。
  Impl(CryptoService& service, EventCallback callback)
      : crypto(service), emit(std::move(callback)) {
    WSADATA data{};
    if (WSAStartup(MAKEWORD(2, 2), &data) != 0) {
      Fail(ErrorCode::kNetwork, "无法初始化 Windows 网络");
    }
    if (!CreateWakeSockets()) {
      WSACleanup();
      Fail(ErrorCode::kNetwork, "无法创建网络唤醒通道");
    }
    thread = std::thread([this] { Loop(); });
  }

  /// 停止网络线程、唤醒阻塞等待并释放 Winsock。
  ~Impl() {
    stopping.store(true);
    Wake();
    if (thread.joinable()) thread.join();
    CloseWakeSockets();
    WSACleanup();
  }

  /// 创建仅用于唤醒网络线程的本机 UDP 套接字对。
  bool CreateWakeSockets() {
    SOCKET reader = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (reader == INVALID_SOCKET) return false;
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = 0;
    if (bind(reader, reinterpret_cast<const sockaddr*>(&address),
             sizeof(address)) != 0) {
      CloseSocket(reader);
      return false;
    }
    int length = sizeof(address);
    if (getsockname(reader, reinterpret_cast<sockaddr*>(&address), &length) != 0) {
      CloseSocket(reader);
      return false;
    }
    SOCKET writer = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (writer == INVALID_SOCKET) {
      CloseSocket(reader);
      return false;
    }
    if (connect(writer, reinterpret_cast<const sockaddr*>(&address),
                length) != 0 ||
        !SetNonBlocking(reader) || !SetNonBlocking(writer)) {
      CloseSocket(reader);
      CloseSocket(writer);
      return false;
    }
    wake_read = reader;
    wake_write = writer;
    return true;
  }

  /// 释放唤醒套接字。
  void CloseWakeSockets() {
    CloseSocket(wake_read);
    CloseSocket(wake_write);
  }

  /// 向阻塞的网络等待发送一个可取消唤醒信号。
  void Wake() {
    if (wake_write == INVALID_SOCKET) return;
    const char signal = 1;
    send(wake_write, &signal, 1, 0);
  }

  /// 清空唤醒信号，计数实际唤醒次数。
  void DrainWake() {
    if (wake_read == INVALID_SOCKET) return;
    std::array<char, 128> buffer{};
    while (true) {
      const int received =
          recv(wake_read, buffer.data(), static_cast<int>(buffer.size()), 0);
      if (received > 0) {
        wake_signals.fetch_add(static_cast<std::uint64_t>(received));
        continue;
      }
      if (received < 0 && WSAGetLastError() == WSAEWOULDBLOCK) break;
      break;
    }
  }

  /// 会话连接阶段。
  enum class State { kConnecting, kHandshaking, kReady };

  /// 单个 TLS 会话。
  struct Conn {
    std::string id;
    SOCKET socket = INVALID_SOCKET;
    SslPtr ssl;
    bool outgoing = false;
    bool pairing = false;
    std::string candidate;
    State state = State::kConnecting;
    std::string pin;
    FrameDecoder decoder;
    std::size_t reported_buffer = 0;
    std::deque<Bytes> send_queue;
    std::size_t send_bytes = 0;
    std::int64_t handshake_deadline = 0;
    TlsWait handshake_wait = TlsWait::kNone;
    TlsWait read_wait = TlsWait::kNone;
    TlsWait write_wait = TlsWait::kNone;
  };

  /// 已发现候选，仅用于建立连接。
  struct Candidate {
    std::string device_id;
    std::string name;
    bool pairing = false;
    std::string version;
    std::uint16_t port = 0;
    /// SRV 目标主机的归一化名称，用于关联 A/AAAA 记录。
    std::string target;
    /// 按族保存的 UDP 来源地址，仅在没有 A/AAAA 时兜底。
    DiscoveredEndpoints endpoints;
    std::int64_t last_seen = 0;
    bool emitted = false;
    std::string emitted_device_id;
    std::string emitted_name;
    bool emitted_pairing = false;
  };

  /// mDNS 主机名对应的地址记录。
  struct HostRecord {
    std::optional<sockaddr_in> ipv4;
    std::optional<sockaddr_in6> ipv6;
    std::int64_t last_seen = 0;
  };

  /// 自动重试计划。
  struct Retry {
    std::string candidate;
    std::int64_t due = 0;
  };

  /// 在主线程之外提交任务并等待真实结果。
  /// 任务参数为 false 表示网络线程已退出，此时只给等待方设置受控停止异常。
  template <typename Function>
  auto Invoke(Function&& function) -> std::invoke_result_t<Function> {
    using Result = std::invoke_result_t<Function>;
    auto promise = std::make_shared<std::promise<Result>>();
    auto future = promise->get_future();
    {
      std::lock_guard<std::mutex> lock(task_mutex);
      // 与 Loop 退出时的排空共用一把锁，保证不会有任务在排空后漏入队列。
      if (!accepting || stopping.load()) {
        Fail(ErrorCode::kNetwork, "局域网服务已停止");
      }
      tasks.emplace_back([promise, task = std::forward<Function>(function)](
                             bool run) mutable {
        if (!run) {
          promise->set_exception(std::make_exception_ptr(
              NativeError(ErrorCode::kNetwork, "局域网服务已停止")));
          return;
        }
        try {
          if constexpr (std::is_void_v<Result>) {
            task();
            promise->set_value();
          } else {
            promise->set_value(task());
          }
        } catch (...) {
          promise->set_exception(std::current_exception());
        }
      });
    }
    Wake();
    return future.get();
  }

  /// 串行事件循环；没有网络活动时阻塞在唤醒套接字上。
  void Loop() {
    while (!stopping.load()) {
      ProcessTasks();
      if (stopping.load()) break;
      try {
        WaitForEvents();
      } catch (const std::exception&) {
        emit({{"type", "error"}, {"message", "局域网等待失败，稍后恢复"}});
      }
      if (stopping.load()) break;
      try {
        Tick();
      } catch (const std::exception&) {
        emit({{"type", "error"}, {"message", "局域网处理暂时不可用，稍后恢复"}});
      }
    }
    Cleanup();
    RejectPendingTasks();
  }

  /// 停止接收新任务，并让已排队但未执行的调用方收到受控停止异常，避免挂起。
  void RejectPendingTasks() {
    std::deque<std::function<void(bool)>> pending;
    {
      std::lock_guard<std::mutex> lock(task_mutex);
      accepting = false;
      pending.swap(tasks);
    }
    for (auto& task : pending) task(false);
  }

  /// 执行已投递命令；任务异常已写入 promise。
  void ProcessTasks() {
    std::deque<std::function<void(bool)>> pending;
    {
      std::lock_guard<std::mutex> lock(task_mutex);
      pending.swap(tasks);
    }
    for (auto& task : pending) {
      try {
        task(true);
      } catch (...) {
      }
    }
  }

  /// 使用唤醒套接字、网络套接字和最近截止时间等待事件。
  void WaitForEvents() {
    const std::int64_t now = MonotonicMillis();
    NetworkWaitInputs inputs;
    inputs.discover = discover;
    inputs.has_listener = listener != INVALID_SOCKET;
    inputs.mdns_sockets = mdns_sockets.size();
    inputs.sessions = sessions.size();
    inputs.retries = retries.size();
    inputs.last_query = last_query;
    inputs.last_announce = last_announce;
    inputs.last_purge = last_purge;
    for (const auto& retry : retries) inputs.deadlines.push_back(retry.due);
    for (const auto& item : sessions) {
      // OpenSSL 可能已经解密了下一块，不能只等待底层套接字的新数据。
      if (item.second && item.second->state == State::kReady &&
          SSL_pending(item.second->ssl.get()) > 0) {
        inputs.deadlines.push_back(now);
      }
      if (item.second && item.second->state != State::kReady &&
          item.second->handshake_deadline > 0) {
        inputs.deadlines.push_back(item.second->handshake_deadline);
      }
    }
    const NetworkWaitDecision decision = ComputeNetworkWait(inputs, now);
    if (!decision.active) idle_waits.fetch_add(1);

    fd_set readable;
    fd_set writable;
    fd_set exceptional;
    FD_ZERO(&readable);
    FD_ZERO(&writable);
    FD_ZERO(&exceptional);
    if (wake_read != INVALID_SOCKET) FD_SET(wake_read, &readable);
    if (decision.active) {
      if (listener != INVALID_SOCKET) FD_SET(listener, &readable);
      // fd_set 超出 FD_SETSIZE 会被静默截断：先放唤醒、监听和会话，剩余容量再给 mDNS。
      const std::size_t session_limit =
          FdSetBudget(FD_SETSIZE, kReservedWaitSockets, sessions.size());
      std::size_t watched = 0;
      for (const auto& item : sessions) {
        if (!item.second || watched >= session_limit) continue;
        ++watched;
        Conn& session = *item.second;
        FD_SET(session.socket, &exceptional);
        const auto interest = ComputeSessionInterest(
            session.state == State::kConnecting,
            session.state == State::kHandshaking, !session.send_queue.empty(),
            session.handshake_wait, session.read_wait, session.write_wait);
        if (interest.read) FD_SET(session.socket, &readable);
        if (interest.write) FD_SET(session.socket, &writable);
      }
      const std::size_t mdns_limit = FdSetBudget(
          FD_SETSIZE, kReservedWaitSockets + watched, mdns_sockets.size());
      for (std::size_t index = 0; index < mdns_limit; ++index) {
        FD_SET(static_cast<SOCKET>(mdns_sockets[index]), &readable);
      }
    }

    timeval timeout{};
    timeval* timeout_pointer = nullptr;
    if (decision.deadline.has_value()) {
      const std::int64_t delay = std::max<std::int64_t>(0, *decision.deadline - now);
      timeout.tv_sec = static_cast<long>(delay / 1000);
      timeout.tv_usec = static_cast<long>((delay % 1000) * 1000);
      timeout_pointer = &timeout;
    }
    const int ready = select(0, &readable, &writable, &exceptional,
                             timeout_pointer);
    if (ready == SOCKET_ERROR) {
      const int error = WSAGetLastError();
      if (stopping.load() || error == WSAEINTR) return;
      emit({{"type", "error"}, {"message", "局域网等待失败，稍后恢复"}});
      std::this_thread::sleep_for(std::chrono::milliseconds(50));
      return;
    }
    if (ready == 0) {
      select_timeouts.fetch_add(1);
      return;
    }
    socket_events.fetch_add(1);
    if (wake_read != INVALID_SOCKET && FD_ISSET(wake_read, &readable)) {
      DrainWake();
    }
  }

  /// 每轮检查发现、监听、会话与重试。
  void Tick() {
    const std::int64_t now = WallClockMillis();
    const std::int64_t monotonic = MonotonicMillis();
    pairing_allowed = pair_until > now;
    if (discover && !own_id.empty()) {
      AcceptLoop();
      PollMdns();
      if (monotonic - last_query >= 5000) {
        SendQueries();
        last_query = monotonic;
      }
      if (monotonic - last_announce >= 60000 && listen_port != 0) {
        Announce();
        last_announce = monotonic;
      }
    }
    std::vector<std::string> ids;
    ids.reserve(sessions.size());
    for (const auto& item : sessions) ids.push_back(item.first);
    for (const auto& id : ids) {
      auto& session = sessions[id];
      if (session) ProcessConn(*session);
    }
    ProcessRetries(monotonic);
    if (monotonic - last_purge >= 1000) {
      FlushCandidates(true);
      last_purge = monotonic;
    }
  }

  /// 建立或复用本机 TLS 上下文。
  void EnsureContexts() {
    if (server_context && client_context) return;
    const Bytes certificate = crypto.CertificateDer();
    Bytes private_key = crypto.TlsPrivateKeyDer();
    // 私钥 DER 解析成 EVP_PKEY 后立即清零临时副本，异常路径同样覆盖。
    const ScopedWipe key_wipe(private_key);
    const unsigned char* cert_pointer = certificate.data();
    X509Ptr cert(d2i_X509(nullptr, &cert_pointer,
                          static_cast<long>(certificate.size())));
    if (!cert) Fail(ErrorCode::kSecurity, "TLS 证书无法解析");
    const unsigned char* key_pointer = private_key.data();
    const PKCS8_PRIV_KEY_INFO* info =
        d2i_PKCS8_PRIV_KEY_INFO(nullptr, &key_pointer,
                                static_cast<long>(private_key.size()));
    if (info == nullptr) Fail(ErrorCode::kSecurity, "TLS 私钥无法解析");
    EVP_PKEY* raw_key = EVP_PKCS82PKEY(info);
    PKCS8_PRIV_KEY_INFO_free(const_cast<PKCS8_PRIV_KEY_INFO*>(info));
    PkeyPtr key(raw_key);
    if (!key) Fail(ErrorCode::kSecurity, "TLS 私钥无法解析");
    server_context.reset(SSL_CTX_new(TLS_method()));
    client_context.reset(SSL_CTX_new(TLS_method()));
    if (!server_context || !client_context) Fail(ErrorCode::kSecurity, "无法创建 TLS 上下文");
    for (SSL_CTX* context : {server_context.get(), client_context.get()}) {
      SSL_CTX_set_app_data(context, this);
      if (SSL_CTX_set_min_proto_version(context, TLS1_3_VERSION) != 1 ||
          SSL_CTX_use_certificate(context, cert.get()) != 1 ||
          SSL_CTX_use_PrivateKey(context, key.get()) != 1 ||
          SSL_CTX_check_private_key(context) != 1) {
        Fail(ErrorCode::kSecurity, "无法加载本机 TLS 身份");
      }
      // 禁止会话恢复：恢复握手不会重新走证书回调，会绕过撤销后的指纹校验。
      SSL_CTX_set_session_cache_mode(context, SSL_SESS_CACHE_OFF);
      if (SSL_CTX_set_num_tickets(context, 0) != 1) {
        Fail(ErrorCode::kSecurity, "无法关闭 TLS 会话票据");
      }
      SSL_CTX_set_options(context, SSL_OP_NO_TICKET);
      SSL_CTX_set_verify(context, SSL_VERIFY_PEER, &Impl::VerifyCallback);
    }
    SSL_CTX_set_verify(server_context.get(),
                       SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
                       &Impl::VerifyCallback);
  }

  /// 仅接受已批准证书或当前限时配对中的未知证书。
  static int VerifyCallback(int preverify_ok, X509_STORE_CTX* store) {
    (void)preverify_ok;
    SSL* ssl = static_cast<SSL*>(X509_STORE_CTX_get_ex_data(
        store, SSL_get_ex_data_X509_STORE_CTX_idx()));
    if (ssl == nullptr) return 0;
    auto* conn = static_cast<Conn*>(SSL_get_app_data(ssl));
    auto* service = static_cast<Impl*>(SSL_CTX_get_app_data(SSL_get_SSL_CTX(ssl)));
    if (conn == nullptr || service == nullptr) return 0;
    X509* certificate = X509_STORE_CTX_get_current_cert(store);
    if (certificate == nullptr) return 0;
    unsigned char* encoded = nullptr;
    const int length = i2d_X509(certificate, &encoded);
    if (length <= 0 || encoded == nullptr) return 0;
    const Bytes der(encoded, encoded + length);
    OPENSSL_free(encoded);
    conn->pin = Sha256Hex(der);
    return service->PeerAuthorized(*conn) ? 1 : 0;
  }

  /// 按当前批准列表和配对窗口判定会话指纹是否可信。
  bool PeerAuthorized(const Conn& session) const {
    return IsPeerAuthorized(allowed_pins.count(session.pin) > 0, session.pairing,
                            session.outgoing, pairing_allowed);
  }

  /// 启动 TCP 监听并记录实际端口。
  void StartListener() {
    EnsureContexts();
    if (listener != INVALID_SOCKET) return;
    SOCKET server = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_storage bound{};
    int bound_length = 0;
    if (server != INVALID_SOCKET) {
      int disable = 0;
      setsockopt(server, IPPROTO_IPV6, IPV6_V6ONLY,
                 reinterpret_cast<const char*>(&disable), sizeof(disable));
      sockaddr_in6 address{};
      address.sin6_family = AF_INET6;
      address.sin6_addr = in6addr_any;
      address.sin6_port = 0;
      if (bind(server, reinterpret_cast<const sockaddr*>(&address),
               sizeof(address)) != 0 ||
          listen(server, SOMAXCONN) != 0) {
        CloseSocket(server);
      } else {
        bound_length = sizeof(address);
        std::memcpy(&bound, &address, sizeof(address));
      }
    }
    if (server == INVALID_SOCKET) {
      server = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
      if (server == INVALID_SOCKET) Fail(ErrorCode::kNetwork, "无法创建局域网监听");
      sockaddr_in address{};
      address.sin_family = AF_INET;
      address.sin_addr.s_addr = htonl(INADDR_ANY);
      address.sin_port = 0;
      if (bind(server, reinterpret_cast<const sockaddr*>(&address),
               sizeof(address)) != 0 ||
          listen(server, SOMAXCONN) != 0) {
        CloseSocket(server);
        Fail(ErrorCode::kNetwork, "无法创建局域网监听");
      }
      bound_length = sizeof(address);
      std::memcpy(&bound, &address, sizeof(address));
    }
    if (getsockname(server, reinterpret_cast<sockaddr*>(&bound), &bound_length) != 0) {
      CloseSocket(server);
      Fail(ErrorCode::kNetwork, "无法读取监听端口");
    }
    if (bound.ss_family == AF_INET6) {
      listen_port = ntohs(reinterpret_cast<sockaddr_in6*>(&bound)->sin6_port);
    } else {
      listen_port = ntohs(reinterpret_cast<sockaddr_in*>(&bound)->sin_port);
    }
    if (!SetNonBlocking(server)) {
      CloseSocket(server);
      Fail(ErrorCode::kNetwork, "无法配置局域网监听");
    }
    listener = server;
  }

  /// 关闭监听。
  void StopListener() {
    CloseSocket(listener);
    listen_port = 0;
  }

  /// 接受全部待处理连接，超过上限直接关闭。
  void AcceptLoop() {
    if (listener == INVALID_SOCKET) return;
    while (true) {
      sockaddr_storage address{};
      int length = sizeof(address);
      SOCKET client = accept(listener, reinterpret_cast<sockaddr*>(&address), &length);
      if (client == INVALID_SOCKET) break;
      if (sessions.size() >= kMaximumSessions) {
        CloseSocket(client);
        continue;
      }
      if (!SetNonBlocking(client)) {
        CloseSocket(client);
        continue;
      }
      auto session = std::make_unique<Conn>();
      session->id = RandomHex(16);
      session->socket = client;
      session->outgoing = false;
      session->state = State::kHandshaking;
      session->handshake_deadline = MonotonicMillis() + 5000;
      if (!StartTls(*session, true)) {
        CloseSocket(client);
        continue;
      }
      sessions[session->id] = std::move(session);
    }
  }

  /// 为会话创建 TLS 状态。
  bool StartTls(Conn& session, bool server) {
    EnsureContexts();
    SSL* raw = SSL_new(server ? server_context.get() : client_context.get());
    if (raw == nullptr) return false;
    session.ssl.reset(raw);
    if (SSL_set_fd(raw, static_cast<int>(session.socket)) != 1) return false;
    SSL_set_app_data(raw, &session);
    if (server) {
      SSL_set_accept_state(raw);
    } else {
      SSL_set_connect_state(raw);
    }
    session.state = State::kHandshaking;
    session.handshake_deadline = MonotonicMillis() + 5000;
    return true;
  }

  /// 发起连接到候选地址。
  void ConnectInternal(const std::string& candidate_id, bool pairing) {
    if (blocked_candidates.count(candidate_id) > 0) return;
    const auto found = candidates.find(candidate_id);
    if (found == candidates.end()) return;
    sockaddr_storage address{};
    int address_length = 0;
    if (!ResolveCandidate(found->second, address, address_length)) return;
    if (SessionsFor(candidate_id) > 0) return;
    if (sessions.size() >= kMaximumSessions) {
      Fail(ErrorCode::kNetwork, "局域网连接数量已达上限");
    }
    const sockaddr_storage endpoint =
        ServiceAddress(address, address_length, found->second.port);
    SOCKET client = socket(address.ss_family, SOCK_STREAM, IPPROTO_TCP);
    if (client == INVALID_SOCKET) {
      ScheduleRetry(candidate_id);
      return;
    }
    if (!SetNonBlocking(client)) {
      CloseSocket(client);
      ScheduleRetry(candidate_id);
      return;
    }
    auto session = std::make_unique<Conn>();
    session->id = RandomHex(16);
    session->socket = client;
    session->outgoing = true;
    session->pairing = pairing;
    session->candidate = candidate_id;
    session->state = State::kConnecting;
    session->handshake_deadline = MonotonicMillis() + 5000;
    const int result =
        connect(client, reinterpret_cast<const sockaddr*>(&endpoint),
                address_length);
    if (result != 0 && WSAGetLastError() != WSAEWOULDBLOCK) {
      CloseSocket(client);
      ScheduleRetry(candidate_id);
      return;
    }
    if (result == 0 && !StartTls(*session, false)) {
      CloseSocket(client);
      ScheduleRetry(candidate_id);
      return;
    }
    sessions[session->id] = std::move(session);
  }

  /// 统计指向某候选的会话数量。
  std::size_t SessionsFor(const std::string& candidate_id) const {
    std::size_t count = 0;
    for (const auto& item : sessions) {
      if (item.second && item.second->candidate == candidate_id) ++count;
    }
    return count;
  }

  /// 推进单个会话的握手、读取与写入。
  void ProcessConn(Conn& session) {
    const std::string id = session.id;
    if (session.state == State::kConnecting) {
      // Windows 的连接失败只出现在异常集合，必须与可写集合一起检查，否则会空转到超时。
      fd_set writable;
      fd_set exceptional;
      FD_ZERO(&writable);
      FD_ZERO(&exceptional);
      FD_SET(session.socket, &writable);
      FD_SET(session.socket, &exceptional);
      timeval timeout{0, 0};
      const int ready = select(0, nullptr, &writable, &exceptional, &timeout);
      const bool is_writable = ready > 0 && FD_ISSET(session.socket, &writable);
      const bool is_exceptional =
          ready > 0 && FD_ISSET(session.socket, &exceptional);
      int error = 0;
      bool error_readable = false;
      if (is_writable || is_exceptional) {
        int size = sizeof(error);
        error_readable = getsockopt(session.socket, SOL_SOCKET, SO_ERROR,
                                    reinterpret_cast<char*>(&error), &size) == 0;
      }
      const ConnectProgress progress = DecideConnectProgress(
          ready, is_writable, is_exceptional, error_readable, error,
          MonotonicMillis() > session.handshake_deadline);
      if (progress == ConnectProgress::kPending) return;
      if (progress == ConnectProgress::kFailed || !StartTls(session, false)) {
        Close(id, true, false, nullptr);
      }
      return;
    }
    if (session.state == State::kHandshaking) {
      ERR_clear_error();
      const int result = SSL_do_handshake(session.ssl.get());
      if (result == 1) {
        if (session.pin.empty()) {
          X509* certificate = SSL_get1_peer_certificate(session.ssl.get());
          if (certificate == nullptr) {
            Close(session.id, false, true, "设备证书校验失败，已阻断连接");
            return;
          }
          unsigned char* encoded = nullptr;
          const int length = i2d_X509(certificate, &encoded);
          X509_free(certificate);
          if (length <= 0 || encoded == nullptr) {
            Close(session.id, false, true, "设备证书校验失败，已阻断连接");
            return;
          }
          session.pin =
              Sha256Hex(Bytes(encoded, encoded + length));
          OPENSSL_free(encoded);
        }
        // 无论指纹来自证书回调还是此处回退读取，就绪前都按最新列表重新授权。
        if (!PeerAuthorized(session)) {
          Close(session.id, false, true, "设备证书校验失败，已阻断连接");
          return;
        }
        session.state = State::kReady;
        session.reported_buffer = session.decoder.buffered();
        if (!session.candidate.empty()) {
          attempts[session.candidate] = 0;
          retry_pending.erase(session.candidate);
        }
        emit({{"type", "connected"}, {"id", session.id}, {"pin", session.pin}});
        return;
      }
      const int error = SSL_get_error(session.ssl.get(), result);
      session.handshake_wait = error == SSL_ERROR_WANT_WRITE
                                   ? TlsWait::kWrite : TlsWait::kRead;
      if (error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE) {
        const bool security = error == SSL_ERROR_SSL;
        Close(session.id, !security, security,
              security ? "设备证书校验失败，已阻断连接"
                       : "局域网握手失败，稍后重试");
        return;
      }
      if (MonotonicMillis() > session.handshake_deadline) {
        Close(session.id, true, false, nullptr);
      }
      return;
    }
    FlushWrites(session);
    if (sessions.find(id) == sessions.end()) return;
    ReadFrames(*sessions[id]);
  }

  /// 将已排队数据写入 TLS；背压时保留剩余块。
  void FlushWrites(Conn& session) {
    while (!session.send_queue.empty()) {
      Bytes& chunk = session.send_queue.front();
      ERR_clear_error();
      const int written =
          SSL_write(session.ssl.get(), chunk.data(), static_cast<int>(chunk.size()));
      if (written > 0) {
        session.write_wait = TlsWait::kNone;
        global_send -= static_cast<std::size_t>(written);
        session.send_bytes -= static_cast<std::size_t>(written);
        if (static_cast<std::size_t>(written) == chunk.size()) {
          session.send_queue.pop_front();
        } else {
          chunk.erase(chunk.begin(), chunk.begin() + written);
        }
        continue;
      }
      const int error = SSL_get_error(session.ssl.get(), written);
      session.write_wait = error == SSL_ERROR_WANT_READ
                               ? TlsWait::kRead : TlsWait::kWrite;
      if (error == SSL_ERROR_WANT_WRITE || error == SSL_ERROR_WANT_READ) return;
      Close(session.id, true, false, nullptr);
      return;
    }
  }

  /// 读取协议帧并交给核心；分帧超限立即阻断。
  void ReadFrames(Conn& session) {
    std::array<std::uint8_t, kChunkBytes> buffer{};
    for (int round = 0; round < 8; ++round) {
      ERR_clear_error();
      const int received = SSL_read(session.ssl.get(), buffer.data(),
                                    static_cast<int>(buffer.size()));
      if (received > 0) {
        session.read_wait = TlsWait::kNone;
        const std::size_t before = session.decoder.buffered();
        std::vector<Bytes> frames;
        try {
          frames = session.decoder.Append(buffer.data(),
                                          static_cast<std::size_t>(received));
        } catch (const std::exception&) {
          Close(session.id, false, true, "收到无效或超限消息，连接已阻断");
          return;
        }
        const std::size_t after = session.decoder.buffered();
        if (after >= before) {
          global_receive += after - before;
        } else {
          global_receive -= before - after;
        }
        session.reported_buffer = after;
        if (global_receive > kMaximumInflight) {
          Close(session.id, false, true, "局域网接收缓冲已满，连接已阻断");
          return;
        }
        for (const auto& frame : frames) {
          try {
            const Json message = ParseJsonObject(BytesString(frame));
            emit({{"type", "message"}, {"id", session.id}, {"message", message}});
          } catch (const std::exception&) {
            Close(session.id, false, true, "收到无效或超限消息，连接已阻断");
            return;
          }
        }
        if (static_cast<std::size_t>(received) < buffer.size()) break;
        continue;
      }
      if (received == 0) {
        Close(session.id, true, false, nullptr);
        return;
      }
      const int error = SSL_get_error(session.ssl.get(), received);
      session.read_wait = error == SSL_ERROR_WANT_WRITE
                              ? TlsWait::kWrite : TlsWait::kRead;
      if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE) return;
      Close(session.id, true, false, nullptr);
      return;
    }
  }

  /// 关闭会话、释放缓冲并按规则安排重试。
  void Close(const std::string& id, bool retry, bool security,
             const char* message) {
    const auto found = sessions.find(id);
    if (found == sessions.end()) return;
    std::unique_ptr<Conn> session = std::move(found->second);
    sessions.erase(found);
    global_send -= std::min(global_send, session->send_bytes);
    global_receive -= std::min(global_receive, session->reported_buffer);
    session->send_queue.clear();
    session->ssl.reset();
    CloseSocket(session->socket);
    emit({{"type", "disconnected"}, {"id", id}});
    const std::string candidate = session->candidate;
    if (!candidate.empty()) {
      if (security) {
        blocked_candidates.insert(candidate);
        security_blocked.insert(candidate);
        retry_pending.erase(candidate);
        if (message != nullptr) emit({{"type", "error"}, {"message", message}});
        return;
      }
      attempts[candidate] = std::min(attempts[candidate], 5);
      if (retry) ScheduleRetry(candidate);
    } else if (security && message != nullptr) {
      emit({{"type", "error"}, {"message", message}});
    }
  }

  /// 为已配对成员安排有界退避重连。
  void ScheduleRetry(const std::string& candidate) {
    if (!enabled || candidate.empty() || blocked_candidates.count(candidate) > 0 ||
        member_ids.count(candidate) == 0 || retry_pending.count(candidate) > 0) {
      return;
    }
    retry_pending.insert(candidate);
    Retry retry;
    retry.candidate = candidate;
    retry.due = MonotonicMillis() + BackoffMillis(attempts[candidate]);
    attempts[candidate] = std::min(attempts[candidate] + 1, 6);
    retries.push_back(std::move(retry));
  }

  /// 执行到期的重连。
  void ProcessRetries(std::int64_t now) {
    if (retries.empty()) return;
    std::vector<Retry> pending;
    pending.swap(retries);
    for (auto& retry : pending) {
      if (retry.due > now) {
        retries.push_back(std::move(retry));
        continue;
      }
      retry_pending.erase(retry.candidate);
      if (!enabled || blocked_candidates.count(retry.candidate) > 0) continue;
      try {
        ConnectInternal(retry.candidate, false);
      } catch (...) {
        ScheduleRetry(retry.candidate);
      }
    }
  }

  /// 开始 DNS-SD 发现与发布。
  void StartMdns() {
    StopMdns();
    if (own_id.empty()) return;
    EnumerateAddresses();
    mdns_fingerprint = AddressFingerprint(ipv4_addresses, ipv6_addresses);
    // 预留唤醒、监听和最大会话数后，mDNS 套接字不得超出 select 集合容量。
    const std::size_t mdns_capacity = FdSetBudget(
        FD_SETSIZE, kReservedWaitSockets + kMaximumSessions, FD_SETSIZE);
    for (const auto& address : ipv4_addresses) {
      // 最后一个位置留给 IPv6 发现套接字。
      if (mdns_sockets.size() + 1 >= mdns_capacity) break;
      sockaddr_in local = address;
      local.sin_port = htons(MDNS_PORT);
      const int mdns_socket = mdns_socket_open_ipv4(&local);
      if (mdns_socket >= 0) {
        u_long mode = 1;
        ioctlsocket(static_cast<SOCKET>(mdns_socket), FIONBIO, &mode);
        mdns_sockets.push_back(mdns_socket);
      }
    }
    if (mdns_sockets.empty()) {
      const int mdns_socket = mdns_socket_open_ipv4(nullptr);
      if (mdns_socket >= 0) {
        u_long mode = 1;
        ioctlsocket(static_cast<SOCKET>(mdns_socket), FIONBIO, &mode);
        mdns_sockets.push_back(mdns_socket);
      }
    }
    const int ipv6_socket = mdns_sockets.size() < mdns_capacity
                                ? mdns_socket_open_ipv6(nullptr)
                                : -1;
    if (ipv6_socket >= 0) {
      u_long mode = 1;
      ioctlsocket(static_cast<SOCKET>(ipv6_socket), FIONBIO, &mode);
      mdns_sockets.push_back(ipv6_socket);
    }
    if (mdns_sockets.empty()) {
      emit({{"type", "error"},
            {"message", "无法开始局域网发现，请检查网络和防火墙"}});
      return;
    }
    SendQueries();
    Announce();
    // 首轮查询和公告已发出，记录时间戳以免下一轮立即重发。
    last_query = MonotonicMillis();
    last_announce = last_query;
  }

  /// 关闭全部 mDNS 套接字。
  void StopMdns() {
    for (const int mdns_socket : mdns_sockets) mdns_socket_close(mdns_socket);
    mdns_sockets.clear();
    candidates.clear();
    hosts.clear();
    mdns_fingerprint.clear();
  }

  /// 枚举当前活动网卡的非回环地址。
  void EnumerateAddresses() {
    ipv4_addresses.clear();
    ipv6_addresses.clear();
    ULONG size = 16 * 1024;
    std::vector<std::uint8_t> buffer(size);
    for (int attempt = 0; attempt < 4; ++attempt) {
      const ULONG result = GetAdaptersAddresses(
          AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST |
                          GAA_FLAG_SKIP_DNS_SERVER,
          nullptr, reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data()), &size);
      if (result == ERROR_BUFFER_OVERFLOW) {
        buffer.resize(size);
        continue;
      }
      if (result != NO_ERROR) break;
      auto* adapter =
          reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data());
      for (; adapter != nullptr; adapter = adapter->Next) {
        if (adapter->OperStatus != IfOperStatusUp ||
            adapter->IfType == IF_TYPE_SOFTWARE_LOOPBACK) {
          continue;
        }
        for (auto* unicast = adapter->FirstUnicastAddress; unicast != nullptr;
             unicast = unicast->Next) {
          if (unicast->Address.lpSockaddr == nullptr) continue;
          if (unicast->Address.lpSockaddr->sa_family == AF_INET) {
            const auto* address =
                reinterpret_cast<const sockaddr_in*>(unicast->Address.lpSockaddr);
            if (address->sin_addr.s_addr == 0 ||
                (ntohl(address->sin_addr.s_addr) >> 24) == 127) {
              continue;
            }
            ipv4_addresses.push_back(*address);
          } else if (unicast->Address.lpSockaddr->sa_family == AF_INET6) {
            const auto* address = reinterpret_cast<const sockaddr_in6*>(
                unicast->Address.lpSockaddr);
            if (IN6_IS_ADDR_UNSPECIFIED(&address->sin6_addr) ||
                IN6_IS_ADDR_LOOPBACK(&address->sin6_addr)) {
              continue;
            }
            ipv6_addresses.push_back(*address);
          }
        }
      }
      break;
    }
  }

  /// 发送服务类型 PTR 查询。
  void SendQueries() {
    alignas(8) char buffer[512] = {};
    for (const int mdns_socket : mdns_sockets) {
      mdns_query_send(mdns_socket, MDNS_RECORDTYPE_PTR, service_type.c_str(),
                      service_type.size(), buffer, sizeof(buffer), 0);
    }
  }

  /// 发布当前服务，包含与 macOS 一致的 TXT 字段。
  void Announce() {
    if (listen_port == 0 || mdns_sockets.empty() || own_id.empty()) return;
    mdns_record_t additional[24] = {};
    std::size_t count = 0;
    const mdns_record_t srv = SrvRecord();
    additional[count++] = srv;
    for (const auto& text : TxtRecords()) {
      if (count < 24) additional[count++] = text;
    }
    for (const auto& address : ipv4_addresses) {
      if (count < 24) additional[count++] = ARecord(address);
    }
    for (const auto& address : ipv6_addresses) {
      if (count < 24) additional[count++] = AaaaRecord(address);
    }
    alignas(8) char buffer[8192] = {};
    for (const int mdns_socket : mdns_sockets) {
      mdns_announce_multicast(mdns_socket, buffer, sizeof(buffer), PtrRecord(),
                              nullptr, 0, additional, count);
    }
  }

  /// 构建 PTR 记录。
  mdns_record_t PtrRecord() const {
    mdns_record_t record{};
    record.name = {service_type.data(), service_type.size()};
    record.type = MDNS_RECORDTYPE_PTR;
    record.data.ptr.name = {instance.data(), instance.size()};
    record.rclass = MDNS_CLASS_IN;
    record.ttl = 120;
    return record;
  }

  /// 构建 SRV 记录。
  mdns_record_t SrvRecord() const {
    mdns_record_t record{};
    record.name = {instance.data(), instance.size()};
    record.type = MDNS_RECORDTYPE_SRV;
    record.data.srv = {0, 0, listen_port, {host.data(), host.size()}};
    record.rclass = MDNS_CLASS_IN;
    record.ttl = 120;
    return record;
  }

  /// 构建全部 TXT 记录，由库合并为一条。
  std::vector<mdns_record_t> TxtRecords() const {
    std::vector<mdns_record_t> records;
    for (const auto& item : txt_values) {
      mdns_record_t record{};
      record.name = {instance.data(), instance.size()};
      record.type = MDNS_RECORDTYPE_TXT;
      record.data.txt.key = {item.first.data(), item.first.size()};
      record.data.txt.value = {item.second.data(), item.second.size()};
      record.rclass = MDNS_CLASS_IN;
      record.ttl = 120;
      records.push_back(record);
    }
    return records;
  }

  /// 构建 IPv4 地址记录。
  mdns_record_t ARecord(const sockaddr_in& address) const {
    mdns_record_t record{};
    record.name = {host.data(), host.size()};
    record.type = MDNS_RECORDTYPE_A;
    record.data.a.addr = address;
    record.rclass = MDNS_CLASS_IN;
    record.ttl = 120;
    return record;
  }

  /// 构建 IPv6 地址记录。
  mdns_record_t AaaaRecord(const sockaddr_in6& address) const {
    mdns_record_t record{};
    record.name = {host.data(), host.size()};
    record.type = MDNS_RECORDTYPE_AAAA;
    record.data.aaaa.addr = address;
    record.rclass = MDNS_CLASS_IN;
    record.ttl = 120;
    return record;
  }

  /// 轮询所有 mDNS 套接字并刷新候选。
  void PollMdns() {
    for (const int mdns_socket : mdns_sockets) {
      mdns_socket_listen(mdns_socket, mdns_buffer.data(), mdns_buffer.size(),
                         &Impl::MdnsCallback, this);
    }
    FlushCandidates(false);
  }

  /// mDNS 回调：回答查询并解析发现记录。
  static int MdnsCallback(int sock, const struct sockaddr* from, size_t addrlen,
                          mdns_entry_type_t entry, uint16_t query_id,
                          uint16_t rtype, uint16_t rclass, uint32_t ttl,
                          const void* data, size_t size, size_t name_offset,
                          size_t name_length, size_t record_offset,
                          size_t record_length, void* user_data) {
    (void)ttl;
    (void)name_length;
    auto* self = static_cast<Impl*>(user_data);
    try {
    char name_buffer[512] = {};
    size_t offset = name_offset;
    mdns_string_t name = mdns_string_extract(data, size, &offset, name_buffer,
                                            sizeof(name_buffer));
    if (name.str == nullptr) return 0;
    const std::string record_name(name.str, name.length);
    if (entry == MDNS_ENTRYTYPE_QUESTION) {
      self->Answer(sock, from, addrlen, query_id, rtype, rclass, record_name,
                   name);
      return 0;
    }
    if (rtype == MDNS_RECORDTYPE_PTR) {
      char buffer[512] = {};
      const mdns_string_t instance =
          mdns_record_parse_ptr(data, size, record_offset, record_length, buffer,
                                sizeof(buffer));
      if (instance.str == nullptr || instance.length == 0) return 0;
      // 只接受本服务类型的实例；服务名大小写与末尾点均不影响匹配。
      if (!EqualsName(record_name, self->service_type)) return 0;
      const std::string key = self->InstanceKey(
          std::string(instance.str, instance.length));
      if (key.empty()) return 0;
      self->TouchCandidate(key);
      self->RecordAddress(key, from, addrlen);
    } else if (rtype == MDNS_RECORDTYPE_SRV) {
      const std::string key = self->InstanceKey(record_name);
      if (key.empty()) return 0;
      char buffer[512] = {};
      const mdns_record_srv_t srv =
          mdns_record_parse_srv(data, size, record_offset, record_length, buffer,
                                sizeof(buffer));
      auto& candidate = self->TouchCandidate(key);
      candidate.port = srv.port;
      if (srv.name.str != nullptr && srv.name.length > 0) {
        candidate.target =
            NormalizeDnsName(std::string(srv.name.str, srv.name.length));
      }
      self->RecordAddress(key, from, addrlen);
    } else if (rtype == MDNS_RECORDTYPE_A) {
      // A 记录长度固定 4 字节，库函数在长度不符时返回全零地址，需要先行拦截。
      if (record_length != 4) return 0;
      sockaddr_in address{};
      mdns_record_parse_a(data, size, record_offset, record_length, &address);
      if (address.sin_addr.s_addr == 0) return 0;
      self->TouchHost(record_name).ipv4 = address;
    } else if (rtype == MDNS_RECORDTYPE_AAAA) {
      if (record_length != 16) return 0;
      sockaddr_in6 address{};
      mdns_record_parse_aaaa(data, size, record_offset, record_length, &address);
      if (IN6_IS_ADDR_UNSPECIFIED(&address.sin6_addr) ||
          !ResolveIpv6Scope(address, from, addrlen)) {
        return 0;
      }
      self->TouchHost(record_name).ipv6 = address;
    } else if (rtype == MDNS_RECORDTYPE_TXT) {
      const std::string key = self->InstanceKey(record_name);
      if (key.empty()) return 0;
      mdns_record_txt_t texts[32] = {};
      const size_t parsed = mdns_record_parse_txt(
          data, size, record_offset, record_length, texts, 32);
      auto& candidate = self->TouchCandidate(key);
      for (size_t index = 0; index < parsed; ++index) {
        if (texts[index].key.str == nullptr || texts[index].key.length == 0) continue;
        const std::string text_key(texts[index].key.str, texts[index].key.length);
        const std::string text_value =
            texts[index].value.str == nullptr
                ? std::string()
                : std::string(texts[index].value.str, texts[index].value.length);
        if (text_key == "id") candidate.device_id = text_value;
        if (text_key == "name") candidate.name = text_value;
        if (text_key == "pair") candidate.pairing = text_value == "1";
        if (text_key == "version") candidate.version = text_value;
      }
    }
    } catch (...) {
      // 发现包中的异常内容不能终止网络线程。
    }
    return 0;
  }

  /// 从实例名提取设备标识；服务类型后缀大小写无关。
  std::string InstanceKey(const std::string& full_name) const {
    return ServiceInstanceKey(full_name, service_type);
  }

  /// 记录候选最近出现时间；达到上限时先驱逐最久未见的候选。
  Candidate& TouchCandidate(const std::string& key) {
    auto found = candidates.find(key);
    if (found == candidates.end()) {
      if (candidates.size() >= kMaximumCandidates) EvictOldestCandidate();
      found = candidates.emplace(key, Candidate{}).first;
    }
    found->second.last_seen = MonotonicMillis();
    return found->second;
  }

  /// 驱逐最久未见的候选，已发布过的候选同步通知移除。
  void EvictOldestCandidate() {
    auto oldest = candidates.begin();
    for (auto item = candidates.begin(); item != candidates.end(); ++item) {
      if (item->second.last_seen < oldest->second.last_seen) oldest = item;
    }
    if (oldest == candidates.end()) return;
    if (oldest->second.emitted) {
      emit({{"type", "candidateRemoved"}, {"id", oldest->first}});
    }
    candidates.erase(oldest);
  }

  /// 记录主机地址最近出现时间；达到上限时先驱逐最久未见的主机。
  HostRecord& TouchHost(const std::string& name) {
    const std::string key = NormalizeDnsName(name);
    auto found = hosts.find(key);
    if (found == hosts.end()) {
      if (hosts.size() >= kMaximumHosts) {
        auto oldest = hosts.begin();
        for (auto item = hosts.begin(); item != hosts.end(); ++item) {
          if (item->second.last_seen < oldest->second.last_seen) oldest = item;
        }
        hosts.erase(oldest);
      }
      found = hosts.emplace(key, HostRecord{}).first;
    }
    found->second.last_seen = MonotonicMillis();
    return found->second;
  }

  /// 按地址族记录候选报文来源，双栈报文互不覆写。
  void RecordAddress(const std::string& key, const struct sockaddr* from,
                     size_t length) {
    const auto found = candidates.find(key);
    if (found == candidates.end()) return;
    RecordSourceAddress(found->second.endpoints, from, length);
  }

  /// 解析候选连接地址：优先 SRV 目标主机的 A/AAAA 记录，缺失时回退报文来源。
  bool ResolveCandidate(const Candidate& candidate, sockaddr_storage& address,
                        int& length) const {
    DiscoveredEndpoints endpoints = candidate.endpoints;
    if (!candidate.target.empty()) {
      const auto host = hosts.find(candidate.target);
      if (host != hosts.end()) {
        endpoints.record_ipv4 = host->second.ipv4;
        endpoints.record_ipv6 = host->second.ipv6;
      }
    }
    return SelectDiscoveredAddress(endpoints, address, length);
  }

  /// 回答 PTR/SRV/TXT/A/AAAA 查询。
  void Answer(int sock, const struct sockaddr* from, size_t addrlen,
              uint16_t query_id, uint16_t rtype, uint16_t rclass,
              const std::string& name, mdns_string_t raw_name) {
    if (from == nullptr || own_id.empty()) return;
    const bool service_query = EqualsName(name, service_type);
    const bool instance_query = EqualsName(name, instance);
    const bool host_query = EqualsName(name, host);
    if (!service_query && !instance_query && !host_query) return;
    mdns_record_t additional[24] = {};
    std::size_t count = 0;
    mdns_record_t answer{};
    bool has_answer = false;
    if (service_query && (rtype == MDNS_RECORDTYPE_PTR ||
                          rtype == MDNS_RECORDTYPE_ANY)) {
      answer = PtrRecord();
      has_answer = true;
      additional[count++] = SrvRecord();
      for (const auto& text : TxtRecords()) {
        if (count < 24) additional[count++] = text;
      }
    } else if (instance_query &&
               (rtype == MDNS_RECORDTYPE_SRV || rtype == MDNS_RECORDTYPE_ANY)) {
      answer = SrvRecord();
      has_answer = true;
      for (const auto& text : TxtRecords()) {
        if (count < 24) additional[count++] = text;
      }
    } else if (instance_query && rtype == MDNS_RECORDTYPE_TXT) {
      const auto texts = TxtRecords();
      if (!texts.empty()) {
        answer = texts.front();
        has_answer = true;
        for (std::size_t index = 1; index < texts.size() && count < 24; ++index) {
          additional[count++] = texts[index];
        }
      }
    } else if (host_query && (rtype == MDNS_RECORDTYPE_A ||
                              rtype == MDNS_RECORDTYPE_AAAA ||
                              rtype == MDNS_RECORDTYPE_ANY)) {
      if (!ipv4_addresses.empty() &&
          (rtype == MDNS_RECORDTYPE_A || rtype == MDNS_RECORDTYPE_ANY)) {
        answer = ARecord(ipv4_addresses.front());
        has_answer = true;
      } else if (!ipv6_addresses.empty()) {
        answer = AaaaRecord(ipv6_addresses.front());
        has_answer = true;
      }
    }
    if (!has_answer) return;
    for (const auto& address : ipv4_addresses) {
      if (count < 24) additional[count++] = ARecord(address);
    }
    for (const auto& address : ipv6_addresses) {
      if (count < 24) additional[count++] = AaaaRecord(address);
    }
    alignas(8) char buffer[8192] = {};
    if ((rclass & MDNS_UNICAST_RESPONSE) != 0) {
      mdns_query_answer_unicast(
          sock, from, addrlen, buffer, sizeof(buffer), query_id, answer.type,
          raw_name.str, raw_name.length, answer, nullptr, 0, additional, count);
    } else {
      mdns_query_answer_multicast(sock, buffer, sizeof(buffer), answer, nullptr, 0,
                                  additional, count);
    }
  }

  /// 发布新增或变化的候选，并清理过期项。
  void FlushCandidates(bool purge) {
    const std::int64_t now = MonotonicMillis();
    if (purge) {
      for (auto host = hosts.begin(); host != hosts.end();) {
        host = now - host->second.last_seen > 120000 ? hosts.erase(host)
                                                      : std::next(host);
      }
    }
    for (auto item = candidates.begin(); item != candidates.end();) {
      if (purge && now - item->second.last_seen > 120000) {
        if (item->second.emitted) {
          emit({{"type", "candidateRemoved"}, {"id", item->first}});
        }
        item = candidates.erase(item);
        continue;
      }
      Candidate& candidate = item->second;
      sockaddr_storage address{};
      int address_length = 0;
      if (candidate.port == 0 ||
          !ResolveCandidate(candidate, address, address_length)) {
        ++item;
        continue;
      }
      const std::string device_id = candidate.device_id.empty()
                                        ? item->first
                                        : candidate.device_id;
      if (item->first == own_id || device_id == own_id ||
          (!candidate.version.empty() && candidate.version != "1")) {
        ++item;
        continue;
      }
      const std::string name =
          candidate.name.empty() ? "局域网 Windows" : candidate.name;
      if (!candidate.emitted || candidate.emitted_device_id != device_id ||
          candidate.emitted_name != name ||
          candidate.emitted_pairing != candidate.pairing) {
        candidate.emitted = true;
        candidate.emitted_device_id = device_id;
        candidate.emitted_name = name;
        candidate.emitted_pairing = candidate.pairing;
        emit({{"type", "candidate"},
              {"id", item->first},
              {"deviceId", device_id},
              {"name", name},
              {"pairing", candidate.pairing}});
      }
      ++item;
    }
  }

  /// 更新已验证成员和本机网络身份。
  void Configure(const Json& configuration) {
    config = configuration;
    const Json identity = configuration.contains("identity")
                              ? configuration["identity"]
                              : Json::object();
    const std::string next_id = OptionalString(identity, "id");
    const std::string next_name = OptionalString(identity, "name");
    own_id = next_id;
    own_name = next_name.empty() ? "Windows" : next_name;
    group_id = OptionalString(configuration, "groupId");
    enabled = configuration.value("enabled", false);
    // 暂停时停止发现和周期公告；恢复后再重新发布。
    discover = configuration.value("discover", false) && enabled;
    pair_until = configuration.value("pairUntil", static_cast<std::int64_t>(0));
    pairing_allowed = pair_until > WallClockMillis();
    blocked_candidates = security_blocked;
    if (configuration.contains("blocked") && configuration["blocked"].is_array()) {
      for (const auto& item : configuration["blocked"]) {
        if (item.is_string()) blocked_candidates.insert(item.get<std::string>());
      }
    }
    allowed_pins.clear();
    member_ids.clear();
    if (configuration.contains("members") && configuration["members"].is_array()) {
      for (const auto& member : configuration["members"]) {
        if (!member.is_object()) continue;
        const std::string id = OptionalString(member, "id");
        const std::string pin = OptionalString(member, "tlsPin");
        if (id.empty() || pin.empty() || blocked_candidates.count(id) > 0) continue;
        member_ids.insert(id);
        allowed_pins.insert(pin);
      }
    }
    service_type = "_zclip._tcp.local.";
    instance = own_id + "._zclip._tcp.local.";
    host = own_id + ".local.";
    txt_values = {
        {"id", own_id},
        {"name", own_name},
        {"pair", pairing_allowed ? "1" : "0"},
        {"version", "1"},
    };
    if (discover && !own_id.empty()) {
      StartListener();
      bool network_changed = false;
      if (!mdns_sockets.empty() && mdns_identity == own_id) {
        // 网卡地址集合变化说明已切换网络，旧 mDNS 套接字绑定在失效地址上需要重建。
        EnumerateAddresses();
        network_changed =
            AddressFingerprint(ipv4_addresses, ipv6_addresses) != mdns_fingerprint;
      }
      if (mdns_sockets.empty() || mdns_identity != own_id || network_changed) {
        StartMdns();
        mdns_identity = own_id;
      } else {
        SendQueries();
        Announce();
      }
    } else {
      StopMdns();
      StopListener();
      mdns_identity.clear();
    }
    // 正式连接只保留已批准指纹；未知证书仅限当前配对窗口。
    // 连接中、握手中的会话同样要按最新列表复核，避免撤销窗口内完成握手。
    std::vector<std::string> close_ids;
    for (const auto& item : sessions) {
      if (!item.second) continue;
      const Conn& session = *item.second;
      SessionRevocationInput input;
      input.has_pin = !session.pin.empty();
      input.approved = input.has_pin && allowed_pins.count(session.pin) > 0;
      input.pairing_session = session.pairing;
      input.outgoing = session.outgoing;
      input.pairing_allowed = pairing_allowed;
      input.member_active = member_ids.count(session.candidate) > 0 &&
                            blocked_candidates.count(session.candidate) == 0;
      if (ShouldRevokeSession(input)) close_ids.push_back(item.first);
    }
    for (const auto& id : close_ids) Close(id, false, false, nullptr);
  }

  /// 释放监听、发现、会话和上下文。
  void Cleanup() {
    discover = false;
    enabled = false;
    StopMdns();
    StopListener();
    std::vector<std::string> ids;
    for (const auto& item : sessions) ids.push_back(item.first);
    for (const auto& id : ids) Close(id, false, false, nullptr);
    retries.clear();
    retry_pending.clear();
    server_context.reset();
    client_context.reset();
  }

  CryptoService& crypto;
  EventCallback emit;

  std::atomic<bool> stopping{false};
  std::thread thread;
  std::mutex task_mutex;
  /// 受 task_mutex 保护；网络线程退出后不再接收任务。
  bool accepting = true;
  std::deque<std::function<void(bool)>> tasks;
  SOCKET wake_read = INVALID_SOCKET;
  SOCKET wake_write = INVALID_SOCKET;
  std::atomic<std::uint64_t> select_timeouts{0};
  std::atomic<std::uint64_t> wake_signals{0};
  std::atomic<std::uint64_t> socket_events{0};
  std::atomic<std::uint64_t> idle_waits{0};

  Json config = Json::object();
  bool discover = false;
  bool enabled = false;
  bool pairing_allowed = false;
  std::string group_id;
  std::string own_id;
  std::string own_name;
  std::string service_type = "_zclip._tcp.local.";
  std::string instance;
  std::string host;
  std::string mdns_identity;
  std::map<std::string, std::string> txt_values;
  std::int64_t pair_until = 0;
  std::set<std::string> allowed_pins;
  std::set<std::string> member_ids;
  std::set<std::string> blocked_candidates;
  std::set<std::string> security_blocked;

  SOCKET listener = INVALID_SOCKET;
  std::uint16_t listen_port = 0;
  SslCtxPtr server_context;
  SslCtxPtr client_context;

  std::vector<int> mdns_sockets;
  std::vector<sockaddr_in> ipv4_addresses;
  std::vector<sockaddr_in6> ipv6_addresses;
  /// 启动 mDNS 时的网卡地址指纹，用于检测切换网络。
  std::vector<std::string> mdns_fingerprint;
  alignas(8) std::array<std::uint8_t, 9000> mdns_buffer{};
  std::int64_t last_query = 0;
  std::int64_t last_announce = 0;
  std::int64_t last_purge = 0;

  std::map<std::string, std::unique_ptr<Conn>> sessions;
  std::map<std::string, Candidate> candidates;
  std::map<std::string, HostRecord> hosts;
  std::map<std::string, int> attempts;
  std::set<std::string> retry_pending;
  std::vector<Retry> retries;
  std::size_t global_send = 0;
  std::size_t global_receive = 0;
};

NetworkService::NetworkService(CryptoService& crypto, EventCallback emit)
    : impl_(std::make_unique<Impl>(crypto, std::move(emit))) {}

NetworkService::~NetworkService() = default;

void NetworkService::Configure(Json configuration) {
  impl_->Invoke([this, configuration = std::move(configuration)]() mutable {
    impl_->Configure(configuration);
  });
}

void NetworkService::Connect(const std::string& candidate, bool pairing) {
  impl_->Invoke([this, candidate, pairing]() {
    impl_->ConnectInternal(candidate, pairing);
  });
}

void NetworkService::Send(const std::string& connection_id, Json message) {
  impl_->Invoke([this, connection_id, message = std::move(message)]() mutable {
    const auto found = impl_->sessions.find(connection_id);
    if (found == impl_->sessions.end() ||
        found->second->state != Impl::State::kReady) {
      Fail(ErrorCode::kNetwork, "局域网连接暂不可用");
    }
    Impl::Conn& session = *found->second;
    const Bytes payload = StringBytes(StableJson(message));
    const Bytes frame = FrameDecoder::Encode(payload);
    if (impl_->global_send + frame.size() > kMaximumInflight) {
      Fail(ErrorCode::kNetwork, "局域网发送缓冲已满，请稍后重试");
    }
    for (std::size_t offset = 0; offset < frame.size(); offset += kChunkBytes) {
      const std::size_t end = std::min(offset + kChunkBytes, frame.size());
      session.send_queue.emplace_back(frame.begin() + static_cast<std::ptrdiff_t>(offset),
                                      frame.begin() + static_cast<std::ptrdiff_t>(end));
      session.send_bytes += end - offset;
      impl_->global_send += end - offset;
    }
  });
}

std::string NetworkService::PairingCode(const std::string& connection_id,
                                        const Bytes& transcript) {
  return impl_->Invoke([this, connection_id, transcript]() {
    const auto found = impl_->sessions.find(connection_id);
    if (found == impl_->sessions.end() ||
        found->second->state != Impl::State::kReady ||
        found->second->ssl == nullptr) {
      Fail(ErrorCode::kSecurity, "无法读取当前 TLS 会话");
    }
    Bytes material(32);
    // 预留完整容量，避免追加 transcript 时扩容把未清零的旧缓冲直接释放。
    material.reserve(32 + transcript.size());
    // 导出的密钥材料无论成功或异常都在离开作用域时清零。
    const ScopedWipe material_wipe(material);
    if (SSL_export_keying_material(
            found->second->ssl.get(), material.data(), material.size(),
            kExporterLabel, sizeof(kExporterLabel) - 1, nullptr, 0, 0) != 1) {
      Fail(ErrorCode::kSecurity, "无法导出当前 TLS 会话");
    }
    material.insert(material.end(), transcript.begin(), transcript.end());
    std::string code = Sha256Hex(material).substr(0, 12);
    std::transform(code.begin(), code.end(), code.begin(),
                   [](unsigned char value) { return std::toupper(value); });
    std::string grouped;
    for (std::size_t index = 0; index < code.size(); index += 4) {
      if (!grouped.empty()) grouped.push_back(' ');
      grouped += code.substr(index, 4);
    }
    return grouped;
  });
}

void NetworkService::Disconnect(const std::string& connection_id) {
  impl_->Invoke([this, connection_id]() {
    impl_->Close(connection_id, false, false, nullptr);
  });
}

void NetworkService::Stop() {
  if (impl_->stopping.load()) return;
  impl_->Invoke([this]() { impl_->Cleanup(); });
}

Json NetworkService::Statistics() {
  return impl_->Invoke([this]() {
    return Json{
        {"select_timeouts", impl_->select_timeouts.load()},
        {"wake_signals", impl_->wake_signals.load()},
        {"socket_events", impl_->socket_events.load()},
        {"idle_waits", impl_->idle_waits.load()},
        {"discover", impl_->discover},
        {"enabled", impl_->enabled},
        {"listener", impl_->listener != INVALID_SOCKET},
        {"listen_port", impl_->listen_port},
        {"mdns_sockets", impl_->mdns_sockets.size()},
        {"sessions", impl_->sessions.size()},
        {"retries", impl_->retries.size()},
    };
  });
}

}  // namespace zclip::native
