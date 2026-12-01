#include <winsock2.h>

#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <iostream>
#include <map>
#include <mutex>
#include <thread>

#include "zclip/native/clipboard_service.h"
#include "zclip/native/network_service.h"
#include "zclip/native/platform_util.h"

namespace {
using namespace zclip::native;

/// 仅保存在内存中的独立设备密钥，不访问数据库或真实用户身份。
class MemoryFiles : public SecretFileAccess {
 public:
  /// 读取探针自己生成的材料。
  std::optional<Bytes> Read(const std::string &name) override {
    const auto found = files_.find(name);
    return found == files_.end() ? std::nullopt
                                 : std::optional<Bytes>(found->second);
  }

  /// 保存新材料，拒绝意外覆盖。
  void Create(const std::string &name, const Bytes &value) override {
    if (!files_.emplace(name, value).second)
      throw std::runtime_error("重复材料");
  }

 private:
  std::map<std::string, Bytes> files_;
};

/// 收集真实网络线程事件，等待有截止时间，不进行固定频率轮询。
class Events {
 public:
  /// 接纳网络线程发出的事件。
  void Push(Json event) {
    std::lock_guard<std::mutex> lock(mutex_);
    events_.push_back(std::move(event));
    condition_.notify_all();
  }

  /// 等待指定类型和可选设备的事件，超时后报告固定错误。
  Json Wait(const std::string &type, const std::string &device = "") {
    std::unique_lock<std::mutex> lock(mutex_);
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds(20);
    while (true) {
      for (auto item = events_.begin(); item != events_.end(); ++item) {
        if (item->value("type", std::string()) == type &&
            (device.empty() ||
             item->value("deviceId", std::string()) == device)) {
          Json result = std::move(*item);
          events_.erase(item);
          return result;
        }
      }
      if (condition_.wait_until(lock, deadline) == std::cv_status::timeout) {
        throw std::runtime_error("等待网络事件超时");
      }
    }
  }

 private:
  std::mutex mutex_;
  std::condition_variable condition_;
  std::deque<Json> events_;
};

/// 创建配对期或正式授权配置，不需要同步核心或数据库。
Json Configuration(const Json &own, const Json &peer, bool pairing) {
  Json identity = own;
  identity["name"] = "ZClip 本机验证";
  return {{"identity", identity},
          {"enabled", true},
          {"discover", true},
          {"groupId", "qa-group"},
          {"pairUntil", pairing ? WallClockMillis() + 60000 : 0},
          {"members", pairing ? Json::array() : Json::array({peer})}};
}

/// 生成受保护测试消息，经真实 TLS 发送并在对端验证签名和解密。
void Exchange(CryptoService &source, CryptoService &target,
              NetworkService &network, Events &received,
              const std::string &connection,
              const Bytes &payload =
                  StringBytes("{\"kind\":\"text\",\"text\":\"本机验证 😀\"}")) {
  const Json own = source.Identity();
  const Json peer = target.Identity();
  const Json header = {{"id", NewId()},
                       {"source", own["id"]},
                       {"targets", Json::array({peer["id"]})}};
  const Json envelope = source.Seal(
      header, CanonicalBytes(header), payload,
      Json::array(
          {{{"id", peer["id"]}, {"exchangeKey", peer["exchangeKey"]}}}));
  network.Send(connection, Json{{"kind", "qa"}, {"envelope", envelope}});
  const auto event = received.Wait("message");
  if (target.Open(event.at("message").at("envelope"),
                  own.at("signingKey").get<std::string>(),
                  peer.at("id").get<std::string>()) != payload) {
    throw std::runtime_error("密文校验失败");
  }
}

/// 断言一个探针条件，不输出密钥、核对码或消息正文。
void Check(bool passed) {
  if (!passed) throw std::runtime_error("集成探针断言失败");
}
}  // namespace

/// 验证真实发现、配对、加密双向通信、重连、证书阻断和握手空闲等待。
int main() {
  Json report = Json::object();
  std::string stage = "初始化";
  try {
    SecretVault left_vault(std::make_unique<MemoryFiles>());
    SecretVault right_vault(std::make_unique<MemoryFiles>());
    CryptoService left_crypto(left_vault), right_crypto(right_vault);
    const Json left_id = left_crypto.Identity(),
               right_id = right_crypto.Identity();
    Events left_events, right_events;
    NetworkService left(left_crypto, [&left_events](Json e) {
      left_events.Push(std::move(e));
    });
    NetworkService right(right_crypto, [&right_events](Json e) {
      right_events.Push(std::move(e));
    });
    left.Configure(Configuration(left_id, right_id, true));
    right.Configure(Configuration(right_id, left_id, true));
    stage = "发现";
    const auto candidate = left_events.Wait("candidate", right_id.at("id"));
    left.Connect(candidate.at("id"), true);
    auto left_connection =
        left_events.Wait("connected").at("id").get<std::string>();
    auto right_connection =
        right_events.Wait("connected").at("id").get<std::string>();
    report["discovery_and_srv_connect"] = true;
    stage = "配对与双向密文";
    const auto transcript = StringBytes("zclip.qa.transcript.v1");
    Check(left.PairingCode(left_connection, transcript) ==
          right.PairingCode(right_connection, transcript));
    Exchange(left_crypto, right_crypto, left, right_events, left_connection);
    Exchange(right_crypto, left_crypto, right, left_events, right_connection);
    BITMAPV5HEADER bitmap{};
    bitmap.bV5Size = sizeof(bitmap);
    bitmap.bV5Width = 1;
    bitmap.bV5Height = -1;
    bitmap.bV5Planes = 1;
    bitmap.bV5BitCount = 32;
    bitmap.bV5Compression = BI_BITFIELDS;
    bitmap.bV5RedMask = 0x00ff0000;
    bitmap.bV5GreenMask = 0x0000ff00;
    bitmap.bV5BlueMask = 0x000000ff;
    bitmap.bV5AlphaMask = 0xff000000;
    Bytes dib(sizeof(bitmap) + 4, 128);
    std::memcpy(dib.data(), &bitmap, sizeof(bitmap));
    const auto png = ClipboardService::NormalizePng(dib, false, 1024);
    const auto image_payload = StringBytes(
        StableJson(Json{{"kind", "image"}, {"png", Base64Encode(png)}}));
    Exchange(left_crypto, right_crypto, left, right_events, left_connection,
             image_payload);
    Exchange(right_crypto, left_crypto, right, left_events, right_connection,
             image_payload);
    report["bidirectional_encrypted_png"] = true;
    report["pairing_and_bidirectional_encryption"] = true;
    stage = "正式授权重连";
    left.Configure(Configuration(left_id, right_id, false));
    right.Configure(Configuration(right_id, left_id, false));
    left.Disconnect(left_connection);
    left_events.Wait("disconnected");
    right_events.Wait("disconnected");
    left.Connect(candidate.at("id"), false);
    left_connection = left_events.Wait("connected").at("id").get<std::string>();
    right_events.Wait("connected");
    Exchange(left_crypto, right_crypto, left, right_events, left_connection);
    report["authorized_reconnect"] = true;
    stage = "未知证书阻断";
    Json denied = Configuration(right_id, left_id, false);
    denied["members"] = Json::array();
    right.Configure(denied);
    right_events.Wait("disconnected");
    left_events.Wait("disconnected");
    left.Connect(candidate.at("id"), false);
    right_events.Wait("error");
    report["unknown_certificate_blocked"] = true;
    stage = "无数据握手空闲等待";
    const Json stats = right.Statistics();
    SOCKET stalled = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    Check(stalled != INVALID_SOCKET);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(stats.at("listen_port").get<std::uint16_t>());
    const int connected = connect(
        stalled, reinterpret_cast<sockaddr *>(&address), sizeof(address));
    if (connected != 0) {
      closesocket(stalled);
      throw std::runtime_error("回环连接失败");
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    const auto before =
        right.Statistics().at("socket_events").get<std::uint64_t>();
    std::this_thread::sleep_for(std::chrono::seconds(1));
    const auto after =
        right.Statistics().at("socket_events").get<std::uint64_t>();
    Check(after - before < 20);
    report["stalled_handshake_socket_events"] = after - before;
    stage = "握手超时释放";
    // 对端不发送 ClientHello，五秒握手期限必须主动关闭连接。
    const DWORD receive_timeout = 7000;
    Check(setsockopt(stalled, SOL_SOCKET, SO_RCVTIMEO,
                     reinterpret_cast<const char *>(&receive_timeout),
                     sizeof(receive_timeout)) == 0);
    char unused = 0;
    const int received = recv(stalled, &unused, sizeof(unused), 0);
    closesocket(stalled);
    Check(received == 0);
    report["handshake_timeout_closes_socket"] = true;
    stage = "取消未完成握手";
    stalled = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    Check(stalled != INVALID_SOCKET);
    Check(connect(stalled, reinterpret_cast<sockaddr *>(&address),
                  sizeof(address)) == 0);
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    Check(right.Statistics().at("sessions").get<std::size_t>() > 0);
    const auto stop_started = std::chrono::steady_clock::now();
    left.Stop();
    right.Stop();
    const auto stop_millis =
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - stop_started)
            .count();
    closesocket(stalled);
    Check(left.Statistics().at("sessions") == 0 &&
          right.Statistics().at("sessions") == 0);
    Check(stop_millis < 2000);
    report["cancel_handshake_stop_millis"] = stop_millis;
    report["stop_releases_sessions"] = true;
    report["status"] = "pass";
    std::cout << report.dump(2) << std::endl;
    return EXIT_SUCCESS;
  } catch (const std::exception &) {
    report["status"] = "fail";
    report["stage"] = stage;
    std::cout << report.dump(2) << std::endl;
    return EXIT_FAILURE;
  }
}
