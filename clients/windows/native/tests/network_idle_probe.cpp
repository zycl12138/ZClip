#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <thread>

#include "zclip/native/crypto_service.h"
#include "zclip/native/network_service.h"
#include "zclip/native/secret_vault.h"

namespace {

using zclip::native::Bytes;
using zclip::native::CryptoService;
using zclip::native::Json;
using zclip::native::NetworkService;
using zclip::native::SecretFileAccess;
using zclip::native::SecretVault;

/// 仅驻留内存的密钥文件替身；探针不访问数据库、剪贴板或网络。
class MemoryFiles : public SecretFileAccess {
 public:
  /// 不存在的材料返回空。
  std::optional<Bytes> Read(const std::string& name) override {
    const auto item = files.find(name);
    if (item == files.end()) return std::nullopt;
    return item->second;
  }

  /// 创建测试材料，不写入磁盘。
  void Create(const std::string& name, const Bytes& data) override {
    files.emplace(name, data);
  }

 private:
  std::map<std::string, Bytes> files;
};

/// 读取空闲观察秒数。
int Seconds(int argc, char** argv) {
  if (argc < 2) return 60;
  const int value = std::atoi(argv[1]);
  return value > 0 && value <= 300 ? value : 60;
}

/// 读取单调时钟毫秒。
std::int64_t NowMillis() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

/// 返回观察窗口内新增的 select 超时次数。
std::int64_t TimeoutsBetween(const Json& before, const Json& after) {
  return after.value("select_timeouts", static_cast<std::int64_t>(0)) -
         before.value("select_timeouts", static_cast<std::int64_t>(0));
}

}  // namespace

/// 观察空闲、Stop 与析构路径，确认没有固定周期唤醒且退出能唤醒等待线程。
int main(int argc, char** argv) {
  const int seconds = Seconds(argc, argv);
  SecretVault vault(std::make_unique<MemoryFiles>());
  CryptoService crypto(vault);
  auto network = std::make_unique<NetworkService>(crypto, [](Json) {});
  const Json before = network->Statistics();
  std::this_thread::sleep_for(std::chrono::seconds(seconds));
  const Json after = network->Statistics();
  const std::int64_t idle_timeouts = TimeoutsBetween(before, after);

  const std::int64_t stop_start = NowMillis();
  network->Stop();
  const std::int64_t stop_wake_ms = NowMillis() - stop_start;
  const Json stopped = network->Statistics();
  std::this_thread::sleep_for(std::chrono::seconds(2));
  const Json after_stop = network->Statistics();
  const std::int64_t stopped_timeouts = TimeoutsBetween(stopped, after_stop);

  const std::int64_t shutdown_start = NowMillis();
  network.reset();
  const std::int64_t shutdown_ms = NowMillis() - shutdown_start;

  const bool clean_state =
      !after_stop.value("discover", true) &&
      !after_stop.value("listener", true) &&
      after_stop.value("mdns_sockets", static_cast<std::int64_t>(1)) == 0 &&
      after_stop.value("sessions", static_cast<std::int64_t>(1)) == 0 &&
      after_stop.value("retries", static_cast<std::int64_t>(1)) == 0;
  const bool pass = idle_timeouts == 0 && stopped_timeouts == 0 &&
                    clean_state && stop_wake_ms < 1000 && shutdown_ms < 2000;
  const Json report = {
      {"seconds", seconds},
      {"before", before},
      {"after", after},
      {"periodic_select_timeouts", idle_timeouts},
      {"expected_periodic_select_timeouts", 0},
      {"stop_wake_ms", stop_wake_ms},
      {"shutdown_wake_ms", shutdown_ms},
      {"stopped", stopped},
      {"after_stop", after_stop},
      {"periodic_after_stop", stopped_timeouts},
      {"stopped_state_clean", clean_state},
      {"status", pass ? "pass" : "fail"},
  };
  std::cout << report.dump(2) << std::endl;
  return pass ? EXIT_SUCCESS : EXIT_FAILURE;
}
