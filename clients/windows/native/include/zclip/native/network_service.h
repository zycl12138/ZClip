#ifndef ZCLIP_NATIVE_NETWORK_SERVICE_H_
#define ZCLIP_NATIVE_NETWORK_SERVICE_H_

#include <cstdint>
#include <functional>
#include <memory>
#include <string>

#include "zclip/native/crypto_service.h"
#include "zclip/native/json_util.h"

namespace zclip::native {

/// 局域网发现、TLS 1.3 与有界协议分帧；所有操作在独立串行事件循环执行。
class NetworkService {
 public:
  /// 原生网络事件出口，必须线程安全。
  using EventCallback = std::function<void(Json)>;

  /// 使用本机密码服务和事件出口创建网络服务。
  NetworkService(CryptoService& crypto, EventCallback emit);

  /// 停止网络线程并释放套接字。
  ~NetworkService();

  NetworkService(const NetworkService&) = delete;
  NetworkService& operator=(const NetworkService&) = delete;

  /// 应用已验证成员、组、配对窗口和发现开关。
  void Configure(Json configuration);

  /// 连接一个已发现候选；配对模式只作用于本次连接。
  void Connect(const std::string& candidate, bool pairing);

  /// 发送已受保护的协议消息；未认证连接不容许业务内容。
  void Send(const std::string& connection_id, Json message);

  /// 从实际 TLS 会话导出核对码，transcript 为双方稳定握手字节。
  std::string PairingCode(const std::string& connection_id,
                          const Bytes& transcript);

  /// 关闭指定连接，不触发自动重试。
  void Disconnect(const std::string& connection_id);

  /// 关闭发现、监听和全部连接。
  void Stop();

  /// 返回网络等待诊断计数，供空闲验收探针使用。
  Json Statistics();

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace zclip::native

#endif  // ZCLIP_NATIVE_NETWORK_SERVICE_H_
