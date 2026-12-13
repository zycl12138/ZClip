#ifndef RUNNER_NATIVE_BRIDGE_H_
#define RUNNER_NATIVE_BRIDGE_H_

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <flutter/binary_messenger.h>
#include <flutter/encodable_value.h>
#include <flutter/event_channel.h>
#include <flutter/event_sink.h>
#include <flutter/flutter_engine.h>
#include <flutter/method_channel.h>
#include <flutter/method_result.h>

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>

#include "desktop_service.h"
#include "zclip/native/json_util.h"
#include "zclip/native/main_thread_tasks.h"

namespace zclip::native {
class SecretVault;
class CryptoService;
class EncryptedStore;
class NetworkService;
class ClipboardService;
}  // namespace zclip::native

/// 主引擎原生能力桥接；副引擎只代理快照和命令。
class NativeBridge {
 public:
  /// 后台事件回到主线程的自定义消息。
  static constexpr unsigned int kEventMessage = 0x8520;
  /// 明确退出动作回到消息循环的消息。
  static constexpr unsigned int kQuitMessage = 0x8521;
  /// 退出等待超时计时器。
  static constexpr UINT_PTR kQuitWatchdog = 0x9600;

  /// 绑定桌面服务、主窗口、主引擎和消息通道。
  NativeBridge(DesktopService* desktop, HWND window,
               flutter::FlutterEngine* engine,
               flutter::BinaryMessenger* messenger);

  /// 停止后台线程和原生服务。
  ~NativeBridge();

  NativeBridge(const NativeBridge&) = delete;
  NativeBridge& operator=(const NativeBridge&) = delete;

  /// 注册副引擎快照与命令代理。
  void RegisterFloating(flutter::BinaryMessenger* messenger);

  /// 从任意线程发送受控事件到 Dart。
  void Emit(zclip::native::Json event);

  /// 转发主窗口原生消息。
  void HandleWindowMessage(HWND window, UINT message, WPARAM wparam,
                           LPARAM lparam);

  /// 记录副引擎可见性并通知界面。
  void SetFloatingVisible(bool visible);

  /// 请求副引擎搜索焦点。
  void FocusFloating();

  /// 请主引擎执行命令并返回真实错误。
  void RequestMainCommand(
      const std::string& name, zclip::native::Json arguments,
      std::function<void(std::optional<std::string>)> completion);

 private:
  /// 初始化私有密钥、加密存储和局域网服务。
  zclip::native::Json Initialize();

  /// 执行后台存储、密码和网络命令；列表查询可携带取消谓词。
  zclip::native::Json BackgroundCall(
      const std::string& method, const zclip::native::Json& args,
      const std::function<bool()>& should_cancel = {});

  /// 登记作用域搜索代次，使同作用域旧查询尽早停止。
  std::uint64_t BeginSearchScope(const std::string& scope);

  /// 判断作用域搜索代次是否已过期。
  bool IsSearchCancelled(const std::string& scope, std::uint64_t token);

  /// 合并副引擎已实际应用的轻量版本号，逐项取较大值防止乱序回执倒退进度。
  void MergeFloatingVersions(const zclip::native::Json& raw);

  /// 返回副引擎当前已确认的版本号字典，供主引擎按需对齐增量快照。
  zclip::native::Json FloatingVersionsJson() const;

  /// 将快照投递给副引擎并等待落地回执；仅在副引擎实际处理后推进已确认版本。
  void DeliverFloatingState(zclip::native::Json state,
                            std::function<void(bool)> completion = {});

  /// 处理主线程剪贴板与窗口命令。
  void HandleMainCall(const std::string& method,
                      const zclip::native::Json& args,
                      std::shared_ptr<flutter::MethodResult<flutter::EncodableValue>>
                          result);

  /// 处理主方法通道调用。
  void HandleNativeCall(
      const flutter::MethodCall<flutter::EncodableValue>& call,
      std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result);

  /// 向 Dart 结果发送成功 JSON。
  void ReplySuccess(
      const std::shared_ptr<flutter::MethodResult<flutter::EncodableValue>>& result,
      const zclip::native::Json& value);

  /// 向 Dart 结果发送受控错误。
  void ReplyError(
      const std::shared_ptr<flutter::MethodResult<flutter::EncodableValue>>& result,
      const std::string& code, const std::string& message);

  /// 后台线程主循环。
  void WorkerLoop();

  /// 投递后台任务。
  void Post(std::function<void()> task);

  /// 主线程发送已排队事件。
  void FlushEvents();

  /// 用窗口消息投递原生回复，队列独占回调所有权。
  void PostMain(std::function<void()> task);

  /// 启动退出等待超时。
  void StartQuitWatchdog();

  DesktopService* desktop_;
  HWND window_;
  flutter::FlutterEngine* engine_;
  std::unique_ptr<flutter::MethodChannel<flutter::EncodableValue>> native_channel_;
  std::unique_ptr<flutter::MethodChannel<flutter::EncodableValue>> ui_channel_;
  std::unique_ptr<flutter::EventChannel<flutter::EncodableValue>> event_channel_;
  std::unique_ptr<flutter::MethodChannel<flutter::EncodableValue>> floating_ui_;
  std::unique_ptr<zclip::native::SecretVault> vault_;
  std::unique_ptr<zclip::native::CryptoService> crypto_;
  std::unique_ptr<zclip::native::EncryptedStore> store_;
  std::unique_ptr<zclip::native::NetworkService> network_;
  std::unique_ptr<zclip::native::ClipboardService> clipboard_;
  std::unique_ptr<flutter::EventSink<flutter::EncodableValue>> event_sink_;

  std::thread worker_;
  std::mutex worker_mutex_;
  std::condition_variable worker_condition_;
  std::deque<std::function<void()>> tasks_;
  bool worker_stopping_ = false;

  std::mutex event_mutex_;
  std::mutex search_mutex_;
  std::map<std::string, std::uint64_t> search_generations_;
  std::shared_ptr<std::atomic<bool>> alive_ =
      std::make_shared<std::atomic<bool>>(true);
  zclip::native::MainThreadTasks main_replies_;
  std::deque<zclip::native::Json> queued_events_;
  std::deque<zclip::native::Json> pending_events_;

  zclip::native::Json snapshot_ = zclip::native::Json::object();
  bool floating_visible_ = false;
  std::map<std::string, std::int64_t> floating_applied_versions_;
  std::uint64_t floating_visibility_seq_ = 0;
  bool restored_checkpoint_ = false;
  bool quit_watchdog_active_ = false;
  zclip::native::Json capture_checkpoint_;
  std::mutex checkpoint_mutex_;
  bool initialized_ = false;
  std::atomic<bool> event_sink_active_{false};
  HANDLE data_lock_ = INVALID_HANDLE_VALUE;
};

#endif  // RUNNER_NATIVE_BRIDGE_H_
