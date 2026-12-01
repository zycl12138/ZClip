#ifndef RUNNER_APP_HOST_H_
#define RUNNER_APP_HOST_H_

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <flutter/flutter_view_controller.h>

#include <memory>

#include "desktop_service.h"
#include "native_bridge.h"

/// 装配双 Flutter 引擎、原生窗口、托盘、通道和生命周期。
class AppHost {
 public:
  /// 使用应用实例创建宿主。
  explicit AppHost(HINSTANCE instance);

  /// 按顺序释放引擎、原生服务和窗口。
  ~AppHost();

  AppHost(const AppHost&) = delete;
  AppHost& operator=(const AppHost&) = delete;

  /// 创建窗口、双引擎和方法通道。
  bool Initialize();

  /// 运行 Windows 消息循环。
  int Run();

 private:
  /// 主引擎首帧后显示主窗口。
  void ShowMainWhenReady();

  /// 停用窗口回调，按依赖顺序释放桥接、引擎和窗口。
  void Shutdown();

  HINSTANCE instance_;
  std::unique_ptr<DesktopService> desktop_;
  std::unique_ptr<flutter::FlutterViewController> main_controller_;
  std::unique_ptr<flutter::FlutterViewController> floating_controller_;
  std::unique_ptr<NativeBridge> bridge_;
};

#endif  // RUNNER_APP_HOST_H_
