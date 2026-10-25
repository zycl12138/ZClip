#ifndef RUNNER_FLUTTER_WINDOW_H_
#define RUNNER_FLUTTER_WINDOW_H_

#include <flutter/dart_project.h>
#include <flutter/flutter_view_controller.h>

#include <memory>

#include "win32_window.h"

/// 仅负责承载 Flutter 视图的原生窗口。
class FlutterWindow : public Win32Window {
 public:
  /// 创建承载指定 project 的 Flutter 视图窗口。
  explicit FlutterWindow(const flutter::DartProject& project);
  /// 销毁 Flutter 窗口实例。
  virtual ~FlutterWindow();

 protected:
  /// 重写 Win32Window 的窗口生命周期与消息处理。
  /// 初始化窗口和 Flutter 内容。
  bool OnCreate() override;
  /// 清理 Flutter 内容和窗口资源。
  void OnDestroy() override;
  /// 处理 Flutter 窗口的原生消息。
  LRESULT MessageHandler(HWND window, UINT const message, WPARAM const wparam,
                         LPARAM const lparam) noexcept override;

 private:
  /// 当前窗口运行的 Flutter 工程。
  flutter::DartProject project_;

  /// 当前窗口承载的 Flutter 控制器。
  std::unique_ptr<flutter::FlutterViewController> flutter_controller_;
};

#endif  // RUNNER_FLUTTER_WINDOW_H_ 头文件保护结束
