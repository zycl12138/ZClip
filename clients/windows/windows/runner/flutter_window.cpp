#include "flutter_window.h"

#include <optional>

#include "flutter/generated_plugin_registrant.h"

/// 使用指定 Flutter 工程创建原生窗口实例。
FlutterWindow::FlutterWindow(const flutter::DartProject& project)
    : project_(project) {}

/// 销毁 Flutter 窗口实例。
FlutterWindow::~FlutterWindow() {}

/// 初始化 Flutter 控制器并绑定原生子窗口。
bool FlutterWindow::OnCreate() {
  if (!Win32Window::OnCreate()) {
    return false;
  }

  RECT frame = GetClientArea();

  // 控制器尺寸必须与窗口一致，避免启动时
  // 重复创建和销毁渲染表面。
  flutter_controller_ = std::make_unique<flutter::FlutterViewController>(
      frame.right - frame.left, frame.bottom - frame.top, project_);
  // 确认控制器的引擎和视图已初始化成功。
  if (!flutter_controller_->engine() || !flutter_controller_->view()) {
    return false;
  }
  RegisterPlugins(flutter_controller_->engine());
  SetChildContent(flutter_controller_->view()->GetNativeWindow());

  flutter_controller_->engine()->SetNextFrameCallback([&]() {
    this->Show();
  });

  // Flutter 可能在窗口显示回调注册前完成首帧。
  // 下面的调用确保仍有待绘制帧，使窗口能够显示；
  // 若首帧尚未完成，则不会产生额外操作。
  flutter_controller_->ForceRedraw();

  return true;
}

/// 释放 Flutter 控制器后清理基础窗口资源。
void FlutterWindow::OnDestroy() {
  if (flutter_controller_) {
    flutter_controller_ = nullptr;
  }

  Win32Window::OnDestroy();
}

/// 优先将原生消息交给 Flutter，再处理窗口自身事件。
LRESULT
FlutterWindow::MessageHandler(HWND hwnd, UINT const message,
                              WPARAM const wparam,
                              LPARAM const lparam) noexcept {
  // 优先让 Flutter 引擎和插件处理原生窗口消息。
  if (flutter_controller_) {
    std::optional<LRESULT> result =
        flutter_controller_->HandleTopLevelWindowProc(hwnd, message, wparam,
                                                      lparam);
    if (result) {
      return *result;
    }
  }

  switch (message) {
    case WM_FONTCHANGE:
      flutter_controller_->engine()->ReloadSystemFonts();
      break;
  }

  return Win32Window::MessageHandler(hwnd, message, wparam, lparam);
}
