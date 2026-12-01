#include "app_host.h"

#include "flutter/generated_plugin_registrant.h"

#include <functional>
#include <optional>
#include <string>
#include <utility>

AppHost::AppHost(HINSTANCE instance) : instance_(instance) {}

/// 清理正常退出和初始化中途失败两种路径。
AppHost::~AppHost() { Shutdown(); }

/// 配置双窗口消息路由并启动各自的 Flutter 引擎。
bool AppHost::Initialize() {
  DesktopService::Callbacks callbacks;
  callbacks.emit = [this](zclip::native::Json event) {
    if (bridge_ != nullptr) bridge_->Emit(std::move(event));
  };
  callbacks.request = [this](
                          std::string name, zclip::native::Json arguments,
                          std::function<void(std::optional<std::string>)>
                              completion) {
    if (bridge_ != nullptr) {
      bridge_->RequestMainCommand(name, std::move(arguments),
                                  std::move(completion));
    } else if (completion) {
      completion("应用正在恢复，请稍后重试");
    }
  };
  callbacks.focus_floating = [this]() {
    if (bridge_ != nullptr) bridge_->FocusFloating();
  };
  callbacks.visibility = [this](bool visible) {
    if (bridge_ != nullptr) bridge_->SetFloatingVisible(visible);
  };
  callbacks.message = [this](HWND window, UINT message, WPARAM wparam,
                             LPARAM lparam) {
    if (bridge_ != nullptr) {
      bridge_->HandleWindowMessage(window, message, wparam, lparam);
    }
  };
  callbacks.top_level_message =
      [this](HWND window, UINT message, WPARAM wparam,
             LPARAM lparam) -> std::optional<LRESULT> {
    flutter::FlutterViewController* controller = nullptr;
    if (window == desktop_->main_window()) {
      controller = main_controller_.get();
    } else if (window == desktop_->floating_window()) {
      controller = floating_controller_.get();
    }
    if (controller == nullptr || controller->engine() == nullptr) {
      return std::nullopt;
    }
    // 字体变更始终通知所属引擎，插件仍可处理同一条顶层消息。
    if (message == WM_FONTCHANGE) controller->engine()->ReloadSystemFonts();
    return controller->HandleTopLevelWindowProc(window, message, wparam, lparam);
  };
  desktop_ = std::make_unique<DesktopService>(instance_, std::move(callbacks));
  if (!desktop_->Create()) return false;

  const flutter::DartProject main_project(L"data");
  main_controller_ = std::make_unique<flutter::FlutterViewController>(
      1280, 720, main_project);
  if (main_controller_->engine() == nullptr ||
      main_controller_->view() == nullptr) {
    return false;
  }
  RegisterPlugins(main_controller_->engine());
  desktop_->AttachMainView(main_controller_->view()->GetNativeWindow());

  // 先注册主通道，再创建副引擎，避免副引擎初始化期间主入口请求落空。
  bridge_ = std::make_unique<NativeBridge>(
      desktop_.get(), desktop_->main_window(), main_controller_->engine(),
      main_controller_->engine()->messenger());

  flutter::DartProject floating_project(L"data");
  floating_project.set_dart_entrypoint("floatingMain");
  floating_controller_ = std::make_unique<flutter::FlutterViewController>(
      380, 510, floating_project);
  if (floating_controller_->engine() == nullptr ||
      floating_controller_->view() == nullptr) {
    return false;
  }
  RegisterPlugins(floating_controller_->engine());
  desktop_->AttachFloatingView(floating_controller_->view()->GetNativeWindow());

  bridge_->RegisterFloating(floating_controller_->engine()->messenger());
  ShowMainWhenReady();
  return true;
}

void AppHost::ShowMainWhenReady() {
  main_controller_->engine()->SetNextFrameCallback([this]() {
    if (desktop_ != nullptr) desktop_->ShowMain();
  });
  main_controller_->ForceRedraw();
}

/// 分发原生消息，并在消息循环结束后清理宿主。
int AppHost::Run() {
  MSG message{};
  while (GetMessageW(&message, nullptr, 0, 0) > 0) {
    TranslateMessage(&message);
    DispatchMessageW(&message);
  }
  Shutdown();
  return static_cast<int>(message.wParam);
}

/// 在销毁引擎之前解绑 HWND 子类，并在窗口仍有效时关闭桥接。
void AppHost::Shutdown() {
  if (desktop_ != nullptr) desktop_->PrepareForShutdown();
  bridge_.reset();
  floating_controller_.reset();
  main_controller_.reset();
  desktop_.reset();
}
