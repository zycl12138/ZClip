#ifndef RUNNER_DESKTOP_SERVICE_H_
#define RUNNER_DESKTOP_SERVICE_H_

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <functional>
#include <memory>
#include <optional>
#include <string>

#include "zclip/native/json_util.h"

/// 管理主窗口、浮窗、托盘、全局快捷键和可取消吸附动画。
class DesktopService {
 public:
  /// 桌面服务向 Runner 暴露的受控回调。
  struct Callbacks {
    /// 向主引擎发送桌面命令或受控事件。
    std::function<void(zclip::native::Json)> emit;
    /// 请主引擎保存设置并返回真实错误。
    std::function<void(std::string, zclip::native::Json,
                       std::function<void(std::optional<std::string>)>)>
        request;
    /// 浮窗显式唤出后请求搜索焦点。
    std::function<void()> focus_floating;
    /// 通知副引擎实际可见性。
    std::function<void(bool)> visibility;
    /// 原生消息转发，用于剪贴板、计时器和事件队列。
    std::function<void(HWND, UINT, WPARAM, LPARAM)> message;
    /// 将顶层消息交给对应的 Flutter 引擎和插件，可返回已处理的结果。
    std::function<std::optional<LRESULT>(HWND, UINT, WPARAM, LPARAM)>
        top_level_message;
  };

  /// 使用应用实例和回调创建桌面服务。
  DesktopService(HINSTANCE instance, Callbacks callbacks);

  /// 释放窗口、托盘、钩子和快捷键。
  ~DesktopService();

  DesktopService(const DesktopService&) = delete;
  DesktopService& operator=(const DesktopService&) = delete;

  /// 注册并创建主窗口与浮窗，初始均隐藏。
  bool Create();

  /// 返回主窗口句柄。
  HWND main_window() const;

  /// 返回浮窗句柄。
  HWND floating_window() const;

  /// 将主引擎 Flutter 视图挂到主窗口正文区。
  void AttachMainView(HWND view);

  /// 将副引擎 Flutter 视图挂到浮窗正文区。
  void AttachFloatingView(HWND view);

  /// 在 Flutter 引擎销毁前解绑子视图并停用异步回调。
  void PrepareForShutdown();

  /// 使用主引擎已提交快照更新设备名称和固定状态。
  void UpdateSnapshot(const zclip::native::Json& snapshot);

  /// 应用窗口偏好并返回能力快照。
  zclip::native::Json Apply(const zclip::native::Json& settings);

  /// 应用一帧双窗背景通透度预览并返回实际生效值。
  zclip::native::Json AppearancePreview(const zclip::native::Json& args);

  /// 结束预览会话并回退到可靠保存值。
  zclip::native::Json AppearancePreviewEnd(const zclip::native::Json& args);

  /// 返回当前系统材质与辅助外观能力。
  zclip::native::Json Capabilities() const;

  /// 处理 `desktop.action` 用户命令。
  void Action(const zclip::native::Json& args);

  /// 临时注册新快捷键并保留旧组合，返回不透明 ticket。
  zclip::native::Json PrepareShortcut(const zclip::native::Json& shortcut);

  /// 保存成功后提交新组合并释放旧组合。
  void CommitShortcut(const std::string& ticket);

  /// 保存失败或提交失败时撤销新组合。
  void RollbackShortcut(const std::string& ticket);

  /// 首次应用设置时注册当前快捷键；已有或待提交时保持不变。
  void ApplyShortcutIfNeeded(const zclip::native::Json& shortcut);

  /// 显式唤出或关闭临时浮窗。
  void ToggleFloating();

  /// 显示并激活现有主窗口。
  void ShowMain();

  /// 显示主窗口并请求打开设置页。
  void ShowSettings();

  /// 仅隐藏主窗口，保留后台服务。
  void HideMain();

  /// 关闭浮窗但保留固定偏好。
  void CloseFloating();

  /// 释放全部原生窗口资源并结束消息循环。
  void Quit();

  /// 停止监听和动画任务。
  void Shutdown();

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

#endif  // RUNNER_DESKTOP_SERVICE_H_
