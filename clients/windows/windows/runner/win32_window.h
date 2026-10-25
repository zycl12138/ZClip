#ifndef RUNNER_WIN32_WINDOW_H_
#define RUNNER_WIN32_WINDOW_H_

#include <windows.h>

#include <functional>
#include <memory>
#include <string>

/// 提供支持高 DPI 的 Win32 窗口基础封装。
/// 子类可以在此基础上定制
/// 渲染和输入处理行为。
class Win32Window {
 public:
  struct Point {
    unsigned int x;
    unsigned int y;
    /// 使用逻辑坐标创建窗口位置。
    Point(unsigned int x, unsigned int y) : x(x), y(y) {}
  };

  struct Size {
    unsigned int width;
    unsigned int height;
    /// 使用逻辑宽高创建窗口尺寸。
    Size(unsigned int width, unsigned int height)
        : width(width), height(height) {}
  };

  /// 创建窗口基础实例。
  Win32Window();
  /// 销毁窗口并释放原生资源。
  virtual ~Win32Window();

  /// 根据 title 创建原生窗口，并使用
  /// origin 和 size 设置位置及尺寸，并按位置选择目标显示器。
  /// 操作系统使用物理像素表示窗口尺寸；为保证
  /// 显示一致，函数会按目标显示器比例缩放宽高。
  /// 窗口创建后保持隐藏，直到
  /// 调用 Show；创建成功时返回 true。
  bool Create(const std::wstring& title, const Point& origin, const Size& size);

  /// 显示当前窗口，成功时返回 true。
  bool Show();

  /// 释放窗口关联的操作系统资源。
  void Destroy();

  /// 将 content 添加到当前窗口的子窗口树。
  void SetChildContent(HWND content);

  /// 返回原生窗口句柄，供调用方设置图标等属性。
  /// 窗口已销毁时返回 nullptr。
  HWND GetHandle();

  /// 设置为 true 时，关闭窗口会退出应用。
  void SetQuitOnClose(bool quit_on_close);

  /// 返回当前客户区域的矩形边界。
  RECT GetClientArea();

 protected:
  /// 处理和分发鼠标、尺寸变化及 DPI 等窗口消息。
  /// 消息处理会委派给可重写的成员方法，
  /// 由子类按需定制具体行为。
  virtual LRESULT MessageHandler(HWND window,
                                 UINT const message,
                                 WPARAM const wparam,
                                 LPARAM const lparam) noexcept;

  /// 窗口创建时调用，允许子类初始化窗口资源。
  /// 子类初始化失败时应返回 false。
  virtual bool OnCreate();

  /// 销毁窗口时调用，供子类释放资源。
  virtual void OnDestroy();

 private:
  friend class WindowClassRegistrar;

  /// 消息循环调用的系统回调，处理窗口创建消息 WM_NCCREATE。
  /// 创建非客户区时启用自动 DPI 缩放，
  /// 使窗口边框等区域能够自动
  /// 响应 DPI 变化。其他消息交由
  /// MessageHandler 处理。
  static LRESULT CALLBACK WndProc(HWND const window,
                                  UINT const message,
                                  WPARAM const wparam,
                                  LPARAM const lparam) noexcept;

  /// 从 window 句柄取回对应的窗口实例。
  static Win32Window* GetThisFromHandle(HWND const window) noexcept;

  /// 将窗口边框主题更新为系统主题。
  static void UpdateTheme(HWND const window);

  bool quit_on_close_ = false;

  /// 顶层窗口的原生句柄。
  HWND window_handle_ = nullptr;

  /// 承载内容的子窗口句柄。
  HWND child_content_ = nullptr;
};

#endif  // RUNNER_WIN32_WINDOW_H_ 头文件保护结束
