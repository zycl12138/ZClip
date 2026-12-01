#include "desktop_service.h"

#include <commctrl.h>
#include <dwmapi.h>
#include <imm.h>
#include <shellapi.h>
#include <windowsx.h>

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cwchar>
#include <cstdint>
#include <map>
#include <string>
#include <utility>
#include <vector>

#include "resource.h"
#include "zclip/native/copy_feedback_state.h"
#include "zclip/native/error.h"
#include "zclip/native/floating_state.h"
#include "zclip/native/liquid_shell.h"
#include "zclip/native/translucency_preview.h"
#include "zclip/native/platform_util.h"

namespace {

using zclip::native::CopyFeedbackState;
using zclip::native::Edge;
using zclip::native::FloatingState;
using zclip::native::Json;
using zclip::native::Rect;
using zclip::native::TranslucencyPreview;

constexpr wchar_t kMainClass[] = L"ZClipMainWindow";
constexpr wchar_t kFloatingClass[] = L"ZClipFloatingWindow";
constexpr wchar_t kBarClass[] = L"ZClipChromeBar";
constexpr wchar_t kBackdropClass[] = L"ZClipBackdropLayer";
constexpr UINT kTrayId = 1;
constexpr UINT kTrayMessage = WM_APP + 0x101;
constexpr UINT kOutsideClickMessage = WM_APP + 0x102;
constexpr UINT kShowExistingMessage = WM_APP + 0x103;
constexpr UINT_PTR kTrackTimer = 0x9101;
constexpr UINT_PTR kAnimationTimer = 0x9102;
constexpr UINT_PTR kFeedbackTimer = 0x9103;
constexpr UINT_PTR kReleaseTimer = 0x9104;
constexpr int kQuickAction = 3001;
constexpr int kMinimizeAction = 3002;
constexpr int kMaximizeAction = 3003;
constexpr int kCloseAction = 3004;
constexpr int kPinAction = 3011;
constexpr int kSettingsAction = 3012;
constexpr int kFloatingCloseAction = 3013;
constexpr int kTrayOpen = 4001;
constexpr int kTrayQuick = 4002;
constexpr int kTraySettings = 4003;
constexpr int kTrayPause = 4004;
constexpr int kTrayExit = 4005;
constexpr int kDefaultMainWidth = 1280;
constexpr int kDefaultMainHeight = 720;
constexpr int kMinimumMainWidth = 800;
constexpr int kMinimumMainHeight = 600;
constexpr int kFloatingWidth = 380;
constexpr int kFloatingHeight = 510;
constexpr int kFloatingMinimum = 300;
constexpr int kFloatingMaximumWidth = 560;
constexpr int kFloatingMaximumHeight = 760;
constexpr int kResizeBorder = 6;
constexpr int kCornerRadius = 16;

/// 高对比度或系统关闭透明效果。
bool SystemReducesTransparency() {
  HIGHCONTRASTW contrast{sizeof(contrast)};
  if (SystemParametersInfoW(SPI_GETHIGHCONTRAST, sizeof(contrast), &contrast, 0) &&
      (contrast.dwFlags & HCF_HIGHCONTRASTON) != 0) {
    return true;
  }
  HKEY key = nullptr;
  if (RegOpenKeyExW(HKEY_CURRENT_USER,
                    L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
                    0, KEY_READ, &key) != ERROR_SUCCESS) {
    return false;
  }
  DWORD transparency = 1;
  DWORD size = sizeof(transparency);
  RegQueryValueExW(key, L"EnableTransparency", nullptr, nullptr,
                   reinterpret_cast<LPBYTE>(&transparency), &size);
  RegCloseKey(key);
  return transparency == 0;
}

/// 系统是否要求减少动态效果。
bool SystemReducesMotion() {
  BOOL enabled = TRUE;
  if (SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0, &enabled, 0)) {
    return enabled == FALSE;
  }
  return false;
}

/// 系统是否使用深色应用主题。
bool SystemUsesDarkTheme() {
  HKEY key = nullptr;
  if (RegOpenKeyExW(HKEY_CURRENT_USER,
                    L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
                    0, KEY_READ, &key) != ERROR_SUCCESS) {
    return false;
  }
  DWORD light = 1;
  DWORD size = sizeof(light);
  RegQueryValueExW(key, L"AppsUseLightTheme", nullptr, nullptr,
                   reinterpret_cast<LPBYTE>(&light), &size);
  RegCloseKey(key);
  return light == 0;
}

/// 判断当前系统是否提供公开系统材质。
bool SupportsSystemBackdrop() {
  struct VersionInfo {
    ULONG size;
    ULONG major;
    ULONG minor;
    ULONG build;
    ULONG platform;
    wchar_t service_pack[128];
  };
  using RtlGetVersionFn = LONG(WINAPI*)(VersionInfo*);
  HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
  if (ntdll == nullptr) return false;
  const auto get_version = reinterpret_cast<RtlGetVersionFn>(
      GetProcAddress(ntdll, "RtlGetVersion"));
  if (get_version == nullptr) return false;
  VersionInfo version{};
  version.size = sizeof(version);
  if (get_version(&version) != 0) return false;
  return version.major > 10 || (version.major == 10 && version.build >= 22621);
}

/// 返回窗口当前 DPI。
UINT DpiOf(HWND window) {
  const UINT dpi = GetDpiForWindow(window);
  return dpi == 0 ? 96 : dpi;
}

/// 将 DIP 转为物理像素。
int Dip(HWND window, int value) { return MulDiv(value, DpiOf(window), 96); }

/// 将物理像素转为 DIP。
double ToDip(HWND window, int value) {
  return static_cast<double>(value) * 96.0 / static_cast<double>(DpiOf(window));
}

/// 获取显示器工作区物理像素。
RECT WorkArea(HWND window) {
  MONITORINFO info{sizeof(info)};
  if (GetMonitorInfoW(MonitorFromWindow(window, MONITOR_DEFAULTTONEAREST), &info)) {
    return info.rcWork;
  }
  RECT fallback{};
  SystemParametersInfoW(SPI_GETWORKAREA, 0, &fallback, 0);
  return fallback;
}

/// 将物理矩形转为 DIP 矩形。
Rect ToDipRect(HWND window, const RECT& value) {
  return Rect{ToDip(window, value.left), ToDip(window, value.top),
              ToDip(window, value.right - value.left),
              ToDip(window, value.bottom - value.top)};
}

/// 将 DIP 矩形转为物理矩形。
RECT ToPhysical(HWND window, const Rect& value) {
  RECT result{};
  result.left = Dip(window, static_cast<int>(std::lround(value.x)));
  result.top = Dip(window, static_cast<int>(std::lround(value.y)));
  result.right = Dip(window, static_cast<int>(std::lround(value.right())));
  result.bottom = Dip(window, static_cast<int>(std::lround(value.bottom())));
  return result;
}

/// 工作区 DIP。
Rect WorkAreaDip(HWND window) {
  return ToDipRect(window, WorkArea(window));
}

/// 应用强制 16 DIP 圆角；最大化时遵守系统边界。
void ApplyRoundedRegion(HWND window) {
  if (window == nullptr) return;
  if (IsZoomed(window) || IsIconic(window)) {
    SetWindowRgn(window, nullptr, TRUE);
    return;
  }
  RECT client{};
  GetWindowRect(window, &client);
  const int width = client.right - client.left;
  const int height = client.bottom - client.top;
  const int diameter = Dip(window, kCornerRadius) * 2;
  HRGN region = CreateRoundRectRgn(0, 0, width + 1, height + 1, diameter, diameter);
  if (region != nullptr) SetWindowRgn(window, region, TRUE);
}

/// 应用贴边水滴外壳区域；只裁剪外轮廓，不改变正文和按钮布局。
void ApplyShellRegion(HWND window, Edge edge, double amount) {
  if (window == nullptr) return;
  if (IsZoomed(window) || IsIconic(window)) {
    SetWindowRgn(window, nullptr, TRUE);
    return;
  }
  RECT client{};
  GetClientRect(window, &client);
  if (client.right <= 0 || client.bottom <= 0) return;
  const auto outline = zclip::native::ShellOutline(
      ToDip(window, client.right), ToDip(window, client.bottom), edge, amount);
  if (outline.size() < 3) {
    ApplyRoundedRegion(window);
    return;
  }
  const UINT dpi = DpiOf(window);
  std::vector<POINT> points;
  points.reserve(outline.size());
  for (const auto& point : outline) {
    points.push_back(POINT{MulDiv(static_cast<int>(std::lround(point.x)), dpi, 96),
                           MulDiv(static_cast<int>(std::lround(point.y)), dpi, 96)});
  }
  HRGN region = CreatePolygonRgn(points.data(), static_cast<int>(points.size()),
                                 WINDING);
  if (region != nullptr) SetWindowRgn(window, region, TRUE);
}

/// 设置公开 DWM 系统材质；不支持时返回 false。
bool SetBackdrop(HWND window, int type, bool dark) {
  const int dark_mode = dark ? 1 : 0;
  DwmSetWindowAttribute(window, 20, &dark_mode, sizeof(dark_mode));
  const int corner = 1;  // DWMWCP_DONOTROUND：由窗口区域提供 16 DIP 圆角。
  DwmSetWindowAttribute(window, 33, &corner, sizeof(corner));
  // Flutter 透明场景需要整片客户区玻璃；仅扩展一像素会让其余区域合成为黑底。
  const MARGINS margins = type == 0 ? MARGINS{1, 1, 1, 1}
                                   : MARGINS{-1, -1, -1, -1};
  if (FAILED(DwmExtendFrameIntoClientArea(window, &margins))) return false;
  if (type == 0) {
    const int none = 1;  // DWMSBT_NONE
    const HRESULT result = DwmSetWindowAttribute(window, 38, &none, sizeof(none));
    return SUCCEEDED(result);
  }
  const HRESULT result = DwmSetWindowAttribute(window, 38, &type, sizeof(type));
  return SUCCEEDED(result);
}

/// 设置窗口圆角偏好的兼容空实现。
void SetWindowCorner(HWND window) {
  const int corner = 1;
  DwmSetWindowAttribute(window, 33, &corner, sizeof(corner));
}

/// 创建 Segoe UI 字体。
HFONT CreateUiFont(HWND window, int dip_size, bool bold) {
  LOGFONTW font{};
  font.lfHeight = -MulDiv(dip_size, static_cast<int>(DpiOf(window)), 72);
  font.lfWeight = bold ? FW_SEMIBOLD : FW_NORMAL;
  font.lfCharSet = DEFAULT_CHARSET;
  font.lfQuality = CLEARTYPE_QUALITY;
  wcscpy_s(font.lfFaceName, L"Segoe UI");
  return CreateFontIndirectW(&font);
}

/// 绘制文字。
void DrawLabel(HDC dc, const std::wstring& text, RECT area, COLORREF color,
               HFONT font, UINT format = DT_SINGLELINE | DT_VCENTER |
                                           DT_LEFT | DT_END_ELLIPSIS) {
  if (font != nullptr) {
    HGDIOBJ previous = SelectObject(dc, font);
    SetTextColor(dc, color);
    SetBkMode(dc, TRANSPARENT);
    DrawTextW(dc, text.c_str(), -1, &area, format);
    SelectObject(dc, previous);
  }
}

/// 显示原生系统菜单。
void ShowSystemMenu(HWND window, int x, int y) {
  HMENU menu = GetSystemMenu(window, FALSE);
  if (menu == nullptr) return;
  SetForegroundWindow(window);
  const UINT command = TrackPopupMenu(
      menu, TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_LEFTALIGN, x, y, 0, window,
      nullptr);
  if (command != 0) PostMessageW(window, WM_SYSCOMMAND, command, 0);
}

/// 承载主题色半透明遮罩的公开分层子窗口，不接收输入。
class BackdropLayer {
 public:
  /// 绑定宿主窗口。
  explicit BackdropLayer(HWND parent) : parent_(parent) {}

  /// 释放遮罩窗口。
  ~BackdropLayer() {
    if (hwnd_ != nullptr) {
      SetWindowLongPtrW(hwnd_, GWLP_USERDATA, 0);
      DestroyWindow(hwnd_);
    }
  }

  /// 创建分层子窗口并置于兄弟窗口底部。
  bool Create(HINSTANCE instance) {
    hwnd_ = CreateWindowExW(
        WS_EX_LAYERED | WS_EX_NOACTIVATE, kBackdropClass, L"",
        WS_CHILD | WS_VISIBLE, 0, 0, 0, 0, parent_, nullptr, instance, this);
    if (hwnd_ == nullptr) return false;
    if (!SetLayeredWindowAttributes(hwnd_, 0, static_cast<BYTE>(alpha_),
                                   LWA_ALPHA)) {
      DestroyWindow(hwnd_);
      hwnd_ = nullptr;
      return false;
    }
    Position();
    return true;
  }

  /// 返回原生句柄。
  HWND hwnd() const { return hwnd_; }

  /// 更新主题遮罩颜色与背景 alpha。
  void Apply(COLORREF color, int alpha) {
    color_ = color;
    alpha_ = std::max(0, std::min(255, alpha));
    if (hwnd_ != nullptr) {
      SetLayeredWindowAttributes(hwnd_, 0, static_cast<BYTE>(alpha_), LWA_ALPHA);
      InvalidateRect(hwnd_, nullptr, TRUE);
    }
  }

  /// 覆盖宿主客户区并保持在子窗口底部。
  void Position() {
    if (hwnd_ == nullptr || parent_ == nullptr) return;
    RECT client{};
    GetClientRect(parent_, &client);
    SetWindowPos(hwnd_, HWND_BOTTOM, 0, 0, client.right, client.bottom,
                 SWP_NOACTIVATE);
  }

  /// 显示或隐藏遮罩，不创建透明命中区域。
  void Show(bool visible) {
    if (hwnd_ != nullptr) ShowWindow(hwnd_, visible ? SW_SHOWNA : SW_HIDE);
  }

  /// 静态窗口过程。
  static LRESULT CALLBACK WndProc(HWND window, UINT message, WPARAM wparam,
                                  LPARAM lparam) {
    BackdropLayer* layer = reinterpret_cast<BackdropLayer*>(
        GetWindowLongPtrW(window, GWLP_USERDATA));
    if (message == WM_NCCREATE) {
      auto* create = reinterpret_cast<CREATESTRUCTW*>(lparam);
      layer = static_cast<BackdropLayer*>(create->lpCreateParams);
      SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(layer));
      layer->hwnd_ = window;
    }
    if (layer == nullptr) return DefWindowProcW(window, message, wparam, lparam);
    switch (message) {
      case WM_NCDESTROY:
        SetWindowLongPtrW(window, GWLP_USERDATA, 0);
        layer->hwnd_ = nullptr;
        return DefWindowProcW(window, message, wparam, lparam);
      case WM_NCHITTEST:
        return HTTRANSPARENT;
      case WM_ERASEBKGND:
        return 1;
      case WM_PAINT: {
        PAINTSTRUCT paint{};
        HDC dc = BeginPaint(window, &paint);
        RECT client{};
        GetClientRect(window, &client);
        HBRUSH brush = CreateSolidBrush(layer->color_);
        FillRect(dc, &client, brush);
        DeleteObject(brush);
        EndPaint(window, &paint);
        return 0;
      }
      default:
        return DefWindowProcW(window, message, wparam, lparam);
    }
  }

 private:
  HWND parent_ = nullptr;
  HWND hwnd_ = nullptr;
  COLORREF color_ = RGB(245, 245, 247);
  int alpha_ = 255;
};

/// 原生顶部栏控件。
class ChromeBar {
 public:
  /// 建立栏类型和宿主。
  ChromeBar(HWND parent, bool floating) : parent_(parent), floating_(floating) {}

  /// 释放字体和子按钮。
  ~ChromeBar() {
    // 父窗口稍后才销毁；必须先解绑并销毁栏窗口，防止它回调已经释放的对象。
    if (hwnd_ != nullptr) {
      SetWindowLongPtrW(hwnd_, GWLP_USERDATA, 0);
      DestroyWindow(hwnd_);
      hwnd_ = nullptr;
    }
    if (font_ != nullptr) DeleteObject(font_);
  }

  /// 创建子窗口与按钮。
  bool Create(HINSTANCE instance) {
    // 完整玻璃客户区会使用像素 alpha；让 GDI 顶部栏独立合成为不透明层，保留文字和按钮。
    hwnd_ = CreateWindowExW(WS_EX_LAYERED, kBarClass, L"", WS_CHILD | WS_VISIBLE, 0, 0, 0, 0,
                            parent_, nullptr, instance, this);
    if (hwnd_ == nullptr) return false;
    if (!SetLayeredWindowAttributes(hwnd_, 0, 255, LWA_ALPHA)) {
      DestroyWindow(hwnd_);
      hwnd_ = nullptr;
      return false;
    }
    font_ = CreateUiFont(hwnd_, 12, false);
    font_dpi_ = DpiOf(hwnd_);
    if (floating_) {
      CreateButton(instance, kPinAction, L"固定");
      CreateButton(instance, kSettingsAction, L"设置");
      CreateButton(instance, kFloatingCloseAction, L"关闭");
    } else {
      CreateButton(instance, kQuickAction, L"快捷列表");
      CreateButton(instance, kMinimizeAction, L"—");
      CreateButton(instance, kMaximizeAction, L"□");
      CreateButton(instance, kCloseAction, L"✕");
    }
    Layout();
    return true;
  }

  /// 返回栏窗口句柄。
  HWND hwnd() const { return hwnd_; }

  /// 更新标题、主题和固定按钮文案。
  void Apply(bool dark, const std::wstring& title, bool pinned) {
    dark_ = dark;
    title_ = title;
    pinned_ = pinned;
    if (auto* pin = FindButton(kPinAction); pin != nullptr) {
      SetWindowTextW(pin, pinned ? L"取消固定" : L"固定");
    }
    if (font_ != nullptr) DeleteObject(font_);
    font_ = CreateUiFont(hwnd_, 12, false);
    font_dpi_ = DpiOf(hwnd_);
    for (HWND button : buttons_) {
      SendMessageW(button, WM_SETFONT, reinterpret_cast<WPARAM>(font_), TRUE);
    }
    InvalidateRect(hwnd_, nullptr, TRUE);
    for (HWND button : buttons_) InvalidateRect(button, nullptr, TRUE);
  }

  /// 更新最大化按钮的恢复/最大化图形。
  void SetMaximized(bool maximized) {
    if (auto* button = FindButton(kMaximizeAction); button != nullptr) {
      SetWindowTextW(button, maximized ? L"❐" : L"□");
      InvalidateRect(button, nullptr, TRUE);
    }
  }

  /// 设置栏高度和按钮位置。
  void Layout() {
    if (hwnd_ == nullptr) return;
    if (font_dpi_ != DpiOf(hwnd_)) {
      if (font_ != nullptr) DeleteObject(font_);
      font_ = CreateUiFont(hwnd_, 12, false);
      font_dpi_ = DpiOf(hwnd_);
      for (HWND button : buttons_) {
        SendMessageW(button, WM_SETFONT, reinterpret_cast<WPARAM>(font_), TRUE);
      }
    }
    RECT client{};
    GetClientRect(parent_, &client);
    const int height = Dip(parent_, floating_ ? 44 : 48);
    const int border = IsZoomed(parent_) ? 0 : Dip(parent_, kResizeBorder);
    SetWindowPos(hwnd_, nullptr, border, border,
                 std::max(0, static_cast<int>(client.right) - border * 2), height,
                 SWP_NOZORDER | SWP_NOACTIVATE);
    RECT bar_client{};
    GetClientRect(hwnd_, &bar_client);
    int right = bar_client.right - Dip(parent_, 6);
    const int button_height = height - Dip(parent_, 8);
    const int y = (height - button_height) / 2;
    if (floating_) {
      PositionButton(kFloatingCloseAction, right, y, Dip(parent_, 48), button_height);
      right -= Dip(parent_, 48);
      PositionButton(kSettingsAction, right, y, Dip(parent_, 48), button_height);
      right -= Dip(parent_, 48);
      PositionButton(kPinAction, right, y, Dip(parent_, 68), button_height);
    } else {
      PositionButton(kCloseAction, right, y, Dip(parent_, 44), button_height);
      right -= Dip(parent_, 44);
      PositionButton(kMaximizeAction, right, y, Dip(parent_, 44), button_height);
      right -= Dip(parent_, 44);
      PositionButton(kMinimizeAction, right, y, Dip(parent_, 44), button_height);
      right -= Dip(parent_, 52);
      PositionButton(kQuickAction, right, y, Dip(parent_, 88), button_height);
    }
  }

  /// 静态窗口过程。
  static LRESULT CALLBACK WndProc(HWND window, UINT message, WPARAM wparam,
                                  LPARAM lparam) {
    ChromeBar* bar = reinterpret_cast<ChromeBar*>(
        GetWindowLongPtrW(window, GWLP_USERDATA));
    if (message == WM_NCCREATE) {
      auto* create = reinterpret_cast<CREATESTRUCTW*>(lparam);
      bar = static_cast<ChromeBar*>(create->lpCreateParams);
      SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(bar));
      bar->hwnd_ = window;
    }
    if (bar != nullptr && message == WM_NCDESTROY) {
      SetWindowLongPtrW(window, GWLP_USERDATA, 0);
      bar->hwnd_ = nullptr;
      return DefWindowProcW(window, message, wparam, lparam);
    }
    if (bar != nullptr) return bar->Handle(message, wparam, lparam);
    return DefWindowProcW(window, message, wparam, lparam);
  }

 private:
  /// 创建 owner-draw 按钮。
  void CreateButton(HINSTANCE instance, int id, const wchar_t* text) {
    HWND button = CreateWindowExW(
        0, L"BUTTON", text,
        WS_CHILD | WS_VISIBLE | BS_OWNERDRAW | WS_TABSTOP,
        0, 0, 10, 10, hwnd_, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)),
        instance, nullptr);
    if (button != nullptr) {
      buttons_.push_back(button);
      button_ids_.push_back(id);
      SendMessageW(button, WM_SETFONT, reinterpret_cast<WPARAM>(font_), TRUE);
    }
  }

  /// 查找按钮。
  HWND FindButton(int id) const {
    for (size_t index = 0; index < buttons_.size(); ++index) {
      if (button_ids_[index] == id) return buttons_[index];
    }
    return nullptr;
  }

  /// 按给定右边界定位按钮，避免最右侧关闭按钮落到栏窗口之外。
  void PositionButton(int id, int right, int y, int width, int height) {
    HWND button = FindButton(id);
    if (button != nullptr) {
      SetWindowPos(button, nullptr, right - width, y, width, height,
                   SWP_NOZORDER | SWP_NOACTIVATE);
    }
  }

  /// 处理栏窗口消息。
  LRESULT Handle(UINT message, WPARAM wparam, LPARAM lparam) {
    switch (message) {
      case WM_ERASEBKGND:
        return 1;
      case WM_PAINT: {
        PAINTSTRUCT paint{};
        HDC dc = BeginPaint(hwnd_, &paint);
        RECT client{};
        GetClientRect(hwnd_, &client);
        HBRUSH background =
            CreateSolidBrush(dark_ ? RGB(22, 22, 23) : RGB(245, 245, 247));
        FillRect(dc, &client, background);
        DeleteObject(background);
        RECT title = client;
        title.left += Dip(parent_, 16);
        title.right -= Dip(parent_, floating_ ? 210 : 310);
        DrawLabel(dc, title_, title,
                  dark_ ? RGB(245, 245, 247) : RGB(29, 29, 31), font_,
                  DT_SINGLELINE | DT_VCENTER | DT_LEFT | DT_END_ELLIPSIS);
        EndPaint(hwnd_, &paint);
        return 0;
      }
      case WM_LBUTTONDOWN: {
        // 空白和品牌区拖动整个窗口。
        POINT point{GET_X_LPARAM(lparam), GET_Y_LPARAM(lparam)};
        HWND child = ChildWindowFromPointEx(hwnd_, point,
                                            CWP_SKIPINVISIBLE | CWP_SKIPDISABLED);
        if (child == hwnd_ || child == nullptr) {
          ReleaseCapture();
          SendMessageW(parent_, WM_NCLBUTTONDOWN, HTCAPTION, 0);
        }
        return 0;
      }
      case WM_LBUTTONDBLCLK:
        if (!floating_) {
          const bool maximized = IsZoomed(parent_) != 0;
          ShowWindow(parent_, maximized ? SW_RESTORE : SW_MAXIMIZE);
        }
        return 0;
      case WM_RBUTTONUP: {
        POINT point{};
        GetCursorPos(&point);
        ShowSystemMenu(parent_, point.x, point.y);
        return 0;
      }
      case WM_COMMAND:
        HandleCommand(LOWORD(wparam));
        return 0;
      case WM_DRAWITEM:
        DrawButton(*reinterpret_cast<DRAWITEMSTRUCT*>(lparam));
        return TRUE;
      default:
        return DefWindowProcW(hwnd_, message, wparam, lparam);
    }
  }

  /// 处理按钮点击。
  void HandleCommand(int id) {
    switch (id) {
      case kQuickAction:
        PostMessageW(parent_, WM_COMMAND, MAKEWPARAM(kQuickAction, BN_CLICKED),
                     reinterpret_cast<LPARAM>(hwnd_));
        break;
      case kMinimizeAction:
        ShowWindow(parent_, SW_MINIMIZE);
        break;
      case kMaximizeAction: {
        const bool maximized = IsZoomed(parent_) != 0;
        ShowWindow(parent_, maximized ? SW_RESTORE : SW_MAXIMIZE);
        break;
      }
      case kCloseAction:
        PostMessageW(parent_, WM_CLOSE, 0, 0);
        break;
      default:
        PostMessageW(parent_, WM_COMMAND, MAKEWPARAM(id, BN_CLICKED),
                     reinterpret_cast<LPARAM>(hwnd_));
        break;
    }
  }

  /// 绘制 owner-draw 按钮。
  void DrawButton(const DRAWITEMSTRUCT& item) {
    if (item.hDC == nullptr) return;
    RECT area = item.rcItem;
    const bool selected = (item.itemState & ODS_SELECTED) != 0;
    const bool focused = (item.itemState & ODS_FOCUS) != 0;
    const COLORREF background =
        selected ? (dark_ ? RGB(48, 48, 50) : RGB(234, 234, 237))
                 : (dark_ ? RGB(22, 22, 23) : RGB(245, 245, 247));
    HBRUSH brush = CreateSolidBrush(background);
    FillRect(item.hDC, &area, brush);
    DeleteObject(brush);
    wchar_t text[64] = {};
    GetWindowTextW(item.hwndItem, text, 64);
    DrawLabel(item.hDC, text, area,
              dark_ ? RGB(245, 245, 247) : RGB(29, 29, 31), font_,
              DT_SINGLELINE | DT_VCENTER | DT_CENTER);
    if (focused) {
      RECT focus = area;
      InflateRect(&focus, -2, -2);
      DrawFocusRect(item.hDC, &focus);
    }
  }

  HWND parent_ = nullptr;
  HWND hwnd_ = nullptr;
  bool floating_ = false;
  bool dark_ = false;
  bool pinned_ = false;
  std::wstring title_ = L"ZClip";
  HFONT font_ = nullptr;
  UINT font_dpi_ = 0;
  std::vector<HWND> buttons_;
  std::vector<int> button_ids_;
};

}  // namespace

struct DesktopService::Impl {
  /// 保存主引擎和原生窗口的全部状态。
  Impl(HINSTANCE instance, Callbacks callbacks)
      : instance(instance), callbacks(std::move(callbacks)) {}

  ~Impl() { Shutdown(); }

  /// 创建窗口类和两个原生窗口。
  bool Create() {
    WNDCLASSEXW main_class{sizeof(main_class)};
    main_class.style = CS_HREDRAW | CS_VREDRAW | CS_DBLCLKS;
    main_class.lpfnWndProc = &Impl::WindowProc;
    main_class.hInstance = instance;
    main_class.hIcon = LoadIconW(instance, MAKEINTRESOURCEW(IDI_APP_ICON));
    main_class.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    main_class.lpszClassName = kMainClass;
    if (RegisterClassExW(&main_class) == 0 &&
        GetLastError() != ERROR_CLASS_ALREADY_EXISTS) {
      return false;
    }
    WNDCLASSEXW floating_class = main_class;
    floating_class.lpfnWndProc = &Impl::WindowProc;
    floating_class.lpszClassName = kFloatingClass;
    if (RegisterClassExW(&floating_class) == 0 &&
        GetLastError() != ERROR_CLASS_ALREADY_EXISTS) {
      return false;
    }
    WNDCLASSEXW bar_class{sizeof(bar_class)};
    bar_class.style = CS_HREDRAW | CS_VREDRAW | CS_DBLCLKS;
    bar_class.cbSize = sizeof(bar_class);
    bar_class.lpfnWndProc = &ChromeBar::WndProc;
    bar_class.hInstance = instance;
    bar_class.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    bar_class.lpszClassName = kBarClass;
    if (RegisterClassExW(&bar_class) == 0 &&
        GetLastError() != ERROR_CLASS_ALREADY_EXISTS) {
      return false;
    }
    WNDCLASSEXW backdrop_class{sizeof(backdrop_class)};
    backdrop_class.style = CS_HREDRAW | CS_VREDRAW;
    backdrop_class.cbSize = sizeof(backdrop_class);
    backdrop_class.lpfnWndProc = &BackdropLayer::WndProc;
    backdrop_class.hInstance = instance;
    backdrop_class.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    backdrop_class.lpszClassName = kBackdropClass;
    if (RegisterClassExW(&backdrop_class) == 0 &&
        GetLastError() != ERROR_CLASS_ALREADY_EXISTS) {
      return false;
    }
    supports_backdrop = SupportsSystemBackdrop();
    CreateMainWindow();
    CreateFloatingWindow();
    if (main == nullptr || floating == nullptr) return false;
    AddTrayIcon();
    return true;
  }

  /// 建立主窗口。
  void CreateMainWindow() {
    const UINT dpi = GetDpiForSystem();
    RECT work{};
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
    const int work_width = work.right - work.left;
    const int work_height = work.bottom - work.top;
    const int width = std::min(MulDiv(kDefaultMainWidth, dpi, 96), work_width);
    const int height = std::min(MulDiv(kDefaultMainHeight, dpi, 96), work_height);
    const int x = work.left + (work_width - width) / 2;
    const int y = work.top + (work_height - height) / 2;
    main = CreateWindowExW(
        WS_EX_APPWINDOW, kMainClass, L"ZClip",
        WS_POPUP | WS_THICKFRAME | WS_MINIMIZEBOX | WS_MAXIMIZEBOX | WS_SYSMENU |
            WS_CLIPCHILDREN | WS_CLIPSIBLINGS,
        x, y, width, height, nullptr, nullptr, instance, this);
    if (main == nullptr) return;
    main_backdrop = std::make_unique<BackdropLayer>(main);
    if (!main_backdrop->Create(instance)) {
      main_backdrop.reset();
      DestroyWindow(main);
      main = nullptr;
      return;
    }
    main_bar = std::make_unique<ChromeBar>(main, false);
    if (!main_bar->Create(instance)) {
      main_bar.reset();
      DestroyWindow(main);
      main = nullptr;
      return;
    }
    ApplyRoundedRegion(main);
    SetWindowCorner(main);
    if (supports_backdrop) supports_backdrop = SetBackdrop(main, 2, dark);
    if (!supports_backdrop) SetBackdrop(main, 0, dark);
  }

  /// 建立浮窗；初始尺寸按工作区限制。
  void CreateFloatingWindow() {
    const UINT dpi = GetDpiForWindow(main == nullptr ? GetDesktopWindow() : main);
    const int width = MulDiv(kFloatingWidth, dpi, 96);
    const int height = MulDiv(kFloatingHeight, dpi, 96);
    RECT work{};
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
    const int x = work.right - width - MulDiv(30, dpi, 96);
    const int y = work.bottom - height - MulDiv(30, dpi, 96);
    floating = CreateWindowExW(
        WS_EX_TOOLWINDOW | WS_EX_TOPMOST, kFloatingClass, L"ZClip 快捷剪贴板",
        WS_POPUP | WS_THICKFRAME | WS_SYSMENU | WS_CLIPCHILDREN | WS_CLIPSIBLINGS, x, y, width,
        height, nullptr, nullptr, instance, this);
    if (floating == nullptr) return;
    floating_backdrop = std::make_unique<BackdropLayer>(floating);
    if (!floating_backdrop->Create(instance)) {
      floating_backdrop.reset();
      DestroyWindow(floating);
      floating = nullptr;
      return;
    }
    floating_bar = std::make_unique<ChromeBar>(floating, true);
    if (!floating_bar->Create(instance)) {
      floating_bar.reset();
      DestroyWindow(floating);
      floating = nullptr;
      return;
    }
    ApplyRoundedRegion(floating);
    SetWindowCorner(floating);
    SetBackdrop(floating, supports_backdrop ? 3 : 0, dark);
    expanded_frame = ToDipRect(floating, RECT{x, y, x + width, y + height});
    floating_bar->Apply(dark, L"ZClip  /  快捷列表", false);
  }

  /// 添加托盘图标。
  void AddTrayIcon() {
    if (main == nullptr) return;
    NOTIFYICONDATAW data{};
    data.cbSize = sizeof(data);
    data.hWnd = main;
    data.uID = kTrayId;
    data.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    data.uCallbackMessage = kTrayMessage;
    data.hIcon = LoadIconW(instance, MAKEINTRESOURCEW(IDI_APP_ICON));
    wcscpy_s(data.szTip, device_name.c_str());
    Shell_NotifyIconW(NIM_ADD, &data);
    tray_added = true;
    taskbar_created =
        RegisterWindowMessageW(L"TaskbarCreated");
  }

  /// 移除托盘图标。
  void RemoveTrayIcon() {
    if (!tray_added || main == nullptr) return;
    NOTIFYICONDATAW data{};
    data.cbSize = sizeof(data);
    data.hWnd = main;
    data.uID = kTrayId;
    Shell_NotifyIconW(NIM_DELETE, &data);
    tray_added = false;
  }

  /// 更新栏标题与固定按钮。
  void RefreshBars() {
    const std::wstring title = L"ZClip  /  " + device_name;
    if (main_bar && main_bar->hwnd() != nullptr) {
      main_bar->Apply(dark, title, pinned);
    }
    if (floating_bar && floating_bar->hwnd() != nullptr) {
      floating_bar->Apply(dark, L"ZClip  /  快捷列表", pinned);
    }
  }

  /// 更新主窗和浮窗的位置、圆角以及子视图。
  void Layout(HWND window) {
    if (window == nullptr) return;
    RECT client{};
    GetClientRect(window, &client);
    const int width = client.right;
    const int height = client.bottom;
    if (window == main) {
      if (main_backdrop) {
        main_backdrop->Position();
        main_backdrop->Show(true);
      }
      const bool maximized = IsZoomed(window) != 0;
      if (main_bar) {
        main_bar->SetMaximized(maximized);
        main_bar->Layout();
      }
      const int top = Dip(window, 48) + (maximized ? 0 : Dip(window, kResizeBorder));
      const int border = maximized ? 0 : Dip(window, kResizeBorder);
      if (main_view != nullptr) {
        SetWindowPos(main_view, nullptr, border, top, std::max(0, width - border * 2),
                     std::max(0, height - top - border), SWP_NOZORDER | SWP_NOACTIVATE);
        ShowWindow(main_view, SW_SHOW);
      }
    } else if (window == floating) {
      if (collapsed) {
        if (floating_view) ShowWindow(floating_view, SW_HIDE);
        if (floating_bar && floating_bar->hwnd()) ShowWindow(floating_bar->hwnd(), SW_HIDE);
        if (floating_backdrop) floating_backdrop->Show(false);
        return;
      }
      if (floating_backdrop) {
        floating_backdrop->Position();
        floating_backdrop->Show(true);
      }
      if (floating_bar) {
        floating_bar->Layout();
        if (floating_bar->hwnd()) ShowWindow(floating_bar->hwnd(), SW_SHOW);
      }
      const bool maximized = IsZoomed(window) != 0;
      const int top = Dip(window, 44) + (maximized ? 0 : Dip(window, kResizeBorder));
      const int border = maximized ? 0 : Dip(window, kResizeBorder);
      if (floating_view != nullptr) {
        SetWindowPos(floating_view, nullptr, border, top,
                     std::max(0, width - border * 2),
                     std::max(0, height - top - border), SWP_NOZORDER | SWP_NOACTIVATE);
        ShowWindow(floating_view, SW_SHOW);
      }
    }
    if (window == floating && shell_animating) {
      ApplyShellRegion(window, shell_edge, shell_amount);
    } else {
      ApplyRoundedRegion(window);
    }
  }

  /// 物理窗口矩形转 DIP。
  Rect FrameDip(HWND window) const {
    RECT frame{};
    GetWindowRect(window, &frame);
    return ToDipRect(window, frame);
  }

  /// 当前浮窗工作区 DIP。
  Rect FloatingWork() const { return WorkAreaDip(floating); }

  /// 按工作区限制浮窗 DIP 尺寸。
  Rect ClampFloating(Rect frame) const {
    return zclip::native::geometry::Clamped(frame, FloatingWork());
  }

  /// 设置浮窗物理位置。
  void SetFloatingFrame(const Rect& frame, bool animate = false) {
    if (floating == nullptr || collapsed) return;
    RECT target = ToPhysical(floating, frame);
    adjusting = true;
    SetWindowPos(floating, HWND_TOPMOST, target.left, target.top,
                 target.right - target.left, target.bottom - target.top,
                 SWP_NOACTIVATE);
    adjusting = false;
    expanded_frame = frame;
    Layout(floating);
  }

  /// 显示主窗口并恢复最小化。
  void ShowMainWindow() {
    if (main == nullptr) return;
    if (IsIconic(main)) ShowWindow(main, SW_RESTORE);
    ShowWindow(main, SW_SHOW);
    SetForegroundWindow(main);
    if (main_view != nullptr) SetFocus(main_view);
    Layout(main);
  }

  /// 隐藏主窗口，进程继续运行。
  void HideMainWindow() {
    if (main != nullptr) ShowWindow(main, SW_HIDE);
  }

  /// 显式唤出或关闭临时浮窗。
  void ToggleFloatingWindow() {
    if (floating == nullptr) return;
    if (IsWindowVisible(floating) && !pinned) {
      CloseFloatingWindow();
      return;
    }
    CancelAnimation();
    if (collapsed) ExpandFloating();
    floating_state.Reveal(zclip::native::MonotonicMillis());
    copy_feedback.Invalidate();
    const Rect frame = ClampFloating(FrameDip(floating));
    SetFloatingFrame(frame);
    ShowWindow(floating, SW_SHOW);
    SetForegroundWindow(floating);
    if (floating_view) SetFocus(floating_view);
    if (callbacks.focus_floating) callbacks.focus_floating();
    ReportVisibility();
    UpdateTracking();
  }

  /// 关闭浮窗并保持固定偏好。
  void CloseFloatingWindow() {
    if (floating == nullptr) return;
    CancelAnimation();
    copy_feedback.Invalidate();
    state_modal = false;
    composing = false;
    dragging = false;
    pin_busy = false;
    if (collapsed) {
      collapsed = false;
      Layout(floating);
    }
    floating_state.Reset(false);
    ShowWindow(floating, SW_HIDE);
    ReportVisibility();
    UpdateTracking();
  }

  /// 只有临时浮窗可见时才安装全局鼠标钩子，避免空闲期系统回调。
  void EnsureMouseHook() {
    const bool needed = floating != nullptr && IsWindowVisible(floating) &&
                        !pinned && !collapsed;
    if (needed && hook == nullptr) {
      hook_owner = this;
      hook = SetWindowsHookExW(WH_MOUSE_LL, &Impl::MouseHook, instance, 0);
      if (hook == nullptr) hook_owner = nullptr;
    } else if (!needed && hook != nullptr) {
      UnhookWindowsHookEx(hook);
      hook = nullptr;
      hook_owner = nullptr;
    }
  }

  /// 通知副引擎实际可见性。
  void ReportVisibility() {
    const bool visible = floating != nullptr && IsWindowVisible(floating) && !collapsed;
    if (callbacks.visibility) callbacks.visibility(visible);
    EnsureMouseHook();
  }

  /// 收起为 8 DIP 边缘把手。
  void CollapseFloating() {
    if (floating == nullptr || !pinned || !auto_edge || edge == Edge::kNone) return;
    expanded_frame = FrameDip(floating);
    const Rect work = FloatingWork();
    const Rect frame = zclip::native::geometry::CollapsedFrame(
        expanded_frame, work, edge, 8, 70);
    RECT physical = ToPhysical(floating, frame);
    adjusting = true;
    collapsed = true;
    ShowWindow(floating_bar ? floating_bar->hwnd() : nullptr, SW_HIDE);
    if (floating_view) ShowWindow(floating_view, SW_HIDE);
    SetWindowPos(floating, HWND_TOPMOST, physical.left, physical.top,
                 physical.right - physical.left, physical.bottom - physical.top,
                 SWP_NOACTIVATE);
    adjusting = false;
    floating_state.Reset(true);
    ReportVisibility();
    InvalidateRect(floating, nullptr, TRUE);
    UpdateTracking();
  }

  /// 恢复展开尺寸，不重建引擎。
  void ExpandFloating() {
    if (floating == nullptr) return;
    if (collapsed) {
      collapsed = false;
      const Rect frame = ClampFloating(expanded_frame);
      SetFloatingFrame(frame);
      ShowWindow(floating_bar ? floating_bar->hwnd() : nullptr, SW_SHOW);
      if (floating_view) ShowWindow(floating_view, SW_SHOW);
      Layout(floating);
    }
    floating_state.Reset(false);
    ReportVisibility();
    UpdateTracking();
    InvalidateRect(floating, nullptr, TRUE);
  }

  /// 拖动结束后按 24/36 DIP 规则吸附并自动固定。
  void FinishMove() {
    if (floating == nullptr || collapsed) return;
    CancelAnimation();
    Rect frame = ClampFloating(FrameDip(floating));
    const Rect work = FloatingWork();
    Edge candidate = Edge::kNone;
    if (auto_edge && (pinned || !pinned)) {
      candidate = zclip::native::geometry::DockingEdge(frame, work, edge);
    }
    if (candidate == Edge::kNone) {
      edge = Edge::kNone;
      SetFloatingFrame(frame);
      UpdateTracking();
      return;
    }
    if (!pinned) {
      if (pin_busy) return;
      pin_busy = true;
      if (callbacks.request) {
        callbacks.request(
            "settings", Json{{"floatingPinned", true}},
            [this, candidate, frame](std::optional<std::string> error) {
              pin_busy = false;
              if (error.has_value()) {
                MessageBoxW(floating, zclip::native::WideFromUtf8(*error).c_str(),
                            L"无法固定浮窗", MB_OK | MB_ICONWARNING);
                edge = Edge::kNone;
                UpdateTracking();
                return;
              }
              pinned = true;
              RefreshBars();
              EnsureMouseHook();
              Attach(candidate, frame, true);
            });
      } else {
        pin_busy = false;
      }
      return;
    }
    Attach(candidate, frame, true);
  }

  /// 贴齐边缘并播放位置、水滴外壳与回弹动画。
  void Attach(Edge candidate, Rect frame, bool animate) {
    const Rect work = FloatingWork();
    const Rect target = zclip::native::geometry::Aligned(frame, work, candidate);
    edge = candidate;
    expanded_frame = target;
    if (!animate || reduce_motion) {
      CancelAnimation();
      SetFloatingFrame(target);
      floating_state.Reset();
      UpdateTracking();
      if (reduce_motion) StartReducedMotionFade();
      return;
    }
    CancelAnimation();
    animation_from = FrameDip(floating);
    animation_to = target;
    animation_start = zclip::native::MonotonicMillis();
    floating_state.BeginSnap();
    position_animating = true;
    shell_animating = true;
    shell_edge = candidate;
    shell_amount = 0;
    ApplyShellRegion(floating, shell_edge, 0);
    SetTimer(floating, kAnimationTimer, 16, nullptr);
  }

  /// 减少动态效果时只让背景遮罩短淡入，不形变外壳或正文。
  void StartReducedMotionFade() {
    if (floating == nullptr || !material_active) return;
    fade_animating = true;
    fade_start = zclip::native::MonotonicMillis();
    backdrop_opacity = zclip::native::ShellFade(0);
    ApplyBackdropTheme();
    SetTimer(floating, kAnimationTimer, 16, nullptr);
  }

  /// 推进 140ms 贴齐、260ms 外壳回弹以及减少动态效果时的短淡入。
  void Animate() {
    if (floating == nullptr) return;
    const std::int64_t now = zclip::native::MonotonicMillis();
    if (position_animating) {
      const std::int64_t elapsed = now - animation_start;
      const double progress =
          std::min(1.0, std::max(0.0, static_cast<double>(elapsed) / 140.0));
      const double eased = 1.0 - std::pow(1.0 - progress, 3.0);
      Rect frame = animation_from;
      frame.x = animation_from.x + (animation_to.x - animation_from.x) * eased;
      frame.y = animation_from.y + (animation_to.y - animation_from.y) * eased;
      frame.width = animation_to.width;
      frame.height = animation_to.height;
      adjusting = true;
      RECT physical = ToPhysical(floating, frame);
      SetWindowPos(floating, HWND_TOPMOST, physical.left, physical.top,
                   physical.right - physical.left, physical.bottom - physical.top,
                   SWP_NOACTIVATE);
      adjusting = false;
      if (shell_animating) {
        shell_amount = zclip::native::ShellAmount(elapsed);
        ApplyShellRegion(floating, shell_edge, shell_amount);
      }
      if (elapsed >= 260) {
        position_animating = false;
        shell_animating = false;
        shell_amount = 0;
        expanded_frame = animation_to;
        ApplyRoundedRegion(floating);
        floating_state.Reset();
        Layout(floating);
        UpdateTracking();
      }
    }
    if (fade_animating) {
      const std::int64_t elapsed = now - fade_start;
      backdrop_opacity = zclip::native::ShellFade(elapsed);
      ApplyBackdropTheme();
      if (elapsed >= 120) {
        fade_animating = false;
        backdrop_opacity = 1.0;
        ApplyBackdropTheme();
      }
    }
    if (!position_animating && !fade_animating) {
      KillTimer(floating, kAnimationTimer);
    }
  }

  /// 取消未完成动画并立即恢复普通圆角和背景不透明度。
  void CancelAnimation() {
    if (floating != nullptr) KillTimer(floating, kAnimationTimer);
    position_animating = false;
    shell_animating = false;
    fade_animating = false;
    shell_edge = Edge::kNone;
    shell_amount = 0;
    const bool faded = backdrop_opacity != 1.0;
    backdrop_opacity = 1.0;
    if (floating != nullptr) ApplyRoundedRegion(floating);
    if (faded) ApplyBackdropTheme();
    floating_state.Reset(collapsed);
    UpdateTracking();
  }

  /// 只在实际固定贴边且可见时启用唯一 40ms 指针计时器。
  void UpdateTracking() {
    const bool needed = floating != nullptr && IsWindowVisible(floating) &&
                        floating_state.NeedsPointerPolling(
                            true, pinned, auto_edge, edge != Edge::kNone);
    if (!needed) {
      if (tracking) {
        KillTimer(floating, kTrackTimer);
        tracking = false;
      }
      return;
    }
    if (!tracking) {
      tracking = SetTimer(floating, kTrackTimer, 40, nullptr) != 0;
    }
  }

  /// 指针跟踪：展开/收起状态机。
  void TrackPointer() {
    if (floating == nullptr || !IsWindowVisible(floating)) return;
    POINT cursor{};
    GetCursorPos(&cursor);
    RECT window{};
    GetWindowRect(floating, &window);
    const Rect frame = ToDipRect(floating, window);
    const Rect region =
        collapsed ? zclip::native::geometry::HoverRegion(frame, edge, 16) : frame;
    const double x = ToDip(floating, cursor.x);
    const double y = ToDip(floating, cursor.y);
    const bool inside =
        x >= region.left() && x <= region.right() && y >= region.top() &&
        y <= region.bottom();
    floating_state.Advance(zclip::native::MonotonicMillis(), inside,
                           pinned && auto_edge && edge != Edge::kNone,
                           state_modal || composing || pin_busy ||
                               copy_feedback.protecting());
    if (floating_state.phase() == FloatingState::Phase::kCollapsed && !collapsed) {
      CollapseFloating();
    } else if (floating_state.phase() == FloatingState::Phase::kExpanded &&
               collapsed) {
      ExpandFloating();
    }
  }

  /// 处理复制反馈命令，旧请求不能关闭新窗口。
  void CopyFeedback(const Json& args) {
    const std::string request =
        zclip::native::OptionalString(args, "requestId");
    const std::string phase = zclip::native::OptionalString(args, "phase");
    if (request.empty() || phase.empty()) return;
    const CopyFeedbackState::Action action = copy_feedback.Handle(
        request, phase, pinned, floating != nullptr && IsWindowVisible(floating));
    if (action == CopyFeedbackState::Action::kClosePanel) {
      const std::int64_t generation = copy_feedback.generation();
      feedback_request = request;
      feedback_generation = generation;
      SetTimer(floating, kFeedbackTimer, 600, nullptr);
    } else if (action == CopyFeedbackState::Action::kHoldThenRelease) {
      SetTimer(floating, kReleaseTimer, 1200, nullptr);
    }
    UpdateTracking();
  }

  /// 处理反馈延迟关闭和固定保护释放。
  void FeedbackTimer(bool close) {
    if (close) {
      if (copy_feedback.DelayedCloseMatches(feedback_request, feedback_generation,
                                            pinned)) {
        CloseFloatingWindow();
      }
    } else {
      copy_feedback.ReleaseProtection();
      UpdateTracking();
    }
  }

  /// 应用窗口偏好。
  Json ApplySettings(const Json& settings) {
    const bool next_pinned = settings.value("floatingPinned", false);
    const bool next_auto_edge = settings.value("autoEdge", true);
    const bool next_motion = SystemReducesMotion();
    const bool next_transparency = SystemReducesTransparency();
    const bool next_frosted =
        settings.value("windowFrosted", true) && !next_transparency;
    const std::string theme = settings.value("theme", std::string("system"));
    const bool next_dark =
        theme == "dark" || (theme == "system" && SystemUsesDarkTheme());
    saved_main_translucency = settings.value("mainWindowTranslucency", 100);
    saved_floating_translucency = settings.value("floatingWindowTranslucency", 100);
    const bool pin_changed = next_pinned != pinned;
    const bool edge_changed = next_auto_edge != auto_edge;
    const bool material_changed = next_frosted != frosted || next_dark != dark ||
                                  next_motion != reduce_motion;
    if (pin_changed || edge_changed || next_motion || material_changed) {
      CancelAnimation();
    }
    pinned = next_pinned;
    auto_edge = next_auto_edge;
    reduce_motion = next_motion;
    reduce_transparency = next_transparency;
    frosted = next_frosted;
    dark = next_dark;
    if (!pinned || !auto_edge) {
      edge = Edge::kNone;
      ExpandFloating();
    } else if (floating != nullptr && IsWindowVisible(floating) && !collapsed) {
      expanded_frame = ClampFloating(FrameDip(floating));
      SetFloatingFrame(expanded_frame);
    }
    EnsureMouseHook();
    if (material_changed) {
      if (supports_backdrop && frosted) {
        if (!SetBackdrop(main, 2, dark) || !SetBackdrop(floating, 3, dark)) {
          supports_backdrop = false;
          SetBackdrop(main, 0, dark);
          SetBackdrop(floating, 0, dark);
        }
      } else {
        SetBackdrop(main, 0, dark);
        SetBackdrop(floating, 0, dark);
      }
    }
    material_active = supports_backdrop && frosted && !reduce_transparency;
    translucency.SetSaved(saved_main_translucency, saved_floating_translucency,
                          material_active);
    ApplyBackdropTheme();
    RefreshBars();
    if (settings.contains("shortcut")) {
      ApplyShortcut(settings["shortcut"]);
    }
    UpdateTracking();
    return CapabilitiesJson();
  }

  /// 当前主题背景色，供分层遮罩与原生回退绘制共用。
  COLORREF ThemeColor() const {
    return dark ? RGB(22, 22, 23) : RGB(245, 245, 247);
  }

  /// 将两个窗口各自生效的通透度写入分层遮罩，并请求重新合成背景。
  void ApplyBackdropTheme() {
    const COLORREF color = ThemeColor();
    if (main_backdrop != nullptr) {
      int alpha =
          translucency.BackgroundAlpha(translucency.EffectiveMain());
      if (material_active) alpha = static_cast<int>(std::lround(alpha * backdrop_opacity));
      main_backdrop->Apply(color, alpha);
    }
    if (floating_backdrop != nullptr) {
      int alpha =
          translucency.BackgroundAlpha(translucency.EffectiveFloating());
      if (material_active) alpha = static_cast<int>(std::lround(alpha * backdrop_opacity));
      floating_backdrop->Apply(color, alpha);
    }
    if (main != nullptr) InvalidateRect(main, nullptr, TRUE);
    if (floating != nullptr) InvalidateRect(floating, nullptr, TRUE);
  }

  /// 应用一帧预览；会话结束后迟到的帧会被拒绝并返回错误。
  Json AppearancePreview(const Json& args) {
    const std::string session =
        zclip::native::OptionalString(args, "sessionId");
    if (session.empty()) {
      throw zclip::native::NativeError(zclip::native::ErrorCode::kInvalid,
                                       "缺少背景预览会话");
    }
    const std::optional<int> main_value =
        ReadTranslucency(args, "mainWindowTranslucency");
    const std::optional<int> floating_value =
        ReadTranslucency(args, "floatingWindowTranslucency");
    if (!main_value.has_value() && !floating_value.has_value()) {
      throw zclip::native::NativeError(zclip::native::ErrorCode::kInvalid,
                                       "背景预览缺少通透度数值");
    }
    if (!translucency.Preview(session, main_value, floating_value)) {
      throw zclip::native::NativeError(zclip::native::ErrorCode::kInvalid,
                                       "背景预览会话已结束");
    }
    ApplyBackdropTheme();
    return Json{
        {"mainWindowTranslucency", translucency.EffectiveMain()},
        {"floatingWindowTranslucency", translucency.EffectiveFloating()},
        {"materialActive", material_active},
    };
  }

  /// 结束预览会话，立即回退到其他活动会话或最近一次可靠保存值。
  Json AppearancePreviewEnd(const Json& args) {
    const std::string session =
        zclip::native::OptionalString(args, "sessionId");
    if (session.empty()) {
      throw zclip::native::NativeError(zclip::native::ErrorCode::kInvalid,
                                       "缺少背景预览会话");
    }
    translucency.End(session);
    ApplyBackdropTheme();
    return Json{
        {"mainWindowTranslucency", translucency.EffectiveMain()},
        {"floatingWindowTranslucency", translucency.EffectiveFloating()},
        {"materialActive", material_active},
    };
  }

  /// 读取可选的 0-100 通透度字段；类型错误时拒绝整帧。
  static std::optional<int> ReadTranslucency(const Json& args, const char* key) {
    if (!args.contains(key)) return std::nullopt;
    if (!args[key].is_number_integer()) {
      throw zclip::native::NativeError(zclip::native::ErrorCode::kInvalid,
                                       "背景通透度必须是整数");
    }
    return args[key].get<int>();
  }

  /// 返回能力快照。
  Json CapabilitiesJson() const {
    return Json{
        {"materialSupported", supports_backdrop},
        {"actualMaterial", material_active ? "mica" : "none"},
        {"materialActive", material_active},
        {"reduceTransparency", reduce_transparency},
        {"reduceMotion", reduce_motion},
        {"nativeTopBar", true},
        {"mainWindowTranslucency", translucency.EffectiveMain()},
        {"floatingWindowTranslucency", translucency.EffectiveFloating()},
        {"mainBackdropAlpha",
         translucency.BackgroundAlpha(translucency.EffectiveMain())},
        {"floatingBackdropAlpha",
         translucency.BackgroundAlpha(translucency.EffectiveFloating())},
    };
  }

  /// 解析并注册新快捷键，保留旧组合直到提交。
  Json Prepare(const Json& shortcut) {
    ShortcutSpec spec = ParseShortcut(shortcut);
    const std::string ticket = zclip::native::RandomHex(8);
    if (current_hotkey_id != 0 && current_shortcut == shortcut) {
      pending_shortcuts[ticket] = PendingShortcut{0, shortcut, true};
      return Json{{"ticket", ticket}};
    }
    const int id = next_hotkey_id++;
    if (!RegisterHotKey(main, id, spec.modifiers, spec.virtual_key)) {
      FailShortcut("快捷键已被其他应用占用，请选择其他组合");
    }
    pending_shortcuts[ticket] = PendingShortcut{id, shortcut, false};
    return Json{{"ticket", ticket}};
  }

  /// 释放旧组合并提交新组合。
  void Commit(const std::string& ticket) {
    const auto found = pending_shortcuts.find(ticket);
    if (found == pending_shortcuts.end()) {
      FailShortcut("快捷键注册已失效");
    }
    if (found->second.unchanged) {
      current_shortcut = found->second.value;
      pending_shortcuts.erase(found);
      return;
    }
    if (current_hotkey_id != 0 && !UnregisterHotKey(main, current_hotkey_id)) {
      FailShortcut("无法释放旧快捷键");
    }
    current_hotkey_id = found->second.id;
    current_shortcut = found->second.value;
    pending_shortcuts.erase(found);
  }

  /// 撤销尚未提交的新组合。
  void Rollback(const std::string& ticket) {
    const auto found = pending_shortcuts.find(ticket);
    if (found == pending_shortcuts.end()) return;
    if (found->second.id != 0) UnregisterHotKey(main, found->second.id);
    pending_shortcuts.erase(found);
  }

  /// 首次应用或显式更新时注册当前快捷键。
  void ApplyShortcut(const Json& shortcut) {
    if (!pending_shortcuts.empty()) return;
    if (current_hotkey_id != 0 && current_shortcut == shortcut) return;
    try {
      const ShortcutSpec spec = ParseShortcut(shortcut);
      if (current_hotkey_id != 0 && !UnregisterHotKey(main, current_hotkey_id)) {
        throw zclip::native::NativeError(zclip::native::ErrorCode::kSecurity,
                                         "无法更新全局快捷键");
      }
      current_hotkey_id = 0;
      const int id = next_hotkey_id++;
      if (!RegisterHotKey(main, id, spec.modifiers, spec.virtual_key)) {
        throw zclip::native::NativeError(zclip::native::ErrorCode::kInvalid,
                                         "快捷键已被其他应用占用");
      }
      current_hotkey_id = id;
      current_shortcut = shortcut;
    } catch (const std::exception&) {
      if (current_hotkey_id == 0 && current_shortcut.is_object()) {
        try {
          const ShortcutSpec spec = ParseShortcut(current_shortcut);
          const int id = next_hotkey_id++;
          if (RegisterHotKey(main, id, spec.modifiers, spec.virtual_key)) {
            current_hotkey_id = id;
          }
        } catch (...) {
        }
      }
      if (callbacks.emit) {
        callbacks.emit(Json{{"type", "desktopCommand"}, {"name", "shortcutFailed"}});
      }
    }
  }

  /// 快捷键结构。
  struct ShortcutSpec {
    UINT modifiers = 0;
    UINT virtual_key = 0;
  };

  /// 解析快捷键 JSON。
  static ShortcutSpec ParseShortcut(const Json& value) {
    if (!value.is_object()) {
      throw zclip::native::NativeError(zclip::native::ErrorCode::kInvalid,
                                       "快捷键格式无效");
    }
    const std::string key = value.value("key", std::string());
    if (key.size() != 1) {
      throw zclip::native::NativeError(zclip::native::ErrorCode::kInvalid,
                                       "快捷键需要一个字母或数字");
    }
    const char character = static_cast<char>(std::tolower(static_cast<unsigned char>(key[0])));
    ShortcutSpec spec{};
    if (character >= 'a' && character <= 'z') {
      spec.virtual_key = static_cast<UINT>(character - 'a' + 'A');
    } else if (character >= '0' && character <= '9') {
      spec.virtual_key = static_cast<UINT>(character);
    } else {
      throw zclip::native::NativeError(zclip::native::ErrorCode::kInvalid,
                                       "快捷键需要一个字母或数字");
    }
    if (value.value("ctrl", false)) spec.modifiers |= MOD_CONTROL;
    if (value.value("alt", false)) spec.modifiers |= MOD_ALT;
    if (value.value("shift", false)) spec.modifiers |= MOD_SHIFT;
    if (value.value("meta", false)) spec.modifiers |= MOD_WIN;
    if ((spec.modifiers & ~MOD_SHIFT) == 0) {
      throw zclip::native::NativeError(zclip::native::ErrorCode::kInvalid,
                                       "快捷键至少需要一个修饰键");
    }
    return spec;
  }

  /// 统一抛出快捷键错误。
  [[noreturn]] static void FailShortcut(const char* message) {
    throw zclip::native::NativeError(zclip::native::ErrorCode::kInvalid, message);
  }

  /// 浮窗提交固定设置失败时显示原生提示。
  void PinFailed(const std::string& message) {
    MessageBoxW(floating, zclip::native::WideFromUtf8(message).c_str(),
                L"无法固定浮窗", MB_OK | MB_ICONWARNING);
  }

  /// 核心消息入口。
  static LRESULT CALLBACK WindowProc(HWND window, UINT message, WPARAM wparam,
                                     LPARAM lparam) {
    Impl* self = reinterpret_cast<Impl*>(
        GetWindowLongPtrW(window, GWLP_USERDATA));
    if (message == WM_NCCREATE) {
      auto* create = reinterpret_cast<CREATESTRUCTW*>(lparam);
      self = static_cast<Impl*>(create->lpCreateParams);
      SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
    }
    if (self == nullptr) return DefWindowProcW(window, message, wparam, lparam);
    try {
      if (self->callbacks.message) {
        self->callbacks.message(window, message, wparam, lparam);
      }
      return self->HandleMessage(window, message, wparam, lparam);
    } catch (...) {
      return DefWindowProcW(window, message, wparam, lparam);
    }
  }

  /// 处理主窗口和浮窗消息。
  LRESULT HandleMessage(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
    switch (message) {
      case WM_NCCALCSIZE:
        if (wparam == TRUE) return 0;
        break;
      case WM_NCHITTEST: {
        if (IsZoomed(window) || IsIconic(window)) break;
        POINT point{GET_X_LPARAM(lparam), GET_Y_LPARAM(lparam)};
        RECT frame{};
        GetWindowRect(window, &frame);
        const int border = Dip(window, kResizeBorder);
        const bool left = point.x < frame.left + border;
        const bool right = point.x >= frame.right - border;
        const bool top = point.y < frame.top + border;
        const bool bottom = point.y >= frame.bottom - border;
        if (left && top) return HTTOPLEFT;
        if (right && top) return HTTOPRIGHT;
        if (left && bottom) return HTBOTTOMLEFT;
        if (right && bottom) return HTBOTTOMRIGHT;
        if (left) return HTLEFT;
        if (right) return HTRIGHT;
        if (top) return HTTOP;
        if (bottom) return HTBOTTOM;
        if (window == main && !IsZoomed(window)) {
          RECT client{};
          GetClientRect(window, &client);
          const int top_dip = Dip(window, 48);
          POINT client_point{point.x, point.y};
          ScreenToClient(window, &client_point);
          if (client_point.y < top_dip) {
            const int max_right = client.right - Dip(window, 6) -
                                  Dip(window, 44);
            const int max_left = max_right - Dip(window, 44);
            if (client_point.x >= max_left && client_point.x < max_right) {
              return HTMAXBUTTON;
            }
            return HTCAPTION;
          }
        }
        break;
      }
      case WM_GETMINMAXINFO: {
        auto* info = reinterpret_cast<MINMAXINFO*>(lparam);
        if (window == main) {
          const RECT work = WorkArea(window);
          info->ptMinTrackSize.x =
              std::min(Dip(window, kMinimumMainWidth),
                       static_cast<int>(work.right - work.left));
          info->ptMinTrackSize.y =
              std::min(Dip(window, kMinimumMainHeight),
                       static_cast<int>(work.bottom - work.top));
          info->ptMaxPosition.x = work.left;
          info->ptMaxPosition.y = work.top;
          info->ptMaxSize.x = work.right - work.left;
          info->ptMaxSize.y = work.bottom - work.top;
        } else {
          const RECT work = WorkArea(window);
          const int work_width = work.right - work.left;
          const int work_height = work.bottom - work.top;
          info->ptMinTrackSize.x = std::min(Dip(window, kFloatingMinimum), work_width);
          info->ptMinTrackSize.y = std::min(Dip(window, kFloatingMinimum), work_height);
          info->ptMaxTrackSize.x =
              std::min(Dip(window, kFloatingMaximumWidth), work_width);
          info->ptMaxTrackSize.y =
              std::min(Dip(window, kFloatingMaximumHeight), work_height);
        }
        return 0;
      }
      case WM_SIZE:
        Layout(window);
        return 0;
      case WM_HOTKEY:
        if (window == main && static_cast<int>(wparam) == current_hotkey_id) {
          ToggleFloatingWindow();
          return 0;
        }
        break;
      case WM_DPICHANGED: {
        auto* suggested = reinterpret_cast<RECT*>(lparam);
        SetWindowPos(window, nullptr, suggested->left, suggested->top,
                     suggested->right - suggested->left,
                     suggested->bottom - suggested->top,
                     SWP_NOZORDER | SWP_NOACTIVATE);
        if (window == floating) {
          CancelAnimation();
          if (collapsed) ExpandFloating();
          expanded_frame = ClampFloating(FrameDip(floating));
          SetFloatingFrame(expanded_frame);
        }
        Layout(window);
        if (callbacks.emit) {
          callbacks.emit(
              Json{{"type", "desktopCommand"}, {"name", "refreshDesktop"}});
        }
        return 0;
      }
      case WM_MOVE:
        if (window == floating && dragging && !adjusting && !collapsed) {
          const Rect frame = FrameDip(floating);
          if (edge != Edge::kNone &&
              zclip::native::geometry::IsReleased(frame, FloatingWork(), edge)) {
            edge = Edge::kNone;
          }
        }
        return 0;
      case WM_ENTERSIZEMOVE:
        if (window == floating) {
          CancelAnimation();
          floating_state.BeginDrag();
          dragging = true;
          UpdateTracking();
        }
        return 0;
      case WM_EXITSIZEMOVE:
        if (window == floating) {
          dragging = false;
          FinishMove();
        }
        return 0;
      case WM_TIMER:
        if (window == floating) {
          if (wparam == kTrackTimer) TrackPointer();
          if (wparam == kAnimationTimer) Animate();
          if (wparam == kFeedbackTimer) {
            KillTimer(floating, kFeedbackTimer);
            FeedbackTimer(true);
          }
          if (wparam == kReleaseTimer) {
            KillTimer(floating, kReleaseTimer);
            FeedbackTimer(false);
          }
        }
        return 0;
      case WM_CLOSE:
        if (window == main) {
          HideMainWindow();
        } else {
          CloseFloatingWindow();
        }
        return 0;
      case WM_SYSKEYDOWN:
        if (wparam == VK_SPACE && (GetKeyState(VK_MENU) & 0x8000) != 0) {
          RECT frame{};
          GetWindowRect(window, &frame);
          ShowSystemMenu(window, frame.left + 20, frame.top + 20);
          return 0;
        }
        break;
      case WM_SYSCOMMAND:
        if ((wparam & 0xFFF0) == SC_CLOSE) {
          if (window == main) {
            HideMainWindow();
            return 0;
          }
          if (window == floating) {
            CloseFloatingWindow();
            return 0;
          }
        }
        break;
      case WM_COMMAND:
        if (window == main) {
          if (LOWORD(wparam) == kQuickAction) {
            ToggleFloatingWindow();
            return 0;
          }
        } else if (window == floating) {
          const int id = LOWORD(wparam);
          if (id == kPinAction) {
            RequestPin(!pinned);
            if (floating_view != nullptr) SetFocus(floating_view);
            return 0;
          }
          if (id == kSettingsAction) {
            ShowSettings();
            return 0;
          }
          if (id == kFloatingCloseAction) {
            CloseFloatingWindow();
            return 0;
          }
        }
        break;
      case WM_PAINT: {
        PAINTSTRUCT paint{};
        HDC dc = BeginPaint(window, &paint);
        RECT client{};
        GetClientRect(window, &client);
        // 材质可用时背景由分层主题遮罩与系统背板合成，宿主不再覆盖为不透明。
        const bool mask_paints_background =
            material_active && !(window == floating && collapsed);
        if (!mask_paints_background) {
          HBRUSH background = CreateSolidBrush(ThemeColor());
          FillRect(dc, &client, background);
          DeleteObject(background);
        }
        if (window == floating && collapsed) {
          RECT handle = client;
          InflateRect(&handle, -1, -1);
          HBRUSH color =
              CreateSolidBrush(dark ? RGB(161, 161, 166) : RGB(110, 110, 115));
          FillRect(dc, &handle, color);
          DeleteObject(color);
        }
        EndPaint(window, &paint);
        return 0;
      }
      case WM_ERASEBKGND:
        return 1;
      case WM_DISPLAYCHANGE:
        if (window == floating) {
          CancelAnimation();
          if (collapsed) ExpandFloating();
          expanded_frame = ClampFloating(FrameDip(floating));
          SetFloatingFrame(expanded_frame);
          UpdateTracking();
        }
        return 0;
      case WM_SETTINGCHANGE:
      case WM_THEMECHANGED:
        if (callbacks.emit) {
          callbacks.emit(
              Json{{"type", "desktopCommand"}, {"name", "refreshDesktop"}});
        }
        return 0;
      case WM_QUERYENDSESSION:
        return TRUE;
      case WM_ENDSESSION:
        return 0;
      default:
        if (message == kShowExistingMessage) {
          ShowMainWindow();
          return 0;
        }
        if (message == kOutsideClickMessage) {
          if (floating != nullptr && IsWindowVisible(floating) && !pinned &&
              !state_modal && !pin_busy) {
            POINT cursor{};
            GetCursorPos(&cursor);
            RECT frame{};
            GetWindowRect(floating, &frame);
            if (!PtInRect(&frame, cursor)) CloseFloatingWindow();
          }
          return 0;
        }
        if (message == kTrayMessage) {
          HandleTray(lparam);
          return 0;
        }
        if (message == taskbar_created && taskbar_created != 0) {
          tray_added = false;
          AddTrayIcon();
          return 0;
        }
        break;
    }
    return DefWindowProcW(window, message, wparam, lparam);
  }

  /// 托盘菜单和双击入口。
  void HandleTray(LPARAM event) {
    switch (LOWORD(event)) {
      case WM_LBUTTONUP:
      case WM_LBUTTONDBLCLK:
        ShowMainWindow();
        return;
      case WM_RBUTTONUP:
        break;
      default:
        return;
    }
    HMENU menu = CreatePopupMenu();
    AppendMenuW(menu, MF_STRING, kTrayOpen, L"打开 ZClip");
    AppendMenuW(menu, MF_STRING, kTrayQuick, L"快捷剪贴板");
    AppendMenuW(menu, MF_STRING, kTraySettings, L"设置");
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, kTrayPause,
                sync_enabled ? L"暂停同步" : L"恢复同步");
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, kTrayExit, L"退出 ZClip");
    POINT cursor{};
    GetCursorPos(&cursor);
    SetForegroundWindow(main);
    const UINT command = TrackPopupMenu(
        menu, TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_LEFTALIGN, cursor.x, cursor.y,
        0, main, nullptr);
    DestroyMenu(menu);
    switch (command) {
      case kTrayOpen:
        ShowMainWindow();
        break;
      case kTrayQuick:
        ToggleFloatingWindow();
        break;
      case kTraySettings:
        ShowSettings();
        break;
      case kTrayPause:
        if (callbacks.emit) {
          callbacks.emit(
              Json{{"type", "desktopCommand"}, {"name", "toggleSync"}});
        }
        break;
      case kTrayExit:
        if (callbacks.emit) {
          callbacks.emit(Json{{"type", "desktopCommand"}, {"name", "quit"}});
        }
        break;
      default:
        break;
    }
  }

  /// 请求保存固定偏好，成功后才改变本地状态。
  void RequestPin(bool value) {
    if (pin_busy) return;
    pin_busy = true;
    const bool was_pinned = pinned;
    if (!callbacks.request) {
      pin_busy = false;
      return;
    }
    callbacks.request(
        "settings", Json{{"floatingPinned", value}},
        [this, value, was_pinned](std::optional<std::string> error) {
          pin_busy = false;
          if (error.has_value()) {
            pin_busy = true;
            PinFailed(*error);
            pin_busy = false;
            return;
          }
          pinned = value;
          RefreshBars();
          EnsureMouseHook();
          if (!value) {
            edge = Edge::kNone;
            ExpandFloating();
          } else {
            UpdateTracking();
          }
          (void)was_pinned;
        });
  }

  /// 显示设置页。
  void ShowSettings() {
    if (!pinned) CloseFloatingWindow();
    ShowMainWindow();
    if (callbacks.emit) {
      callbacks.emit(
          Json{{"type", "desktopCommand"}, {"name", "openSettings"}});
    }
  }

  /// 处理 desktop.action。
  void Action(const Json& args) {
    const std::string action = zclip::native::OptionalString(args, "action");
    if (action == "toggle") {
      ToggleFloatingWindow();
    } else if (action == "main") {
      ShowMainWindow();
    } else if (action == "settings") {
      ShowSettings();
    } else if (action == "hideMain") {
      HideMainWindow();
    } else if (action == "close" || action == "escape") {
      CloseFloatingWindow();
    } else if (action == "copyFeedback") {
      CopyFeedback(args);
    } else if (action == "interaction") {
      if (args.contains("modal") && args["modal"].is_boolean()) {
        state_modal = args["modal"].get<bool>();
      }
      if (args.contains("composing") && args["composing"].is_boolean()) {
        composing = args["composing"].get<bool>();
      }
      if (state_modal || composing) floating_state.Reset(collapsed);
      UpdateTracking();
    } else if (action == "activity") {
      floating_state.Activity(zclip::native::MonotonicMillis());
      UpdateTracking();
    }
  }

  /// 更新主引擎快照中的设备名称和同步状态。
  void UpdateSnapshot(const Json& snapshot) {
    const Json identity = snapshot.contains("identity")
                              ? snapshot["identity"]
                              : Json::object();
    const std::string name = zclip::native::OptionalString(identity, "name");
    if (!name.empty()) device_name = zclip::native::WideFromUtf8(name);
    const Json settings = snapshot.contains("settings")
                              ? snapshot["settings"]
                              : Json::object();
    sync_enabled = settings.value("sync", true);
    pinned = settings.value("floatingPinned", pinned);
    RefreshBars();
    EnsureMouseHook();
    if (tray_added && main != nullptr) {
      NOTIFYICONDATAW data{};
      data.cbSize = sizeof(data);
      data.hWnd = main;
      data.uID = kTrayId;
      data.uFlags = NIF_TIP;
      wcscpy_s(data.szTip, device_name.c_str());
      Shell_NotifyIconW(NIM_MODIFY, &data);
    }
  }

  /// 处理副引擎 Esc；输入法和顶层弹窗优先。
  static LRESULT CALLBACK ViewSubclass(HWND window, UINT message, WPARAM wparam,
                                       LPARAM lparam, UINT_PTR subclass_id,
                                       DWORD_PTR ref_data) {
    (void)subclass_id;
    auto* self = reinterpret_cast<Impl*>(ref_data);
    if (message == WM_KEYDOWN && wparam == VK_ESCAPE) {
      bool composing_text = false;
      HIMC context = ImmGetContext(window);
      if (context != nullptr) {
        composing_text = ImmGetCompositionStringW(context, GCS_COMPSTR, nullptr, 0) > 0;
        ImmReleaseContext(window, context);
      }
      if (!composing_text && !self->composing && !self->state_modal) {
        self->CloseFloatingWindow();
        return 0;
      }
    }
    return DefSubclassProc(window, message, wparam, lparam);
  }

  /// 全局外部点击钩子，只安排主线程关闭临时浮窗。
  static LRESULT CALLBACK MouseHook(int code, WPARAM wparam, LPARAM lparam) {
    if (code == HC_ACTION &&
        (wparam == WM_LBUTTONDOWN || wparam == WM_RBUTTONDOWN) &&
        hook_owner != nullptr) {
      PostMessageW(hook_owner->main, kOutsideClickMessage, 0, 0);
    }
    return CallNextHookEx(nullptr, code, wparam, lparam);
  }

  /// 释放所有原生资源。
  void Shutdown() {
    if (shutting_down) return;
    shutting_down = true;
    if (hook != nullptr) {
      UnhookWindowsHookEx(hook);
      hook = nullptr;
      hook_owner = nullptr;
    }
    RemoveTrayIcon();
    for (const auto& item : pending_shortcuts) UnregisterHotKey(main, item.second.id);
    pending_shortcuts.clear();
    if (current_hotkey_id != 0) {
      UnregisterHotKey(main, current_hotkey_id);
      current_hotkey_id = 0;
    }
    if (floating != nullptr) {
      KillTimer(floating, kTrackTimer);
      KillTimer(floating, kAnimationTimer);
      KillTimer(floating, kFeedbackTimer);
      KillTimer(floating, kReleaseTimer);
      if (floating_view != nullptr) {
        RemoveWindowSubclass(floating_view, &Impl::ViewSubclass, 0x5A01);
        floating_view = nullptr;
      }
      floating_backdrop.reset();
      floating_bar.reset();
      DestroyWindow(floating);
      floating = nullptr;
    }
    if (main != nullptr) {
      main_backdrop.reset();
      main_bar.reset();
      DestroyWindow(main);
      main = nullptr;
    }
  }

  HINSTANCE instance;
  Callbacks callbacks;
  HWND main = nullptr;
  HWND floating = nullptr;
  HWND main_view = nullptr;
  HWND floating_view = nullptr;
  std::unique_ptr<BackdropLayer> main_backdrop;
  std::unique_ptr<BackdropLayer> floating_backdrop;
  std::unique_ptr<ChromeBar> main_bar;
  std::unique_ptr<ChromeBar> floating_bar;
  TranslucencyPreview translucency;
  HHOOK hook = nullptr;
  bool tray_added = false;
  UINT taskbar_created = 0;
  bool supports_backdrop = false;
  bool material_active = false;
  bool shutting_down = false;
  bool dark = false;
  bool frosted = true;
  bool reduce_transparency = false;
  bool reduce_motion = false;
  bool sync_enabled = true;
  bool pinned = false;
  bool auto_edge = true;
  bool collapsed = false;
  bool dragging = false;
  bool adjusting = false;
  bool state_modal = false;
  bool composing = false;
  bool pin_busy = false;
  bool tracking = false;
  int saved_main_translucency = 100;
  int saved_floating_translucency = 100;
  std::wstring device_name = L"我的 Windows 电脑";
  FloatingState floating_state;
  CopyFeedbackState copy_feedback;
  Edge edge = Edge::kNone;
  Rect expanded_frame{100, 100, 380, 510};
  Rect animation_from{};
  Rect animation_to{};
  std::int64_t animation_start = 0;
  bool position_animating = false;
  bool shell_animating = false;
  bool fade_animating = false;
  Edge shell_edge = Edge::kNone;
  double shell_amount = 0;
  std::int64_t fade_start = 0;
  double backdrop_opacity = 1.0;
  std::string feedback_request;
  std::int64_t feedback_generation = 0;
  struct PendingShortcut {
    int id = 0;
    Json value;
    bool unchanged = false;
  };
  std::map<std::string, PendingShortcut> pending_shortcuts;
  int current_hotkey_id = 0;
  Json current_shortcut = Json::object();
  int next_hotkey_id = 0x5A10;

  /// 全局鼠标钩子只能有一个服务实例。
  static Impl* hook_owner;
};

DesktopService::Impl* DesktopService::Impl::hook_owner = nullptr;

DesktopService::DesktopService(HINSTANCE instance, Callbacks callbacks)
    : impl_(std::make_unique<Impl>(instance, std::move(callbacks))) {}

DesktopService::~DesktopService() = default;

bool DesktopService::Create() { return impl_->Create(); }

HWND DesktopService::main_window() const { return impl_->main; }

HWND DesktopService::floating_window() const { return impl_->floating; }

void DesktopService::AttachMainView(HWND view) {
  impl_->main_view = view;
  SetParent(view, impl_->main);
  impl_->Layout(impl_->main);
}

void DesktopService::AttachFloatingView(HWND view) {
  impl_->floating_view = view;
  SetParent(view, impl_->floating);
  SetWindowSubclass(view, &Impl::ViewSubclass, 0x5A01,
                    reinterpret_cast<DWORD_PTR>(impl_.get()));
  impl_->Layout(impl_->floating);
}

void DesktopService::UpdateSnapshot(const zclip::native::Json& snapshot) {
  impl_->UpdateSnapshot(snapshot);
}

zclip::native::Json DesktopService::Apply(const zclip::native::Json& settings) {
  return impl_->ApplySettings(settings);
}

zclip::native::Json DesktopService::AppearancePreview(
    const zclip::native::Json& args) {
  return impl_->AppearancePreview(args);
}

zclip::native::Json DesktopService::AppearancePreviewEnd(
    const zclip::native::Json& args) {
  return impl_->AppearancePreviewEnd(args);
}

zclip::native::Json DesktopService::Capabilities() const {
  return impl_->CapabilitiesJson();
}

void DesktopService::Action(const zclip::native::Json& args) {
  impl_->Action(args);
}

zclip::native::Json DesktopService::PrepareShortcut(
    const zclip::native::Json& shortcut) {
  return impl_->Prepare(shortcut);
}

void DesktopService::CommitShortcut(const std::string& ticket) {
  impl_->Commit(ticket);
}

void DesktopService::RollbackShortcut(const std::string& ticket) {
  impl_->Rollback(ticket);
}

void DesktopService::ApplyShortcutIfNeeded(const zclip::native::Json& shortcut) {
  impl_->ApplyShortcut(shortcut);
}

void DesktopService::ToggleFloating() { impl_->ToggleFloatingWindow(); }

void DesktopService::ShowMain() { impl_->ShowMainWindow(); }

void DesktopService::ShowSettings() { impl_->ShowSettings(); }

void DesktopService::HideMain() { impl_->HideMainWindow(); }

void DesktopService::CloseFloating() { impl_->CloseFloatingWindow(); }

void DesktopService::Quit() {
  // 窗口和引擎由 Runner 在消息循环结束后按顺序释放。
  PostQuitMessage(0);
}

void DesktopService::Shutdown() { impl_->Shutdown(); }
