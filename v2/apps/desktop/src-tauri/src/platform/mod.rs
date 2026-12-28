//! 跨平台原生窗口能力抽象层（macOS AppKit / Windows Win32 统一适配）。
//!
//! 职责边界：
//! - 统一封装双端原生活动帧定位、全局光标读取、零权限后台悬停追踪、原生毛玻璃材质、
//!   窗口置顶无抢焦、任务栏/Win+D 隔离以及显示器参数变更恢复；
//! - 所有可测试的纯状态机与 Win32 样式位计算均沉淀在本模块，确保 macOS 与 Linux 环境也能执行完整单元测试。

#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(target_os = "windows")]
pub mod windows;

use serde::Serialize;
use tauri::{AppHandle, WebviewWindow};

/// 原生后台悬停追踪事件名（仅定向发送给 `quick` 抽屉窗口）。
pub const EVENT_NATIVE_HOVER: &str = "zclip://native-hover";

/// 原生后台悬停事件载荷。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeHoverPayload {
    /// 指针是否位于快捷抽屉窗口可见区域内。
    pub inside: bool,
    /// 指针相对窗口顶部的逻辑 Y 坐标（用于水滴跟随鼠标垂直移动）。
    pub local_y: Option<f64>,
    /// 窗口当前逻辑高度。
    pub window_height: Option<f64>,
}

/// 窗口材质外观类型（主窗口与快捷浮窗使用各自适配的原生系统材质）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowVibrancyKind {
    /// 主窗口材质（macOS `UnderWindowBackground` / Windows 11 `Mica` 回退 `Acrylic`）。
    Main,
    /// 快捷浮窗材质（macOS `HudWindow` / Windows 11 `Acrylic` 回退 `Mica`）。
    Quick,
}

/// Windows 扩展样式常量：`WS_EX_TOOLWINDOW`（隐藏出任务栏与 Alt+Tab，且抗 Win+D 最小化）。
pub const WIN32_WS_EX_TOOLWINDOW: isize = 0x0000_0080;
/// Windows 扩展样式常量：`WS_EX_APPWINDOW`。
pub const WIN32_WS_EX_APPWINDOW: isize = 0x0004_0000;

/// 计算 Windows 快捷抽屉窗口的任务栏与 Win+D 隔离扩展样式位。
///
/// 快捷抽屉（尤其收起态边缘条）始终设置为工具窗口以防任务栏闪烁或被 Win+D 最小化。
pub fn compute_windows_drawer_taskbar_ex_style(
    current_ex_style: isize,
    show_in_taskbar: bool,
) -> isize {
    if show_in_taskbar {
        (current_ex_style | WIN32_WS_EX_APPWINDOW) & !WIN32_WS_EX_TOOLWINDOW
    } else {
        (current_ex_style | WIN32_WS_EX_TOOLWINDOW) & !WIN32_WS_EX_APPWINDOW
    }
}

/// Windows 悬停快速采样周期（毫秒，指针移动时保持灵敏响应）。
pub const WINDOWS_HOVER_FAST_POLL_MS: u32 = 80;
/// Windows 悬停静止降频周期（毫秒，指针静止超过 2 秒后大幅降频省电）。
pub const WINDOWS_HOVER_IDLE_POLL_MS: u32 = 400;
/// Windows 指针静止多久后切入降频档。
pub const WINDOWS_HOVER_STATIONARY_BACKOFF: std::time::Duration = std::time::Duration::from_secs(2);
/// Windows 静止且位于窗口上时定期复查窗口遮挡的周期（捕获 Alt+Tab 切窗）。
pub const WINDOWS_HOVER_OCCLUSION_RECHECK_INTERVAL: std::time::Duration =
    std::time::Duration::from_millis(800);

/// Windows 悬停采样决策结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowsHoverPollDecision {
    /// 本轮是否需要执行 `WindowFromPoint` 遮挡检测。
    pub should_probe: bool,
    /// 下一轮定时器间隔（毫秒）。
    pub target_interval_ms: u32,
}

/// Windows 按需 `WM_TIMER` 悬停追踪纯状态机（静止外部零 `WindowFromPoint` 调用）。
#[derive(Debug, Clone, Copy)]
pub struct WindowsHoverPollState {
    last_cursor_pt: Option<(i32, i32)>,
    last_window_rect: Option<(i32, i32, i32, i32)>,
    last_move_at: std::time::Instant,
    last_probe_at: Option<std::time::Instant>,
}

impl WindowsHoverPollState {
    /// 创建初始化的悬停采样状态机。
    pub fn new(now: std::time::Instant) -> Self {
        Self {
            last_cursor_pt: None,
            last_window_rect: None,
            last_move_at: now,
            last_probe_at: None,
        }
    }

    /// 重置内部缓存（用于追踪启停切换）。
    pub fn reset(&mut self, now: std::time::Instant) {
        self.last_cursor_pt = None;
        self.last_window_rect = None;
        self.last_move_at = now;
        self.last_probe_at = None;
    }

    /// 按当前光标位置、窗口矩形和强制刷新标记，给出本轮探测决策与下一轮定时间隔。
    pub fn evaluate(
        &mut self,
        now: std::time::Instant,
        cur_pt: (i32, i32),
        cur_rect: Option<(i32, i32, i32, i32)>,
        cursor_in_rect: bool,
        currently_hovered: bool,
        force_probe: bool,
    ) -> WindowsHoverPollDecision {
        let cursor_moved = self.last_cursor_pt != Some(cur_pt);
        let rect_changed = self.last_window_rect != cur_rect;

        if cursor_moved {
            self.last_cursor_pt = Some(cur_pt);
            self.last_window_rect = cur_rect;
            self.last_move_at = now;
            let should_probe = force_probe || cursor_in_rect || currently_hovered;
            if should_probe {
                self.last_probe_at = Some(now);
            }
            return WindowsHoverPollDecision {
                should_probe,
                target_interval_ms: WINDOWS_HOVER_FAST_POLL_MS,
            };
        }

        self.last_window_rect = cur_rect;
        let stationary_long_enough =
            now.saturating_duration_since(self.last_move_at) >= WINDOWS_HOVER_STATIONARY_BACKOFF;
        let target_interval_ms = if stationary_long_enough {
            WINDOWS_HOVER_IDLE_POLL_MS
        } else {
            WINDOWS_HOVER_FAST_POLL_MS
        };

        if force_probe || rect_changed {
            let should_probe = force_probe || cursor_in_rect || currently_hovered;
            if should_probe {
                self.last_probe_at = Some(now);
            }
            return WindowsHoverPollDecision {
                should_probe,
                target_interval_ms,
            };
        }

        if currently_hovered || cursor_in_rect {
            let due_for_recheck = match self.last_probe_at {
                None => true,
                Some(prev) => {
                    now.saturating_duration_since(prev) >= WINDOWS_HOVER_OCCLUSION_RECHECK_INTERVAL
                }
            };
            if due_for_recheck {
                self.last_probe_at = Some(now);
                return WindowsHoverPollDecision {
                    should_probe: true,
                    target_interval_ms,
                };
            }
        }

        WindowsHoverPollDecision {
            should_probe: false,
            target_interval_ms,
        }
    }
}

/// 计算 Windows 抽屉 `WindowFromPoint` 探针坐标；贴边收起态支持 2 像素外边缘容差。
pub fn compute_drawer_hover_probe_point(
    pt: (i32, i32),
    rect: (i32, i32, i32, i32),
    collapsed_docked: bool,
) -> Option<(i32, i32)> {
    const EDGE_TOLERANCE_PX: i32 = 2;
    let (left, top, right, bottom) = rect;
    if right <= left || bottom <= top {
        return None;
    }
    if pt.1 < top || pt.1 >= bottom {
        return None;
    }
    if collapsed_docked {
        if pt.0 >= left.saturating_sub(EDGE_TOLERANCE_PX)
            && pt.0 < right.saturating_add(EDGE_TOLERANCE_PX)
        {
            let clamped_x = pt.0.clamp(left, right - 1);
            return Some((clamped_x, pt.1));
        }
        return None;
    }
    if pt.0 >= left && pt.0 < right {
        Some(pt)
    } else {
        None
    }
}

/// 返回当前桌面宿主平台标识（`"macos"` / `"windows"` / `"linux"`）。
pub fn current_platform_name() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        "macos"
    }
    #[cfg(target_os = "windows")]
    {
        "windows"
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        "linux"
    }
}

/// 配置主窗口平台原生视觉壳层（macOS 16px 连续圆角 + 毛玻璃；Windows 11 圆角 + Mica/Acrylic）。
pub fn configure_main_window(window: &WebviewWindow, frosted: bool) {
    #[cfg(target_os = "macos")]
    {
        macos::configure_main_window(window, frosted);
    }
    #[cfg(target_os = "windows")]
    {
        windows::configure_main_window(window, frosted);
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = (window, frosted);
    }
}

/// 配置快捷浮窗原生窗口壳层（全空间与全屏悬浮、无多余边框、工具窗防 Win+D）。
pub fn configure_quick_window(window: &WebviewWindow, always_on_top: bool, frosted: bool) {
    #[cfg(target_os = "macos")]
    {
        macos::configure_quick_window(window, always_on_top, frosted);
    }
    #[cfg(target_os = "windows")]
    {
        windows::configure_quick_window(window, always_on_top, frosted);
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = (window, always_on_top, frosted);
    }
}

/// 为主窗口或快捷浮窗启用或关闭系统原生毛玻璃材质。
pub fn set_window_vibrancy(window: &WebviewWindow, kind: WindowVibrancyKind, enabled: bool) {
    #[cfg(target_os = "macos")]
    {
        macos::set_window_vibrancy(window, kind, enabled);
    }
    #[cfg(target_os = "windows")]
    {
        windows::set_window_vibrancy(window, kind, enabled);
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = (window, kind, enabled);
    }
}

/// 快捷浮窗从边缘收起展开时延迟渐入原生毛玻璃，避免裸露模糊方块闪现。
pub fn reveal_quick_vibrancy(window: &WebviewWindow) {
    #[cfg(target_os = "macos")]
    {
        macos::reveal_quick_vibrancy(window);
    }
    #[cfg(target_os = "windows")]
    {
        windows::set_window_vibrancy(window, WindowVibrancyKind::Quick, true);
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = window;
    }
}

/// 快捷浮窗开始水滴收起动画前快速淡出原生毛玻璃。
pub fn fade_out_quick_vibrancy(window: &WebviewWindow) {
    #[cfg(target_os = "macos")]
    {
        macos::fade_out_quick_vibrancy(window);
    }
    #[cfg(target_os = "windows")]
    {
        windows::set_window_vibrancy(window, WindowVibrancyKind::Quick, false);
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = window;
    }
}

/// 在后台挂载快捷浮窗原生悬停追踪与显示器参数变更监听。
pub fn install_quick_hover_tracking(app: &AppHandle, window: &WebviewWindow) {
    #[cfg(target_os = "macos")]
    {
        macos::install_quick_hover_tracking(app, window);
    }
    #[cfg(target_os = "windows")]
    {
        windows::install_quick_hover_tracking(app, window);
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = (app, window);
    }
}

/// 按需启停 Windows 后台悬停定时器（macOS 使用事件驱动 `NSTrackingArea` 无需轮询）。
pub fn sync_quick_hover_tracking_active(window: &WebviewWindow, needed: bool) {
    #[cfg(target_os = "windows")]
    {
        windows::sync_quick_hover_tracking_active(window, needed);
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (window, needed);
    }
}

/// 在统一桌面坐标系下原子移动并缩放窗口（macOS 支持 `animate_secs` 缓出动画）。
pub fn set_window_frame_desktop(
    window: &WebviewWindow,
    x: f64,
    y: f64,
    width: f64,
    height: f64,
    animate_secs: Option<f64>,
) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        macos::set_window_frame_logical(window, x, y, width, height, animate_secs)
    }
    #[cfg(target_os = "windows")]
    {
        let _ = animate_secs;
        windows::set_window_frame_physical(window, x, y, width, height)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = animate_secs;
        let _ = window.set_position(tauri::PhysicalPosition::new(
            x.round() as i32,
            y.round() as i32,
        ));
        let _ = window.set_size(tauri::PhysicalSize::new(
            width.round().max(1.0) as u32,
            height.round().max(1.0) as u32,
        ));
        Ok(())
    }
}

/// 读取当前窗口在统一桌面坐标系中的精确矩形（macOS 直接读 `NSWindow.frame`，规避混 DPI 偏差）。
pub fn read_window_frame_desktop(window: &WebviewWindow) -> Option<(f64, f64, f64, f64)> {
    #[cfg(target_os = "macos")]
    {
        macos::read_window_frame_logical(window)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let pos = window.outer_position().ok()?;
        let size = window.outer_size().ok()?;
        Some((
            pos.x as f64,
            pos.y as f64,
            size.width as f64,
            size.height as f64,
        ))
    }
}

/// 读取全局操作系统光标位置（macOS 为顶左逻辑点，Windows 为虚拟桌面物理像素，零隐私权限）。
pub fn get_cursor_desktop_position() -> Option<(f64, f64)> {
    #[cfg(target_os = "macos")]
    {
        macos::get_cursor_logical_position()
    }
    #[cfg(target_os = "windows")]
    {
        windows::get_cursor_physical_position()
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        None
    }
}

/// 触发一次系统对齐轻触感（仅 macOS 生效且受用户设置控制）。
pub fn trigger_alignment_haptic() {
    #[cfg(target_os = "macos")]
    {
        macos::trigger_alignment_haptic();
    }
}

/// 无抢焦显示工具窗口（用于边缘收起条，不激活应用且不夺走前台焦点）。
pub fn show_tool_window_no_activate(window: &WebviewWindow) {
    #[cfg(target_os = "macos")]
    {
        let _ = macos::show_window_no_activate(window);
    }
    #[cfg(target_os = "windows")]
    {
        windows::show_tool_window_no_activate(window);
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = window.show();
    }
}

/// 无抢焦切换窗口置顶级别（macOS 同步全空间悬浮级别，Windows 使用 `SWP_NOACTIVATE`）。
pub fn set_window_always_on_top_no_activate(window: &WebviewWindow, topmost: bool) {
    #[cfg(target_os = "macos")]
    {
        let _ = window.set_always_on_top(topmost);
        macos::set_window_floating_level(window, topmost);
    }
    #[cfg(target_os = "windows")]
    {
        windows::set_window_always_on_top_no_activate(window, topmost);
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = window.set_always_on_top(topmost);
    }
}

/// 同步 Windows 快捷浮窗任务栏与 `WS_EX_TOOLWINDOW` 样式。
pub fn sync_quick_taskbar_style(window: &WebviewWindow, show_in_taskbar: bool) {
    #[cfg(target_os = "windows")]
    {
        windows::apply_quick_taskbar_style(window, show_in_taskbar);
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (window, show_in_taskbar);
    }
}

/// 拖动或缩放开始前通知平台层（Windows 10 暂停 Acrylic 避免 DWM 拖拽掉帧）。
pub fn on_quick_drag_start(window: &WebviewWindow) {
    #[cfg(target_os = "windows")]
    {
        windows::on_quick_drag_start(window);
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = window;
    }
}

/// 拖动或缩放结束后通知平台层恢复材质。
pub fn on_quick_drag_end(window: &WebviewWindow, restore_frosted: bool) {
    #[cfg(target_os = "windows")]
    {
        windows::on_quick_drag_end(window, restore_frosted);
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (window, restore_frosted);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn hover_probe_point_applies_edge_tolerance_when_collapsed() {
        let rect = (1914, 300, 1920, 436);
        // 光标顶在显示器最右侧 1920 处时，收起态 2px 容差应成功命中并钳制至 1919。
        assert_eq!(
            compute_drawer_hover_probe_point((1920, 350), rect, true),
            Some((1919, 350))
        );
        // 非收起态严格要求位于矩形内。
        assert_eq!(
            compute_drawer_hover_probe_point((1920, 350), rect, false),
            None
        );
    }

    #[test]
    fn windows_hover_poll_state_backs_off_when_stationary() {
        let t0 = Instant::now();
        let mut st = WindowsHoverPollState::new(t0);
        let rect = Some((1914, 300, 1920, 436));

        let d1 = st.evaluate(t0, (500, 500), rect, false, false, false);
        assert_eq!(d1.target_interval_ms, WINDOWS_HOVER_FAST_POLL_MS);
        assert!(!d1.should_probe);

        // 静止超过 2 秒且在窗口外部 -> 降频到 400ms 且零遮挡探测。
        let d2 = st.evaluate(
            t0 + Duration::from_secs(3),
            (500, 500),
            rect,
            false,
            false,
            false,
        );
        assert_eq!(d2.target_interval_ms, WINDOWS_HOVER_IDLE_POLL_MS);
        assert!(!d2.should_probe);
    }

    #[test]
    fn windows_taskbar_ex_style_toggles_toolwindow_and_appwindow_cleanly() {
        let hidden = compute_windows_drawer_taskbar_ex_style(WIN32_WS_EX_APPWINDOW, false);
        assert_ne!(hidden & WIN32_WS_EX_TOOLWINDOW, 0);
        assert_eq!(hidden & WIN32_WS_EX_APPWINDOW, 0);

        let shown = compute_windows_drawer_taskbar_ex_style(hidden, true);
        assert_ne!(shown & WIN32_WS_EX_APPWINDOW, 0);
        assert_eq!(shown & WIN32_WS_EX_TOOLWINDOW, 0);
    }
}
