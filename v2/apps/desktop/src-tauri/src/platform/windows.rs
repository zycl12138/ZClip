//! Windows 原生 Win32 / DWM 窗口集成模块。
//!
//! 核心能力（对齐 macOS 与 ZMemo 成熟实现）：
//! - 使用虚拟桌面物理像素执行 `SetWindowPos` 原子定位，并在混 DPI 跨屏触发 `WM_DPICHANGED` 后二次校验纠偏；
//! - 主窗口启用 Windows 11 原生圆角（`DWMWCP_ROUND`）与 Mica/Acrylic 毛玻璃材质，与无边框自定义一体顶栏无缝融合；
//! - 快捷浮窗采用按需自适应 `WM_TIMER` 子类（移动 80ms / 静止 400ms / 隐藏停表零唤醒）+ `WindowFromPoint` 遮挡检测 + 2px 边缘容差，
//!   收起态设置 `WS_EX_TOOLWINDOW` 与无边框 DWM 属性，不抢焦点、不入任务栏、不露丑陋方框且抗 Win+D 最小化。

use std::cell::RefCell;
use std::ffi::c_void;
use std::mem::size_of;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use tauri::{AppHandle, Emitter, WebviewWindow};
use window_vibrancy::{apply_acrylic, apply_mica, clear_acrylic, clear_mica};
use windows_sys::Win32::Foundation::{
    GetLastError, SetLastError, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM,
};
use windows_sys::Win32::Graphics::Dwm::DwmSetWindowAttribute;
use windows_sys::Win32::UI::Shell::{DefSubclassProc, RemoveWindowSubclass, SetWindowSubclass};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetAncestor, GetCursorPos, GetWindowLongPtrW, GetWindowRect, IsChild, IsIconic,
    IsWindowVisible, KillTimer, PostMessageW, SetTimer, SetWindowLongPtrW, SetWindowPos,
    WindowFromPoint, GA_ROOT, GWL_EXSTYLE, HWND_NOTOPMOST, HWND_TOPMOST, SWP_FRAMECHANGED,
    SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER, SWP_SHOWWINDOW, WM_APP, WM_DISPLAYCHANGE,
    WM_NCDESTROY, WM_SETCURSOR, WM_TIMER, WS_EX_APPWINDOW, WS_EX_TOOLWINDOW,
};

use crate::platform::{
    compute_drawer_hover_probe_point, compute_windows_drawer_taskbar_ex_style, NativeHoverPayload,
    WindowVibrancyKind, WindowsHoverPollState, EVENT_NATIVE_HOVER, WINDOWS_HOVER_FAST_POLL_MS,
};
use crate::QUICK_WINDOW_LABEL;

/// 快捷浮窗悬停子类标识。
const QUICK_HOVER_SUBCLASS_ID: usize = 7;
/// 快捷浮窗悬停定时器 ID。
const QUICK_HOVER_TIMER_ID: usize = 0x5A43;
/// 通知主 UI 线程同步启停悬停定时器的自定义消息。
const WM_ZCLIP_SYNC_QUICK_HOVER: u32 = WM_APP + 0x41;
/// 悬停移动最小节流间隔。
const HOVER_MOVE_THROTTLE: Duration = Duration::from_millis(16);
/// 触发悬停 Y 更新的最小逻辑位移。
const HOVER_MOVE_MIN_DELTA: f64 = 1.5;

/// Windows 10 Acrylic 默认低干扰中性色半透明底色。
const WIN10_ACRYLIC_TINT: (u8, u8, u8, u8) = (28, 28, 32, 185);
/// Windows 11 DWM 圆角偏好属性常量（Win10 上调用会安全忽略）。
const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
/// 默认圆角偏好。
const DWMWCP_DEFAULT: u32 = 0;
/// 禁用圆角（供收起边缘条与透明水滴热区使用）。
const DWMWCP_DONOTROUND: u32 = 1;
/// 显式开启 Windows 11 标准大圆角（供无边框主窗口使用）。
const DWMWCP_ROUND: u32 = 2;
/// Windows 11 DWM 1px 窗口描边颜色属性。
const DWMWA_BORDER_COLOR: u32 = 34;
/// 关闭 DWM 窗口描边。
const DWMWA_COLOR_NONE: u32 = 0xFFFF_FFFE;
/// 恢复系统默认描边。
const DWMWA_COLOR_DEFAULT: u32 = 0xFFFF_FFFF;

/// 标记当前是否需要运行 Windows 后台悬停定时器。
static QUICK_HOVER_TRACKING_NEEDED: AtomicBool = AtomicBool::new(true);
/// 标记快捷浮窗是否正在使用 Win10 Acrylic（拖动期间临时挂起防掉帧）。
static QUICK_ACRYLIC_ACTIVE: AtomicBool = AtomicBool::new(false);
/// 标记本次拖动是否临时挂起了 Acrylic。
static DRAG_SUSPENDED_ACRYLIC: AtomicBool = AtomicBool::new(false);

/// 安全设置 `GWL_EXSTYLE`。
unsafe fn set_window_ex_style_checked(hwnd: HWND, ex_style: isize) -> Result<isize, u32> {
    SetLastError(0);
    let prev = SetWindowLongPtrW(hwnd, GWL_EXSTYLE, ex_style);
    if prev == 0 {
        let err = GetLastError();
        if err != 0 {
            return Err(err);
        }
    }
    Ok(prev)
}

/// 关闭 Windows 11 DWM 自动圆角与 1px 矩形描边，确保透明收起条与水滴零杂边。
fn disable_win11_dwm_border_and_rounding(hwnd: HWND) {
    unsafe {
        let corner_pref: u32 = DWMWCP_DONOTROUND;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            (&corner_pref as *const u32).cast::<c_void>(),
            size_of::<u32>() as u32,
        );
        let no_border: u32 = DWMWA_COLOR_NONE;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_BORDER_COLOR,
            (&no_border as *const u32).cast::<c_void>(),
            size_of::<u32>() as u32,
        );
    }
}

/// 开启 Windows 11 标准大圆角与默认边框（对齐 macOS 16px 圆角质感）。
fn enable_win11_dwm_rounded_frame(hwnd: HWND) {
    unsafe {
        let corner_pref: u32 = DWMWCP_ROUND;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            (&corner_pref as *const u32).cast::<c_void>(),
            size_of::<u32>() as u32,
        );
        let default_border: u32 = DWMWA_COLOR_DEFAULT;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_BORDER_COLOR,
            (&default_border as *const u32).cast::<c_void>(),
            size_of::<u32>() as u32,
        );
    }
}

/// 恢复 Windows 11 默认 DWM 外框设置。
fn restore_win11_dwm_default_frame(hwnd: HWND) {
    unsafe {
        let corner_pref: u32 = DWMWCP_DEFAULT;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            (&corner_pref as *const u32).cast::<c_void>(),
            size_of::<u32>() as u32,
        );
        let default_border: u32 = DWMWA_COLOR_DEFAULT;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_BORDER_COLOR,
            (&default_border as *const u32).cast::<c_void>(),
            size_of::<u32>() as u32,
        );
    }
}

/// 配置 Windows 主窗口（无边框圆角 + 可选 Mica/Acrylic 毛玻璃）。
pub fn configure_main_window(window: &WebviewWindow, frosted: bool) {
    if let Ok(raw_hwnd) = window.hwnd() {
        let hwnd = raw_hwnd.0 as HWND;
        if !hwnd.is_null() {
            enable_win11_dwm_rounded_frame(hwnd);
        }
    }
    set_window_vibrancy(window, WindowVibrancyKind::Main, frosted);
}

/// 配置 Windows 快捷浮窗（工具窗防 Win+D、置顶层级与毛玻璃状态）。
pub fn configure_quick_window(window: &WebviewWindow, always_on_top: bool, frosted: bool) {
    apply_quick_taskbar_style(window, false);
    set_window_always_on_top_no_activate(window, always_on_top);
    set_window_vibrancy(window, WindowVibrancyKind::Quick, frosted);
}

/// 按需应用或清除 Windows Mica / Acrylic 原生毛玻璃材质。
pub fn set_window_vibrancy(window: &WebviewWindow, kind: WindowVibrancyKind, enabled: bool) {
    if !enabled {
        let _ = clear_mica(window);
        let _ = clear_acrylic(window);
        if kind == WindowVibrancyKind::Quick {
            QUICK_ACRYLIC_ACTIVE.store(false, Ordering::Relaxed);
            DRAG_SUSPENDED_ACRYLIC.store(false, Ordering::Relaxed);
            if let Ok(raw_hwnd) = window.hwnd() {
                let hwnd = raw_hwnd.0 as HWND;
                if !hwnd.is_null() {
                    disable_win11_dwm_border_and_rounding(hwnd);
                }
            }
        }
        return;
    }

    if let Ok(raw_hwnd) = window.hwnd() {
        let hwnd = raw_hwnd.0 as HWND;
        if !hwnd.is_null() {
            match kind {
                WindowVibrancyKind::Main => enable_win11_dwm_rounded_frame(hwnd),
                WindowVibrancyKind::Quick => restore_win11_dwm_default_frame(hwnd),
            }
        }
    }

    match kind {
        WindowVibrancyKind::Main => {
            if apply_mica(window, None).is_err() {
                let _ = apply_acrylic(window, Some(WIN10_ACRYLIC_TINT));
            }
        }
        WindowVibrancyKind::Quick => {
            let mut using_acrylic = false;
            if apply_mica(window, None).is_err()
                && apply_acrylic(window, Some(WIN10_ACRYLIC_TINT)).is_ok()
            {
                using_acrylic = true;
            }
            QUICK_ACRYLIC_ACTIVE.store(using_acrylic, Ordering::Relaxed);
        }
    }
}

/// 拖动或缩放开始时临时暂停 Win10 Acrylic 避免 DWM 卡顿掉帧。
pub fn on_quick_drag_start(window: &WebviewWindow) {
    if QUICK_ACRYLIC_ACTIVE.load(Ordering::Relaxed) {
        let _ = clear_acrylic(window);
        DRAG_SUSPENDED_ACRYLIC.store(true, Ordering::Relaxed);
    }
}

/// 拖动或缩放结束后恢复被临时暂停的 Win10 Acrylic 材质。
pub fn on_quick_drag_end(window: &WebviewWindow, restore_frosted: bool) {
    if DRAG_SUSPENDED_ACRYLIC.swap(false, Ordering::Relaxed) && restore_frosted {
        set_window_vibrancy(window, WindowVibrancyKind::Quick, true);
    }
}

/// 在虚拟桌面物理像素坐标系中原子移动并缩放 Windows 窗口，并对混 DPI 跨屏漂移进行一次自动纠偏。
pub fn set_window_frame_physical(
    window: &WebviewWindow,
    x: f64,
    y: f64,
    width: f64,
    height: f64,
) -> Result<(), String> {
    let raw_hwnd = window
        .hwnd()
        .map_err(|e| format!("读取窗口 HWND 失败: {e}"))?;
    let hwnd = raw_hwnd.0 as HWND;
    if hwnd.is_null() {
        return Err("窗口 HWND 为空".to_string());
    }

    let target_x = x.round() as i32;
    let target_y = y.round() as i32;
    let target_w = width.round().max(1.0) as i32;
    let target_h = height.round().max(1.0) as i32;

    let mut current = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    let mut flags = SWP_NOZORDER | SWP_NOACTIVATE;
    if unsafe { GetWindowRect(hwnd, &mut current) } != 0 {
        let cur_w = current.right - current.left;
        let cur_h = current.bottom - current.top;
        if current.left == target_x
            && current.top == target_y
            && cur_w == target_w
            && cur_h == target_h
        {
            return Ok(());
        }
        if cur_w == target_w && cur_h == target_h {
            flags |= SWP_NOSIZE;
        }
    }

    let ok = unsafe {
        SetWindowPos(
            hwnd,
            std::ptr::null_mut(),
            target_x,
            target_y,
            target_w,
            target_h,
            flags,
        )
    };
    if ok == 0 {
        return Err("SetWindowPos 调用失败".to_string());
    }

    // 跨不同 DPI 屏幕移动时系统会下发 WM_DPICHANGED 调整建议矩形；校验一次并在发生偏移时立即钉回精确目标。
    let mut actual = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    if unsafe { GetWindowRect(hwnd, &mut actual) } != 0 {
        let actual_w = actual.right - actual.left;
        let actual_h = actual.bottom - actual.top;
        if actual.left != target_x
            || actual.top != target_y
            || actual_w != target_w
            || actual_h != target_h
        {
            let retry_flags = SWP_NOZORDER
                | SWP_NOACTIVATE
                | if actual_w == target_w && actual_h == target_h {
                    SWP_NOSIZE
                } else {
                    0
                };
            let _ = unsafe {
                SetWindowPos(
                    hwnd,
                    std::ptr::null_mut(),
                    target_x,
                    target_y,
                    target_w,
                    target_h,
                    retry_flags,
                )
            };
        }
    }

    Ok(())
}

/// 读取 Windows 全局鼠标物理坐标。
pub fn get_cursor_physical_position() -> Option<(f64, f64)> {
    let mut pt = POINT { x: 0, y: 0 };
    if unsafe { GetCursorPos(&mut pt) } != 0 {
        Some((pt.x as f64, pt.y as f64))
    } else {
        None
    }
}

/// 无抢焦显示快捷工具窗口并强制维持 `WS_EX_TOOLWINDOW` 防泄漏至任务栏。
pub fn show_tool_window_no_activate(window: &WebviewWindow) {
    let Ok(raw_hwnd) = window.hwnd() else {
        return;
    };
    let hwnd = raw_hwnd.0 as HWND;
    if hwnd.is_null() {
        return;
    }
    unsafe {
        let ex_style = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
        let updated = (ex_style | (WS_EX_TOOLWINDOW as isize)) & !(WS_EX_APPWINDOW as isize);
        if updated != ex_style {
            let _ = set_window_ex_style_checked(hwnd, updated);
        }
        let _ = SetWindowPos(
            hwnd,
            std::ptr::null_mut(),
            0,
            0,
            0,
            0,
            SWP_NOMOVE
                | SWP_NOSIZE
                | SWP_NOZORDER
                | SWP_NOACTIVATE
                | SWP_FRAMECHANGED
                | SWP_SHOWWINDOW,
        );
    }
}

/// 无抢焦切换 Windows 置顶层级。
pub fn set_window_always_on_top_no_activate(window: &WebviewWindow, topmost: bool) {
    let Ok(raw_hwnd) = window.hwnd() else {
        return;
    };
    let hwnd = raw_hwnd.0 as HWND;
    if hwnd.is_null() {
        return;
    }
    let insert_after = if topmost {
        HWND_TOPMOST
    } else {
        HWND_NOTOPMOST
    };
    unsafe {
        let _ = SetWindowPos(
            hwnd,
            insert_after,
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
        );
    }
}

/// 同步快捷浮窗任务栏可见性与工具窗扩展样式。
pub fn apply_quick_taskbar_style(window: &WebviewWindow, show_in_taskbar: bool) {
    let _ = window.set_skip_taskbar(!show_in_taskbar);
    let Ok(raw_hwnd) = window.hwnd() else {
        return;
    };
    let hwnd = raw_hwnd.0 as HWND;
    if hwnd.is_null() {
        return;
    }
    unsafe {
        let ex_style = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
        let updated = compute_windows_drawer_taskbar_ex_style(ex_style, show_in_taskbar);
        if updated != ex_style {
            let _ = set_window_ex_style_checked(hwnd, updated);
            let _ = SetWindowPos(
                hwnd,
                std::ptr::null_mut(),
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
            );
        }
    }
}

/// 通知 UI 线程同步启停 Windows 后台悬停追踪定时器。
pub fn sync_quick_hover_tracking_active(window: &WebviewWindow, needed: bool) {
    QUICK_HOVER_TRACKING_NEEDED.store(needed, Ordering::Release);
    let Ok(raw_hwnd) = window.hwnd() else {
        return;
    };
    let hwnd = raw_hwnd.0 as HWND;
    if hwnd.is_null() {
        return;
    }
    unsafe {
        let _ = PostMessageW(hwnd, WM_ZCLIP_SYNC_QUICK_HOVER, usize::from(needed), 0);
    }
}

/// 在快捷浮窗 HWND 上安装按需自适应悬停追踪与显示器分辨率变更子类。
pub fn install_quick_hover_tracking(app: &AppHandle, window: &WebviewWindow) {
    struct QuickHoverEntry {
        app: AppHandle,
        window: WebviewWindow,
        inside: bool,
        last_local_y: f64,
        last_emit: Option<Instant>,
        tracking_needed: bool,
        timer_interval_ms: u32,
        poll_state: WindowsHoverPollState,
    }

    thread_local! {
        static QUICK_HOVER: RefCell<Option<QuickHoverEntry>> = const { RefCell::new(None) };
    }

    unsafe fn set_timer_interval(hwnd: HWND, entry: &mut QuickHoverEntry, target_ms: u32) {
        if entry.timer_interval_ms == target_ms {
            return;
        }
        if target_ms == 0 {
            let _ = KillTimer(hwnd, QUICK_HOVER_TIMER_ID);
            entry.timer_interval_ms = 0;
        } else if SetTimer(hwnd, QUICK_HOVER_TIMER_ID, target_ms, None) != 0 {
            entry.timer_interval_ms = target_ms;
        }
    }

    unsafe fn probe_cursor_over_quick(
        hwnd: HWND,
        window: &WebviewWindow,
        pt: POINT,
        cur_rect: Option<(i32, i32, i32, i32)>,
        probe_pt: Option<(i32, i32)>,
    ) -> Option<(f64, f64)> {
        let (rect, (probe_x, probe_y)) = match (cur_rect, probe_pt) {
            (Some(r), Some(p)) => (r, p),
            _ => return None,
        };
        let hit = WindowFromPoint(POINT {
            x: probe_x,
            y: probe_y,
        });
        if hit.is_null() {
            return None;
        }
        let belongs = hit == hwnd || GetAncestor(hit, GA_ROOT) == hwnd || IsChild(hwnd, hit) != 0;
        if !belongs {
            return None;
        }
        let scale = window.scale_factor().unwrap_or(1.0).max(0.5);
        let window_height = ((rect.3 - rect.1).max(1) as f64) / scale;
        let local_y = (((pt.y - rect.1) as f64) / scale).clamp(0.0, window_height);
        Some((local_y, window_height))
    }

    unsafe fn evaluate_hover(hwnd: HWND, force_probe: bool) {
        if crate::drawer::is_drawer_dragging() || crate::drawer::is_drawer_resizing() {
            return;
        }
        let mut pt = POINT { x: 0, y: 0 };
        if GetCursorPos(&mut pt) == 0 {
            return;
        }
        let cur_pt = (pt.x, pt.y);
        let now = Instant::now();
        let cur_rect = if IsWindowVisible(hwnd) != 0 && IsIconic(hwnd) == 0 {
            let mut rect = RECT {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            };
            if GetWindowRect(hwnd, &mut rect) != 0 {
                Some((rect.left, rect.top, rect.right, rect.bottom))
            } else {
                None
            }
        } else {
            None
        };

        enum EmitAction {
            EnterOrMove {
                app: AppHandle,
                local_y: f64,
                window_height: f64,
            },
            Leave {
                app: AppHandle,
            },
        }

        let action = QUICK_HOVER.with(|slot| {
            let mut guard = slot.borrow_mut();
            let entry = guard.as_mut()?;
            if !entry.tracking_needed {
                set_timer_interval(hwnd, entry, 0);
                return None;
            }

            let collapsed_docked = crate::drawer::is_drawer_collapsed_and_docked();
            let probe_pt = cur_rect
                .and_then(|r| compute_drawer_hover_probe_point(cur_pt, r, collapsed_docked));
            let decision = entry.poll_state.evaluate(
                now,
                cur_pt,
                cur_rect,
                probe_pt.is_some(),
                entry.inside,
                force_probe,
            );
            set_timer_interval(hwnd, entry, decision.target_interval_ms);
            if !decision.should_probe {
                return None;
            }

            if let Some((local_y, window_height)) =
                probe_cursor_over_quick(hwnd, &entry.window, pt, cur_rect, probe_pt)
            {
                let was_inside = entry.inside;
                let moved_enough = (local_y - entry.last_local_y).abs() >= HOVER_MOVE_MIN_DELTA;
                let throttled_ok = entry
                    .last_emit
                    .map(|t| now.duration_since(t) >= HOVER_MOVE_THROTTLE)
                    .unwrap_or(true);
                if !was_inside || (moved_enough && throttled_ok) {
                    entry.inside = true;
                    entry.last_local_y = local_y;
                    entry.last_emit = Some(now);
                    return Some(EmitAction::EnterOrMove {
                        app: entry.app.clone(),
                        local_y,
                        window_height,
                    });
                }
            } else if entry.inside {
                entry.inside = false;
                entry.last_local_y = -1.0;
                entry.last_emit = Some(now);
                return Some(EmitAction::Leave {
                    app: entry.app.clone(),
                });
            }
            None
        });

        match action {
            Some(EmitAction::EnterOrMove {
                app,
                local_y,
                window_height,
            }) => {
                let _ = app.emit_to(
                    QUICK_WINDOW_LABEL,
                    EVENT_NATIVE_HOVER,
                    NativeHoverPayload {
                        inside: true,
                        local_y: Some(local_y),
                        window_height: Some(window_height),
                    },
                );
            }
            Some(EmitAction::Leave { app }) => {
                let _ = app.emit_to(
                    QUICK_WINDOW_LABEL,
                    EVENT_NATIVE_HOVER,
                    NativeHoverPayload {
                        inside: false,
                        local_y: None,
                        window_height: None,
                    },
                );
            }
            None => {}
        }
    }

    unsafe extern "system" fn on_quick_hover_message(
        hwnd: HWND,
        msg: u32,
        wp: WPARAM,
        lp: LPARAM,
        id: usize,
        _: usize,
    ) -> LRESULT {
        match msg {
            WM_DISPLAYCHANGE => {
                QUICK_HOVER.with(|slot| {
                    if let Some(entry) = slot.borrow().as_ref() {
                        crate::drawer::recover_drawer_on_display_change(&entry.app);
                    }
                });
            }
            WM_ZCLIP_SYNC_QUICK_HOVER => {
                let needed = QUICK_HOVER_TRACKING_NEEDED.load(Ordering::Acquire);
                let leave_app = QUICK_HOVER.with(|slot| {
                    let mut guard = slot.borrow_mut();
                    let entry = guard.as_mut()?;
                    entry.tracking_needed = needed;
                    entry.poll_state.reset(Instant::now());
                    if needed {
                        set_timer_interval(hwnd, entry, WINDOWS_HOVER_FAST_POLL_MS);
                        None
                    } else {
                        set_timer_interval(hwnd, entry, 0);
                        if entry.inside {
                            entry.inside = false;
                            entry.last_local_y = -1.0;
                            entry.last_emit = Some(Instant::now());
                            Some(entry.app.clone())
                        } else {
                            None
                        }
                    }
                });
                if needed {
                    evaluate_hover(hwnd, true);
                } else if let Some(app) = leave_app {
                    let _ = app.emit_to(
                        QUICK_WINDOW_LABEL,
                        EVENT_NATIVE_HOVER,
                        NativeHoverPayload {
                            inside: false,
                            local_y: None,
                            window_height: None,
                        },
                    );
                }
                return 0;
            }
            WM_SETCURSOR => {
                evaluate_hover(hwnd, true);
            }
            WM_TIMER if wp == QUICK_HOVER_TIMER_ID => {
                evaluate_hover(hwnd, false);
            }
            WM_NCDESTROY => {
                QUICK_HOVER.with(|slot| {
                    if let Some(entry) = slot.borrow_mut().take() {
                        if entry.timer_interval_ms != 0 {
                            let _ = KillTimer(hwnd, QUICK_HOVER_TIMER_ID);
                        }
                    }
                });
                let _ = RemoveWindowSubclass(hwnd, Some(on_quick_hover_message), id);
            }
            _ => {}
        }
        DefSubclassProc(hwnd, msg, wp, lp)
    }

    let Ok(raw_hwnd) = window.hwnd() else {
        return;
    };
    let hwnd = raw_hwnd.0 as HWND;
    if hwnd.is_null() {
        return;
    }

    // SAFETY: 均在所属窗口 UI 线程执行子类挂载，并在 `WM_NCDESTROY` 时自卸载。
    if unsafe {
        SetWindowSubclass(
            hwnd,
            Some(on_quick_hover_message),
            QUICK_HOVER_SUBCLASS_ID,
            0,
        )
    } != 0
    {
        let initial_needed = QUICK_HOVER_TRACKING_NEEDED.load(Ordering::Acquire);
        let initial_interval = if initial_needed
            && unsafe { SetTimer(hwnd, QUICK_HOVER_TIMER_ID, WINDOWS_HOVER_FAST_POLL_MS, None) }
                != 0
        {
            WINDOWS_HOVER_FAST_POLL_MS
        } else {
            0
        };
        QUICK_HOVER.with(|slot| {
            slot.replace(Some(QuickHoverEntry {
                app: app.clone(),
                window: window.clone(),
                inside: false,
                last_local_y: -1.0,
                last_emit: None,
                tracking_needed: initial_needed,
                timer_interval_ms: initial_interval,
                poll_state: WindowsHoverPollState::new(Instant::now()),
            }));
        });
    }
}
