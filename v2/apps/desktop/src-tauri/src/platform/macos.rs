//! macOS 原生 AppKit 窗口集成模块。
//!
//! 核心能力（借鉴 ZMemo 成熟方案）：
//! - 使用统一 AppKit 顶左逻辑坐标系执行 `NSWindow::setFrame_display_animate`，彻底消除混 DPI 双屏跳变；
//! - 在快捷浮窗 `contentView` 上挂载 `NSTrackingArea(ActiveAlways)`，实现零隐私权限、零轮询的后台悬停与水滴 Y 跟随；
//! - 监听 `NSApplicationDidChangeScreenParametersNotification`，在显示器热插拔后自动重新贴边防掉屏；
//! - 通过 `window-vibrancy` 提供主窗口 `UnderWindowBackground` 与快捷浮窗 `HudWindow` 原生毛玻璃材质及平滑淡入淡出。

use std::cell::RefCell;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use objc2::rc::Retained;
use objc2::runtime::AnyObject;
use objc2::{class, define_class, msg_send, AnyThread, DefinedClass, MainThreadOnly};
use objc2_app_kit::{
    NSAnimationContext, NSApplicationDidChangeScreenParametersNotification, NSEvent,
    NSFloatingWindowLevel, NSHapticFeedbackManager, NSHapticFeedbackPattern,
    NSHapticFeedbackPerformanceTime, NSHapticFeedbackPerformer, NSNormalWindowLevel, NSScreen,
    NSTrackingArea, NSTrackingAreaOptions, NSWindow, NSWindowCollectionBehavior,
};
use objc2_core_graphics::{CGDisplayBounds, CGMainDisplayID};
use objc2_foundation::{
    MainThreadMarker, NSNotification, NSNotificationCenter, NSObject, NSPoint, NSRect, NSSize,
};
use objc2_quartz_core::{kCAMediaTimingFunctionEaseOut, CAMediaTimingFunction};
use tauri::{AppHandle, Emitter, WebviewWindow};
use window_vibrancy::{apply_vibrancy, clear_vibrancy, NSVisualEffectMaterial};

use crate::platform::{NativeHoverPayload, WindowVibrancyKind, EVENT_NATIVE_HOVER};
use crate::QUICK_WINDOW_LABEL;

/// 悬停移动事件节流间隔（约 60Hz）。
const HOVER_MOVE_THROTTLE: Duration = Duration::from_millis(16);
/// 触发悬停 Y 更新的最小逻辑移动距离。
const HOVER_MOVE_MIN_DELTA: f64 = 1.5;
/// `window-vibrancy` 插入的模糊视图标准 Tag。
const VIBRANCY_VIEW_TAG: isize = 91376254;
/// 水滴展开动画覆盖窗口后淡入原生毛玻璃的延迟。
const VIBRANCY_REVEAL_DELAY: Duration = Duration::from_millis(90);
/// 原生毛玻璃淡入耗时（秒）。
const VIBRANCY_FADE_IN_SECS: f64 = 0.12;
/// 原生毛玻璃淡出耗时（秒）。
const VIBRANCY_FADE_OUT_SECS: f64 = 0.08;
/// 窗口连续圆角半径（与原版 macOS 规范 F-24 保持一致）。
const WINDOW_CORNER_RADIUS: f64 = 16.0;

/// 单调递增代次计数器，避免过期延迟线程把正在收起的毛玻璃重新淡入。
static VIBRANCY_REVEAL_GEN: AtomicU64 = AtomicU64::new(0);

/// 递增并返回最新毛玻璃淡入代次。
fn bump_vibrancy_reveal_gen() -> u64 {
    VIBRANCY_REVEAL_GEN
        .fetch_add(1, Ordering::AcqRel)
        .wrapping_add(1)
}

/// 校验给定代次是否仍然有效。
fn should_apply_vibrancy_reveal(expected_gen: u64) -> bool {
    VIBRANCY_REVEAL_GEN.load(Ordering::Acquire) == expected_gen
}

/// 读取主屏幕逻辑高度（AppKit 左下坐标系与顶左坐标系翻转基准，任意线程安全）。
fn primary_screen_height_logical(mtm: Option<MainThreadMarker>) -> f64 {
    if let Some(mtm) = mtm {
        let screens = NSScreen::screens(mtm);
        if let Some(primary) = screens.firstObject() {
            let h = primary.frame().size.height;
            if h > 0.0 {
                return h;
            }
        }
    }
    let bounds = CGDisplayBounds(CGMainDisplayID());
    if bounds.size.height > 0.0 {
        bounds.size.height
    } else {
        1080.0
    }
}

/// 将顶左逻辑矩形转换为 AppKit 左下坐标 `NSRect`。
pub(crate) fn top_left_to_appkit_rect(
    x: f64,
    y: f64,
    width: f64,
    height: f64,
    primary_screen_height: f64,
) -> NSRect {
    NSRect::new(
        NSPoint::new(x, primary_screen_height - y - height),
        NSSize::new(width.max(1.0), height.max(1.0)),
    )
}

/// 将 AppKit 左下坐标 `NSRect` 转换为顶左逻辑矩形 `(x, y, width, height)`。
pub(crate) fn appkit_rect_to_top_left(
    rect: NSRect,
    primary_screen_height: f64,
) -> (f64, f64, f64, f64) {
    (
        rect.origin.x,
        primary_screen_height - rect.origin.y - rect.size.height,
        rect.size.width,
        rect.size.height,
    )
}

/// 在主线程原子移动并调整 `NSWindow` 逻辑帧（支持可选的原生 ease-out 贴齐动画）。
pub fn set_window_frame_logical(
    window: &WebviewWindow,
    x: f64,
    y: f64,
    width: f64,
    height: f64,
    animate_secs: Option<f64>,
) -> Result<(), String> {
    if let Some(mtm) = MainThreadMarker::new() {
        set_window_frame_logical_on_main(window, mtm, x, y, width, height, animate_secs);
        return Ok(());
    }
    let win = window.clone();
    window
        .run_on_main_thread(move || {
            if let Some(mtm) = MainThreadMarker::new() {
                set_window_frame_logical_on_main(&win, mtm, x, y, width, height, animate_secs);
            }
        })
        .map_err(|e| format!("派发 macOS 窗口帧更新失败: {e}"))
}

/// 在 AppKit 主线程执行实际 `NSWindow` 位置与尺寸变更。
fn set_window_frame_logical_on_main(
    window: &WebviewWindow,
    mtm: MainThreadMarker,
    x: f64,
    y: f64,
    width: f64,
    height: f64,
    animate_secs: Option<f64>,
) {
    let Ok(raw_ptr) = window.ns_window() else {
        return;
    };
    if raw_ptr.is_null() {
        return;
    }

    let primary_h = primary_screen_height_logical(Some(mtm));
    let ns_rect = top_left_to_appkit_rect(x, y, width, height, primary_h);

    // SAFETY: `raw_ptr` 是 Tauri 管理的有效 `NSWindow *`，且 `mtm` 保证当前运行在 macOS 主线程。
    unsafe {
        let ns_window = &*(raw_ptr as *const NSWindow);
        if let Some(secs) = animate_secs.filter(|s| *s > 0.001) {
            NSAnimationContext::beginGrouping();
            let context = NSAnimationContext::currentContext();
            context.setDuration(secs);
            let timing = CAMediaTimingFunction::functionWithName(kCAMediaTimingFunctionEaseOut);
            context.setTimingFunction(Some(&timing));
            let animator: *mut AnyObject = msg_send![ns_window, animator];
            if !animator.is_null() {
                let _: () = msg_send![animator, setFrame: ns_rect, display: true];
            } else {
                ns_window.setFrame_display_animate(ns_rect, true, true);
            }
            NSAnimationContext::endGrouping();
        } else {
            let cur_size = ns_window.frame().size;
            if (cur_size.width - ns_rect.size.width).abs() < 0.5
                && (cur_size.height - ns_rect.size.height).abs() < 0.5
            {
                ns_window.setFrameOrigin(ns_rect.origin);
            } else {
                ns_window.setFrame_display_animate(ns_rect, true, false);
            }
        }
    }
}

/// 在主线程精确读取 `NSWindow::frame()` 并换算为顶左逻辑矩形。
pub fn read_window_frame_logical(window: &WebviewWindow) -> Option<(f64, f64, f64, f64)> {
    if let Some(mtm) = MainThreadMarker::new() {
        return read_window_frame_logical_on_main(window, mtm);
    }

    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let win = window.clone();
    if window
        .run_on_main_thread(move || {
            let result = MainThreadMarker::new()
                .and_then(|mtm| read_window_frame_logical_on_main(&win, mtm));
            let _ = tx.send(result);
        })
        .is_err()
    {
        return None;
    }
    rx.recv_timeout(Duration::from_millis(250)).ok().flatten()
}

/// 在 AppKit 主线程读取 `NSWindow` 当前帧。
fn read_window_frame_logical_on_main(
    window: &WebviewWindow,
    mtm: MainThreadMarker,
) -> Option<(f64, f64, f64, f64)> {
    let raw_ptr = window.ns_window().ok()?;
    if raw_ptr.is_null() {
        return None;
    }
    let primary_h = primary_screen_height_logical(Some(mtm));
    // SAFETY: 位于 macOS 主线程且窗口指针存活。
    let frame = unsafe {
        let ns_window = &*(raw_ptr as *const NSWindow);
        ns_window.frame()
    };
    Some(appkit_rect_to_top_left(frame, primary_h))
}

/// 读取全局鼠标逻辑坐标（无需辅助功能或屏幕录制权限）。
pub fn get_cursor_logical_position() -> Option<(f64, f64)> {
    let primary_h = primary_screen_height_logical(MainThreadMarker::new());
    let loc = NSEvent::mouseLocation();
    if !loc.x.is_finite() || !loc.y.is_finite() {
        return None;
    }
    Some((loc.x, primary_h - loc.y))
}

/// 触发一次 macOS 触控板对齐轻触感反馈。
pub fn trigger_alignment_haptic() {
    if MainThreadMarker::new().is_some() {
        let performer = NSHapticFeedbackManager::defaultPerformer();
        performer.performFeedbackPattern_performanceTime(
            NSHapticFeedbackPattern::Alignment,
            NSHapticFeedbackPerformanceTime::Now,
        );
    }
}

/// 配置 macOS 主窗口外观：融合透明顶栏与原生 `UnderWindowBackground` 毛玻璃材质。
pub fn configure_main_window(window: &WebviewWindow, frosted: bool) {
    let win = window.clone();
    let _ = window.run_on_main_thread(move || {
        let _ = clear_vibrancy(&win);
        if frosted {
            // 主窗口自带系统 Overlay 原生圆角，传 `None` 可完全贴合系统标题栏与窗口外框圆角。
            let _ = apply_vibrancy(
                &win,
                NSVisualEffectMaterial::UnderWindowBackground,
                None,
                None,
            );
        }
        if let Ok(raw_ptr) = win.ns_window() {
            if !raw_ptr.is_null() {
                // SAFETY: 主线程操作存活的 `NSWindow *`。
                unsafe {
                    let ns_window = &*(raw_ptr as *const NSWindow);
                    ns_window.setOpaque(false);
                }
            }
        }
    });
}

/// 配置 macOS 快捷浮窗：全空间与全屏覆盖、`HudWindow` 毛玻璃与阴影策略。
pub fn configure_quick_window(window: &WebviewWindow, always_on_top: bool, frosted: bool) {
    let win = window.clone();
    let _ = window.run_on_main_thread(move || {
        let _ = clear_vibrancy(&win);
        if frosted {
            let _ = apply_vibrancy(
                &win,
                NSVisualEffectMaterial::HudWindow,
                None,
                Some(WINDOW_CORNER_RADIUS),
            );
        }
        configure_quick_ns_window(&win, always_on_top);
        if let Ok(raw_ptr) = win.ns_window() {
            if !raw_ptr.is_null() {
                // SAFETY: 主线程访问存活 `NSWindow *`。
                unsafe {
                    let ns_window = &*(raw_ptr as *const NSWindow);
                    ns_window.setHasShadow(frosted);
                }
            }
        }
    });
}

/// 按需开关主窗口或快捷浮窗的 macOS 原生毛玻璃材质。
pub fn set_window_vibrancy(window: &WebviewWindow, kind: WindowVibrancyKind, enabled: bool) {
    if kind == WindowVibrancyKind::Quick {
        bump_vibrancy_reveal_gen();
    }
    let (material, corner_radius) = match kind {
        WindowVibrancyKind::Main => (NSVisualEffectMaterial::UnderWindowBackground, None),
        WindowVibrancyKind::Quick => (
            NSVisualEffectMaterial::HudWindow,
            Some(WINDOW_CORNER_RADIUS),
        ),
    };
    let win = window.clone();
    let _ = window.run_on_main_thread(move || {
        let _ = clear_vibrancy(&win);
        if enabled {
            let _ = apply_vibrancy(&win, material, None, corner_radius);
        }
        if let Ok(raw_ptr) = win.ns_window() {
            if !raw_ptr.is_null() {
                // SAFETY: 主线程访问存活 `NSWindow *`。
                unsafe {
                    let ns_window = &*(raw_ptr as *const NSWindow);
                    ns_window.setOpaque(false);
                    if kind == WindowVibrancyKind::Quick {
                        // 收起条/水滴态关闭原生矩形阴影，展开毛玻璃态恢复柔和阴影。
                        ns_window.setHasShadow(enabled);
                    }
                }
            }
        }
    });
}

/// 快捷浮窗从边缘展开时延迟淡入毛玻璃，与前端圆形水滴展开动画严丝合缝衔接。
pub fn reveal_quick_vibrancy(window: &WebviewWindow) {
    set_window_vibrancy(window, WindowVibrancyKind::Quick, true);
    let my_gen = bump_vibrancy_reveal_gen();
    set_vibrancy_alpha(window, 0.0, None, Some(my_gen));

    let win = window.clone();
    std::thread::spawn(move || {
        std::thread::sleep(VIBRANCY_REVEAL_DELAY);
        if !should_apply_vibrancy_reveal(my_gen) {
            return;
        }
        set_vibrancy_alpha(&win, 1.0, Some(VIBRANCY_FADE_IN_SECS), Some(my_gen));
    });
}

/// 快捷浮窗开始水滴收起前快速淡出毛玻璃层。
pub fn fade_out_quick_vibrancy(window: &WebviewWindow) {
    bump_vibrancy_reveal_gen();
    set_vibrancy_alpha(window, 0.0, Some(VIBRANCY_FADE_OUT_SECS), None);
}

/// 调整 `window-vibrancy` 插入的原生模糊视图透明度。
fn set_vibrancy_alpha(
    window: &WebviewWindow,
    alpha: f64,
    fade_secs: Option<f64>,
    expected_gen: Option<u64>,
) {
    let win = window.clone();
    let _ = window.run_on_main_thread(move || {
        if let Some(expected) = expected_gen {
            if !should_apply_vibrancy_reveal(expected) {
                return;
            }
        }
        let Ok(raw_ptr) = win.ns_window() else {
            return;
        };
        if raw_ptr.is_null() {
            return;
        }
        // SAFETY: 位于 macOS 主线程并调用公开 AppKit Selector。
        unsafe {
            let ns_window = raw_ptr as *mut AnyObject;
            let content: *mut AnyObject = msg_send![ns_window, contentView];
            if content.is_null() {
                return;
            }
            let blur: *mut AnyObject = msg_send![content, viewWithTag: VIBRANCY_VIEW_TAG];
            if blur.is_null() {
                return;
            }
            let Some(secs) = fade_secs else {
                let _: () = msg_send![blur, setAlphaValue: alpha];
                return;
            };
            let context_class = class!(NSAnimationContext);
            let _: () = msg_send![context_class, beginGrouping];
            let context: *mut AnyObject = msg_send![context_class, currentContext];
            let _: () = msg_send![context, setDuration: secs];
            let animator: *mut AnyObject = msg_send![blur, animator];
            let _: () = msg_send![animator, setAlphaValue: alpha];
            let _: () = msg_send![context_class, endGrouping];
        }
    });
}

/// 更新快捷浮窗全空间悬浮行为与层级。
pub fn set_window_floating_level(window: &WebviewWindow, always_on_top: bool) {
    let win = window.clone();
    let _ = window.run_on_main_thread(move || {
        configure_quick_ns_window(&win, always_on_top);
    });
}

/// 在 AppKit 主线程配置快捷浮窗跨工作区、全屏辅助、窗口菜单排除与层级属性。
fn configure_quick_ns_window(window: &WebviewWindow, always_on_top: bool) {
    let Ok(raw_ptr) = window.ns_window() else {
        return;
    };
    if raw_ptr.is_null() {
        return;
    }
    // SAFETY: 主线程访问 Tauri 管理的存活 `NSWindow *`。
    unsafe {
        let ns_window = &*(raw_ptr as *const NSWindow);
        let behavior = NSWindowCollectionBehavior::CanJoinAllSpaces
            | NSWindowCollectionBehavior::FullScreenAuxiliary;
        ns_window.setCollectionBehavior(behavior);
        ns_window.setHidesOnDeactivate(false);
        ns_window.setExcludedFromWindowsMenu(true);
        ns_window.setOpaque(false);
        let level = if always_on_top {
            NSFloatingWindowLevel
        } else {
            NSNormalWindowLevel
        };
        ns_window.setLevel(level);
    }
}

/// 无抢焦置前显示浮动窗口（`orderFrontRegardless`）。
pub fn show_window_no_activate(window: &WebviewWindow) -> Result<(), String> {
    if MainThreadMarker::new().is_some() {
        return show_window_no_activate_on_main(window);
    }
    let win = window.clone();
    let (tx, rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);
    window
        .run_on_main_thread(move || {
            let res = show_window_no_activate_on_main(&win);
            let _ = tx.send(res);
        })
        .map_err(|e| format!("派发无抢焦显示失败: {e}"))?;
    rx.recv_timeout(Duration::from_secs(2))
        .map_err(|_| "无抢焦显示主线程超时".to_string())?
}

/// 在主线程执行 `orderFrontRegardless`。
fn show_window_no_activate_on_main(window: &WebviewWindow) -> Result<(), String> {
    let raw_ptr = window
        .ns_window()
        .map_err(|e| format!("读取 NSWindow 句柄失败: {e}"))?;
    if raw_ptr.is_null() {
        return Err("NSWindow 指针为空".to_string());
    }
    // SAFETY: 主线程访问存活 `NSWindow *`。
    unsafe {
        let ns_window = &*(raw_ptr as *const NSWindow);
        ns_window.orderFrontRegardless();
    }
    Ok(())
}

/// 悬停追踪器可变运行态。
struct HoverTrackerState {
    inside: bool,
    last_local_y: f64,
    last_emit: Option<Instant>,
}

/// Objective-C 追踪对象持有实例变量。
struct HoverTrackerIvars {
    app: AppHandle,
    window: WebviewWindow,
    state: RefCell<HoverTrackerState>,
}

define_class!(
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[ivars = HoverTrackerIvars]
    struct ZClipQuickHoverTracker;

    impl ZClipQuickHoverTracker {
        #[unsafe(method(screenParametersChanged:))]
        fn screen_parameters_changed(&self, _notification: &NSNotification) {
            crate::drawer::recover_drawer_on_display_change(&self.ivars().app);
        }

        #[unsafe(method(mouseEntered:))]
        fn mouse_entered(&self, event: Option<&NSEvent>) {
            self.handle_pointer_inside(event, true);
        }

        #[unsafe(method(mouseMoved:))]
        fn mouse_moved(&self, event: Option<&NSEvent>) {
            self.handle_pointer_inside(event, false);
        }

        #[unsafe(method(mouseExited:))]
        fn mouse_exited(&self, _event: Option<&NSEvent>) {
            self.handle_pointer_exited();
        }
    }
);

impl ZClipQuickHoverTracker {
    /// 创建挂载在主线程的悬停追踪器实例。
    fn new(mtm: MainThreadMarker, app: AppHandle, window: WebviewWindow) -> Retained<Self> {
        let this = mtm.alloc::<Self>().set_ivars(HoverTrackerIvars {
            app,
            window,
            state: RefCell::new(HoverTrackerState {
                inside: false,
                last_local_y: -1.0,
                last_emit: None,
            }),
        });
        // SAFETY: 标准 `NSObject` 指定初始化方法。
        unsafe { msg_send![super(this), init] }
    }

    /// 处理鼠标进入与移动事件并向前端定向推送相对顶部的逻辑 Y 坐标。
    fn handle_pointer_inside(&self, event: Option<&NSEvent>, force_enter: bool) {
        if crate::drawer::is_drawer_dragging() || crate::drawer::is_drawer_resizing() {
            return;
        }
        let Some(event) = event else {
            return;
        };
        let ivars = self.ivars();
        let Ok(raw_ptr) = ivars.window.ns_window() else {
            return;
        };
        if raw_ptr.is_null() {
            return;
        }

        // SAFETY: 由 AppKit 在主线程回调，窗口存活。
        let window_height = unsafe {
            let ns_window = &*(raw_ptr as *const NSWindow);
            ns_window.frame().size.height.max(1.0)
        };
        let loc = event.locationInWindow();
        let local_y = (window_height - loc.y).clamp(0.0, window_height);

        let now = Instant::now();
        let should_emit = {
            let mut st = ivars.state.borrow_mut();
            let was_inside = st.inside;
            let moved_enough = (local_y - st.last_local_y).abs() >= HOVER_MOVE_MIN_DELTA;
            let throttled_ok = st
                .last_emit
                .map(|t| now.duration_since(t) >= HOVER_MOVE_THROTTLE)
                .unwrap_or(true);
            if force_enter || !was_inside || (moved_enough && throttled_ok) {
                st.inside = true;
                st.last_local_y = local_y;
                st.last_emit = Some(now);
                true
            } else {
                false
            }
        };

        if should_emit {
            let _ = ivars.app.emit_to(
                QUICK_WINDOW_LABEL,
                EVENT_NATIVE_HOVER,
                NativeHoverPayload {
                    inside: true,
                    local_y: Some(local_y),
                    window_height: Some(window_height),
                },
            );
        }
    }

    /// 处理鼠标移出事件并通知前端启动离开收起判断。
    fn handle_pointer_exited(&self) {
        if crate::drawer::is_drawer_dragging() || crate::drawer::is_drawer_resizing() {
            return;
        }
        let ivars = self.ivars();
        {
            let mut st = ivars.state.borrow_mut();
            st.inside = false;
            st.last_local_y = -1.0;
            st.last_emit = Some(Instant::now());
        }
        let _ = ivars.app.emit_to(
            QUICK_WINDOW_LABEL,
            EVENT_NATIVE_HOVER,
            NativeHoverPayload {
                inside: false,
                local_y: None,
                window_height: None,
            },
        );
    }
}

thread_local! {
    /// 主线程持有追踪区域及观察者生命周期（AppKit `NSTrackingArea` 不强引用 owner）。
    static QUICK_HOVER_TRACKING: RefCell<Option<(Retained<ZClipQuickHoverTracker>, Retained<NSTrackingArea>)>> =
        const { RefCell::new(None) };
}

/// 为快捷浮窗安装后台常驻 `NSTrackingArea` 与屏幕参数变更观察者。
pub fn install_quick_hover_tracking(app: &AppHandle, window: &WebviewWindow) {
    let app_handle = app.clone();
    let win = window.clone();
    let install = move || {
        let Some(mtm) = MainThreadMarker::new() else {
            return;
        };
        let Ok(raw_ptr) = win.ns_window() else {
            return;
        };
        if raw_ptr.is_null() {
            return;
        }
        // SAFETY: 运行于 macOS 主线程且窗口存活。
        unsafe {
            let ns_window = &*(raw_ptr as *const NSWindow);
            ns_window.setAcceptsMouseMovedEvents(true);
            let Some(content_view) = ns_window.contentView() else {
                return;
            };

            QUICK_HOVER_TRACKING.with(|slot| {
                if let Some((old_owner, old_area)) = slot.borrow_mut().take() {
                    NSNotificationCenter::defaultCenter().removeObserver(&old_owner);
                    content_view.removeTrackingArea(&old_area);
                }
            });

            let tracker = ZClipQuickHoverTracker::new(mtm, app_handle.clone(), win.clone());
            let options = NSTrackingAreaOptions::ActiveAlways
                | NSTrackingAreaOptions::MouseEnteredAndExited
                | NSTrackingAreaOptions::MouseMoved
                | NSTrackingAreaOptions::InVisibleRect;
            let owner_ref: &AnyObject = &tracker;
            NSNotificationCenter::defaultCenter().addObserver_selector_name_object(
                owner_ref,
                objc2::sel!(screenParametersChanged:),
                Some(NSApplicationDidChangeScreenParametersNotification),
                None,
            );
            let area = NSTrackingArea::initWithRect_options_owner_userInfo(
                NSTrackingArea::alloc(),
                content_view.bounds(),
                options,
                Some(owner_ref),
                None,
            );
            content_view.addTrackingArea(&area);

            QUICK_HOVER_TRACKING.with(|slot| {
                *slot.borrow_mut() = Some((tracker, area));
            });
        }
    };

    if MainThreadMarker::new().is_some() {
        install();
    } else {
        let _ = window.run_on_main_thread(install);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appkit_rect_round_trips_negative_secondary_display() {
        let primary_h = 1080.0;
        let ns = top_left_to_appkit_rect(-1920.0, 180.0, 380.0, 520.0, primary_h);
        assert_eq!(ns.origin.x, -1920.0);
        assert_eq!(ns.origin.y, 1080.0 - 180.0 - 520.0);
        let back = appkit_rect_to_top_left(ns, primary_h);
        assert_eq!(back, (-1920.0, 180.0, 380.0, 520.0));
    }

    #[test]
    fn vibrancy_reveal_generation_invalidates_stale_callback() {
        let g1 = bump_vibrancy_reveal_gen();
        assert!(should_apply_vibrancy_reveal(g1));
        let g2 = bump_vibrancy_reveal_gen();
        assert!(!should_apply_vibrancy_reveal(g1));
        assert!(should_apply_vibrancy_reveal(g2));
    }
}
