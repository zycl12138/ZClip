//! 桌面边缘磁吸与单窗水滴快捷抽屉控制器（参考 ZMemo 双端成熟架构）。
//!
//! 核心机制：
//! - 开启「桌面边缘磁吸」时，由单个无边框透明 `quick` 窗口在三种形态间无缝切换：
//!   `Collapsed`（6px/10px 贴边细条，零广播休眠）↔ `Peek`（36×180 水滴悬停热区）↔ `Expanded`（380×520 可缩放毛玻璃面板）；
//! - 拖动顶栏支持跨屏混 DPI 1:1 跟随，靠近安全外边缘 56px 内发射磁吸强度与 macOS 对齐轻触感，松手 0.18s 缓出贴齐；
//!   松手远离边缘则自然进入自由悬浮态，绝不强行弹回边角；
//! - 快捷键或托盘唤出时自动定位到光标所在显示器的安全外边缘展开，彻底避开多屏拼缝；
//! - 关闭「桌面边缘磁吸」时自动退回原有按需弹窗 + 智能休眠销毁 WebView 模式，兼顾极致低占用。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;
use tauri::{
    AppHandle, Emitter, Manager, Monitor, WebviewUrl, WebviewWindow, WebviewWindowBuilder,
    WindowEvent,
};
use tracing::warn;
use zclip_clipboard::{capture_foreground_target, SavedForegroundTarget};

use crate::commands::SharedDesktopRuntime;
use crate::geometry::{
    clamp_floating_drawer_to_monitor, compute_dock_proximity,
    compute_drawer_rect_for_mode_with_dims, compute_drawer_rect_on_monitor_with_dims,
    compute_floating_drawer_resize_on_current_monitor, compute_resized_drawer_rect,
    find_preferred_monitor, is_valid_resize_edge, resize_edge_axes, resolve_cursor_expand_dock,
    resolve_drag_drop_dock, resolve_edge_only_drag_drop, DockSide, DragDropResolution,
    DrawerDimensions, DrawerSizeMode, MonitorRect, ResolvedDrawerPlacement, WindowRect,
    DOCK_PROXIMITY_THRESHOLD, DRAWER_COLLAPSED_WIDTH, DRAWER_EXPANDED_HEIGHT,
    DRAWER_EXPANDED_WIDTH, DRAWER_MAX_HEIGHT, DRAWER_MAX_WIDTH, DRAWER_MIN_HEIGHT,
    DRAWER_MIN_WIDTH, DRAWER_WORK_AREA_MARGIN,
};
use crate::platform::{self, WindowVibrancyKind};
use crate::settings::{DesktopSettings, DesktopSettingsView, ThemeMode, UpdateSettingsRequest};
use crate::sleep::QuickHideReason;
use crate::{emit_state_changed, hide_quick_window, MAIN_WINDOW_LABEL, QUICK_WINDOW_LABEL};

/// 抽屉状态变更事件名。
pub const EVENT_DRAWER_STATE: &str = "zclip://drawer-state";
/// 抽屉窗口焦点变更事件名。
pub const EVENT_DRAWER_FOCUS: &str = "zclip://drawer-focus";
/// 拖动靠近边缘磁吸接近度事件名。
pub const EVENT_DOCK_PROXIMITY: &str = "zclip://dock-proximity";
/// 快捷浮窗唤出代次事件名。
pub const EVENT_QUICK_SHOWN: &str = "zclip://quick-shown";
/// 外观与吸附参数实时同步事件名（支持收起态无历史查询更新主题/细条宽度及 60fps 滑杆预览）。
pub const EVENT_APPEARANCE_SYNC: &str = "zclip://appearance-sync";

/// 拖动松手贴齐缓动时长（秒）。
const DRAG_SNAP_ANIMATION_SECS: f64 = 0.18;
/// 触发 macOS 对齐触感的进入阈值（逻辑像素）。
const HAPTIC_ENTER_DISTANCE: f64 = 28.0;
/// 重置触感触发锁的离开阈值（滞回防抖，逻辑像素）。
const HAPTIC_EXIT_DISTANCE: f64 = 34.0;
/// 磁吸接近度事件最小发送间隔。
const PROXIMITY_EMIT_INTERVAL: Duration = Duration::from_millis(16);

/// 面向前端的快捷抽屉实时状态快照。
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DrawerStateDto {
    /// 当前是否处于边缘收起态。
    pub collapsed: bool,
    /// 是否处于固定图钉态（固定后移出与失焦不自动收起）。
    pub pinned: bool,
    /// 是否吸附在显示器安全外边缘。
    pub docked: bool,
    /// 当前停靠边（`"left"` 或 `"right"`）。
    pub dock_side: String,
    /// 是否处于低功耗休眠态（收起时前端停动画、后端停推送）。
    pub sleeping: bool,
    /// 是否开启了桌面边缘磁吸模式。
    pub edge_dock_enabled: bool,
    /// 当前展示代次（用于复制反馈防误关保护）。
    pub generation: u64,
}

impl Default for DrawerStateDto {
    /// 返回默认吸附右侧收起休眠态。
    fn default() -> Self {
        Self {
            collapsed: true,
            pinned: false,
            docked: true,
            dock_side: "right".to_string(),
            sleeping: true,
            edge_dock_enabled: true,
            generation: 0,
        }
    }
}

/// 拖动边缘接近度推送载荷。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DockProximityPayload {
    /// 候选吸附边（`"left"` 或 `"right"`）。
    pub side: String,
    /// 线性磁吸强度（`0.0..=1.0`）。
    pub strength: f64,
    /// 是否刚刚完成松手贴齐。
    pub snapped: bool,
}

/// 抽屉焦点变更载荷。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DrawerFocusPayload {
    /// 窗口当前是否持有键盘焦点。
    pub focused: bool,
}

/// 快捷浮窗缩放尺寸返回 DTO。
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DrawerSizeDto {
    /// 当前逻辑宽度。
    pub width: f64,
    /// 当前逻辑高度。
    pub height: f64,
}

/// 快捷浮窗唤出事件载荷。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct QuickShownPayload {
    generation: u64,
    pinned: bool,
}

/// 面向快捷浮窗的轻量外观与吸附参数实时同步载荷（不触发 SQLite 历史查询）。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppearanceSyncPayload {
    /// 主题模式（为空时保持现有主题不变，用于滑杆实时预览）。
    pub theme: Option<ThemeMode>,
    /// 毛玻璃总开关。
    pub glass_enabled: bool,
    /// 快捷浮窗背景通透度（0–100）。
    pub quick_window_translucency: u8,
    /// 收起边缘触发条宽度（可选，6 或 10）。
    pub collapsed_strip_width: Option<u8>,
    /// 悬停展开延迟（毫秒，可选）。
    pub hover_expand_delay_ms: Option<u32>,
    /// 移出收起延迟（毫秒，可选）。
    pub leave_collapse_delay_ms: Option<u32>,
    /// 快捷浮窗宽度（逻辑像素，可选）。
    pub quick_width: Option<u16>,
    /// 快捷浮窗高度（逻辑像素，可选）。
    pub quick_height: Option<u16>,
}

/// 抽屉高频拖动/缩放期间的内存缓存偏好（避免 60fps 读写配置锁）。
#[derive(Debug, Clone, Copy)]
struct DrawerRuntimePrefs {
    dims: DrawerDimensions,
    edge_dock_enabled: bool,
    glass_enabled: bool,
    quick_translucency: u8,
    docking_haptics: bool,
}

impl Default for DrawerRuntimePrefs {
    fn default() -> Self {
        Self {
            dims: DrawerDimensions::default(),
            edge_dock_enabled: true,
            glass_enabled: true,
            quick_translucency: 100,
            docking_haptics: true,
        }
    }
}

impl DrawerRuntimePrefs {
    /// 从持久化桌面配置构造抽屉内存偏好快照。
    fn from_settings(s: &DesktopSettings) -> Self {
        Self {
            dims: DrawerDimensions::clamped(
                s.quick_width as f64,
                s.quick_height as f64,
                s.collapsed_strip_width as f64,
            ),
            edge_dock_enabled: s.edge_dock_enabled,
            glass_enabled: s.glass_enabled,
            quick_translucency: s.quick_window_translucency,
            docking_haptics: s.docking_haptics,
        }
    }

    /// 判断快捷浮窗展开态是否应启用底层系统毛玻璃材质。
    fn should_enable_quick_vibrancy(&self) -> bool {
        self.glass_enabled && self.quick_translucency > 0
    }
}

/// 正在进行中的缩放会话状态。
#[derive(Debug, Clone)]
struct ActiveDrawerResize {
    edge: String,
    start_cursor: (f64, f64),
    initial_rect: WindowRect,
    monitor: MonitorRect,
    docked: bool,
    dock_side: DockSide,
    current_logical_size: (f64, f64),
}

static DRAWER_PEEKING: AtomicBool = AtomicBool::new(false);
static DRAWER_DRAGGING: AtomicBool = AtomicBool::new(false);
static DRAWER_RESIZING: AtomicBool = AtomicBool::new(false);
static LAST_HAPTIC_ACTIVE: AtomicBool = AtomicBool::new(false);
static DRAWER_STATE: Mutex<Option<DrawerStateDto>> = Mutex::new(None);
static DRAWER_PREFS: Mutex<DrawerRuntimePrefs> = Mutex::new(DrawerRuntimePrefs {
    dims: DrawerDimensions {
        expanded_width: DRAWER_EXPANDED_WIDTH,
        expanded_height: DRAWER_EXPANDED_HEIGHT,
        collapsed_width: DRAWER_COLLAPSED_WIDTH,
    },
    edge_dock_enabled: true,
    glass_enabled: true,
    quick_translucency: 100,
    docking_haptics: true,
});
static DRAG_ANCHOR: Mutex<(f64, f64)> = Mutex::new((DRAWER_EXPANDED_WIDTH * 0.5, 22.0));
static LAST_PROXIMITY_STATE: Mutex<Option<(DockSide, i32, Instant)>> = Mutex::new(None);
static RESIZE_STATE: Mutex<Option<ActiveDrawerResize>> = Mutex::new(None);
static SAVED_FOREGROUND_TARGET: Mutex<Option<SavedForegroundTarget>> = Mutex::new(None);

/// 在切焦展开快捷浮窗前静默捕获当前外部前台应用/窗口句柄，供一键直贴切回原应用。
fn capture_and_store_foreground_target() {
    if let Some(target) = capture_foreground_target() {
        if let Ok(mut guard) = SAVED_FOREGROUND_TARGET.lock() {
            *guard = Some(target);
        }
    }
}

/// 取出并消费先前捕获的前台目标应用/窗口句柄（供一键直贴切换焦点使用）。
pub fn take_saved_foreground_target() -> Option<SavedForegroundTarget> {
    SAVED_FOREGROUND_TARGET
        .lock()
        .ok()
        .and_then(|mut guard| guard.take())
}

/// 只读查看先前捕获的前台目标应用/窗口句柄快照（不消费缓存）。
pub fn peek_saved_foreground_target() -> Option<SavedForegroundTarget> {
    SAVED_FOREGROUND_TARGET
        .lock()
        .ok()
        .and_then(|guard| guard.clone())
}

/// 查询当前是否处于抽屉拖动中。
pub fn is_drawer_dragging() -> bool {
    DRAWER_DRAGGING.load(Ordering::Relaxed)
}

/// 查询当前是否处于抽屉缩放中。
pub fn is_drawer_resizing() -> bool {
    DRAWER_RESIZING.load(Ordering::Relaxed)
}

/// 查询抽屉当前是否处于“贴边收起态”（供 Windows 悬停探针应用 2px 外边缘容差）。
pub fn is_drawer_collapsed_and_docked() -> bool {
    DRAWER_STATE
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|s| s.collapsed && s.docked))
        .unwrap_or(false)
}

/// 读取当前抽屉缓存偏好。
fn cached_prefs() -> DrawerRuntimePrefs {
    DRAWER_PREFS.lock().map(|g| *g).unwrap_or_default()
}

/// 用持久化配置初始化抽屉状态与内存缓存。
pub fn init_drawer_state_from_settings(settings: &DesktopSettings) {
    let prefs = DrawerRuntimePrefs::from_settings(settings);
    if let Ok(mut guard) = DRAWER_PREFS.lock() {
        *guard = prefs;
    }
    let side = DockSide::parse(&settings.dock_side).unwrap_or(DockSide::Right);
    if let Ok(mut guard) = DRAWER_STATE.lock() {
        *guard = Some(DrawerStateDto {
            collapsed: true,
            pinned: settings.quick_pinned,
            docked: settings.edge_dock_enabled,
            dock_side: side.as_str().to_string(),
            sleeping: true,
            edge_dock_enabled: settings.edge_dock_enabled,
            generation: 0,
        });
    }
}

/// 获取当前抽屉状态快照。
pub fn get_drawer_state(runtime: &SharedDesktopRuntime) -> DrawerStateDto {
    if let Ok(guard) = DRAWER_STATE.lock() {
        if let Some(st) = guard.as_ref() {
            return st.clone();
        }
    }
    let settings = runtime.current_settings().unwrap_or_default();
    init_drawer_state_from_settings(&settings);
    DRAWER_STATE
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .unwrap_or_default()
}

/// 修改抽屉状态并返回最新快照。
fn mutate_drawer_state<F>(runtime: &SharedDesktopRuntime, f: F) -> DrawerStateDto
where
    F: FnOnce(&mut DrawerStateDto),
{
    let fallback = runtime.current_settings().unwrap_or_default();
    let Ok(mut guard) = DRAWER_STATE.lock() else {
        return DrawerStateDto::default();
    };
    let entry = guard.get_or_insert_with(|| {
        let side = DockSide::parse(&fallback.dock_side).unwrap_or(DockSide::Right);
        DrawerStateDto {
            collapsed: true,
            pinned: fallback.quick_pinned,
            docked: fallback.edge_dock_enabled,
            dock_side: side.as_str().to_string(),
            sleeping: true,
            edge_dock_enabled: fallback.edge_dock_enabled,
            generation: 0,
        }
    });
    f(entry);
    entry.clone()
}

/// 收集系统可用显示器列表并转换至统一桌面坐标系。
pub fn collect_monitors(window: &WebviewWindow) -> Vec<MonitorRect> {
    let primary_sig = window.primary_monitor().ok().flatten().map(|m| {
        (
            m.position().x,
            m.position().y,
            m.size().width,
            m.size().height,
        )
    });

    let Ok(monitors) = window.available_monitors() else {
        return Vec::new();
    };
    monitors
        .into_iter()
        .map(|m| monitor_to_rect(&m, primary_sig))
        .collect()
}

/// 将 Tauri `Monitor` 转换为统一坐标系 `MonitorRect`（macOS 归一化为逻辑点，Windows 保持物理像素）。
fn monitor_to_rect(monitor: &Monitor, primary_sig: Option<(i32, i32, u32, u32)>) -> MonitorRect {
    let pos = monitor.position();
    let size = monitor.size();
    let work = monitor.work_area();
    let is_primary = primary_sig == Some((pos.x, pos.y, size.width, size.height));
    let scale = monitor.scale_factor().max(0.5);

    #[cfg(target_os = "macos")]
    {
        MonitorRect {
            x: pos.x as f64 / scale,
            y: pos.y as f64 / scale,
            width: size.width as f64 / scale,
            height: size.height as f64 / scale,
            work_x: work.position.x as f64 / scale,
            work_y: work.position.y as f64 / scale,
            work_width: work.size.width as f64 / scale,
            work_height: work.size.height as f64 / scale,
            scale_factor: 1.0,
            is_primary,
        }
    }

    #[cfg(not(target_os = "macos"))]
    {
        MonitorRect {
            x: pos.x as f64,
            y: pos.y as f64,
            width: size.width as f64,
            height: size.height as f64,
            work_x: work.position.x as f64,
            work_y: work.position.y as f64,
            work_width: work.size.width as f64,
            work_height: work.size.height as f64,
            scale_factor: scale,
            is_primary,
        }
    }
}

/// 读取窗口当前统一桌面坐标矩形。
pub fn read_current_window_rect(window: &WebviewWindow) -> Option<WindowRect> {
    platform::read_window_frame_desktop(window).map(|(x, y, width, height)| WindowRect {
        x,
        y,
        width,
        height,
    })
}

/// 将贴边计算结果应用到原生窗口。
fn apply_drawer_placement(
    window: &WebviewWindow,
    placement: ResolvedDrawerPlacement,
    animate_secs: Option<f64>,
) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        platform::set_window_frame_desktop(
            window,
            placement.physical_x as f64,
            placement.physical_y as f64,
            placement.logical_width,
            placement.logical_height,
            animate_secs,
        )
    }
    #[cfg(not(target_os = "macos"))]
    {
        platform::set_window_frame_desktop(
            window,
            placement.physical_x as f64,
            placement.physical_y as f64,
            placement.physical_width as f64,
            placement.physical_height as f64,
            animate_secs,
        )
    }
}

/// 按当前形态立即将快捷浮窗贴齐至目标安全外边缘。
fn snap_drawer_window_mode(
    window: &WebviewWindow,
    side: DockSide,
    mode: DrawerSizeMode,
) -> Result<(), String> {
    let monitors = collect_monitors(window);
    let current_rect = read_current_window_rect(window);
    let dims = cached_prefs().dims;
    let Some(placement) =
        compute_drawer_rect_for_mode_with_dims(&monitors, side, mode, current_rect, dims)
    else {
        return Ok(());
    };
    apply_drawer_placement(window, placement, None)
}

/// 同步 Windows 后台悬停追踪定时器开关（非必要态彻底零唤醒）。
fn sync_hover_tracking(window: &WebviewWindow, snapshot: &DrawerStateDto) {
    let hidden = snapshot.collapsed && !snapshot.edge_dock_enabled;
    let peeking = DRAWER_PEEKING.load(Ordering::Relaxed);
    let needed = !hidden && (snapshot.collapsed || peeking || snapshot.docked);
    platform::sync_quick_hover_tracking_active(window, needed);
}

/// 确保单窗快捷抽屉存在；如尚未创建则创建无边框透明窗口并挂载原生悬停与焦点事件。
pub fn ensure_quick_window(
    app: &AppHandle,
    runtime: &SharedDesktopRuntime,
    start_collapsed_strip: bool,
) -> Result<WebviewWindow, String> {
    if let Some(win) = app.get_webview_window(QUICK_WINDOW_LABEL) {
        return Ok(win);
    }

    let settings = runtime.current_settings().unwrap_or_default();
    let prefs = DrawerRuntimePrefs::from_settings(&settings);
    if let Ok(mut guard) = DRAWER_PREFS.lock() {
        *guard = prefs;
    }

    let init_w = if start_collapsed_strip {
        prefs.dims.collapsed_width
    } else {
        prefs.dims.expanded_width
    };
    let init_h = if start_collapsed_strip {
        crate::geometry::DRAWER_COLLAPSED_HEIGHT
    } else {
        prefs.dims.expanded_height
    };

    #[allow(unused_mut)]
    let mut builder = WebviewWindowBuilder::new(
        app,
        QUICK_WINDOW_LABEL,
        WebviewUrl::App("index.html#/quick".into()),
    )
    .title("ZClip 快捷列表")
    .inner_size(init_w, init_h)
    .resizable(false)
    .decorations(false)
    .transparent(true)
    .shadow(!start_collapsed_strip)
    .always_on_top(true)
    .skip_taskbar(true)
    .visible(false);

    let window = builder
        .build()
        .map_err(|e| format!("创建快捷抽屉窗口失败: {e}"))?;

    let frosted = !start_collapsed_strip && prefs.should_enable_quick_vibrancy();
    platform::configure_quick_window(&window, true, frosted);
    platform::install_quick_hover_tracking(app, &window);

    let side = DockSide::parse(&settings.dock_side).unwrap_or(DockSide::Right);
    if start_collapsed_strip && settings.edge_dock_enabled {
        let _ = snap_drawer_window_mode(&window, side, DrawerSizeMode::Collapsed);
        platform::show_tool_window_no_activate(&window);
        platform::set_window_always_on_top_no_activate(&window, true);
        let snapshot = mutate_drawer_state(runtime, |st| {
            st.collapsed = true;
            st.docked = true;
            st.dock_side = side.as_str().to_string();
            st.sleeping = true;
            st.edge_dock_enabled = true;
            st.pinned = settings.quick_pinned;
        });
        sync_hover_tracking(&window, &snapshot);
    }

    let rt_for_events = Arc::clone(runtime);
    let app_for_events = app.clone();
    window.on_window_event(move |event| match event {
        WindowEvent::Focused(focused) => {
            let _ = app_for_events.emit_to(
                QUICK_WINDOW_LABEL,
                EVENT_DRAWER_FOCUS,
                DrawerFocusPayload { focused: *focused },
            );
            if !focused {
                let prefs_now = cached_prefs();
                if !prefs_now.edge_dock_enabled {
                    // 非边缘吸附模式继续走原有失焦智能休眠销毁链路。
                    hide_quick_window(&app_for_events, &rt_for_events, QuickHideReason::Blur);
                }
            }
        }
        WindowEvent::CloseRequested { api, .. } => {
            api.prevent_close();
            if cached_prefs().edge_dock_enabled {
                let _ = drawer_collapse(&app_for_events, &rt_for_events);
            } else {
                hide_quick_window(
                    &app_for_events,
                    &rt_for_events,
                    QuickHideReason::ExplicitClose,
                );
            }
        }
        WindowEvent::Destroyed => {
            DRAWER_PEEKING.store(false, Ordering::SeqCst);
            DRAWER_DRAGGING.store(false, Ordering::SeqCst);
            DRAWER_RESIZING.store(false, Ordering::SeqCst);
            let _ = rt_for_events.on_quick_destroyed();
            emit_state_changed(&app_for_events, &rt_for_events);
        }
        _ => {}
    });

    Ok(window)
}

/// 应用启动时在开启边缘吸附的情况下初始化贴边细条（非激活、不抢焦点、低内存休眠态）。
pub fn init_edge_dock_strip_on_startup(app: &AppHandle, runtime: &SharedDesktopRuntime) {
    let settings = runtime.current_settings().unwrap_or_default();
    init_drawer_state_from_settings(&settings);
    if !settings.edge_dock_enabled {
        return;
    }
    if let Err(err) = ensure_quick_window(app, runtime, true) {
        warn!(error = %err, "启动初始化边缘吸附快捷条失败");
    }
}

/// 在当前显示器展开快捷浮窗（由边缘条悬停/点击调用；若已自由悬浮则原地置前不跳边）。
pub fn drawer_expand(
    app: &AppHandle,
    runtime: &SharedDesktopRuntime,
) -> Result<DrawerStateDto, String> {
    capture_and_store_foreground_target();
    DRAWER_PEEKING.store(false, Ordering::SeqCst);
    let prefs = cached_prefs();
    let window = ensure_quick_window(app, runtime, false)?;
    let (generation, pinned) = runtime.on_quick_shown().map_err(|e| e.to_string())?;

    let prev = get_drawer_state(runtime);
    let was_collapsed = prev.collapsed;
    let stay_floating = !prefs.edge_dock_enabled || (!was_collapsed && !prev.docked);

    let snapshot = mutate_drawer_state(runtime, |st| {
        st.collapsed = false;
        st.sleeping = false;
        st.pinned = pinned;
        st.generation = generation;
        st.edge_dock_enabled = prefs.edge_dock_enabled;
        if !prefs.edge_dock_enabled {
            st.docked = false;
        } else if was_collapsed {
            st.docked = true;
        }
    });

    let side = DockSide::parse(&snapshot.dock_side).unwrap_or(DockSide::Right);
    if !stay_floating {
        let _ = snap_drawer_window_mode(&window, side, DrawerSizeMode::Expanded);
    } else if !prefs.edge_dock_enabled {
        let monitors = collect_monitors(&window);
        if let Some(rect) = read_current_window_rect(&window) {
            let (cx, cy) = clamp_floating_drawer_to_monitor(&monitors, rect);
            let _ =
                platform::set_window_frame_desktop(&window, cx, cy, rect.width, rect.height, None);
        }
    }

    if prefs.should_enable_quick_vibrancy() {
        if was_collapsed {
            platform::reveal_quick_vibrancy(&window);
        } else {
            platform::set_window_vibrancy(&window, WindowVibrancyKind::Quick, true);
        }
    } else {
        platform::set_window_vibrancy(&window, WindowVibrancyKind::Quick, false);
    }

    platform::sync_quick_taskbar_style(&window, false);
    let _ = window.unminimize();
    let _ = window.show();
    platform::set_window_always_on_top_no_activate(&window, true);
    let _ = window.set_focus();
    sync_hover_tracking(&window, &snapshot);

    let _ = app.emit_to(QUICK_WINDOW_LABEL, EVENT_DRAWER_STATE, &snapshot);
    let _ = window.emit(EVENT_QUICK_SHOWN, QuickShownPayload { generation, pinned });
    emit_state_changed(app, runtime);
    Ok(snapshot)
}

/// 光标所在屏展开策略（供全局快捷键、主窗「快捷列表」按钮与托盘菜单调用）。
pub fn drawer_expand_at_cursor(
    app: &AppHandle,
    runtime: &SharedDesktopRuntime,
) -> Result<DrawerStateDto, String> {
    capture_and_store_foreground_target();
    let prefs = cached_prefs();
    let prev = get_drawer_state(runtime);
    if !prefs.edge_dock_enabled || (!prev.collapsed && !prev.docked) {
        return drawer_expand(app, runtime);
    }

    let window = ensure_quick_window(app, runtime, false)?;
    let Some(cursor) = platform::get_cursor_desktop_position() else {
        return drawer_expand(app, runtime);
    };
    let monitors = collect_monitors(&window);
    if monitors.is_empty() {
        return drawer_expand(app, runtime);
    }

    let prev_side = DockSide::parse(&prev.dock_side).unwrap_or(DockSide::Right);
    let Some((target_idx, resolved_side)) =
        resolve_cursor_expand_dock(&monitors, cursor, prev_side)
    else {
        return drawer_expand(app, runtime);
    };

    DRAWER_PEEKING.store(false, Ordering::SeqCst);
    let (generation, pinned) = runtime.on_quick_shown().map_err(|e| e.to_string())?;
    let was_collapsed = prev.collapsed;

    let snapshot = mutate_drawer_state(runtime, |st| {
        st.dock_side = resolved_side.as_str().to_string();
        st.collapsed = false;
        st.docked = true;
        st.sleeping = false;
        st.pinned = pinned;
        st.generation = generation;
        st.edge_dock_enabled = true;
    });

    if resolved_side != prev_side {
        let _ = runtime.update_settings(UpdateSettingsRequest {
            dock_side: Some(resolved_side.as_str().to_string()),
            ..Default::default()
        });
    }

    let current_rect = read_current_window_rect(&window);
    if let Some(placement) = compute_drawer_rect_on_monitor_with_dims(
        &monitors,
        target_idx,
        resolved_side,
        DrawerSizeMode::Expanded,
        current_rect,
        prefs.dims,
    ) {
        let _ = apply_drawer_placement(&window, placement, None);
    }

    if prefs.should_enable_quick_vibrancy() {
        if was_collapsed {
            platform::reveal_quick_vibrancy(&window);
        } else {
            platform::set_window_vibrancy(&window, WindowVibrancyKind::Quick, true);
        }
    } else {
        platform::set_window_vibrancy(&window, WindowVibrancyKind::Quick, false);
    }

    platform::sync_quick_taskbar_style(&window, false);
    let _ = window.unminimize();
    let _ = window.show();
    platform::set_window_always_on_top_no_activate(&window, true);
    let _ = window.set_focus();
    sync_hover_tracking(&window, &snapshot);

    let _ = app.emit_to(QUICK_WINDOW_LABEL, EVENT_DRAWER_STATE, &snapshot);
    let _ = window.emit(EVENT_QUICK_SHOWN, QuickShownPayload { generation, pinned });
    emit_state_changed(app, runtime);
    Ok(snapshot)
}

/// 前端开始水滴收起动画前调用，提前淡出原生毛玻璃。
pub fn drawer_prepare_collapse(app: &AppHandle) {
    if is_drawer_dragging() || is_drawer_resizing() {
        return;
    }
    if let Some(window) = app.get_webview_window(QUICK_WINDOW_LABEL) {
        platform::fade_out_quick_vibrancy(&window);
    }
}

/// 将快捷浮窗收起至屏幕安全外边缘（开启边缘吸附）或交由休眠状态机隐藏/销毁（关闭边缘吸附）。
pub fn drawer_collapse(
    app: &AppHandle,
    runtime: &SharedDesktopRuntime,
) -> Result<DrawerStateDto, String> {
    if is_drawer_dragging() || is_drawer_resizing() {
        return Ok(get_drawer_state(runtime));
    }
    DRAWER_PEEKING.store(false, Ordering::SeqCst);
    let prefs = cached_prefs();
    let prev = get_drawer_state(runtime);
    let prev_side = DockSide::parse(&prev.dock_side).unwrap_or(DockSide::Right);

    if !prefs.edge_dock_enabled {
        let snapshot = mutate_drawer_state(runtime, |st| {
            st.collapsed = true;
            st.docked = false;
            st.sleeping = true;
            st.edge_dock_enabled = false;
        });
        hide_quick_window(app, runtime, QuickHideReason::ExplicitClose);
        let _ = app.emit_to(QUICK_WINDOW_LABEL, EVENT_DRAWER_STATE, &snapshot);
        return Ok(snapshot);
    }

    let mut resolved_side = prev_side;
    let mut resolved_placement: Option<ResolvedDrawerPlacement> = None;

    if let Some(window) = app.get_webview_window(QUICK_WINDOW_LABEL) {
        let monitors = collect_monitors(&window);
        if let Some(current_rect) = read_current_window_rect(&window) {
            if let Some((target_idx, side)) =
                resolve_drag_drop_dock(&monitors, current_rect, prev_side)
            {
                resolved_side = side;
                resolved_placement = compute_drawer_rect_on_monitor_with_dims(
                    &monitors,
                    target_idx,
                    side,
                    DrawerSizeMode::Collapsed,
                    Some(current_rect),
                    prefs.dims,
                );
            }
        }
        platform::set_window_vibrancy(&window, WindowVibrancyKind::Quick, false);
        if let Some(placement) = resolved_placement {
            let _ = apply_drawer_placement(&window, placement, None);
        } else {
            let _ = snap_drawer_window_mode(&window, resolved_side, DrawerSizeMode::Collapsed);
        }
        if window.is_minimized().unwrap_or(false) {
            let _ = window.unminimize();
        }
        platform::sync_quick_taskbar_style(&window, false);
        platform::show_tool_window_no_activate(&window);
        platform::set_window_always_on_top_no_activate(&window, true);
    }

    let snapshot = mutate_drawer_state(runtime, |st| {
        st.collapsed = true;
        st.docked = true;
        st.dock_side = resolved_side.as_str().to_string();
        st.sleeping = true;
        st.edge_dock_enabled = true;
    });

    if let Some(window) = app.get_webview_window(QUICK_WINDOW_LABEL) {
        sync_hover_tracking(&window, &snapshot);
    }

    if resolved_side != prev_side {
        let _ = runtime.update_settings(UpdateSettingsRequest {
            dock_side: Some(resolved_side.as_str().to_string()),
            ..Default::default()
        });
    }

    let _ = app.emit_to(QUICK_WINDOW_LABEL, EVENT_DRAWER_STATE, &snapshot);
    emit_state_changed(app, runtime);
    Ok(snapshot)
}

/// 在 6/10×136 收起细条与 36×180 透明水滴预览热区之间切换。
pub fn drawer_set_peek(
    app: &AppHandle,
    runtime: &SharedDesktopRuntime,
    peeking: bool,
) -> Result<(), String> {
    let snapshot = get_drawer_state(runtime);
    if !snapshot.collapsed || !snapshot.docked || !snapshot.edge_dock_enabled {
        DRAWER_PEEKING.store(false, Ordering::SeqCst);
        return Ok(());
    }

    let prev = DRAWER_PEEKING.swap(peeking, Ordering::SeqCst);
    if prev == peeking {
        return Ok(());
    }

    let side = DockSide::parse(&snapshot.dock_side).unwrap_or(DockSide::Right);
    let mode = if peeking {
        DrawerSizeMode::Peek
    } else {
        DrawerSizeMode::Collapsed
    };

    if let Some(window) = app.get_webview_window(QUICK_WINDOW_LABEL) {
        platform::set_window_vibrancy(&window, WindowVibrancyKind::Quick, false);
        let _ = snap_drawer_window_mode(&window, side, mode);
        sync_hover_tracking(&window, &snapshot);
    }
    Ok(())
}

/// 切换快捷浮窗展开/收起（供全局快捷键、主顶栏与托盘统一调用）。
pub fn toggle_drawer(
    app: &AppHandle,
    runtime: &SharedDesktopRuntime,
) -> Result<DrawerStateDto, String> {
    let current = get_drawer_state(runtime);
    if current.collapsed || app.get_webview_window(QUICK_WINDOW_LABEL).is_none() {
        drawer_expand_at_cursor(app, runtime)
    } else {
        drawer_collapse(app, runtime)
    }
}

/// 切换快捷浮窗固定图钉状态并持久化。
pub fn drawer_set_pinned(
    app: &AppHandle,
    runtime: &SharedDesktopRuntime,
    pinned: bool,
) -> Result<DrawerStateDto, String> {
    let _ = runtime
        .set_quick_pinned(pinned)
        .map_err(|e| e.to_string())?;
    let snapshot = mutate_drawer_state(runtime, |st| {
        st.pinned = pinned;
    });
    let _ = app.emit_to(QUICK_WINDOW_LABEL, EVENT_DRAWER_STATE, &snapshot);
    emit_state_changed(app, runtime);
    Ok(snapshot)
}

/// 切换停靠边（左侧或右侧）并立即贴边同步。
pub fn drawer_set_dock_side(
    app: &AppHandle,
    runtime: &SharedDesktopRuntime,
    side_str: &str,
) -> Result<DrawerStateDto, String> {
    let side = DockSide::parse(side_str)?;
    let prefs = cached_prefs();
    if !prefs.edge_dock_enabled {
        return Err("已关闭桌面边缘磁吸，请先在设置中开启".to_string());
    }
    let _ = runtime
        .update_settings(UpdateSettingsRequest {
            dock_side: Some(side.as_str().to_string()),
            ..Default::default()
        })
        .map_err(|e| e.to_string())?;

    DRAWER_PEEKING.store(false, Ordering::SeqCst);
    let snapshot = mutate_drawer_state(runtime, |st| {
        st.docked = true;
        st.dock_side = side.as_str().to_string();
    });

    if let Some(window) = app.get_webview_window(QUICK_WINDOW_LABEL) {
        let mode = if snapshot.collapsed {
            DrawerSizeMode::Collapsed
        } else {
            DrawerSizeMode::Expanded
        };
        let _ = snap_drawer_window_mode(&window, side, mode);
        sync_hover_tracking(&window, &snapshot);
    }

    let _ = app.emit_to(QUICK_WINDOW_LABEL, EVENT_DRAWER_STATE, &snapshot);
    emit_state_changed(app, runtime);
    Ok(snapshot)
}

/// 开始指针捕获式跨屏拖动。
pub fn drawer_drag_start(
    app: &AppHandle,
    anchor_x: Option<f64>,
    anchor_y: Option<f64>,
) -> Result<(), String> {
    DRAWER_DRAGGING.store(true, Ordering::SeqCst);
    LAST_HAPTIC_ACTIVE.store(false, Ordering::SeqCst);
    if let Ok(mut guard) = LAST_PROXIMITY_STATE.lock() {
        *guard = None;
    }

    let dims = cached_prefs().dims;
    let resolved_anchor = match (anchor_x, anchor_y) {
        (Some(ax), Some(ay)) if ax.is_finite() && ay.is_finite() => (
            ax.clamp(0.0, dims.expanded_width),
            ay.clamp(0.0, dims.expanded_height),
        ),
        _ => (dims.expanded_width * 0.5, 22.0),
    };
    if let Ok(mut guard) = DRAG_ANCHOR.lock() {
        *guard = resolved_anchor;
    }

    if let Some(window) = app.get_webview_window(QUICK_WINDOW_LABEL) {
        platform::on_quick_drag_start(&window);
    }
    Ok(())
}

/// 按全局 OS 光标位置 1:1 跨屏拖动快捷浮窗并实时推送边缘磁吸接近度。
pub fn drawer_drag_move(app: &AppHandle) -> Result<(), String> {
    if !DRAWER_DRAGGING.load(Ordering::Relaxed) {
        return Ok(());
    }
    let Some((cursor_x, cursor_y)) = platform::get_cursor_desktop_position() else {
        return Ok(());
    };
    let Some(window) = app.get_webview_window(QUICK_WINDOW_LABEL) else {
        return Ok(());
    };

    let prefs = cached_prefs();
    let dims = prefs.dims;
    let (anchor_x, anchor_y) = DRAG_ANCHOR
        .lock()
        .map(|g| *g)
        .unwrap_or((dims.expanded_width * 0.5, 22.0));
    let monitors = collect_monitors(&window);

    #[cfg(target_os = "macos")]
    let rect = {
        let (eff_w, eff_h) = monitors
            .iter()
            .find(|m| m.contains_point(cursor_x, cursor_y))
            .map(|m| {
                let max_w = (m.work_width - DRAWER_WORK_AREA_MARGIN).max(1.0);
                let max_h = (m.work_height - DRAWER_WORK_AREA_MARGIN).max(1.0);
                (
                    dims.expanded_width.min(max_w),
                    dims.expanded_height.min(max_h),
                )
            })
            .unwrap_or((dims.expanded_width, dims.expanded_height));
        let new_x = cursor_x - anchor_x.min(eff_w);
        let new_y = cursor_y - anchor_y.min(eff_h);
        let _ = platform::set_window_frame_desktop(&window, new_x, new_y, eff_w, eff_h, None);
        WindowRect {
            x: new_x,
            y: new_y,
            width: eff_w,
            height: eff_h,
        }
    };

    #[cfg(not(target_os = "macos"))]
    let rect = {
        let hovered_mon = monitors
            .iter()
            .find(|m| m.contains_point(cursor_x, cursor_y));
        let scale = hovered_mon
            .map(|m| m.scale_factor.max(0.5))
            .unwrap_or_else(|| window.scale_factor().unwrap_or(1.0).max(0.5));
        let (eff_w, eff_h) = hovered_mon
            .map(|m| {
                let max_w = ((m.work_width / scale) - DRAWER_WORK_AREA_MARGIN).max(1.0);
                let max_h = ((m.work_height / scale) - DRAWER_WORK_AREA_MARGIN).max(1.0);
                (
                    dims.expanded_width.min(max_w),
                    dims.expanded_height.min(max_h),
                )
            })
            .unwrap_or((dims.expanded_width, dims.expanded_height));
        let phys_w = eff_w * scale;
        let phys_h = eff_h * scale;
        let new_x = cursor_x - anchor_x.min(eff_w) * scale;
        let new_y = cursor_y - anchor_y.min(eff_h) * scale;
        let _ = platform::set_window_frame_desktop(&window, new_x, new_y, phys_w, phys_h, None);
        WindowRect {
            x: new_x,
            y: new_y,
            width: phys_w,
            height: phys_h,
        }
    };

    if prefs.edge_dock_enabled {
        emit_dock_proximity(app, &monitors, rect, prefs.docking_haptics);
    }
    Ok(())
}

/// 计算并节流发射磁吸边缘接近度事件，进入 28px 范围时触发一次 macOS 对齐触感。
fn emit_dock_proximity(
    app: &AppHandle,
    monitors: &[MonitorRect],
    rect: WindowRect,
    haptics_enabled: bool,
) {
    let Some(prox) = compute_dock_proximity(monitors, rect, DOCK_PROXIMITY_THRESHOLD) else {
        return;
    };

    if haptics_enabled {
        if prox.distance <= HAPTIC_ENTER_DISTANCE {
            if !LAST_HAPTIC_ACTIVE.swap(true, Ordering::SeqCst) {
                platform::trigger_alignment_haptic();
            }
        } else if prox.distance > HAPTIC_EXIT_DISTANCE {
            LAST_HAPTIC_ACTIVE.store(false, Ordering::SeqCst);
        }
    }

    let quantized = (prox.strength * 50.0).round() as i32;
    let now = Instant::now();
    let should_emit = match LAST_PROXIMITY_STATE.lock() {
        Ok(mut guard) => {
            let emit = match *guard {
                None => true,
                Some((prev_side, prev_q, prev_t)) => {
                    if prev_side != prox.side || (prev_q == 0) != (quantized == 0) {
                        true
                    } else {
                        prev_q != quantized && now.duration_since(prev_t) >= PROXIMITY_EMIT_INTERVAL
                    }
                }
            };
            if emit {
                *guard = Some((prox.side, quantized, now));
            }
            emit
        }
        Err(_) => true,
    };

    if should_emit {
        let _ = app.emit_to(
            QUICK_WINDOW_LABEL,
            EVENT_DOCK_PROXIMITY,
            DockProximityPayload {
                side: prox.side.as_str().to_string(),
                strength: prox.strength,
                snapped: false,
            },
        );
    }
}

/// 结束拖动：靠近安全外边缘 56px 内缓动贴齐并进入吸附态；否则留在原地自由悬浮。
pub fn drawer_drag_end(
    app: &AppHandle,
    runtime: &SharedDesktopRuntime,
) -> Result<DrawerStateDto, String> {
    if !DRAWER_DRAGGING.swap(false, Ordering::SeqCst) {
        return Ok(get_drawer_state(runtime));
    }
    LAST_HAPTIC_ACTIVE.store(false, Ordering::SeqCst);
    if let Ok(mut guard) = LAST_PROXIMITY_STATE.lock() {
        *guard = None;
    }

    let prefs = cached_prefs();
    let prev = get_drawer_state(runtime);
    let previous_side = DockSide::parse(&prev.dock_side).unwrap_or(DockSide::Right);

    let mut snapped = false;
    let mut resolved_side = previous_side;
    let mut proximity_side = previous_side;

    if let Some(window) = app.get_webview_window(QUICK_WINDOW_LABEL) {
        platform::on_quick_drag_end(&window, prefs.should_enable_quick_vibrancy());
        let monitors = collect_monitors(&window);
        if let Some(current_rect) = read_current_window_rect(&window) {
            if !prefs.edge_dock_enabled {
                let (x, y) = clamp_floating_drawer_to_monitor(&monitors, current_rect);
                if (x - current_rect.x).abs() > 0.5 || (y - current_rect.y).abs() > 0.5 {
                    let _ = platform::set_window_frame_desktop(
                        &window,
                        x,
                        y,
                        current_rect.width,
                        current_rect.height,
                        Some(DRAG_SNAP_ANIMATION_SECS),
                    );
                }
            } else {
                match resolve_edge_only_drag_drop(
                    &monitors,
                    current_rect,
                    previous_side,
                    DOCK_PROXIMITY_THRESHOLD,
                ) {
                    DragDropResolution::Docked {
                        monitor_index,
                        side,
                    } => {
                        snapped = true;
                        resolved_side = side;
                        proximity_side = side;
                        if let Some(placement) = compute_drawer_rect_on_monitor_with_dims(
                            &monitors,
                            monitor_index,
                            side,
                            DrawerSizeMode::Expanded,
                            Some(current_rect),
                            prefs.dims,
                        ) {
                            let _ = apply_drawer_placement(
                                &window,
                                placement,
                                Some(DRAG_SNAP_ANIMATION_SECS),
                            );
                        }
                    }
                    DragDropResolution::Floating { x, y, nearest_side } => {
                        snapped = false;
                        proximity_side = nearest_side;
                        if (x - current_rect.x).abs() > 0.5 || (y - current_rect.y).abs() > 0.5 {
                            let _ = platform::set_window_frame_desktop(
                                &window,
                                x,
                                y,
                                current_rect.width,
                                current_rect.height,
                                Some(DRAG_SNAP_ANIMATION_SECS),
                            );
                        }
                    }
                }
            }
        }
    }

    let snapshot = mutate_drawer_state(runtime, |st| {
        st.docked = snapped;
        if snapped {
            st.dock_side = resolved_side.as_str().to_string();
        }
    });

    if snapped {
        let _ = runtime.update_settings(UpdateSettingsRequest {
            dock_side: Some(resolved_side.as_str().to_string()),
            ..Default::default()
        });
        let _ = app.emit_to(
            QUICK_WINDOW_LABEL,
            EVENT_DOCK_PROXIMITY,
            DockProximityPayload {
                side: resolved_side.as_str().to_string(),
                strength: 1.0,
                snapped: true,
            },
        );
    } else {
        let _ = app.emit_to(
            QUICK_WINDOW_LABEL,
            EVENT_DOCK_PROXIMITY,
            DockProximityPayload {
                side: proximity_side.as_str().to_string(),
                strength: 0.0,
                snapped: false,
            },
        );
    }

    if let Some(window) = app.get_webview_window(QUICK_WINDOW_LABEL) {
        sync_hover_tracking(&window, &snapshot);
    }
    let _ = app.emit_to(QUICK_WINDOW_LABEL, EVENT_DRAWER_STATE, &snapshot);
    emit_state_changed(app, runtime);
    Ok(snapshot)
}

/// 开始快捷浮窗四边/四角缩放。
pub fn drawer_resize_start(
    app: &AppHandle,
    runtime: &SharedDesktopRuntime,
    edge: &str,
) -> Result<(), String> {
    let edge_norm = edge.trim().to_ascii_lowercase();
    if !is_valid_resize_edge(&edge_norm) {
        return Err(format!("不支持的缩放方向: {edge}"));
    }
    let st = get_drawer_state(runtime);
    if st.collapsed {
        return Err("收起态不可缩放".to_string());
    }

    let window = app
        .get_webview_window(QUICK_WINDOW_LABEL)
        .ok_or_else(|| "快捷浮窗未打开".to_string())?;
    let start_cursor = platform::get_cursor_desktop_position()
        .ok_or_else(|| "无法读取系统光标位置".to_string())?;
    let initial_rect =
        read_current_window_rect(&window).ok_or_else(|| "无法读取浮窗几何坐标".to_string())?;
    let monitors = collect_monitors(&window);
    let monitor = find_preferred_monitor(&monitors, Some(initial_rect.center()))
        .and_then(|idx| monitors.get(idx).copied())
        .ok_or_else(|| "未检测到可用显示器".to_string())?;

    let scale = if monitor.scale_factor > 0.0 {
        monitor.scale_factor
    } else {
        1.0
    };
    let dock_side = DockSide::parse(&st.dock_side).unwrap_or(DockSide::Right);
    let init_w = (initial_rect.width / scale)
        .round()
        .clamp(DRAWER_MIN_WIDTH, DRAWER_MAX_WIDTH);
    let init_h = (initial_rect.height / scale)
        .round()
        .clamp(DRAWER_MIN_HEIGHT, DRAWER_MAX_HEIGHT);

    if let Ok(mut guard) = RESIZE_STATE.lock() {
        *guard = Some(ActiveDrawerResize {
            edge: edge_norm,
            start_cursor,
            initial_rect,
            monitor,
            docked: st.docked,
            dock_side,
            current_logical_size: (init_w, init_h),
        });
    }
    DRAWER_RESIZING.store(true, Ordering::SeqCst);
    platform::on_quick_drag_start(&window);
    Ok(())
}

/// 纯内存 60fps 逐帧更新快捷浮窗缩放尺寸（零磁盘写入）。
pub fn drawer_resize_move(app: &AppHandle) -> Result<DrawerSizeDto, String> {
    if !DRAWER_RESIZING.load(Ordering::Relaxed) {
        let dims = cached_prefs().dims;
        return Ok(DrawerSizeDto {
            width: dims.expanded_width,
            height: dims.expanded_height,
        });
    }
    let Some(active) = RESIZE_STATE.lock().ok().and_then(|g| g.clone()) else {
        let dims = cached_prefs().dims;
        return Ok(DrawerSizeDto {
            width: dims.expanded_width,
            height: dims.expanded_height,
        });
    };
    let Some((cx, cy)) = platform::get_cursor_desktop_position() else {
        return Ok(DrawerSizeDto {
            width: active.current_logical_size.0,
            height: active.current_logical_size.1,
        });
    };

    let dx = cx - active.start_cursor.0;
    let dy = cy - active.start_cursor.1;
    let next_rect = compute_resized_drawer_rect(
        active.initial_rect,
        &active.monitor,
        &active.edge,
        dx,
        dy,
        active.docked,
        active.dock_side,
    );

    if let Some(window) = app.get_webview_window(QUICK_WINDOW_LABEL) {
        let _ = platform::set_window_frame_desktop(
            &window,
            next_rect.x,
            next_rect.y,
            next_rect.width,
            next_rect.height,
            None,
        );
    }

    let scale = if active.monitor.scale_factor > 0.0 {
        active.monitor.scale_factor
    } else {
        1.0
    };
    let logical_w = (next_rect.width / scale)
        .round()
        .clamp(DRAWER_MIN_WIDTH, DRAWER_MAX_WIDTH);
    let logical_h = (next_rect.height / scale)
        .round()
        .clamp(DRAWER_MIN_HEIGHT, DRAWER_MAX_HEIGHT);

    if let Ok(mut guard) = RESIZE_STATE.lock() {
        if let Some(st) = guard.as_mut() {
            st.current_logical_size = (logical_w, logical_h);
        }
    }

    Ok(DrawerSizeDto {
        width: logical_w,
        height: logical_h,
    })
}

/// 结束缩放并一次性将最终宽高持久化到加密设置。
pub fn drawer_resize_end(
    app: &AppHandle,
    runtime: &SharedDesktopRuntime,
) -> Result<DesktopSettingsView, String> {
    let active_snapshot = RESIZE_STATE.lock().ok().and_then(|g| g.clone());
    let final_size = if let Some(ref active) = active_snapshot {
        if let Some((cx, cy)) = platform::get_cursor_desktop_position() {
            let next_rect = compute_resized_drawer_rect(
                active.initial_rect,
                &active.monitor,
                &active.edge,
                cx - active.start_cursor.0,
                cy - active.start_cursor.1,
                active.docked,
                active.dock_side,
            );
            if let Some(window) = app.get_webview_window(QUICK_WINDOW_LABEL) {
                let _ = platform::set_window_frame_desktop(
                    &window,
                    next_rect.x,
                    next_rect.y,
                    next_rect.width,
                    next_rect.height,
                    None,
                );
            }
            let scale = if active.monitor.scale_factor > 0.0 {
                active.monitor.scale_factor
            } else {
                1.0
            };
            (
                (next_rect.width / scale)
                    .round()
                    .clamp(DRAWER_MIN_WIDTH, DRAWER_MAX_WIDTH),
                (next_rect.height / scale)
                    .round()
                    .clamp(DRAWER_MIN_HEIGHT, DRAWER_MAX_HEIGHT),
            )
        } else {
            active.current_logical_size
        }
    } else {
        (DRAWER_EXPANDED_WIDTH, DRAWER_EXPANDED_HEIGHT)
    };

    let was_resizing = DRAWER_RESIZING.swap(false, Ordering::SeqCst);
    let active = RESIZE_STATE.lock().ok().and_then(|mut g| g.take());

    if was_resizing {
        if let Some(window) = app.get_webview_window(QUICK_WINDOW_LABEL) {
            platform::on_quick_drag_end(&window, cached_prefs().should_enable_quick_vibrancy());
        }
    }

    let Some(active) = active else {
        return runtime.get_settings_view().map_err(|e| e.to_string());
    };

    let (persist_w, persist_h) = resize_edge_axes(&active.edge);
    if let Ok(mut guard) = DRAWER_PREFS.lock() {
        if persist_w {
            guard.dims.expanded_width = final_size.0;
        }
        if persist_h {
            guard.dims.expanded_height = final_size.1;
        }
    }

    let (view, _) = runtime
        .update_settings(UpdateSettingsRequest {
            quick_width: persist_w.then_some(final_size.0.round() as u16),
            quick_height: persist_h.then_some(final_size.1.round() as u16),
            ..Default::default()
        })
        .map_err(|e| e.to_string())?;
    emit_state_changed(app, runtime);
    Ok(view)
}

/// 实时预览主窗口或快捷浮窗毛玻璃材质与背景通透度（滑杆拖动期间零落盘）。
pub fn preview_window_appearance(
    app: &AppHandle,
    target: &str,
    glass_enabled: bool,
    translucency: u8,
) {
    let clamped = translucency.min(100);
    let want_vibrancy = glass_enabled && clamped > 0;
    match target {
        "main" => {
            if let Some(win) = app.get_webview_window(MAIN_WINDOW_LABEL) {
                platform::set_window_vibrancy(&win, WindowVibrancyKind::Main, want_vibrancy);
            }
        }
        "quick" => {
            let collapsed = DRAWER_STATE
                .lock()
                .ok()
                .and_then(|g| g.as_ref().map(|s| s.collapsed))
                .unwrap_or(false);
            if !collapsed {
                if let Some(win) = app.get_webview_window(QUICK_WINDOW_LABEL) {
                    platform::set_window_vibrancy(&win, WindowVibrancyKind::Quick, want_vibrancy);
                }
            }
            let _ = app.emit_to(
                QUICK_WINDOW_LABEL,
                EVENT_APPEARANCE_SYNC,
                AppearanceSyncPayload {
                    theme: None,
                    glass_enabled,
                    quick_window_translucency: clamped,
                    collapsed_strip_width: None,
                    hover_expand_delay_ms: None,
                    leave_collapse_delay_ms: None,
                    quick_width: None,
                    quick_height: None,
                },
            );
        }
        _ => {}
    }
}

/// 当持久化设置变更时实时同步双窗口毛玻璃材质、边缘吸附开关、停靠边、收起条宽度与尺寸。
pub fn sync_windows_from_settings(
    app: &AppHandle,
    runtime: &SharedDesktopRuntime,
    settings: &DesktopSettings,
) {
    let prev_prefs = cached_prefs();
    let next_prefs = DrawerRuntimePrefs::from_settings(settings);
    if let Ok(mut guard) = DRAWER_PREFS.lock() {
        *guard = next_prefs;
    }

    // 1. 同步主窗口原生毛玻璃。
    if let Some(main_win) = app.get_webview_window(MAIN_WINDOW_LABEL) {
        let main_frosted = settings.glass_enabled && settings.main_window_translucency > 0;
        platform::set_window_vibrancy(&main_win, WindowVibrancyKind::Main, main_frosted);
    }

    // 2. 同步快捷浮窗边缘吸附开关与几何状态。
    let saved_side = DockSide::parse(&settings.dock_side).unwrap_or(DockSide::Right);
    let edge_re_enabled = !prev_prefs.edge_dock_enabled && settings.edge_dock_enabled;
    let edge_disabled = prev_prefs.edge_dock_enabled && !settings.edge_dock_enabled;
    let strip_width_changed =
        (prev_prefs.dims.collapsed_width - next_prefs.dims.collapsed_width).abs() > 0.1;
    let expanded_dims_changed =
        (prev_prefs.dims.expanded_width - next_prefs.dims.expanded_width).abs() > 0.5
            || (prev_prefs.dims.expanded_height - next_prefs.dims.expanded_height).abs() > 0.5;

    let snapshot = mutate_drawer_state(runtime, |st| {
        st.edge_dock_enabled = settings.edge_dock_enabled;
        st.pinned = settings.quick_pinned;
        if edge_disabled {
            st.docked = false;
            st.collapsed = false;
            st.sleeping = false;
        } else if edge_re_enabled {
            st.docked = true;
            st.dock_side = saved_side.as_str().to_string();
        } else if st.docked && st.dock_side != saved_side.as_str() {
            st.dock_side = saved_side.as_str().to_string();
        }
    });

    if settings.edge_dock_enabled && app.get_webview_window(QUICK_WINDOW_LABEL).is_none() {
        let _ = ensure_quick_window(app, runtime, true);
        return;
    }

    if let Some(quick_win) = app.get_webview_window(QUICK_WINDOW_LABEL) {
        if edge_disabled {
            // 关闭边缘磁吸：若原为收起细条，则温和隐藏避免残留在桌面边缘。
            platform::sync_quick_hover_tracking_active(&quick_win, false);
            let _ = quick_win.hide();
        } else if edge_re_enabled {
            DRAWER_PEEKING.store(false, Ordering::SeqCst);
            let mode = if snapshot.collapsed {
                DrawerSizeMode::Collapsed
            } else {
                DrawerSizeMode::Expanded
            };
            let _ = snap_drawer_window_mode(&quick_win, saved_side, mode);
            if snapshot.collapsed {
                platform::set_window_vibrancy(&quick_win, WindowVibrancyKind::Quick, false);
                platform::show_tool_window_no_activate(&quick_win);
            } else {
                platform::set_window_vibrancy(
                    &quick_win,
                    WindowVibrancyKind::Quick,
                    next_prefs.should_enable_quick_vibrancy(),
                );
            }
            sync_hover_tracking(&quick_win, &snapshot);
        } else if snapshot.collapsed {
            if strip_width_changed && !DRAWER_PEEKING.load(Ordering::Relaxed) {
                let _ = snap_drawer_window_mode(&quick_win, saved_side, DrawerSizeMode::Collapsed);
            }
        } else {
            if expanded_dims_changed {
                let monitors = collect_monitors(&quick_win);
                if snapshot.docked {
                    let _ =
                        snap_drawer_window_mode(&quick_win, saved_side, DrawerSizeMode::Expanded);
                } else if let Some(cur) = read_current_window_rect(&quick_win) {
                    let target = compute_floating_drawer_resize_on_current_monitor(
                        &monitors,
                        cur,
                        next_prefs.dims,
                    );
                    let _ = platform::set_window_frame_desktop(
                        &quick_win,
                        target.x,
                        target.y,
                        target.width,
                        target.height,
                        Some(DRAG_SNAP_ANIMATION_SECS),
                    );
                }
            } else if snapshot.docked {
                let _ = snap_drawer_window_mode(&quick_win, saved_side, DrawerSizeMode::Expanded);
            }
            platform::set_window_vibrancy(
                &quick_win,
                WindowVibrancyKind::Quick,
                next_prefs.should_enable_quick_vibrancy(),
            );
            sync_hover_tracking(&quick_win, &snapshot);
        }
    }

    let _ = app.emit_to(QUICK_WINDOW_LABEL, EVENT_DRAWER_STATE, &snapshot);
    let _ = app.emit_to(
        QUICK_WINDOW_LABEL,
        EVENT_APPEARANCE_SYNC,
        AppearanceSyncPayload {
            theme: Some(settings.theme),
            glass_enabled: settings.glass_enabled,
            quick_window_translucency: settings.quick_window_translucency,
            collapsed_strip_width: Some(settings.collapsed_strip_width),
            hover_expand_delay_ms: Some(settings.hover_expand_delay_ms),
            leave_collapse_delay_ms: Some(settings.leave_collapse_delay_ms),
            quick_width: Some(settings.quick_width),
            quick_height: Some(settings.quick_height),
        },
    );
}

/// 当系统显示器插拔或分辨率变化时，自动将快捷浮窗安全回收到当前有效显示器边界内。
pub fn recover_drawer_on_display_change(app: &AppHandle) {
    if is_drawer_dragging() || is_drawer_resizing() {
        return;
    }
    let Some(window) = app.get_webview_window(QUICK_WINDOW_LABEL) else {
        return;
    };
    let Some(snapshot) = DRAWER_STATE.lock().ok().and_then(|g| g.clone()) else {
        return;
    };
    if !snapshot.edge_dock_enabled && snapshot.collapsed {
        return;
    }

    let side = DockSide::parse(&snapshot.dock_side).unwrap_or(DockSide::Right);
    if snapshot.docked {
        let mode = if snapshot.collapsed {
            if DRAWER_PEEKING.load(Ordering::Relaxed) {
                DrawerSizeMode::Peek
            } else {
                DrawerSizeMode::Collapsed
            }
        } else {
            DrawerSizeMode::Expanded
        };
        let _ = snap_drawer_window_mode(&window, side, mode);
    } else if let Some(rect) = read_current_window_rect(&window) {
        let monitors = collect_monitors(&window);
        let (x, y) = clamp_floating_drawer_to_monitor(&monitors, rect);
        let _ = platform::set_window_frame_desktop(&window, x, y, rect.width, rect.height, None);
    }
}
