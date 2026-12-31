//! ZClip v2 Tauri 2 轻量化跨平台桌面端外壳库入口。
//!
//! 核心内存优化机制：
//! - 默认以极简系统托盘纯 Rust 后台态运行，零常驻闲置 WebView；
//! - 主窗口关闭时直接销毁释放 WebView 内存，仅保留 Rust 后台核心；
//! - 快捷浮窗由 [`sleep::WindowLifecycleState`] 驱动可取消休眠倒计时，
//!   闲置超时后彻底 `destroy()` 释放 WebView，回归纯 Rust 后台态。

pub mod autostart;
pub mod bridge;
pub mod commands;
pub mod drawer;
pub mod geometry;
pub mod notify;
pub mod platform;
pub mod qrcode;
pub mod runtime;
pub mod settings;
pub mod sleep;
pub mod updater;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::TrayIconBuilder;
#[cfg(not(target_os = "macos"))]
use tauri::tray::{MouseButton, MouseButtonState, TrayIconEvent};
use tauri::{
    AppHandle, DragDropEvent, Emitter, Manager, RunEvent, WebviewUrl, WebviewWindowBuilder,
    WindowEvent, Wry,
};
use tauri_plugin_global_shortcut::{GlobalShortcutExt, ShortcutState};
use tracing::{error, info, warn};

use crate::bridge::DesktopBridge;
use crate::commands::SharedDesktopRuntime;
use crate::runtime::{DesktopRuntime, ExternalHooks};
use crate::settings::{DesktopSettingsView, UpdateSettingsRequest};
use crate::sleep::{QuickHideAction, QuickHideReason};

/// 主窗口唯一标签。
pub const MAIN_WINDOW_LABEL: &str = "main";

/// 快捷浮窗唯一标签。
pub const QUICK_WINDOW_LABEL: &str = "quick";

/// 托盘菜单项标识：显示主窗口。
const TRAY_MENU_SHOW_MAIN: &str = "show_main";
/// 托盘菜单项标识：呼出快捷浮窗。
const TRAY_MENU_TOGGLE_QUICK: &str = "toggle_quick";
/// 托盘菜单项标识：暂停或恢复同步。
const TRAY_MENU_TOGGLE_PAUSE: &str = "toggle_pause";
/// 托盘菜单项标识：临时隐身 15 分钟。
const TRAY_MENU_PAUSE_15M: &str = "pause_15m";
/// 托盘菜单项标识：检查软件更新。
const TRAY_MENU_CHECK_UPDATE: &str = "check_update";
/// 托盘菜单项标识：退出应用。
const TRAY_MENU_QUIT: &str = "quit";

/// 向前端发送状态变更通知的事件名（仅投递给当前可见窗口）。
const EVENT_STATE_CHANGED: &str = "zclip://state-changed";

/// 向主窗口发送系统原生文件拖拽落点路径的事件名。
const EVENT_FILES_DROPPED: &str = "zclip://files-dropped";

/// 向主窗口发送文件拖拽悬停态变更的事件名。
const EVENT_FILES_DRAG_HOVER: &str = "zclip://files-drag-hover";

/// 向主窗口通知拖拽中过滤了不支持的文件夹/非普通文件条目数量。
const EVENT_FILES_DRAG_IGNORED: &str = "zclip://files-drag-ignored";

/// 向主窗口通知切换指定功能标签页（如由快捷浮窗设置图标直接打开设置页）。
const EVENT_NAVIGATE_TAB: &str = "zclip://navigate-tab";

/// 向主窗口通知立即执行一次可见的手动检查更新（如点击系统托盘“检查更新”）。
const EVENT_TRIGGER_CHECK_UPDATE: &str = "zclip://trigger-check-update";

/// 托盘“暂停/恢复同步”菜单项句柄缓存，便于状态变更时原地更新文案。
#[derive(Default)]
struct TrayMenuHandles {
    pause_item: Mutex<Option<MenuItem<Wry>>>,
}

/// 当前实际向操作系统成功注册的全局快捷键状态（支持启动冲突时用户同值重试注册）。
#[derive(Default)]
struct RegisteredShortcutState {
    current: Mutex<Option<String>>,
}

/// 进程级显式退出标记：用户点击托盘“退出 ZClip”时置 `true`。
static EXPLICIT_EXIT: AtomicBool = AtomicBool::new(false);

/// 进程级幂等清理标记：确保 `ExitRequested` 与 `Exit` 至多触发一次优雅清理。
static SHUTDOWN_DONE: AtomicBool = AtomicBool::new(false);

/// 启动 ZClip v2 Tauri 2 桌面端应用。
pub fn run() {
    init_tracing();

    // 在 Tauri 内置 Tokio 运行时上下文中初始化核心运行时，失败时输出可读错误日志后优雅退出（避免无提示 panic 闪退）。
    let runtime = match tauri::async_runtime::block_on(async {
        DesktopRuntime::open_default(ExternalHooks::default())
    }) {
        Ok(rt) => Arc::new(rt),
        Err(err) => {
            error!(error = %err, "初始化 ZClip 桌面核心运行时失败，应用即将退出");
            eprintln!("初始化 ZClip 桌面核心运行时失败: {err}");
            return;
        }
    };

    let builder = tauri::Builder::default()
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(
            tauri_plugin_global_shortcut::Builder::new()
                .with_handler(|app, _shortcut, event| {
                    if event.state() == ShortcutState::Pressed {
                        if let Some(rt) = app.try_state::<SharedDesktopRuntime>() {
                            if let Err(err) = toggle_quick_window(app, rt.inner()) {
                                warn!(error = %err, "全局快捷键切换快捷浮窗失败");
                            }
                        }
                    }
                })
                .build(),
        )
        .manage(Arc::clone(&runtime))
        .manage(TrayMenuHandles::default())
        .manage(RegisteredShortcutState::default())
        .setup(|app| {
            let app_handle = app.handle();
            let rt = app.state::<SharedDesktopRuntime>();

            setup_tray(app_handle, rt.inner())?;
            register_initial_shortcut(app_handle, rt.inner());

            // 挂载后台原生剪贴板自适应监听器与局域网/远程混合网络传输桥接。
            let bridge = DesktopBridge::start(app_handle.clone(), Arc::clone(rt.inner()));
            app.manage(bridge);

            // 若启用了桌面边缘磁吸模式，启动时无抢焦初始化贴边触发细条（休眠零广播占用）。
            drawer::init_edge_dock_strip_on_startup(app_handle, rt.inner());

            // 默认首次启动打开一次主窗口方便立即可见；若设置了 ZCLIP_START_HIDDEN=1 或命令行携带 --hidden（开机静默自启）则纯后台托盘常驻零 WebView。
            let env_hidden = std::env::var("ZCLIP_START_HIDDEN")
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            let arg_hidden = std::env::args().any(|a| a == "--hidden" || a == "--silent");
            let start_hidden = env_hidden || arg_hidden;
            if !start_hidden {
                if let Err(err) = open_or_focus_main_window(app_handle, rt.inner(), None) {
                    warn!(error = %err, "启动时打开主窗口失败，已降级为后台托盘常驻");
                }
            } else {
                info!("已按静默后台模式启动（纯 Rust 托盘常驻）");
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_platform_info,
            commands::get_runtime_summary,
            commands::query_history,
            commands::get_history_detail,
            commands::copy_history_item,
            commands::copy_and_paste_item,
            commands::set_history_pinned,
            commands::set_history_note,
            commands::recognize_history_image_ocr,
            commands::delete_history_item,
            commands::clear_history,
            commands::prune_history_now,
            commands::get_cache_usage,
            commands::send_files,
            commands::pick_files_and_send,
            commands::download_history_files,
            commands::save_and_reveal_history_files,
            commands::open_link_in_browser,
            commands::set_sync_paused,
            commands::pause_sync_for_minutes,
            commands::get_paste_stack_state,
            commands::set_paste_stack_enabled,
            commands::paste_stack_pop_and_copy,
            commands::paste_stack_clear,
            commands::add_demo_item,
            commands::get_device_group_info,
            commands::approve_quarantined_member,
            commands::remove_group_member,
            commands::exit_device_group,
            commands::get_desktop_settings,
            commands::update_desktop_settings,
            commands::preview_window_appearance,
            commands::open_main_window,
            commands::open_main_window_tab,
            commands::toggle_quick_window,
            commands::set_quick_pinned,
            commands::hide_quick_window_cmd,
            commands::hide_quick_after_copy,
            commands::get_drawer_state,
            commands::drawer_expand,
            commands::drawer_prepare_collapse,
            commands::drawer_collapse,
            commands::drawer_set_peek,
            commands::drawer_set_pinned,
            commands::drawer_set_dock_side,
            commands::drawer_drag_start,
            commands::drawer_drag_move,
            commands::drawer_drag_end,
            commands::drawer_resize_start,
            commands::drawer_resize_move,
            commands::drawer_resize_end,
            commands::list_nearby_devices,
            commands::create_lan_pairing_invite,
            commands::cancel_lan_pairing_invite,
            commands::create_relay_pairing_invite,
            commands::cancel_relay_pairing_invite,
            commands::join_by_pairing_code,
            commands::respond_pairing_confirmation,
            commands::trigger_sync_now,
            commands::test_relay_connection,
            commands::get_network_diagnostics,
            commands::probe_nat_now,
            commands::trigger_p2p_punch_all,
            updater::get_app_version,
            updater::check_for_update,
            updater::install_update,
        ]);

    let app = match builder.build(tauri::generate_context!()) {
        Ok(app) => app,
        Err(err) => {
            error!(error = %err, "构建 Tauri 2 桌面端应用上下文失败，应用即将退出");
            eprintln!("构建 Tauri 2 桌面端应用上下文失败: {err}");
            tauri::async_runtime::block_on(runtime.shutdown());
            return;
        }
    };

    app.run(|app_handle, event| match event {
        RunEvent::ExitRequested { api, code, .. } => {
            // 仅在“全部窗口已关闭引发的自动退出”（code 为 None、非显式退出且无存活窗口）时阻止进程退出以保留纯 Rust 托盘后台态；
            // 允许显式退出码、系统关机/注销及窗口打开时的 Cmd+Q 正常退出。
            if code.is_none()
                && !EXPLICIT_EXIT.load(Ordering::SeqCst)
                && app_handle.webview_windows().is_empty()
            {
                api.prevent_exit();
            } else {
                perform_shutdown_once(app_handle);
            }
        }
        RunEvent::Exit => {
            perform_shutdown_once(app_handle);
        }
        _ => {}
    });
}

/// 幂等执行一次后台桥接与核心运行时优雅关闭（带进程级原子去重，避免重复清理）。
pub(crate) fn perform_shutdown_once(app_handle: &AppHandle) {
    if SHUTDOWN_DONE.swap(true, Ordering::SeqCst) {
        return;
    }
    if let Some(bridge) = app_handle.try_state::<Arc<DesktopBridge>>() {
        tauri::async_runtime::block_on(bridge.inner().shutdown());
    }
    if let Some(rt) = app_handle.try_state::<SharedDesktopRuntime>() {
        tauri::async_runtime::block_on(rt.shutdown());
    }
}

/// 初始化轻量日志订阅器（严禁输出任何剪贴板明文、私钥或中转密码）。
fn init_tracing() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_target(false)
        .try_init();
}

/// 构建并挂载系统托盘图标与菜单（显示主窗口、呼出快捷浮窗、暂停/恢复同步、退出）。
fn setup_tray(app: &AppHandle, runtime: &SharedDesktopRuntime) -> tauri::Result<()> {
    let paused = runtime.is_paused().unwrap_or(false);
    let show_main_item =
        MenuItem::with_id(app, TRAY_MENU_SHOW_MAIN, "显示主窗口", true, None::<&str>)?;
    let toggle_quick_item = MenuItem::with_id(
        app,
        TRAY_MENU_TOGGLE_QUICK,
        "呼出快捷浮窗",
        true,
        None::<&str>,
    )?;
    let toggle_pause_item = MenuItem::with_id(
        app,
        TRAY_MENU_TOGGLE_PAUSE,
        pause_menu_label(paused),
        true,
        None::<&str>,
    )?;
    let pause_15m_item = MenuItem::with_id(
        app,
        TRAY_MENU_PAUSE_15M,
        "临时隐身 15 分钟",
        true,
        None::<&str>,
    )?;
    let check_update_item =
        MenuItem::with_id(app, TRAY_MENU_CHECK_UPDATE, "检查更新", true, None::<&str>)?;
    let separator = PredefinedMenuItem::separator(app)?;
    let quit_item = MenuItem::with_id(app, TRAY_MENU_QUIT, "退出 ZClip", true, None::<&str>)?;

    if let Some(handles) = app.try_state::<TrayMenuHandles>() {
        if let Ok(mut guard) = handles.pause_item.lock() {
            *guard = Some(toggle_pause_item.clone());
        }
    }

    let menu = Menu::with_items(
        app,
        &[
            &show_main_item,
            &toggle_quick_item,
            &toggle_pause_item,
            &pause_15m_item,
            &check_update_item,
            &separator,
            &quit_item,
        ],
    )?;

    let icon = tauri::include_image!("icons/icon.png");

    TrayIconBuilder::with_id("zclip-tray")
        .icon(icon)
        .tooltip("ZClip 端到端加密剪贴板")
        .menu(&menu)
        .show_menu_on_left_click(cfg!(target_os = "macos"))
        .on_menu_event(|app, event| {
            let Some(rt) = app.try_state::<SharedDesktopRuntime>() else {
                return;
            };
            match event.id().as_ref() {
                TRAY_MENU_SHOW_MAIN => {
                    if let Err(err) = open_or_focus_main_window(app, rt.inner(), None) {
                        warn!(error = %err, "托盘打开主窗口失败");
                    }
                }
                TRAY_MENU_TOGGLE_QUICK => {
                    if let Err(err) = toggle_quick_window(app, rt.inner()) {
                        warn!(error = %err, "托盘切换快捷浮窗失败");
                    }
                }
                TRAY_MENU_TOGGLE_PAUSE => {
                    let next_paused = !rt.is_paused().unwrap_or(false);
                    match rt.set_paused(next_paused) {
                        Ok(_) => {
                            refresh_tray_pause_label(app, next_paused);
                            emit_state_changed(app, rt.inner());
                        }
                        Err(err) => warn!(error = %err, "托盘切换暂停态失败"),
                    }
                }
                TRAY_MENU_PAUSE_15M => match rt.pause_sync_for_minutes(15) {
                    Ok(summary) => {
                        refresh_tray_pause_label(app, summary.paused);
                        emit_state_changed(app, rt.inner());
                    }
                    Err(err) => warn!(error = %err, "托盘开启 15 分钟临时隐身失败"),
                },
                TRAY_MENU_CHECK_UPDATE => {
                    if let Err(err) = open_main_window_for_update_check(app, rt.inner()) {
                        warn!(error = %err, "托盘触发检查更新失败");
                    }
                }
                TRAY_MENU_QUIT => {
                    EXPLICIT_EXIT.store(true, Ordering::SeqCst);
                    app.exit(0);
                }
                _ => {}
            }
        })
        .on_tray_icon_event(|tray, event| {
            #[cfg(not(target_os = "macos"))]
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                let app = tray.app_handle();
                if let Some(rt) = app.try_state::<SharedDesktopRuntime>() {
                    let _ = open_or_focus_main_window(app, rt.inner(), None);
                }
            }
            #[cfg(target_os = "macos")]
            let _ = (tray, event);
        })
        .build(app)?;

    Ok(())
}

/// 启动时按持久化设置注册全局快捷键，冲突或无效时仅记录脱敏告警不阻断启动，并记录实际注册态供后续同值重试。
fn register_initial_shortcut(app: &AppHandle, runtime: &SharedDesktopRuntime) {
    let shortcut = match runtime.current_settings() {
        Ok(s) => s.quick_shortcut,
        Err(err) => {
            warn!(error = %err, "读取初始快捷键配置失败");
            return;
        }
    };
    if let Err(err) = app.global_shortcut().register(shortcut.as_str()) {
        warn!(shortcut = %shortcut, error = %err, "注册初始全局快捷键失败，可在设置页重新绑定");
    } else {
        set_registered_shortcut(app, Some(shortcut.clone()));
        info!(shortcut = %shortcut, "已注册快捷浮窗全局快捷键");
    }
}

/// 查询给定快捷键当前是否已成功注册到系统。
pub(crate) fn is_shortcut_registered(app: &AppHandle, shortcut: &str) -> bool {
    app.try_state::<RegisteredShortcutState>()
        .and_then(|s| {
            s.current
                .lock()
                .ok()
                .map(|g| g.as_deref() == Some(shortcut))
        })
        .unwrap_or(false)
}

/// 记录当前系统实际生效的全局快捷键。
fn set_registered_shortcut(app: &AppHandle, shortcut: Option<String>) {
    if let Some(state) = app.try_state::<RegisteredShortcutState>() {
        if let Ok(mut guard) = state.current.lock() {
            *guard = shortcut;
        }
    }
}

/// 读取当前系统实际生效的全局快捷键。
fn get_registered_shortcut(app: &AppHandle) -> Option<String> {
    app.try_state::<RegisteredShortcutState>()
        .and_then(|s| s.current.lock().ok().and_then(|g| g.clone()))
}

/// 按“注册新快捷键 -> 修改开机自启 -> 持久化加密配置 -> 注销旧快捷键”顺序原子提交设置，任一步失败自动回滚前置副作用。
pub(crate) fn update_settings_with_rollback(
    app: &AppHandle,
    runtime: &SharedDesktopRuntime,
    old_shortcut: &str,
    new_shortcut: Option<&str>,
    autostart_change: Option<(bool, bool)>,
    patch: UpdateSettingsRequest,
) -> Result<(DesktopSettingsView, QuickHideAction), String> {
    let manager = app.global_shortcut();
    let prev_registered = get_registered_shortcut(app);

    // 阶段 1（Prepare Shortcut）：先尝试注册新快捷键，失败不触碰自启与配置文件。
    if let Some(new_sc) = new_shortcut {
        manager.register(new_sc).map_err(|e| {
            format!("无法注册快捷键「{new_sc}」（可能已被系统或其他应用占用）: {e}")
        })?;
    }

    // 阶段 2（Prepare AutoStart）：配置与快捷键通过后再应用开机自启；失败则回滚新注册快捷键。
    if let Some((_, desired_autostart)) = autostart_change {
        if let Err(err) = autostart::set_auto_start_enabled(desired_autostart) {
            if let Some(new_sc) = new_shortcut {
                let _ = manager.unregister(new_sc);
            }
            return Err(err);
        }
    }

    // 阶段 3（Commit）：持久化更新后的加密配置；失败则同时回滚快捷键与系统开机自启。
    let updated = match runtime.update_settings(patch) {
        Ok(res) => res,
        Err(err) => {
            if let Some((prev_autostart, _)) = autostart_change {
                let _ = autostart::set_auto_start_enabled(prev_autostart);
            }
            if let Some(new_sc) = new_shortcut {
                let _ = manager.unregister(new_sc);
            }
            return Err(format!("保存设置失败，已自动回滚原状态: {err}"));
        }
    };

    // 阶段 4（Cleanup）：配置落盘后再移除旧快捷键绑定并更新内存注册态。
    if let Some(new_sc) = new_shortcut {
        if let Some(prev_sc) = prev_registered.as_deref() {
            if prev_sc != new_sc {
                let _ = manager.unregister(prev_sc);
            }
        } else if old_shortcut != new_sc {
            let _ = manager.unregister(old_shortcut);
        }
        set_registered_shortcut(app, Some(new_sc.to_string()));
    }

    Ok(updated)
}

/// 刷新系统托盘“暂停/恢复同步”菜单文案。
pub(crate) fn refresh_tray_pause_label(app: &AppHandle, paused: bool) {
    if let Some(handles) = app.try_state::<TrayMenuHandles>() {
        if let Ok(guard) = handles.pause_item.lock() {
            if let Some(item) = guard.as_ref() {
                let _ = item.set_text(pause_menu_label(paused));
            }
        }
    }
}

/// 按暂停态返回托盘菜单文案。
fn pause_menu_label(paused: bool) -> &'static str {
    if paused {
        "恢复同步"
    } else {
        "暂停同步"
    }
}

/// 打开或聚焦主窗口进入设置页并立即触发一次可见的检查更新。
fn open_main_window_for_update_check(
    app: &AppHandle,
    runtime: &SharedDesktopRuntime,
) -> Result<(), String> {
    if let Some(win) = app.get_webview_window(MAIN_WINDOW_LABEL) {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
        let _ = runtime.on_main_opened();
        let _ = win.emit(EVENT_NAVIGATE_TAB, "settings");
        let _ = win.emit(EVENT_TRIGGER_CHECK_UPDATE, ());
        return Ok(());
    }
    open_or_focus_main_window_with_route(
        app,
        runtime,
        Some("settings"),
        "index.html#/main?tab=settings&action=check-update",
    )
}

/// 按需创建或激活主窗口（支持可选直达页签）；主窗口关闭时直接销毁释放 WebView。
pub(crate) fn open_or_focus_main_window(
    app: &AppHandle,
    runtime: &SharedDesktopRuntime,
    initial_tab: Option<&str>,
) -> Result<(), String> {
    let route = match initial_tab {
        Some(tab) if matches!(tab, "history" | "devices" | "settings") => {
            format!("index.html#/main?tab={tab}")
        }
        _ => "index.html#/main".to_string(),
    };
    open_or_focus_main_window_with_route(app, runtime, initial_tab, &route)
}

/// 内部创建或激活主窗口统一实现，支持携带查询参数直达特定操作。
fn open_or_focus_main_window_with_route(
    app: &AppHandle,
    runtime: &SharedDesktopRuntime,
    initial_tab: Option<&str>,
    route: &str,
) -> Result<(), String> {
    if let Some(win) = app.get_webview_window(MAIN_WINDOW_LABEL) {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
        let _ = runtime.on_main_opened();
        if let Some(tab) = initial_tab {
            let _ = win.emit(EVENT_NAVIGATE_TAB, tab);
        }
        return Ok(());
    }

    let settings = runtime.current_settings().unwrap_or_default();
    let frosted = settings.glass_enabled && settings.main_window_translucency > 0;

    #[allow(unused_mut)]
    let mut builder =
        WebviewWindowBuilder::new(app, MAIN_WINDOW_LABEL, WebviewUrl::App(route.into()))
            .title("ZClip")
            .inner_size(1120.0, 740.0)
            .min_inner_size(720.0, 520.0)
            .center()
            .resizable(true)
            .visible(true);

    // macOS 使用系统叠加透明标题栏保留原生红黄绿三键并与顶栏一体化对齐；
    // Windows 使用无边框圆角窗口配合自定义极简顶栏，双端视觉与交互高度一致。
    #[cfg(target_os = "macos")]
    {
        builder = builder
            .title_bar_style(tauri::TitleBarStyle::Overlay)
            .hidden_title(true)
            .transparent(true);
    }
    #[cfg(target_os = "windows")]
    {
        builder = builder.decorations(false).transparent(true);
    }

    let window = builder
        .build()
        .map_err(|e| format!("创建主窗口失败: {e}"))?;

    platform::configure_main_window(&window, frosted);
    let _ = runtime.on_main_opened();

    let rt_for_events = Arc::clone(runtime);
    let app_for_events = app.clone();
    window.on_window_event(move |event| match event {
        WindowEvent::CloseRequested { .. } => {
            // 不阻止关闭，直接放行销毁主窗口 WebView，回归后台常驻态。
            info!("主窗口关闭，直接销毁释放 WebView 内存");
        }
        WindowEvent::Destroyed => {
            let _ = rt_for_events.on_main_destroyed();
            emit_state_changed(&app_for_events, &rt_for_events);
        }
        WindowEvent::DragDrop(DragDropEvent::Enter { .. }) => {
            if let Some(w) = app_for_events.get_webview_window(MAIN_WINDOW_LABEL) {
                let _ = w.emit(EVENT_FILES_DRAG_HOVER, true);
            }
        }
        WindowEvent::DragDrop(DragDropEvent::Leave) => {
            if let Some(w) = app_for_events.get_webview_window(MAIN_WINDOW_LABEL) {
                let _ = w.emit(EVENT_FILES_DRAG_HOVER, false);
            }
        }
        WindowEvent::DragDrop(DragDropEvent::Drop { paths, .. }) => {
            if let Some(w) = app_for_events.get_webview_window(MAIN_WINDOW_LABEL) {
                let _ = w.emit(EVENT_FILES_DRAG_HOVER, false);
                let total_dropped = paths.len();
                let path_strings: Vec<String> = paths
                    .iter()
                    .filter(|p| p.is_file())
                    .map(|p| p.to_string_lossy().into_owned())
                    .collect();
                let skipped_non_files = total_dropped.saturating_sub(path_strings.len());
                if skipped_non_files > 0 {
                    info!(
                        skipped_non_files,
                        accepted_files = path_strings.len(),
                        "拖拽中已过滤文件夹或非普通文件条目"
                    );
                    let _ = w.emit(EVENT_FILES_DRAG_IGNORED, skipped_non_files);
                }
                if !path_strings.is_empty() {
                    let _ = w.emit(EVENT_FILES_DROPPED, path_strings);
                }
            }
        }
        _ => {}
    });

    Ok(())
}

/// 切换快捷浮窗展开与收起/隐藏状态（自动适配边缘吸附模式与普通弹窗休眠模式）。
pub(crate) fn toggle_quick_window(
    app: &AppHandle,
    runtime: &SharedDesktopRuntime,
) -> Result<(), String> {
    drawer::toggle_drawer(app, runtime).map(|_| ())
}

/// 通过智能休眠状态机或边缘吸附控制器处理快捷浮窗隐藏。
pub(crate) fn hide_quick_window(
    app: &AppHandle,
    runtime: &SharedDesktopRuntime,
    reason: QuickHideReason,
) {
    let edge_dock_enabled = runtime
        .current_settings()
        .map(|s| s.edge_dock_enabled)
        .unwrap_or(true);
    if edge_dock_enabled {
        let state = drawer::get_drawer_state(runtime);
        let should_collapse = match reason {
            QuickHideReason::ExplicitClose => true,
            QuickHideReason::Blur => !state.pinned && state.docked,
            QuickHideReason::CopyCompleted { request_generation } => {
                !state.pinned && request_generation == state.generation
            }
        };
        if should_collapse && !state.collapsed {
            let _ = drawer::drawer_collapse(app, runtime);
        }
        return;
    }

    let action = match runtime.on_quick_hide_requested(reason) {
        Ok(a) => a,
        Err(err) => {
            error!(error = %err, "计算快捷浮窗休眠状态失败");
            return;
        }
    };
    apply_quick_hide_action(app, runtime, action);
}

/// 执行状态机返回的快捷浮窗隐藏或休眠释放指令。
pub(crate) fn apply_quick_hide_action(
    app: &AppHandle,
    runtime: &SharedDesktopRuntime,
    action: QuickHideAction,
) {
    match action {
        QuickHideAction::Ignored => {}
        QuickHideAction::DestroyImmediately { .. } => {
            if let Some(win) = app.get_webview_window(QUICK_WINDOW_LABEL) {
                let _ = win.destroy();
            }
            emit_state_changed(app, runtime);
        }
        QuickHideAction::HideKeepWarm { .. } => {
            if let Some(win) = app.get_webview_window(QUICK_WINDOW_LABEL) {
                let _ = win.hide();
            }
            emit_state_changed(app, runtime);
        }
        QuickHideAction::ScheduleSleep {
            token, delay_secs, ..
        } => {
            if let Some(win) = app.get_webview_window(QUICK_WINDOW_LABEL) {
                let _ = win.hide();
            }
            emit_state_changed(app, runtime);

            let app_clone = app.clone();
            let rt_clone = Arc::clone(runtime);
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(Duration::from_secs(delay_secs)).await;
                match rt_clone.should_destroy_quick_on_sleep(token) {
                    Ok(true) => {
                        if let Some(win) = app_clone.get_webview_window(QUICK_WINDOW_LABEL) {
                            info!(
                                token,
                                delay_secs, "快捷浮窗闲置休眠到期，自动销毁释放 WebView"
                            );
                            let _ = win.destroy();
                        }
                        emit_state_changed(&app_clone, &rt_clone);
                    }
                    Ok(false) => {
                        // 令牌已因再次唤出或窗口已销毁而失效，安全跳过。
                    }
                    Err(err) => {
                        warn!(error = %err, "休眠定时器核对令牌失败");
                    }
                }
            });
        }
    }
}

/// 仅向当前存在且可见的窗口广播轻量状态变更通知（隐藏态副窗停止推送快照以省电省内存）。
pub(crate) fn emit_state_changed(app: &AppHandle, runtime: &SharedDesktopRuntime) {
    let Ok(snapshot) = runtime.window_state_snapshot() else {
        return;
    };

    if snapshot.main_window_exists {
        if let Some(main_win) = app.get_webview_window(MAIN_WINDOW_LABEL) {
            let _ = main_win.emit(EVENT_STATE_CHANGED, ());
        }
    }
    let drawer_st = drawer::get_drawer_state(runtime);
    if !drawer_st.collapsed {
        if let Some(quick_win) = app.get_webview_window(QUICK_WINDOW_LABEL) {
            let _ = quick_win.emit(EVENT_STATE_CHANGED, ());
        }
    }
}
