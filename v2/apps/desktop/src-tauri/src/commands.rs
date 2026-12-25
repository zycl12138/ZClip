//! Tauri 2 IPC 命令层：衔接前端界面与 [`DesktopRuntime`]、窗口生命周期及全局快捷键管理。

use std::sync::Arc;

use tauri::{AppHandle, State};

use crate::bridge::{
    DesktopBridge, LanPairingInviteDto, NearbyDeviceDto, RelayTestResultDto, SyncNowResultDto,
};
use crate::runtime::{
    CopyItemResultDto, DemoClipboardRequest, DesktopRuntime, DeviceGroupInfoDto, HistoryDetailDto,
    HistoryPageDto, HistoryQueryRequest, RuntimeSummaryDto,
};
use crate::settings::{DesktopSettingsView, UpdateSettingsRequest};
use crate::sleep::{QuickHideReason, WindowStateSummary};
use crate::{
    apply_quick_hide_action, emit_state_changed, hide_quick_window, open_or_focus_main_window,
    refresh_tray_pause_label, toggle_quick_window as toggle_quick_window_inner,
    update_shortcut_with_rollback,
};

/// 供 Tauri `manage` 托管的共享桌面运行时状态类型。
pub type SharedDesktopRuntime = Arc<DesktopRuntime>;

/// 读取桌面端运行态总览（包含窗口状态、历史条数、已配对设备数与通道状态）。
#[tauri::command]
pub fn get_runtime_summary(
    runtime: State<'_, SharedDesktopRuntime>,
) -> Result<RuntimeSummaryDto, String> {
    runtime.get_runtime_summary().map_err(|e| e.to_string())
}

/// 分页检索本地加密历史轻量摘要列表。
#[tauri::command]
pub fn query_history(
    runtime: State<'_, SharedDesktopRuntime>,
    request: HistoryQueryRequest,
) -> Result<HistoryPageDto, String> {
    runtime.query_history(request).map_err(|e| e.to_string())
}

/// 按需加载单条完整历史详情（图片在此转为 base64 data URL）。
#[tauri::command]
pub fn get_history_detail(
    runtime: State<'_, SharedDesktopRuntime>,
    event_id: String,
) -> Result<Option<HistoryDetailDto>, String> {
    runtime
        .get_history_detail(&event_id)
        .map_err(|e| e.to_string())
}

/// 通过有界串行队列复制指定历史条目到系统剪贴板。
#[tauri::command]
pub async fn copy_history_item(
    runtime: State<'_, SharedDesktopRuntime>,
    event_id: String,
    window_generation: u64,
) -> Result<CopyItemResultDto, String> {
    runtime
        .copy_history_item(&event_id, window_generation)
        .await
        .map_err(|e| e.to_string())
}

/// 删除单条历史记录并向当前可见窗口广播轻量状态刷新事件。
#[tauri::command]
pub fn delete_history_item(
    app: AppHandle,
    runtime: State<'_, SharedDesktopRuntime>,
    event_id: String,
) -> Result<bool, String> {
    let deleted = runtime
        .delete_history_item(&event_id)
        .map_err(|e| e.to_string())?;
    if deleted {
        emit_state_changed(&app, runtime.inner());
    }
    Ok(deleted)
}

/// 清空全部本地历史记录（不影响安全成员状态与防重放记录）。
#[tauri::command]
pub fn clear_history(
    app: AppHandle,
    runtime: State<'_, SharedDesktopRuntime>,
) -> Result<usize, String> {
    let cleared = runtime.clear_history().map_err(|e| e.to_string())?;
    emit_state_changed(&app, runtime.inner());
    Ok(cleared)
}

/// 切换同步暂停或恢复状态，并同步刷新系统托盘文案。
#[tauri::command]
pub fn set_sync_paused(
    app: AppHandle,
    runtime: State<'_, SharedDesktopRuntime>,
    paused: bool,
) -> Result<RuntimeSummaryDto, String> {
    let summary = runtime.set_paused(paused).map_err(|e| e.to_string())?;
    refresh_tray_pause_label(&app, paused);
    emit_state_changed(&app, runtime.inner());
    Ok(summary)
}

/// 手动添加一条测试/演示剪贴板记录，便于未接入原生监听器前单机验证完整链路。
#[tauri::command]
pub fn add_demo_item(
    app: AppHandle,
    runtime: State<'_, SharedDesktopRuntime>,
    request: DemoClipboardRequest,
) -> Result<crate::runtime::HistorySummaryDto, String> {
    let item = runtime
        .add_demo_clipboard_item(request)
        .map_err(|e| e.to_string())?;
    emit_state_changed(&app, runtime.inner());
    Ok(item)
}

/// 查询当前同步设备组详情与中转通道配置摘要。
#[tauri::command]
pub fn get_device_group_info(
    runtime: State<'_, SharedDesktopRuntime>,
) -> Result<DeviceGroupInfoDto, String> {
    runtime.get_device_group_info().map_err(|e| e.to_string())
}

/// 从同步组中移除指定对端设备。
#[tauri::command]
pub fn remove_group_member(
    app: AppHandle,
    runtime: State<'_, SharedDesktopRuntime>,
    membership_id: String,
) -> Result<DeviceGroupInfoDto, String> {
    let info = runtime
        .remove_group_member(&membership_id)
        .map_err(|e| e.to_string())?;
    emit_state_changed(&app, runtime.inner());
    Ok(info)
}

/// 主动退出当前同步组并重置为单机创世组（保留本机全部历史）。
#[tauri::command]
pub fn exit_device_group(
    app: AppHandle,
    runtime: State<'_, SharedDesktopRuntime>,
) -> Result<DeviceGroupInfoDto, String> {
    let info = runtime.exit_device_group().map_err(|e| e.to_string())?;
    emit_state_changed(&app, runtime.inner());
    Ok(info)
}

/// 读取脱敏后的桌面偏好设置视图。
#[tauri::command]
pub fn get_desktop_settings(
    runtime: State<'_, SharedDesktopRuntime>,
) -> Result<DesktopSettingsView, String> {
    runtime.get_settings_view().map_err(|e| e.to_string())
}

/// 更新桌面偏好设置；若修改全局快捷键则采用两阶段提交并在失败时自动回滚旧快捷键。
#[tauri::command]
pub fn update_desktop_settings(
    app: AppHandle,
    runtime: State<'_, SharedDesktopRuntime>,
    patch: UpdateSettingsRequest,
) -> Result<DesktopSettingsView, String> {
    let previous = runtime.current_settings().map_err(|e| e.to_string())?;
    let shortcut_change = patch
        .quick_shortcut
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != previous.quick_shortcut)
        .map(str::to_string);

    let (view, sleep_action) = if let Some(new_shortcut) = shortcut_change {
        update_shortcut_with_rollback(
            &app,
            runtime.inner(),
            &previous.quick_shortcut,
            &new_shortcut,
            patch,
        )?
    } else {
        runtime.update_settings(patch).map_err(|e| e.to_string())?
    };

    apply_quick_hide_action(&app, runtime.inner(), sleep_action);
    emit_state_changed(&app, runtime.inner());
    Ok(view)
}

/// 打开或激活主窗口。
#[tauri::command]
pub fn open_main_window(
    app: AppHandle,
    runtime: State<'_, SharedDesktopRuntime>,
) -> Result<(), String> {
    open_or_focus_main_window(&app, runtime.inner())
}

/// 切换快捷浮窗显隐。
#[tauri::command]
pub fn toggle_quick_window(
    app: AppHandle,
    runtime: State<'_, SharedDesktopRuntime>,
) -> Result<(), String> {
    toggle_quick_window_inner(&app, runtime.inner())
}

/// 切换快捷浮窗固定状态并同步持久化。
#[tauri::command]
pub fn set_quick_pinned(
    app: AppHandle,
    runtime: State<'_, SharedDesktopRuntime>,
    pinned: bool,
) -> Result<WindowStateSummary, String> {
    let snapshot = runtime
        .set_quick_pinned(pinned)
        .map_err(|e| e.to_string())?;
    emit_state_changed(&app, runtime.inner());
    Ok(snapshot)
}

/// 显式收起快捷浮窗（`Esc` 或点击关闭按钮，固定态同样生效）。
#[tauri::command]
pub fn hide_quick_window_cmd(
    app: AppHandle,
    runtime: State<'_, SharedDesktopRuntime>,
) -> Result<(), String> {
    hide_quick_window(&app, runtime.inner(), QuickHideReason::ExplicitClose);
    Ok(())
}

/// 快捷浮窗内完成复制反馈后请求隐藏（受窗口展示代次与固定态双重保护）。
#[tauri::command]
pub fn hide_quick_after_copy(
    app: AppHandle,
    runtime: State<'_, SharedDesktopRuntime>,
    window_generation: u64,
) -> Result<(), String> {
    hide_quick_window(
        &app,
        runtime.inner(),
        QuickHideReason::CopyCompleted {
            request_generation: window_generation,
        },
    );
    Ok(())
}

/// 列出 mDNS 发现到的附近局域网未配对候选设备。
#[tauri::command]
pub fn list_nearby_devices(bridge: State<'_, Arc<DesktopBridge>>) -> Vec<NearbyDeviceDto> {
    bridge.list_nearby_devices()
}

/// 开启限时局域网配对邀请窗口并返回紧凑邀请码与 6 位核对码。
#[tauri::command]
pub fn create_lan_pairing_invite(
    bridge: State<'_, Arc<DesktopBridge>>,
) -> Result<LanPairingInviteDto, String> {
    bridge.create_lan_pairing_invite()
}

/// 取消当前待使用的局域网配对邀请窗口。
#[tauri::command]
pub fn cancel_lan_pairing_invite(bridge: State<'_, Arc<DesktopBridge>>) {
    bridge.cancel_lan_pairing_invite();
}

/// 使用对方分享的 `zclip-lan://...` 邀请码完成局域网 TLS 1.3 双签配对并切入设备组。
#[tauri::command]
pub async fn join_by_pairing_code(
    bridge: State<'_, Arc<DesktopBridge>>,
    invite_code: String,
) -> Result<DeviceGroupInfoDto, String> {
    bridge.join_by_pairing_code(&invite_code).await
}

/// 立即手动刷新待发队列与远程离线补收。
#[tauri::command]
pub async fn trigger_sync_now(
    bridge: State<'_, Arc<DesktopBridge>>,
) -> Result<SyncNowResultDto, String> {
    bridge.trigger_sync_now().await
}

/// 测试当前已配置的远程中转服务器地址与实例连接密码是否可用。
#[tauri::command]
pub async fn test_relay_connection(
    bridge: State<'_, Arc<DesktopBridge>>,
) -> Result<RelayTestResultDto, String> {
    Ok(bridge.test_relay_connection().await)
}
