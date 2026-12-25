//! Tauri 2 IPC 命令层：衔接前端界面与 [`DesktopRuntime`]、窗口生命周期、全局快捷键、
//! 流式文件分享、跨网/局域网配对、开机自启与 NAT/P2P 诊断能力。

use std::path::PathBuf;
use std::sync::Arc;

use tauri::{AppHandle, State};

use crate::autostart;
use crate::bridge::{
    DesktopBridge, LanPairingInviteDto, NearbyDeviceDto, NetworkDiagnosticsDto, RelayTestResultDto,
    SyncNowResultDto,
};
use crate::runtime::{
    CacheUsageDto, CopyItemResultDto, DemoClipboardRequest, DesktopRuntime, DeviceGroupInfoDto,
    HistoryDetailDto, HistoryPageDto, HistoryQueryRequest, HistorySummaryDto, PruneResultDto,
    RuntimeSummaryDto,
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

/// 分页检索本地加密历史轻量摘要列表（支持类型、关键字与收藏筛选）。
#[tauri::command]
pub fn query_history(
    runtime: State<'_, SharedDesktopRuntime>,
    request: HistoryQueryRequest,
) -> Result<HistoryPageDto, String> {
    runtime.query_history(request).map_err(|e| e.to_string())
}

/// 按需加载单条完整历史详情（图片/照片缩略图在此转为 base64 data URL，文件列出清单明细）。
#[tauri::command]
pub fn get_history_detail(
    runtime: State<'_, SharedDesktopRuntime>,
    event_id: String,
) -> Result<Option<HistoryDetailDto>, String> {
    runtime
        .get_history_detail(&event_id)
        .map_err(|e| e.to_string())
}

/// 通过有界串行队列复制指定历史条目到系统剪贴板（支持文本、链接、图片与已下载文件）。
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

/// 设置或取消单条历史记录的收藏置顶状态（收藏项受清空与自动清理保护）。
#[tauri::command]
pub fn set_history_pinned(
    app: AppHandle,
    runtime: State<'_, SharedDesktopRuntime>,
    event_id: String,
    pinned: bool,
) -> Result<bool, String> {
    let ok = runtime
        .set_history_pinned(&event_id, pinned)
        .map_err(|e| e.to_string())?;
    if ok {
        emit_state_changed(&app, runtime.inner());
    }
    Ok(ok)
}

/// 删除单条历史记录并自动回收孤立加密文件分块。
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

/// 清空本地历史记录（默认 `keep_pinned = true` 保护收藏项；绝不影响设备组与防重放状态）。
#[tauri::command]
pub fn clear_history(
    app: AppHandle,
    runtime: State<'_, SharedDesktopRuntime>,
    keep_pinned: Option<bool>,
) -> Result<usize, String> {
    let cleared = runtime
        .clear_history_with_options(keep_pinned.unwrap_or(true))
        .map_err(|e| e.to_string())?;
    emit_state_changed(&app, runtime.inner());
    Ok(cleared)
}

/// 立即执行历史保留策略裁剪与孤立加密文件分块垃圾回收。
#[tauri::command]
pub fn prune_history_now(
    app: AppHandle,
    runtime: State<'_, SharedDesktopRuntime>,
) -> Result<PruneResultDto, String> {
    let res = runtime.prune_history_and_gc().map_err(|e| e.to_string())?;
    emit_state_changed(&app, runtime.inner());
    Ok(res)
}

/// 查询当前本地加密数据库与加密文件密文仓的磁盘占用统计。
#[tauri::command]
pub fn get_cache_usage(runtime: State<'_, SharedDesktopRuntime>) -> Result<CacheUsageDto, String> {
    runtime.disk_usage_summary().map_err(|e| e.to_string())
}

/// 发送指定本地文件路径列表（用于拖拽文件/照片到主窗口直接流式加密分享）。
#[tauri::command]
pub async fn send_files(
    bridge: State<'_, Arc<DesktopBridge>>,
    paths: Vec<String>,
) -> Result<HistorySummaryDto, String> {
    let path_bufs: Vec<PathBuf> = paths
        .into_iter()
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty())
        .map(PathBuf::from)
        .collect();
    if path_bufs.is_empty() {
        return Err("请至少选择一个有效文件".to_string());
    }
    bridge.send_local_files(path_bufs).await
}

/// 打开系统原生多文件选择器并立即流式加密发送所选文件或照片（零重型插件依赖）。
#[tauri::command]
pub async fn pick_files_and_send(
    bridge: State<'_, Arc<DesktopBridge>>,
) -> Result<Option<HistorySummaryDto>, String> {
    let picked = tauri::async_runtime::spawn_blocking(pick_local_files_native)
        .await
        .map_err(|e| format!("打开系统文件选择器失败: {e}"))??;
    if picked.is_empty() {
        return Ok(None);
    }
    let summary = bridge.send_local_files(picked).await?;
    Ok(Some(summary))
}

/// 触发按需流式下载指定跨网或局域网文件事件的全部缺失加密分块。
#[tauri::command]
pub async fn download_history_files(
    bridge: State<'_, Arc<DesktopBridge>>,
    event_id: String,
) -> Result<usize, String> {
    bridge.download_history_files(&event_id).await
}

/// 将已下载完整的文件历史流式解密保存到用户下载目录（`Downloads/ZClip`）并在文件管理器中高亮定位。
#[tauri::command]
pub async fn save_and_reveal_history_files(
    runtime: State<'_, SharedDesktopRuntime>,
    event_id: String,
) -> Result<Vec<String>, String> {
    let rt = Arc::clone(runtime.inner());
    let paths =
        tauri::async_runtime::spawn_blocking(move || rt.materialize_history_files(&event_id, None))
            .await
            .map_err(|e| format!("还原本地文件任务异常: {e}"))?
            .map_err(|e| e.to_string())?;

    if let Some(first) = paths.first().cloned() {
        let _ =
            tauri::async_runtime::spawn_blocking(move || reveal_path_in_file_manager(&first)).await;
    }

    Ok(paths
        .into_iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect())
}

/// 安全使用系统默认浏览器打开 `http://` 或 `https://` 链接（严禁执行非 HTTP 协议）。
#[tauri::command]
pub fn open_link_in_browser(url: String) -> Result<(), String> {
    let trimmed = url.trim();
    if !zclip_clipboard::is_valid_http_link(trimmed) {
        return Err("仅允许打开合法的 http:// 或 https:// 链接".to_string());
    }
    open_url_with_system_browser(trimmed)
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

/// 手动添加一条测试/演示剪贴板记录，便于快速验证完整链路。
#[tauri::command]
pub fn add_demo_item(
    app: AppHandle,
    runtime: State<'_, SharedDesktopRuntime>,
    request: DemoClipboardRequest,
) -> Result<HistorySummaryDto, String> {
    let item = runtime
        .add_demo_clipboard_item(request)
        .map_err(|e| e.to_string())?;
    emit_state_changed(&app, runtime.inner());
    Ok(item)
}

/// 查询当前同步设备组详情、逐设备通道路由与待审批隔离成员列表。
#[tauri::command]
pub fn get_device_group_info(
    runtime: State<'_, SharedDesktopRuntime>,
) -> Result<DeviceGroupInfoDto, String> {
    runtime.get_device_group_info().map_err(|e| e.to_string())
}

/// 审批认可并发冲突中处于隔离态的新设备，使其正式转正并向全组广播。
#[tauri::command]
pub fn approve_quarantined_member(
    app: AppHandle,
    runtime: State<'_, SharedDesktopRuntime>,
    membership_id: String,
) -> Result<DeviceGroupInfoDto, String> {
    let info = runtime
        .approve_quarantined_member(&membership_id)
        .map_err(|e| e.to_string())?;
    emit_state_changed(&app, runtime.inner());
    Ok(info)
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

/// 读取脱敏后的桌面偏好设置视图（自动对齐系统真实开机自启状态）。
#[tauri::command]
pub fn get_desktop_settings(
    runtime: State<'_, SharedDesktopRuntime>,
) -> Result<DesktopSettingsView, String> {
    let mut view = runtime.get_settings_view().map_err(|e| e.to_string())?;
    view.auto_start = autostart::is_auto_start_enabled();
    Ok(view)
}

/// 更新桌面偏好设置；支持两阶段快捷键回滚与系统开机静默自启同步。
#[tauri::command]
pub fn update_desktop_settings(
    app: AppHandle,
    runtime: State<'_, SharedDesktopRuntime>,
    patch: UpdateSettingsRequest,
) -> Result<DesktopSettingsView, String> {
    let previous = runtime.current_settings().map_err(|e| e.to_string())?;
    if let Some(desired_autostart) = patch.auto_start {
        if desired_autostart != autostart::is_auto_start_enabled() {
            autostart::set_auto_start_enabled(desired_autostart)?;
        }
    }

    let shortcut_change = patch
        .quick_shortcut
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != previous.quick_shortcut)
        .map(str::to_string);

    let (mut view, sleep_action) = if let Some(new_shortcut) = shortcut_change {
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

    view.auto_start = autostart::is_auto_start_enabled();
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

/// 开启限时局域网配对邀请窗口并返回紧凑邀请码、6 位核对码与离线 SVG 二维码。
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

/// 开启限时互联网跨网配对引导窗口并返回 `zclip-relay://...` 邀请码、6 位核对码与二维码。
#[tauri::command]
pub async fn create_relay_pairing_invite(
    bridge: State<'_, Arc<DesktopBridge>>,
) -> Result<LanPairingInviteDto, String> {
    bridge.create_relay_pairing_invite().await
}

/// 取消当前等待中的跨网配对引导任务。
#[tauri::command]
pub fn cancel_relay_pairing_invite(bridge: State<'_, Arc<DesktopBridge>>) {
    bridge.cancel_relay_pairing_invite();
}

/// 使用对方分享的 `zclip-lan://...` 或 `zclip-relay://...` 邀请码完成双签配对并切入设备组。
#[tauri::command]
pub async fn join_by_pairing_code(
    bridge: State<'_, Arc<DesktopBridge>>,
    invite_code: String,
    relay_password: Option<String>,
) -> Result<DeviceGroupInfoDto, String> {
    bridge
        .join_by_pairing_code(&invite_code, relay_password.as_deref())
        .await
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

/// 获取当前局域网、NAT 类型、P2P 打洞统计、中转状态与缓存占用诊断信息。
#[tauri::command]
pub fn get_network_diagnostics(
    bridge: State<'_, Arc<DesktopBridge>>,
) -> Result<NetworkDiagnosticsDto, String> {
    bridge.get_network_diagnostics()
}

/// 手动执行一次 NAT / STUN 反射探测并返回最新诊断快照。
#[tauri::command]
pub async fn probe_nat_now(
    bridge: State<'_, Arc<DesktopBridge>>,
) -> Result<NetworkDiagnosticsDto, String> {
    bridge.probe_nat_now().await
}

/// 手动向组内非局域网对端发起一轮 QUIC P2P UDP 打洞。
#[tauri::command]
pub async fn trigger_p2p_punch_all(bridge: State<'_, Arc<DesktopBridge>>) -> Result<usize, String> {
    bridge.trigger_p2p_punch_all().await
}

/// 调用各平台原生轻量文件选择对话框（零额外 crate 依赖）。
fn pick_local_files_native() -> Result<Vec<PathBuf>, String> {
    #[cfg(target_os = "macos")]
    {
        let script = r#"set chosen to choose file with prompt "选择要加密发送给其他设备的文件或照片" with multiple selections allowed
set out to ""
repeat with f in chosen
  set out to out & (POSIX path of f) & linefeed
end repeat
return out"#;
        let output = std::process::Command::new("/usr/bin/osascript")
            .arg("-e")
            .arg(script)
            .output()
            .map_err(|e| format!("无法拉起 macOS 文件选择框: {e}"))?;
        if !output.status.success() {
            // 用户点击取消属于正常返回空列表。
            return Ok(Vec::new());
        }
        let text = String::from_utf8_lossy(&output.stdout);
        Ok(text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(PathBuf::from)
            .collect())
    }

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let ps = r#"[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; Add-Type -AssemblyName System.Windows.Forms; $d = New-Object System.Windows.Forms.OpenFileDialog; $d.Title = '选择要加密发送的文件或照片'; $d.Multiselect = $true; if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { $d.FileNames -join "`n" }"#;
        let output = std::process::Command::new("powershell")
            .args(["-NoProfile", "-STA", "-Command", ps])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("无法拉起 Windows 文件选择框: {e}"))?;
        if !output.status.success() {
            return Ok(Vec::new());
        }
        let text = String::from_utf8_lossy(&output.stdout);
        Ok(text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(PathBuf::from)
            .collect())
    }

    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    {
        let output = std::process::Command::new("zenity")
            .args([
                "--file-selection",
                "--multiple",
                "--separator=\n",
                "--title=选择要加密发送的文件或照片",
            ])
            .output()
            .map_err(|e| format!("未找到 zenity 文件选择框: {e}"))?;
        if !output.status.success() {
            return Ok(Vec::new());
        }
        let text = String::from_utf8_lossy(&output.stdout);
        Ok(text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(PathBuf::from)
            .collect())
    }
}

/// 在系统文件管理器中定位并高亮指定本地文件。
fn reveal_path_in_file_manager(path: &std::path::Path) {
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("/usr/bin/open")
            .arg("-R")
            .arg(path)
            .spawn();
    }
    #[cfg(target_os = "windows")]
    {
        let arg = format!("/select,{}", path.to_string_lossy());
        let _ = std::process::Command::new("explorer").arg(arg).spawn();
    }
    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    {
        if let Some(parent) = path.parent() {
            let _ = std::process::Command::new("xdg-open").arg(parent).spawn();
        }
    }
}

/// 使用系统默认浏览器打开经过校验的 HTTP/HTTPS URL。
fn open_url_with_system_browser(url: &str) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("/usr/bin/open")
            .arg(url)
            .spawn()
            .map_err(|e| format!("打开浏览器失败: {e}"))?;
        Ok(())
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        std::process::Command::new("cmd")
            .args(["/C", "start", "", url])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| format!("打开浏览器失败: {e}"))?;
        Ok(())
    }
    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    {
        std::process::Command::new("xdg-open")
            .arg(url)
            .spawn()
            .map_err(|e| format!("打开浏览器失败: {e}"))?;
        Ok(())
    }
}
