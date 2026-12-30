//! Tauri 2 IPC 命令层：衔接前端界面与 [`DesktopRuntime`]、窗口生命周期、全局快捷键、
//! 流式文件分享、跨网/局域网配对、开机自启与 NAT/P2P 诊断能力。

use std::path::PathBuf;
use std::sync::Arc;

use tauri::{AppHandle, State};
use tracing::warn;
use zclip_clipboard::{recognize_image_offline, trigger_system_paste, AutoPasteOutcome};

use crate::autostart;
use crate::bridge::{
    DesktopBridge, LanPairingInviteDto, NearbyDeviceDto, NetworkDiagnosticsDto, RelayTestResultDto,
    SyncNowResultDto,
};
use crate::drawer::{self, DrawerSizeDto, DrawerStateDto};
use crate::platform;
use crate::runtime::{
    CacheUsageDto, CopyAndPasteResultDto, CopyItemResultDto, DemoClipboardRequest, DesktopRuntime,
    DeviceGroupInfoDto, HistoryDetailDto, HistoryPageDto, HistoryQueryRequest, HistorySummaryDto,
    ImageOcrResultDto, PasteStackPopResultDto, PasteStackSnapshotDto, PruneResultDto,
    RuntimeSummaryDto,
};
use crate::settings::{DesktopSettingsView, UpdateSettingsRequest};
use crate::sleep::{QuickHideReason, WindowStateSummary};
use crate::{
    apply_quick_hide_action, emit_state_changed, hide_quick_window, is_shortcut_registered,
    open_or_focus_main_window, refresh_tray_pause_label,
    toggle_quick_window as toggle_quick_window_inner, update_settings_with_rollback,
};

/// 供 Tauri `manage` 托管的共享桌面运行时状态类型。
pub type SharedDesktopRuntime = Arc<DesktopRuntime>;

/// 返回当前桌面宿主平台标识（`"macos"` / `"windows"` / `"linux"`），用于统一双端顶栏与快捷键符号。
#[tauri::command]
pub fn get_platform_info() -> String {
    platform::current_platform_name().to_string()
}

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

/// 复用统一链路执行单条历史记录的串行复制（支持纯文本清洗）与可选一键直贴回原前台应用。
async fn execute_copy_and_paste(
    app: &AppHandle,
    runtime: &SharedDesktopRuntime,
    event_id: &str,
    window_generation: u64,
    plain_text: bool,
    auto_paste: bool,
) -> Result<CopyAndPasteResultDto, String> {
    let copy_res = runtime
        .copy_history_item_with_options(event_id, window_generation, plain_text)
        .await
        .map_err(|e| e.to_string())?;

    if !copy_res.ok || !auto_paste {
        return Ok(CopyAndPasteResultDto {
            request_id: copy_res.request_id,
            event_id: copy_res.event_id,
            window_generation: copy_res.window_generation,
            ok: copy_res.ok,
            pasted: false,
            permission_required: false,
            error: copy_res.error,
        });
    }

    // 读取唤出浮窗前捕获的外部前台目标，并温和收起未固定的快捷浮窗，避免把粘贴快捷键贴进搜索框。
    let target = drawer::take_saved_foreground_target();
    let drawer_st = drawer::get_drawer_state(runtime);
    if !drawer_st.collapsed && !drawer_st.pinned {
        if drawer_st.edge_dock_enabled {
            let _ = drawer::drawer_collapse(app, runtime);
        } else {
            hide_quick_window(app, runtime, QuickHideReason::ExplicitClose);
        }
    }

    let (pasted, permission_required) =
        match tauri::async_runtime::spawn_blocking(move || trigger_system_paste(target.as_ref()))
            .await
        {
            Ok(Ok(AutoPasteOutcome::Pasted)) => (true, false),
            Ok(Ok(AutoPasteOutcome::PermissionRequired)) => (false, true),
            Ok(Ok(AutoPasteOutcome::Unsupported)) => (false, false),
            Ok(Err(err)) => {
                warn!(error = %err, "一键直贴触发系统粘贴失败，已优雅降级为仅复制到剪贴板");
                (false, false)
            }
            Err(err) => {
                warn!(error = %err, "一键直贴阻塞任务执行异常，已优雅降级为仅复制到剪贴板");
                (false, false)
            }
        };

    Ok(CopyAndPasteResultDto {
        request_id: copy_res.request_id,
        event_id: copy_res.event_id,
        window_generation: copy_res.window_generation,
        ok: true,
        pasted,
        permission_required,
        error: None,
    })
}

/// 复制指定历史条目到系统剪贴板（支持纯文本清洗），并可选一键直贴到先前活跃的外部应用。
#[tauri::command]
pub async fn copy_and_paste_item(
    app: AppHandle,
    runtime: State<'_, SharedDesktopRuntime>,
    event_id: String,
    window_generation: u64,
    plain_text: bool,
    auto_paste: bool,
) -> Result<CopyAndPasteResultDto, String> {
    execute_copy_and_paste(
        &app,
        runtime.inner(),
        &event_id,
        window_generation,
        plain_text,
        auto_paste,
    )
    .await
}

/// 更新单条历史记录的加密短备注/别名（空白自动清除，超长截断至 120 字符，严禁日志打印明文）。
#[tauri::command]
pub fn set_history_note(
    app: AppHandle,
    runtime: State<'_, SharedDesktopRuntime>,
    event_id: String,
    note: Option<String>,
) -> Result<bool, String> {
    let ok = runtime
        .set_history_note(&event_id, note)
        .map_err(|e| e.to_string())?;
    if ok {
        emit_state_changed(&app, runtime.inner());
    }
    Ok(ok)
}

/// 调用操作系统原生离线引擎识别单条图片历史中的文字与二维码/条码（严禁将识别明文写入日志）。
#[tauri::command]
pub async fn recognize_history_image_ocr(
    runtime: State<'_, SharedDesktopRuntime>,
    event_id: String,
) -> Result<ImageOcrResultDto, String> {
    let rt = Arc::clone(runtime.inner());
    tauri::async_runtime::spawn_blocking(move || {
        let png_bytes = rt
            .load_history_image_png(&event_id)
            .map_err(|e| e.to_string())?;
        let res = recognize_image_offline(&png_bytes).map_err(|e| e.to_string())?;
        Ok(ImageOcrResultDto {
            text: res.text,
            qr_codes: res.qr_codes,
            engine: res.engine,
        })
    })
    .await
    .map_err(|e| format!("后台离线图片识别任务异常: {e}"))?
}

/// 开启定时隐身（`minutes == 0` 立即恢复同步；`minutes > 0` 裁剪至 `1..=1440` 分钟暂停并在到期后自动恢复）。
#[tauri::command]
pub fn pause_sync_for_minutes(
    app: AppHandle,
    runtime: State<'_, SharedDesktopRuntime>,
    minutes: u32,
) -> Result<RuntimeSummaryDto, String> {
    let summary = runtime
        .pause_sync_for_minutes(minutes)
        .map_err(|e| e.to_string())?;
    refresh_tray_pause_label(&app, summary.paused);
    emit_state_changed(&app, runtime.inner());
    Ok(summary)
}

/// 获取顺序粘贴队列（PasteStack）当前状态快照。
#[tauri::command]
pub fn get_paste_stack_state(
    runtime: State<'_, SharedDesktopRuntime>,
) -> Result<PasteStackSnapshotDto, String> {
    runtime.get_paste_stack_state().map_err(|e| e.to_string())
}

/// 开启或关闭顺序粘贴队列（关闭时自动清空并回收内存）并通知前端刷新。
#[tauri::command]
pub fn set_paste_stack_enabled(
    app: AppHandle,
    runtime: State<'_, SharedDesktopRuntime>,
    enabled: bool,
) -> Result<PasteStackSnapshotDto, String> {
    let snap = runtime
        .set_paste_stack_enabled(enabled)
        .map_err(|e| e.to_string())?;
    emit_state_changed(&app, runtime.inner());
    Ok(snap)
}

/// 从顺序粘贴队列弹出队首条目并执行复制/直贴链路；弹出后剩余 0 条时自动关闭队列模式。
#[tauri::command]
pub async fn paste_stack_pop_and_copy(
    app: AppHandle,
    runtime: State<'_, SharedDesktopRuntime>,
    plain_text: bool,
    auto_paste: bool,
) -> Result<PasteStackPopResultDto, String> {
    let (entry, remaining) = runtime.pop_paste_stack_next().map_err(|e| e.to_string())?;
    let copy_result = if let Some(ref item) = entry {
        let gen = drawer::get_drawer_state(runtime.inner()).generation;
        Some(
            execute_copy_and_paste(
                &app,
                runtime.inner(),
                &item.event_id,
                gen,
                plain_text,
                auto_paste,
            )
            .await?,
        )
    } else {
        None
    };

    emit_state_changed(&app, runtime.inner());
    Ok(PasteStackPopResultDto {
        entry,
        remaining,
        copy_result,
    })
}

/// 清空顺序粘贴队列中的全部条目并广播状态更新。
#[tauri::command]
pub fn paste_stack_clear(
    app: AppHandle,
    runtime: State<'_, SharedDesktopRuntime>,
) -> Result<PasteStackSnapshotDto, String> {
    let snap = runtime.paste_stack_clear().map_err(|e| e.to_string())?;
    emit_state_changed(&app, runtime.inner());
    Ok(snap)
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

/// 安全使用系统默认浏览器打开 `http://` 或 `https://` 链接（严禁执行非 HTTP 协议与控制字符）。
#[tauri::command]
pub fn open_link_in_browser(url: String) -> Result<(), String> {
    let trimmed = url.trim();
    if trimmed.chars().any(char::is_control) || !zclip_clipboard::is_valid_http_link(trimmed) {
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

/// 更新桌面偏好设置：先预校验全部配置，再按“快捷键注册 -> 开机自启 -> 持久化”顺序原子提交并支持失败回滚。
#[tauri::command]
pub fn update_desktop_settings(
    app: AppHandle,
    runtime: State<'_, SharedDesktopRuntime>,
    patch: UpdateSettingsRequest,
) -> Result<DesktopSettingsView, String> {
    let previous = runtime.current_settings().map_err(|e| e.to_string())?;
    // 1. 先做纯校验，参数非法时直接返回，绝不产生系统快捷键或开机自启副作用。
    let validated = runtime
        .preview_and_validate_settings(&patch)
        .map_err(|e| e.to_string())?;

    // 2. 若快捷键有变化，或初始启动注册失败后用户以同值重试，则触发快捷键注册流程。
    let shortcut_to_register = patch.quick_shortcut.as_ref().and_then(|_| {
        let candidate = validated.quick_shortcut.as_str();
        if candidate != previous.quick_shortcut || !is_shortcut_registered(&app, candidate) {
            Some(candidate.to_string())
        } else {
            None
        }
    });

    // 3. 检测开机自启是否需要变更（放在校验与快捷键注册之后执行，持久化失败自动回滚）。
    let current_autostart = autostart::is_auto_start_enabled();
    let autostart_change = patch
        .auto_start
        .filter(|desired| *desired != current_autostart)
        .map(|desired| (current_autostart, desired));

    let (mut view, sleep_action) = update_settings_with_rollback(
        &app,
        runtime.inner(),
        &previous.quick_shortcut,
        shortcut_to_register.as_deref(),
        autostart_change,
        patch,
    )?;

    view.auto_start = autostart::is_auto_start_enabled();
    if let Ok(latest) = runtime.current_settings() {
        drawer::sync_windows_from_settings(&app, runtime.inner(), &latest);
    }
    apply_quick_hide_action(&app, runtime.inner(), sleep_action);
    emit_state_changed(&app, runtime.inner());
    Ok(view)
}

/// 实时预览主窗口或快捷浮窗的毛玻璃材质（滑杆拖动期间零磁盘写入）。
#[tauri::command]
pub fn preview_window_appearance(
    app: AppHandle,
    target: String,
    glass_enabled: bool,
    translucency: u8,
) {
    drawer::preview_window_appearance(&app, &target, glass_enabled, translucency);
}

/// 打开或激活主窗口。
#[tauri::command]
pub fn open_main_window(
    app: AppHandle,
    runtime: State<'_, SharedDesktopRuntime>,
) -> Result<(), String> {
    open_or_focus_main_window(&app, runtime.inner(), None)
}

/// 打开或激活主窗口并直接跳转至指定功能标签页（`history` / `devices` / `settings`）。
#[tauri::command]
pub fn open_main_window_tab(
    app: AppHandle,
    runtime: State<'_, SharedDesktopRuntime>,
    tab: String,
) -> Result<(), String> {
    open_or_focus_main_window(&app, runtime.inner(), Some(&tab))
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
    let _ = drawer::drawer_set_pinned(&app, runtime.inner(), pinned)?;
    runtime.window_state_snapshot().map_err(|e| e.to_string())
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

/// 快捷浮窗内完成复制反馈后请求按代次收起或隐藏。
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

/// 获取快捷抽屉实时状态快照。
#[tauri::command]
pub fn get_drawer_state(runtime: State<'_, SharedDesktopRuntime>) -> DrawerStateDto {
    drawer::get_drawer_state(runtime.inner())
}

/// 展开快捷抽屉。
#[tauri::command]
pub fn drawer_expand(
    app: AppHandle,
    runtime: State<'_, SharedDesktopRuntime>,
) -> Result<DrawerStateDto, String> {
    drawer::drawer_expand(&app, runtime.inner())
}

/// 前端开始收起动画前淡出底层毛玻璃。
#[tauri::command]
pub fn drawer_prepare_collapse(app: AppHandle) {
    drawer::drawer_prepare_collapse(&app);
}

/// 将快捷抽屉收起至屏幕安全外边缘（或关闭吸附时隐藏）。
#[tauri::command]
pub fn drawer_collapse(
    app: AppHandle,
    runtime: State<'_, SharedDesktopRuntime>,
) -> Result<DrawerStateDto, String> {
    drawer::drawer_collapse(&app, runtime.inner())
}

/// 切换边缘细条与透明水滴悬停预览区。
#[tauri::command]
pub fn drawer_set_peek(
    app: AppHandle,
    runtime: State<'_, SharedDesktopRuntime>,
    peeking: bool,
) -> Result<(), String> {
    drawer::drawer_set_peek(&app, runtime.inner(), peeking)
}

/// 切换快捷抽屉固定态。
#[tauri::command]
pub fn drawer_set_pinned(
    app: AppHandle,
    runtime: State<'_, SharedDesktopRuntime>,
    pinned: bool,
) -> Result<DrawerStateDto, String> {
    drawer::drawer_set_pinned(&app, runtime.inner(), pinned)
}

/// 切换快捷抽屉停靠边（`"left"` 或 `"right"`）。
#[tauri::command]
pub fn drawer_set_dock_side(
    app: AppHandle,
    runtime: State<'_, SharedDesktopRuntime>,
    side: String,
) -> Result<DrawerStateDto, String> {
    drawer::drawer_set_dock_side(&app, runtime.inner(), &side)
}

/// 开始指针捕获跨屏拖动快捷浮窗。
#[tauri::command]
pub fn drawer_drag_start(
    app: AppHandle,
    anchor_x: Option<f64>,
    anchor_y: Option<f64>,
) -> Result<(), String> {
    drawer::drawer_drag_start(&app, anchor_x, anchor_y)
}

/// 逐帧更新快捷浮窗跨屏拖动位置并推送磁吸强度。
#[tauri::command]
pub fn drawer_drag_move(app: AppHandle) -> Result<(), String> {
    drawer::drawer_drag_move(&app)
}

/// 结束快捷浮窗拖动并执行边缘磁吸贴齐或自由悬浮落位。
#[tauri::command]
pub fn drawer_drag_end(
    app: AppHandle,
    runtime: State<'_, SharedDesktopRuntime>,
) -> Result<DrawerStateDto, String> {
    drawer::drawer_drag_end(&app, runtime.inner())
}

/// 开始四边/四角缩放快捷浮窗。
#[tauri::command]
pub fn drawer_resize_start(
    app: AppHandle,
    runtime: State<'_, SharedDesktopRuntime>,
    edge: String,
) -> Result<(), String> {
    drawer::drawer_resize_start(&app, runtime.inner(), &edge)
}

/// 逐帧更新快捷浮窗缩放尺寸。
#[tauri::command]
pub fn drawer_resize_move(app: AppHandle) -> Result<DrawerSizeDto, String> {
    drawer::drawer_resize_move(&app)
}

/// 结束缩放并持久化最终快捷浮窗尺寸。
#[tauri::command]
pub fn drawer_resize_end(
    app: AppHandle,
    runtime: State<'_, SharedDesktopRuntime>,
) -> Result<DesktopSettingsView, String> {
    drawer::drawer_resize_end(&app, runtime.inner())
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

/// 提交配对 6 位核对码（SAS）人工确认决定（`approved = true` 放行入组，`false` 拒绝配对）。
#[tauri::command]
pub fn respond_pairing_confirmation(
    bridge: State<'_, Arc<DesktopBridge>>,
    session_id: String,
    approved: bool,
) -> Result<(), String> {
    bridge.respond_pairing_confirmation(&session_id, approved)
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
        Ok(parse_picked_file_paths(&text))
    }

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        // 显式禁用 UTF-8 BOM，防止首条返回路径头部混入 U+FEFF 导致文件打开失败。
        let ps = r#"[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false); Add-Type -AssemblyName System.Windows.Forms; $d = New-Object System.Windows.Forms.OpenFileDialog; $d.Title = '选择要加密发送的文件或照片'; $d.Multiselect = $true; if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { $d.FileNames -join "`n" }"#;
        let output = std::process::Command::new("powershell")
            .args(["-NoProfile", "-STA", "-Command", ps])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("无法拉起 Windows 文件选择框: {e}"))?;
        if !output.status.success() {
            return Ok(Vec::new());
        }
        let text = String::from_utf8_lossy(&output.stdout);
        Ok(parse_picked_file_paths(&text))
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
        Ok(parse_picked_file_paths(&text))
    }
}

/// 解析原生文件选择器标准输出（自动剥离 UTF-8 BOM `\u{feff}` 与首尾空白）。
fn parse_picked_file_paths(raw: &str) -> Vec<PathBuf> {
    raw.lines()
        .map(|l| l.trim().trim_start_matches('\u{feff}').trim())
        .filter(|l| !l.is_empty())
        .map(PathBuf::from)
        .collect()
}

/// 构造 Windows `explorer.exe` 安全 `/select` 原始参数串（兼容含空格与逗号的路径，并去除 `\\?\` 前缀）。
#[cfg(any(target_os = "windows", test))]
fn format_windows_explorer_select_arg(path: &std::path::Path) -> String {
    let raw = path.to_string_lossy();
    let clean = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    let escaped = clean.replace('"', "");
    format!("/select,\"{escaped}\"")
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
        use std::os::windows::process::CommandExt;
        let raw_arg = format_windows_explorer_select_arg(path);
        let _ = std::process::Command::new("explorer.exe")
            .raw_arg(raw_arg)
            .spawn();
    }
    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    {
        if let Some(parent) = path.parent() {
            let _ = std::process::Command::new("xdg-open").arg(parent).spawn();
        }
    }
}

/// 使用系统默认浏览器打开经过校验的 HTTP/HTTPS URL（Windows 使用原生 `ShellExecuteW`，彻底杜绝 `cmd /C start` 注入与 `&` 截断）。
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
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

        let operation: Vec<u16> = "open\0".encode_utf16().collect();
        let wide_url: Vec<u16> = url.encode_utf16().chain(std::iter::once(0)).collect();
        let rc = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                operation.as_ptr(),
                wide_url.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            )
        };
        if (rc as isize) <= 32 {
            return Err(format!("打开浏览器失败（Win32 错误码 {}）", rc as isize));
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_picked_file_paths_strips_utf8_bom_and_blank_lines() {
        let raw = "\u{feff}C:\\Users\\Alice\\a,b c.pdf\r\n\n  \u{feff}D:\\照片\\测试.png  \r\n";
        let paths = parse_picked_file_paths(raw);
        assert_eq!(
            paths,
            vec![
                PathBuf::from(r"C:\Users\Alice\a,b c.pdf"),
                PathBuf::from(r"D:\照片\测试.png"),
            ]
        );
    }

    #[test]
    fn format_windows_explorer_select_handles_commas_spaces_and_unc_prefix() {
        let p = std::path::Path::new(r"\\?\C:\Users\Alice\a, b\report.pdf");
        assert_eq!(
            format_windows_explorer_select_arg(p),
            r#"/select,"C:\Users\Alice\a, b\report.pdf""#
        );
    }

    #[test]
    fn open_link_rejects_non_http_and_control_characters() {
        assert!(open_link_in_browser("file:///etc/passwd".to_string()).is_err());
        assert!(open_link_in_browser("javascript:alert(1)".to_string()).is_err());
        assert!(open_link_in_browser("https://example.com/a\nb".to_string()).is_err());
    }
}
