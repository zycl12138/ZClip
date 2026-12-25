/**
 * ZClip v2 桌面端 IPC 通信封装模块。
 *
 * 统一封装 `@tauri-apps/api/core` 的 `invoke` 与事件订阅，
 * 在脱离 Tauri 宿主（纯浏览器预览）时提供清晰提示与安全降级，避免未捕获异常崩溃。
 */
import { invoke } from '@tauri-apps/api/core';
import { listen, type UnlistenFn } from '@tauri-apps/api/event';

/** 剪贴板内容类型枚举（与 Rust `ContentKind` 协议对齐）。 */
export type ContentKind = 'text' | 'link' | 'image_png';

/** 外观主题模式（跟随系统 / 浅色 / 深色）。 */
export type ThemeMode = 'system' | 'light' | 'dark';

/** 同步通道状态徽章枚举。 */
export type SyncChannelStatus = 'local_only' | 'lan_direct' | 'relay';

/** 快捷浮窗智能休眠策略（与 Rust `QuickWindowSleepMode` 序列化结构一致）。 */
export type QuickWindowSleepMode =
  | { mode: 'immediate' }
  | { mode: 'after_idle_secs'; secs: number }
  | { mode: 'keep_warm' };

/** 历史分页续扫游标。 */
export interface HistoryCursorDto {
  createdAtMs: number;
  eventId: string;
}

/** 历史分页查询入参。 */
export interface HistoryQueryRequest {
  kind?: ContentKind | null;
  keyword?: string | null;
  cursor?: HistoryCursorDto | null;
  limit?: number;
}

/** 历史列表轻量摘要条目（不含图片原始字节）。 */
export interface HistorySummaryDto {
  eventId: string;
  createdAtMs: number;
  kind: ContentKind;
  previewSummary: string;
  sourceDeviceShortId: string;
  isLocal: boolean;
  isStartup: boolean;
  isBackfill: boolean;
  imageWidth: number | null;
  imageHeight: number | null;
}

/** 历史分页查询返回结构。 */
export interface HistoryPageDto {
  items: HistorySummaryDto[];
  nextCursor: HistoryCursorDto | null;
}

/** 单条历史完整详情（按需解密加载，PNG 图片在此转为 data URL）。 */
export interface HistoryDetailDto {
  eventId: string;
  createdAtMs: number;
  kind: ContentKind;
  text: string | null;
  imageDataUrl: string | null;
  imageWidth: number | null;
  imageHeight: number | null;
  sourceDeviceShortId: string;
  isLocal: boolean;
  isStartup: boolean;
  isBackfill: boolean;
}

/** 单次串行复制执行结果。 */
export interface CopyItemResultDto {
  requestId: number;
  eventId: string;
  windowGeneration: number;
  ok: boolean;
  error: string | null;
}

/** 同步组平等成员条目。 */
export interface GroupMemberDto {
  membershipId: string;
  deviceShortId: string;
  displayName: string;
  isSelf: boolean;
}

/** 设备组与远程中转配置总览。 */
export interface DeviceGroupInfoDto {
  deviceName: string;
  deviceShortId: string;
  selfMembershipId: string;
  groupShortId: string;
  channelStatus: SyncChannelStatus;
  members: GroupMemberDto[];
  quarantinedCount: number;
  relayServerUrl: string | null;
  hasRelayPassword: boolean;
}

/** 主窗与快捷浮窗生命周期摘要。 */
export interface WindowStateSummary {
  mainWindowExists: boolean;
  quickWindowExists: boolean;
  quickVisible: boolean;
  quickPinned: boolean;
  quickGeneration: number;
  sleepArmed: boolean;
  sleepMode: QuickWindowSleepMode;
}

/** 桌面核心运行时总览。 */
export interface RuntimeSummaryDto {
  deviceName: string;
  deviceShortId: string;
  paused: boolean;
  historyCount: number;
  pairedDeviceCount: number;
  channelStatus: SyncChannelStatus;
  windowState: WindowStateSummary;
}

/** 脱敏桌面偏好设置视图（不包含中转连接密码明文）。 */
export interface DesktopSettingsView {
  deviceName: string;
  theme: ThemeMode;
  glassEnabled: boolean;
  quickShortcut: string;
  quickPinned: boolean;
  quickSleepSecs: number;
  sleepMode: QuickWindowSleepMode;
  relayServerUrl: string | null;
  hasRelayPassword: boolean;
}

/** 更新桌面偏好设置请求体。 */
export interface UpdateSettingsRequest {
  deviceName?: string;
  theme?: ThemeMode;
  glassEnabled?: boolean;
  quickShortcut?: string;
  quickPinned?: boolean;
  sleepMode?: QuickWindowSleepMode;
  relayServerUrl?: string;
  relayPassword?: string;
  clearRelayPassword?: boolean;
}

/** 手动添加测试/演示剪贴板事件入参。 */
export interface DemoClipboardRequest {
  kind?: ContentKind;
  text?: string;
}

/** 快捷浮窗唤出事件载荷。 */
export interface QuickShownPayload {
  generation: number;
  pinned: boolean;
}

/** 判断当前页面是否运行在 Tauri 2 桌面宿主内。 */
export function isTauriRuntime(): boolean {
  return (
    typeof window !== 'undefined' &&
    Boolean((window as unknown as Record<string, unknown>).__TAURI_INTERNALS__)
  );
}

/** 统一执行 Tauri IPC 调用，在纯浏览器环境下给出可读错误。 */
async function callTauri<T>(command: string, args?: Record<string, unknown>): Promise<T> {
  if (!isTauriRuntime()) {
    throw new Error('当前处于纯浏览器预览模式，请在 ZClip 桌面应用中操作完整功能。');
  }
  return invoke<T>(command, args);
}

/** 读取桌面运行时总览。 */
export async function getRuntimeSummary(): Promise<RuntimeSummaryDto> {
  return callTauri<RuntimeSummaryDto>('get_runtime_summary');
}

/** 分页查询加密历史摘要列表。 */
export async function queryHistory(request: HistoryQueryRequest): Promise<HistoryPageDto> {
  return callTauri<HistoryPageDto>('query_history', { request });
}

/** 按需读取单条历史完整详情。 */
export async function getHistoryDetail(eventId: string): Promise<HistoryDetailDto | null> {
  return callTauri<HistoryDetailDto | null>('get_history_detail', { eventId });
}

/** 通过有界串行队列复制指定条目。 */
export async function copyHistoryItem(
  eventId: string,
  windowGeneration: number,
): Promise<CopyItemResultDto> {
  return callTauri<CopyItemResultDto>('copy_history_item', {
    eventId,
    windowGeneration,
  });
}

/** 删除单条历史记录。 */
export async function deleteHistoryItem(eventId: string): Promise<boolean> {
  return callTauri<boolean>('delete_history_item', { eventId });
}

/** 清空全部本地历史记录。 */
export async function clearHistory(): Promise<number> {
  return callTauri<number>('clear_history');
}

/** 切换同步暂停或恢复状态。 */
export async function setSyncPaused(paused: boolean): Promise<RuntimeSummaryDto> {
  return callTauri<RuntimeSummaryDto>('set_sync_paused', { paused });
}

/** 手动添加一条测试/演示剪贴板记录。 */
export async function addDemoItem(request: DemoClipboardRequest): Promise<HistorySummaryDto> {
  return callTauri<HistorySummaryDto>('add_demo_item', { request });
}

/** 查询当前同步设备组与中转通道总览。 */
export async function getDeviceGroupInfo(): Promise<DeviceGroupInfoDto> {
  return callTauri<DeviceGroupInfoDto>('get_device_group_info');
}

/** 移除设备组中的指定对端设备。 */
export async function removeGroupMember(membershipId: string): Promise<DeviceGroupInfoDto> {
  return callTauri<DeviceGroupInfoDto>('remove_group_member', { membershipId });
}

/** 主动退出当前设备组（本地历史 100% 保留）。 */
export async function exitDeviceGroup(): Promise<DeviceGroupInfoDto> {
  return callTauri<DeviceGroupInfoDto>('exit_device_group');
}

/** 读取桌面偏好设置视图。 */
export async function getDesktopSettings(): Promise<DesktopSettingsView> {
  return callTauri<DesktopSettingsView>('get_desktop_settings');
}

/** 更新桌面偏好设置（快捷键支持失败自动回滚）。 */
export async function updateDesktopSettings(
  patch: UpdateSettingsRequest,
): Promise<DesktopSettingsView> {
  return callTauri<DesktopSettingsView>('update_desktop_settings', { patch });
}

/** 打开或聚焦主窗口。 */
export async function openMainWindow(): Promise<void> {
  return callTauri<void>('open_main_window');
}

/** 切换快捷浮窗显隐。 */
export async function toggleQuickWindow(): Promise<void> {
  return callTauri<void>('toggle_quick_window');
}

/** 切换快捷浮窗固定状态。 */
export async function setQuickPinned(pinned: boolean): Promise<WindowStateSummary> {
  return callTauri<WindowStateSummary>('set_quick_pinned', { pinned });
}

/** 显式关闭/隐藏快捷浮窗（Esc 或关闭按钮）。 */
export async function hideQuickWindow(): Promise<void> {
  return callTauri<void>('hide_quick_window_cmd');
}

/** 快捷浮窗复制完成后请求按代次隐藏。 */
export async function hideQuickAfterCopy(windowGeneration: number): Promise<void> {
  return callTauri<void>('hide_quick_after_copy', { windowGeneration });
}

/** 局域网配对邀请码响应 DTO。 */
export interface LanPairingInviteDto {
  inviteCode: string;
  shortCode: string;
  addrs: string[];
  expiresAtMs: number;
}

/** mDNS 发现到的附近局域网未配对候选设备 DTO。 */
export interface NearbyDeviceDto {
  serviceName: string;
  deviceFingerprint: string;
  addresses: string[];
}

/** 远程中转服务器连通性检测结果 DTO。 */
export interface RelayTestResultDto {
  ok: boolean;
  message: string;
}

/** 手工触发立即同步的汇总结果 DTO。 */
export interface SyncNowResultDto {
  delivered: number;
  stagedOnServer: number;
  backfilled: number;
}

/** 列出 mDNS 发现到的附近未配对候选设备。 */
export async function listNearbyDevices(): Promise<NearbyDeviceDto[]> {
  return callTauri<NearbyDeviceDto[]>('list_nearby_devices');
}

/** 开启限时 5 分钟局域网配对邀请窗口并生成邀请码。 */
export async function createLanPairingInvite(): Promise<LanPairingInviteDto> {
  return callTauri<LanPairingInviteDto>('create_lan_pairing_invite');
}

/** 取消当前待使用的局域网配对邀请。 */
export async function cancelLanPairingInvite(): Promise<void> {
  return callTauri<void>('cancel_lan_pairing_invite');
}

/** 粘贴对方局域网邀请码并完成 TLS 1.3 双签入组。 */
export async function joinByPairingCode(inviteCode: string): Promise<DeviceGroupInfoDto> {
  return callTauri<DeviceGroupInfoDto>('join_by_pairing_code', { inviteCode });
}

/** 手动立即触发出站投递与远程离线补收。 */
export async function triggerSyncNow(): Promise<SyncNowResultDto> {
  return callTauri<SyncNowResultDto>('trigger_sync_now');
}

/** 测试当前保存的远程中转服务器地址与连接密码。 */
export async function testRelayConnection(): Promise<RelayTestResultDto> {
  return callTauri<RelayTestResultDto>('test_relay_connection');
}

/** 订阅后端推送的轻量状态变更事件（纯浏览器模式下返回空解绑函数）。 */
export async function subscribeStateChanged(handler: () => void): Promise<UnlistenFn> {
  if (!isTauriRuntime()) {
    return () => {};
  }
  return listen('zclip://state-changed', () => handler());
}

/** 订阅快捷浮窗唤出事件，用于更新展示代次与重新聚焦搜索框。 */
export async function subscribeQuickShown(
  handler: (payload: QuickShownPayload) => void,
): Promise<UnlistenFn> {
  if (!isTauriRuntime()) {
    return () => {};
  }
  return listen<QuickShownPayload>('zclip://quick-shown', (event) => handler(event.payload));
}

/** 将内容类型格式化为简洁中文标签。 */
export function formatContentKindLabel(kind: ContentKind): string {
  switch (kind) {
    case 'text':
      return '文本';
    case 'link':
      return '链接';
    case 'image_png':
      return '图片';
  }
}

/** 将同步通道状态格式化为中文徽章文案。 */
export function formatChannelLabel(status: SyncChannelStatus): string {
  switch (status) {
    case 'local_only':
      return '仅本机';
    case 'lan_direct':
      return '局域网直连';
    case 'relay':
      return '中转传输';
  }
}

/** 将 Unix 毫秒时间戳格式化为简洁本地时间。 */
export function formatTimestamp(ms: number): string {
  const date = new Date(ms);
  const now = new Date();
  const hh = String(date.getHours()).padStart(2, '0');
  const mm = String(date.getMinutes()).padStart(2, '0');
  const ss = String(date.getSeconds()).padStart(2, '0');

  const sameDay =
    date.getFullYear() === now.getFullYear() &&
    date.getMonth() === now.getMonth() &&
    date.getDate() === now.getDate();

  if (sameDay) {
    return `${hh}:${mm}:${ss}`;
  }
  const month = String(date.getMonth() + 1).padStart(2, '0');
  const day = String(date.getDate()).padStart(2, '0');
  return `${month}-${day} ${hh}:${mm}`;
}

/** 安全提取未知错误对象的可读文案。 */
export function toErrorMessage(err: unknown): string {
  if (err instanceof Error) {
    return err.message;
  }
  if (typeof err === 'string') {
    return err;
  }
  return '操作失败，请稍后重试';
}
