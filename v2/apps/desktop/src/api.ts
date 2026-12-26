/**
 * ZClip v2 桌面端 IPC 通信封装模块。
 *
 * 统一封装 `@tauri-apps/api/core` 的 `invoke` 与事件订阅，
 * 在脱离 Tauri 宿主（纯浏览器预览）时提供清晰提示与安全降级，避免未捕获异常崩溃。
 */
import { invoke } from '@tauri-apps/api/core';
import { listen, type UnlistenFn } from '@tauri-apps/api/event';

/** 剪贴板内容类型枚举（与 Rust `ContentKind` 协议对齐）。 */
export type ContentKind = 'text' | 'link' | 'image_png' | 'file';

/** 外观主题模式（跟随系统 / 浅色 / 深色）。 */
export type ThemeMode = 'system' | 'light' | 'dark';

/** 同步通道状态徽章枚举。 */
export type SyncChannelStatus = 'local_only' | 'lan_direct' | 'p2p_direct' | 'relay';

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
  pinnedOnly?: boolean;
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
  pinned: boolean;
  imageWidth: number | null;
  imageHeight: number | null;
  fileCount: number;
  totalFileBytes: number;
  primaryFileName: string | null;
  filesReadyLocally: boolean;
}

/** 历史分页查询返回结构。 */
export interface HistoryPageDto {
  items: HistorySummaryDto[];
  nextCursor: HistoryCursorDto | null;
}

/** 共享文件条目明细。 */
export interface FileItemDetailDto {
  relativeName: string;
  mimeType: string;
  sizeBytes: number;
  chunkCount: number;
}

/** 单条历史完整详情（按需解密加载，PNG 图片或照片缩略图在此转为 data URL）。 */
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
  pinned: boolean;
  files: FileItemDetailDto[];
  totalFileBytes: number;
  filesReadyLocally: boolean;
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
  activeRoute: string;
}

/** 待存续成员补充认可的并发冲突隔离成员条目。 */
export interface QuarantinedMemberDto {
  membershipId: string;
  deviceShortId: string;
  displayName: string;
  inviterShortId: string;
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
  quarantinedMembers: QuarantinedMemberDto[];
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

/** 本地加密库与文件分块仓磁盘占用统计。 */
export interface CacheUsageDto {
  sqliteBytes: number;
  vaultBytes: number;
  totalBytes: number;
  historyCount: number;
}

/** 清理过期历史与孤立加密分块的结果。 */
export interface PruneResultDto {
  removedHistory: number;
  removedChunks: number;
  vaultBytesAfter: number;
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
  autoStart: boolean;
  notificationsEnabled: boolean;
  excludedApps: string[];
  maxHistoryItems: number;
  maxHistoryDays: number;
  maxCacheMb: number;
  p2pEnabled: boolean;
  stunServers: string[];
  autoDownloadRelayFileMb: number;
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
  autoStart?: boolean;
  notificationsEnabled?: boolean;
  excludedApps?: string[];
  maxHistoryItems?: number;
  maxHistoryDays?: number;
  maxCacheMb?: number;
  p2pEnabled?: boolean;
  stunServers?: string[];
  autoDownloadRelayFileMb?: number;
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

/** 局域网/跨网配对邀请码响应 DTO（含离线二维码 SVG）。 */
export interface LanPairingInviteDto {
  mode: 'lan' | 'relay';
  inviteCode: string;
  shortCode: string;
  qrSvg: string;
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

/** 流式文件分块下载实时进度事件 DTO。 */
export interface TransferProgressDto {
  eventId: string;
  completedChunks: number;
  totalChunks: number;
  bytesDone: number;
  totalBytes: number;
  done: boolean;
  error: string | null;
}

/** NAT / P2P / 通道与缓存诊断快照 DTO。 */
export interface NetworkDiagnosticsDto {
  lanListenPort: number | null;
  p2pEnabled: boolean;
  p2pLocalUdpAddr: string | null;
  p2pExternalAddr: string | null;
  natKind: string;
  p2pConnectedPeers: number;
  p2pPunchAttempts: number;
  p2pPunchSuccesses: number;
  relayConfigured: boolean;
  relayWsConnected: boolean;
  cacheUsage: CacheUsageDto;
}

/** 6 位核对码（SAS）人工入组确认请求事件 DTO。 */
export interface PairingConfirmRequestDto {
  sessionId: string;
  mode: 'lan' | 'relay';
  peerName: string;
  peerDeviceShortId: string;
  verificationCode: string;
  expiresAtMs: number;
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

/** 设置或取消单条历史收藏置顶状态。 */
export async function setHistoryPinned(eventId: string, pinned: boolean): Promise<boolean> {
  return callTauri<boolean>('set_history_pinned', { eventId, pinned });
}

/** 删除单条历史记录。 */
export async function deleteHistoryItem(eventId: string): Promise<boolean> {
  return callTauri<boolean>('delete_history_item', { eventId });
}

/** 清空本地历史记录（默认保留收藏项）。 */
export async function clearHistory(keepPinned = true): Promise<number> {
  return callTauri<number>('clear_history', { keepPinned });
}

/** 立即执行过期历史裁剪与孤立加密分块垃圾回收。 */
export async function pruneHistoryNow(): Promise<PruneResultDto> {
  return callTauri<PruneResultDto>('prune_history_now');
}

/** 查询当前本地加密库与密文仓磁盘占用。 */
export async function getCacheUsage(): Promise<CacheUsageDto> {
  return callTauri<CacheUsageDto>('get_cache_usage');
}

/** 通过路径列表发送文件或照片（用于原生拖拽落点）。 */
export async function sendFiles(paths: string[]): Promise<HistorySummaryDto> {
  return callTauri<HistorySummaryDto>('send_files', { paths });
}

/** 打开系统原生多文件选择器并立即加密发送。 */
export async function pickFilesAndSend(): Promise<HistorySummaryDto | null> {
  return callTauri<HistorySummaryDto | null>('pick_files_and_send');
}

/** 按需流式下载指定跨网或局域网文件事件的全部加密分块。 */
export async function downloadHistoryFiles(eventId: string): Promise<number> {
  return callTauri<number>('download_history_files', { eventId });
}

/** 将已下载文件解密保存到下载目录并在文件管理器中定位。 */
export async function saveAndRevealHistoryFiles(eventId: string): Promise<string[]> {
  return callTauri<string[]>('save_and_reveal_history_files', { eventId });
}

/** 使用系统默认浏览器安全打开 HTTP/HTTPS 链接。 */
export async function openLinkInBrowser(url: string): Promise<void> {
  return callTauri<void>('open_link_in_browser', { url });
}

/** 切换同步暂停或恢复状态。 */
export async function setSyncPaused(paused: boolean): Promise<RuntimeSummaryDto> {
  return callTauri<RuntimeSummaryDto>('set_sync_paused', { paused });
}

/** 手动添加一条测试/演示剪贴板记录。 */
export async function addDemoItem(request: DemoClipboardRequest): Promise<HistorySummaryDto> {
  return callTauri<HistorySummaryDto>('add_demo_item', { request });
}

/** 查询当前同步设备组、逐设备通道路由与隔离成员列表。 */
export async function getDeviceGroupInfo(): Promise<DeviceGroupInfoDto> {
  return callTauri<DeviceGroupInfoDto>('get_device_group_info');
}

/** 审批认可并发冲突中处于隔离态的新成员。 */
export async function approveQuarantinedMember(
  membershipId: string,
): Promise<DeviceGroupInfoDto> {
  return callTauri<DeviceGroupInfoDto>('approve_quarantined_member', { membershipId });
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

/** 列出 mDNS 发现到的附近未配对候选设备。 */
export async function listNearbyDevices(): Promise<NearbyDeviceDto[]> {
  return callTauri<NearbyDeviceDto[]>('list_nearby_devices');
}

/** 开启限时 5 分钟局域网配对邀请窗口并生成邀请码与二维码。 */
export async function createLanPairingInvite(): Promise<LanPairingInviteDto> {
  return callTauri<LanPairingInviteDto>('create_lan_pairing_invite');
}

/** 取消当前待使用的局域网配对邀请。 */
export async function cancelLanPairingInvite(): Promise<void> {
  return callTauri<void>('cancel_lan_pairing_invite');
}

/** 开启限时 5 分钟互联网跨网配对邀请窗口并生成 `zclip-relay://` 与二维码。 */
export async function createRelayPairingInvite(): Promise<LanPairingInviteDto> {
  return callTauri<LanPairingInviteDto>('create_relay_pairing_invite');
}

/** 取消当前等待中的跨网配对引导任务。 */
export async function cancelRelayPairingInvite(): Promise<void> {
  return callTauri<void>('cancel_relay_pairing_invite');
}

/** 粘贴局域网或跨网邀请码并完成端到端加密双签入组。 */
export async function joinByPairingCode(
  inviteCode: string,
  relayPassword?: string,
): Promise<DeviceGroupInfoDto> {
  return callTauri<DeviceGroupInfoDto>('join_by_pairing_code', {
    inviteCode,
    relayPassword: relayPassword || null,
  });
}

/** 提交配对 6 位核对码（SAS）人工确认决定（允许或拒绝）。 */
export async function respondPairingConfirmation(
  sessionId: string,
  approved: boolean,
): Promise<void> {
  return callTauri<void>('respond_pairing_confirmation', {
    sessionId,
    approved,
  });
}

/** 手动立即触发出站投递与远程离线补收。 */
export async function triggerSyncNow(): Promise<SyncNowResultDto> {
  return callTauri<SyncNowResultDto>('trigger_sync_now');
}

/** 测试当前保存的远程中转服务器地址与连接密码。 */
export async function testRelayConnection(): Promise<RelayTestResultDto> {
  return callTauri<RelayTestResultDto>('test_relay_connection');
}

/** 获取局域网、NAT 类型、P2P 统计、中转与缓存占用诊断信息。 */
export async function getNetworkDiagnostics(): Promise<NetworkDiagnosticsDto> {
  return callTauri<NetworkDiagnosticsDto>('get_network_diagnostics');
}

/** 手动执行一轮 STUN / 中转 UDP 地址反射探测。 */
export async function probeNatNow(): Promise<NetworkDiagnosticsDto> {
  return callTauri<NetworkDiagnosticsDto>('probe_nat_now');
}

/** 手动向非局域网同步组成员发起一轮 QUIC P2P UDP 打洞。 */
export async function triggerP2pPunchAll(): Promise<number> {
  return callTauri<number>('trigger_p2p_punch_all');
}

/** 订阅后端推送的轻量状态变更事件。 */
export async function subscribeStateChanged(handler: () => void): Promise<UnlistenFn> {
  if (!isTauriRuntime()) {
    return () => {};
  }
  return listen('zclip://state-changed', () => handler());
}

/** 订阅快捷浮窗唤出事件。 */
export async function subscribeQuickShown(
  handler: (payload: QuickShownPayload) => void,
): Promise<UnlistenFn> {
  if (!isTauriRuntime()) {
    return () => {};
  }
  return listen<QuickShownPayload>('zclip://quick-shown', (event) => handler(event.payload));
}

/** 订阅流式文件分块传输进度事件。 */
export async function subscribeTransferProgress(
  handler: (payload: TransferProgressDto) => void,
): Promise<UnlistenFn> {
  if (!isTauriRuntime()) {
    return () => {};
  }
  return listen<TransferProgressDto>('zclip://transfer-progress', (event) =>
    handler(event.payload),
  );
}

/** 订阅主窗口原生文件拖拽悬停事件。 */
export async function subscribeFilesDragHover(
  handler: (hovering: boolean) => void,
): Promise<UnlistenFn> {
  if (!isTauriRuntime()) {
    return () => {};
  }
  return listen<boolean>('zclip://files-drag-hover', (event) => handler(event.payload));
}

/** 订阅主窗口原生文件拖拽松手事件。 */
export async function subscribeFilesDropped(
  handler: (paths: string[]) => void,
): Promise<UnlistenFn> {
  if (!isTauriRuntime()) {
    return () => {};
  }
  return listen<string[]>('zclip://files-dropped', (event) => handler(event.payload));
}

/** 订阅后端发起的 6 位核对码（SAS）人工入组确认请求事件。 */
export async function subscribePairingConfirmRequest(
  handler: (req: PairingConfirmRequestDto) => void,
): Promise<UnlistenFn> {
  if (!isTauriRuntime()) {
    return () => {};
  }
  return listen<PairingConfirmRequestDto>('zclip://pairing-confirm-request', (event) =>
    handler(event.payload),
  );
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
    case 'file':
      return '文件';
  }
}

/** 将同步通道状态格式化为中文徽章文案。 */
export function formatChannelLabel(status: SyncChannelStatus): string {
  switch (status) {
    case 'local_only':
      return '仅本机';
    case 'lan_direct':
      return '局域网直连';
    case 'p2p_direct':
      return 'P2P 直连';
    case 'relay':
      return '中转传输';
  }
}

/** 将逐设备活跃路由标识格式化为中文标签。 */
export function formatRouteLabel(route: string): string {
  switch (route) {
    case 'self':
      return '本机';
    case 'lan':
      return '局域网直连';
    case 'p2p':
      return 'P2P 打洞直连';
    case 'relay':
      return '中转在线';
    default:
      return '离线 / 待连';
  }
}

/** 将 NAT 分类代码格式化为中文可读说明。 */
export function formatNatKindLabel(kind: string): string {
  switch (kind) {
    case 'open':
      return '公网直达（极易直连）';
    case 'full_cone':
      return '全锥形 NAT（易打洞）';
    case 'restricted_cone':
      return '受限锥形 NAT（可同时打洞）';
    case 'symmetric':
      return '对称 NAT（自动回退中转）';
    default:
      return '尚未探测';
  }
}

/** 将字节数格式化为简洁可读单位（B / KB / MB / GB）。 */
export function formatHumanBytes(bytes: number): string {
  if (bytes >= 1024 * 1024 * 1024) {
    return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  }
  if (bytes >= 1024 * 1024) {
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }
  if (bytes >= 1024) {
    return `${(bytes / 1024).toFixed(1)} KB`;
  }
  return `${bytes} B`;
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
