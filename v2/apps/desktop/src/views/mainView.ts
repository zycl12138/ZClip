/**
 * ZClip v2 主窗口视图模块（`#/main`）。
 *
 * 架构与性能要点：
 * - 采用持久骨架（侧边栏 + 顶栏 + 独立提示条层 + 可滚动工作区 + 独立拖拽层 + 独立弹窗层），
 *   彻底消除整页 `container.replaceChildren()` 导致的表单清空、中文 IME 组词中断、滚动回顶与进度重绘风暴；
 * - 历史页保持搜索栏持久不销毁，仅局部重绘列表区域并自动保存/恢复滚动位置；
 *   后台状态刷新保留已加载分页长度（上限 300 条防内存膨胀）；
 * - 流式文件下载进度按 ~100ms 节流就地更新对应卡片 `[data-progress-event-id]`，
 *   失败展示错误提示并在短暂延迟后清理失效进度项；
 * - 设备页与设置页表单输入在用户编辑或聚焦期间受保护，后台事件仅增量更新只读指标与成员/路由状态；
 * - 离线二维码通过 `DOMParser` 安全解析并剥离危险节点与 `on*` 属性，杜绝 XSS；
 * - 支持 6 位核对码（SAS）人工入组确认弹窗与邀请有效期每秒局部倒计时；
 * - 返回 `teardown()` 清理全部 Tauri 事件订阅与定时器。
 */
import type { UnlistenFn } from '@tauri-apps/api/event';
import {
  approveQuarantinedMember,
  cancelLanPairingInvite,
  cancelRelayPairingInvite,
  clearHistory,
  copyHistoryItem,
  createLanPairingInvite,
  createRelayPairingInvite,
  deleteHistoryItem,
  downloadHistoryFiles,
  exitDeviceGroup,
  formatChannelLabel,
  formatContentKindLabel,
  formatHumanBytes,
  formatNatKindLabel,
  formatRouteLabel,
  formatTimestamp,
  getCacheUsage,
  getDesktopSettings,
  getDeviceGroupInfo,
  getHistoryDetail,
  getNetworkDiagnostics,
  getRuntimeSummary,
  isTauriRuntime,
  joinByPairingCode,
  listNearbyDevices,
  openLinkInBrowser,
  pickFilesAndSend,
  probeNatNow,
  pruneHistoryNow,
  queryHistory,
  removeGroupMember,
  respondPairingConfirmation,
  saveAndRevealHistoryFiles,
  sendFiles,
  setHistoryPinned,
  setSyncPaused,
  subscribeFilesDragHover,
  subscribeFilesDropped,
  subscribePairingConfirmRequest,
  subscribeStateChanged,
  subscribeTransferProgress,
  testRelayConnection,
  toErrorMessage,
  toggleQuickWindow,
  triggerP2pPunchAll,
  triggerSyncNow,
  updateDesktopSettings,
  type CacheUsageDto,
  type ContentKind,
  type DesktopSettingsView,
  type DeviceGroupInfoDto,
  type HistoryCursorDto,
  type HistoryDetailDto,
  type HistorySummaryDto,
  type LanPairingInviteDto,
  type NearbyDeviceDto,
  type NetworkDiagnosticsDto,
  type PairingConfirmRequestDto,
  type QuickWindowSleepMode,
  type RuntimeSummaryDto,
  type ThemeMode,
  type TransferProgressDto,
} from '../api';

type MainTab = 'history' | 'devices' | 'settings';

interface NoticeBanner {
  tone: 'info' | 'success' | 'error';
  text: string;
}

interface ConfirmDialogState {
  title: string;
  message: string;
  confirmLabel: string;
  secondaryLabel?: string;
  onSecondary?: () => Promise<void>;
  onConfirm: () => Promise<void>;
}

const HISTORY_PAGE_SIZE = 30;
const HISTORY_MAX_LOADED = 300;
const PROGRESS_THROTTLE_MS = 100;
const PROGRESS_ERROR_CLEANUP_MS = 4000;
const MIN_CACHE_MB = 64;
const MAX_CACHE_MB = 10240;

/** 将剩余秒数格式化为 `mm:ss` 倒计时文案。 */
function formatCountdown(remainingSecs: number): string {
  const safe = Math.max(0, Math.ceil(remainingSecs));
  const mins = Math.floor(safe / 60);
  const secs = safe % 60;
  return `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
}

/** 安全解析离线二维码 SVG，阻断潜在 `<script>`、`<foreignObject>` 与内联 `on*` 事件注入。 */
function parseSafeQrSvg(rawSvg: string): SVGSVGElement | null {
  if (!rawSvg.trim()) {
    return null;
  }
  const doc = new DOMParser().parseFromString(rawSvg, 'image/svg+xml');
  if (doc.querySelector('parsererror')) {
    return null;
  }
  const root = doc.documentElement;
  if (!root || root.tagName.toLowerCase() !== 'svg') {
    return null;
  }

  const forbiddenTags = new Set(['script', 'foreignobject', 'iframe', 'object', 'embed', 'style']);
  const sanitizeElement = (el: Element): void => {
    for (const attr of Array.from(el.attributes)) {
      const name = attr.name.toLowerCase();
      const val = attr.value.trim().toLowerCase();
      if (
        name.startsWith('on') ||
        name === 'style' ||
        ((name === 'href' || name === 'xlink:href') && val.startsWith('javascript:'))
      ) {
        el.removeAttribute(attr.name);
      }
    }
    for (const child of Array.from(el.children)) {
      if (forbiddenTags.has(child.tagName.toLowerCase())) {
        child.remove();
      } else {
        sanitizeElement(child);
      }
    }
  };

  sanitizeElement(root);
  return document.importNode(root, true) as unknown as SVGSVGElement;
}

/** 构造通用简洁拨动开关（以当前 `ariaChecked` 为准，支持就地同步状态）。 */
function buildSwitch(
  checked: boolean,
  onToggle: (next: boolean) => void,
): HTMLButtonElement {
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.role = 'switch';
  updateSwitchState(btn, checked);
  const knob = document.createElement('span');
  knob.className = 'switch-knob';
  btn.append(knob);
  btn.addEventListener('click', () => {
    const current = btn.ariaChecked === 'true';
    onToggle(!current);
  });
  return btn;
}

/** 就地更新拨动开关的视觉与无障碍选中态。 */
function updateSwitchState(btn: HTMLButtonElement, checked: boolean): void {
  btn.ariaChecked = String(checked);
  btn.className = `switch-btn${checked ? ' on' : ''}`;
}

/** 按 `data-*` 属性精确查找元素，避免特殊字符破坏 CSS 选择器。 */
function findElementByDataset(
  root: ParentNode,
  selector: string,
  datasetKey: string,
  expectedValue: string,
): HTMLElement | null {
  const nodes = root.querySelectorAll<HTMLElement>(selector);
  for (const node of nodes) {
    if (node.dataset[datasetKey] === expectedValue) {
      return node;
    }
  }
  return null;
}

/** 挂载主窗口视图到目标容器，并返回完整清理函数。 */
export function mountMainView(
  container: HTMLElement,
  applyAppearance: (theme: ThemeMode, glassEnabled: boolean) => void,
): () => void {
  let disposed = false;
  let activeTab: MainTab = 'history';
  let summary: RuntimeSummaryDto | null = null;
  let settings: DesktopSettingsView | null = null;
  let deviceGroup: DeviceGroupInfoDto | null = null;
  let diagnostics: NetworkDiagnosticsDto | null = null;
  let cacheUsage: CacheUsageDto | null = null;

  // 历史页状态
  let filterKind: ContentKind | null = null;
  let pinnedOnly = false;
  let keyword = '';
  let historyItems: HistorySummaryDto[] = [];
  let nextCursor: HistoryCursorDto | null = null;
  let historyLoading = false;
  let dragHovering = false;
  let copiedEventId: string | null = null;
  let copiedTimer: number | null = null;
  let searchDebounceTimer: number | null = null;
  let searchSeq = 0;

  // 流式传输进度与 100ms 节流队列
  const transferProgressMap = new Map<string, TransferProgressDto>();
  const dirtyProgressEventIds = new Set<string>();
  const progressCleanupTimers = new Map<string, number>();
  let progressFlushTimer: number | null = null;
  let lastProgressFlushAt = 0;

  // 详情弹窗、二次确认弹窗与 6 位核对码（SAS）人工确认弹窗状态
  let previewDetail: HistoryDetailDto | null = null;
  let previewLoading = false;
  let confirmDialog: ConfirmDialogState | null = null;
  let pairingConfirmReq: PairingConfirmRequestDto | null = null;
  let pairingConfirmBusy = false;
  let pairingConfirmTimer: number | null = null;

  // 设备页配对与诊断状态
  let activeInvite: LanPairingInviteDto | null = null;
  let inviteCountdownTimer: number | null = null;
  let nearbyDevices: NearbyDeviceDto[] = [];
  let pairingBusy = false;
  let diagBusy = false;

  // 顶部独立提示条状态
  let notice: NoticeBanner | null = null;
  let noticeTimer: number | null = null;

  // 统一记录后端事件反注册函数
  const unlisteners: UnlistenFn[] = [];

  /** 安全注册后端事件监听，若组件已卸载则立即释放。 */
  function registerUnlisten(promise: Promise<UnlistenFn>): void {
    void promise
      .then((unlisten) => {
        if (disposed) {
          unlisten();
        } else {
          unlisteners.push(unlisten);
        }
      })
      .catch(() => {
        // 忽略非宿主环境或窗口已销毁时的注册异常。
      });
  }

  /** 清理指定事件的失败进度自动清除定时器。 */
  function clearProgressCleanupTimer(eventId: string): void {
    const timer = progressCleanupTimers.get(eventId);
    if (timer !== undefined) {
      window.clearTimeout(timer);
      progressCleanupTimers.delete(eventId);
    }
  }

  // ==================== 持久骨架 DOM ====================
  container.replaceChildren();

  const shell = document.createElement('div');
  shell.className = 'main-shell';

  // 持久左侧栏
  const aside = document.createElement('aside');
  aside.className = 'sidebar';
  const sidebarTop = document.createElement('div');

  const brandRow = document.createElement('div');
  brandRow.className = 'brand-row';
  const brandMark = document.createElement('div');
  brandMark.className = 'brand-mark';
  brandMark.textContent = 'Z';
  const brandText = document.createElement('div');
  const brandTitle = document.createElement('div');
  brandTitle.className = 'brand-title';
  brandTitle.textContent = 'ZClip';
  const brandSub = document.createElement('div');
  brandSub.className = 'brand-sub';
  brandSub.textContent = 'v2 轻量桌面端';
  brandText.append(brandTitle, brandSub);
  brandRow.append(brandMark, brandText);

  const nav = document.createElement('nav');
  nav.className = 'nav-list';
  const navButtons = new Map<MainTab, HTMLButtonElement>();
  const navCounts = new Map<MainTab, HTMLSpanElement>();
  const navDefs: Array<{ id: MainTab; label: string; hasCount: boolean }> = [
    { id: 'history', label: '历史', hasCount: true },
    { id: 'devices', label: '设备', hasCount: true },
    { id: 'settings', label: '设置', hasCount: false },
  ];
  for (const def of navDefs) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'nav-item';
    const labelSpan = document.createElement('span');
    labelSpan.textContent = def.label;
    btn.append(labelSpan);
    if (def.hasCount) {
      const countSpan = document.createElement('span');
      countSpan.className = 'nav-count';
      btn.append(countSpan);
      navCounts.set(def.id, countSpan);
    }
    btn.addEventListener('click', () => {
      if (activeTab === def.id) {
        return;
      }
      activeTab = def.id;
      mountActiveTab();
      syncChrome();
      void refreshCurrentTab(false);
    });
    navButtons.set(def.id, btn);
    nav.append(btn);
  }
  sidebarTop.append(brandRow, nav);

  const sidebarFooter = document.createElement('div');
  sidebarFooter.className = 'sidebar-footer';

  const quickBtn = document.createElement('button');
  quickBtn.type = 'button';
  quickBtn.className = 'btn btn-sm';
  quickBtn.textContent = '呼出快捷浮窗';
  quickBtn.addEventListener('click', () => {
    void toggleQuickWindow().catch((err) => showNotice('error', toErrorMessage(err)));
  });

  const statusRow = document.createElement('div');
  statusRow.className = 'sync-status-row';
  const indicator = document.createElement('div');
  indicator.className = 'status-indicator';
  const statusDot = document.createElement('span');
  statusDot.className = 'status-dot';
  const statusText = document.createElement('span');
  statusText.textContent = '运行中';
  indicator.append(statusDot, statusText);

  const pauseBtn = document.createElement('button');
  pauseBtn.type = 'button';
  pauseBtn.className = 'btn btn-ghost btn-sm';
  pauseBtn.textContent = '暂停';
  pauseBtn.disabled = !isTauriRuntime();
  pauseBtn.addEventListener('click', () => {
    void handleTogglePause();
  });

  statusRow.append(indicator, pauseBtn);
  sidebarFooter.append(quickBtn, statusRow);
  aside.append(sidebarTop, sidebarFooter);

  // 持久右侧主工作区
  const workspace = document.createElement('main');
  workspace.className = 'workspace';

  const workspaceHeader = document.createElement('header');
  workspaceHeader.className = 'workspace-header';
  const workspaceTitle = document.createElement('h1');
  workspaceTitle.className = 'workspace-title';
  const headerRight = document.createElement('div');
  headerRight.className = 'history-meta';
  const headerChannelBadge = document.createElement('span');
  headerChannelBadge.className = 'badge hidden';
  headerRight.append(headerChannelBadge);
  workspaceHeader.append(workspaceTitle, headerRight);

  // 独立持久提示条层：显示或自动消失时仅局部更新，绝不触发整页重绘或滚动跳动。
  const noticeHost = document.createElement('div');
  noticeHost.className = 'notice-host';

  const workspaceBody = document.createElement('div');
  workspaceBody.className = 'workspace-body';

  if (!isTauriRuntime()) {
    const previewBanner = document.createElement('div');
    previewBanner.className = 'banner banner-info';
    previewBanner.textContent =
      '当前为纯浏览器静态预览模式；运行 ZClip 桌面应用即可使用本地加密库、P2P 打洞与文件流式共享。';
    workspaceBody.append(previewBanner);
  }

  const tabHost = document.createElement('div');
  tabHost.className = 'tab-host';
  workspaceBody.append(tabHost);

  workspace.append(workspaceHeader, noticeHost, workspaceBody);
  shell.append(aside, workspace);

  // 独立拖拽遮罩层与独立弹窗层
  const dragOverlayHost = document.createElement('div');
  dragOverlayHost.className = 'overlay-host';
  const modalHost = document.createElement('div');
  modalHost.className = 'modal-host';

  container.append(shell, dragOverlayHost, modalHost);

  // 当前激活页局部控制器句柄
  interface HistoryTabHandles {
    syncToolbar: () => void;
    renderList: () => void;
    syncCopiedState: () => void;
    updateCardProgress: (eventId: string) => void;
  }

  interface DevicesTabHandles {
    patchReadOnly: () => void;
    renderInviteBox: () => void;
    updateInviteCountdownText: () => void;
    renderNearbyDevices: () => void;
  }

  interface SettingsTabHandles {
    patchReadOnly: () => void;
  }

  let historyHandles: HistoryTabHandles | null = null;
  let devicesHandles: DevicesTabHandles | null = null;
  let settingsHandles: SettingsTabHandles | null = null;

  /** 仅局部渲染顶部提示条，绝不触发整页重建。 */
  function renderNoticeHost(): void {
    noticeHost.replaceChildren();
    if (!notice) {
      return;
    }
    const banner = document.createElement('div');
    banner.className = `banner banner-${notice.tone} notice-banner`;
    banner.textContent = notice.text;
    noticeHost.append(banner);
  }

  /** 显示瞬时操作反馈横幅（3.8 秒自动消失，仅局部更新 `noticeHost`）。 */
  function showNotice(tone: NoticeBanner['tone'], text: string): void {
    if (disposed) {
      return;
    }
    notice = { tone, text };
    renderNoticeHost();
    if (noticeTimer !== null) {
      window.clearTimeout(noticeTimer);
    }
    noticeTimer = window.setTimeout(() => {
      noticeTimer = null;
      if (disposed) {
        return;
      }
      notice = null;
      renderNoticeHost();
    }, 3800);
  }

  /** 局部同步侧边栏计数、通道徽章、暂停状态与顶栏标题。 */
  function syncChrome(): void {
    brandSub.textContent = summary ? summary.deviceShortId : 'v2 轻量桌面端';
    for (const [id, btn] of navButtons) {
      btn.className = `nav-item${activeTab === id ? ' active' : ''}`;
    }
    const historyCountEl = navCounts.get('history');
    if (historyCountEl) {
      historyCountEl.textContent = summary ? String(summary.historyCount) : '';
    }
    const devicesCountEl = navCounts.get('devices');
    if (devicesCountEl) {
      devicesCountEl.textContent = summary ? String(summary.pairedDeviceCount + 1) : '';
    }

    const paused = Boolean(summary?.paused);
    statusDot.className = `status-dot${paused ? ' paused' : ''}`;
    statusText.textContent = paused ? '已暂停' : '运行中';
    pauseBtn.textContent = paused ? '恢复' : '暂停';
    pauseBtn.disabled = !isTauriRuntime();

    workspaceTitle.textContent =
      activeTab === 'history'
        ? '剪贴板与文件历史'
        : activeTab === 'devices'
          ? '设备、P2P 与同步通道'
          : '桌面端设置';

    if (summary) {
      headerChannelBadge.className = 'badge';
      headerChannelBadge.textContent = formatChannelLabel(summary.channelStatus);
    } else {
      headerChannelBadge.className = 'badge hidden';
      headerChannelBadge.textContent = '';
    }
  }

  /** 局部切换原生文件拖拽提示遮罩层。 */
  function renderDragOverlay(): void {
    dragOverlayHost.replaceChildren();
    if (!dragHovering) {
      return;
    }
    const overlay = document.createElement('div');
    overlay.className = 'drop-overlay';
    const card = document.createElement('div');
    card.className = 'drop-overlay-card';
    card.textContent = '松手即可流式端到端加密发送文件 / 照片至同步组（直连支持 500 MiB）';
    overlay.append(card);
    dragOverlayHost.append(overlay);
  }

  // ==================== 邀请有效期每秒局部倒计时 ====================

  /** 停止邀请过期倒计时定时器。 */
  function stopInviteCountdown(): void {
    if (inviteCountdownTimer !== null) {
      window.clearInterval(inviteCountdownTimer);
      inviteCountdownTimer = null;
    }
  }

  /** 刷新或清理过期的配对邀请（每秒仅更新倒计时文本，不重绘整页）。 */
  function tickInviteCountdown(): void {
    if (disposed || !activeInvite) {
      stopInviteCountdown();
      return;
    }
    const remainingSecs = Math.ceil((activeInvite.expiresAtMs - Date.now()) / 1000);
    if (remainingSecs <= 0) {
      stopInviteCountdown();
      activeInvite = null;
      devicesHandles?.renderInviteBox();
      showNotice('info', '当前配对邀请已过期，已自动清理失效邀请码与二维码');
      return;
    }
    devicesHandles?.updateInviteCountdownText();
  }

  /** 设置当前活跃邀请并启动每秒局部倒计时。 */
  function setActiveInvite(invite: LanPairingInviteDto | null): void {
    stopInviteCountdown();
    activeInvite = invite;
    devicesHandles?.renderInviteBox();
    if (activeInvite) {
      tickInviteCountdown();
      if (activeInvite) {
        inviteCountdownTimer = window.setInterval(tickInviteCountdown, 1000);
      }
    }
  }

  // ==================== 6 位核对码（SAS）人工确认倒计时 ====================

  /** 停止 SAS 人工确认弹窗倒计时定时器。 */
  function stopPairingConfirmTimer(): void {
    if (pairingConfirmTimer !== null) {
      window.clearInterval(pairingConfirmTimer);
      pairingConfirmTimer = null;
    }
  }

  /** 每秒局部更新 SAS 确认弹窗的剩余倒计时并在超时后自动关闭。 */
  function tickPairingConfirmCountdown(): void {
    if (disposed || !pairingConfirmReq) {
      stopPairingConfirmTimer();
      return;
    }
    const remainingSecs = Math.ceil((pairingConfirmReq.expiresAtMs - Date.now()) / 1000);
    if (remainingSecs <= 0) {
      stopPairingConfirmTimer();
      const expiredPeer = pairingConfirmReq.peerName;
      pairingConfirmReq = null;
      pairingConfirmBusy = false;
      renderModals();
      showNotice('info', `与设备「${expiredPeer}」的配对核对已超时并自动关闭`);
      return;
    }
    const countdownEl = modalHost.querySelector<HTMLElement>('[data-pairing-confirm-countdown]');
    if (countdownEl) {
      countdownEl.textContent = `请在 ${formatCountdown(remainingSecs)} 内完成核对`;
    }
  }

  /** 打开 6 位核对码人工确认弹窗并启动超时倒计时。 */
  function openPairingConfirmModal(req: PairingConfirmRequestDto): void {
    stopPairingConfirmTimer();
    pairingConfirmReq = req;
    pairingConfirmBusy = false;
    renderModals();
    tickPairingConfirmCountdown();
    if (pairingConfirmReq) {
      pairingConfirmTimer = window.setInterval(tickPairingConfirmCountdown, 1000);
    }
  }

  // ==================== 数据拉取与业务操作 ====================

  /** 拉取运行态总览与设置，仅局部同步侧边栏、顶栏与设置页只读控件。 */
  async function loadCoreMeta(): Promise<void> {
    if (!isTauriRuntime()) {
      syncChrome();
      return;
    }
    try {
      const [rtSummary, rtSettings] = await Promise.all([
        getRuntimeSummary(),
        getDesktopSettings(),
      ]);
      if (disposed) {
        return;
      }
      summary = rtSummary;
      settings = rtSettings;
      applyAppearance(rtSettings.theme, rtSettings.glassEnabled);
      syncChrome();
      settingsHandles?.patchReadOnly();
    } catch (err) {
      if (!disposed) {
        showNotice('error', toErrorMessage(err));
      }
    }
  }

  /**
   * 按当前筛选条件与游标加载历史列表。
   *
   * - `preserveLimit` 为 `true` 时保留已加载条数上限（最高 300 条），避免后台刷新强制退回前 30 条；
   * - `silent` 为 `true` 时不在已有列表上闪「正在加密检索…」。
   */
  async function loadHistory(
    append: boolean,
    options?: { silent?: boolean; preserveLimit?: boolean },
  ): Promise<void> {
    if (!isTauriRuntime() || disposed) {
      historyHandles?.renderList();
      return;
    }

    if (append && historyItems.length >= HISTORY_MAX_LOADED) {
      nextCursor = null;
      historyHandles?.renderList();
      return;
    }

    const silent = options?.silent ?? false;
    const preserveLimit = options?.preserveLimit ?? false;
    const requestLimit = append
      ? Math.min(HISTORY_PAGE_SIZE, Math.max(1, HISTORY_MAX_LOADED - historyItems.length))
      : preserveLimit
        ? Math.min(HISTORY_MAX_LOADED, Math.max(HISTORY_PAGE_SIZE, historyItems.length))
        : HISTORY_PAGE_SIZE;

    const currentSeq = ++searchSeq;
    historyLoading = true;
    if (!silent || historyItems.length === 0 || append) {
      historyHandles?.renderList();
    }

    try {
      const page = await queryHistory({
        kind: filterKind,
        keyword: keyword.trim() || null,
        pinnedOnly,
        cursor: append ? nextCursor : null,
        limit: requestLimit,
      });
      if (disposed || currentSeq !== searchSeq) {
        return;
      }
      const merged = append ? [...historyItems, ...page.items] : page.items;
      historyItems = merged.slice(0, HISTORY_MAX_LOADED);
      nextCursor = historyItems.length >= HISTORY_MAX_LOADED ? null : page.nextCursor;
    } catch (err) {
      if (!disposed && currentSeq === searchSeq) {
        showNotice('error', toErrorMessage(err));
      }
    } finally {
      if (!disposed && currentSeq === searchSeq) {
        historyLoading = false;
        historyHandles?.syncToolbar();
        historyHandles?.renderList();
      }
    }
  }

  /** 加载设备组详情与 NAT/P2P 诊断信息，仅局部更新设备页只读区域。 */
  async function loadDeviceGroupAndDiag(): Promise<void> {
    if (!isTauriRuntime() || disposed) {
      return;
    }
    try {
      const [grp, diag] = await Promise.all([getDeviceGroupInfo(), getNetworkDiagnostics()]);
      if (disposed) {
        return;
      }
      deviceGroup = grp;
      diagnostics = diag;
      cacheUsage = diag.cacheUsage;
      devicesHandles?.patchReadOnly();
      settingsHandles?.patchReadOnly();
    } catch (err) {
      if (!disposed) {
        showNotice('error', toErrorMessage(err));
      }
    }
  }

  /** 加载本地磁盘缓存占用并局部更新设置页按钮文案。 */
  async function loadCacheStats(): Promise<void> {
    if (!isTauriRuntime() || disposed) {
      return;
    }
    try {
      const usage = await getCacheUsage();
      if (disposed) {
        return;
      }
      cacheUsage = usage;
      settingsHandles?.patchReadOnly();
    } catch {
      // 忽略瞬态读取错误。
    }
  }

  /** 刷新当前激活标签页所需数据（区分首次切页与后台静默事件刷新）。 */
  async function refreshCurrentTab(fromBackgroundEvent: boolean): Promise<void> {
    await loadCoreMeta();
    if (disposed) {
      return;
    }
    if (activeTab === 'history') {
      await loadHistory(false, {
        silent: fromBackgroundEvent,
        preserveLimit: fromBackgroundEvent,
      });
    } else if (activeTab === 'devices') {
      await loadDeviceGroupAndDiag();
    } else {
      await loadCacheStats();
      settingsHandles?.patchReadOnly();
    }
  }

  /** 触发单条历史串行复制并返回是否成功，仅就地切换卡片复制高亮态。 */
  async function handleCopyCard(eventId: string): Promise<boolean> {
    try {
      const res = await copyHistoryItem(eventId, 0);
      if (disposed) {
        return false;
      }
      if (res.ok) {
        copiedEventId = eventId;
        historyHandles?.syncCopiedState();
        if (copiedTimer !== null) {
          window.clearTimeout(copiedTimer);
        }
        copiedTimer = window.setTimeout(() => {
          copiedTimer = null;
          if (disposed) {
            return;
          }
          copiedEventId = null;
          historyHandles?.syncCopiedState();
        }, 1400);
        return true;
      }
      showNotice('error', res.error ?? '复制失败');
      return false;
    } catch (err) {
      if (!disposed) {
        showNotice('error', toErrorMessage(err));
      }
      return false;
    }
  }

  /** 按需加载单条完整历史详情并打开单纵向滚动预览弹窗。 */
  async function handleOpenPreview(eventId: string): Promise<void> {
    previewLoading = true;
    previewDetail = null;
    renderModals();
    try {
      const detail = await getHistoryDetail(eventId);
      if (disposed) {
        return;
      }
      if (!detail) {
        previewLoading = false;
        renderModals();
        showNotice('error', '该历史记录不存在或已被删除');
        return;
      }
      previewDetail = detail;
    } catch (err) {
      if (!disposed) {
        showNotice('error', toErrorMessage(err));
      }
    } finally {
      if (!disposed) {
        previewLoading = false;
        renderModals();
      }
    }
  }

  /** 切换单条历史的收藏置顶状态（保留当前滚动位置）。 */
  async function handleTogglePin(eventId: string, nextPinned: boolean): Promise<void> {
    try {
      const ok = await setHistoryPinned(eventId, nextPinned);
      if (disposed || !ok) {
        return;
      }
      historyItems = historyItems.map((it) =>
        it.eventId === eventId ? { ...it, pinned: nextPinned } : it,
      );
      if (pinnedOnly && !nextPinned) {
        historyItems = historyItems.filter((it) => it.eventId !== eventId);
      }
      if (previewDetail && previewDetail.eventId === eventId) {
        previewDetail = { ...previewDetail, pinned: nextPinned };
        renderModals();
      }
      historyHandles?.syncToolbar();
      historyHandles?.renderList();
      showNotice('info', nextPinned ? '已加入收藏（防自动清理）' : '已取消收藏');
    } catch (err) {
      if (!disposed) {
        showNotice('error', toErrorMessage(err));
      }
    }
  }

  /** 删除单条历史并同步清理对应的文件传输进度缓存。 */
  async function handleDeleteItem(eventId: string): Promise<void> {
    try {
      const deleted = await deleteHistoryItem(eventId);
      if (disposed || !deleted) {
        return;
      }
      clearProgressCleanupTimer(eventId);
      transferProgressMap.delete(eventId);
      dirtyProgressEventIds.delete(eventId);
      historyItems = historyItems.filter((item) => item.eventId !== eventId);
      if (previewDetail?.eventId === eventId) {
        previewDetail = null;
        renderModals();
      }
      historyHandles?.syncToolbar();
      historyHandles?.renderList();
      await loadCoreMeta();
    } catch (err) {
      if (!disposed) {
        showNotice('error', toErrorMessage(err));
      }
    }
  }

  /** 触发按需下载跨网文件分块。 */
  async function handleDownloadFiles(eventId: string): Promise<void> {
    try {
      showNotice('info', '开始流式拉取加密文件分块…');
      await downloadHistoryFiles(eventId);
      if (disposed) {
        return;
      }
      clearProgressCleanupTimer(eventId);
      transferProgressMap.delete(eventId);
      historyHandles?.updateCardProgress(eventId);
      await loadHistory(false, { silent: true, preserveLimit: true });
      if (previewDetail?.eventId === eventId) {
        previewDetail = await getHistoryDetail(eventId);
        renderModals();
      }
      showNotice('success', '文件已下载并完成端到端 SHA-256 完整性校验');
    } catch (err) {
      if (!disposed) {
        showNotice('error', toErrorMessage(err));
      }
    }
  }

  /** 将已下载文件保存到下载目录并在文件管理器中定位。 */
  async function handleSaveAndReveal(eventId: string): Promise<void> {
    try {
      const paths = await saveAndRevealHistoryFiles(eventId);
      if (!disposed) {
        showNotice('success', `已还原保存 ${paths.length} 个文件并在文件管理器中定位`);
      }
    } catch (err) {
      if (!disposed) {
        showNotice('error', toErrorMessage(err));
      }
    }
  }

  /** 通过系统文件选择器发送本地文件或照片。 */
  async function handlePickAndSendFiles(): Promise<void> {
    try {
      const res = await pickFilesAndSend();
      if (disposed || !res) {
        return;
      }
      await loadCoreMeta();
      await loadHistory(false, { silent: true, preserveLimit: true });
      showNotice('success', `已流式加密发送：${res.previewSummary}`);
    } catch (err) {
      if (!disposed) {
        showNotice('error', toErrorMessage(err));
      }
    }
  }

  /** 切换同步暂停/恢复，仅局部同步侧边栏与设置页开关。 */
  async function handleTogglePause(): Promise<void> {
    if (!summary) {
      return;
    }
    try {
      summary = await setSyncPaused(!summary.paused);
      if (disposed) {
        return;
      }
      syncChrome();
      settingsHandles?.patchReadOnly();
      showNotice('info', summary.paused ? '已暂停剪贴板同步' : '已恢复剪贴板同步');
    } catch (err) {
      if (!disposed) {
        showNotice('error', toErrorMessage(err));
      }
    }
  }

  /** 按 ~100ms 节流将缓存的进度变更就地写入对应卡片 DOM。 */
  function flushDirtyProgressUpdates(): void {
    progressFlushTimer = null;
    if (disposed) {
      return;
    }
    lastProgressFlushAt = Date.now();
    const ids = Array.from(dirtyProgressEventIds);
    dirtyProgressEventIds.clear();
    for (const eventId of ids) {
      historyHandles?.updateCardProgress(eventId);
    }
  }

  /** 调度进度条就地刷新（满足间隔时立即刷新，否则合并到 100ms 窗口末）。 */
  function scheduleProgressFlush(eventId: string, immediate = false): void {
    dirtyProgressEventIds.add(eventId);
    if (immediate) {
      if (progressFlushTimer !== null) {
        window.clearTimeout(progressFlushTimer);
        progressFlushTimer = null;
      }
      flushDirtyProgressUpdates();
      return;
    }
    const elapsed = Date.now() - lastProgressFlushAt;
    if (elapsed >= PROGRESS_THROTTLE_MS && progressFlushTimer === null) {
      flushDirtyProgressUpdates();
      return;
    }
    if (progressFlushTimer === null) {
      const delay = Math.max(16, PROGRESS_THROTTLE_MS - elapsed);
      progressFlushTimer = window.setTimeout(flushDirtyProgressUpdates, delay);
    }
  }

  // ==================== 历史页（持久搜索栏 + 局部列表重绘） ====================

  /** 挂载历史页：保持工具栏与搜索框持久不销毁，仅局部重绘列表区域。 */
  function mountHistoryTab(): HistoryTabHandles {
    const root = document.createElement('div');

    const toolbar = document.createElement('div');
    toolbar.className = 'toolbar';

    const pillGroup = document.createElement('div');
    pillGroup.className = 'pill-group';
    const filters: Array<{ label: string; kind: ContentKind | null; pinned: boolean }> = [
      { label: '全部', kind: null, pinned: false },
      { label: '★ 收藏', kind: null, pinned: true },
      { label: '文本', kind: 'text', pinned: false },
      { label: '链接', kind: 'link', pinned: false },
      { label: '图片', kind: 'image_png', pinned: false },
      { label: '文件', kind: 'file', pinned: false },
    ];
    const pillButtons: Array<{
      btn: HTMLButtonElement;
      kind: ContentKind | null;
      pinned: boolean;
    }> = [];
    for (const f of filters) {
      const pill = document.createElement('button');
      pill.type = 'button';
      pill.className = 'pill';
      pill.textContent = f.label;
      pill.addEventListener('click', () => {
        filterKind = f.kind;
        pinnedOnly = f.pinned;
        syncToolbar();
        void loadHistory(false, { silent: false, preserveLimit: false });
      });
      pillButtons.push({ btn: pill, kind: f.kind, pinned: f.pinned });
      pillGroup.append(pill);
    }

    // 持久搜索框：在历史页期间绝不被销毁，彻底保护中文 IME 组词与光标位置。
    const searchInput = document.createElement('input');
    searchInput.type = 'search';
    searchInput.className = 'input search-box';
    searchInput.placeholder = '搜索历史内容、文件名或链接…';
    searchInput.value = keyword;
    searchInput.addEventListener('input', () => {
      keyword = searchInput.value;
      if (searchDebounceTimer !== null) {
        window.clearTimeout(searchDebounceTimer);
      }
      searchDebounceTimer = window.setTimeout(() => {
        searchDebounceTimer = null;
        void loadHistory(false, { silent: true, preserveLimit: false });
      }, 200);
    });

    const sendFileBtn = document.createElement('button');
    sendFileBtn.type = 'button';
    sendFileBtn.className = 'btn btn-primary btn-sm';
    sendFileBtn.textContent = '+ 发送文件/照片';
    sendFileBtn.disabled = !isTauriRuntime();
    sendFileBtn.addEventListener('click', () => {
      void handlePickAndSendFiles();
    });

    const clearBtn = document.createElement('button');
    clearBtn.type = 'button';
    clearBtn.className = 'btn btn-danger btn-sm';
    clearBtn.textContent = '清空历史';
    clearBtn.addEventListener('click', () => {
      confirmDialog = {
        title: '清空本地剪贴板历史？',
        message: '默认保留所有“★ 收藏”条目并自动回收孤立加密文件缓存；不影响设备配对关系。',
        confirmLabel: '清空未收藏项',
        secondaryLabel: '彻底清空全部',
        onConfirm: async () => {
          const cleared = await clearHistory(true);
          for (const item of historyItems) {
            if (!item.pinned) {
              clearProgressCleanupTimer(item.eventId);
              transferProgressMap.delete(item.eventId);
            }
          }
          await loadCoreMeta();
          await loadHistory(false, { silent: true, preserveLimit: false });
          showNotice('success', `已清空 ${cleared} 条未收藏历史（收藏项已保留）`);
        },
        onSecondary: async () => {
          const cleared = await clearHistory(false);
          for (const id of Array.from(progressCleanupTimers.keys())) {
            clearProgressCleanupTimer(id);
          }
          transferProgressMap.clear();
          historyItems = [];
          nextCursor = null;
          syncToolbar();
          renderList();
          await loadCoreMeta();
          showNotice('success', `已彻底清空全部 ${cleared} 条历史记录`);
        },
      };
      renderModals();
    });

    toolbar.append(pillGroup, searchInput, sendFileBtn, clearBtn);

    const listHost = document.createElement('div');
    listHost.className = 'history-content-host';

    root.append(toolbar, listHost);
    tabHost.append(root);

    /** 同步历史工具栏的筛选胶囊高亮与清空按钮状态。 */
    function syncToolbar(): void {
      for (const entry of pillButtons) {
        const active = filterKind === entry.kind && pinnedOnly === entry.pinned;
        entry.btn.className = `pill${active ? ' active' : ''}`;
      }
      clearBtn.disabled = !isTauriRuntime() || historyItems.length === 0;
    }

    /** 就地同步单条文件卡片的进度条数值、提示文案与下载按钮状态。 */
    function applyProgressDom(
      wrap: HTMLElement,
      progress: TransferProgressDto | undefined,
      dlBtn: HTMLButtonElement | null,
    ): void {
      const bar = wrap.querySelector<HTMLProgressElement>('progress.progress-bar');
      const lbl = wrap.querySelector<HTMLElement>('.progress-label');
      if (!progress || progress.done) {
        wrap.classList.add('hidden');
        if (bar) {
          bar.value = 0;
        }
        if (lbl) {
          lbl.textContent = '';
          lbl.className = 'progress-label';
        }
        if (dlBtn) {
          dlBtn.textContent = '下载文件';
          dlBtn.disabled = false;
        }
        return;
      }

      const pct =
        progress.totalChunks > 0
          ? Math.min(100, Math.round((progress.completedChunks / progress.totalChunks) * 100))
          : 0;
      wrap.classList.remove('hidden');
      if (bar) {
        bar.value = pct;
      }
      if (lbl) {
        lbl.className = progress.error ? 'progress-label progress-label-error' : 'progress-label';
        lbl.textContent = progress.error
          ? `下载失败：${progress.error}`
          : `流式加密分块传输：${progress.completedChunks}/${progress.totalChunks} (${pct}%)`;
      }
      if (dlBtn) {
        dlBtn.textContent = progress.error ? '重试下载' : '下载中…';
        dlBtn.disabled = !progress.error;
      }
    }

    /** 定位指定 `eventId` 的卡片并就地更新传输进度，不触发任何列表或页面重绘。 */
    function updateCardProgress(eventId: string): void {
      const wrap = findElementByDataset(
        listHost,
        '[data-progress-event-id]',
        'progressEventId',
        eventId,
      );
      if (!wrap) {
        return;
      }
      const dlBtn = findElementByDataset(
        listHost,
        '[data-download-event-id]',
        'downloadEventId',
        eventId,
      ) as HTMLButtonElement | null;
      applyProgressDom(wrap, transferProgressMap.get(eventId), dlBtn);
    }

    /** 就地更新历史卡片的「已复制」边框与徽章，避免整表重排。 */
    function syncCopiedState(): void {
      const cards = listHost.querySelectorAll<HTMLElement>('[data-card-event-id]');
      for (const card of cards) {
        const isCopied = copiedEventId !== null && card.dataset.cardEventId === copiedEventId;
        card.classList.toggle('copied', isCopied);
        const badge = card.querySelector<HTMLElement>('[data-copied-badge]');
        if (badge) {
          badge.classList.toggle('hidden', !isCopied);
        }
      }
    }

    /** 局部重绘历史列表并自动保存与恢复滚动条位置。 */
    function renderList(): void {
      const savedScrollTop = workspaceBody.scrollTop;
      listHost.replaceChildren();

      if (historyItems.length === 0) {
        const empty = document.createElement('div');
        empty.className = 'empty-state';
        empty.textContent = historyLoading
          ? '正在加密检索本地历史…'
          : pinnedOnly
            ? '暂无收藏置顶的条目，可点击卡片右上角星标收藏常用内容。'
            : keyword.trim()
              ? '没有匹配当前筛选条件的历史记录'
              : '复制任意文本、链接、截图或文件，或者直接拖拽文件到此窗口即可端到端加密共享。';
        listHost.append(empty);
        workspaceBody.scrollTop = savedScrollTop;
        return;
      }

      const list = document.createElement('div');
      list.className = 'history-list';

      for (const item of historyItems) {
        const isCopied = copiedEventId === item.eventId;
        const progress = transferProgressMap.get(item.eventId);

        const card = document.createElement('article');
        card.className = `history-card${isCopied ? ' copied' : ''}${item.pinned ? ' pinned' : ''}`;
        card.dataset.cardEventId = item.eventId;
        card.title =
          item.kind === 'file'
            ? item.filesReadyLocally
              ? '单击将已验证文件写入系统剪贴板'
              : '请先点击「下载文件」拉取跨网加密分块'
            : '单击复制该条目';
        card.addEventListener('click', () => {
          void handleCopyCard(item.eventId);
        });

        const topRow = document.createElement('div');
        topRow.className = 'history-card-top';

        const meta = document.createElement('div');
        meta.className = 'history-meta';

        const kindBadge = document.createElement('span');
        kindBadge.className = `badge${item.kind === 'file' ? ' badge-accent' : ''}`;
        kindBadge.textContent = formatContentKindLabel(item.kind);
        meta.append(kindBadge);

        if (item.kind === 'file') {
          const readyBadge = document.createElement('span');
          readyBadge.className = `badge ${item.filesReadyLocally ? 'badge-success' : 'badge-warning'}`;
          readyBadge.textContent = item.filesReadyLocally
            ? `已就绪 · ${formatHumanBytes(item.totalFileBytes)}`
            : `跨网待下载 · ${formatHumanBytes(item.totalFileBytes)}`;
          meta.append(readyBadge);
        }

        const copiedBadge = document.createElement('span');
        copiedBadge.className = `badge badge-success${isCopied ? '' : ' hidden'}`;
        copiedBadge.dataset.copiedBadge = 'true';
        copiedBadge.textContent = '已复制';
        meta.append(copiedBadge);

        const sourceSpan = document.createElement('span');
        sourceSpan.textContent = item.isLocal ? '本机' : `设备 ${item.sourceDeviceShortId}`;
        const timeSpan = document.createElement('span');
        timeSpan.textContent = formatTimestamp(item.createdAtMs);
        meta.append(sourceSpan, timeSpan);

        const actions = document.createElement('div');
        actions.className = 'history-actions';

        const pinBtn = document.createElement('button');
        pinBtn.type = 'button';
        pinBtn.className = `pin-btn${item.pinned ? ' active' : ''}`;
        pinBtn.title = item.pinned ? '取消收藏' : '收藏置顶（防自动清理）';
        pinBtn.textContent = item.pinned ? '★' : '☆';
        pinBtn.addEventListener('click', (e) => {
          e.stopPropagation();
          void handleTogglePin(item.eventId, !item.pinned);
        });
        actions.append(pinBtn);

        if (item.kind === 'link') {
          const openUrlBtn = document.createElement('button');
          openUrlBtn.type = 'button';
          openUrlBtn.className = 'btn btn-ghost btn-sm';
          openUrlBtn.textContent = '打开';
          openUrlBtn.addEventListener('click', (e) => {
            e.stopPropagation();
            void getHistoryDetail(item.eventId)
              .then((d) => {
                if (d?.text) {
                  return openLinkInBrowser(d.text);
                }
              })
              .catch((err) => showNotice('error', toErrorMessage(err)));
          });
          actions.append(openUrlBtn);
        }

        let dlBtnRef: HTMLButtonElement | null = null;
        if (item.kind === 'file') {
          if (!item.filesReadyLocally) {
            const dlBtn = document.createElement('button');
            dlBtn.type = 'button';
            dlBtn.className = 'btn btn-primary btn-sm';
            dlBtn.dataset.downloadEventId = item.eventId;
            dlBtn.textContent = '下载文件';
            dlBtn.addEventListener('click', (e) => {
              e.stopPropagation();
              void handleDownloadFiles(item.eventId);
            });
            dlBtnRef = dlBtn;
            actions.append(dlBtn);
          } else {
            const saveBtn = document.createElement('button');
            saveBtn.type = 'button';
            saveBtn.className = 'btn btn-ghost btn-sm';
            saveBtn.textContent = '保存并定位';
            saveBtn.addEventListener('click', (e) => {
              e.stopPropagation();
              void handleSaveAndReveal(item.eventId);
            });
            actions.append(saveBtn);
          }
        }

        const previewBtn = document.createElement('button');
        previewBtn.type = 'button';
        previewBtn.className = 'btn btn-ghost btn-sm';
        previewBtn.textContent = '详情';
        previewBtn.addEventListener('click', (e) => {
          e.stopPropagation();
          void handleOpenPreview(item.eventId);
        });

        const deleteBtn = document.createElement('button');
        deleteBtn.type = 'button';
        deleteBtn.className = 'btn btn-ghost btn-sm';
        deleteBtn.textContent = '删除';
        deleteBtn.addEventListener('click', (e) => {
          e.stopPropagation();
          void handleDeleteItem(item.eventId);
        });

        actions.append(previewBtn, deleteBtn);
        topRow.append(meta, actions);

        const preview = document.createElement('div');
        preview.className = 'history-preview';
        preview.textContent = item.previewSummary || '（空内容）';

        card.append(topRow, preview);

        if (item.kind === 'file') {
          const pWrap = document.createElement('div');
          pWrap.className = 'progress-wrap hidden';
          pWrap.dataset.progressEventId = item.eventId;
          const bar = document.createElement('progress');
          bar.className = 'progress-bar';
          bar.max = 100;
          bar.value = 0;
          const lbl = document.createElement('div');
          lbl.className = 'progress-label';
          pWrap.append(bar, lbl);
          applyProgressDom(pWrap, progress, dlBtnRef);
          card.append(pWrap);
        }

        list.append(card);
      }

      listHost.append(list);

      if (nextCursor && historyItems.length < HISTORY_MAX_LOADED) {
        const moreRow = document.createElement('div');
        moreRow.className = 'load-more-row';
        const moreBtn = document.createElement('button');
        moreBtn.type = 'button';
        moreBtn.className = 'btn';
        moreBtn.textContent = historyLoading ? '正在加载…' : '加载更多';
        moreBtn.disabled = historyLoading;
        moreBtn.addEventListener('click', () => {
          void loadHistory(true, { silent: false, preserveLimit: false });
        });
        moreRow.append(moreBtn);
        listHost.append(moreRow);
      } else if (historyItems.length >= HISTORY_MAX_LOADED) {
        const capHint = document.createElement('div');
        capHint.className = 'load-more-row list-cap-hint';
        capHint.textContent = `当前列表已展示上限 ${HISTORY_MAX_LOADED} 条，可通过顶部搜索框精确检索更早记录`;
        listHost.append(capHint);
      }

      workspaceBody.scrollTop = savedScrollTop;
    }

    syncToolbar();
    renderList();

    return {
      syncToolbar,
      renderList,
      syncCopiedState,
      updateCardProgress,
    };
  }

  // ==================== 设备页（表单受保护 + 只读区局部更新 + 安全二维码 + 倒计时） ====================

  /** 挂载设备页：表单控件仅构建一次，后台状态变更只局部刷新成员、通道与诊断信息。 */
  function mountDevicesTab(): DevicesTabHandles {
    const stack = document.createElement('div');
    stack.className = 'section-stack';
    let relayFormDirty = false;
    let renderedInviteCode: string | null = null;

    // 卡片 1：本机身份与通道状态
    const localCard = document.createElement('section');
    localCard.className = 'panel-card';

    const localHeader = document.createElement('div');
    localHeader.className = 'history-card-top';
    const localTitle = document.createElement('h3');
    localTitle.className = 'panel-title';
    localTitle.textContent = '本机身份与三层智能路由';

    const channelBadge = document.createElement('span');
    channelBadge.className = 'badge badge-warning';
    localHeader.append(localTitle, channelBadge);

    const localDesc = document.createElement('p');
    localDesc.className = 'panel-desc';
    localDesc.textContent =
      '每台设备独立持有 Ed25519/X25519 私钥，自动按「局域网直连 → QUIC P2P UDP 打洞 → 密文中转」逐目标择路，安全失败绝不降级。';

    const infoGrid = document.createElement('div');
    infoGrid.className = 'info-grid';
    const localValueEls: HTMLElement[] = [];
    for (const label of ['本机名称', '设备短码（脱敏）', '当前同步组短码']) {
      const cell = document.createElement('div');
      cell.className = 'info-cell';
      const lbl = document.createElement('div');
      lbl.className = 'info-label';
      lbl.textContent = label;
      const val = document.createElement('div');
      val.className = 'info-value';
      val.textContent = '—';
      localValueEls.push(val);
      cell.append(lbl, val);
      infoGrid.append(cell);
    }
    localCard.append(localHeader, localDesc, infoGrid);
    stack.append(localCard);

    // 卡片 2：无账号双模式配对（局域网 + 跨网 + 安全 SVG 二维码 + 倒计时）
    const pairCard = document.createElement('section');
    pairCard.className = 'panel-card';
    const pairHeader = document.createElement('div');
    pairHeader.className = 'panel-header-row';
    const pairTitle = document.createElement('h3');
    pairTitle.className = 'panel-title mb-0';
    pairTitle.textContent = '添加设备（局域网 / 互联网跨网双签配对）';

    const syncNowBtn = document.createElement('button');
    syncNowBtn.type = 'button';
    syncNowBtn.className = 'btn btn-sm';
    syncNowBtn.textContent = '立即同步';
    syncNowBtn.addEventListener('click', () => {
      void triggerSyncNow()
        .then(async (res) => {
          await loadCoreMeta();
          await loadDeviceGroupAndDiag();
          showNotice(
            'success',
            `同步完成：已送达 ${res.delivered}，服务端暂存 ${res.stagedOnServer}，补收 ${res.backfilled}`,
          );
        })
        .catch((err) => showNotice('error', toErrorMessage(err)));
    });
    pairHeader.append(pairTitle, syncNowBtn);

    const pairDesc = document.createElement('p');
    pairDesc.className = 'panel-desc';
    pairDesc.textContent =
      '局域网直接生成 zclip-lan://（零服务器依赖），异地跨网可生成 zclip-relay://（经自建中转端到端加密引导，5 分钟有效）。';

    const inviteRow = document.createElement('div');
    inviteRow.className = 'form-row flex-wrap mb-12';

    const genLanBtn = document.createElement('button');
    genLanBtn.type = 'button';
    genLanBtn.className = 'btn btn-primary btn-sm';
    genLanBtn.textContent = '生成局域网邀请码';
    genLanBtn.addEventListener('click', () => {
      void createLanPairingInvite()
        .then((inv) => {
          setActiveInvite(inv);
          showNotice('success', `已开启局域网配对，6 位核对码：${inv.shortCode}`);
        })
        .catch((err) => showNotice('error', toErrorMessage(err)));
    });

    const genRelayBtn = document.createElement('button');
    genRelayBtn.type = 'button';
    genRelayBtn.className = 'btn btn-sm';
    genRelayBtn.textContent = '生成跨网邀请码';
    genRelayBtn.addEventListener('click', () => {
      pairingBusy = true;
      patchReadOnly();
      void createRelayPairingInvite()
        .then((inv) => {
          setActiveInvite(inv);
          showNotice('success', `已开启跨网配对，6 位核对码：${inv.shortCode}`);
        })
        .catch((err) => showNotice('error', toErrorMessage(err)))
        .finally(() => {
          pairingBusy = false;
          patchReadOnly();
        });
    });

    const scanBtn = document.createElement('button');
    scanBtn.type = 'button';
    scanBtn.className = 'btn btn-sm';
    scanBtn.textContent = '扫描附近设备';
    scanBtn.disabled = !isTauriRuntime();
    scanBtn.addEventListener('click', () => {
      void listNearbyDevices()
        .then((list) => {
          nearbyDevices = list;
          renderNearbyDevices();
          showNotice(
            'info',
            list.length > 0
              ? `发现 ${list.length} 台附近未配对 ZClip 设备`
              : '暂未发现其他未配对局域网设备',
          );
        })
        .catch((err) => showNotice('error', toErrorMessage(err)));
    });

    inviteRow.append(genLanBtn, genRelayBtn, scanBtn);

    const inviteBoxHost = document.createElement('div');
    const nearbyListHost = document.createElement('div');

    // 持久加入表单：绝不随后台状态刷新重建或清空用户输入
    const joinForm = document.createElement('form');
    joinForm.className = 'form-group';
    const joinLabel = document.createElement('label');
    joinLabel.className = 'form-label';
    joinLabel.textContent = '加入已有设备组（粘贴 zclip-lan:// 或 zclip-relay:// 邀请码）';
    const joinRow = document.createElement('div');
    joinRow.className = 'form-row';
    const joinInput = document.createElement('input');
    joinInput.type = 'text';
    joinInput.className = 'input';
    joinInput.placeholder = '粘贴 zclip-lan://... 或 zclip-relay://...';
    const joinPwInput = document.createElement('input');
    joinPwInput.type = 'password';
    joinPwInput.className = 'input input-compact';
    joinPwInput.placeholder = '跨网连接密码（可选）';
    const joinBtn = document.createElement('button');
    joinBtn.type = 'submit';
    joinBtn.className = 'btn btn-primary btn-sm';
    joinRow.append(joinInput, joinPwInput, joinBtn);
    joinForm.append(joinLabel, joinRow);
    joinForm.addEventListener('submit', (e) => {
      e.preventDefault();
      const raw = joinInput.value.trim();
      if (!raw) {
        showNotice('error', '请先粘贴对方生成的配对邀请码');
        return;
      }
      pairingBusy = true;
      patchReadOnly();
      void joinByPairingCode(raw, joinPwInput.value.trim() || undefined)
        .then(async (updatedGroup) => {
          deviceGroup = updatedGroup;
          setActiveInvite(null);
          joinInput.value = '';
          joinPwInput.value = '';
          await loadCoreMeta();
          await loadDeviceGroupAndDiag();
          showNotice('success', '双签配对成功，已安全加入同步组');
        })
        .catch((err) => showNotice('error', toErrorMessage(err)))
        .finally(() => {
          pairingBusy = false;
          patchReadOnly();
        });
    });

    pairCard.append(pairHeader, pairDesc, inviteRow, inviteBoxHost, nearbyListHost, joinForm);
    stack.append(pairCard);

    // 卡片 2.5：并发冲突待审批隔离成员容器（按需显示）
    const quarantinedHost = document.createElement('div');
    stack.append(quarantinedHost);

    // 卡片 3：平等设备组成员列表
    const membersCard = document.createElement('section');
    membersCard.className = 'panel-card';
    const membersTitle = document.createElement('h3');
    membersTitle.className = 'panel-title';
    membersTitle.textContent = '同步组设备列表（平等成员模型）';
    const membersDesc = document.createElement('p');
    membersDesc.className = 'panel-desc';
    membersDesc.textContent =
      '组内所有有效设备平等拥有移除与退出权限，每台设备独立择路；退出同步组后本机历史 100% 保留。';

    const memberListHost = document.createElement('div');
    memberListHost.className = 'member-list';

    const exitBtn = document.createElement('button');
    exitBtn.type = 'button';
    exitBtn.className = 'btn btn-danger btn-sm';
    exitBtn.textContent = '退出当前设备组';
    exitBtn.disabled = !isTauriRuntime();
    exitBtn.addEventListener('click', () => {
      confirmDialog = {
        title: '确认退出当前设备组？',
        message: '本机将停止旧组全部同步任务并回到全新单机创世组，本地剪贴板历史会 100% 保留。',
        confirmLabel: '确认退组',
        onConfirm: async () => {
          deviceGroup = await exitDeviceGroup();
          await loadCoreMeta();
          patchReadOnly();
          showNotice('success', '已退出设备组并切换到全新单机模式');
        },
      };
      renderModals();
    });

    membersCard.append(membersTitle, membersDesc, memberListHost, exitBtn);
    stack.append(membersCard);

    // 卡片 4：NAT / P2P 打洞与网络实时诊断面板
    const diagCard = document.createElement('section');
    diagCard.className = 'panel-card';
    const diagHeader = document.createElement('div');
    diagHeader.className = 'panel-header-row';
    const diagTitle = document.createElement('h3');
    diagTitle.className = 'panel-title mb-0';
    diagTitle.textContent = 'NAT 类型与 QUIC P2P 打洞诊断';

    const diagBtns = document.createElement('div');
    diagBtns.className = 'form-row';
    const probeBtn = document.createElement('button');
    probeBtn.type = 'button';
    probeBtn.className = 'btn btn-sm';
    probeBtn.addEventListener('click', () => {
      diagBusy = true;
      patchReadOnly();
      void probeNatNow()
        .then((d) => {
          diagnostics = d;
          cacheUsage = d.cacheUsage;
          patchReadOnly();
          showNotice('success', `NAT 探测完成：${formatNatKindLabel(d.natKind)}`);
        })
        .catch((err) => showNotice('error', toErrorMessage(err)))
        .finally(() => {
          diagBusy = false;
          patchReadOnly();
        });
    });

    const punchBtn = document.createElement('button');
    punchBtn.type = 'button';
    punchBtn.className = 'btn btn-sm';
    punchBtn.textContent = '尝试 P2P 打洞';
    punchBtn.addEventListener('click', () => {
      diagBusy = true;
      patchReadOnly();
      void triggerP2pPunchAll()
        .then(async (okCount) => {
          await loadDeviceGroupAndDiag();
          showNotice(
            okCount > 0 ? 'success' : 'info',
            okCount > 0
              ? `成功与 ${okCount} 台设备建立 QUIC P2P 直连`
              : '暂未打通新直连（对称 NAT 或对端离线将自动走密文中转）',
          );
        })
        .catch((err) => showNotice('error', toErrorMessage(err)))
        .finally(() => {
          diagBusy = false;
          patchReadOnly();
        });
    });
    diagBtns.append(probeBtn, punchBtn);
    diagHeader.append(diagTitle, diagBtns);

    const diagGrid = document.createElement('div');
    diagGrid.className = 'info-grid';
    const diagValueEls: HTMLElement[] = [];
    for (const label of [
      'NAT 映射类型',
      '公网映射地址',
      '本地 UDP / TLS 端口',
      'P2P 直连设备 / 打洞统计',
      '中转 WS 状态',
      '本地加密存储总占用',
    ]) {
      const cell = document.createElement('div');
      cell.className = 'info-cell';
      const lbl = document.createElement('div');
      lbl.className = 'info-label';
      lbl.textContent = label;
      const val = document.createElement('div');
      val.className = 'info-value info-value-sm';
      val.textContent = '—';
      diagValueEls.push(val);
      cell.append(lbl, val);
      diagGrid.append(cell);
    }
    diagCard.append(diagHeader, diagGrid);
    stack.append(diagCard);

    // 卡片 5：远程自建密文中转服务器配置（持久表单，保护用户输入）
    const relayCard = document.createElement('section');
    relayCard.className = 'panel-card';
    const relayTitle = document.createElement('h3');
    relayTitle.className = 'panel-title';
    relayTitle.textContent = '远程自建密文中转与内置 STUN 服务器（可选）';
    const relayDesc = document.createElement('p');
    relayDesc.className = 'panel-desc';
    relayDesc.textContent =
      '局域网直连零依赖；配置同一个自建 zclip-server 地址即可同时提供跨网配对、UDP STUN 反射、P2P 打洞信令与离线密文中转。';

    const relayForm = document.createElement('form');

    const urlGroup = document.createElement('div');
    urlGroup.className = 'form-group';
    const urlLabel = document.createElement('label');
    urlLabel.className = 'form-label';
    urlLabel.textContent = '中转服务器地址';
    const urlInput = document.createElement('input');
    urlInput.type = 'text';
    urlInput.className = 'input';
    urlInput.placeholder = '例如 https://relay.example.com:8787（留空则仅用局域网）';
    urlInput.value = deviceGroup?.relayServerUrl ?? '';
    urlInput.addEventListener('input', () => {
      relayFormDirty = true;
    });
    urlGroup.append(urlLabel, urlInput);

    const pwGroup = document.createElement('div');
    pwGroup.className = 'form-group';
    const pwLabel = document.createElement('label');
    pwLabel.className = 'form-label';
    const pwInput = document.createElement('input');
    pwInput.type = 'password';
    pwInput.className = 'input';
    pwGroup.append(pwLabel, pwInput);

    const actionRow = document.createElement('div');
    actionRow.className = 'form-row';

    const saveRelayBtn = document.createElement('button');
    saveRelayBtn.type = 'submit';
    saveRelayBtn.className = 'btn btn-primary btn-sm';
    saveRelayBtn.textContent = '保存并热重连';
    saveRelayBtn.disabled = !isTauriRuntime();

    const testRelayBtn = document.createElement('button');
    testRelayBtn.type = 'button';
    testRelayBtn.className = 'btn btn-sm';
    testRelayBtn.textContent = '测试中转连通性';
    testRelayBtn.disabled = !isTauriRuntime();
    testRelayBtn.addEventListener('click', () => {
      void testRelayConnection()
        .then((res) => {
          showNotice(res.ok ? 'success' : 'error', res.message);
        })
        .catch((err) => showNotice('error', toErrorMessage(err)));
    });

    const clearPwBtn = document.createElement('button');
    clearPwBtn.type = 'button';
    clearPwBtn.className = 'btn btn-sm hidden';
    clearPwBtn.textContent = '清除已保存密码';
    clearPwBtn.addEventListener('click', () => {
      void updateDesktopSettings({ clearRelayPassword: true })
        .then(async (updated) => {
          settings = updated;
          await loadDeviceGroupAndDiag();
          showNotice('success', '已清除远程中转连接密码');
        })
        .catch((err) => showNotice('error', toErrorMessage(err)));
    });

    actionRow.append(saveRelayBtn, testRelayBtn, clearPwBtn);

    relayForm.addEventListener('submit', (e) => {
      e.preventDefault();
      void updateDesktopSettings({
        relayServerUrl: urlInput.value.trim(),
        relayPassword: pwInput.value.trim() || undefined,
      })
        .then(async (updated) => {
          settings = updated;
          relayFormDirty = false;
          pwInput.value = '';
          await loadDeviceGroupAndDiag();
          showNotice('success', '已加密保存中转配置并热重载通道与 NAT 探测');
        })
        .catch((err) => showNotice('error', toErrorMessage(err)));
    });

    relayForm.append(urlGroup, pwGroup, actionRow);
    relayCard.append(relayTitle, relayDesc, relayForm);
    stack.append(relayCard);

    tabHost.append(stack);

    /** 仅局部更新邀请有效期剩余倒计时文本。 */
    function updateInviteCountdownText(): void {
      if (!activeInvite) {
        return;
      }
      const el = inviteBoxHost.querySelector<HTMLElement>('[data-invite-countdown]');
      if (!el) {
        return;
      }
      const remainingSecs = Math.max(0, Math.ceil((activeInvite.expiresAtMs - Date.now()) / 1000));
      el.textContent = `剩余有效 ${formatCountdown(remainingSecs)}`;
    }

    /** 仅当 `activeInvite` 变更时更新二维码与邀请码展示区（采用 DOMParser 安全解析 SVG）。 */
    function renderInviteBox(): void {
      const nextCode = activeInvite?.inviteCode ?? null;
      if (nextCode === renderedInviteCode) {
        updateInviteCountdownText();
        return;
      }
      renderedInviteCode = nextCode;
      inviteBoxHost.replaceChildren();
      if (!activeInvite) {
        return;
      }

      const invite = activeInvite;
      const inviteBox = document.createElement('div');
      inviteBox.className = 'pairing-invite-box';

      if (invite.qrSvg) {
        const safeSvg = parseSafeQrSvg(invite.qrSvg);
        if (safeSvg) {
          const qrBox = document.createElement('div');
          qrBox.className = 'qr-box';
          qrBox.appendChild(safeSvg);
          inviteBox.append(qrBox);
        }
      }

      const metaCol = document.createElement('div');
      metaCol.className = 'pairing-invite-meta';

      const topInfo = document.createElement('div');
      topInfo.className = 'history-meta flex-wrap';
      const modeBadge = document.createElement('span');
      modeBadge.className = 'badge badge-accent';
      modeBadge.textContent = invite.mode === 'relay' ? '互联网跨网邀请' : '局域网直连邀请';

      const countdownBadge = document.createElement('span');
      countdownBadge.className = 'badge badge-warning invite-countdown';
      countdownBadge.dataset.inviteCountdown = 'true';

      const addrSpan = document.createElement('span');
      addrSpan.textContent = invite.addrs.join(', ');
      topInfo.append(modeBadge, countdownBadge, addrSpan);

      const sasRow = document.createElement('div');
      sasRow.className = 'sas-code';
      sasRow.textContent = invite.shortCode;

      const codeInput = document.createElement('input');
      codeInput.type = 'text';
      codeInput.className = 'input';
      codeInput.readOnly = true;
      codeInput.value = invite.inviteCode;
      codeInput.addEventListener('focus', () => codeInput.select());

      const btnRow = document.createElement('div');
      btnRow.className = 'form-row';
      const copyInvBtn = document.createElement('button');
      copyInvBtn.type = 'button';
      copyInvBtn.className = 'btn btn-primary btn-sm';
      copyInvBtn.textContent = '复制完整邀请码';
      copyInvBtn.addEventListener('click', () => {
        if (!activeInvite) {
          return;
        }
        void navigator.clipboard
          ?.writeText(activeInvite.inviteCode)
          .then(() => showNotice('success', '邀请码已复制，请粘贴到另一台设备的加入框'))
          .catch(() => showNotice('info', '请手动全选输入框内容复制'));
      });

      const cancelInvBtn = document.createElement('button');
      cancelInvBtn.type = 'button';
      cancelInvBtn.className = 'btn btn-ghost btn-sm';
      cancelInvBtn.textContent = '取消邀请';
      cancelInvBtn.addEventListener('click', () => {
        const isRelay = activeInvite?.mode === 'relay';
        void (isRelay ? cancelRelayPairingInvite() : cancelLanPairingInvite())
          .then(() => {
            setActiveInvite(null);
            showNotice('info', '已关闭当前配对邀请窗口');
          })
          .catch((err) => showNotice('error', toErrorMessage(err)));
      });

      btnRow.append(copyInvBtn, cancelInvBtn);
      metaCol.append(topInfo, sasRow, codeInput, btnRow);
      inviteBox.append(metaCol);
      inviteBoxHost.append(inviteBox);
      updateInviteCountdownText();
    }

    /** 局部更新附近局域网候选设备列表。 */
    function renderNearbyDevices(): void {
      nearbyListHost.replaceChildren();
      if (nearbyDevices.length === 0) {
        return;
      }
      const nearBox = document.createElement('div');
      nearBox.className = 'form-group';
      const nearLbl = document.createElement('div');
      nearLbl.className = 'form-label';
      nearLbl.textContent = `附近局域网候选设备（${nearbyDevices.length}）`;
      nearBox.append(nearLbl);
      for (const dev of nearbyDevices) {
        const row = document.createElement('div');
        row.className = 'member-row';
        row.textContent = `设备指纹 ${dev.deviceFingerprint} · ${dev.addresses.join(', ')}`;
        nearBox.append(row);
      }
      nearbyListHost.append(nearBox);
    }

    /** 局部刷新设备页所有只读数据区域，绝不干扰正在输入的配对码或中转表单。 */
    function patchReadOnly(): void {
      const channelStatus = deviceGroup?.channelStatus ?? 'local_only';
      channelBadge.className = `badge ${
        channelStatus === 'local_only'
          ? 'badge-warning'
          : channelStatus === 'p2p_direct'
            ? 'badge-accent'
            : 'badge-success'
      }`;
      channelBadge.textContent = formatChannelLabel(channelStatus);

      localValueEls[0].textContent = deviceGroup?.deviceName ?? '—';
      localValueEls[1].textContent = deviceGroup?.deviceShortId ?? '—';
      localValueEls[2].textContent = deviceGroup?.groupShortId ?? '—';

      syncNowBtn.disabled = !isTauriRuntime() || pairingBusy;
      genLanBtn.disabled = !isTauriRuntime() || pairingBusy;
      genRelayBtn.disabled = !isTauriRuntime() || pairingBusy;
      joinBtn.textContent = pairingBusy ? '配对中…' : '验证并加入';
      joinBtn.disabled = !isTauriRuntime() || pairingBusy;
      probeBtn.textContent = diagBusy ? '探测中…' : '探测 NAT';
      probeBtn.disabled = !isTauriRuntime() || diagBusy;
      punchBtn.disabled = !isTauriRuntime() || diagBusy;

      // 并发隔离成员列表
      quarantinedHost.replaceChildren();
      const quarantined = deviceGroup?.quarantinedMembers ?? [];
      if (quarantined.length > 0) {
        const qCard = document.createElement('section');
        qCard.className = 'panel-card';
        const qTitle = document.createElement('h3');
        qTitle.className = 'panel-title';
        qTitle.textContent = `待确认的并发隔离成员（${quarantined.length}）`;
        const qDesc = document.createElement('p');
        qDesc.className = 'panel-desc';
        qDesc.textContent =
          '以下设备由并发中被移除的成员邀请加入，当前处于安全隔离态（无法收发剪贴板）。请确认后点击「认可入组」或移除。';

        const qList = document.createElement('div');
        qList.className = 'member-list';
        for (const qm of quarantined) {
          const row = document.createElement('div');
          row.className = 'member-row';
          const left = document.createElement('div');
          const nm = document.createElement('div');
          nm.className = 'member-name';
          nm.textContent = qm.displayName;
          const idTxt = document.createElement('div');
          idTxt.className = 'member-id';
          idTxt.textContent = `设备 ${qm.deviceShortId} · 原邀请人 ${qm.inviterShortId}`;
          left.append(nm, idTxt);

          const right = document.createElement('div');
          right.className = 'form-row';
          const approveBtn = document.createElement('button');
          approveBtn.type = 'button';
          approveBtn.className = 'btn btn-primary btn-sm';
          approveBtn.textContent = '认可入组';
          approveBtn.addEventListener('click', () => {
            void approveQuarantinedMember(qm.membershipId)
              .then(async (updated) => {
                deviceGroup = updated;
                await loadCoreMeta();
                patchReadOnly();
                showNotice('success', `已补充认可设备「${qm.displayName}」正式加入同步组`);
              })
              .catch((err) => showNotice('error', toErrorMessage(err)));
          });
          const rejBtn = document.createElement('button');
          rejBtn.type = 'button';
          rejBtn.className = 'btn btn-danger btn-sm';
          rejBtn.textContent = '拒绝移除';
          rejBtn.addEventListener('click', () => {
            void removeGroupMember(qm.membershipId)
              .then(async (updated) => {
                deviceGroup = updated;
                await loadCoreMeta();
                patchReadOnly();
                showNotice('info', `已移除隔离设备「${qm.displayName}」`);
              })
              .catch((err) => showNotice('error', toErrorMessage(err)));
          });
          right.append(approveBtn, rejBtn);
          row.append(left, right);
          qList.append(row);
        }
        qCard.append(qTitle, qDesc, qList);
        quarantinedHost.append(qCard);
      }

      // 同步组平等成员列表
      memberListHost.replaceChildren();
      const members = deviceGroup?.members ?? [];
      for (const member of members) {
        const row = document.createElement('div');
        row.className = 'member-row';

        const left = document.createElement('div');
        const name = document.createElement('div');
        name.className = 'member-name';
        name.textContent = member.displayName;
        const idText = document.createElement('div');
        idText.className = 'member-id';
        idText.textContent = `设备短码 ${member.deviceShortId}`;
        left.append(name, idText);

        const right = document.createElement('div');
        right.className = 'form-row';

        const routeBadge = document.createElement('span');
        const routeCls =
          member.activeRoute === 'self' || member.activeRoute === 'p2p'
            ? 'badge-accent'
            : member.activeRoute === 'lan'
              ? 'badge-success'
              : member.activeRoute === 'relay'
                ? 'badge-warning'
                : '';
        routeBadge.className = `badge ${routeCls}`;
        routeBadge.textContent = formatRouteLabel(member.activeRoute);
        right.append(routeBadge);

        if (!member.isSelf) {
          const removeBtn = document.createElement('button');
          removeBtn.type = 'button';
          removeBtn.className = 'btn btn-danger btn-sm';
          removeBtn.textContent = '移除';
          removeBtn.addEventListener('click', () => {
            confirmDialog = {
              title: `移除设备「${member.displayName}」？`,
              message: '移除后将立即终止发往该设备的全部待发任务，不影响其他设备。',
              confirmLabel: '确认移除',
              onConfirm: async () => {
                deviceGroup = await removeGroupMember(member.membershipId);
                await loadCoreMeta();
                patchReadOnly();
                showNotice('success', `已移除设备「${member.displayName}」`);
              },
            };
            renderModals();
          });
          right.append(removeBtn);
        }
        row.append(left, right);
        memberListHost.append(row);
      }

      // NAT / P2P 诊断网格
      diagValueEls[0].textContent = diagnostics ? formatNatKindLabel(diagnostics.natKind) : '—';
      diagValueEls[1].textContent = diagnostics?.p2pExternalAddr ?? '未观测到';
      diagValueEls[2].textContent = diagnostics
        ? `${diagnostics.p2pLocalUdpAddr ?? '—'} / :${diagnostics.lanListenPort ?? '—'}`
        : '—';
      diagValueEls[3].textContent = diagnostics
        ? `${diagnostics.p2pConnectedPeers} 台在线（成功 ${diagnostics.p2pPunchSuccesses}/${diagnostics.p2pPunchAttempts}）`
        : '—';
      diagValueEls[4].textContent = diagnostics?.relayWsConnected
        ? '已连接在线'
        : diagnostics?.relayConfigured
          ? '待重连'
          : '未配置';
      diagValueEls[5].textContent = diagnostics
        ? formatHumanBytes(diagnostics.cacheUsage.totalBytes)
        : '—';

      // 中转表单只读提示与非编辑态回填（用户正在编辑时绝不覆盖）
      const hasRelayPw = Boolean(deviceGroup?.hasRelayPassword);
      pwLabel.textContent = hasRelayPw
        ? '连接密码（已加密保存，留空保持不变）'
        : '连接密码（可选）';
      pwInput.placeholder = hasRelayPw
        ? '输入新密码以覆盖既有密码'
        : '输入自建中转服务访问密码';
      clearPwBtn.classList.toggle('hidden', !hasRelayPw);
      if (!relayFormDirty && document.activeElement !== urlInput) {
        urlInput.value = deviceGroup?.relayServerUrl ?? '';
      }
    }

    patchReadOnly();
    renderInviteBox();
    renderNearbyDevices();

    return {
      patchReadOnly,
      renderInviteBox,
      updateInviteCountdownText,
      renderNearbyDevices,
    };
  }

  // ==================== 设置页（表单受保护 + 补齐 maxCacheMb + 只读状态局部同步） ====================

  /** 挂载设置页：全部表单控件持久挂载，后台刷新绝不覆盖用户正在编辑的输入项。 */
  function mountSettingsTab(): SettingsTabHandles {
    const stack = document.createElement('div');
    stack.className = 'section-stack';
    let quotaDirty = false;
    let shortcutDirty = false;
    let deviceNameDirty = false;

    // 卡片 1：外观与毛玻璃
    const appearanceCard = document.createElement('section');
    appearanceCard.className = 'panel-card';
    const appTitle = document.createElement('h3');
    appTitle.className = 'panel-title';
    appTitle.textContent = '外观与主题';

    const themeRow = document.createElement('div');
    themeRow.className = 'setting-row';
    const themeInfo = document.createElement('div');
    const themeLbl = document.createElement('div');
    themeLbl.className = 'form-label';
    themeLbl.textContent = '主题模式';
    const themeHint = document.createElement('div');
    themeHint.className = 'panel-desc m-0';
    themeHint.textContent = '浅色、深色或自动跟随系统外观';
    themeInfo.append(themeLbl, themeHint);

    const themeSeg = document.createElement('div');
    themeSeg.className = 'segmented';
    const themeButtons = new Map<ThemeMode, HTMLButtonElement>();
    const themeOptions: Array<{ value: ThemeMode; label: string }> = [
      { value: 'system', label: '跟随系统' },
      { value: 'light', label: '浅色' },
      { value: 'dark', label: '深色' },
    ];
    for (const opt of themeOptions) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'segmented-btn';
      btn.textContent = opt.label;
      btn.addEventListener('click', () => {
        applyAppearance(opt.value, settings?.glassEnabled ?? true);
        if (!isTauriRuntime()) {
          for (const [k, el] of themeButtons) {
            el.className = `segmented-btn${k === opt.value ? ' active' : ''}`;
          }
          return;
        }
        void updateDesktopSettings({ theme: opt.value })
          .then((updated) => {
            settings = updated;
            applyAppearance(updated.theme, updated.glassEnabled);
            patchReadOnly();
          })
          .catch((err) => showNotice('error', toErrorMessage(err)));
      });
      themeButtons.set(opt.value, btn);
      themeSeg.append(btn);
    }
    themeRow.append(themeInfo, themeSeg);

    const glassRow = document.createElement('div');
    glassRow.className = 'setting-row';
    const glassInfo = document.createElement('div');
    const glassLbl = document.createElement('div');
    glassLbl.className = 'form-label';
    glassLbl.textContent = '毛玻璃半透明背景';
    const glassHint = document.createElement('div');
    glassHint.className = 'panel-desc m-0';
    glassHint.textContent = '统一控制主窗口与快捷浮窗的轻量化毛玻璃层次';
    glassInfo.append(glassLbl, glassHint);

    const glassSwitch = buildSwitch(settings?.glassEnabled ?? true, (nextVal) => {
      applyAppearance(settings?.theme ?? 'system', nextVal);
      updateSwitchState(glassSwitch, nextVal);
      if (!isTauriRuntime()) {
        return;
      }
      void updateDesktopSettings({ glassEnabled: nextVal })
        .then((updated) => {
          settings = updated;
          applyAppearance(updated.theme, updated.glassEnabled);
          patchReadOnly();
        })
        .catch((err) => {
          patchReadOnly();
          showNotice('error', toErrorMessage(err));
        });
    });
    glassRow.append(glassInfo, glassSwitch);

    appearanceCard.append(appTitle, themeRow, glassRow);
    stack.append(appearanceCard);

    // 卡片 2：开机自启、系统通知与密码管理器应用黑名单
    const privacyCard = document.createElement('section');
    privacyCard.className = 'panel-card';
    const privacyTitle = document.createElement('h3');
    privacyTitle.className = 'panel-title';
    privacyTitle.textContent = '系统集成与隐私保护';

    const autoStartRow = document.createElement('div');
    autoStartRow.className = 'setting-row';
    const asInfo = document.createElement('div');
    const asLbl = document.createElement('div');
    asLbl.className = 'form-label';
    asLbl.textContent = '开机静默后台自启动';
    const asHint = document.createElement('div');
    asHint.className = 'panel-desc m-0';
    asHint.textContent = '登录系统后自动以纯 Rust 托盘静默运行（零闲置 WebView，不弹主窗）';
    asInfo.append(asLbl, asHint);
    const asSwitch = buildSwitch(settings?.autoStart ?? false, (nextVal) => {
      if (!isTauriRuntime()) {
        return;
      }
      void updateDesktopSettings({ autoStart: nextVal })
        .then((updated) => {
          settings = updated;
          patchReadOnly();
          showNotice('success', updated.autoStart ? '已开启登录静默自启动' : '已关闭登录自启动');
        })
        .catch((err) => {
          patchReadOnly();
          showNotice('error', toErrorMessage(err));
        });
    });
    autoStartRow.append(asInfo, asSwitch);

    const notifyRow = document.createElement('div');
    notifyRow.className = 'setting-row';
    const nfInfo = document.createElement('div');
    const nfLbl = document.createElement('div');
    nfLbl.className = 'form-label';
    nfLbl.textContent = '脱敏系统通知';
    const nfHint = document.createElement('div');
    nfHint.className = 'panel-desc m-0';
    nfHint.textContent = '收到共享文件或设备加入时发送轻量提示（绝不在通知中显示剪贴板正文）';
    nfInfo.append(nfLbl, nfHint);
    const nfSwitch = buildSwitch(settings?.notificationsEnabled ?? true, (nextVal) => {
      if (!isTauriRuntime()) {
        return;
      }
      void updateDesktopSettings({ notificationsEnabled: nextVal })
        .then((updated) => {
          settings = updated;
          patchReadOnly();
        })
        .catch((err) => {
          patchReadOnly();
          showNotice('error', toErrorMessage(err));
        });
    });
    notifyRow.append(nfInfo, nfSwitch);

    const blacklistGroup = document.createElement('div');
    blacklistGroup.className = 'form-group mt-12';
    const blLabel = document.createElement('div');
    blLabel.className = 'form-label';
    blLabel.textContent = '应用排除黑名单（除系统隐藏剪贴板自动过滤外，前台为以下应用时不采集）';

    const tagList = document.createElement('div');
    tagList.className = 'tag-list';

    const blForm = document.createElement('form');
    blForm.className = 'form-row';
    const blInput = document.createElement('input');
    blInput.type = 'text';
    blInput.className = 'input';
    blInput.placeholder = '输入要排除的应用关键字（如 1password、keychain）';
    const blAddBtn = document.createElement('button');
    blAddBtn.type = 'submit';
    blAddBtn.className = 'btn btn-sm';
    blAddBtn.textContent = '添加排除应用';
    blAddBtn.disabled = !isTauriRuntime();
    blForm.append(blInput, blAddBtn);
    blForm.addEventListener('submit', (e) => {
      e.preventDefault();
      const val = blInput.value.trim();
      if (!val) {
        return;
      }
      const currentList = settings?.excludedApps ?? [];
      const nextList = [...currentList, val];
      void updateDesktopSettings({ excludedApps: nextList })
        .then((updated) => {
          settings = updated;
          blInput.value = '';
          patchReadOnly();
          showNotice('success', `已将「${val}」加入排除黑名单并热生效`);
        })
        .catch((err) => showNotice('error', toErrorMessage(err)));
    });
    blacklistGroup.append(blLabel, tagList, blForm);

    privacyCard.append(privacyTitle, autoStartRow, notifyRow, blacklistGroup);
    stack.append(privacyCard);

    // 卡片 3：P2P 打洞、文件传输与本地缓存管理（补齐 maxCacheMb 缓存上限输入框）
    const netStorageCard = document.createElement('section');
    netStorageCard.className = 'panel-card';
    const nsTitle = document.createElement('h3');
    nsTitle.className = 'panel-title';
    nsTitle.textContent = 'P2P 打洞、跨网文件与自动清理';

    const p2pRow = document.createElement('div');
    p2pRow.className = 'setting-row';
    const p2pInfo = document.createElement('div');
    const p2pLbl = document.createElement('div');
    p2pLbl.className = 'form-label';
    p2pLbl.textContent = '启用纯 Rust QUIC P2P UDP 打洞直连';
    const p2pHint = document.createElement('div');
    p2pHint.className = 'panel-desc m-0';
    p2pHint.textContent = '跨网设备优先经 UDP 打洞直连（支持 500 MiB 流式文件），失败无缝回退密文中转';
    p2pInfo.append(p2pLbl, p2pHint);
    const p2pSwitch = buildSwitch(settings?.p2pEnabled ?? true, (nextVal) => {
      if (!isTauriRuntime()) {
        return;
      }
      void updateDesktopSettings({ p2pEnabled: nextVal })
        .then((updated) => {
          settings = updated;
          patchReadOnly();
          showNotice('success', updated.p2pEnabled ? '已启用 QUIC P2P 打洞' : '已关闭 P2P 打洞');
        })
        .catch((err) => {
          patchReadOnly();
          showNotice('error', toErrorMessage(err));
        });
    });
    p2pRow.append(p2pInfo, p2pSwitch);

    const quotaForm = document.createElement('form');
    quotaForm.className = 'mt-12';

    const quotaGrid = document.createElement('div');
    quotaGrid.className = 'form-grid-quota';

    const maxItemsGroup = document.createElement('div');
    maxItemsGroup.className = 'form-group';
    const miLbl = document.createElement('label');
    miLbl.className = 'form-label';
    miLbl.textContent = '保留未收藏条数';
    const miInput = document.createElement('input');
    miInput.type = 'number';
    miInput.min = '0';
    miInput.max = '100000';
    miInput.className = 'input';
    maxItemsGroup.append(miLbl, miInput);

    const maxDaysGroup = document.createElement('div');
    maxDaysGroup.className = 'form-group';
    const mdLbl = document.createElement('label');
    mdLbl.className = 'form-label';
    mdLbl.textContent = '保留天数（0 不限）';
    const mdInput = document.createElement('input');
    mdInput.type = 'number';
    mdInput.min = '0';
    mdInput.max = '3650';
    mdInput.className = 'input';
    maxDaysGroup.append(mdLbl, mdInput);

    const maxCacheGroup = document.createElement('div');
    maxCacheGroup.className = 'form-group';
    const mcLbl = document.createElement('label');
    mcLbl.className = 'form-label';
    mcLbl.textContent = '缓存上限(MB)';
    const mcInput = document.createElement('input');
    mcInput.type = 'number';
    mcInput.min = String(MIN_CACHE_MB);
    mcInput.max = String(MAX_CACHE_MB);
    mcInput.className = 'input';
    maxCacheGroup.append(mcLbl, mcInput);

    const autoDlGroup = document.createElement('div');
    autoDlGroup.className = 'form-group';
    const adLbl = document.createElement('label');
    adLbl.className = 'form-label';
    adLbl.textContent = '跨网自动下载(MB)';
    const adInput = document.createElement('input');
    adInput.type = 'number';
    adInput.min = '0';
    adInput.max = '50';
    adInput.className = 'input';
    autoDlGroup.append(adLbl, adInput);

    quotaGrid.append(maxItemsGroup, maxDaysGroup, maxCacheGroup, autoDlGroup);

    const stunGroup = document.createElement('div');
    stunGroup.className = 'form-group';
    const stunLbl = document.createElement('label');
    stunLbl.className = 'form-label';
    stunLbl.textContent = '备用公共 STUN 服务器（逗号分隔，自建中转内置 UDP STUN 会自动优先）';
    const stunInput = document.createElement('input');
    stunInput.type = 'text';
    stunInput.className = 'input';
    stunInput.placeholder = 'stun.cloudflare.com:3478, stun.l.google.com:19302';
    stunGroup.append(stunLbl, stunInput);

    const quotaInputs = [miInput, mdInput, mcInput, adInput, stunInput];
    for (const inp of quotaInputs) {
      inp.addEventListener('input', () => {
        quotaDirty = true;
      });
    }

    const cacheRow = document.createElement('div');
    cacheRow.className = 'form-row';
    const saveQuotaBtn = document.createElement('button');
    saveQuotaBtn.type = 'submit';
    saveQuotaBtn.className = 'btn btn-primary btn-sm';
    saveQuotaBtn.textContent = '保存策略';
    saveQuotaBtn.disabled = !isTauriRuntime();

    const pruneBtn = document.createElement('button');
    pruneBtn.type = 'button';
    pruneBtn.className = 'btn btn-sm';
    pruneBtn.disabled = !isTauriRuntime();
    pruneBtn.addEventListener('click', () => {
      void pruneHistoryNow()
        .then(async (res) => {
          await loadCoreMeta();
          await loadCacheStats();
          showNotice(
            'success',
            `清理完成：裁剪 ${res.removedHistory} 条未收藏历史，回收 ${res.removedChunks} 个孤立密文分块`,
          );
        })
        .catch((err) => showNotice('error', toErrorMessage(err)));
    });
    cacheRow.append(saveQuotaBtn, pruneBtn);

    quotaForm.append(quotaGrid, stunGroup, cacheRow);
    quotaForm.addEventListener('submit', (e) => {
      e.preventDefault();
      const rawCacheMb = Number(mcInput.value);
      if (!Number.isFinite(rawCacheMb) || rawCacheMb < MIN_CACHE_MB || rawCacheMb > MAX_CACHE_MB) {
        showNotice('error', `本地缓存上限需设置在 ${MIN_CACHE_MB} ~ ${MAX_CACHE_MB} MB 之间`);
        return;
      }
      const stunList = stunInput.value
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      void updateDesktopSettings({
        maxHistoryItems: Math.max(0, Math.round(Number(miInput.value) || 0)),
        maxHistoryDays: Math.max(0, Math.round(Number(mdInput.value) || 0)),
        maxCacheMb: Math.round(rawCacheMb),
        autoDownloadRelayFileMb: Math.max(0, Math.round(Number(adInput.value) || 0)),
        stunServers: stunList,
      })
        .then((updated) => {
          settings = updated;
          quotaDirty = false;
          patchReadOnly();
          showNotice('success', '已保存 P2P / 跨网文件与自动清理策略');
        })
        .catch((err) => showNotice('error', toErrorMessage(err)));
    });

    netStorageCard.append(nsTitle, p2pRow, quotaForm);
    stack.append(netStorageCard);

    // 卡片 4：快捷浮窗、快捷键与智能休眠策略
    const quickCard = document.createElement('section');
    quickCard.className = 'panel-card';
    const quickTitle = document.createElement('h3');
    quickTitle.className = 'panel-title';
    quickTitle.textContent = '快捷浮窗与极致低内存休眠';

    const shortcutForm = document.createElement('form');
    shortcutForm.className = 'form-group';
    const scLabel = document.createElement('label');
    scLabel.className = 'form-label';
    scLabel.textContent = '全局唤出快捷键（修改失败时自动回滚旧快捷键）';
    const scRow = document.createElement('div');
    scRow.className = 'form-row';
    const scInput = document.createElement('input');
    scInput.type = 'text';
    scInput.className = 'input';
    scInput.addEventListener('input', () => {
      shortcutDirty = true;
    });
    const scBtn = document.createElement('button');
    scBtn.type = 'submit';
    scBtn.className = 'btn btn-primary btn-sm';
    scBtn.textContent = '应用快捷键';
    scBtn.disabled = !isTauriRuntime();
    scRow.append(scInput, scBtn);
    shortcutForm.append(scLabel, scRow);
    shortcutForm.addEventListener('submit', (e) => {
      e.preventDefault();
      const val = scInput.value.trim();
      if (!val) {
        showNotice('error', '快捷键不能为空');
        return;
      }
      void updateDesktopSettings({ quickShortcut: val })
        .then((updated) => {
          settings = updated;
          shortcutDirty = false;
          patchReadOnly();
          showNotice('success', `全局快捷键已更新为 ${updated.quickShortcut}`);
        })
        .catch((err) => {
          shortcutDirty = false;
          scInput.value = settings?.quickShortcut ?? 'CommandOrControl+Shift+V';
          showNotice('error', toErrorMessage(err));
        });
    });

    const sleepLabel = document.createElement('div');
    sleepLabel.className = 'form-label mb-8';
    sleepLabel.textContent = '快捷浮窗隐藏后休眠策略';

    const sleepGrid = document.createElement('div');
    sleepGrid.className = 'sleep-options';
    const sleepButtons = new Map<QuickWindowSleepMode['mode'], HTMLButtonElement>();
    const sleepPresets: Array<{
      key: QuickWindowSleepMode['mode'];
      title: string;
      desc: string;
      payload: QuickWindowSleepMode;
    }> = [
      {
        key: 'immediate',
        title: '立即释放',
        desc: '隐藏即销毁 WebView，纯 Rust 极致省内存',
        payload: { mode: 'immediate' },
      },
      {
        key: 'after_idle_secs',
        title: '5 分钟休眠',
        desc: '默认推荐：短时秒开，闲置 5 分钟自动销毁',
        payload: { mode: 'after_idle_secs', secs: 300 },
      },
      {
        key: 'keep_warm',
        title: '保持常驻',
        desc: '隐藏不销毁 WebView，始终瞬时呼出',
        payload: { mode: 'keep_warm' },
      },
    ];
    for (const preset of sleepPresets) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'sleep-option';
      btn.disabled = !isTauriRuntime();
      const t = document.createElement('span');
      t.className = 'sleep-option-title';
      t.textContent = preset.title;
      const d = document.createElement('span');
      d.className = 'sleep-option-desc';
      d.textContent = preset.desc;
      btn.append(t, d);
      btn.addEventListener('click', () => {
        void updateDesktopSettings({ sleepMode: preset.payload })
          .then((updated) => {
            settings = updated;
            patchReadOnly();
            showNotice('success', `快捷浮窗休眠策略已切换为「${preset.title}」`);
          })
          .catch((err) => showNotice('error', toErrorMessage(err)));
      });
      sleepButtons.set(preset.key, btn);
      sleepGrid.append(btn);
    }

    quickCard.append(quickTitle, shortcutForm, sleepLabel, sleepGrid);
    stack.append(quickCard);

    // 卡片 5：设备名称与同步开关
    const generalCard = document.createElement('section');
    generalCard.className = 'panel-card';
    const genTitle = document.createElement('h3');
    genTitle.className = 'panel-title';
    genTitle.textContent = '通用与同步控制';

    const nameForm = document.createElement('form');
    nameForm.className = 'form-group';
    const nameLabel = document.createElement('label');
    nameLabel.className = 'form-label';
    nameLabel.textContent = '本机设备名称';
    const nameRow = document.createElement('div');
    nameRow.className = 'form-row';
    const nameInput = document.createElement('input');
    nameInput.type = 'text';
    nameInput.className = 'input';
    nameInput.addEventListener('input', () => {
      deviceNameDirty = true;
    });
    const nameBtn = document.createElement('button');
    nameBtn.type = 'submit';
    nameBtn.className = 'btn btn-sm';
    nameBtn.textContent = '保存名称';
    nameBtn.disabled = !isTauriRuntime();
    nameRow.append(nameInput, nameBtn);
    nameForm.append(nameLabel, nameRow);
    nameForm.addEventListener('submit', (e) => {
      e.preventDefault();
      const val = nameInput.value.trim();
      if (!val) {
        showNotice('error', '设备名称不能为空');
        return;
      }
      void updateDesktopSettings({ deviceName: val })
        .then(async (updated) => {
          settings = updated;
          deviceNameDirty = false;
          await loadCoreMeta();
          patchReadOnly();
          showNotice('success', '本机设备名称已更新');
        })
        .catch((err) => showNotice('error', toErrorMessage(err)));
    });

    const pauseRow = document.createElement('div');
    pauseRow.className = 'setting-row';
    const pauseInfo = document.createElement('div');
    const pauseLbl = document.createElement('div');
    pauseLbl.className = 'form-label';
    pauseLbl.textContent = '暂停剪贴板采集与同步';
    const pauseHint = document.createElement('div');
    pauseHint.className = 'panel-desc m-0';
    pauseHint.textContent = '暂停期间不记录、不收发剪贴板正文，恢复后不补采暂停期内容';
    pauseInfo.append(pauseLbl, pauseHint);

    const pauseSwitch = buildSwitch(Boolean(summary?.paused), () => {
      void handleTogglePause();
    });
    pauseRow.append(pauseInfo, pauseSwitch);

    generalCard.append(genTitle, nameForm, pauseRow);
    stack.append(generalCard);

    tabHost.append(stack);

    /** 局部同步设置页的开关、标签与未编辑输入框，绝不干扰正在编辑中的表单。 */
    function patchReadOnly(): void {
      const currentSettings = settings;
      const activeTheme = currentSettings?.theme ?? 'system';
      for (const [k, btn] of themeButtons) {
        btn.className = `segmented-btn${k === activeTheme ? ' active' : ''}`;
      }

      updateSwitchState(glassSwitch, currentSettings?.glassEnabled ?? true);
      updateSwitchState(asSwitch, currentSettings?.autoStart ?? false);
      updateSwitchState(nfSwitch, currentSettings?.notificationsEnabled ?? true);
      updateSwitchState(p2pSwitch, currentSettings?.p2pEnabled ?? true);
      updateSwitchState(pauseSwitch, Boolean(summary?.paused));

      // 局部刷新排除应用标签（不触碰 blInput）
      tagList.replaceChildren();
      const excludedApps = currentSettings?.excludedApps ?? [];
      for (const appName of excludedApps) {
        const chip = document.createElement('span');
        chip.className = 'tag-chip';
        const txt = document.createElement('span');
        txt.textContent = appName;
        const rm = document.createElement('button');
        rm.type = 'button';
        rm.className = 'tag-chip-remove';
        rm.textContent = '×';
        rm.title = `移除 ${appName}`;
        rm.addEventListener('click', () => {
          if (!isTauriRuntime()) {
            return;
          }
          const nextList = (settings?.excludedApps ?? []).filter((x) => x !== appName);
          void updateDesktopSettings({ excludedApps: nextList })
            .then((updated) => {
              settings = updated;
              patchReadOnly();
            })
            .catch((err) => showNotice('error', toErrorMessage(err)));
        });
        chip.append(txt, rm);
        tagList.append(chip);
      }

      // 仅在策略表单未被编辑且无焦点时同步后端数值
      const quotaFocused = quotaInputs.some((el) => document.activeElement === el);
      if (!quotaDirty && !quotaFocused) {
        miInput.value = String(currentSettings?.maxHistoryItems ?? 500);
        mdInput.value = String(currentSettings?.maxHistoryDays ?? 30);
        mcInput.value = String(currentSettings?.maxCacheMb ?? 512);
        adInput.value = String(currentSettings?.autoDownloadRelayFileMb ?? 2);
        stunInput.value = (currentSettings?.stunServers ?? []).join(', ');
      }

      pruneBtn.textContent = cacheUsage
        ? `立即清理缓存（当前 ${formatHumanBytes(cacheUsage.totalBytes)}）`
        : '立即清理过期历史与缓存';

      if (!shortcutDirty && document.activeElement !== scInput) {
        scInput.value = currentSettings?.quickShortcut ?? 'CommandOrControl+Shift+V';
      }

      const activeSleepMode = currentSettings?.sleepMode.mode ?? 'after_idle_secs';
      for (const [k, btn] of sleepButtons) {
        btn.className = `sleep-option${k === activeSleepMode ? ' active' : ''}`;
      }

      if (!deviceNameDirty && document.activeElement !== nameInput) {
        nameInput.value = currentSettings?.deviceName ?? '';
      }
    }

    patchReadOnly();

    return { patchReadOnly };
  }

  /** 切换并挂载当前标签页 DOM（仅在切页时调用一次）。 */
  function mountActiveTab(): void {
    tabHost.replaceChildren();
    historyHandles = null;
    devicesHandles = null;
    settingsHandles = null;
    workspaceBody.scrollTop = 0;

    if (activeTab === 'history') {
      historyHandles = mountHistoryTab();
    } else if (activeTab === 'devices') {
      devicesHandles = mountDevicesTab();
    } else {
      settingsHandles = mountSettingsTab();
    }
  }

  // ==================== 独立弹窗层（详情 / 二次确认 / 6 位核对码 SAS 人工确认） ====================

  /** 构建单纵向滚动详情预览弹窗（支持文本、图片、照片缩略图与文件清单）。 */
  function buildDetailModal(): HTMLElement | null {
    if (!previewLoading && !previewDetail) {
      return null;
    }

    const backdrop = document.createElement('div');
    backdrop.className = 'modal-backdrop';
    backdrop.addEventListener('click', (e) => {
      if (e.target === backdrop) {
        previewDetail = null;
        previewLoading = false;
        renderModals();
      }
    });

    const card = document.createElement('div');
    card.className = 'modal-card';

    const header = document.createElement('div');
    header.className = 'modal-header';
    const title = document.createElement('strong');
    title.textContent = previewDetail
      ? `${formatContentKindLabel(previewDetail.kind)}详情 · ${formatTimestamp(previewDetail.createdAtMs)}`
      : '正在按需解密内容…';
    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = 'btn btn-ghost btn-sm';
    closeBtn.textContent = '关闭';
    closeBtn.addEventListener('click', () => {
      previewDetail = null;
      previewLoading = false;
      renderModals();
    });
    header.append(title, closeBtn);

    const body = document.createElement('div');
    body.className = 'modal-body';
    if (previewLoading) {
      body.textContent = '正在从本地加密存储读取完整载荷…';
    } else if (previewDetail) {
      if (previewDetail.imageDataUrl) {
        const img = document.createElement('img');
        img.className = 'detail-image';
        img.src = previewDetail.imageDataUrl;
        img.alt = previewDetail.text ?? '剪贴板图片预览';
        body.append(img);
        if (previewDetail.imageWidth && previewDetail.imageHeight) {
          const metaP = document.createElement('p');
          metaP.className = 'panel-desc mt-8';
          metaP.textContent =
            previewDetail.kind === 'file'
              ? `照片预览缩略图：${previewDetail.imageWidth} × ${previewDetail.imageHeight} 像素`
              : `图片尺寸：${previewDetail.imageWidth} × ${previewDetail.imageHeight} 像素`;
          body.append(metaP);
        }
      }

      if (previewDetail.kind === 'file' && previewDetail.files.length > 0) {
        const summaryP = document.createElement('p');
        summaryP.className = 'panel-desc';
        summaryP.textContent = `共 ${previewDetail.files.length} 个加密文件，总大小 ${formatHumanBytes(previewDetail.totalFileBytes)} · ${
          previewDetail.filesReadyLocally
            ? '已全部校验落盘到本地密文仓'
            : '等待从对端或中转按需下载'
        }`;
        body.append(summaryP);

        const fList = document.createElement('div');
        fList.className = 'file-detail-list';
        for (const f of previewDetail.files) {
          const fRow = document.createElement('div');
          fRow.className = 'file-detail-row';
          const left = document.createElement('span');
          left.textContent = `${f.relativeName} (${f.mimeType})`;
          const right = document.createElement('span');
          right.className = 'member-id';
          right.textContent = `${formatHumanBytes(f.sizeBytes)} · ${f.chunkCount} 块`;
          fRow.append(left, right);
          fList.append(fRow);
        }
        body.append(fList);
      } else if (!previewDetail.imageDataUrl) {
        const pre = document.createElement('pre');
        pre.className = 'detail-text';
        pre.textContent = previewDetail.text ?? '';
        body.append(pre);
      }
    }

    const footer = document.createElement('div');
    footer.className = 'modal-footer';
    if (previewDetail) {
      const target = previewDetail;
      if (target.kind === 'link' && target.text) {
        const openBtn = document.createElement('button');
        openBtn.type = 'button';
        openBtn.className = 'btn btn-sm';
        openBtn.textContent = '在浏览器中打开';
        openBtn.addEventListener('click', () => {
          void openLinkInBrowser(target.text ?? '').catch((err) =>
            showNotice('error', toErrorMessage(err)),
          );
        });
        footer.append(openBtn);
      }
      if (target.kind === 'file' && !target.filesReadyLocally) {
        const dlBtn = document.createElement('button');
        dlBtn.type = 'button';
        dlBtn.className = 'btn btn-primary btn-sm';
        dlBtn.textContent = '立即下载文件';
        dlBtn.addEventListener('click', () => {
          void handleDownloadFiles(target.eventId);
        });
        footer.append(dlBtn);
      } else if (target.kind === 'file') {
        const saveBtn = document.createElement('button');
        saveBtn.type = 'button';
        saveBtn.className = 'btn btn-sm';
        saveBtn.textContent = '保存并定位文件';
        saveBtn.addEventListener('click', () => {
          void handleSaveAndReveal(target.eventId);
        });
        footer.append(saveBtn);
      }

      const copyBtn = document.createElement('button');
      copyBtn.type = 'button';
      copyBtn.className = 'btn btn-primary btn-sm';
      copyBtn.textContent = target.kind === 'file' ? '复制文件到剪贴板' : '复制到剪贴板';
      copyBtn.disabled = target.kind === 'file' && !target.filesReadyLocally;
      copyBtn.addEventListener('click', () => {
        void handleCopyCard(target.eventId).then((ok) => {
          if (ok) {
            showNotice('success', '已通过串行队列写入系统剪贴板');
          }
        });
      });
      footer.append(copyBtn);
    }

    const okBtn = document.createElement('button');
    okBtn.type = 'button';
    okBtn.className = 'btn btn-sm';
    okBtn.textContent = '关闭';
    okBtn.addEventListener('click', () => {
      previewDetail = null;
      previewLoading = false;
      renderModals();
    });
    footer.append(okBtn);

    card.append(header, body, footer);
    backdrop.append(card);
    return backdrop;
  }

  /** 构建内联二次确认弹窗。 */
  function buildConfirmModal(): HTMLElement | null {
    if (!confirmDialog) {
      return null;
    }
    const dialog = confirmDialog;
    const backdrop = document.createElement('div');
    backdrop.className = 'modal-backdrop';
    backdrop.addEventListener('click', (e) => {
      if (e.target === backdrop) {
        confirmDialog = null;
        renderModals();
      }
    });

    const card = document.createElement('div');
    card.className = 'modal-card modal-card-sm';

    const header = document.createElement('div');
    header.className = 'modal-header';
    const title = document.createElement('strong');
    title.textContent = dialog.title;
    header.append(title);

    const body = document.createElement('div');
    body.className = 'modal-body';
    body.textContent = dialog.message;

    const footer = document.createElement('div');
    footer.className = 'modal-footer';
    const cancelBtn = document.createElement('button');
    cancelBtn.type = 'button';
    cancelBtn.className = 'btn btn-sm';
    cancelBtn.textContent = '取消';
    cancelBtn.addEventListener('click', () => {
      confirmDialog = null;
      renderModals();
    });
    footer.append(cancelBtn);

    if (dialog.secondaryLabel && dialog.onSecondary) {
      const secFn = dialog.onSecondary;
      const secBtn = document.createElement('button');
      secBtn.type = 'button';
      secBtn.className = 'btn btn-danger btn-sm';
      secBtn.textContent = dialog.secondaryLabel;
      secBtn.addEventListener('click', () => {
        confirmDialog = null;
        renderModals();
        void secFn().catch((err) => showNotice('error', toErrorMessage(err)));
      });
      footer.append(secBtn);
    }

    const confirmBtn = document.createElement('button');
    confirmBtn.type = 'button';
    confirmBtn.className = 'btn btn-primary btn-sm';
    confirmBtn.textContent = dialog.confirmLabel;
    confirmBtn.addEventListener('click', () => {
      confirmDialog = null;
      renderModals();
      void dialog.onConfirm().catch((err) => showNotice('error', toErrorMessage(err)));
    });
    footer.append(confirmBtn);

    card.append(header, body, footer);
    backdrop.append(card);
    return backdrop;
  }

  /** 构建 6 位核对码（SAS）人工安全确认弹窗（防止中间人代签入组）。 */
  function buildPairingConfirmModal(): HTMLElement | null {
    if (!pairingConfirmReq) {
      return null;
    }
    const req = pairingConfirmReq;
    const backdrop = document.createElement('div');
    backdrop.className = 'modal-backdrop modal-backdrop-priority';

    const card = document.createElement('div');
    card.className = 'modal-card modal-card-sm';

    const header = document.createElement('div');
    header.className = 'modal-header';
    const title = document.createElement('strong');
    title.textContent = '安全配对人工核对确认';
    const modeBadge = document.createElement('span');
    modeBadge.className = 'badge badge-accent';
    modeBadge.textContent = req.mode === 'relay' ? '互联网跨网' : '局域网直连';
    header.append(title, modeBadge);

    const body = document.createElement('div');
    body.className = 'modal-body';

    const desc = document.createElement('p');
    desc.className = 'panel-desc';
    desc.textContent =
      '请核对另一台设备上显示的 6 位安全核对码（SAS），确认完全一致且为本人设备后再点击允许入组。';

    const peerBox = document.createElement('div');
    peerBox.className = 'pairing-confirm-peer';
    const peerName = document.createElement('div');
    peerName.className = 'member-name';
    peerName.textContent = req.peerName;
    const peerId = document.createElement('div');
    peerId.className = 'member-id';
    peerId.textContent = `对方设备短指纹：${req.peerDeviceShortId}`;
    peerBox.append(peerName, peerId);

    const sasBox = document.createElement('div');
    sasBox.className = 'sas-confirm-box';
    const sasLabel = document.createElement('div');
    sasLabel.className = 'info-label';
    sasLabel.textContent = '6 位安全核对码（SAS）';
    const sasCode = document.createElement('div');
    sasCode.className = 'sas-confirm-code';
    sasCode.textContent = req.verificationCode;
    const countdown = document.createElement('div');
    countdown.className = 'sas-confirm-countdown';
    countdown.dataset.pairingConfirmCountdown = 'true';
    const remainingSecs = Math.max(0, Math.ceil((req.expiresAtMs - Date.now()) / 1000));
    countdown.textContent = `请在 ${formatCountdown(remainingSecs)} 内完成核对`;
    sasBox.append(sasLabel, sasCode, countdown);

    body.append(desc, peerBox, sasBox);

    const footer = document.createElement('div');
    footer.className = 'modal-footer';

    /** 提交允许或拒绝人工确认结果。 */
    const submitDecision = (approved: boolean): void => {
      if (pairingConfirmBusy) {
        return;
      }
      pairingConfirmBusy = true;
      renderModals();
      void respondPairingConfirmation(req.sessionId, approved)
        .then(() => {
          if (disposed) {
            return;
          }
          stopPairingConfirmTimer();
          pairingConfirmReq = null;
          pairingConfirmBusy = false;
          renderModals();
          showNotice(
            approved ? 'success' : 'info',
            approved
              ? `已确认核对码，允许设备「${req.peerName}」加入同步组`
              : `已拒绝设备「${req.peerName}」的入组请求`,
          );
        })
        .catch((err) => {
          if (disposed) {
            return;
          }
          pairingConfirmBusy = false;
          renderModals();
          showNotice('error', toErrorMessage(err));
        });
    };

    const rejectBtn = document.createElement('button');
    rejectBtn.type = 'button';
    rejectBtn.className = 'btn btn-danger btn-sm';
    rejectBtn.textContent = pairingConfirmBusy ? '提交中…' : '拒绝';
    rejectBtn.disabled = pairingConfirmBusy;
    rejectBtn.addEventListener('click', () => submitDecision(false));

    const approveBtn = document.createElement('button');
    approveBtn.type = 'button';
    approveBtn.className = 'btn btn-primary btn-sm';
    approveBtn.textContent = pairingConfirmBusy ? '提交中…' : '核对一致，允许入组';
    approveBtn.disabled = pairingConfirmBusy;
    approveBtn.addEventListener('click', () => submitDecision(true));

    footer.append(rejectBtn, approveBtn);
    card.append(header, body, footer);
    backdrop.append(card);
    return backdrop;
  }

  /** 仅局部重建独立弹窗层，绝不影响工作区表单、滚动位置或提示条。 */
  function renderModals(): void {
    modalHost.replaceChildren();
    const detailModal = buildDetailModal();
    if (detailModal) {
      modalHost.append(detailModal);
    }
    const confirmModal = buildConfirmModal();
    if (confirmModal) {
      modalHost.append(confirmModal);
    }
    const pairingModal = buildPairingConfirmModal();
    if (pairingModal) {
      modalHost.append(pairingModal);
    }
  }

  // ==================== 后端事件订阅 ====================

  // 订阅后端状态变更：静默局部刷新，绝不打断编辑中的表单与中文 IME
  registerUnlisten(
    subscribeStateChanged(() => {
      if (disposed) {
        return;
      }
      void refreshCurrentTab(true);
    }),
  );

  // 订阅流式文件下载进度：按 ~100ms 节流就地更新对应卡片进度条
  registerUnlisten(
    subscribeTransferProgress((progress) => {
      if (disposed) {
        return;
      }
      if (progress.done) {
        clearProgressCleanupTimer(progress.eventId);
        transferProgressMap.delete(progress.eventId);
        dirtyProgressEventIds.delete(progress.eventId);
        historyHandles?.updateCardProgress(progress.eventId);
        if (activeTab === 'history') {
          void loadHistory(false, { silent: true, preserveLimit: true });
        }
        if (previewDetail?.eventId === progress.eventId) {
          void getHistoryDetail(progress.eventId).then((d) => {
            if (!disposed && d && previewDetail?.eventId === progress.eventId) {
              previewDetail = d;
              renderModals();
            }
          });
        }
        return;
      }

      const prev = transferProgressMap.get(progress.eventId);
      transferProgressMap.set(progress.eventId, progress);

      if (progress.error != null) {
        // 失败立即刷新卡片并提示错误，随后在短暂延迟后自动清理失效进度条目
        scheduleProgressFlush(progress.eventId, true);
        if (prev?.error !== progress.error) {
          showNotice('error', `文件下载失败：${progress.error}`);
        }
        clearProgressCleanupTimer(progress.eventId);
        const timer = window.setTimeout(() => {
          progressCleanupTimers.delete(progress.eventId);
          if (disposed) {
            return;
          }
          const latest = transferProgressMap.get(progress.eventId);
          if (latest && latest.error != null && !latest.done) {
            transferProgressMap.delete(progress.eventId);
            historyHandles?.updateCardProgress(progress.eventId);
          }
        }, PROGRESS_ERROR_CLEANUP_MS);
        progressCleanupTimers.set(progress.eventId, timer);
        return;
      }

      clearProgressCleanupTimer(progress.eventId);
      scheduleProgressFlush(progress.eventId, false);
    }),
  );

  // 订阅主窗口原生文件拖拽悬停事件（仅切换独立遮罩层）
  registerUnlisten(
    subscribeFilesDragHover((hovering) => {
      if (disposed) {
        return;
      }
      if (dragHovering !== hovering) {
        dragHovering = hovering;
        renderDragOverlay();
      }
    }),
  );

  // 订阅主窗口原生文件拖拽松手事件
  registerUnlisten(
    subscribeFilesDropped((paths) => {
      if (disposed) {
        return;
      }
      if (dragHovering) {
        dragHovering = false;
        renderDragOverlay();
      }
      if (paths.length === 0) {
        return;
      }
      void sendFiles(paths)
        .then(async (res) => {
          if (disposed) {
            return;
          }
          if (activeTab !== 'history') {
            activeTab = 'history';
            mountActiveTab();
            syncChrome();
          }
          await loadCoreMeta();
          await loadHistory(false, { silent: true, preserveLimit: true });
          showNotice('success', `已流式加密发送：${res.previewSummary}`);
        })
        .catch((err) => {
          if (!disposed) {
            showNotice('error', toErrorMessage(err));
          }
        });
    }),
  );

  // 订阅后端发起的 6 位核对码（SAS）人工入组确认弹窗事件
  registerUnlisten(
    subscribePairingConfirmRequest((req) => {
      if (disposed) {
        return;
      }
      openPairingConfirmModal(req);
    }),
  );

  // 首次挂载立即初始化持久骨架与首屏数据
  syncChrome();
  mountActiveTab();
  void refreshCurrentTab(false);

  /** 清理全部 Tauri 事件监听与定时器，防止窗口切换或卸载时发生内存泄漏。 */
  return (): void => {
    disposed = true;
    stopInviteCountdown();
    stopPairingConfirmTimer();
    if (noticeTimer !== null) {
      window.clearTimeout(noticeTimer);
      noticeTimer = null;
    }
    if (copiedTimer !== null) {
      window.clearTimeout(copiedTimer);
      copiedTimer = null;
    }
    if (searchDebounceTimer !== null) {
      window.clearTimeout(searchDebounceTimer);
      searchDebounceTimer = null;
    }
    if (progressFlushTimer !== null) {
      window.clearTimeout(progressFlushTimer);
      progressFlushTimer = null;
    }
    for (const timer of progressCleanupTimers.values()) {
      window.clearTimeout(timer);
    }
    progressCleanupTimers.clear();
    dirtyProgressEventIds.clear();
    while (unlisteners.length > 0) {
      const fn = unlisteners.pop();
      fn?.();
    }
  };
}
