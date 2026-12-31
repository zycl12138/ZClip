/**
 * ZClip v2 主窗口视图模块（`#/main`）。
 *
 * 视觉与架构要点：
 * - 1:1 复刻原版 `doc/mocos/screenshots/*-v5.png` 的极简黑白灰毛玻璃美学：
 *   统一顶栏（macOS 融合红黄绿 / Windows 极简三键）、可折叠 192px/66px 侧边栏、
 *   两栏历史与右侧固定 `内容详情` 面板、卡片底部信息带（InfoBand）、单滚动模糊预览弹窗、
 *   两列设置卡片网格及实时预览双窗口通透度滑杆；
 * - 持久骨架 DOM 与局部增量刷新（表单输入与中文 IME 保护、滚动位置保留、100ms 节流进度条、
 *   300 条分页上限、安全 `DOMParser` 二维码解析、6 位 SAS 人工确认弹窗与完整 `teardown()`）。
 */
import type { UnlistenFn } from '@tauri-apps/api/event';
import {
  addDemoItem,
  approveQuarantinedMember,
  cancelLanPairingInvite,
  cancelRelayPairingInvite,
  checkForUpdate,
  clearHistory,
  closeCurrentWindow,
  copyHistoryItem,
  createLanPairingInvite,
  createRelayPairingInvite,
  deleteHistoryItem,
  downloadHistoryFiles,
  drawerSetDockSide,
  emitUpdateSafetyReply,
  exitDeviceGroup,
  formatChannelLabel,
  formatContentKindLabel,
  formatEphemeralRemaining,
  formatHumanBytes,
  formatNatKindLabel,
  formatPauseRemaining,
  formatRelativeTime,
  formatRouteLabel,
  formatShortcutKeycaps,
  formatTimestamp,
  getAppVersion,
  getCacheUsage,
  getDesktopSettings,
  getDeviceGroupInfo,
  getHistoryDetail,
  getNetworkDiagnostics,
  getRuntimeSummary,
  installUpdate,
  isCurrentWindowMaximized,
  isTauriRuntime,
  joinByPairingCode,
  listNearbyDevices,
  minimizeCurrentWindow,
  openLinkInBrowser,
  parseClipboardColor,
  pauseSyncForMinutes,
  pickFilesAndSend,
  previewWindowAppearance,
  probeNatNow,
  pruneHistoryNow,
  queryHistory,
  recognizeHistoryImageOcr,
  removeGroupMember,
  respondPairingConfirmation,
  saveAndRevealHistoryFiles,
  sendFiles,
  setHistoryNote,
  setHistoryPinned,
  setPasteStackEnabled,
  setSyncPaused,
  subscribeFilesDragHover,
  subscribeFilesDropped,
  subscribeNavigateTab,
  subscribePairingConfirmRequest,
  subscribeStateChanged,
  subscribeTransferProgress,
  subscribeTriggerCheckUpdate,
  subscribeUpdateProgress,
  subscribeUpdateSafetyProbe,
  testRelayConnection,
  toErrorMessage,
  toggleMaximizeCurrentWindow,
  toggleQuickWindow,
  triggerP2pPunchAll,
  triggerSyncNow,
  updateDesktopSettings,
  writePlainTextClipboard,
  type CacheUsageDto,
  type ContentKind,
  type DesktopSettingsView,
  type DeviceGroupInfoDto,
  type DockSide,
  type HistoryCursorDto,
  type HistoryDetailDto,
  type HistorySummaryDto,
  type HostPlatform,
  type ImageOcrResultDto,
  type LanPairingInviteDto,
  type NearbyDeviceDto,
  type NetworkDiagnosticsDto,
  type PairingConfirmRequestDto,
  type QuickWindowSleepMode,
  type RuntimeSummaryDto,
  type SecretGuardPolicy,
  type ThemeMode,
  type TransferProgressDto,
  type UpdateCheckResultDto,
  type UpdateMirrorMode,
  type UpdateProgressPayload,
} from '../api';
import { createIcon, type IconName } from '../icons';
import type { ApplyAppearanceFn } from '../main';
import {
  findReleaseNoteForVersion,
  normalizeReleaseVersion,
  renderReleaseNotesDom,
  resolveWhatsNewToShow,
  type BundledReleaseNote,
} from '../releaseNotes';
import {
  evaluateMainWindowUpdateSafety,
  formatUpdateDeferredMessage,
  isUpdateDeferredError,
} from '../updateGuard';

type MainTab = 'history' | 'devices' | 'settings';

interface NoticeBanner {
  tone: 'info' | 'success' | 'error';
  text: string;
  actionLabel?: string;
  onAction?: () => void;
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
const IMAGE_THUMB_CACHE_MAX = 24;
const OCR_CACHE_MAX = 16;
const NOTE_MAX_LENGTH = 120;
const PROGRESS_THROTTLE_MS = 100;
const PROGRESS_ERROR_CLEANUP_MS = 4000;
const MIN_CACHE_MB = 64;
const MAX_CACHE_MB = 10240;

const UPDATE_INTERVAL_OPTIONS: ReadonlyArray<{ value: number; label: string }> = [
  { value: 5, label: '每 5 分钟' },
  { value: 10, label: '每 10 分钟（默认）' },
  { value: 30, label: '每 30 分钟' },
  { value: 60, label: '每小时' },
  { value: 360, label: '每 6 小时' },
  { value: 1440, label: '每天一次' },
];

const UPDATE_MIRROR_OPTIONS: ReadonlyArray<{ value: UpdateMirrorMode; label: string }> = [
  { value: 'auto', label: '国内镜像加速（推荐）' },
  { value: 'direct', label: 'GitHub 直连' },
  { value: 'custom', label: '自定义镜像' },
];

/** 格式化更新下载/安装阶段进度文案。 */
function formatUpdateProgressLabel(progress: UpdateProgressPayload | null): string {
  if (!progress) {
    return '正在准备更新…';
  }
  if (progress.phase === 'restarting') {
    return '正在重启应用…';
  }
  if (progress.phase === 'installing') {
    return '正在校验签名并安装…';
  }
  if (progress.percent !== null) {
    return `正在下载更新 ${progress.percent}%`;
  }
  return '正在下载更新…';
}

/** 从当前 URL Hash 中解析初始动作（如由系统托盘点击“检查更新”打开时携带 `action=check-update`）。 */
function parseInitialActionFromHash(): string | null {
  const hash = window.location.hash;
  const qIdx = hash.indexOf('?');
  if (qIdx < 0) {
    return null;
  }
  return new URLSearchParams(hash.slice(qIdx + 1)).get('action');
}

/** 从当前 URL Hash 中解析初始跳转页签（如 `#/main?tab=settings`）。 */
function parseInitialTabFromHash(): MainTab {
  const hash = window.location.hash;
  const qIdx = hash.indexOf('?');
  if (qIdx < 0) {
    return 'history';
  }
  const params = new URLSearchParams(hash.slice(qIdx + 1));
  const tab = params.get('tab');
  if (tab === 'devices' || tab === 'settings') {
    return tab;
  }
  return 'history';
}

/** 将内容类型映射为线性单色图标名称。 */
function kindIconName(kind: ContentKind): IconName {
  switch (kind) {
    case 'link':
      return 'link';
    case 'image_png':
      return 'image';
    case 'file':
      return 'file';
    default:
      return 'text';
  }
}

/** 从历史摘要提取卡片主标题与次行摘录。 */
function splitSummaryTitleAndExcerpt(item: HistorySummaryDto): {
  title: string;
  excerpt: string;
} {
  if (item.kind === 'file') {
    const title = item.primaryFileName
      ? item.fileCount > 1
        ? `${item.primaryFileName} 等 ${item.fileCount} 个文件`
        : item.primaryFileName
      : `${item.fileCount} 个共享文件`;
    const excerpt = `${formatHumanBytes(item.totalFileBytes)} · ${
      item.filesReadyLocally ? '已缓存到本地加密仓' : '跨网文件，点击按需下载'
    }`;
    return { title, excerpt };
  }
  if (item.kind === 'image_png') {
    const dim =
      item.imageWidth && item.imageHeight
        ? `${item.imageWidth} × ${item.imageHeight} PNG 图片`
        : 'PNG 图片';
    return { title: item.previewSummary || dim, excerpt: dim };
  }
  const raw = (item.previewSummary || '').trim() || '（空内容）';
  const lines = raw.split(/\r?\n/).filter((l) => l.trim().length > 0);
  if (lines.length <= 1) {
    return { title: raw, excerpt: item.kind === 'link' ? raw : '' };
  }
  return { title: lines[0], excerpt: lines.slice(1).join('\n') };
}

/** 将剩余秒数格式化为 `mm:ss` 倒计时文案。 */
function formatCountdown(remainingSecs: number): string {
  const safe = Math.max(0, Math.ceil(remainingSecs));
  const mins = Math.floor(safe / 60);
  const secs = safe % 60;
  return `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
}

/** 安全解析离线二维码 SVG，阻断潜在 `<script>`、`<foreignObject>` 与内联 `on*` 注入。 */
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
  const sanitize = (el: Element): void => {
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
        sanitize(child);
      }
    }
  };
  sanitize(root);
  return document.importNode(root, true) as unknown as SVGSVGElement;
}

/** 构造极简单色拨动开关。 */
function buildSwitch(checked: boolean, onToggle: (next: boolean) => void): HTMLButtonElement {
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.role = 'switch';
  updateSwitchState(btn, checked);
  const knob = document.createElement('span');
  knob.className = 'switch-knob';
  btn.append(knob);
  btn.addEventListener('click', () => {
    onToggle(btn.ariaChecked !== 'true');
  });
  return btn;
}

/** 就地同步拨动开关视觉与无障碍选中态。 */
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

/** 挂载主窗口视图到目标容器，并返回完整资源清理函数。 */
export function mountMainView(
  container: HTMLElement,
  platform: HostPlatform,
  applyAppearance: ApplyAppearanceFn,
): () => void {
  let disposed = false;
  let activeTab: MainTab = parseInitialTabFromHash();
  let sidebarCollapsed = false;
  let windowMaximized = false;

  let summary: RuntimeSummaryDto | null = null;
  let settings: DesktopSettingsView | null = null;
  let deviceGroup: DeviceGroupInfoDto | null = null;
  let diagnostics: NetworkDiagnosticsDto | null = null;
  let cacheUsage: CacheUsageDto | null = null;

  // 历史页状态（左列表 + 右侧内容详情）
  let filterKind: ContentKind | null = null;
  let pinnedOnly = false;
  let keyword = '';
  let historyItems: HistorySummaryDto[] = [];
  let nextCursor: HistoryCursorDto | null = null;
  let historyLoading = false;
  let selectedEventId: string | null = null;
  let selectedDetail: HistoryDetailDto | null = null;
  let selectedDetailLoading = false;
  let selectedDetailSeq = 0;
  let dragHovering = false;
  let copiedEventId: string | null = null;
  let copiedTimer: number | null = null;
  let searchDebounceTimer: number | null = null;
  let searchSeq = 0;

  // 有界图片卡片缩略图缓存（最多缓存 24 条，卸载时释放防内存增长）
  const imageThumbCache = new Map<string, string>();
  const imageThumbInflight = new Set<string>();

  // 按需图片 OCR 与二维码有界缓存（最多保留 16 条，避免常驻内存膨胀）
  const ocrResultCache = new Map<string, ImageOcrResultDto>();
  const ocrLoadingIds = new Set<string>();
  const ocrErrorMap = new Map<string, string>();

  // 共享轻量秒级倒计时刷新句柄（仅在存在活跃隐身或阅后即焚条目时启动）
  let liveCountdownTimer: number | null = null;
  let snoozeMenuOpen = false;
  let pasteStackToggleBusy = false;

  // 流式传输进度 100ms 节流队列
  const transferProgressMap = new Map<string, TransferProgressDto>();
  const dirtyProgressEventIds = new Set<string>();
  const progressCleanupTimers = new Map<string, number>();
  let progressFlushTimer: number | null = null;
  let lastProgressFlushAt = 0;

  // 独立模态弹窗状态（预览弹窗 / 发送内容弹窗 / 二次确认弹窗 / 6 位 SAS 人工确认弹窗）
  let previewModalDetail: HistoryDetailDto | null = null;
  let previewModalLoading = false;
  let sendModalOpen = false;
  let confirmDialog: ConfirmDialogState | null = null;
  let pairingConfirmReq: PairingConfirmRequestDto | null = null;
  let pairingConfirmBusy = false;
  let pairingConfirmTimer: number | null = null;

  // 设备页邀请与诊断状态
  let activeInvite: LanPairingInviteDto | null = null;
  let inviteCountdownTimer: number | null = null;
  let nearbyDevices: NearbyDeviceDto[] = [];
  let pairingBusy = false;
  let diagBusy = false;

  // 顶部独立提示条
  let notice: NoticeBanner | null = null;
  let noticeTimer: number | null = null;

  // 软件自动更新与「更新亮点」状态（参考 ZMemo 自动更新体验，零空闲轮询）
  const bundledReleaseNotes: readonly BundledReleaseNote[] =
    typeof __RELEASE_NOTES__ !== 'undefined' ? __RELEASE_NOTES__ : [];
  let appVersion: string = typeof __APP_VERSION__ === 'string' ? __APP_VERSION__ : '0.0.2';
  let updateCheck: UpdateCheckResultDto | null = null;
  let checkingUpdate = false;
  let manualCheckedOnce = false;
  let installingUpdate = false;
  let updateProgress: UpdateProgressPayload | null = null;
  let updateModalOpen = false;
  let whatsNewOpen = false;
  let whatsNewIsPostUpdate = false;
  let whatsNewSelectedVersion = '';
  let whatsNewCheckedOnStartup = false;
  let promptedUpdateVersion: string | null = null;
  let autoInstallAttemptedVersion: string | null = null;
  let autoInstallCancelledVersion: string | null = null;
  let deferredAutoUpdateVersion: string | null = null;
  let hasRunInitialUpdateCheck = false;
  let scheduledUpdateIntervalKey = '';
  let initialUpdateCheckTimer: number | null = null;
  let periodicUpdateCheckTimer: number | null = null;
  let autoInstallCountdownTimer: number | null = null;
  let deferredAutoInstallTimer: number | null = null;
  let pendingTriggerUpdateCheck = parseInitialActionFromHash() === 'check-update';

  const unlisteners: UnlistenFn[] = [];

  /** 安全注册事件监听。 */
  function registerUnlisten(promise: Promise<UnlistenFn>): void {
    void promise
      .then((unlisten) => {
        if (disposed) {
          unlisten();
        } else {
          unlisteners.push(unlisten);
        }
      })
      .catch(() => {});
  }

  /** 清理指定事件的失败进度自动清除定时器。 */
  function clearProgressCleanupTimer(eventId: string): void {
    const t = progressCleanupTimers.get(eventId);
    if (t !== undefined) {
      window.clearTimeout(t);
      progressCleanupTimers.delete(eventId);
    }
  }

  // ==================== 持久主窗口骨架 DOM ====================
  container.replaceChildren();

  const rootShell = document.createElement('div');
  rootShell.className = 'main-window-root';

  const veil = document.createElement('div');
  veil.className = 'window-veil';

  // --- 1. 统一原生感顶部栏（ZClip / 设备名 + 快捷列表键帽胶囊 + Windows 三键） ---
  const topbar = document.createElement('header');
  topbar.className = 'window-topbar';
  topbar.setAttribute('data-tauri-drag-region', '');

  const breadcrumb = document.createElement('div');
  breadcrumb.className = 'topbar-breadcrumb';
  const crumbBrand = document.createElement('span');
  crumbBrand.textContent = 'ZClip';
  const crumbSep = document.createElement('span');
  crumbSep.className = 'topbar-sep';
  crumbSep.textContent = '/';
  const crumbDevice = document.createElement('span');
  crumbDevice.className = 'topbar-device';
  crumbDevice.textContent = platform === 'macos' ? '我的 Mac' : '我的 Windows 电脑';
  breadcrumb.append(crumbBrand, crumbSep, crumbDevice);

  const topbarRight = document.createElement('div');
  topbarRight.className = 'topbar-right';

  const quickPillBtn = document.createElement('button');
  quickPillBtn.type = 'button';
  quickPillBtn.className = 'topbar-quick-pill';
  quickPillBtn.title = '打开或收起快捷剪贴板浮窗';
  const quickPillIcon = createIcon('quick-list', 15);
  const quickPillLabel = document.createElement('span');
  quickPillLabel.textContent = '快捷列表';
  const quickPillKeys = document.createElement('span');
  quickPillKeys.className = 'kbd-group';
  quickPillBtn.append(quickPillIcon, quickPillLabel, quickPillKeys);
  quickPillBtn.addEventListener('click', () => {
    void toggleQuickWindow().catch((err) => showNotice('error', toErrorMessage(err)));
  });

  topbarRight.append(quickPillBtn);

  // Windows 无边框模式在顶栏右侧无缝集成极简最小化/最大化/关闭按钮（双端视觉一致）
  let winMaxBtn: HTMLButtonElement | null = null;
  if (platform === 'windows') {
    const winControls = document.createElement('div');
    winControls.className = 'win-controls';

    const minBtn = document.createElement('button');
    minBtn.type = 'button';
    minBtn.className = 'win-ctrl-btn';
    minBtn.title = '最小化';
    minBtn.append(createIcon('minimize', 14));
    minBtn.addEventListener('click', () => void minimizeCurrentWindow());

    winMaxBtn = document.createElement('button');
    winMaxBtn.type = 'button';
    winMaxBtn.className = 'win-ctrl-btn';
    winMaxBtn.title = '最大化';
    winMaxBtn.append(createIcon('maximize', 13));
    winMaxBtn.addEventListener('click', () => {
      void toggleMaximizeCurrentWindow().then((maxed) => {
        windowMaximized = maxed;
        syncWinMaxIcon();
      });
    });

    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = 'win-ctrl-btn close';
    closeBtn.title = '关闭主窗口（后台常驻托盘）';
    closeBtn.append(createIcon('close', 14));
    closeBtn.addEventListener('click', () => void closeCurrentWindow());

    winControls.append(minBtn, winMaxBtn, closeBtn);
    topbarRight.append(winControls);

    topbar.addEventListener('dblclick', (evt) => {
      if ((evt.target as HTMLElement | null)?.closest('button')) {
        return;
      }
      void toggleMaximizeCurrentWindow().then((maxed) => {
        windowMaximized = maxed;
        syncWinMaxIcon();
      });
    });
  }

  function syncWinMaxIcon(): void {
    document.documentElement.setAttribute('data-maximized', windowMaximized ? 'true' : 'false');
    if (!winMaxBtn) {
      return;
    }
    winMaxBtn.replaceChildren(createIcon(windowMaximized ? 'restore' : 'maximize', 13));
    winMaxBtn.title = windowMaximized ? '还原窗口' : '最大化';
  }

  topbar.append(breadcrumb, topbarRight);

  // --- 2. 顶栏下方：可折叠左侧栏 + 主内容区 ---
  const bodyShell = document.createElement('div');
  bodyShell.className = 'main-body-shell';

  const aside = document.createElement('aside');
  aside.className = 'sidebar';

  const brandRow = document.createElement('div');
  brandRow.className = 'brand-row';
  const brandMark = document.createElement('div');
  brandMark.className = 'brand-mark';
  brandMark.append(createIcon('brand-z', 18));
  const brandTitle = document.createElement('span');
  brandTitle.className = 'brand-title';
  brandTitle.textContent = 'ZClip';
  brandRow.append(brandMark, brandTitle);

  const wsPill = document.createElement('div');
  wsPill.className = 'workspace-pill';
  const wsAvatar = document.createElement('div');
  wsAvatar.className = 'workspace-avatar';
  wsAvatar.textContent = 'ME';
  const wsInfo = document.createElement('div');
  wsInfo.className = 'workspace-info';
  const wsName = document.createElement('div');
  wsName.className = 'workspace-name';
  wsName.textContent = '我的设备空间';
  const wsSub = document.createElement('div');
  wsSub.className = 'workspace-sub';
  wsSub.textContent = '本机端到端加密';
  wsInfo.append(wsName, wsSub);
  wsPill.append(wsAvatar, wsInfo);

  const nav = document.createElement('nav');
  nav.className = 'nav-list';
  const navButtons = new Map<MainTab, HTMLButtonElement>();
  const navCounts = new Map<MainTab, HTMLSpanElement>();
  const navDefs: Array<{ id: MainTab; label: string; icon: IconName; hasCount: boolean }> = [
    { id: 'history', label: '剪贴板', icon: 'clipboard', hasCount: true },
    { id: 'devices', label: '设备', icon: 'devices', hasCount: true },
    { id: 'settings', label: '设置', icon: 'settings', hasCount: false },
  ];
  for (const def of navDefs) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = `nav-item${activeTab === def.id ? ' active' : ''}`;
    btn.title = def.label;
    btn.append(createIcon(def.icon, 18));
    const labelEl = document.createElement('span');
    labelEl.className = 'nav-label';
    labelEl.textContent = def.label;
    btn.append(labelEl);
    if (def.hasCount) {
      const countEl = document.createElement('span');
      countEl.className = 'nav-count';
      btn.append(countEl);
      navCounts.set(def.id, countEl);
    }
    btn.addEventListener('click', () => {
      switchTab(def.id);
    });
    navButtons.set(def.id, btn);
    nav.append(btn);
  }

  const sidebarBottom = document.createElement('div');
  sidebarBottom.className = 'sidebar-bottom';

  const statusBtn = document.createElement('button');
  statusBtn.type = 'button';
  statusBtn.className = 'sidebar-status-btn';
  statusBtn.title = '点击快速暂停或恢复同步';
  const statusDot = document.createElement('span');
  statusDot.className = 'status-dot';
  const statusText = document.createElement('span');
  statusText.className = 'sidebar-status-text';
  statusText.textContent = '直连可用';
  statusBtn.append(statusDot, statusText);
  statusBtn.addEventListener('click', () => {
    void handleTogglePause();
  });

  // 侧栏底部定时隐身与顺序粘贴队列克制微入口（收起态自动隐藏）
  const sidebarMicroRow = document.createElement('div');
  sidebarMicroRow.className = 'sidebar-micro-row';

  const snoozeToggleBtn = document.createElement('button');
  snoozeToggleBtn.type = 'button';
  snoozeToggleBtn.className = 'sidebar-micro-btn';
  snoozeToggleBtn.title = '定时隐身快捷切换';
  snoozeToggleBtn.append(createIcon('clock', 12));
  const snoozeToggleText = document.createElement('span');
  snoozeToggleText.textContent = '隐身';
  snoozeToggleBtn.append(snoozeToggleText);

  const sidebarStackBtn = document.createElement('button');
  sidebarStackBtn.type = 'button';
  sidebarStackBtn.className = 'sidebar-micro-btn';
  sidebarStackBtn.title = '切换顺序粘贴队列（Paste Stack）';
  sidebarStackBtn.append(createIcon('layers', 12));
  const sidebarStackText = document.createElement('span');
  sidebarStackText.textContent = '队列';
  sidebarStackBtn.append(sidebarStackText);
  sidebarStackBtn.addEventListener('click', () => {
    void handleTogglePasteStack();
  });

  sidebarMicroRow.append(snoozeToggleBtn, sidebarStackBtn);

  const snoozeMenu = document.createElement('div');
  snoozeMenu.className = 'sidebar-snooze-menu hidden';
  const snooze5Btn = document.createElement('button');
  snooze5Btn.type = 'button';
  snooze5Btn.className = 'sidebar-snooze-chip';
  snooze5Btn.textContent = '暂停 5 分钟';
  snooze5Btn.addEventListener('click', () => {
    snoozeMenuOpen = false;
    syncSnoozeMenu();
    void handlePauseForMinutes(5);
  });
  const snooze15Btn = document.createElement('button');
  snooze15Btn.type = 'button';
  snooze15Btn.className = 'sidebar-snooze-chip';
  snooze15Btn.textContent = '暂停 15 分钟';
  snooze15Btn.addEventListener('click', () => {
    snoozeMenuOpen = false;
    syncSnoozeMenu();
    void handlePauseForMinutes(15);
  });
  const snoozeResumeBtn = document.createElement('button');
  snoozeResumeBtn.type = 'button';
  snoozeResumeBtn.className = 'sidebar-snooze-chip';
  snoozeResumeBtn.textContent = '立即恢复';
  snoozeResumeBtn.addEventListener('click', () => {
    snoozeMenuOpen = false;
    syncSnoozeMenu();
    void handlePauseForMinutes(0);
  });
  snoozeMenu.append(snooze5Btn, snooze15Btn, snoozeResumeBtn);

  function syncSnoozeMenu(): void {
    snoozeMenu.classList.toggle('hidden', !snoozeMenuOpen || sidebarCollapsed);
    snoozeToggleBtn.className = `sidebar-micro-btn${
      snoozeMenuOpen || Boolean(formatPauseRemaining(summary?.pauseUntilMs ?? null)) ? ' active' : ''
    }`;
  }

  snoozeToggleBtn.addEventListener('click', () => {
    snoozeMenuOpen = !snoozeMenuOpen;
    syncSnoozeMenu();
  });

  const collapseBtn = document.createElement('button');
  collapseBtn.type = 'button';
  collapseBtn.className = 'sidebar-collapse-btn';
  collapseBtn.title = '收起导航栏';
  collapseBtn.append(createIcon('chevron-left', 15));
  collapseBtn.addEventListener('click', () => {
    const nextCollapsed = !sidebarCollapsed;
    sidebarCollapsed = nextCollapsed;
    syncSidebarCollapse();
    if (isTauriRuntime()) {
      void updateDesktopSettings({ sidebarCollapsed: nextCollapsed })
        .then((updated) => {
          if (!disposed) {
            settings = updated;
          }
        })
        .catch((err) => {
          if (!disposed) {
            sidebarCollapsed = !nextCollapsed;
            syncSidebarCollapse();
            showNotice('error', toErrorMessage(err));
          }
        });
    }
  });

  const versionBtn = document.createElement('button');
  versionBtn.type = 'button';
  versionBtn.className = 'sidebar-version-btn';
  versionBtn.title = '查看版本信息与检查更新';
  const versionDot = document.createElement('span');
  versionDot.className = 'sidebar-version-dot hidden';
  const versionText = document.createElement('span');
  versionText.textContent = `v${normalizeReleaseVersion(appVersion) || appVersion}`;
  versionBtn.append(versionDot, versionText);
  versionBtn.addEventListener('click', () => {
    switchTab('settings');
    window.requestAnimationFrame(() => {
      settingsHandles?.scrollToUpdater();
    });
  });

  sidebarBottom.append(statusBtn, sidebarMicroRow, snoozeMenu, versionBtn, collapseBtn);
  aside.append(brandRow, wsPill, nav, sidebarBottom);

  const workspace = document.createElement('main');
  workspace.className = 'workspace';

  const noticeHost = document.createElement('div');
  noticeHost.className = 'notice-host';

  const workspaceBody = document.createElement('div');
  workspaceBody.className = 'workspace-body';

  const tabHost = document.createElement('div');
  tabHost.className = 'tab-host';
  workspaceBody.append(tabHost);

  workspace.append(noticeHost, workspaceBody);
  bodyShell.append(aside, workspace);

  const dragOverlayHost = document.createElement('div');
  dragOverlayHost.className = 'overlay-host';
  const modalHost = document.createElement('div');
  modalHost.className = 'modal-host';

  rootShell.append(veil, topbar, bodyShell, dragOverlayHost, modalHost);
  container.append(rootShell);

  // 当前激活页的局部更新句柄
  interface HistoryTabHandles {
    syncToolbar: () => void;
    renderList: () => void;
    renderDetailPanel: () => void;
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
    updatePauseCountdownText: () => void;
    renderUpdaterArea: () => void;
    syncUpdaterProgress: () => void;
    scrollToUpdater: () => void;
  }

  let historyHandles: HistoryTabHandles | null = null;
  let devicesHandles: DevicesTabHandles | null = null;
  let settingsHandles: SettingsTabHandles | null = null;

  /** 切换主窗口激活标签页并触发按需数据刷新。 */
  function switchTab(next: MainTab): void {
    if (activeTab === next && tabHost.childElementCount > 0) {
      return;
    }
    activeTab = next;
    mountActiveTab();
    syncChrome();
    void refreshCurrentTab(false);
  }

  /** 同步左侧栏折叠样式与提示。 */
  function syncSidebarCollapse(): void {
    aside.classList.toggle('collapsed', sidebarCollapsed);
    collapseBtn.title = sidebarCollapsed ? '展开导航栏' : '收起导航栏';
    if (sidebarCollapsed) {
      snoozeMenuOpen = false;
    }
    syncSnoozeMenu();
  }

  /** 渲染顶部独立提示条（支持可选动作按钮，例如自动更新 3 秒倒计时取消）。 */
  function renderNoticeHost(): void {
    noticeHost.replaceChildren();
    if (!notice) {
      return;
    }
    const currentNotice = notice;
    const banner = document.createElement('div');
    banner.className = `notice-banner ${currentNotice.tone}`;
    const textEl = document.createElement('span');
    textEl.className = 'notice-banner-text';
    textEl.textContent = currentNotice.text;
    banner.append(textEl);
    if (currentNotice.actionLabel && currentNotice.onAction) {
      const actionFn = currentNotice.onAction;
      const actionBtn = document.createElement('button');
      actionBtn.type = 'button';
      actionBtn.className = 'notice-action-btn';
      actionBtn.textContent = currentNotice.actionLabel;
      actionBtn.addEventListener('click', () => {
        if (noticeTimer !== null) {
          window.clearTimeout(noticeTimer);
          noticeTimer = null;
        }
        notice = null;
        renderNoticeHost();
        actionFn();
      });
      banner.append(actionBtn);
    }
    noticeHost.append(banner);
  }

  /** 显示瞬时操作提示（默认 3.6 秒自动淡出，不重建主视图）。 */
  function showNotice(
    tone: NoticeBanner['tone'],
    text: string,
    opts?: { durationMs?: number; actionLabel?: string; onAction?: () => void },
  ): void {
    if (disposed) {
      return;
    }
    notice = {
      tone,
      text,
      actionLabel: opts?.actionLabel,
      onAction: opts?.onAction,
    };
    renderNoticeHost();
    if (noticeTimer !== null) {
      window.clearTimeout(noticeTimer);
    }
    noticeTimer = window.setTimeout(() => {
      noticeTimer = null;
      if (!disposed) {
        notice = null;
        renderNoticeHost();
      }
    }, opts?.durationMs ?? 3600);
  }

  /** 同步顶栏设备名、快捷键键帽、侧边栏计数与状态指示点。 */
  function syncChrome(): void {
    const devName =
      settings?.deviceName ??
      summary?.deviceName ??
      (platform === 'macos' ? '我的 Mac' : '我的 Windows 电脑');
    crumbDevice.textContent = devName;
    wsSub.textContent = summary ? `本机 · ${summary.deviceShortId}` : devName;

    // 顶栏「快捷列表」快捷键键帽
    const shortcutStr = settings?.quickShortcut ?? 'CommandOrControl+Shift+V';
    const caps = formatShortcutKeycaps(shortcutStr, platform);
    quickPillKeys.replaceChildren();
    for (const cap of caps) {
      const el = document.createElement('span');
      el.className = 'kbd-cap';
      el.textContent = cap;
      quickPillKeys.append(el);
    }

    for (const [id, btn] of navButtons) {
      btn.className = `nav-item${activeTab === id ? ' active' : ''}`;
    }
    const hc = navCounts.get('history');
    if (hc) {
      hc.textContent = summary ? String(summary.historyCount) : '';
    }
    const dc = navCounts.get('devices');
    if (dc) {
      dc.textContent = summary ? String(summary.pairedDeviceCount + 1) : '';
    }

    const paused = Boolean(summary?.paused);
    const pauseRem = formatPauseRemaining(summary?.pauseUntilMs ?? null);
    const channel = summary?.channelStatus ?? 'local_only';
    if (pauseRem) {
      statusDot.className = 'status-dot waiting';
      statusText.textContent = `隐身中 · 剩余 ${pauseRem}`;
    } else if (paused) {
      statusDot.className = 'status-dot waiting';
      statusText.textContent = '同步已暂停';
    } else if (channel === 'lan_direct' || channel === 'p2p_direct') {
      statusDot.className = 'status-dot';
      statusText.textContent = channel === 'p2p_direct' ? 'P2P 直连可用' : '直连可用';
    } else if (channel === 'relay') {
      statusDot.className = 'status-dot waiting';
      statusText.textContent = '中转已连接';
    } else {
      statusDot.className = 'status-dot neutral';
      statusText.textContent = '仅本机';
    }
    statusBtn.title = `${statusText.textContent}（点击${paused ? '恢复' : '暂停'}同步）`;

    const stackOn = Boolean(summary?.pasteStackEnabled);
    const stackCount = summary?.pasteStackCount ?? 0;
    sidebarStackBtn.className = `sidebar-micro-btn${stackOn ? ' active' : ''}`;
    sidebarStackText.textContent = stackOn ? `队列 ${stackCount}` : '队列';
    sidebarStackBtn.title = stackOn
      ? `顺序粘贴队列开启中（剩余 ${stackCount} 项，点击关闭）`
      : '开启顺序粘贴队列（Paste Stack）';

    snoozeResumeBtn.disabled = !paused && !pauseRem;
    const normVer = normalizeReleaseVersion(appVersion) || appVersion;
    versionText.textContent = updateCheck?.available && updateCheck.version
      ? `v${normVer} · 有新版`
      : `v${normVer}`;
    versionDot.classList.toggle('hidden', !(updateCheck?.available && updateCheck.version));
    versionBtn.title = updateCheck?.available && updateCheck.version
      ? `发现新版本 v${updateCheck.version}，点击前往更新`
      : `当前版本 v${normVer}，点击检查更新`;
    syncSnoozeMenu();
    syncSidebarCollapse();
    ensureLiveCountdownTimer();
  }

  /** 局部渲染文件拖拽遮罩。 */
  function renderDragOverlay(): void {
    dragOverlayHost.replaceChildren();
    if (!dragHovering) {
      return;
    }
    const overlay = document.createElement('div');
    overlay.className = 'drop-overlay';
    const card = document.createElement('div');
    card.className = 'drop-overlay-card';
    card.textContent = '松手即可流式端到端加密发送文件 / 照片至同步组';
    overlay.append(card);
    dragOverlayHost.append(overlay);
  }

  // ==================== 邀请与 6 位 SAS 倒计时 ====================

  function stopInviteCountdown(): void {
    if (inviteCountdownTimer !== null) {
      window.clearInterval(inviteCountdownTimer);
      inviteCountdownTimer = null;
    }
  }

  function tickInviteCountdown(): void {
    if (disposed || !activeInvite) {
      stopInviteCountdown();
      return;
    }
    const rem = Math.ceil((activeInvite.expiresAtMs - Date.now()) / 1000);
    if (rem <= 0) {
      stopInviteCountdown();
      activeInvite = null;
      devicesHandles?.renderInviteBox();
      showNotice('info', '当前配对邀请已过期，已自动清除失效邀请码');
      return;
    }
    devicesHandles?.updateInviteCountdownText();
  }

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

  function stopPairingConfirmTimer(): void {
    if (pairingConfirmTimer !== null) {
      window.clearInterval(pairingConfirmTimer);
      pairingConfirmTimer = null;
    }
  }

  function tickPairingConfirmCountdown(): void {
    if (disposed || !pairingConfirmReq) {
      stopPairingConfirmTimer();
      return;
    }
    const rem = Math.ceil((pairingConfirmReq.expiresAtMs - Date.now()) / 1000);
    if (rem <= 0) {
      stopPairingConfirmTimer();
      const peer = pairingConfirmReq.peerName;
      pairingConfirmReq = null;
      pairingConfirmBusy = false;
      renderModals();
      showNotice('info', `与设备「${peer}」的 6 位核对码确认已超时`);
      return;
    }
    const el = modalHost.querySelector<HTMLElement>('[data-pairing-confirm-countdown]');
    if (el) {
      el.textContent = `请在 ${formatCountdown(rem)} 内完成双端核对`;
    }
  }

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

  // ==================== 共享轻量秒级倒计时（定时隐身 + 阅后即焚） ====================

  function hasActiveLiveCountdown(): boolean {
    const now = Date.now();
    if (summary?.pauseUntilMs && summary.pauseUntilMs > now) {
      return true;
    }
    if (selectedDetail?.ephemeralExpiresAtMs && selectedDetail.ephemeralExpiresAtMs > now) {
      return true;
    }
    if (previewModalDetail?.ephemeralExpiresAtMs && previewModalDetail.ephemeralExpiresAtMs > now) {
      return true;
    }
    return historyItems.some((it) => it.ephemeralExpiresAtMs !== null && it.ephemeralExpiresAtMs > now);
  }

  function stopLiveCountdownTimer(): void {
    if (liveCountdownTimer !== null) {
      window.clearInterval(liveCountdownTimer);
      liveCountdownTimer = null;
    }
  }

  function tickLiveCountdowns(): void {
    if (disposed) {
      stopLiveCountdownTimer();
      return;
    }
    const now = Date.now();

    // 1. 原地更新侧栏与设置页定时隐身倒计时文字
    const pauseUntil = summary?.pauseUntilMs ?? null;
    if (pauseUntil !== null) {
      const pauseRem = formatPauseRemaining(pauseUntil, now);
      if (pauseRem) {
        statusText.textContent = `隐身中 · 剩余 ${pauseRem}`;
      } else if (summary && summary.pauseUntilMs !== null) {
        // 倒计时自然归零，刷新运行时摘要
        summary = { ...summary, pauseUntilMs: null };
        void loadCoreMeta();
      }
      settingsHandles?.updatePauseCountdownText();
    }

    // 2. 原地更新全部可见的阅后即焚倒计时徽标（零重建 DOM）
    const nodes = rootShell.querySelectorAll<HTMLElement>('[data-ephemeral-expires]');
    for (const node of nodes) {
      const raw = Number(node.dataset.ephemeralExpires);
      if (!Number.isFinite(raw)) {
        continue;
      }
      const prefix = node.dataset.ephemeralPrefix ?? '';
      const text = formatEphemeralRemaining(raw, now) ?? '即将焚毁';
      node.textContent = prefix ? `${prefix}${text}` : text;
    }

    if (!hasActiveLiveCountdown()) {
      stopLiveCountdownTimer();
    }
  }

  function ensureLiveCountdownTimer(): void {
    if (disposed) {
      stopLiveCountdownTimer();
      return;
    }
    if (hasActiveLiveCountdown()) {
      if (liveCountdownTimer === null) {
        liveCountdownTimer = window.setInterval(tickLiveCountdowns, 1000);
      }
    } else {
      stopLiveCountdownTimer();
    }
  }

  // ==================== 颜色预览条与图片原生 OCR 复用组件 ====================

  /** 构造紧凑颜色色块预览条（带 HEX / RGB 一键复制按钮）。 */
  function buildColorSwatchBar(text: string): HTMLElement | null {
    const parsed = parseClipboardColor(text);
    if (!parsed) {
      return null;
    }
    const bar = document.createElement('div');
    bar.className = 'detail-color-bar';

    const swatch = document.createElement('span');
    swatch.className = 'color-swatch-preview';
    swatch.style.setProperty('--swatch-color', parsed.css);

    const vals = document.createElement('div');
    vals.className = 'detail-color-values';
    const hexLine = document.createElement('div');
    hexLine.className = 'detail-color-hex';
    hexLine.textContent = parsed.hex;
    const rgbLine = document.createElement('div');
    rgbLine.className = 'detail-color-rgb';
    rgbLine.textContent = parsed.rgb;
    vals.append(hexLine, rgbLine);

    const actions = document.createElement('div');
    actions.className = 'detail-color-actions';

    const copyHexBtn = document.createElement('button');
    copyHexBtn.type = 'button';
    copyHexBtn.className = 'mini-action-btn';
    copyHexBtn.textContent = '复制 HEX';
    copyHexBtn.addEventListener('click', () => {
      void writePlainTextClipboard(parsed.hex).then((ok) => {
        if (!disposed) {
          showNotice(ok ? 'success' : 'error', ok ? `已复制色值 ${parsed.hex}` : '写入剪贴板失败');
        }
      });
    });

    const copyRgbBtn = document.createElement('button');
    copyRgbBtn.type = 'button';
    copyRgbBtn.className = 'mini-action-btn';
    copyRgbBtn.textContent = '复制 RGB';
    copyRgbBtn.addEventListener('click', () => {
      void writePlainTextClipboard(parsed.rgb).then((ok) => {
        if (!disposed) {
          showNotice(ok ? 'success' : 'error', ok ? `已复制色值 ${parsed.rgb}` : '写入剪贴板失败');
        }
      });
    });

    actions.append(copyHexBtn, copyRgbBtn);
    bar.append(swatch, vals, actions);
    return bar;
  }

  /** 按需调用原生 OCR 引擎识别图片文字与二维码并缓存结果。 */
  async function handleRecognizeImageOcr(eventId: string): Promise<void> {
    if (!isTauriRuntime() || ocrLoadingIds.has(eventId)) {
      return;
    }
    ocrLoadingIds.add(eventId);
    ocrErrorMap.delete(eventId);
    if (activeTab === 'history' && selectedDetail?.eventId === eventId) {
      historyHandles?.renderDetailPanel();
    }
    if (previewModalDetail?.eventId === eventId) {
      renderModals();
    }

    try {
      const result = await recognizeHistoryImageOcr(eventId);
      if (disposed) {
        return;
      }
      if (ocrResultCache.size >= OCR_CACHE_MAX && !ocrResultCache.has(eventId)) {
        const oldestKey = ocrResultCache.keys().next().value;
        if (oldestKey !== undefined) {
          ocrResultCache.delete(oldestKey);
        }
      }
      ocrResultCache.set(eventId, result);
      if (!result.text.trim() && result.qrCodes.length === 0) {
        showNotice('info', '已完成识别，未检测到文字或二维码');
      }
    } catch (err) {
      if (!disposed) {
        const msg = toErrorMessage(err);
        ocrErrorMap.set(eventId, msg);
        showNotice('error', msg);
      }
    } finally {
      ocrLoadingIds.delete(eventId);
      if (!disposed) {
        if (activeTab === 'history' && selectedDetail?.eventId === eventId) {
          historyHandles?.renderDetailPanel();
        }
        if (previewModalDetail?.eventId === eventId) {
          renderModals();
        }
      }
    }
  }

  /** 构造图片条目的原生 OCR & 二维码识别按钮与折叠结果盒（详情面板与预览弹窗共享）。 */
  function buildImageOcrSection(detail: HistoryDetailDto): HTMLElement | null {
    if (detail.kind !== 'image_png') {
      return null;
    }
    const section = document.createElement('div');
    section.className = 'ocr-section';

    const loading = ocrLoadingIds.has(detail.eventId);
    const result = ocrResultCache.get(detail.eventId);
    const errMsg = ocrErrorMap.get(detail.eventId);

    const triggerBtn = document.createElement('button');
    triggerBtn.type = 'button';
    triggerBtn.className = 'btn btn-sm ocr-trigger-btn';
    triggerBtn.disabled = loading;
    triggerBtn.append(
      createIcon('scan-text', 14),
      document.createTextNode(loading ? '识别中…' : '提取文字 / 二维码'),
    );
    triggerBtn.addEventListener('click', () => {
      void handleRecognizeImageOcr(detail.eventId);
    });
    section.append(triggerBtn);

    if (errMsg) {
      const errEl = document.createElement('div');
      errEl.className = 'ocr-error-text';
      errEl.textContent = errMsg;
      section.append(errEl);
    }

    if (result) {
      const detailsEl = document.createElement('details');
      detailsEl.className = 'ocr-result-box';
      detailsEl.open = true;

      const summaryEl = document.createElement('summary');
      summaryEl.className = 'ocr-result-summary';
      const hasText = result.text.trim().length > 0;
      const qrCount = result.qrCodes.length;
      const parts: string[] = [];
      if (hasText) {
        parts.push(`${result.text.trim().length} 字`);
      }
      if (qrCount > 0) {
        parts.push(`${qrCount} 个二维码`);
      }
      summaryEl.textContent =
        parts.length > 0
          ? `识别结果（${parts.join(' · ')}）`
          : `识别完成（${result.engine || '原生引擎'}）`;
      detailsEl.append(summaryEl);

      if (!hasText && qrCount === 0) {
        const emptyEl = document.createElement('div');
        emptyEl.className = 'ocr-empty-text';
        emptyEl.textContent = '未在图片中检测到可读文字或二维码';
        detailsEl.append(emptyEl);
      }

      if (hasText) {
        const textPre = document.createElement('div');
        textPre.className = 'ocr-text-content';
        textPre.textContent = result.text;
        detailsEl.append(textPre);

        const textActions = document.createElement('div');
        textActions.className = 'ocr-actions';

        const copyOcrBtn = document.createElement('button');
        copyOcrBtn.type = 'button';
        copyOcrBtn.className = 'mini-action-btn';
        copyOcrBtn.textContent = '复制识别文本';
        copyOcrBtn.addEventListener('click', () => {
          void writePlainTextClipboard(result.text).then((ok) => {
            if (!disposed) {
              showNotice(ok ? 'success' : 'error', ok ? '已复制识别文本' : '复制识别文本失败');
            }
          });
        });

        const syncOcrBtn = document.createElement('button');
        syncOcrBtn.type = 'button';
        syncOcrBtn.className = 'mini-action-btn';
        syncOcrBtn.textContent = '作为新文本同步';
        syncOcrBtn.addEventListener('click', () => {
          const text = result.text.trim();
          if (!text) {
            return;
          }
          const isLink = /^https?:\/\/\S+$/i.test(text);
          void addDemoItem({ kind: isLink ? 'link' : 'text', text })
            .then(() => {
              if (!disposed) {
                showNotice('success', '已将识别文本写入历史并同步');
                void refreshCurrentTab(true);
              }
            })
            .catch((err) => showNotice('error', toErrorMessage(err)));
        });

        textActions.append(copyOcrBtn, syncOcrBtn);
        detailsEl.append(textActions);
      }

      if (qrCount > 0) {
        const qrList = document.createElement('div');
        qrList.className = 'ocr-qr-list';
        result.qrCodes.forEach((qr, idx) => {
          const row = document.createElement('div');
          row.className = 'ocr-qr-row';
          const content = document.createElement('div');
          content.className = 'ocr-qr-value';
          content.title = qr;
          content.textContent = qrCount > 1 ? `QR #${idx + 1}: ${qr}` : qr;

          const qrBtns = document.createElement('div');
          qrBtns.className = 'ocr-qr-actions';

          const copyQrBtn = document.createElement('button');
          copyQrBtn.type = 'button';
          copyQrBtn.className = 'mini-action-btn';
          copyQrBtn.textContent = '复制';
          copyQrBtn.addEventListener('click', () => {
            void writePlainTextClipboard(qr).then((ok) => {
              if (!disposed) {
                showNotice(ok ? 'success' : 'error', ok ? '已复制二维码内容' : '复制失败');
              }
            });
          });
          qrBtns.append(copyQrBtn);

          if (/^https?:\/\/\S+$/i.test(qr.trim())) {
            const openQrBtn = document.createElement('button');
            openQrBtn.type = 'button';
            openQrBtn.className = 'mini-action-btn';
            openQrBtn.textContent = '打开链接';
            openQrBtn.addEventListener('click', () => {
              void openLinkInBrowser(qr.trim()).catch((err) =>
                showNotice('error', toErrorMessage(err)),
              );
            });
            qrBtns.append(openQrBtn);
          }

          row.append(content, qrBtns);
          qrList.append(row);
        });
        detailsEl.append(qrList);
      }

      section.append(detailsEl);
    }

    return section;
  }

  // ==================== 自动更新调度、安装进度与「更新亮点」 ====================

  /** 评估当前主窗口是否存在不宜重启打断的活跃操作。 */
  function getCurrentUpdateSafety() {
    const active = document.activeElement;
    const isEditingInput = Boolean(
      active &&
        (active.tagName === 'INPUT' ||
          active.tagName === 'TEXTAREA' ||
          (active as HTMLElement).isContentEditable),
    );
    return evaluateMainWindowUpdateSafety({
      hasActiveTransfers: transferProgressMap.size > 0,
      hasPairingConfirmModal: Boolean(pairingConfirmReq),
      hasActivePairingInvite: Boolean(activeInvite),
      hasInteractiveModal: Boolean(sendModalOpen || confirmDialog),
      isEditingInput,
    });
  }

  /** 就地更新设置页与发现新版弹窗内的下载进度条（不重建卡片与输入框）。 */
  function syncAllUpdateProgressDom(): void {
    settingsHandles?.syncUpdaterProgress();
    const modalFill = modalHost.querySelector<HTMLElement>('[data-update-modal-progress-fill]');
    const modalLabel = modalHost.querySelector<HTMLElement>('[data-update-modal-progress-label]');
    if (modalFill && updateProgress) {
      modalFill.style.width = `${updateProgress.percent ?? 15}%`;
    }
    if (modalLabel) {
      modalLabel.textContent = formatUpdateProgressLabel(updateProgress);
    }
  }

  /** 在合适时机自动重检此前因编辑或传输被安全暂缓的自动更新。 */
  function scheduleDeferredAutoUpdateRetry(delayMs = 2000): void {
    if (
      disposed ||
      !deferredAutoUpdateVersion ||
      !settings?.autoInstallUpdates ||
      installingUpdate
    ) {
      return;
    }
    if (deferredAutoInstallTimer !== null) {
      window.clearTimeout(deferredAutoInstallTimer);
    }
    deferredAutoInstallTimer = window.setTimeout(() => {
      deferredAutoInstallTimer = null;
      if (disposed || !deferredAutoUpdateVersion || !settings?.autoInstallUpdates) {
        return;
      }
      const ver = deferredAutoUpdateVersion;
      if (getCurrentUpdateSafety().safe) {
        void scheduleAutoInstall(ver);
      }
    }, delayMs);
  }

  /** 安排后台安全自动下载安装（带 3 秒可取消提示与后端重启前二次安全态确认）。 */
  async function scheduleAutoInstall(
    version: string,
    opts?: { immediate?: boolean },
  ): Promise<void> {
    if (
      disposed ||
      !isTauriRuntime() ||
      !settings?.autoInstallUpdates ||
      installingUpdate ||
      autoInstallCancelledVersion === version ||
      (autoInstallAttemptedVersion === version && !opts?.immediate)
    ) {
      return;
    }

    if (autoInstallCountdownTimer !== null) {
      window.clearTimeout(autoInstallCountdownTimer);
      autoInstallCountdownTimer = null;
    }
    if (deferredAutoInstallTimer !== null) {
      window.clearTimeout(deferredAutoInstallTimer);
      deferredAutoInstallTimer = null;
    }

    const preCheck = getCurrentUpdateSafety();
    if (!preCheck.safe) {
      deferredAutoUpdateVersion = version;
      showNotice('info', preCheck.reason ?? '检测到正在进行中的操作，已安全暂缓自动更新');
      return;
    }

    autoInstallAttemptedVersion = version;
    deferredAutoUpdateVersion = null;

    const runConfirmedInstall = async (): Promise<void> => {
      if (disposed || !settings?.autoInstallUpdates || autoInstallCancelledVersion === version) {
        autoInstallAttemptedVersion = null;
        return;
      }
      const secondCheck = getCurrentUpdateSafety();
      if (!secondCheck.safe) {
        deferredAutoUpdateVersion = version;
        autoInstallAttemptedVersion = null;
        showNotice('info', secondCheck.reason ?? '检测到正在进行中的操作，已安全暂缓自动更新');
        return;
      }
      installingUpdate = true;
      updateProgress = { phase: 'downloading', downloaded: 0, total: null, percent: 0 };
      settingsHandles?.renderUpdaterArea();
      showNotice('info', `正在后台下载并校验 v${version} 更新…`, { durationMs: 4200 });
      try {
        await installUpdate({ confirmBeforeInstall: true });
      } catch (err) {
        if (disposed) {
          return;
        }
        if (isUpdateDeferredError(err)) {
          deferredAutoUpdateVersion = version;
          autoInstallAttemptedVersion = null;
          showNotice('info', formatUpdateDeferredMessage(err));
        } else {
          autoInstallAttemptedVersion = null;
          deferredAutoUpdateVersion = version;
          showNotice('error', toErrorMessage(err), {
            durationMs: 5000,
            actionLabel: '重试',
            onAction: () => {
              autoInstallCancelledVersion = null;
              void scheduleAutoInstall(version, { immediate: true });
            },
          });
        }
      } finally {
        if (!disposed) {
          installingUpdate = false;
          updateProgress = null;
          settingsHandles?.renderUpdaterArea();
          renderModals();
        }
      }
    };

    if (opts?.immediate) {
      await runConfirmedInstall();
      return;
    }

    showNotice('info', `发现新版本 v${version}，3 秒后自动下载更新`, {
      durationMs: 3200,
      actionLabel: '暂不',
      onAction: () => {
        autoInstallCancelledVersion = version;
        deferredAutoUpdateVersion = null;
        if (autoInstallCountdownTimer !== null) {
          window.clearTimeout(autoInstallCountdownTimer);
          autoInstallCountdownTimer = null;
        }
        showNotice('info', '已暂缓自动更新，可随时在「设置 → 软件更新与关于」手动升级');
      },
    });

    autoInstallCountdownTimer = window.setTimeout(() => {
      autoInstallCountdownTimer = null;
      void runConfirmedInstall();
    }, 3000);
  }

  /** 执行人工触发的立即下载、验签与重启安装。 */
  async function handleManualInstallUpdate(): Promise<void> {
    if (disposed || installingUpdate) {
      return;
    }
    if (autoInstallCountdownTimer !== null) {
      window.clearTimeout(autoInstallCountdownTimer);
      autoInstallCountdownTimer = null;
    }
    if (deferredAutoInstallTimer !== null) {
      window.clearTimeout(deferredAutoInstallTimer);
      deferredAutoInstallTimer = null;
    }
    installingUpdate = true;
    updateProgress = { phase: 'downloading', downloaded: 0, total: null, percent: 0 };
    settingsHandles?.renderUpdaterArea();
    renderModals();
    try {
      await installUpdate();
    } catch (err) {
      if (!disposed) {
        installingUpdate = false;
        updateProgress = null;
        settingsHandles?.renderUpdaterArea();
        renderModals();
        showNotice('error', toErrorMessage(err), { durationMs: 4200 });
      }
    }
  }

  /** 执行后台静默检查更新（网络错误不污染设置页状态，仅发现新版时提示或自动安装）。 */
  async function runSilentUpdateCheck(): Promise<void> {
    if (!isTauriRuntime() || disposed || checkingUpdate || installingUpdate) {
      return;
    }
    checkingUpdate = true;
    try {
      const res = await checkForUpdate();
      if (disposed) {
        return;
      }
      if (res.available || !res.error) {
        updateCheck = res;
        syncChrome();
        settingsHandles?.renderUpdaterArea();
      }
      if (res.available && res.version) {
        if (settings?.autoInstallUpdates) {
          void scheduleAutoInstall(res.version);
        } else if (promptedUpdateVersion !== res.version) {
          promptedUpdateVersion = res.version;
          updateModalOpen = true;
          renderModals();
        }
      }
    } catch {
      // 静默检查忽略瞬时网络异常，不打扰用户。
    } finally {
      if (!disposed) {
        checkingUpdate = false;
        settingsHandles?.renderUpdaterArea();
      }
    }
  }

  /** 执行用户显式触发的手动检查更新（显示检查中状态与完整检查结论）。 */
  async function handleManualCheckUpdate(): Promise<void> {
    if (disposed || checkingUpdate || installingUpdate) {
      return;
    }
    if (!isTauriRuntime()) {
      showNotice('info', '当前处于纯浏览器预览模式，请在 ZClip 桌面应用中检查更新');
      return;
    }
    checkingUpdate = true;
    manualCheckedOnce = true;
    settingsHandles?.renderUpdaterArea();
    try {
      const res = await checkForUpdate();
      if (disposed) {
        return;
      }
      updateCheck = res;
      syncChrome();
      settingsHandles?.renderUpdaterArea();
      if (res.available && res.version) {
        showNotice('success', `发现新版本 v${res.version}`);
      } else if (res.error) {
        showNotice('error', res.error, { durationMs: 4200 });
      } else {
        showNotice(
          'success',
          `当前已是最新版本 v${res.currentVersion || appVersion}${res.source ? `（经 ${res.source}）` : ''}`,
        );
      }
    } catch (err) {
      if (!disposed) {
        showNotice('error', toErrorMessage(err), { durationMs: 4200 });
      }
    } finally {
      if (!disposed) {
        checkingUpdate = false;
        settingsHandles?.renderUpdaterArea();
      }
    }
  }

  /** 依据当前设置重排后台定期静默检查定时器（默认启动 8 秒后首检，之后按设定周期轮询）。 */
  function reconcileUpdateScheduler(): void {
    if (!isTauriRuntime() || disposed || !settings) {
      return;
    }
    const enabled = settings.autoCheckUpdates;
    const intervalMinutes = Math.min(1440, Math.max(5, Number(settings.updateCheckIntervalMinutes) || 10));
    const nextKey = enabled ? `on:${intervalMinutes}` : 'off';
    if (nextKey !== scheduledUpdateIntervalKey) {
      scheduledUpdateIntervalKey = nextKey;
      if (periodicUpdateCheckTimer !== null) {
        window.clearInterval(periodicUpdateCheckTimer);
        periodicUpdateCheckTimer = null;
      }
      if (enabled) {
        if (!hasRunInitialUpdateCheck) {
          hasRunInitialUpdateCheck = true;
          initialUpdateCheckTimer = window.setTimeout(() => {
            initialUpdateCheckTimer = null;
            void runSilentUpdateCheck();
          }, 8000);
        }
        periodicUpdateCheckTimer = window.setInterval(() => {
          void runSilentUpdateCheck();
        }, intervalMinutes * 60_000);
      } else if (initialUpdateCheckTimer !== null) {
        window.clearTimeout(initialUpdateCheckTimer);
        initialUpdateCheckTimer = null;
      }
    }

    // 若用户开启了自动安装且已知存在新版本，立即安全排程。
    if (settings.autoInstallUpdates && updateCheck?.available && updateCheck.version) {
      void scheduleAutoInstall(updateCheck.version);
    }
  }

  /** 打开「更新亮点」弹窗（支持升级后单次自动弹出或设置页手动回看历史版本）。 */
  function openWhatsNewModal(isPostUpdate: boolean): void {
    if (bundledReleaseNotes.length === 0) {
      showNotice('info', '当前暂无内置版本更新日志');
      return;
    }
    const matched = findReleaseNoteForVersion(bundledReleaseNotes, appVersion);
    whatsNewSelectedVersion = matched?.version ?? bundledReleaseNotes[0]?.version ?? '';
    whatsNewIsPostUpdate = isPostUpdate;
    whatsNewOpen = true;
    renderModals();
  }

  /** 关闭「更新亮点」弹窗并在升级后首展时持久化 `lastSeenVersion` 去重。 */
  function closeWhatsNewModal(): void {
    whatsNewOpen = false;
    renderModals();
    const normCurrent = normalizeReleaseVersion(appVersion);
    if (
      isTauriRuntime() &&
      normCurrent &&
      normalizeReleaseVersion(settings?.lastSeenVersion) !== normCurrent
    ) {
      void updateDesktopSettings({ lastSeenVersion: normCurrent })
        .then((updated) => {
          if (!disposed) {
            settings = updated;
          }
        })
        .catch(() => {});
    }
  }

  /** 首次加载设置后检查是否需要自动展示一次升级后的「更新亮点」弹窗。 */
  function evaluatePostUpdateWhatsNew(): void {
    if (whatsNewCheckedOnStartup || !settings || !isTauriRuntime() || disposed) {
      return;
    }
    whatsNewCheckedOnStartup = true;
    const normCurrent = normalizeReleaseVersion(appVersion);
    if (!normCurrent) {
      return;
    }
    // 首次安装或老版本首次启用该字段时仅静默登记当前版本，不打断初次使用。
    if (!settings.lastSeenVersion) {
      void updateDesktopSettings({ lastSeenVersion: normCurrent })
        .then((updated) => {
          if (!disposed) {
            settings = updated;
          }
        })
        .catch(() => {});
      return;
    }
    const entry = resolveWhatsNewToShow({
      currentVersion: normCurrent,
      lastSeenVersion: settings.lastSeenVersion,
      bundledNotes: bundledReleaseNotes,
    });
    if (entry) {
      openWhatsNewModal(true);
    }
  }

  // ==================== 数据拉取与业务操作 ====================

  async function loadCoreMeta(): Promise<void> {
    if (!isTauriRuntime()) {
      syncChrome();
      return;
    }
    try {
      const [rtSummary, rtSettings, grp, resolvedVer] = await Promise.all([
        getRuntimeSummary(),
        getDesktopSettings(),
        getDeviceGroupInfo().catch(() => null),
        getAppVersion().catch(() => appVersion),
      ]);
      if (disposed) {
        return;
      }
      summary = rtSummary;
      settings = rtSettings;
      if (resolvedVer) {
        appVersion = resolvedVer;
      }
      if (grp) {
        deviceGroup = grp;
      }
      sidebarCollapsed = rtSettings.sidebarCollapsed;
      applyAppearance(rtSettings.theme, rtSettings.glassEnabled, rtSettings.mainWindowTranslucency);
      syncChrome();
      devicesHandles?.patchReadOnly();
      settingsHandles?.patchReadOnly();
      reconcileUpdateScheduler();
      evaluatePostUpdateWhatsNew();
      if (pendingTriggerUpdateCheck) {
        pendingTriggerUpdateCheck = false;
        if (activeTab !== 'settings') {
          switchTab('settings');
        }
        window.requestAnimationFrame(() => {
          settingsHandles?.scrollToUpdater();
        });
        void handleManualCheckUpdate();
      }
      if (activeTab === 'history') {
        historyHandles?.renderDetailPanel();
      }
    } catch (err) {
      if (!disposed) {
        showNotice('error', toErrorMessage(err));
      }
    }
  }

  async function loadSelectedDetail(eventId: string | null): Promise<void> {
    selectedEventId = eventId;
    if (!eventId || !isTauriRuntime()) {
      selectedDetail = null;
      selectedDetailLoading = false;
      historyHandles?.renderDetailPanel();
      return;
    }
    const seq = ++selectedDetailSeq;
    selectedDetailLoading = true;
    historyHandles?.renderDetailPanel();
    try {
      const detail = await getHistoryDetail(eventId);
      if (disposed || seq !== selectedDetailSeq) {
        return;
      }
      selectedDetail = detail;
    } catch {
      if (!disposed && seq === selectedDetailSeq) {
        selectedDetail = null;
      }
    } finally {
      if (!disposed && seq === selectedDetailSeq) {
        selectedDetailLoading = false;
        historyHandles?.renderDetailPanel();
      }
    }
  }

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
    const limit = append
      ? Math.min(HISTORY_PAGE_SIZE, Math.max(1, HISTORY_MAX_LOADED - historyItems.length))
      : preserveLimit
        ? Math.min(HISTORY_MAX_LOADED, Math.max(HISTORY_PAGE_SIZE, historyItems.length))
        : HISTORY_PAGE_SIZE;

    const seq = ++searchSeq;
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
        limit,
      });
      if (disposed || seq !== searchSeq) {
        return;
      }
      const merged = append ? [...historyItems, ...page.items] : page.items;
      historyItems = merged.slice(0, HISTORY_MAX_LOADED);
      nextCursor = historyItems.length >= HISTORY_MAX_LOADED ? null : page.nextCursor;

      // 默认选中首条记录填充右侧「内容详情」面板
      if (historyItems.length === 0) {
        void loadSelectedDetail(null);
      } else if (!selectedEventId || !historyItems.some((i) => i.eventId === selectedEventId)) {
        void loadSelectedDetail(historyItems[0].eventId);
      } else if (!selectedDetail || selectedDetail.eventId !== selectedEventId) {
        void loadSelectedDetail(selectedEventId);
      }
    } catch (err) {
      if (!disposed && seq === searchSeq) {
        showNotice('error', toErrorMessage(err));
      }
    } finally {
      if (!disposed && seq === searchSeq) {
        historyLoading = false;
        historyHandles?.syncToolbar();
        historyHandles?.renderList();
      }
    }
  }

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

  async function loadCacheStats(): Promise<void> {
    if (!isTauriRuntime() || disposed) {
      return;
    }
    try {
      const usage = await getCacheUsage();
      if (!disposed) {
        cacheUsage = usage;
        settingsHandles?.patchReadOnly();
      }
    } catch {
      // 忽略瞬态错误。
    }
  }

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
          if (!disposed) {
            copiedEventId = null;
            historyHandles?.syncCopiedState();
          }
        }, 1200);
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

  async function handleOpenPreviewModal(eventId: string): Promise<void> {
    previewModalLoading = true;
    previewModalDetail = null;
    renderModals();
    try {
      const detail = await getHistoryDetail(eventId);
      if (disposed) {
        return;
      }
      if (!detail) {
        previewModalLoading = false;
        renderModals();
        showNotice('error', '该历史记录不存在或已被删除');
        return;
      }
      previewModalLoading = false;
      previewModalDetail = detail;
      renderModals();
    } catch (err) {
      if (!disposed) {
        previewModalLoading = false;
        renderModals();
        showNotice('error', toErrorMessage(err));
      }
    }
  }

  async function handleTogglePin(eventId: string, nextPinned: boolean): Promise<void> {
    try {
      const ok = await setHistoryPinned(eventId, nextPinned);
      if (!disposed && ok) {
        const target = historyItems.find((i) => i.eventId === eventId);
        if (target) {
          target.pinned = nextPinned;
        }
        if (selectedDetail && selectedDetail.eventId === eventId) {
          selectedDetail.pinned = nextPinned;
        }
        if (previewModalDetail && previewModalDetail.eventId === eventId) {
          previewModalDetail.pinned = nextPinned;
          renderModals();
        }
        historyHandles?.renderList();
        historyHandles?.renderDetailPanel();
        showNotice('success', nextPinned ? '已收藏，受自动清理保护' : '已取消收藏');
      }
    } catch (err) {
      if (!disposed) {
        showNotice('error', toErrorMessage(err));
      }
    }
  }

  function requestDeleteItem(eventId: string): void {
    confirmDialog = {
      title: '删除本机记录',
      message: '仅从本机加密历史库移除该条记录，并自动清理无引用分块缓存，不会影响其他设备。',
      confirmLabel: '确认删除',
      onConfirm: async () => {
        const deleted = await deleteHistoryItem(eventId);
        if (!disposed && deleted) {
          historyItems = historyItems.filter((i) => i.eventId !== eventId);
          if (selectedEventId === eventId) {
            void loadSelectedDetail(historyItems[0]?.eventId ?? null);
          }
          if (previewModalDetail?.eventId === eventId) {
            previewModalDetail = null;
          }
          historyHandles?.renderList();
          void loadCoreMeta();
        }
      },
    };
    renderModals();
  }

  async function handleDownloadFiles(eventId: string): Promise<void> {
    try {
      showNotice('info', '正在按需流式下载加密文件分块…');
      await downloadHistoryFiles(eventId);
      if (disposed) {
        return;
      }
      showNotice('success', '文件分块已解密校验完成');
      await loadHistory(false, { silent: true, preserveLimit: true });
      if (selectedEventId === eventId) {
        await loadSelectedDetail(eventId);
      }
      if (previewModalDetail?.eventId === eventId) {
        previewModalDetail = await getHistoryDetail(eventId);
        renderModals();
      }
    } catch (err) {
      if (!disposed) {
        showNotice('error', toErrorMessage(err));
      }
    }
  }

  async function handleSaveAndReveal(eventId: string): Promise<void> {
    try {
      const paths = await saveAndRevealHistoryFiles(eventId);
      if (!disposed && paths.length > 0) {
        showNotice('success', `已还原 ${paths.length} 个文件到下载目录并打开定位`);
      }
    } catch (err) {
      if (!disposed) {
        showNotice('error', toErrorMessage(err));
      }
    }
  }

  async function handlePickAndSendFiles(): Promise<void> {
    try {
      const created = await pickFilesAndSend();
      if (!disposed && created) {
        showNotice('success', `已加密分享 ${created.fileCount} 个文件`);
        await refreshCurrentTab(true);
      }
    } catch (err) {
      if (!disposed) {
        showNotice('error', toErrorMessage(err));
      }
    }
  }

  async function handleTogglePause(): Promise<void> {
    if (!isTauriRuntime()) {
      return;
    }
    const nextPaused = !(summary?.paused ?? false);
    try {
      summary = await setSyncPaused(nextPaused);
      if (!disposed) {
        syncChrome();
        settingsHandles?.patchReadOnly();
        showNotice('info', nextPaused ? '已暂停采集与同步' : '已恢复剪贴板同步');
      }
    } catch (err) {
      if (!disposed) {
        showNotice('error', toErrorMessage(err));
      }
    }
  }

  /** 定时隐身指定分钟数（0 表示立即恢复同步）。 */
  async function handlePauseForMinutes(minutes: number): Promise<void> {
    if (!isTauriRuntime()) {
      return;
    }
    try {
      summary = await pauseSyncForMinutes(minutes);
      if (!disposed) {
        syncChrome();
        settingsHandles?.patchReadOnly();
        showNotice(
          'info',
          minutes > 0 ? `已开启定时隐身 ${minutes} 分钟，期间不采集不同步` : '已恢复剪贴板同步',
        );
      }
    } catch (err) {
      if (!disposed) {
        showNotice('error', toErrorMessage(err));
      }
    }
  }

  /** 切换顺序粘贴队列（Paste Stack）开关并同步状态。 */
  async function handleTogglePasteStack(targetEnabled?: boolean): Promise<void> {
    if (!isTauriRuntime() || pasteStackToggleBusy) {
      return;
    }
    const nextEnabled = targetEnabled ?? !(summary?.pasteStackEnabled ?? false);
    pasteStackToggleBusy = true;
    try {
      const snap = await setPasteStackEnabled(nextEnabled);
      if (!disposed) {
        if (summary) {
          summary = {
            ...summary,
            pasteStackEnabled: snap.enabled,
            pasteStackCount: snap.items.length,
          };
        }
        syncChrome();
        settingsHandles?.patchReadOnly();
        showNotice(
          'info',
          snap.enabled ? '已开启顺序粘贴队列（Paste Stack）' : '已关闭顺序粘贴队列',
        );
      }
    } catch (err) {
      if (!disposed) {
        showNotice('error', toErrorMessage(err));
      }
    } finally {
      pasteStackToggleBusy = false;
    }
  }

  /** 保存单条历史记录的加密短备注并局部同步列表与详情。 */
  async function handleSaveHistoryNote(eventId: string, rawNote: string): Promise<boolean> {
    if (!isTauriRuntime()) {
      return false;
    }
    const normalized = rawNote.trim().slice(0, NOTE_MAX_LENGTH);
    const nextNote = normalized.length > 0 ? normalized : null;
    try {
      const ok = await setHistoryNote(eventId, nextNote);
      if (!disposed && ok) {
        const hit = historyItems.find((i) => i.eventId === eventId);
        if (hit) {
          hit.note = nextNote;
        }
        if (selectedDetail && selectedDetail.eventId === eventId) {
          selectedDetail.note = nextNote;
        }
        if (previewModalDetail && previewModalDetail.eventId === eventId) {
          previewModalDetail.note = nextNote;
          renderModals();
        }
        historyHandles?.renderList();
        showNotice('success', nextNote ? '已加密保存短备注' : '已清除短备注');
        return true;
      }
      return false;
    } catch (err) {
      if (!disposed) {
        showNotice('error', toErrorMessage(err));
      }
      return false;
    }
  }

  // ==================== 100ms 节流进度更新 ====================

  function flushDirtyProgressUpdates(): void {
    progressFlushTimer = null;
    lastProgressFlushAt = Date.now();
    if (disposed || dirtyProgressEventIds.size === 0) {
      return;
    }
    const ids = Array.from(dirtyProgressEventIds);
    dirtyProgressEventIds.clear();
    for (const id of ids) {
      historyHandles?.updateCardProgress(id);
    }
  }

  function scheduleProgressFlush(eventId: string, immediate = false): void {
    dirtyProgressEventIds.add(eventId);
    if (immediate) {
      if (progressFlushTimer !== null) {
        window.clearTimeout(progressFlushTimer);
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
      progressFlushTimer = window.setTimeout(
        flushDirtyProgressUpdates,
        Math.max(16, PROGRESS_THROTTLE_MS - elapsed),
      );
    }
  }

  // ==================== 页签 1：剪贴板（历史 + 右侧内容详情） ====================

  function mountHistoryTab(): HistoryTabHandles {
    tabHost.replaceChildren();

    const heading = document.createElement('div');
    heading.className = 'page-heading';
    const title = document.createElement('h1');
    title.className = 'page-title';
    title.textContent = '剪贴板';

    const headActions = document.createElement('div');
    headActions.className = 'page-heading-actions';

    const sendBtn = document.createElement('button');
    sendBtn.type = 'button';
    sendBtn.className = 'btn btn-primary btn-pill';
    sendBtn.append(createIcon('plus', 15));
    const sendBtnText = document.createElement('span');
    sendBtnText.textContent = '发送内容';
    sendBtn.append(sendBtnText);
    sendBtn.addEventListener('click', () => {
      sendModalOpen = true;
      renderModals();
    });

    headActions.append(sendBtn);
    heading.append(title, headActions);

    // 持久搜索栏（绝不随列表刷新销毁）
    const searchBar = document.createElement('div');
    searchBar.className = 'search-bar';
    searchBar.append(createIcon('search', 16));
    const searchInput = document.createElement('input');
    searchInput.type = 'search';
    searchInput.placeholder = '搜索你的剪贴板…';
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
    searchBar.append(searchInput);

    // 胶囊类型筛选栏
    const filterBar = document.createElement('div');
    filterBar.className = 'filter-pills';
    const filterDefs: Array<{ id: string; label: string; kind: ContentKind | null; fav?: boolean }> = [
      { id: 'all', label: '全部', kind: null },
      { id: 'text', label: '文本', kind: 'text' },
      { id: 'link', label: '链接', kind: 'link' },
      { id: 'image', label: '图片', kind: 'image_png' },
      { id: 'file', label: '文件', kind: 'file' },
      { id: 'fav', label: '收藏', kind: null, fav: true },
    ];
    const filterButtons = new Map<string, HTMLButtonElement>();
    for (const def of filterDefs) {
      const btn = document.createElement('button');
      btn.type = 'button';
      const initialActive = def.fav ? pinnedOnly : !pinnedOnly && filterKind === def.kind;
      btn.className = `filter-pill${initialActive ? ' active' : ''}`;
      if (def.fav) {
        btn.append(createIcon('star', 13));
      }
      const sp = document.createElement('span');
      sp.textContent = def.label;
      btn.append(sp);
      btn.addEventListener('click', () => {
        if (def.fav) {
          pinnedOnly = !pinnedOnly;
        } else {
          filterKind = def.kind;
          pinnedOnly = false;
        }
        syncToolbar();
        void loadHistory(false, { silent: false, preserveLimit: false });
      });
      filterButtons.set(def.id, btn);
      filterBar.append(btn);
    }

    // 两栏主从结构：左侧历史列表 + 右侧固定内容详情
    const split = document.createElement('div');
    split.className = 'history-split';

    const leftCol = document.createElement('div');
    const caption = document.createElement('div');
    caption.className = 'section-caption';
    caption.textContent = '最近记录 · 0';
    const feedEl = document.createElement('div');
    feedEl.className = 'history-feed';
    const loadMoreHost = document.createElement('div');
    loadMoreHost.className = 'load-more-row';
    leftCol.append(caption, feedEl, loadMoreHost);

    const detailPanel = document.createElement('aside');
    detailPanel.className = 'detail-panel';

    // 持久加密短备注输入框（保护聚焦态与中文 IME 组词不被后台刷新清空）
    let noteBoundEventId: string | null = null;
    let noteComposing = false;
    let noteSaving = false;
    const noteSection = document.createElement('div');
    noteSection.className = 'detail-note-row';
    const noteInputWrap = document.createElement('div');
    noteInputWrap.className = 'detail-note-input-wrap';
    noteInputWrap.append(createIcon('tag', 13));
    const noteInput = document.createElement('input');
    noteInput.type = 'text';
    noteInput.className = 'detail-note-input';
    noteInput.maxLength = NOTE_MAX_LENGTH;
    noteInput.placeholder = '添加加密短备注（回车保存，最多 120 字）';
    const noteSaveBtn = document.createElement('button');
    noteSaveBtn.type = 'button';
    noteSaveBtn.className = 'mini-action-btn';
    noteSaveBtn.textContent = '保存';
    noteInputWrap.append(noteInput);
    noteSection.append(noteInputWrap, noteSaveBtn);

    const submitNote = (): void => {
      if (!noteBoundEventId || noteSaving || noteComposing) {
        return;
      }
      const targetId = noteBoundEventId;
      noteSaving = true;
      noteSaveBtn.disabled = true;
      void handleSaveHistoryNote(targetId, noteInput.value).finally(() => {
        noteSaving = false;
        noteSaveBtn.disabled = false;
      });
    };
    noteInput.addEventListener('compositionstart', () => {
      noteComposing = true;
    });
    noteInput.addEventListener('compositionend', () => {
      noteComposing = false;
    });
    noteInput.addEventListener('keydown', (evt) => {
      if (evt.key === 'Enter' && !evt.isComposing && evt.keyCode !== 229 && !noteComposing) {
        evt.preventDefault();
        submitNote();
      }
    });
    noteSaveBtn.addEventListener('click', () => {
      submitNote();
    });

    split.append(leftCol, detailPanel);
    tabHost.append(heading, searchBar, filterBar, split);

    function syncToolbar(): void {
      for (const def of filterDefs) {
        const btn = filterButtons.get(def.id);
        if (!btn) {
          continue;
        }
        const active = def.fav ? pinnedOnly : !pinnedOnly && filterKind === def.kind;
        btn.className = `filter-pill${active ? ' active' : ''}`;
      }
      caption.textContent = `最近记录 · ${historyItems.length}`;
    }

    function applyProgressDom(progressHost: HTMLElement, prog: TransferProgressDto | undefined): void {
      if (!prog) {
        progressHost.replaceChildren();
        progressHost.classList.add('hidden');
        return;
      }
      progressHost.classList.remove('hidden');
      let fill = progressHost.querySelector<HTMLElement>('.progress-fill');
      let label = progressHost.querySelector<HTMLElement>('.progress-label');
      if (!fill || !label) {
        progressHost.replaceChildren();
        const track = document.createElement('div');
        track.className = 'progress-track';
        fill = document.createElement('div');
        fill.className = 'progress-fill';
        track.append(fill);
        label = document.createElement('div');
        label.className = 'progress-label';
        progressHost.append(track, label);
      }
      const pct =
        prog.totalBytes > 0
          ? Math.min(100, Math.round((prog.bytesDone / prog.totalBytes) * 100))
          : prog.totalChunks > 0
            ? Math.min(100, Math.round((prog.completedChunks / prog.totalChunks) * 100))
            : 0;
      fill.style.width = `${pct}%`;
      fill.className = `progress-fill${prog.error ? ' error' : ''}`;
      label.className = `progress-label${prog.error ? ' error' : ''}`;
      label.textContent = prog.error
        ? `传输失败：${prog.error}`
        : `加密下载中 ${pct}%（${prog.completedChunks}/${prog.totalChunks} 分块 · ${formatHumanBytes(prog.bytesDone)} / ${formatHumanBytes(prog.totalBytes)}）`;
    }

    function updateCardProgress(eventId: string): void {
      const host = findElementByDataset(
        feedEl,
        '[data-progress-event-id]',
        'progressEventId',
        eventId,
      );
      if (host) {
        applyProgressDom(host, transferProgressMap.get(eventId));
      }
    }

    function syncCopiedState(): void {
      const cards = feedEl.querySelectorAll<HTMLElement>('.clip-card');
      for (const card of cards) {
        const eid = card.dataset.eventId ?? '';
        const isCopied = copiedEventId === eid;
        const isSel = selectedEventId === eid;
        card.className = `clip-card${isSel ? ' selected' : ''}${isCopied ? ' copied' : ''}`;
        const slot = card.querySelector<HTMLElement>('.clip-actions-slot');
        const copiedBadge = card.querySelector<HTMLElement>('.clip-copied-pill');
        const btnWrap = card.querySelector<HTMLElement>('.clip-btn-group');
        if (slot && copiedBadge && btnWrap) {
          copiedBadge.classList.toggle('hidden', !isCopied);
          btnWrap.classList.toggle('hidden', isCopied);
        }
      }
    }

    function renderDetailPanel(): void {
      // 正在聚焦编辑同一条记录的短备注（或中文 IME 组词中）时，跳过重建防打断输入
      const editingSameNote =
        selectedDetail !== null &&
        noteBoundEventId === selectedDetail.eventId &&
        (document.activeElement === noteInput || noteComposing);
      if (editingSameNote) {
        return;
      }

      detailPanel.replaceChildren();

      const head = document.createElement('div');
      head.className = 'detail-head';
      const eye = document.createElement('span');
      eye.className = 'detail-eyebrow';
      eye.textContent = '内容详情';
      head.append(eye);

      if (selectedEventId) {
        const delBtn = document.createElement('button');
        delBtn.type = 'button';
        delBtn.className = 'icon-btn danger';
        delBtn.title = '从本机历史删除';
        delBtn.append(createIcon('trash', 15));
        const eid = selectedEventId;
        delBtn.addEventListener('click', () => requestDeleteItem(eid));
        head.append(delBtn);
      }
      detailPanel.append(head);

      if (selectedDetailLoading) {
        noteBoundEventId = null;
        const loadingBox = document.createElement('div');
        loadingBox.className = 'detail-empty';
        loadingBox.textContent = '正在解密加载详情…';
        detailPanel.append(loadingBox);
        return;
      }

      if (!selectedDetail) {
        noteBoundEventId = null;
        const empty = document.createElement('div');
        empty.className = 'detail-empty';
        empty.textContent = '选择左侧任意一条剪贴板记录以查看完整内容与投递状态';
        detailPanel.append(empty);
        return;
      }

      const detail = selectedDetail;
      const body = document.createElement('div');
      body.className = 'detail-body';

      const summaryItem = historyItems.find((i) => i.eventId === detail.eventId);
      const headingText = summaryItem
        ? splitSummaryTitleAndExcerpt(summaryItem).title
        : formatContentKindLabel(detail.kind);
      const h2 = document.createElement('h2');
      h2.className = 'detail-title';
      h2.textContent = headingText;
      body.append(h2);

      // 纯颜色文本：顶部紧凑色块预览条与 HEX / RGB 快捷复制
      if (detail.kind === 'text' && detail.text) {
        const colorBar = buildColorSwatchBar(detail.text);
        if (colorBar) {
          body.append(colorBar);
        }
      }

      // 正文 / 图片 / 文件清单预览盒
      const box = document.createElement('div');
      box.className = 'detail-preview-box';
      if (detail.kind === 'image_png' && detail.imageDataUrl) {
        const img = document.createElement('img');
        img.className = 'detail-image';
        img.src = detail.imageDataUrl;
        img.alt = '剪贴板图片预览';
        box.append(img);
      } else if (detail.kind === 'file') {
        if (detail.imageDataUrl) {
          const thumb = document.createElement('img');
          thumb.className = 'detail-image';
          thumb.src = detail.imageDataUrl;
          thumb.alt = '照片文件预览';
          box.append(thumb);
        }
        for (const f of detail.files) {
          const line = document.createElement('div');
          line.textContent = `${f.relativeName} · ${formatHumanBytes(f.sizeBytes)}`;
          box.append(line);
        }
      } else {
        box.textContent = detail.text ?? '（空内容）';
      }
      body.append(box);

      // 图片条目按需原生 OCR & 二维码识别区
      const ocrSection = buildImageOcrSection(detail);
      if (ocrSection) {
        body.append(ocrSection);
      }

      // 加密短备注单行编辑区（仅未聚焦时同步值，完整保护输入与中文 IME）
      const switchedRecord = noteBoundEventId !== detail.eventId;
      noteBoundEventId = detail.eventId;
      if (switchedRecord || (document.activeElement !== noteInput && !noteComposing)) {
        noteInput.value = detail.note ?? '';
      }
      body.append(noteSection);

      // 主操作胶囊按钮
      if (detail.kind === 'file' && !detail.filesReadyLocally) {
        const dlBtn = document.createElement('button');
        dlBtn.type = 'button';
        dlBtn.className = 'btn btn-primary btn-pill detail-cta';
        dlBtn.append(createIcon('download', 15), document.createTextNode('下载加密文件'));
        dlBtn.addEventListener('click', () => void handleDownloadFiles(detail.eventId));
        body.append(dlBtn);
      } else {
        const copyBtn = document.createElement('button');
        copyBtn.type = 'button';
        copyBtn.className = 'btn btn-primary btn-pill detail-cta';
        copyBtn.append(
          createIcon('copy', 15),
          document.createTextNode(detail.kind === 'file' ? '复制文件到剪贴板' : '复制内容'),
        );
        copyBtn.addEventListener('click', () => {
          void handleCopyCard(detail.eventId).then((ok) => {
            if (ok) {
              showNotice('success', '已写入本机系统剪贴板');
            }
          });
        });
        body.append(copyBtn);

        if (detail.kind === 'file') {
          const saveBtn = document.createElement('button');
          saveBtn.type = 'button';
          saveBtn.className = 'btn btn-pill detail-cta';
          saveBtn.append(createIcon('folder', 15), document.createTextNode('保存到下载并定位'));
          saveBtn.addEventListener('click', () => void handleSaveAndReveal(detail.eventId));
          body.append(saveBtn);
        } else if (detail.kind === 'link' && detail.text) {
          const linkText = detail.text;
          const openBtn = document.createElement('button');
          openBtn.type = 'button';
          openBtn.className = 'btn btn-pill detail-cta';
          openBtn.append(createIcon('globe', 15), document.createTextNode('在浏览器打开'));
          openBtn.addEventListener('click', () => {
            void openLinkInBrowser(linkText).catch((err) => showNotice('error', toErrorMessage(err)));
          });
          body.append(openBtn);
        }
      }

      // 来源、阅后即焚与时间元信息
      const metaBlock = document.createElement('div');
      metaBlock.className = 'detail-meta-block';
      const srcLine = document.createElement('div');
      srcLine.textContent = `来源：${
        detail.isLocal ? settings?.deviceName ?? '本机' : detail.sourceDeviceShortId
      } · ${formatTimestamp(detail.createdAtMs)}`;
      const attrLine = document.createElement('div');
      attrLine.textContent = detail.isBackfill
        ? '离线补收事件 · 仅记录历史不覆盖剪贴板'
        : detail.isStartup
          ? '启动基线采集 · 端到端加密保存'
          : '实时事件 · 逐目标独立端到端加密';
      metaBlock.append(srcLine, attrLine);

      if (detail.ephemeralExpiresAtMs !== null) {
        const ephLine = document.createElement('div');
        ephLine.className = 'detail-ephemeral-line';
        ephLine.append(createIcon('clock', 12));
        const ephText = document.createElement('span');
        ephText.dataset.ephemeralExpires = String(detail.ephemeralExpiresAtMs);
        ephText.textContent = formatEphemeralRemaining(detail.ephemeralExpiresAtMs) ?? '即将焚毁';
        ephLine.append(ephText);
        metaBlock.append(ephLine);
      }
      body.append(metaBlock);

      // 逐设备路由/投递状态列表（复刻截图右下角）
      const peers = deviceGroup?.members.filter((m) => !m.isSelf) ?? [];
      if (peers.length > 0) {
        const dTitle = document.createElement('div');
        dTitle.className = 'detail-delivery-title';
        dTitle.textContent = '逐设备通道状态';
        body.append(dTitle);

        for (const peer of peers) {
          const dRow = document.createElement('div');
          dRow.className = 'detail-delivery-row';
          const left = document.createElement('div');
          const dName = document.createElement('div');
          dName.className = 'detail-delivery-name';
          dName.textContent = peer.displayName;
          const dSub = document.createElement('div');
          dSub.className = 'detail-delivery-sub';
          dSub.textContent = formatRouteLabel(peer.activeRoute);
          left.append(dName, dSub);

          const badge = document.createElement('span');
          const online = peer.activeRoute !== 'offline' && peer.activeRoute !== 'unknown';
          badge.className = `badge${online ? ' badge-ok' : ' badge-warn'}`;
          badge.textContent = online ? '已同步通路' : '等待上线';
          dRow.append(left, badge);
          body.append(dRow);
        }
      }

      detailPanel.append(body);
      ensureLiveCountdownTimer();
    }

    function renderList(): void {
      const savedScroll = workspaceBody.scrollTop;
      syncToolbar();
      feedEl.replaceChildren();
      loadMoreHost.replaceChildren();

      if (historyItems.length === 0) {
        const empty = document.createElement('div');
        empty.className = 'empty-state';
        empty.textContent = historyLoading
          ? '正在加密检索本地历史…'
          : pinnedOnly
            ? '暂无收藏的剪贴板记录'
            : keyword.trim()
              ? '未找到匹配的历史记录'
              : '复制文本、链接、截图，或点击右上角「发送内容」/ 拖入文件即可开始同步';
        feedEl.append(empty);
        renderDetailPanel();
        return;
      }

      for (const item of historyItems) {
        const isSel = selectedEventId === item.eventId;
        const isCopied = copiedEventId === item.eventId;
        const { title: cardTitle, excerpt } = splitSummaryTitleAndExcerpt(item);

        const card = document.createElement('article');
        card.className = `clip-card${isSel ? ' selected' : ''}${isCopied ? ' copied' : ''}`;
        card.dataset.eventId = item.eventId;

        const body = document.createElement('div');
        body.className = 'clip-card-body';

        const iconBox = document.createElement('div');
        iconBox.className = 'clip-icon-box';
        iconBox.append(createIcon(kindIconName(item.kind), 17));

        const main = document.createElement('div');
        main.className = 'clip-main';

        const titleRow = document.createElement('div');
        titleRow.className = 'clip-title-row';

        const titleEl = document.createElement('div');
        titleEl.className = 'clip-title';
        if (item.kind === 'text') {
          const parsedColor = parseClipboardColor(item.previewSummary);
          if (parsedColor) {
            const swatchDot = document.createElement('span');
            swatchDot.className = 'color-swatch-dot';
            swatchDot.style.setProperty('--swatch-color', parsedColor.css);
            swatchDot.title = `${parsedColor.hex} · ${parsedColor.rgb}`;
            titleEl.append(swatchDot);
          }
        }
        const titleTextSpan = document.createElement('span');
        titleTextSpan.className = 'clip-title-text';
        titleTextSpan.textContent = cardTitle;
        titleEl.append(titleTextSpan);

        // 右上角操作区 + 等宽“已复制”占位（防卡片高度跳动）
        const actionsSlot = document.createElement('div');
        actionsSlot.className = 'clip-actions-slot';

        const copiedPill = document.createElement('span');
        copiedPill.className = `clip-copied-pill${isCopied ? '' : ' hidden'}`;
        copiedPill.append(createIcon('check', 13), document.createTextNode('已复制'));

        const btnGroup = document.createElement('span');
        btnGroup.className = `clip-btn-group${isCopied ? ' hidden' : ''}`;
        btnGroup.style.display = 'inline-flex';
        btnGroup.style.gap = '2px';

        const pinBtn = document.createElement('button');
        pinBtn.type = 'button';
        pinBtn.className = `icon-btn${item.pinned ? ' pin-active' : ''}`;
        pinBtn.title = item.pinned ? '取消收藏' : '收藏保护（免自动清理）';
        pinBtn.append(createIcon(item.pinned ? 'star-filled' : 'star', 14));
        pinBtn.addEventListener('click', (evt) => {
          evt.stopPropagation();
          void handleTogglePin(item.eventId, !item.pinned);
        });

        const eyeBtn = document.createElement('button');
        eyeBtn.type = 'button';
        eyeBtn.className = 'icon-btn';
        eyeBtn.title = '独立预览';
        eyeBtn.append(createIcon('eye', 15));
        eyeBtn.addEventListener('click', (evt) => {
          evt.stopPropagation();
          void handleOpenPreviewModal(item.eventId);
        });

        const delBtn = document.createElement('button');
        delBtn.type = 'button';
        delBtn.className = 'icon-btn danger';
        delBtn.title = '从本机删除';
        delBtn.append(createIcon('trash', 15));
        delBtn.addEventListener('click', (evt) => {
          evt.stopPropagation();
          requestDeleteItem(item.eventId);
        });

        btnGroup.append(pinBtn, eyeBtn, delBtn);
        actionsSlot.append(copiedPill, btnGroup);
        titleRow.append(titleEl, actionsSlot);
        main.append(titleRow);

        if (item.kind === 'image_png') {
          const thumbBox = document.createElement('div');
          thumbBox.className = 'clip-thumb-box';
          const cachedUrl = imageThumbCache.get(item.eventId);
          if (cachedUrl) {
            const img = document.createElement('img');
            img.className = 'clip-thumb-img';
            img.src = cachedUrl;
            img.alt = cardTitle;
            thumbBox.append(img);
            main.append(thumbBox);
          } else {
            if (excerpt) {
              const excerptEl = document.createElement('div');
              excerptEl.className = 'clip-excerpt';
              excerptEl.textContent = excerpt;
              main.append(excerptEl);
            }
            if (isTauriRuntime() && !imageThumbInflight.has(item.eventId)) {
              imageThumbInflight.add(item.eventId);
              void getHistoryDetail(item.eventId)
                .then((detail) => {
                  imageThumbInflight.delete(item.eventId);
                  if (disposed || !detail?.imageDataUrl) {
                    return;
                  }
                  if (imageThumbCache.size >= IMAGE_THUMB_CACHE_MAX) {
                    const oldestKey = imageThumbCache.keys().next().value;
                    if (oldestKey !== undefined) {
                      imageThumbCache.delete(oldestKey);
                    }
                  }
                  imageThumbCache.set(item.eventId, detail.imageDataUrl);
                  if (activeTab === 'history') {
                    historyHandles?.renderList();
                  }
                })
                .catch(() => {
                  imageThumbInflight.delete(item.eventId);
                });
            }
          }
        } else if (excerpt) {
          const excerptEl = document.createElement('div');
          excerptEl.className = 'clip-excerpt';
          excerptEl.textContent = excerpt;
          main.append(excerptEl);
        }

        // 文件快捷操作与流式下载进度条
        if (item.kind === 'file') {
          const fileRow = document.createElement('div');
          fileRow.className = 'clip-file-meta';
          if (!item.filesReadyLocally) {
            const dlBtn = document.createElement('button');
            dlBtn.type = 'button';
            dlBtn.className = 'btn btn-primary btn-sm';
            dlBtn.append(createIcon('download', 13), document.createTextNode('按需下载'));
            dlBtn.addEventListener('click', (evt) => {
              evt.stopPropagation();
              void handleDownloadFiles(item.eventId);
            });
            fileRow.append(dlBtn);
          } else {
            const revealBtn = document.createElement('button');
            revealBtn.type = 'button';
            revealBtn.className = 'btn btn-sm';
            revealBtn.append(createIcon('folder', 13), document.createTextNode('保存并定位'));
            revealBtn.addEventListener('click', (evt) => {
              evt.stopPropagation();
              void handleSaveAndReveal(item.eventId);
            });
            fileRow.append(revealBtn);
          }
          main.append(fileRow);

          const progressHost = document.createElement('div');
          progressHost.className = 'progress-wrap hidden';
          progressHost.dataset.progressEventId = item.eventId;
          applyProgressDom(progressHost, transferProgressMap.get(item.eventId));
          main.append(progressHost);
        }

        body.append(iconBox, main);

        // 卡片底部信息带（InfoBand — 复刻 cards-infoband-light-v5.png）
        const band = document.createElement('div');
        band.className = 'clip-band';

        const bandLeft = document.createElement('div');
        bandLeft.className = 'clip-band-left';

        const sourceSpan = document.createElement('span');
        sourceSpan.className = 'clip-band-source';
        const srcLabel = item.isLocal
          ? settings?.deviceName ?? '本机'
          : item.sourceDeviceShortId;
        sourceSpan.textContent = `${srcLabel} · ${formatRelativeTime(item.createdAtMs)}`;
        bandLeft.append(sourceSpan);

        const noteText = item.note?.trim();
        if (noteText) {
          const noteBadge = document.createElement('span');
          noteBadge.className = 'note-pill';
          noteBadge.title = noteText;
          noteBadge.append(createIcon('tag', 10));
          const noteLabel = document.createElement('span');
          noteLabel.textContent = noteText;
          noteBadge.append(noteLabel);
          bandLeft.append(noteBadge);
        }

        const bandRight = document.createElement('div');
        bandRight.className = 'clip-band-right';

        if (item.ephemeralExpiresAtMs !== null) {
          const ephBadge = document.createElement('span');
          ephBadge.className = 'badge badge-warn ephemeral-badge';
          ephBadge.append(createIcon('clock', 10));
          const ephText = document.createElement('span');
          ephText.dataset.ephemeralExpires = String(item.ephemeralExpiresAtMs);
          ephText.textContent = formatEphemeralRemaining(item.ephemeralExpiresAtMs) ?? '即将焚毁';
          ephBadge.append(ephText);
          bandRight.append(ephBadge);
        }

        const stateBadge = document.createElement('span');
        if (item.kind === 'file' && !item.filesReadyLocally) {
          stateBadge.className = 'badge badge-warn';
          stateBadge.textContent = '待下载';
        } else if (item.isBackfill) {
          stateBadge.className = 'badge';
          stateBadge.textContent = '离线补收 · 仅历史';
        } else if ((summary?.pairedDeviceCount ?? 0) === 0) {
          stateBadge.className = 'badge';
          stateBadge.textContent = '仅本机';
        } else {
          stateBadge.className = 'badge badge-ok';
          stateBadge.textContent = formatChannelLabel(summary?.channelStatus ?? 'lan_direct');
        }
        bandRight.append(stateBadge);

        band.append(bandLeft, bandRight);
        card.append(body, band);

        // 单击卡片主体：选中展示右侧详情并立即串行复制到系统剪贴板
        card.addEventListener('click', () => {
          void loadSelectedDetail(item.eventId);
          void handleCopyCard(item.eventId);
          syncCopiedState();
        });

        feedEl.append(card);
      }

      if (nextCursor && historyItems.length < HISTORY_MAX_LOADED) {
        const moreBtn = document.createElement('button');
        moreBtn.type = 'button';
        moreBtn.className = 'btn btn-pill';
        moreBtn.textContent = historyLoading ? '加载中…' : '加载更多历史';
        moreBtn.disabled = historyLoading;
        moreBtn.addEventListener('click', () => {
          void loadHistory(true, { silent: false, preserveLimit: false });
        });
        loadMoreHost.append(moreBtn);
      }

      workspaceBody.scrollTop = savedScroll;
      renderDetailPanel();
      ensureLiveCountdownTimer();
    }

    renderList();
    return { syncToolbar, renderList, renderDetailPanel, syncCopiedState, updateCardProgress };
  }

  // ==================== 页签 2：设备与同步通道 ====================

  function mountDevicesTab(): DevicesTabHandles {
    tabHost.replaceChildren();

    const heading = document.createElement('div');
    heading.className = 'page-heading';
    const title = document.createElement('h1');
    title.className = 'page-title';
    title.textContent = '设备';

    const headActions = document.createElement('div');
    headActions.className = 'page-heading-actions';

    const syncNowBtn = document.createElement('button');
    syncNowBtn.type = 'button';
    syncNowBtn.className = 'btn btn-pill';
    syncNowBtn.append(createIcon('sync', 14), document.createTextNode('立即同步'));
    syncNowBtn.addEventListener('click', () => {
      void triggerSyncNow()
        .then((res) => {
          if (!disposed) {
            showNotice(
              'success',
              `同步完成：直达 ${res.delivered} 条，暂存 ${res.stagedOnServer} 条，补收 ${res.backfilled} 条`,
            );
            void loadDeviceGroupAndDiag();
          }
        })
        .catch((err) => showNotice('error', toErrorMessage(err)));
    });

    const lanInviteBtn = document.createElement('button');
    lanInviteBtn.type = 'button';
    lanInviteBtn.className = 'btn btn-primary btn-pill';
    lanInviteBtn.append(createIcon('plus', 14), document.createTextNode('局域网配对'));
    lanInviteBtn.addEventListener('click', () => {
      if (pairingBusy) {
        return;
      }
      pairingBusy = true;
      void createLanPairingInvite()
        .then((inv) => {
          if (!disposed) {
            setActiveInvite(inv);
          }
        })
        .catch((err) => showNotice('error', toErrorMessage(err)))
        .finally(() => {
          pairingBusy = false;
        });
    });

    const relayInviteBtn = document.createElement('button');
    relayInviteBtn.type = 'button';
    relayInviteBtn.className = 'btn btn-pill';
    relayInviteBtn.textContent = '跨网配对';
    relayInviteBtn.addEventListener('click', () => {
      if (pairingBusy) {
        return;
      }
      pairingBusy = true;
      void createRelayPairingInvite()
        .then((inv) => {
          if (!disposed) {
            setActiveInvite(inv);
          }
        })
        .catch((err) => showNotice('error', toErrorMessage(err)))
        .finally(() => {
          pairingBusy = false;
        });
    });

    headActions.append(syncNowBtn, relayInviteBtn, lanInviteBtn);
    heading.append(title, headActions);

    // 隔离成员待审批提示区
    const quarantineHost = document.createElement('div');

    // 活跃配对邀请二维码区
    const inviteHost = document.createElement('div');

    // 网络与 P2P 诊断总览卡
    const diagCard = document.createElement('section');
    diagCard.className = 'setting-card wide';
    diagCard.style.marginBottom = '14px';
    const diagHead = document.createElement('div');
    diagHead.className = 'card-head';
    const diagHeadLeft = document.createElement('div');
    diagHeadLeft.className = 'card-head-left';
    diagHeadLeft.append(createIcon('shield', 17));
    const diagH2 = document.createElement('h2');
    diagH2.textContent = '同步组与通道诊断';
    diagHeadLeft.append(diagH2);

    const diagActions = document.createElement('div');
    diagActions.className = 'page-heading-actions';
    const natBtn = document.createElement('button');
    natBtn.type = 'button';
    natBtn.className = 'btn btn-sm';
    natBtn.textContent = '探测 NAT';
    natBtn.addEventListener('click', () => {
      if (diagBusy) {
        return;
      }
      diagBusy = true;
      void probeNatNow()
        .then((d) => {
          if (!disposed) {
            diagnostics = d;
            patchReadOnly();
            showNotice('success', `NAT 类型：${formatNatKindLabel(d.natKind)}`);
          }
        })
        .catch((err) => showNotice('error', toErrorMessage(err)))
        .finally(() => {
          diagBusy = false;
        });
    });

    const punchBtn = document.createElement('button');
    punchBtn.type = 'button';
    punchBtn.className = 'btn btn-sm';
    punchBtn.textContent = '触发 P2P 打洞';
    punchBtn.addEventListener('click', () => {
      if (diagBusy) {
        return;
      }
      diagBusy = true;
      void triggerP2pPunchAll()
        .then((count) => {
          if (!disposed) {
            showNotice('info', `已向 ${count} 台跨网对端发起 QUIC P2P 打洞`);
            void loadDeviceGroupAndDiag();
          }
        })
        .catch((err) => showNotice('error', toErrorMessage(err)))
        .finally(() => {
          diagBusy = false;
        });
    });
    diagActions.append(natBtn, punchBtn);
    diagHead.append(diagHeadLeft, diagActions);

    const kvGrid = document.createElement('div');
    kvGrid.className = 'info-kv-grid';
    diagCard.append(diagHead, kvGrid);

    // 2 列受信成员网格
    const membersHeading = document.createElement('div');
    membersHeading.className = 'section-caption';
    membersHeading.textContent = '同步组成员';
    const membersGrid = document.createElement('div');
    membersGrid.className = 'device-grid';
    membersGrid.style.marginBottom = '16px';

    // 加入已有同步组 + 附近局域网发现 + 远程中转配置（2 列网格）
    const toolsGrid = document.createElement('div');
    toolsGrid.className = 'settings-grid';

    // 卡片 A：加入同步组 & 附近发现
    const joinCard = document.createElement('section');
    joinCard.className = 'setting-card';
    const joinHead = document.createElement('div');
    joinHead.className = 'card-head';
    const joinHeadLeft = document.createElement('div');
    joinHeadLeft.className = 'card-head-left';
    joinHeadLeft.append(createIcon('devices', 17));
    const joinTitle = document.createElement('h2');
    joinTitle.textContent = '加入已有同步组';
    joinHeadLeft.append(joinTitle);

    const scanBtn = document.createElement('button');
    scanBtn.type = 'button';
    scanBtn.className = 'btn btn-sm';
    scanBtn.textContent = '搜索局域网';
    scanBtn.addEventListener('click', () => {
      void listNearbyDevices()
        .then((list) => {
          if (!disposed) {
            nearbyDevices = list;
            renderNearbyDevices();
            showNotice('info', `发现 ${list.length} 台附近局域网设备`);
          }
        })
        .catch((err) => showNotice('error', toErrorMessage(err)));
    });
    joinHead.append(joinHeadLeft, scanBtn);

    const joinDesc = document.createElement('div');
    joinDesc.className = 'setting-desc';
    joinDesc.textContent =
      '粘贴另一台设备生成的 zclip-lan:// 或 zclip-relay:// 邀请码，双端确认 6 位核对码后加密入组。跨网 zclip-relay:// 邀请码留空密码即可通过配对票据自动准入。';

    const joinCodeInput = document.createElement('input');
    joinCodeInput.type = 'text';
    joinCodeInput.className = 'input';
    joinCodeInput.placeholder = '粘贴邀请码（zclip-lan:// 或 zclip-relay://）';

    const joinPwInput = document.createElement('input');
    joinPwInput.type = 'password';
    joinPwInput.className = 'input';
    joinPwInput.placeholder = '可选：中转实例密码（zclip-relay:// 白名单配对留空自动准入）';

    const joinBtn = document.createElement('button');
    joinBtn.type = 'button';
    joinBtn.className = 'btn btn-primary btn-pill';
    joinBtn.textContent = '验证并加入同步组';
    joinBtn.addEventListener('click', () => {
      const code = joinCodeInput.value.trim();
      if (!code) {
        showNotice('error', '请先粘贴配对邀请码');
        return;
      }
      joinBtn.disabled = true;
      void joinByPairingCode(code, joinPwInput.value.trim() || undefined)
        .then((grp) => {
          if (!disposed) {
            deviceGroup = grp;
            joinCodeInput.value = '';
            joinPwInput.value = '';
            patchReadOnly();
            void loadCoreMeta();
            void loadDeviceGroupAndDiag();
            showNotice('success', '已成功加入端到端加密同步组');
          }
        })
        .catch((err) => showNotice('error', toErrorMessage(err)))
        .finally(() => {
          joinBtn.disabled = false;
        });
    });

    const joinForm = document.createElement('div');
    joinForm.className = 'form-stack form-stack-spaced';
    joinForm.append(joinCodeInput, joinPwInput, joinBtn);

    const nearbyHost = document.createElement('div');
    nearbyHost.className = 'form-stack form-stack-spaced';

    joinCard.append(joinHead, joinDesc, joinForm, nearbyHost);

    // 卡片 B：远程密文中转服务配置（表单受保护不被后台事件清空）
    const relayCard = document.createElement('section');
    relayCard.className = 'setting-card';
    const relayHead = document.createElement('div');
    relayHead.className = 'card-head';
    const relayHeadLeft = document.createElement('div');
    relayHeadLeft.className = 'card-head-left';
    relayHeadLeft.append(createIcon('globe', 17));
    const relayTitle = document.createElement('h2');
    relayTitle.textContent = '自建远程密文中转';
    relayHeadLeft.append(relayTitle);
    const relayStatusBadge = document.createElement('span');
    relayStatusBadge.className = 'badge';
    relayHead.append(relayHeadLeft, relayStatusBadge);

    const relayDesc = document.createElement('div');
    relayDesc.className = 'setting-desc';
    relayDesc.textContent =
      '用于公网 NAT 打洞、信令与离线暂存；服务端全程零明文接触，支持白名单免密与防伪造指纹钉扎。';

    const relayUrlField = document.createElement('div');
    const relayUrlLabel = document.createElement('label');
    relayUrlLabel.className = 'field-label';
    relayUrlLabel.textContent = '中转服务器地址';
    const relayUrlInput = document.createElement('input');
    relayUrlInput.type = 'url';
    relayUrlInput.className = 'input';
    relayUrlInput.placeholder = 'https://relay.example.com';
    relayUrlInput.value = settings?.relayServerUrl ?? '';
    relayUrlField.append(relayUrlLabel, relayUrlInput);

    const relayPwField = document.createElement('div');
    const relayPwLabel = document.createElement('label');
    relayPwLabel.className = 'field-label';
    relayPwLabel.textContent = '实例密码 / 一次性注册码（入白名单后可留空）';
    const relayPwInput = document.createElement('input');
    relayPwInput.type = 'password';
    relayPwInput.className = 'input';
    relayPwInput.placeholder = settings?.hasRelayPassword
      ? '已保存凭据（留空不修改；入白名单后一次性注册码将自动清理）'
      : '实例密码 / 一次性注册码（入白名单后可留空）';
    relayPwField.append(relayPwLabel, relayPwInput);

    // 服务端公钥指纹（防伪造钉扎状态与重置操作）
    const relayPinBox = document.createElement('div');
    relayPinBox.className = 'relay-pin-box';
    const relayPinHead = document.createElement('div');
    relayPinHead.className = 'relay-pin-head';
    const relayPinTitle = document.createElement('span');
    relayPinTitle.className = 'field-label relay-pin-title';
    relayPinTitle.textContent = '服务端公钥指纹（防伪造钉扎）';
    const relayPinResetBtn = document.createElement('button');
    relayPinResetBtn.type = 'button';
    relayPinResetBtn.className = 'btn btn-sm';
    relayPinResetBtn.textContent = '重置指纹';
    relayPinHead.append(relayPinTitle, relayPinResetBtn);

    const relayPinStatus = document.createElement('div');
    relayPinStatus.className = 'relay-pin-status';

    const relayPubkeyInput = document.createElement('input');
    relayPubkeyInput.type = 'text';
    relayPubkeyInput.className = 'input relay-pubkey-input';
    relayPubkeyInput.maxLength = 64;
    relayPubkeyInput.placeholder = '可选：手动粘贴 64 位服务端 Ed25519 公钥（留空则首次连接自动锁定）';

    relayPinResetBtn.addEventListener('click', () => {
      relayPinResetBtn.disabled = true;
      void updateDesktopSettings({ clearRelayServerPubkey: true })
        .then((updated) => {
          if (!disposed) {
            settings = updated;
            relayPubkeyInput.value = '';
            patchReadOnly();
            void loadDeviceGroupAndDiag();
            showNotice('info', '已重置服务端公钥指纹，下次连接将重新自动锁定（TOFU）');
          }
        })
        .catch((err) => showNotice('error', toErrorMessage(err)))
        .finally(() => {
          relayPinResetBtn.disabled = false;
        });
    });

    relayPinBox.append(relayPinHead, relayPinStatus, relayPubkeyInput);

    // 测试连接详细状态回显区（展示服务端指纹、鉴权模式与白名单准入状态）
    const relayTestResultEl = document.createElement('div');
    relayTestResultEl.className = 'relay-test-result hidden';

    function formatAuthModeBadge(mode: string | null | undefined): string {
      if (mode === 'allowlist') {
        return '白名单模式';
      }
      if (mode === 'hybrid') {
        return '混合模式';
      }
      if (mode === 'password') {
        return '密码模式';
      }
      return mode ? mode : '未知模式';
    }

    function renderRelayTestResult(res: {
      ok: boolean;
      message: string;
      serverFingerprint?: string | null;
      authMode?: string | null;
      deviceEnrolled?: boolean | null;
    }): void {
      relayTestResultEl.replaceChildren();
      relayTestResultEl.className = `relay-test-result ${res.ok ? 'is-ok' : 'is-err'}`;
      const msgEl = document.createElement('div');
      msgEl.className = 'relay-test-msg';
      msgEl.textContent = res.message;
      relayTestResultEl.append(msgEl);

      if (res.ok && (res.serverFingerprint || res.authMode || res.deviceEnrolled !== undefined)) {
        const metaRow = document.createElement('div');
        metaRow.className = 'relay-test-meta';
        if (res.serverFingerprint) {
          const fpBadge = document.createElement('span');
          fpBadge.className = 'badge badge-ok';
          fpBadge.textContent = `指纹：${res.serverFingerprint}`;
          metaRow.append(fpBadge);
        }
        if (res.authMode) {
          const modeBadge = document.createElement('span');
          modeBadge.className = 'badge';
          modeBadge.textContent = `鉴权：${formatAuthModeBadge(res.authMode)}`;
          metaRow.append(modeBadge);
        }
        if (res.deviceEnrolled !== null && res.deviceEnrolled !== undefined) {
          const enrollBadge = document.createElement('span');
          enrollBadge.className = res.deviceEnrolled ? 'badge badge-ok' : 'badge';
          enrollBadge.textContent = res.deviceEnrolled ? '白名单：已准入（免密）' : '白名单：未入组';
          metaRow.append(enrollBadge);
        }
        relayTestResultEl.append(metaRow);
      }
    }

    const relayBtnRow = document.createElement('div');
    relayBtnRow.className = 'form-inline';
    const saveRelayBtn = document.createElement('button');
    saveRelayBtn.type = 'button';
    saveRelayBtn.className = 'btn btn-primary';
    saveRelayBtn.textContent = '保存中转';
    saveRelayBtn.addEventListener('click', () => {
      const nextUrl = relayUrlInput.value.trim();
      const nextPw = relayPwInput.value.trim();
      const nextPubkey = relayPubkeyInput.value.trim();
      void updateDesktopSettings({
        relayServerUrl: nextUrl,
        relayPassword: nextPw || undefined,
        relayServerPubkey: nextPubkey || undefined,
      })
        .then((updated) => {
          if (!disposed) {
            settings = updated;
            relayPwInput.value = '';
            relayPubkeyInput.value = '';
            patchReadOnly();
            showNotice('success', '已加密保存远程中转配置');
            void loadDeviceGroupAndDiag();
          }
        })
        .catch((err) => showNotice('error', toErrorMessage(err)));
    });

    const testRelayBtn = document.createElement('button');
    testRelayBtn.type = 'button';
    testRelayBtn.className = 'btn';
    testRelayBtn.textContent = '测试连通性';
    testRelayBtn.addEventListener('click', () => {
      testRelayBtn.disabled = true;
      void testRelayConnection()
        .then((res) => {
          if (!disposed) {
            renderRelayTestResult(res);
            showNotice(res.ok ? 'success' : 'error', res.message);
            void loadCoreMeta();
            void loadDeviceGroupAndDiag();
          }
        })
        .catch((err) => showNotice('error', toErrorMessage(err)))
        .finally(() => {
          testRelayBtn.disabled = false;
        });
    });

    const exitGroupBtn = document.createElement('button');
    exitGroupBtn.type = 'button';
    exitGroupBtn.className = 'btn btn-danger';
    exitGroupBtn.textContent = '退出当前组';
    exitGroupBtn.addEventListener('click', () => {
      confirmDialog = {
        title: '退出当前同步组',
        message: '将解除与现有设备的信任并重建单机创世组，本机历史记录 100% 保留。',
        confirmLabel: '确认退出组',
        onConfirm: async () => {
          const nextGrp = await exitDeviceGroup();
          if (!disposed) {
            deviceGroup = nextGrp;
            patchReadOnly();
            void loadCoreMeta();
            showNotice('info', '已退出同步组并保留全部本机历史');
          }
        },
      };
      renderModals();
    });

    relayBtnRow.append(saveRelayBtn, testRelayBtn, exitGroupBtn);
    const relayForm = document.createElement('div');
    relayForm.className = 'form-stack form-stack-spaced';
    relayForm.append(
      relayUrlField,
      relayPwField,
      relayPinBox,
      relayTestResultEl,
      relayBtnRow,
    );
    relayCard.append(relayHead, relayDesc, relayForm);

    toolsGrid.append(joinCard, relayCard);
    tabHost.append(
      heading,
      quarantineHost,
      inviteHost,
      diagCard,
      membersHeading,
      membersGrid,
      toolsGrid,
    );

    function updateInviteCountdownText(): void {
      const el = inviteHost.querySelector<HTMLElement>('[data-invite-countdown]');
      if (!el || !activeInvite) {
        return;
      }
      const rem = Math.ceil((activeInvite.expiresAtMs - Date.now()) / 1000);
      el.textContent = `有效期剩余 ${formatCountdown(rem)}`;
    }

    function renderInviteBox(): void {
      inviteHost.replaceChildren();
      if (!activeInvite) {
        return;
      }
      const inv = activeInvite;
      const box = document.createElement('div');
      box.className = 'invite-box';
      box.style.marginBottom = '16px';

      const qr = parseSafeQrSvg(inv.qrSvg);
      if (qr) {
        const frame = document.createElement('div');
        frame.className = 'qr-frame';
        frame.append(qr);
        box.append(frame);
      }

      const info = document.createElement('div');
      info.className = 'form-stack';
      info.style.flex = '1';
      info.style.minWidth = '240px';

      const topLine = document.createElement('div');
      topLine.style.display = 'flex';
      topLine.style.alignItems = 'center';
      topLine.style.justifyContent = 'space-between';
      const invTitle = document.createElement('strong');
      invTitle.textContent = inv.mode === 'relay' ? '跨网配对邀请（5 分钟有效）' : '局域网配对邀请（5 分钟有效）';
      const countdown = document.createElement('span');
      countdown.className = 'badge badge-warn';
      countdown.dataset.inviteCountdown = '1';
      topLine.append(invTitle, countdown);

      const sasEl = document.createElement('div');
      sasEl.className = 'sas-code-display';
      sasEl.textContent = inv.shortCode;

      const codeInput = document.createElement('input');
      codeInput.type = 'text';
      codeInput.className = 'input';
      codeInput.readOnly = true;
      codeInput.value = inv.inviteCode;

      const actions = document.createElement('div');
      actions.className = 'form-inline';
      const copyCodeBtn = document.createElement('button');
      copyCodeBtn.type = 'button';
      copyCodeBtn.className = 'btn btn-primary btn-sm';
      copyCodeBtn.textContent = '复制邀请码';
      copyCodeBtn.addEventListener('click', () => {
        void navigator.clipboard?.writeText(inv.inviteCode);
        showNotice('success', '已复制邀请码，请发送给另一台设备');
      });
      const cancelBtn = document.createElement('button');
      cancelBtn.type = 'button';
      cancelBtn.className = 'btn btn-sm';
      cancelBtn.textContent = '关闭邀请窗口';
      cancelBtn.addEventListener('click', () => {
        const mode = inv.mode;
        setActiveInvite(null);
        void (mode === 'relay' ? cancelRelayPairingInvite() : cancelLanPairingInvite());
      });
      actions.append(copyCodeBtn, cancelBtn);

      info.append(topLine, sasEl, codeInput, actions);
      box.append(info);
      inviteHost.append(box);
      updateInviteCountdownText();
    }

    function renderNearbyDevices(): void {
      nearbyHost.replaceChildren();
      for (const dev of nearbyDevices) {
        const row = document.createElement('div');
        row.className = 'nearby-row';
        const left = document.createElement('div');
        const name = document.createElement('div');
        name.style.fontWeight = '600';
        name.style.fontSize = '12.5px';
        name.textContent = dev.serviceName;
        const addr = document.createElement('div');
        addr.className = 'setting-desc';
        addr.textContent = `${dev.deviceFingerprint.slice(0, 12)} · ${dev.addresses.join(', ')}`;
        left.append(name, addr);
        row.append(left);
        nearbyHost.append(row);
      }
    }

    function patchReadOnly(): void {
      // 仅当输入框未聚焦时同步配置，保护用户输入
      if (document.activeElement !== relayUrlInput && settings) {
        relayUrlInput.value = settings.relayServerUrl ?? '';
      }
      if (settings) {
        relayPwInput.placeholder = settings.hasRelayPassword
          ? '已保存凭据（留空不修改；入白名单后一次性注册码将自动清理）'
          : '实例密码 / 一次性注册码（入白名单后可留空）';
      }

      // 刷新服务端公钥指纹钉扎状态（TOFU 锁定徽章或未锁定说明）
      relayPinStatus.replaceChildren();
      const pinnedFp = settings?.relayServerFingerprint ?? null;
      if (pinnedFp) {
        const fpBadge = document.createElement('span');
        fpBadge.className = 'badge badge-ok';
        fpBadge.textContent = `已锁定：${pinnedFp}`;
        relayPinStatus.append(fpBadge);
        relayPinResetBtn.classList.remove('hidden');
      } else {
        const hint = document.createElement('span');
        hint.className = 'setting-desc';
        hint.textContent = '首次连接将自动锁定（TOFU），也可手动粘贴 64 位公钥';
        relayPinStatus.append(hint);
        relayPinResetBtn.classList.add('hidden');
      }

      relayStatusBadge.className = `badge${diagnostics?.relayWsConnected ? ' badge-ok' : ''}`;
      relayStatusBadge.textContent = diagnostics?.relayWsConnected
        ? '已在线'
        : diagnostics?.relayConfigured
          ? '待连接'
          : '未配置';

      // 隔离成员待审批横幅
      quarantineHost.replaceChildren();
      const qList = deviceGroup?.quarantinedMembers ?? [];
      if (qList.length > 0) {
        const banner = document.createElement('div');
        banner.className = 'quarantine-banner';
        const titleEl = document.createElement('strong');
        titleEl.textContent = `有 ${qList.length} 台新设备待存续成员补充确认`;
        banner.append(titleEl);
        for (const q of qList) {
          const row = document.createElement('div');
          row.style.display = 'flex';
          row.style.alignItems = 'center';
          row.style.justifyContent = 'space-between';
          row.style.gap = '10px';
          const desc = document.createElement('span');
          desc.textContent = `${q.displayName} (${q.deviceShortId}) · 邀请人 ${q.inviterShortId}`;
          const approveBtn = document.createElement('button');
          approveBtn.type = 'button';
          approveBtn.className = 'btn btn-primary btn-sm';
          approveBtn.textContent = '认可并转正';
          approveBtn.addEventListener('click', () => {
            void approveQuarantinedMember(q.membershipId)
              .then((grp) => {
                if (!disposed) {
                  deviceGroup = grp;
                  patchReadOnly();
                  showNotice('success', `已批准设备「${q.displayName}」入组`);
                }
              })
              .catch((err) => showNotice('error', toErrorMessage(err)));
          });
          row.append(desc, approveBtn);
          banner.append(row);
        }
        quarantineHost.append(banner);
      }

      // 通道诊断 KV 格
      kvGrid.replaceChildren();
      const kvs: Array<[string, string]> = [
        ['当前通道', formatChannelLabel(deviceGroup?.channelStatus ?? 'local_only')],
        ['同步组短码', deviceGroup?.groupShortId ?? '—'],
        ['局域网监听', diagnostics?.lanListenPort ? `TCP :${diagnostics.lanListenPort}` : '未就绪'],
        ['NAT 类型', formatNatKindLabel(diagnostics?.natKind ?? 'unknown')],
        [
          'P2P 打洞',
          diagnostics
            ? `${diagnostics.p2pConnectedPeers} 直连 (${diagnostics.p2pPunchSuccesses}/${diagnostics.p2pPunchAttempts})`
            : '—',
        ],
        [
          '公网映射',
          diagnostics?.p2pExternalAddr ?? (diagnostics?.p2pEnabled ? '等待探测' : '已关闭'),
        ],
      ];
      for (const [k, v] of kvs) {
        const cell = document.createElement('div');
        cell.className = 'info-kv';
        const l = document.createElement('div');
        l.className = 'info-kv-label';
        l.textContent = k;
        const val = document.createElement('div');
        val.className = 'info-kv-value';
        val.textContent = v;
        cell.append(l, val);
        kvGrid.append(cell);
      }

      // 受信成员 2 列卡片网格
      membersGrid.replaceChildren();
      const members = deviceGroup?.members ?? [];
      membersHeading.textContent = `同步组成员 · ${members.length}`;
      for (const m of members) {
        const card = document.createElement('div');
        card.className = 'device-card';

        const top = document.createElement('div');
        top.className = 'device-card-top';
        top.append(createIcon(m.isSelf && platform === 'macos' ? 'laptop' : 'monitor', 28));
        const roleBadge = document.createElement('span');
        roleBadge.className = `badge${m.isSelf ? ' badge-ok' : ''}`;
        roleBadge.textContent = m.isSelf ? '本机' : formatRouteLabel(m.activeRoute);
        top.append(roleBadge);

        const nameEl = document.createElement('div');
        nameEl.className = 'device-card-name';
        nameEl.textContent = m.displayName;
        const idEl = document.createElement('div');
        idEl.className = 'device-card-id';
        idEl.textContent = `ID: ${m.deviceShortId}`;

        card.append(top, nameEl, idEl);
        if (!m.isSelf) {
          const removeBtn = document.createElement('button');
          removeBtn.type = 'button';
          removeBtn.className = 'btn btn-danger btn-sm';
          removeBtn.style.alignSelf = 'flex-start';
          removeBtn.textContent = '移除设备';
          removeBtn.addEventListener('click', () => {
            confirmDialog = {
              title: `移除设备「${m.displayName}」`,
              message: '移除后将立即撤销其密钥封装与未投递任务，已接收的内容无法追回。',
              confirmLabel: '确认移除',
              onConfirm: async () => {
                const grp = await removeGroupMember(m.membershipId);
                if (!disposed) {
                  deviceGroup = grp;
                  patchReadOnly();
                  void loadCoreMeta();
                }
              },
            };
            renderModals();
          });
          card.append(removeBtn);
        }
        membersGrid.append(card);
      }
    }

    patchReadOnly();
    renderInviteBox();
    renderNearbyDevices();
    return { patchReadOnly, renderInviteBox, updateInviteCountdownText, renderNearbyDevices };
  }

  // ==================== 页签 3：设置（1:1 复刻 translucency-sliders-light-v5 / dark-v5） ====================

  function mountSettingsTab(): SettingsTabHandles {
    tabHost.replaceChildren();

    const heading = document.createElement('div');
    heading.className = 'page-heading';
    const title = document.createElement('h1');
    title.className = 'page-title';
    title.textContent = '设置';
    heading.append(title);

    // 顶部大圆角同步状态 Hero 卡片
    const hero = document.createElement('section');
    hero.className = 'settings-hero';
    const heroLeft = document.createElement('div');
    const heroTitleRow = document.createElement('div');
    heroTitleRow.className = 'settings-hero-title';
    const heroDot = document.createElement('span');
    heroDot.className = 'status-dot';
    const heroTitleText = document.createElement('span');
    heroTitleText.textContent = '直连可用';
    heroTitleRow.append(heroDot, heroTitleText);
    const heroSub = document.createElement('div');
    heroSub.className = 'settings-hero-sub';
    heroLeft.append(heroTitleRow, heroSub);

    const heroRightBadge = document.createElement('span');
    heroRightBadge.className = 'badge';
    hero.append(heroLeft, heroRightBadge);

    const grid = document.createElement('div');
    grid.className = 'settings-grid';

    // ==================== 卡片 1：同步与取用 ====================
    const syncCard = document.createElement('section');
    syncCard.className = 'setting-card';
    const syncHead = document.createElement('div');
    syncHead.className = 'card-head';
    const syncHeadLeft = document.createElement('div');
    syncHeadLeft.className = 'card-head-left';
    syncHeadLeft.append(createIcon('sync', 17));
    const syncH2 = document.createElement('h2');
    syncH2.textContent = '同步与取用';
    syncHeadLeft.append(syncH2);
    syncHead.append(syncHeadLeft);

    const syncEnableRow = document.createElement('div');
    syncEnableRow.className = 'setting-row';
    const syncEnableLabel = document.createElement('div');
    syncEnableLabel.className = 'setting-label';
    syncEnableLabel.textContent = '启用同步';
    const syncEnableSwitch = buildSwitch(!(summary?.paused ?? false), () => {
      void handleTogglePause();
    });
    syncEnableRow.append(syncEnableLabel, syncEnableSwitch);

    const notifyRow = document.createElement('div');
    notifyRow.className = 'setting-row';
    const notifyLabel = document.createElement('div');
    notifyLabel.className = 'setting-label';
    notifyLabel.textContent = '脱敏系统通知';
    const notifySwitch = buildSwitch(settings?.notificationsEnabled ?? true, (next) => {
      void savePatch({ notificationsEnabled: next });
    });
    notifyRow.append(notifyLabel, notifySwitch);

    const autoStartRow = document.createElement('div');
    autoStartRow.className = 'setting-row';
    const autoStartLabel = document.createElement('div');
    autoStartLabel.className = 'setting-label';
    autoStartLabel.textContent = '登录时静默后台自启';
    const autoStartSwitch = buildSwitch(settings?.autoStart ?? false, (next) => {
      void savePatch({ autoStart: next });
    });
    autoStartRow.append(autoStartLabel, autoStartSwitch);

    const dedupRow = document.createElement('div');
    dedupRow.className = 'setting-row';
    const dedupLeft = document.createElement('div');
    const dedupLabel = document.createElement('div');
    dedupLabel.className = 'setting-label';
    dedupLabel.textContent = '智能重复折叠置顶';
    const dedupDesc = document.createElement('div');
    dedupDesc.className = 'setting-desc';
    dedupDesc.textContent = '重复复制相同内容时自动置顶既有记录，保持历史列表清爽';
    dedupLeft.append(dedupLabel, dedupDesc);
    const dedupSwitch = buildSwitch(settings?.dedupEnabled ?? true, (next) => {
      void savePatch({ dedupEnabled: next });
    });
    dedupRow.append(dedupLeft, dedupSwitch);

    const pauseQuickRow = document.createElement('div');
    pauseQuickRow.className = 'setting-row setting-row-wrap';
    const pauseQuickLeft = document.createElement('div');
    const pauseQuickLabel = document.createElement('div');
    pauseQuickLabel.className = 'setting-label';
    pauseQuickLabel.textContent = '定时隐身';
    const pauseQuickDesc = document.createElement('div');
    pauseQuickDesc.className = 'setting-desc';
    pauseQuickDesc.textContent = '临时暂停采集与同步，到期自动恢复';
    pauseQuickLeft.append(pauseQuickLabel, pauseQuickDesc);
    const pauseQuickBtns = document.createElement('div');
    pauseQuickBtns.className = 'compact-action-group';
    const pause5Btn = document.createElement('button');
    pause5Btn.type = 'button';
    pause5Btn.className = 'btn btn-sm';
    pause5Btn.textContent = '暂停 5 分钟';
    pause5Btn.addEventListener('click', () => void handlePauseForMinutes(5));
    const pause15Btn = document.createElement('button');
    pause15Btn.type = 'button';
    pause15Btn.className = 'btn btn-sm';
    pause15Btn.textContent = '暂停 15 分钟';
    pause15Btn.addEventListener('click', () => void handlePauseForMinutes(15));
    const pauseResumeBtn = document.createElement('button');
    pauseResumeBtn.type = 'button';
    pauseResumeBtn.className = 'btn btn-sm';
    pauseResumeBtn.textContent = '恢复同步';
    pauseResumeBtn.addEventListener('click', () => void handlePauseForMinutes(0));
    pauseQuickBtns.append(pause5Btn, pause15Btn, pauseResumeBtn);
    pauseQuickRow.append(pauseQuickLeft, pauseQuickBtns);

    const bgRow = document.createElement('div');
    bgRow.className = 'setting-row';
    const bgLabel = document.createElement('div');
    bgLabel.className = 'setting-label';
    bgLabel.textContent = '关闭主窗口继续运行';
    const bgBadge = document.createElement('span');
    bgBadge.className = 'badge';
    bgBadge.textContent = platform === 'windows' ? '后台常驻托盘' : '后台常驻';
    bgRow.append(bgLabel, bgBadge);

    const nameRow = document.createElement('div');
    nameRow.className = 'setting-row';
    nameRow.style.flexDirection = 'column';
    nameRow.style.alignItems = 'stretch';
    nameRow.style.gap = '6px';
    const nameLabel = document.createElement('div');
    nameLabel.className = 'setting-label';
    nameLabel.textContent = '本机展示名称';
    const nameInline = document.createElement('div');
    nameInline.className = 'form-inline';
    nameInline.style.marginTop = '0';
    const nameInput = document.createElement('input');
    nameInput.type = 'text';
    nameInput.className = 'input';
    nameInput.maxLength = 48;
    nameInput.value = settings?.deviceName ?? '';
    const saveNameBtn = document.createElement('button');
    saveNameBtn.type = 'button';
    saveNameBtn.className = 'btn btn-sm';
    saveNameBtn.textContent = '保存';
    saveNameBtn.addEventListener('click', () => {
      const val = nameInput.value.trim();
      if (!val) {
        showNotice('error', '设备名称不能为空');
        return;
      }
      void savePatch({ deviceName: val }, '已更新本机名称');
    });
    nameInline.append(nameInput, saveNameBtn);
    nameRow.append(nameLabel, nameInline);

    syncCard.append(
      syncHead,
      syncEnableRow,
      notifyRow,
      autoStartRow,
      dedupRow,
      pauseQuickRow,
      bgRow,
      nameRow,
    );

    // ==================== 卡片 2：外观与历史（含独立主窗/浮窗通透度双滑杆！） ====================
    const appearCard = document.createElement('section');
    appearCard.className = 'setting-card';
    const appearHead = document.createElement('div');
    appearHead.className = 'card-head';
    const appearHeadLeft = document.createElement('div');
    appearHeadLeft.className = 'card-head-left';
    appearHeadLeft.append(createIcon('sun', 17));
    const appearH2 = document.createElement('h2');
    appearH2.textContent = '外观与历史';
    appearHeadLeft.append(appearH2);
    appearHead.append(appearHeadLeft);

    // 主题分段选择器（跟随系统 / 浅色 / 深色）
    const themeTrack = document.createElement('div');
    themeTrack.className = 'segmented-track';
    const themeDefs: Array<{ mode: ThemeMode; label: string; icon: IconName }> = [
      { mode: 'system', label: '系统', icon: 'monitor' },
      { mode: 'light', label: '浅色', icon: 'sun' },
      { mode: 'dark', label: '深色', icon: 'moon' },
    ];
    const themeBtns = new Map<ThemeMode, HTMLButtonElement>();
    for (const td of themeDefs) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'segmented-option';
      btn.append(createIcon(td.icon, 14), document.createTextNode(td.label));
      btn.addEventListener('click', () => {
        applyAppearance(
          td.mode,
          settings?.glassEnabled ?? true,
          settings?.mainWindowTranslucency ?? 100,
        );
        void savePatch({ theme: td.mode });
      });
      themeBtns.set(td.mode, btn);
      themeTrack.append(btn);
    }

    // 窗口毛玻璃总开关
    const glassRow = document.createElement('div');
    glassRow.className = 'setting-row';
    const glassLabel = document.createElement('div');
    glassLabel.className = 'setting-label';
    glassLabel.textContent = '窗口毛玻璃';
    const glassSwitch = buildSwitch(settings?.glassEnabled ?? true, (next) => {
      applyAppearance(
        settings?.theme ?? 'system',
        next,
        settings?.mainWindowTranslucency ?? 100,
      );
      void savePatch({ glassEnabled: next });
    });
    glassRow.append(glassLabel, glassSwitch);

    // 主窗口通透度滑杆（拖动实时预览，松手一次性保存）
    const mainSliderBlock = document.createElement('div');
    mainSliderBlock.className = 'slider-block';
    const mainSliderHead = document.createElement('div');
    mainSliderHead.className = 'slider-head';
    const mainSliderLabel = document.createElement('span');
    mainSliderLabel.className = 'setting-label';
    mainSliderLabel.textContent = '主窗口通透度';
    const mainSliderVal = document.createElement('span');
    mainSliderVal.className = 'slider-value';
    mainSliderHead.append(mainSliderLabel, mainSliderVal);
    const mainSlider = document.createElement('input');
    mainSlider.type = 'range';
    mainSlider.className = 'range-slider';
    mainSlider.min = '0';
    mainSlider.max = '100';
    mainSlider.step = '1';
    mainSlider.value = String(settings?.mainWindowTranslucency ?? 100);
    mainSlider.style.setProperty('--slider-pct', `${mainSlider.value}%`);
    mainSliderVal.textContent = `${mainSlider.value}%`;

    let mainSliderDragging = false;
    mainSlider.addEventListener('pointerdown', () => {
      mainSliderDragging = true;
    });
    mainSlider.addEventListener('input', () => {
      const val = Number(mainSlider.value);
      mainSlider.style.setProperty('--slider-pct', `${val}%`);
      mainSliderVal.textContent = `${val}%`;
      applyAppearance(settings?.theme ?? 'system', settings?.glassEnabled ?? true, val);
      void previewWindowAppearance('main', settings?.glassEnabled ?? true, val);
    });
    mainSlider.addEventListener('change', () => {
      mainSliderDragging = false;
      const val = Number(mainSlider.value);
      void savePatch({ mainWindowTranslucency: val });
    });
    mainSliderBlock.append(mainSliderHead, mainSlider);

    // 快捷列表通透度滑杆
    const quickSliderBlock = document.createElement('div');
    quickSliderBlock.className = 'slider-block';
    const quickSliderHead = document.createElement('div');
    quickSliderHead.className = 'slider-head';
    const quickSliderLabel = document.createElement('span');
    quickSliderLabel.className = 'setting-label';
    quickSliderLabel.textContent = '快捷列表通透度';
    const quickSliderVal = document.createElement('span');
    quickSliderVal.className = 'slider-value';
    quickSliderHead.append(quickSliderLabel, quickSliderVal);
    const quickSlider = document.createElement('input');
    quickSlider.type = 'range';
    quickSlider.className = 'range-slider';
    quickSlider.min = '0';
    quickSlider.max = '100';
    quickSlider.step = '1';
    quickSlider.value = String(settings?.quickWindowTranslucency ?? 100);
    quickSlider.style.setProperty('--slider-pct', `${quickSlider.value}%`);
    quickSliderVal.textContent = `${quickSlider.value}%`;

    let quickSliderDragging = false;
    quickSlider.addEventListener('pointerdown', () => {
      quickSliderDragging = true;
    });
    quickSlider.addEventListener('input', () => {
      const val = Number(quickSlider.value);
      quickSlider.style.setProperty('--slider-pct', `${val}%`);
      quickSliderVal.textContent = `${val}%`;
      void previewWindowAppearance('quick', settings?.glassEnabled ?? true, val);
    });
    quickSlider.addEventListener('change', () => {
      quickSliderDragging = false;
      const val = Number(quickSlider.value);
      void savePatch({ quickWindowTranslucency: val });
    });
    quickSliderBlock.append(quickSliderHead, quickSlider);

    // 清理本机历史行
    const clearRow = document.createElement('div');
    clearRow.className = 'setting-row';
    const clearLeft = document.createElement('div');
    const clearLabel = document.createElement('div');
    clearLabel.className = 'setting-label';
    clearLabel.textContent = '清理本机历史';
    const clearDesc = document.createElement('div');
    clearDesc.className = 'setting-desc';
    clearLeft.append(clearLabel, clearDesc);
    const clearBtn = document.createElement('button');
    clearBtn.type = 'button';
    clearBtn.className = 'icon-btn danger';
    clearBtn.title = '清空本机历史';
    clearBtn.append(createIcon('trash', 16));
    clearBtn.addEventListener('click', () => {
      confirmDialog = {
        title: '清理本机历史记录',
        message: '可选择保留已收藏条目或彻底清空全部本机历史（不影响设备组与其他设备）。',
        confirmLabel: '清空非收藏历史',
        secondaryLabel: '全部清空（含收藏）',
        onConfirm: async () => {
          const n = await clearHistory(true);
          if (!disposed) {
            showNotice('success', `已清理 ${n} 条非收藏历史记录`);
            await refreshCurrentTab(true);
          }
        },
        onSecondary: async () => {
          const n = await clearHistory(false);
          if (!disposed) {
            showNotice('success', `已彻底清空 ${n} 条历史记录`);
            await refreshCurrentTab(true);
          }
        },
      };
      renderModals();
    });
    clearRow.append(clearLeft, clearBtn);

    appearCard.append(
      appearHead,
      themeTrack,
      glassRow,
      mainSliderBlock,
      quickSliderBlock,
      clearRow,
    );

    // ==================== 卡片 3（通栏）：快捷剪贴板浮窗与桌面边缘吸附 ====================
    const dockCard = document.createElement('section');
    dockCard.className = 'setting-card wide';
    const dockHead = document.createElement('div');
    dockHead.className = 'card-head';
    const dockHeadLeft = document.createElement('div');
    dockHeadLeft.className = 'card-head-left';
    dockHeadLeft.append(createIcon('keyboard', 17));
    const dockH2 = document.createElement('h2');
    dockH2.textContent = '快捷剪贴板浮窗与桌面吸附';
    dockHeadLeft.append(dockH2);
    dockHead.append(dockHeadLeft);

    // 快捷键绑定
    const shortcutRow = document.createElement('div');
    shortcutRow.className = 'setting-row';
    const scLeft = document.createElement('div');
    const scLabel = document.createElement('div');
    scLabel.className = 'setting-label';
    scLabel.textContent = '唤出快捷键';
    const scDesc = document.createElement('div');
    scDesc.className = 'setting-desc';
    scDesc.textContent = '在光标所在显示器的安全外边缘展开或收起快捷浮窗';
    scLeft.append(scLabel, scDesc);

    const scRight = document.createElement('div');
    scRight.className = 'form-inline';
    scRight.style.marginTop = '0';
    const scInput = document.createElement('input');
    scInput.type = 'text';
    scInput.className = 'input';
    scInput.style.width = '220px';
    scInput.value = settings?.quickShortcut ?? 'CommandOrControl+Shift+V';
    const scSaveBtn = document.createElement('button');
    scSaveBtn.type = 'button';
    scSaveBtn.className = 'btn btn-sm';
    scSaveBtn.textContent = '绑定';
    scSaveBtn.addEventListener('click', () => {
      const val = scInput.value.trim();
      if (!val) {
        showNotice('error', '快捷键不能为空');
        return;
      }
      void savePatch({ quickShortcut: val }, '已更新全局快捷键');
    });
    scRight.append(scInput, scSaveBtn);
    shortcutRow.append(scLeft, scRight);

    // 选中后自动粘贴到原窗口开关
    const autoPasteRow = document.createElement('div');
    autoPasteRow.className = 'setting-row';
    const autoPasteLeft = document.createElement('div');
    const autoPasteLabel = document.createElement('div');
    autoPasteLabel.className = 'setting-label';
    autoPasteLabel.textContent = '选中后自动粘贴到原窗口';
    const autoPasteDesc = document.createElement('div');
    autoPasteDesc.className = 'setting-desc';
    autoPasteDesc.textContent = '在快捷浮窗选中条目后自动贴入原焦点应用';
    autoPasteLeft.append(autoPasteLabel, autoPasteDesc);
    const autoPasteSwitch = buildSwitch(settings?.autoPasteEnabled ?? false, (next) => {
      void savePatch({ autoPasteEnabled: next });
    });
    autoPasteRow.append(autoPasteLeft, autoPasteSwitch);

    // 默认以纯文本格式粘贴开关
    const plainTextRow = document.createElement('div');
    plainTextRow.className = 'setting-row';
    const plainTextLeft = document.createElement('div');
    const plainTextLabel = document.createElement('div');
    plainTextLabel.className = 'setting-label';
    plainTextLabel.textContent = '默认以纯文本格式粘贴';
    const plainTextDesc = document.createElement('div');
    plainTextDesc.className = 'setting-desc';
    plainTextDesc.textContent = '去除字体、颜色与富文本格式（也可随时按 Shift+Enter 临时触发）';
    plainTextLeft.append(plainTextLabel, plainTextDesc);
    const plainTextSwitch = buildSwitch(settings?.plainTextPasteDefault ?? false, (next) => {
      void savePatch({ plainTextPasteDefault: next });
    });
    plainTextRow.append(plainTextLeft, plainTextSwitch);

    // 顺序粘贴队列（Paste Stack）开关
    const pasteStackRow = document.createElement('div');
    pasteStackRow.className = 'setting-row';
    const pasteStackLeft = document.createElement('div');
    const pasteStackLabel = document.createElement('div');
    pasteStackLabel.className = 'setting-label';
    pasteStackLabel.textContent = '顺序粘贴队列（Paste Stack）';
    const pasteStackDesc = document.createElement('div');
    pasteStackDesc.className = 'setting-desc';
    pasteStackDesc.textContent = '开启后新复制的内容按 FIFO 顺序入队，可在快捷浮窗依次弹出贴入';
    pasteStackLeft.append(pasteStackLabel, pasteStackDesc);
    const pasteStackSwitch = buildSwitch(summary?.pasteStackEnabled ?? false, (next) => {
      void handleTogglePasteStack(next);
    });
    pasteStackRow.append(pasteStackLeft, pasteStackSwitch);

    // 桌面边缘磁吸自动收起开关
    const edgeDockRow = document.createElement('div');
    edgeDockRow.className = 'setting-row';
    const edgeDockLeft = document.createElement('div');
    const edgeDockLabel = document.createElement('div');
    edgeDockLabel.className = 'setting-label';
    edgeDockLabel.textContent = '桌面边缘磁吸自动收起';
    const edgeDockDesc = document.createElement('div');
    edgeDockDesc.className = 'setting-desc';
    edgeDockDesc.textContent =
      '拖动浮窗靠近屏幕外边缘自动磁吸，离开后收起为水滴细条；拖离边缘可自由悬浮';
    edgeDockLeft.append(edgeDockLabel, edgeDockDesc);
    const edgeDockSwitch = buildSwitch(settings?.edgeDockEnabled ?? true, (next) => {
      void savePatch({ edgeDockEnabled: next });
    });
    edgeDockRow.append(edgeDockLeft, edgeDockSwitch);

    // 默认停靠屏幕边缘（左侧 / 右侧）
    const sideRow = document.createElement('div');
    sideRow.className = 'setting-row';
    const sideLabel = document.createElement('div');
    sideLabel.className = 'setting-label';
    sideLabel.textContent = '默认吸附边';
    const sideTrack = document.createElement('div');
    sideTrack.className = 'segmented-track';
    sideTrack.style.marginBottom = '0';
    sideTrack.style.width = '180px';
    const sideBtns = new Map<DockSide, HTMLButtonElement>();
    for (const s of [
      { side: 'left' as DockSide, label: '左侧', icon: 'dock-left' as IconName },
      { side: 'right' as DockSide, label: '右侧', icon: 'dock-right' as IconName },
    ]) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'segmented-option';
      btn.append(createIcon(s.icon, 14), document.createTextNode(s.label));
      btn.addEventListener('click', () => {
        void drawerSetDockSide(s.side)
          .then(() => loadCoreMeta())
          .catch((err) => showNotice('error', toErrorMessage(err)));
      });
      sideBtns.set(s.side, btn);
      sideTrack.append(btn);
    }
    sideRow.append(sideLabel, sideTrack);

    // 边缘触发条宽度（细条 6px / 宽条 10px）
    const stripWidthRow = document.createElement('div');
    stripWidthRow.className = 'setting-row';
    const stripWidthLabel = document.createElement('div');
    stripWidthLabel.className = 'setting-label';
    stripWidthLabel.textContent = '边缘收起触发条宽度';
    const stripTrack = document.createElement('div');
    stripTrack.className = 'segmented-track';
    stripTrack.style.marginBottom = '0';
    stripTrack.style.width = '180px';
    const stripBtns = new Map<number, HTMLButtonElement>();
    for (const w of [
      { val: 6, label: '细条 6px' },
      { val: 10, label: '宽条 10px' },
    ]) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'segmented-option';
      btn.textContent = w.label;
      btn.addEventListener('click', () => {
        void savePatch({ collapsedStripWidth: w.val });
      });
      stripBtns.set(w.val, btn);
      stripTrack.append(btn);
    }
    stripWidthRow.append(stripWidthLabel, stripTrack);

    // 浮窗默认固定开关
    const pinDefaultRow = document.createElement('div');
    pinDefaultRow.className = 'setting-row';
    const pinDefaultLeft = document.createElement('div');
    const pinDefaultLabel = document.createElement('div');
    pinDefaultLabel.className = 'setting-label';
    pinDefaultLabel.textContent = '快捷浮窗默认固定';
    const pinDefaultDesc = document.createElement('div');
    pinDefaultDesc.className = 'setting-desc';
    pinDefaultDesc.textContent = '开启后移出鼠标或失焦不自动收起，仅按 Esc 或点击关闭收起';
    pinDefaultLeft.append(pinDefaultLabel, pinDefaultDesc);
    const pinDefaultSwitch = buildSwitch(settings?.quickPinned ?? false, (next) => {
      void savePatch({ quickPinned: next });
    });
    pinDefaultRow.append(pinDefaultLeft, pinDefaultSwitch);

    // macOS 专属磁吸轻触感开关（Windows 自动隐藏）
    const hapticsRow = document.createElement('div');
    hapticsRow.className = `setting-row${platform === 'macos' ? '' : ' hidden'}`;
    const hapticsLabel = document.createElement('div');
    hapticsLabel.className = 'setting-label';
    hapticsLabel.textContent = '吸附触控板轻触感';
    const hapticsSwitch = buildSwitch(settings?.dockingHaptics ?? true, (next) => {
      void savePatch({ dockingHaptics: next });
    });
    hapticsRow.append(hapticsLabel, hapticsSwitch);

    // 非吸附态智能休眠释放策略
    const sleepRow = document.createElement('div');
    sleepRow.className = 'setting-row';
    sleepRow.style.flexDirection = 'column';
    sleepRow.style.alignItems = 'stretch';
    const sleepLabel = document.createElement('div');
    sleepLabel.className = 'setting-label';
    sleepLabel.textContent = '非吸附模式智能休眠策略（内存优化）';
    const sleepGrid = document.createElement('div');
    sleepGrid.className = 'sleep-grid';
    const sleepDefs: Array<{
      id: QuickWindowSleepMode['mode'];
      title: string;
      desc: string;
      payload: QuickWindowSleepMode;
    }> = [
      {
        id: 'immediate',
        title: '立即释放',
        desc: '关闭浮窗即销毁 WebView',
        payload: { mode: 'immediate' },
      },
      {
        id: 'after_idle_secs',
        title: '闲置 5 分钟休眠',
        desc: '平衡秒开与零后台内存',
        payload: { mode: 'after_idle_secs', secs: 300 },
      },
      {
        id: 'keep_warm',
        title: '常驻热态',
        desc: '隐藏不销毁，呼出零延迟',
        payload: { mode: 'keep_warm' },
      },
    ];
    const sleepBtns = new Map<QuickWindowSleepMode['mode'], HTMLButtonElement>();
    for (const sd of sleepDefs) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'sleep-card';
      const t = document.createElement('div');
      t.className = 'sleep-card-title';
      t.textContent = sd.title;
      const d = document.createElement('div');
      d.className = 'sleep-card-desc';
      d.textContent = sd.desc;
      btn.append(t, d);
      btn.addEventListener('click', () => {
        void savePatch({ sleepMode: sd.payload });
      });
      sleepBtns.set(sd.id, btn);
      sleepGrid.append(btn);
    }
    sleepRow.append(sleepLabel, sleepGrid);

    dockCard.append(
      dockHead,
      shortcutRow,
      autoPasteRow,
      plainTextRow,
      pasteStackRow,
      edgeDockRow,
      sideRow,
      stripWidthRow,
      pinDefaultRow,
      hapticsRow,
      sleepRow,
    );

    // ==================== 卡片 4（通栏）：隐私黑名单、P2P 与缓存配额 ====================
    const advCard = document.createElement('section');
    advCard.className = 'setting-card wide';
    const advHead = document.createElement('div');
    advHead.className = 'card-head';
    const advHeadLeft = document.createElement('div');
    advHeadLeft.className = 'card-head-left';
    advHeadLeft.append(createIcon('sliders', 17));
    const advH2 = document.createElement('h2');
    advH2.textContent = '隐私保护、P2P 网络与容量配额';
    advHeadLeft.append(advH2);

    const pruneNowBtn = document.createElement('button');
    pruneNowBtn.type = 'button';
    pruneNowBtn.className = 'btn btn-sm';
    pruneNowBtn.textContent = '立即清理过期缓存';
    pruneNowBtn.addEventListener('click', () => {
      void pruneHistoryNow()
        .then((res) => {
          if (!disposed) {
            showNotice(
              'success',
              `已清理 ${res.removedHistory} 条过期历史与 ${res.removedChunks} 个孤立分块，剩余缓存 ${formatHumanBytes(res.vaultBytesAfter)}`,
            );
            void loadCacheStats();
          }
        })
        .catch((err) => showNotice('error', toErrorMessage(err)));
    });
    advHead.append(advHeadLeft, pruneNowBtn);

    const p2pRow = document.createElement('div');
    p2pRow.className = 'setting-row';
    const p2pLabel = document.createElement('div');
    p2pLabel.className = 'setting-label';
    p2pLabel.textContent = '启用跨网 QUIC P2P UDP 打洞直连';
    const p2pSwitch = buildSwitch(settings?.p2pEnabled ?? true, (next) => {
      void savePatch({ p2pEnabled: next });
    });
    p2pRow.append(p2pLabel, p2pSwitch);

    // 高危凭据特征守卫分段选择器
    const secretGuardRow = document.createElement('div');
    secretGuardRow.className = 'setting-row setting-row-wrap';
    const secretGuardLeft = document.createElement('div');
    const secretGuardLabel = document.createElement('div');
    secretGuardLabel.className = 'setting-label';
    secretGuardLabel.textContent = '高危凭据特征守卫';
    const secretGuardDesc = document.createElement('div');
    secretGuardDesc.className = 'setting-desc';
    secretGuardDesc.textContent = '识别私钥、API Token 等高危凭据特征时的防护策略';
    secretGuardLeft.append(secretGuardLabel, secretGuardDesc);
    const secretGuardTrack = document.createElement('div');
    secretGuardTrack.className = 'segmented-track compact-segmented';
    const secretGuardDefs: Array<{ policy: SecretGuardPolicy; label: string }> = [
      { policy: 'off', label: '关闭' },
      { policy: 'local_only', label: '仅存本机' },
      { policy: 'ignore', label: '直接忽略' },
    ];
    const secretGuardBtns = new Map<SecretGuardPolicy, HTMLButtonElement>();
    for (const gd of secretGuardDefs) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'segmented-option';
      btn.textContent = gd.label;
      btn.addEventListener('click', () => {
        void savePatch({ secretGuardPolicy: gd.policy });
      });
      secretGuardBtns.set(gd.policy, btn);
      secretGuardTrack.append(btn);
    }
    secretGuardRow.append(secretGuardLeft, secretGuardTrack);

    // 验证码自动焚毁时长分段选择器
    const otpRow = document.createElement('div');
    otpRow.className = 'setting-row setting-row-wrap';
    const otpLeft = document.createElement('div');
    const otpLabel = document.createElement('div');
    otpLabel.className = 'setting-label';
    otpLabel.textContent = '验证码自动焚毁时长';
    const otpDesc = document.createElement('div');
    otpDesc.className = 'setting-desc';
    otpDesc.textContent = '识别到 4–8 位短信/邮箱验证码后，到期自动从本机历史焚毁';
    otpLeft.append(otpLabel, otpDesc);
    const otpTrack = document.createElement('div');
    otpTrack.className = 'segmented-track compact-segmented';
    const otpDefs: Array<{ secs: number; label: string }> = [
      { secs: 0, label: '关闭' },
      { secs: 60, label: '60 秒' },
      { secs: 120, label: '120 秒' },
    ];
    const otpBtns = new Map<number, HTMLButtonElement>();
    for (const od of otpDefs) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'segmented-option';
      btn.textContent = od.label;
      btn.addEventListener('click', () => {
        void savePatch({ otpAutoExpireSecs: od.secs });
      });
      otpBtns.set(od.secs, btn);
      otpTrack.append(btn);
    }
    otpRow.append(otpLeft, otpTrack);

    const quotaGrid = document.createElement('div');
    quotaGrid.className = 'compact-field-grid';

    const maxItemsWrap = document.createElement('div');
    const maxItemsLabel = document.createElement('label');
    maxItemsLabel.className = 'field-label';
    maxItemsLabel.textContent = '最大保留条数（0 不限）';
    const maxItemsInput = document.createElement('input');
    maxItemsInput.type = 'number';
    maxItemsInput.className = 'input';
    maxItemsInput.min = '0';
    maxItemsInput.max = '100000';
    maxItemsInput.value = String(settings?.maxHistoryItems ?? 500);
    maxItemsWrap.append(maxItemsLabel, maxItemsInput);

    const maxDaysWrap = document.createElement('div');
    const maxDaysLabel = document.createElement('label');
    maxDaysLabel.className = 'field-label';
    maxDaysLabel.textContent = '最大保留天数（0 不限）';
    const maxDaysInput = document.createElement('input');
    maxDaysInput.type = 'number';
    maxDaysInput.className = 'input';
    maxDaysInput.min = '0';
    maxDaysInput.max = '3650';
    maxDaysInput.value = String(settings?.maxHistoryDays ?? 30);
    maxDaysWrap.append(maxDaysLabel, maxDaysInput);

    const maxCacheWrap = document.createElement('div');
    const maxCacheLabel = document.createElement('label');
    maxCacheLabel.className = 'field-label';
    maxCacheLabel.textContent = '文件密文仓配额 (MiB)';
    const maxCacheInput = document.createElement('input');
    maxCacheInput.type = 'number';
    maxCacheInput.className = 'input';
    maxCacheInput.min = String(MIN_CACHE_MB);
    maxCacheInput.max = String(MAX_CACHE_MB);
    maxCacheInput.value = String(settings?.maxCacheMb ?? 1024);
    maxCacheWrap.append(maxCacheLabel, maxCacheInput);

    const autoDlWrap = document.createElement('div');
    const autoDlLabel = document.createElement('label');
    autoDlLabel.className = 'field-label';
    autoDlLabel.textContent = '跨网自动下载阈值 (MiB)';
    const autoDlInput = document.createElement('input');
    autoDlInput.type = 'number';
    autoDlInput.className = 'input';
    autoDlInput.min = '0';
    autoDlInput.max = '50';
    autoDlInput.value = String(settings?.autoDownloadRelayFileMb ?? 2);
    autoDlWrap.append(autoDlLabel, autoDlInput);

    quotaGrid.append(maxItemsWrap, maxDaysWrap, maxCacheWrap, autoDlWrap);

    const appsWrap = document.createElement('div');
    appsWrap.style.marginTop = '12px';
    const appsLabel = document.createElement('label');
    appsLabel.className = 'field-label';
    appsLabel.textContent = '隐私排除应用黑名单（每行一个，默认屏蔽密码管理器）';
    const appsTextarea = document.createElement('textarea');
    appsTextarea.className = 'textarea';
    appsTextarea.style.minHeight = '76px';
    appsTextarea.value = (settings?.excludedApps ?? []).join('\n');
    appsWrap.append(appsLabel, appsTextarea);

    const stunWrap = document.createElement('div');
    stunWrap.style.marginTop = '10px';
    const stunLabel = document.createElement('label');
    stunLabel.className = 'field-label';
    stunLabel.textContent = '备用公共 STUN 服务器（每行一个 host:port）';
    const stunTextarea = document.createElement('textarea');
    stunTextarea.className = 'textarea';
    stunTextarea.style.minHeight = '64px';
    stunTextarea.value = (settings?.stunServers ?? []).join('\n');
    stunWrap.append(stunLabel, stunTextarea);

    const saveAdvBtn = document.createElement('button');
    saveAdvBtn.type = 'button';
    saveAdvBtn.className = 'btn btn-primary btn-pill';
    saveAdvBtn.style.marginTop = '12px';
    saveAdvBtn.textContent = '保存隐私与容量策略';
    saveAdvBtn.addEventListener('click', () => {
      const excludedApps = appsTextarea.value
        .split('\n')
        .map((s) => s.trim())
        .filter(Boolean);
      const stunServers = stunTextarea.value
        .split('\n')
        .map((s) => s.trim())
        .filter(Boolean);
      const maxCacheMb = Math.min(
        MAX_CACHE_MB,
        Math.max(MIN_CACHE_MB, Number(maxCacheInput.value) || 1024),
      );
      void savePatch(
        {
          maxHistoryItems: Math.max(0, Number(maxItemsInput.value) || 0),
          maxHistoryDays: Math.max(0, Number(maxDaysInput.value) || 0),
          maxCacheMb,
          autoDownloadRelayFileMb: Math.min(50, Math.max(0, Number(autoDlInput.value) || 0)),
          excludedApps,
          stunServers,
        },
        '已保存隐私与容量配额设置',
      );
    });

    advCard.append(
      advHead,
      p2pRow,
      secretGuardRow,
      otpRow,
      quotaGrid,
      appsWrap,
      stunWrap,
      saveAdvBtn,
    );

    // ==================== 卡片 5（通栏）：软件更新与关于（官方 Tauri v2 签名更新 + 国内镜像容灾） ====================
    const updateCard = document.createElement('section');
    updateCard.id = 'zclip-update-card';
    updateCard.className = 'setting-card wide';
    const updateHead = document.createElement('div');
    updateHead.className = 'card-head';
    const updateHeadLeft = document.createElement('div');
    updateHeadLeft.className = 'card-head-left';
    updateHeadLeft.append(createIcon('arrow-up-circle', 17));
    const updateH2 = document.createElement('h2');
    updateH2.textContent = '软件更新与关于';
    updateHeadLeft.append(updateH2);

    const updateHeadRight = document.createElement('div');
    updateHeadRight.className = 'compact-action-group';
    const currentVerBadge = document.createElement('span');
    currentVerBadge.className = 'badge update-version-badge';
    currentVerBadge.textContent = `v${normalizeReleaseVersion(appVersion) || appVersion}`;
    const whatsNewBtn = document.createElement('button');
    whatsNewBtn.type = 'button';
    whatsNewBtn.className = 'btn btn-sm';
    whatsNewBtn.append(createIcon('sparkles', 14), document.createTextNode('更新亮点'));
    whatsNewBtn.addEventListener('click', () => {
      openWhatsNewModal(false);
    });
    updateHeadRight.append(currentVerBadge, whatsNewBtn);
    updateHead.append(updateHeadLeft, updateHeadRight);

    // 自动检查更新开关
    const autoCheckRow = document.createElement('div');
    autoCheckRow.className = 'setting-row';
    const autoCheckLeft = document.createElement('div');
    const autoCheckLabel = document.createElement('div');
    autoCheckLabel.className = 'setting-label';
    autoCheckLabel.textContent = '自动检查更新';
    const autoCheckDesc = document.createElement('div');
    autoCheckDesc.className = 'setting-desc';
    autoCheckDesc.textContent = '启动后定期静默检测 GitHub Releases 新版本（纯 Rust 轻量请求）';
    autoCheckLeft.append(autoCheckLabel, autoCheckDesc);
    const autoCheckSwitch = buildSwitch(settings?.autoCheckUpdates ?? true, (next) => {
      void savePatch({ autoCheckUpdates: next });
    });
    autoCheckRow.append(autoCheckLeft, autoCheckSwitch);

    // 检查频率选择行（随自动检查更新开关显隐）
    const intervalRow = document.createElement('div');
    intervalRow.className = 'setting-row';
    const intervalLabel = document.createElement('div');
    intervalLabel.className = 'setting-label';
    intervalLabel.textContent = '检查频率';
    const intervalSelect = document.createElement('select');
    intervalSelect.className = 'select-input';
    for (const opt of UPDATE_INTERVAL_OPTIONS) {
      const o = document.createElement('option');
      o.value = String(opt.value);
      o.textContent = opt.label;
      intervalSelect.append(o);
    }
    intervalSelect.value = String(settings?.updateCheckIntervalMinutes ?? 10);
    intervalSelect.addEventListener('change', () => {
      const mins = Number(intervalSelect.value);
      if (Number.isFinite(mins) && mins >= 5) {
        void savePatch({ updateCheckIntervalMinutes: mins });
      }
    });
    intervalRow.append(intervalLabel, intervalSelect);

    // 发现新版本自动下载安装开关（随自动检查更新开关显隐）
    const autoInstallRow = document.createElement('div');
    autoInstallRow.className = 'setting-row';
    const autoInstallLeft = document.createElement('div');
    const autoInstallLabel = document.createElement('div');
    autoInstallLabel.className = 'setting-label';
    autoInstallLabel.textContent = '发现新版本时自动更新';
    const autoInstallDesc = document.createElement('div');
    autoInstallDesc.className = 'setting-desc';
    autoInstallDesc.textContent = settings?.autoInstallUpdates
      ? '空闲时自动下载校验并重启应用，编辑或文件传输时不打断'
      : '检测到新版本时会弹窗提醒，由你决定是否立即更新';
    autoInstallLeft.append(autoInstallLabel, autoInstallDesc);
    const autoInstallSwitch = buildSwitch(settings?.autoInstallUpdates ?? false, (next) => {
      void savePatch({ autoInstallUpdates: next });
    });
    autoInstallRow.append(autoInstallLeft, autoInstallSwitch);

    // 更新加速源策略
    const mirrorModeRow = document.createElement('div');
    mirrorModeRow.className = 'setting-row';
    const mirrorModeLeft = document.createElement('div');
    const mirrorModeLabel = document.createElement('div');
    mirrorModeLabel.className = 'setting-label';
    mirrorModeLabel.textContent = '更新加速源';
    const mirrorModeDesc = document.createElement('div');
    mirrorModeDesc.className = 'setting-desc';
    const initialMirrorMode: UpdateMirrorMode =
      settings?.updateMirrorMode === 'direct' || settings?.updateMirrorMode === 'custom'
        ? settings.updateMirrorMode
        : 'auto';
    mirrorModeDesc.textContent =
      initialMirrorMode === 'direct'
        ? '直接连接 GitHub Releases，不经过第三方加速节点（需网络可直连 GitHub）'
        : initialMirrorMode === 'custom'
          ? '优先使用下方自定义 https:// 镜像前缀，失败自动回退内置镜像与 GitHub 直连'
          : '默认优先走国内镜像加速，失败自动切换备用节点或 GitHub 直连';
    mirrorModeLeft.append(mirrorModeLabel, mirrorModeDesc);
    const mirrorModeSelect = document.createElement('select');
    mirrorModeSelect.className = 'select-input';
    for (const opt of UPDATE_MIRROR_OPTIONS) {
      const o = document.createElement('option');
      o.value = opt.value;
      o.textContent = opt.label;
      mirrorModeSelect.append(o);
    }
    mirrorModeSelect.value = settings?.updateMirrorMode ?? 'auto';
    mirrorModeSelect.addEventListener('change', () => {
      const val = mirrorModeSelect.value as UpdateMirrorMode;
      void savePatch({ updateMirrorMode: val });
    });
    mirrorModeRow.append(mirrorModeLeft, mirrorModeSelect);

    // 自定义 HTTPS 镜像输入区（仅 updateMirrorMode === 'custom' 显示）
    const customMirrorWrap = document.createElement('div');
    customMirrorWrap.className = `setting-row${initialMirrorMode === 'custom' ? '' : ' hidden'}`;
    customMirrorWrap.style.flexDirection = 'column';
    customMirrorWrap.style.alignItems = 'stretch';
    customMirrorWrap.style.gap = '6px';
    const customMirrorLabel = document.createElement('div');
    customMirrorLabel.className = 'setting-label';
    customMirrorLabel.textContent = '自定义加速镜像前缀（仅支持 https://）';
    const customMirrorInline = document.createElement('div');
    customMirrorInline.className = 'form-inline';
    customMirrorInline.style.marginTop = '0';
    const mirrorUrlInput = document.createElement('input');
    mirrorUrlInput.type = 'url';
    mirrorUrlInput.className = 'input';
    mirrorUrlInput.placeholder = 'https://gh-proxy.com/';
    mirrorUrlInput.value = settings?.updateMirrorUrl ?? '';
    const mirrorUrlSaveBtn = document.createElement('button');
    mirrorUrlSaveBtn.type = 'button';
    mirrorUrlSaveBtn.className = 'btn btn-sm';
    mirrorUrlSaveBtn.textContent = '保存';
    const mirrorUrlHint = document.createElement('div');
    mirrorUrlHint.className = 'update-hint-text';
    mirrorUrlHint.textContent =
      '仅支持 https:// 前缀；不可用时自动回退内置加速镜像与 GitHub 直连。';
    const commitCustomMirrorUrl = (): void => {
      void savePatch(
        { updateMirrorMode: 'custom', updateMirrorUrl: mirrorUrlInput.value.trim() },
        '已保存自定义更新镜像地址',
      );
    };
    mirrorUrlSaveBtn.addEventListener('click', commitCustomMirrorUrl);
    mirrorUrlInput.addEventListener('keydown', (evt) => {
      if (evt.key === 'Enter' && !evt.isComposing) {
        evt.preventDefault();
        commitCustomMirrorUrl();
      }
    });
    customMirrorInline.append(mirrorUrlInput, mirrorUrlSaveBtn);
    customMirrorWrap.append(customMirrorLabel, customMirrorInline, mirrorUrlHint);

    // 手动检查按钮与动态状态/新版本卡片容器
    const updateActionRow = document.createElement('div');
    updateActionRow.className = 'update-action-row';
    const checkUpdateBtn = document.createElement('button');
    checkUpdateBtn.type = 'button';
    checkUpdateBtn.className = 'btn btn-primary btn-pill';
    checkUpdateBtn.textContent = '立即检查更新';
    checkUpdateBtn.addEventListener('click', () => {
      void handleManualCheckUpdate();
    });
    const updateSecurityHint = document.createElement('span');
    updateSecurityHint.className = 'setting-desc';
    updateSecurityHint.textContent = '安装包均经内嵌 Ed25519 公钥签名严格校验，无法篡改';
    updateActionRow.append(checkUpdateBtn, updateSecurityHint);

    const updateDynamicHost = document.createElement('div');
    let cardProgressFill: HTMLElement | null = null;
    let cardProgressLabel: HTMLElement | null = null;

    function syncUpdaterProgress(): void {
      if (cardProgressFill && updateProgress) {
        cardProgressFill.style.width = `${updateProgress.percent ?? 15}%`;
      }
      if (cardProgressLabel) {
        cardProgressLabel.textContent = formatUpdateProgressLabel(updateProgress);
      }
    }

    function renderUpdaterArea(): void {
      currentVerBadge.textContent = `v${normalizeReleaseVersion(appVersion) || appVersion}`;
      checkUpdateBtn.disabled = checkingUpdate || installingUpdate;
      checkUpdateBtn.textContent = checkingUpdate ? '检查中…' : '立即检查更新';

      updateDynamicHost.replaceChildren();
      cardProgressFill = null;
      cardProgressLabel = null;

      if (updateCheck?.available && updateCheck.version) {
        const banner = document.createElement('div');
        banner.className = 'update-banner';

        const bHead = document.createElement('div');
        bHead.className = 'update-banner-head';
        const bTitle = document.createElement('span');
        bTitle.className = 'update-banner-title';
        bTitle.textContent = `发现新版本 v${updateCheck.version}`;
        bHead.append(bTitle);

        if (updateCheck.date || updateCheck.source) {
          const bMeta = document.createElement('span');
          bMeta.className = 'update-banner-meta';
          const datePart = updateCheck.date ? updateCheck.date.slice(0, 10) : '';
          const srcPart = updateCheck.source ? `经 ${updateCheck.source}` : '';
          bMeta.textContent = [datePart, srcPart].filter(Boolean).join(' · ');
          bHead.append(bMeta);
        }
        banner.append(bHead);

        if (updateCheck.body) {
          const notesScroll = document.createElement('div');
          notesScroll.className = 'update-notes-scroll';
          notesScroll.append(renderReleaseNotesDom(updateCheck.body, { compact: true }));
          banner.append(notesScroll);
        }

        if (installingUpdate && updateProgress) {
          const wrap = document.createElement('div');
          wrap.className = 'update-progress-wrap';
          const track = document.createElement('div');
          track.className = 'update-progress-track';
          const fill = document.createElement('div');
          fill.className = 'update-progress-fill';
          fill.style.width = `${updateProgress.percent ?? 15}%`;
          track.append(fill);
          const lbl = document.createElement('span');
          lbl.className = 'update-progress-label';
          lbl.textContent = formatUpdateProgressLabel(updateProgress);
          wrap.append(track, lbl);
          banner.append(wrap);
          cardProgressFill = fill;
          cardProgressLabel = lbl;
        } else {
          const installBtn = document.createElement('button');
          installBtn.type = 'button';
          installBtn.className = 'btn btn-primary btn-pill';
          installBtn.append(createIcon('download', 14), document.createTextNode('立即更新并重启'));
          installBtn.addEventListener('click', () => {
            void handleManualInstallUpdate();
          });
          banner.append(installBtn);
        }

        updateDynamicHost.append(banner);
      } else if (updateCheck?.error) {
        const errP = document.createElement('p');
        errP.className = 'update-status-msg is-error';
        errP.textContent = updateCheck.error;
        updateDynamicHost.append(errP);
      } else if (manualCheckedOnce && updateCheck && !updateCheck.available) {
        const okP = document.createElement('p');
        okP.className = 'update-status-msg is-ok';
        okP.textContent = `当前已是最新版本 v${updateCheck.currentVersion || appVersion}${
          updateCheck.source ? `（经 ${updateCheck.source}）` : ''
        }`;
        updateDynamicHost.append(okP);
      }
    }

    updateCard.append(
      updateHead,
      autoCheckRow,
      intervalRow,
      autoInstallRow,
      mirrorModeRow,
      customMirrorWrap,
      updateActionRow,
      updateDynamicHost,
    );

    grid.append(syncCard, appearCard, dockCard, advCard, updateCard);
    tabHost.append(heading, hero, grid);

    async function savePatch(
      patch: Parameters<typeof updateDesktopSettings>[0],
      okMsg?: string,
    ): Promise<void> {
      if (!isTauriRuntime()) {
        return;
      }
      try {
        const updated = await updateDesktopSettings(patch);
        if (!disposed) {
          settings = updated;
          applyAppearance(updated.theme, updated.glassEnabled, updated.mainWindowTranslucency);
          syncChrome();
          patchReadOnly();
          reconcileUpdateScheduler();
          if (okMsg) {
            showNotice('success', okMsg);
          }
        }
      } catch (err) {
        if (!disposed) {
          patchReadOnly();
          showNotice('error', toErrorMessage(err));
        }
      }
    }

    function updatePauseCountdownText(): void {
      const pauseRem = formatPauseRemaining(summary?.pauseUntilMs ?? null);
      if (pauseRem) {
        pauseQuickDesc.textContent = `隐身中 · 剩余 ${pauseRem}（到期自动恢复同步）`;
      } else if (summary?.paused) {
        pauseQuickDesc.textContent = '当前同步已手动暂停，可随时恢复';
      } else {
        pauseQuickDesc.textContent = '临时暂停采集与同步，到期自动恢复';
      }
      pauseResumeBtn.disabled = !summary?.paused && !pauseRem;
    }

    function patchReadOnly(): void {
      const paused = Boolean(summary?.paused);
      const pauseRem = formatPauseRemaining(summary?.pauseUntilMs ?? null);
      const channel = summary?.channelStatus ?? 'local_only';
      if (pauseRem) {
        heroDot.className = 'status-dot waiting';
        heroTitleText.textContent = `定时隐身中 · ${pauseRem}`;
      } else if (paused) {
        heroDot.className = 'status-dot waiting';
        heroTitleText.textContent = '同步已暂停';
      } else if (channel === 'lan_direct') {
        heroDot.className = 'status-dot';
        heroTitleText.textContent = '局域网直连可用';
      } else if (channel === 'p2p_direct') {
        heroDot.className = 'status-dot';
        heroTitleText.textContent = 'P2P 直连可用';
      } else if (channel === 'relay') {
        heroDot.className = 'status-dot waiting';
        heroTitleText.textContent = '中转加密通道在线';
      } else {
        heroDot.className = 'status-dot neutral';
        heroTitleText.textContent = '仅本机模式';
      }
      heroSub.textContent = summary
        ? `已配对 ${summary.pairedDeviceCount} 台设备 · 本地加密历史 ${summary.historyCount} 条`
        : '本机端到端加密剪贴板引擎就绪';
      heroRightBadge.textContent = cacheUsage
        ? `缓存 ${formatHumanBytes(cacheUsage.totalBytes)}`
        : formatChannelLabel(channel);

      updateSwitchState(syncEnableSwitch, !paused);
      updateSwitchState(pasteStackSwitch, Boolean(summary?.pasteStackEnabled));
      pasteStackDesc.textContent = summary?.pasteStackEnabled
        ? `队列模式已开启 · 当前剩余 ${summary.pasteStackCount} 项待弹出`
        : '开启后新复制的内容按 FIFO 顺序入队，可在快捷浮窗依次弹出贴入';
      updatePauseCountdownText();

      if (platform === 'macos' && summary && !summary.autoPastePermissionGranted) {
        autoPasteDesc.textContent = '当前系统未授辅助功能权限，将自动降级为仅复制';
      } else {
        autoPasteDesc.textContent = '在快捷浮窗选中条目后自动贴入原焦点应用';
      }

      if (!settings) {
        return;
      }
      updateSwitchState(notifySwitch, settings.notificationsEnabled);
      updateSwitchState(autoStartSwitch, settings.autoStart);
      updateSwitchState(dedupSwitch, settings.dedupEnabled);
      updateSwitchState(autoPasteSwitch, settings.autoPasteEnabled);
      updateSwitchState(plainTextSwitch, settings.plainTextPasteDefault);
      updateSwitchState(glassSwitch, settings.glassEnabled);
      updateSwitchState(edgeDockSwitch, settings.edgeDockEnabled);
      updateSwitchState(pinDefaultSwitch, settings.quickPinned);
      updateSwitchState(hapticsSwitch, settings.dockingHaptics);
      updateSwitchState(p2pSwitch, settings.p2pEnabled);

      for (const [m, btn] of themeBtns) {
        btn.className = `segmented-option${settings.theme === m ? ' active' : ''}`;
      }
      for (const [side, btn] of sideBtns) {
        btn.className = `segmented-option${settings.dockSide === side ? ' active' : ''}`;
        btn.disabled = !settings.edgeDockEnabled;
      }
      for (const [w, btn] of stripBtns) {
        btn.className = `segmented-option${settings.collapsedStripWidth === w ? ' active' : ''}`;
        btn.disabled = !settings.edgeDockEnabled;
      }
      for (const [mode, btn] of sleepBtns) {
        btn.className = `sleep-card${settings.sleepMode.mode === mode ? ' active' : ''}`;
      }
      for (const [policy, btn] of secretGuardBtns) {
        btn.className = `segmented-option${settings.secretGuardPolicy === policy ? ' active' : ''}`;
      }
      for (const [secs, btn] of otpBtns) {
        btn.className = `segmented-option${settings.otpAutoExpireSecs === secs ? ' active' : ''}`;
      }

      // 毛玻璃关闭时禁用滑杆但保留已保存数值（对齐规范 F-27）
      mainSlider.disabled = !settings.glassEnabled;
      quickSlider.disabled = !settings.glassEnabled;
      mainSliderBlock.classList.toggle('disabled', !settings.glassEnabled);
      quickSliderBlock.classList.toggle('disabled', !settings.glassEnabled);
      if (!mainSliderDragging && document.activeElement !== mainSlider) {
        mainSlider.value = String(settings.mainWindowTranslucency);
        mainSlider.style.setProperty('--slider-pct', `${settings.mainWindowTranslucency}%`);
        mainSliderVal.textContent = `${settings.mainWindowTranslucency}%`;
      }
      if (!quickSliderDragging && document.activeElement !== quickSlider) {
        quickSlider.value = String(settings.quickWindowTranslucency);
        quickSlider.style.setProperty('--slider-pct', `${settings.quickWindowTranslucency}%`);
        quickSliderVal.textContent = `${settings.quickWindowTranslucency}%`;
      }

      clearDesc.textContent = cacheUsage
        ? `历史库 ${formatHumanBytes(cacheUsage.sqliteBytes)} · 文件密文仓 ${formatHumanBytes(cacheUsage.vaultBytes)}`
        : '仅清理本机历史记录，不影响其他设备';

      // 受控文本框仅在未聚焦时同步，绝不打断编辑或中文 IME
      if (document.activeElement !== nameInput) {
        nameInput.value = settings.deviceName;
      }
      if (document.activeElement !== scInput) {
        scInput.value = settings.quickShortcut;
      }
      if (document.activeElement !== maxItemsInput) {
        maxItemsInput.value = String(settings.maxHistoryItems);
      }
      if (document.activeElement !== maxDaysInput) {
        maxDaysInput.value = String(settings.maxHistoryDays);
      }
      if (document.activeElement !== maxCacheInput) {
        maxCacheInput.value = String(settings.maxCacheMb);
      }
      if (document.activeElement !== autoDlInput) {
        autoDlInput.value = String(settings.autoDownloadRelayFileMb);
      }
      if (document.activeElement !== appsTextarea) {
        appsTextarea.value = settings.excludedApps.join('\n');
      }
      if (document.activeElement !== stunTextarea) {
        stunTextarea.value = settings.stunServers.join('\n');
      }

      // 软件更新设置同步（保留表单聚焦与中文 IME 状态）
      updateSwitchState(autoCheckSwitch, settings.autoCheckUpdates);
      updateSwitchState(autoInstallSwitch, settings.autoInstallUpdates);
      intervalRow.classList.toggle('hidden', !settings.autoCheckUpdates);
      autoInstallRow.classList.toggle('hidden', !settings.autoCheckUpdates);
      autoInstallDesc.textContent = settings.autoInstallUpdates
        ? '空闲时自动下载校验并重启应用，编辑或文件传输时不打断'
        : '检测到新版本时会弹窗提醒，由你决定是否立即更新';
      if (document.activeElement !== intervalSelect) {
        intervalSelect.value = String(settings.updateCheckIntervalMinutes || 10);
      }
      const mode: UpdateMirrorMode =
        settings.updateMirrorMode === 'direct' || settings.updateMirrorMode === 'custom'
          ? settings.updateMirrorMode
          : 'auto';
      if (document.activeElement !== mirrorModeSelect) {
        mirrorModeSelect.value = mode;
      }
      mirrorModeDesc.textContent =
        mode === 'direct'
          ? '直接连接 GitHub Releases，不经过第三方加速节点（需网络可直连 GitHub）'
          : mode === 'custom'
            ? '优先使用下方自定义 https:// 镜像前缀，失败自动回退内置镜像与 GitHub 直连'
            : '默认优先走国内镜像加速，失败自动切换备用节点或 GitHub 直连';
      customMirrorWrap.classList.toggle('hidden', mode !== 'custom');
      if (document.activeElement !== mirrorUrlInput) {
        mirrorUrlInput.value = settings.updateMirrorUrl;
      }
      renderUpdaterArea();
    }

    patchReadOnly();
    return {
      patchReadOnly,
      updatePauseCountdownText,
      renderUpdaterArea,
      syncUpdaterProgress,
      scrollToUpdater: () => {
        updateCard.scrollIntoView({ behavior: 'smooth', block: 'start' });
      },
    };
  }

  /** 挂载当前激活页并释放旧页局部句柄。 */
  function mountActiveTab(): void {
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

  // ==================== 独立弹窗层（预览 / 发送内容 / 确认 / 6 位 SAS） ====================

  function buildSendModal(): HTMLElement | null {
    if (!sendModalOpen) {
      return null;
    }
    const backdrop = document.createElement('div');
    backdrop.className = 'modal-backdrop';
    backdrop.addEventListener('click', (evt) => {
      if (evt.target === backdrop) {
        sendModalOpen = false;
        renderModals();
      }
    });

    const card = document.createElement('div');
    card.className = 'modal-card';

    const header = document.createElement('div');
    header.className = 'modal-header';
    const h2 = document.createElement('h2');
    h2.className = 'modal-title';
    h2.textContent = '发送内容到同步组';
    const close = document.createElement('button');
    close.type = 'button';
    close.className = 'icon-btn';
    close.append(createIcon('close', 16));
    close.addEventListener('click', () => {
      sendModalOpen = false;
      renderModals();
    });
    header.append(h2, close);

    const scroll = document.createElement('div');
    scroll.className = 'modal-scroll-body';
    const textarea = document.createElement('textarea');
    textarea.className = 'textarea';
    textarea.placeholder = '输入要加密同步的文本或 http(s):// 链接…';
    scroll.append(textarea);

    const footer = document.createElement('div');
    footer.className = 'modal-footer';

    const fileBtn = document.createElement('button');
    fileBtn.type = 'button';
    fileBtn.className = 'btn btn-pill';
    fileBtn.append(createIcon('file', 14), document.createTextNode('选择文件 / 照片'));
    fileBtn.addEventListener('click', () => {
      sendModalOpen = false;
      renderModals();
      void handlePickAndSendFiles();
    });

    const submitBtn = document.createElement('button');
    submitBtn.type = 'button';
    submitBtn.className = 'btn btn-primary btn-pill';
    submitBtn.textContent = '加密发送文本';
    submitBtn.addEventListener('click', () => {
      const text = textarea.value.trim();
      if (!text) {
        showNotice('error', '请输入要发送的内容或选择文件');
        return;
      }
      const isLink = /^https?:\/\/\S+$/i.test(text);
      void addDemoItem({ kind: isLink ? 'link' : 'text', text })
        .then(() => {
          if (!disposed) {
            sendModalOpen = false;
            renderModals();
            showNotice('success', '已加密写入历史并触发同步');
            void refreshCurrentTab(true);
          }
        })
        .catch((err) => showNotice('error', toErrorMessage(err)));
    });

    footer.append(fileBtn, submitBtn);
    card.append(header, scroll, footer);
    backdrop.append(card);
    queueMicrotask(() => textarea.focus());
    return backdrop;
  }

  /** 单滚动模糊预览弹窗（精确复刻 preview-single-scroll-light-v5.png）。 */
  function buildPreviewModal(): HTMLElement | null {
    if (!previewModalLoading && !previewModalDetail) {
      return null;
    }
    const backdrop = document.createElement('div');
    backdrop.className = 'modal-backdrop';
    backdrop.addEventListener('click', (evt) => {
      if (evt.target === backdrop) {
        previewModalDetail = null;
        previewModalLoading = false;
        renderModals();
      }
    });

    const card = document.createElement('div');
    card.className = 'modal-card';

    const header = document.createElement('div');
    header.className = 'modal-header';
    const h2 = document.createElement('h2');
    h2.className = 'modal-title';
    const summaryItem = previewModalDetail
      ? historyItems.find((i) => i.eventId === previewModalDetail?.eventId)
      : null;
    h2.textContent = previewModalLoading
      ? '正在解密内容…'
      : summaryItem
        ? splitSummaryTitleAndExcerpt(summaryItem).title
        : '内容详情';

    const close = document.createElement('button');
    close.type = 'button';
    close.className = 'icon-btn';
    close.append(createIcon('close', 16));
    close.addEventListener('click', () => {
      previewModalDetail = null;
      previewModalLoading = false;
      renderModals();
    });
    header.append(h2, close);

    // 严格单纵向滚动区（正文可选取，无嵌套内部滚动条）
    const scroll = document.createElement('div');
    scroll.className = 'modal-scroll-body';

    if (previewModalDetail) {
      const detail = previewModalDetail;

      if (detail.kind === 'text' && detail.text) {
        const colorBar = buildColorSwatchBar(detail.text);
        if (colorBar) {
          scroll.append(colorBar);
        }
      }

      const box = document.createElement('div');
      box.className = 'detail-preview-box';
      box.style.maxHeight = 'none';
      box.style.overflow = 'visible';

      if (detail.kind === 'image_png' && detail.imageDataUrl) {
        const img = document.createElement('img');
        img.className = 'detail-image';
        img.style.maxHeight = '420px';
        img.src = detail.imageDataUrl;
        img.alt = '图片完整预览';
        box.append(img);
      } else if (detail.kind === 'file') {
        if (detail.imageDataUrl) {
          const thumb = document.createElement('img');
          thumb.className = 'detail-image';
          thumb.style.maxHeight = '300px';
          thumb.src = detail.imageDataUrl;
          thumb.alt = '照片预览';
          box.append(thumb);
        }
        for (const f of detail.files) {
          const line = document.createElement('div');
          line.textContent = `${f.relativeName} · ${formatHumanBytes(f.sizeBytes)} (${f.chunkCount} 分块)`;
          box.append(line);
        }
      } else {
        box.textContent = detail.text ?? '（空内容）';
      }
      scroll.append(box);

      // 预览弹窗同步提供图片按需原生 OCR 与二维码提取
      const ocrSection = buildImageOcrSection(detail);
      if (ocrSection) {
        scroll.append(ocrSection);
      }

      if (detail.note?.trim()) {
        const noteEl = document.createElement('div');
        noteEl.className = 'quick-look-note modal-note-row';
        noteEl.append(createIcon('tag', 12));
        const nSpan = document.createElement('span');
        nSpan.textContent = detail.note.trim();
        noteEl.append(nSpan);
        scroll.append(noteEl);
      }

      const meta = document.createElement('div');
      meta.className = 'detail-meta-block';
      meta.style.marginTop = '12px';
      const metaMain = document.createElement('div');
      metaMain.textContent = `来自 ${
        detail.isLocal ? settings?.deviceName ?? '本机' : detail.sourceDeviceShortId
      } · ${formatTimestamp(detail.createdAtMs)}`;
      meta.append(metaMain);
      if (detail.ephemeralExpiresAtMs !== null) {
        const ephLine = document.createElement('div');
        ephLine.className = 'detail-ephemeral-line';
        ephLine.append(createIcon('clock', 12));
        const ephText = document.createElement('span');
        ephText.dataset.ephemeralExpires = String(detail.ephemeralExpiresAtMs);
        ephText.textContent = formatEphemeralRemaining(detail.ephemeralExpiresAtMs) ?? '即将焚毁';
        ephLine.append(ephText);
        meta.append(ephLine);
      }
      scroll.append(meta);

      const peers = deviceGroup?.members.filter((m) => !m.isSelf) ?? [];
      if (peers.length > 0) {
        const dTitle = document.createElement('div');
        dTitle.className = 'detail-delivery-title';
        dTitle.textContent = '逐设备通道状态';
        scroll.append(dTitle);
        for (const p of peers) {
          const row = document.createElement('div');
          row.className = 'detail-delivery-row';
          const left = document.createElement('div');
          const n = document.createElement('div');
          n.className = 'detail-delivery-name';
          n.textContent = p.displayName;
          const s = document.createElement('div');
          s.className = 'detail-delivery-sub';
          s.textContent = formatRouteLabel(p.activeRoute);
          left.append(n, s);
          const b = document.createElement('span');
          const ok = p.activeRoute !== 'offline' && p.activeRoute !== 'unknown';
          b.className = `badge${ok ? ' badge-ok' : ' badge-warn'}`;
          b.textContent = ok ? '直连/在线' : '待发送';
          row.append(left, b);
          scroll.append(row);
        }
      }

      const footer = document.createElement('div');
      footer.className = 'modal-footer';
      const cta = document.createElement('button');
      cta.type = 'button';
      cta.className = 'btn btn-primary btn-pill full';
      if (detail.kind === 'file' && !detail.filesReadyLocally) {
        cta.append(createIcon('download', 15), document.createTextNode('下载加密文件'));
        cta.addEventListener('click', () => void handleDownloadFiles(detail.eventId));
      } else {
        cta.append(createIcon('copy', 15), document.createTextNode('复制内容'));
        cta.addEventListener('click', () => {
          void handleCopyCard(detail.eventId).then((ok) => {
            if (ok && !disposed) {
              previewModalDetail = null;
              renderModals();
            }
          });
        });
      }
      footer.append(cta);
      card.append(header, scroll, footer);
    } else {
      card.append(header, scroll);
    }

    backdrop.append(card);
    return backdrop;
  }

  function buildConfirmModal(): HTMLElement | null {
    if (!confirmDialog) {
      return null;
    }
    const dlg = confirmDialog;
    const backdrop = document.createElement('div');
    backdrop.className = 'modal-backdrop';
    backdrop.addEventListener('click', (evt) => {
      if (evt.target === backdrop) {
        confirmDialog = null;
        renderModals();
      }
    });

    const card = document.createElement('div');
    card.className = 'modal-card';

    const header = document.createElement('div');
    header.className = 'modal-header';
    const h2 = document.createElement('h2');
    h2.className = 'modal-title';
    h2.textContent = dlg.title;
    header.append(h2);

    const body = document.createElement('div');
    body.className = 'modal-scroll-body';
    const msg = document.createElement('p');
    msg.style.margin = '0';
    msg.style.color = 'var(--muted)';
    msg.textContent = dlg.message;
    body.append(msg);

    const footer = document.createElement('div');
    footer.className = 'modal-footer';

    const cancelBtn = document.createElement('button');
    cancelBtn.type = 'button';
    cancelBtn.className = 'btn btn-pill';
    cancelBtn.textContent = '取消';
    cancelBtn.addEventListener('click', () => {
      confirmDialog = null;
      renderModals();
    });
    footer.append(cancelBtn);

    if (dlg.secondaryLabel && dlg.onSecondary) {
      const secFn = dlg.onSecondary;
      const secBtn = document.createElement('button');
      secBtn.type = 'button';
      secBtn.className = 'btn btn-danger btn-pill';
      secBtn.textContent = dlg.secondaryLabel;
      secBtn.addEventListener('click', () => {
        confirmDialog = null;
        renderModals();
        void secFn().catch((err) => showNotice('error', toErrorMessage(err)));
      });
      footer.append(secBtn);
    }

    const okBtn = document.createElement('button');
    okBtn.type = 'button';
    okBtn.className = 'btn btn-primary btn-pill';
    okBtn.textContent = dlg.confirmLabel;
    okBtn.addEventListener('click', () => {
      confirmDialog = null;
      renderModals();
      void dlg.onConfirm().catch((err) => showNotice('error', toErrorMessage(err)));
    });
    footer.append(okBtn);

    card.append(header, body, footer);
    backdrop.append(card);
    return backdrop;
  }

  function buildPairingConfirmModal(): HTMLElement | null {
    if (!pairingConfirmReq) {
      return null;
    }
    const req = pairingConfirmReq;
    const backdrop = document.createElement('div');
    backdrop.className = 'modal-backdrop';

    const card = document.createElement('div');
    card.className = 'modal-card';

    const header = document.createElement('div');
    header.className = 'modal-header';
    const h2 = document.createElement('h2');
    h2.className = 'modal-title';
    h2.textContent = '核对 6 位安全码（SAS）';
    header.append(h2);

    const body = document.createElement('div');
    body.className = 'modal-scroll-body';
    const desc = document.createElement('p');
    desc.style.margin = '0 0 12px';
    desc.style.color = 'var(--muted)';
    desc.textContent = `设备「${req.peerName}」(${req.peerDeviceShortId}) 正在请求通过${
      req.mode === 'relay' ? '远程中转' : '局域网'
    }加入同步组，请当面或通话核对双方屏幕显示一致：`;

    const sas = document.createElement('div');
    sas.className = 'sas-code-display';
    sas.textContent = req.verificationCode;

    const countdown = document.createElement('div');
    countdown.className = 'setting-desc';
    countdown.style.textAlign = 'center';
    countdown.style.marginTop = '10px';
    countdown.dataset.pairingConfirmCountdown = '1';

    body.append(desc, sas, countdown);

    const footer = document.createElement('div');
    footer.className = 'modal-footer';

    const rejectBtn = document.createElement('button');
    rejectBtn.type = 'button';
    rejectBtn.className = 'btn btn-danger btn-pill';
    rejectBtn.textContent = '拒绝';
    rejectBtn.disabled = pairingConfirmBusy;
    rejectBtn.addEventListener('click', () => {
      pairingConfirmBusy = true;
      void respondPairingConfirmation(req.sessionId, false)
        .finally(() => {
          stopPairingConfirmTimer();
          pairingConfirmReq = null;
          pairingConfirmBusy = false;
          renderModals();
        });
    });

    const approveBtn = document.createElement('button');
    approveBtn.type = 'button';
    approveBtn.className = 'btn btn-primary btn-pill';
    approveBtn.textContent = '核对一致，允许加入';
    approveBtn.disabled = pairingConfirmBusy;
    approveBtn.addEventListener('click', () => {
      pairingConfirmBusy = true;
      void respondPairingConfirmation(req.sessionId, true)
        .then(() => {
          showNotice('success', `已放行设备「${req.peerName}」加入同步组`);
          void loadDeviceGroupAndDiag();
        })
        .catch((err) => showNotice('error', toErrorMessage(err)))
        .finally(() => {
          stopPairingConfirmTimer();
          pairingConfirmReq = null;
          pairingConfirmBusy = false;
          renderModals();
        });
    });

    footer.append(rejectBtn, approveBtn);
    card.append(header, body, footer);
    backdrop.append(card);
    return backdrop;
  }

  function buildUpdateDiscoveryModal(): HTMLElement | null {
    if (!updateModalOpen || !updateCheck?.available || !updateCheck.version) {
      return null;
    }
    const found = updateCheck;
    const backdrop = document.createElement('div');
    backdrop.className = 'modal-backdrop';
    backdrop.addEventListener('click', (evt) => {
      if (evt.target === backdrop && !installingUpdate) {
        updateModalOpen = false;
        renderModals();
      }
    });

    const card = document.createElement('div');
    card.className = 'modal-card';

    const header = document.createElement('div');
    header.className = 'modal-header';
    const titleWrap = document.createElement('div');
    const h2 = document.createElement('h2');
    h2.className = 'modal-title';
    h2.style.display = 'inline';
    h2.textContent = '发现新版本';
    const verPill = document.createElement('span');
    verPill.className = 'update-modal-ver';
    verPill.textContent = `v${found.currentVersion || appVersion} → v${found.version}`;
    titleWrap.append(h2, verPill);
    header.append(titleWrap);

    if (!installingUpdate) {
      const closeBtn = document.createElement('button');
      closeBtn.type = 'button';
      closeBtn.className = 'icon-btn';
      closeBtn.title = '稍后再说';
      closeBtn.append(createIcon('close', 16));
      closeBtn.addEventListener('click', () => {
        updateModalOpen = false;
        renderModals();
      });
      header.append(closeBtn);
    }

    const body = document.createElement('div');
    body.className = 'modal-scroll-body';
    if (found.body) {
      body.append(renderReleaseNotesDom(found.body, { compact: true }));
    } else {
      const desc = document.createElement('p');
      desc.className = 'update-modal-desc';
      desc.textContent = `ZClip v${found.version} 已发布，点击下方按钮将自动校验 Ed25519 公钥签名并重启升级。`;
      body.append(desc);
    }

    const footer = document.createElement('div');
    footer.className = 'modal-footer';

    if (installingUpdate && updateProgress) {
      const wrap = document.createElement('div');
      wrap.className = 'update-progress-wrap';
      wrap.style.width = '100%';
      const track = document.createElement('div');
      track.className = 'update-progress-track';
      const fill = document.createElement('div');
      fill.className = 'update-progress-fill';
      fill.dataset.updateModalProgressFill = '1';
      fill.style.width = `${updateProgress.percent ?? 15}%`;
      track.append(fill);
      const lbl = document.createElement('span');
      lbl.className = 'update-progress-label';
      lbl.dataset.updateModalProgressLabel = '1';
      lbl.textContent = formatUpdateProgressLabel(updateProgress);
      wrap.append(track, lbl);
      footer.append(wrap);
    } else {
      const laterBtn = document.createElement('button');
      laterBtn.type = 'button';
      laterBtn.className = 'btn btn-pill';
      laterBtn.textContent = '稍后再说';
      laterBtn.addEventListener('click', () => {
        updateModalOpen = false;
        renderModals();
      });

      const installBtn = document.createElement('button');
      installBtn.type = 'button';
      installBtn.className = 'btn btn-primary btn-pill';
      installBtn.append(createIcon('download', 14), document.createTextNode('立即更新并重启'));
      installBtn.addEventListener('click', () => {
        void handleManualInstallUpdate();
      });
      footer.append(laterBtn, installBtn);
    }

    card.append(header, body, footer);
    backdrop.append(card);
    return backdrop;
  }

  function buildWhatsNewModal(): HTMLElement | null {
    if (!whatsNewOpen || bundledReleaseNotes.length === 0) {
      return null;
    }
    const normCurrent = normalizeReleaseVersion(appVersion) || appVersion;
    const activeNote =
      bundledReleaseNotes.find((n) => n.version === whatsNewSelectedVersion) ??
      bundledReleaseNotes[0];
    const isShowingCurrent =
      normalizeReleaseVersion(activeNote.version) === normCurrent;

    const backdrop = document.createElement('div');
    backdrop.className = 'modal-backdrop';
    backdrop.addEventListener('click', (evt) => {
      if (evt.target === backdrop) {
        closeWhatsNewModal();
      }
    });

    const card = document.createElement('div');
    card.className = 'modal-card';

    const header = document.createElement('div');
    header.className = 'modal-header';
    const titleCol = document.createElement('div');
    const h2 = document.createElement('h2');
    h2.className = 'modal-title';
    h2.textContent =
      whatsNewIsPostUpdate && isShowingCurrent
        ? `已升级到 v${activeNote.version}`
        : `v${activeNote.version} 更新亮点`;
    const sub = document.createElement('p');
    sub.className = 'whats-new-sub';
    sub.textContent = activeNote.date
      ? `${activeNote.date} 发布 · 快速看懂本次新变化`
      : '快速看懂本次新变化';
    titleCol.append(h2, sub);

    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = 'icon-btn';
    closeBtn.title = '关闭更新说明';
    closeBtn.append(createIcon('close', 16));
    closeBtn.addEventListener('click', closeWhatsNewModal);
    header.append(titleCol, closeBtn);

    const body = document.createElement('div');
    body.className = 'modal-scroll-body';

    if (bundledReleaseNotes.length > 1) {
      const tabs = document.createElement('div');
      tabs.className = 'whats-new-tabs';
      for (const item of bundledReleaseNotes) {
        const tabBtn = document.createElement('button');
        tabBtn.type = 'button';
        tabBtn.className = `whats-new-tab${item.version === activeNote.version ? ' active' : ''}`;
        tabBtn.textContent = `v${item.version}`;
        tabBtn.addEventListener('click', () => {
          whatsNewSelectedVersion = item.version;
          renderModals();
        });
        tabs.append(tabBtn);
      }
      body.append(tabs);
    }

    body.append(
      renderReleaseNotesDom(activeNote.body, {
        emptyText: '本次为常规体验优化与稳定性提升，放心继续使用即可。',
      }),
    );

    const footer = document.createElement('div');
    footer.className = 'modal-footer';
    const tip = document.createElement('span');
    tip.className = 'whats-new-tip';
    tip.textContent = '随时可在「设置 → 软件更新与关于」回看';
    const okBtn = document.createElement('button');
    okBtn.type = 'button';
    okBtn.className = 'btn btn-primary btn-pill';
    okBtn.textContent = '知道了';
    okBtn.addEventListener('click', closeWhatsNewModal);
    footer.append(tip, okBtn);

    card.append(header, body, footer);
    backdrop.append(card);
    return backdrop;
  }

  function renderModals(): void {
    modalHost.replaceChildren();
    const active =
      buildPairingConfirmModal() ??
      buildConfirmModal() ??
      buildUpdateDiscoveryModal() ??
      buildWhatsNewModal() ??
      buildSendModal() ??
      buildPreviewModal();
    if (active) {
      modalHost.append(active);
    } else if (deferredAutoUpdateVersion && settings?.autoInstallUpdates) {
      scheduleDeferredAutoUpdateRetry(1800);
    }
  }

  // ==================== 全局事件与订阅 ====================

  const onKeyDown = (event: KeyboardEvent): void => {
    if (event.isComposing || event.keyCode === 229) {
      return;
    }
    if (event.key === 'Escape') {
      if (confirmDialog) {
        confirmDialog = null;
        renderModals();
      } else if (whatsNewOpen) {
        closeWhatsNewModal();
      } else if (updateModalOpen && !installingUpdate) {
        updateModalOpen = false;
        renderModals();
      } else if (sendModalOpen) {
        sendModalOpen = false;
        renderModals();
      } else if (previewModalDetail || previewModalLoading) {
        previewModalDetail = null;
        previewModalLoading = false;
        renderModals();
      }
    }
  };
  window.addEventListener('keydown', onKeyDown);

  registerUnlisten(
    subscribeNavigateTab((tab) => {
      if (!disposed) {
        switchTab(tab);
      }
    }),
  );

  registerUnlisten(
    subscribeStateChanged(() => {
      if (!disposed) {
        void refreshCurrentTab(true);
      }
    }),
  );

  registerUnlisten(
    subscribeTransferProgress((prog) => {
      if (disposed) {
        return;
      }
      clearProgressCleanupTimer(prog.eventId);
      if (prog.done && !prog.error) {
        transferProgressMap.delete(prog.eventId);
        scheduleProgressFlush(prog.eventId, true);
        if (transferProgressMap.size === 0 && deferredAutoUpdateVersion) {
          scheduleDeferredAutoUpdateRetry(2000);
        }
        void loadHistory(false, { silent: true, preserveLimit: true });
        if (selectedEventId === prog.eventId) {
          void loadSelectedDetail(prog.eventId);
        }
        return;
      }
      transferProgressMap.set(prog.eventId, prog);
      scheduleProgressFlush(prog.eventId, Boolean(prog.error));
      if (prog.error) {
        const timer = window.setTimeout(() => {
          progressCleanupTimers.delete(prog.eventId);
          transferProgressMap.delete(prog.eventId);
          if (!disposed) {
            scheduleProgressFlush(prog.eventId, true);
          }
        }, PROGRESS_ERROR_CLEANUP_MS);
        progressCleanupTimers.set(prog.eventId, timer);
      }
    }),
  );

  registerUnlisten(
    subscribeFilesDragHover((hovering) => {
      if (!disposed) {
        dragHovering = hovering;
        renderDragOverlay();
      }
    }),
  );

  registerUnlisten(
    subscribeFilesDropped((paths) => {
      if (disposed || paths.length === 0) {
        return;
      }
      dragHovering = false;
      renderDragOverlay();
      void sendFiles(paths)
        .then((created) => {
          if (!disposed) {
            showNotice('success', `已流式加密发送 ${created.fileCount} 个拖拽文件`);
            void refreshCurrentTab(true);
          }
        })
        .catch((err) => {
          if (!disposed) {
            showNotice('error', toErrorMessage(err));
          }
        });
    }),
  );

  registerUnlisten(
    subscribePairingConfirmRequest((req) => {
      if (!disposed) {
        openPairingConfirmModal(req);
      }
    }),
  );

  registerUnlisten(
    subscribeUpdateProgress((prog) => {
      if (!disposed) {
        updateProgress = prog;
        syncAllUpdateProgressDom();
      }
    }),
  );

  registerUnlisten(
    subscribeTriggerCheckUpdate(() => {
      if (!disposed) {
        switchTab('settings');
        window.requestAnimationFrame(() => {
          settingsHandles?.scrollToUpdater();
        });
        void handleManualCheckUpdate();
      }
    }),
  );

  registerUnlisten(
    subscribeUpdateSafetyProbe((probe) => {
      if (disposed) {
        return;
      }
      const safety = getCurrentUpdateSafety();
      void emitUpdateSafetyReply({
        requestId: probe.requestId,
        windowLabel: 'main',
        safe: safety.safe,
        reason: safety.reason,
      });
    }),
  );

  // Windows 最大化/还原尺寸变更时同步外框圆角状态（防最大化角落露黑边）
  let winResizeTimer: number | null = null;
  const onWindowResize = (): void => {
    if (platform !== 'windows' || !isTauriRuntime() || disposed) {
      return;
    }
    if (winResizeTimer !== null) {
      window.clearTimeout(winResizeTimer);
    }
    winResizeTimer = window.setTimeout(() => {
      winResizeTimer = null;
      if (disposed) {
        return;
      }
      void isCurrentWindowMaximized().then((m) => {
        if (!disposed && m !== windowMaximized) {
          windowMaximized = m;
          syncWinMaxIcon();
        }
      });
    }, 80);
  };
  if (platform === 'windows') {
    window.addEventListener('resize', onWindowResize);
  }

  // 初始化挂载
  mountActiveTab();
  syncChrome();
  if (platform === 'windows' && isTauriRuntime()) {
    void isCurrentWindowMaximized().then((m) => {
      windowMaximized = m;
      syncWinMaxIcon();
    });
  }
  void refreshCurrentTab(false);

  return (): void => {
    disposed = true;
    window.removeEventListener('keydown', onKeyDown);
    if (platform === 'windows') {
      window.removeEventListener('resize', onWindowResize);
    }
    if (winResizeTimer !== null) {
      window.clearTimeout(winResizeTimer);
    }
    imageThumbCache.clear();
    imageThumbInflight.clear();
    ocrResultCache.clear();
    ocrLoadingIds.clear();
    ocrErrorMap.clear();
    stopLiveCountdownTimer();
    stopInviteCountdown();
    stopPairingConfirmTimer();
    if (noticeTimer !== null) {
      window.clearTimeout(noticeTimer);
    }
    if (copiedTimer !== null) {
      window.clearTimeout(copiedTimer);
    }
    if (searchDebounceTimer !== null) {
      window.clearTimeout(searchDebounceTimer);
    }
    if (progressFlushTimer !== null) {
      window.clearTimeout(progressFlushTimer);
    }
    if (initialUpdateCheckTimer !== null) {
      window.clearTimeout(initialUpdateCheckTimer);
    }
    if (periodicUpdateCheckTimer !== null) {
      window.clearInterval(periodicUpdateCheckTimer);
    }
    if (autoInstallCountdownTimer !== null) {
      window.clearTimeout(autoInstallCountdownTimer);
    }
    if (deferredAutoInstallTimer !== null) {
      window.clearTimeout(deferredAutoInstallTimer);
    }
    for (const t of progressCleanupTimers.values()) {
      window.clearTimeout(t);
    }
    progressCleanupTimers.clear();
    while (unlisteners.length > 0) {
      unlisteners.pop()?.();
    }
  };
}
