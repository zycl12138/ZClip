/**
 * ZClip v2 单窗水滴桌面边缘吸附快捷抽屉视图（`#/quick`）。
 *
 * 设计结合两大基准：
 * 1. 视觉外观：1:1 复刻原版 `doc/mocos/screenshots/floating-final-v4.jpg` 与
 *    `floating-frosted-dark-v2.png` 的极简黑白灰毛玻璃快捷面板；
 * 2. 桌面吸附机制：完整借鉴 ZMemo 单窗边缘吸附架构：
 *    - `Collapsed`（6px / 10px 贴边细条）↔ `Peek`（36×180 透明有机水滴 SVG，随光标 Y 流畅滑动）
 *      ↔ `Expanded`（380×520 可自由拖动与 8 向缩放的快捷剪贴板浮窗）；
 *    - 顶栏采用指针捕获式跨屏混 DPI 拖动，进入屏幕安全外边缘 56px 显示磁吸微光，松手贴齐，远离边缘自由悬浮；
 *    - 支持后台零点击悬停展开、移出与失焦自动收起（完整保护输入、中文 IME 组词、复制反馈、固定图钉与拖动期）。
 */
import type { UnlistenFn } from '@tauri-apps/api/event';
import {
  copyAndPasteItem,
  drawerCollapse,
  drawerDragEnd,
  drawerDragMove,
  drawerDragStart,
  drawerExpand,
  drawerPrepareCollapse,
  drawerResizeEnd,
  drawerResizeMove,
  drawerResizeStart,
  drawerSetPeek,
  drawerSetPinned,
  formatContentKindLabel,
  formatEphemeralRemaining,
  formatHumanBytes,
  formatRelativeTime,
  formatTimestamp,
  getDesktopSettings,
  getDrawerState,
  getHistoryDetail,
  getPasteStackState,
  getRuntimeSummary,
  hideQuickAfterCopy,
  hideQuickWindow,
  isTauriRuntime,
  openMainWindowTab,
  parseClipboardColor,
  pasteStackClear,
  pasteStackPopAndCopy,
  queryHistory,
  setPasteStackEnabled,
  subscribeAppearanceSync,
  subscribeDockProximity,
  subscribeDrawerFocus,
  subscribeDrawerState,
  subscribeNativeHover,
  subscribeQuickShown,
  subscribeStateChanged,
  toErrorMessage,
  writePlainTextClipboard,
  type ContentKind,
  type CopyAndPasteResultDto,
  type DockProximityEvent,
  type DockSide,
  type DrawerResizeEdge,
  type DrawerStateDto,
  type HistoryDetailDto,
  type HistorySummaryDto,
  type HostPlatform,
  type NativeHoverEvent,
  type PasteStackSnapshotDto,
  type ThemeMode,
} from '../api';
import { createIcon, type IconName } from '../icons';
import type { ApplyAppearanceFn } from '../main';

const SVG_NS = 'http://www.w3.org/2000/svg';
const PEEK_CENTER_Y = 90;
const PEEK_MIN_Y = 44;
const PEEK_MAX_Y = 136;
const EXPAND_ANIM_MS = 240;
const COLLAPSE_ANIM_MS = 170;
const STRIP_POP_MS = 120;
const QUICK_HINT_AUTO_PASTE = 'Enter 贴入 · Shift+Enter 纯文本 · Space 快览 · Esc 收起';
const QUICK_HINT_COPY_ONLY = 'Enter 复制 · Shift+Enter 纯文本 · Space 快览 · Esc 收起';

const ALL_RESIZE_EDGES: readonly DrawerResizeEdge[] = ['n', 's', 'e', 'w', 'ne', 'nw', 'se', 'sw'];
const DOCKED_RIGHT_EDGES: readonly DrawerResizeEdge[] = ['w', 'n', 's', 'nw', 'sw'];
const DOCKED_LEFT_EDGES: readonly DrawerResizeEdge[] = ['e', 'n', 's', 'ne', 'se'];

/** 根据内容类型选择线性单色图标。 */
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

/** 构造与 ZMemo 一致的有机凹弧水滴 SVG 路径（跟随光标 Y 平滑滑动）。 */
function buildDropletPath(side: DockSide, rawCy: number): string {
  const cy = Math.max(PEEK_MIN_Y, Math.min(PEEK_MAX_Y, rawCy));
  const r = 12.2;
  const topY = Math.max(25, cy - 30);
  const botY = Math.min(155, cy + 30);
  const joinAngle = 0.72;
  const joinDx = r * Math.cos(joinAngle);
  const joinDy = r * Math.sin(joinAngle);

  if (side === 'right') {
    const cx = 16.2;
    const jx = cx + joinDx;
    const topJy = cy - joinDy;
    const botJy = cy + joinDy;
    const neckBotCtrl1Y = botY - (botY - botJy) * 0.56;
    const neckTopCtrl2Y = topY + (topJy - topY) * 0.56;
    return [
      'M 36 22',
      'L 36 158',
      'L 33 158',
      'Q 30 158 30 155',
      `L 30 ${botY.toFixed(1)}`,
      `C 30 ${neckBotCtrl1Y.toFixed(1)} 28.4 ${(botJy + 4.2).toFixed(1)} ${jx.toFixed(1)} ${botJy.toFixed(1)}`,
      `A ${r} ${r} 0 1 1 ${jx.toFixed(1)} ${topJy.toFixed(1)}`,
      `C 28.4 ${(topJy - 4.2).toFixed(1)} 30 ${neckTopCtrl2Y.toFixed(1)} 30 ${topY.toFixed(1)}`,
      'L 30 25',
      'Q 30 22 33 22',
      'Z',
    ].join(' ');
  }

  const cx = 19.8;
  const jx = cx - joinDx;
  const topJy = cy - joinDy;
  const botJy = cy + joinDy;
  const neckBotCtrl1Y = botY - (botY - botJy) * 0.56;
  const neckTopCtrl2Y = topY + (topJy - topY) * 0.56;
  return [
    'M 0 22',
    'L 0 158',
    'L 3 158',
    'Q 6 158 6 155',
    `L 6 ${botY.toFixed(1)}`,
    `C 6 ${neckBotCtrl1Y.toFixed(1)} 7.6 ${(botJy + 4.2).toFixed(1)} ${jx.toFixed(1)} ${botJy.toFixed(1)}`,
    `A ${r} ${r} 0 1 0 ${jx.toFixed(1)} ${topJy.toFixed(1)}`,
    `C 7.6 ${(topJy - 4.2).toFixed(1)} 6 ${neckTopCtrl2Y.toFixed(1)} 6 ${topY.toFixed(1)}`,
    'L 6 25',
    'Q 6 22 3 22',
    'Z',
  ].join(' ');
}

/** 从键盘事件解析 1-9 速选数字键（兼容 macOS Option+数字 输出符号的场景）。 */
function parseQuickDigitIndex(event: KeyboardEvent, withModifier: boolean): number | null {
  if (event.key >= '1' && event.key <= '9') {
    return Number(event.key) - 1;
  }
  if (withModifier && /^Digit[1-9]$/.test(event.code)) {
    return Number(event.code.slice(5)) - 1;
  }
  return null;
}

/** 检测用户系统是否开启减少动态效果。 */
function prefersReducedMotion(): boolean {
  return (
    typeof window !== 'undefined' &&
    Boolean(window.matchMedia?.('(prefers-reduced-motion: reduce)').matches)
  );
}

/** 挂载单窗边缘吸附快捷浮窗视图并返回完整资源释放函数。 */
export function mountQuickView(
  container: HTMLElement,
  _platform: HostPlatform,
  applyAppearance: ApplyAppearanceFn,
): () => void {
  let disposed = false;

  // 抽屉与吸附核心状态（Tauri 下默认收起贴边，防止启动瞬间在 6×136 细条内闪现展开面板）
  let drawerState: DrawerStateDto = {
    collapsed: isTauriRuntime(),
    pinned: false,
    docked: true,
    dockSide: 'right',
    sleeping: isTauriRuntime(),
    edgeDockEnabled: true,
    generation: 1,
  };
  let currentTheme: ThemeMode = 'system';
  let collapsedStripWidth = 6;
  let hoverExpandDelayMs = 140;
  let leaveCollapseDelayMs = 320;
  let quickWidth = 380;
  let quickHeight = 520;
  let historyTotalCount = 0;
  let autoPasteEnabled = false;
  let plainTextPasteDefault = false;

  // 顺序粘贴队列（Paste Stack）状态
  let pasteStack: PasteStackSnapshotDto = { enabled: false, items: [] };
  let pasteStackBusy = false;

  // 空格键快速预览浮层（Space Quick Look）状态
  let quickLookOpen = false;
  let quickLookEventId: string | null = null;
  let quickLookDetail: HistoryDetailDto | null = null;
  let quickLookLoading = false;
  let quickLookSeq = 0;

  // 悬停水滴、展开/收起过渡与磁吸状态
  let isPeeking = false;
  let stripHidden = false;
  let stripPopping = false;
  let dropletY = PEEK_CENTER_Y;
  let expandOriginY = 260;
  let expandRevealRadius = 760;
  let expandPhase: 'idle' | 'expanding' | 'collapsing' = 'idle';
  let expandingFromFrontend = false;
  let collapsingFromFrontend = false;
  let nativeHoverInside = false;
  let stripDomHovered = false;
  let stripExpandSeq = 0;
  let stripPeekEnteredAt = 0;
  let winFocused = true;
  let isComposingInput = false;

  // 拖动与缩放状态
  let dockProxSide: DockSide | null = null;
  let dockProxStrength = 0;
  let dockSnapped = false;
  let dragPointerDown = false;
  let isDraggingDrawer = false;
  let activeDragPointerId = -1;
  let dragDownX = 0;
  let dragDownY = 0;
  let dragGraceUntil = 0;
  let isResizing = false;
  let activeResizePointerId = -1;
  let activeResizeTarget: HTMLElement | null = null;
  let resizeMoveInFlight = false;
  let resizeMoveQueued = false;

  // 历史筛选与列表状态
  let items: HistorySummaryDto[] = [];
  let selectedIndex = 0;
  let filterKind: ContentKind | null = null;
  let pinnedOnly = false;
  let keyword = '';
  let copiedEventId: string | null = null;
  let copiedWasPasted = false;
  let statusHintOverride: string | null = null;
  let loading = false;
  let querySeq = 0;

  // 定时器与动画帧句柄
  let hoverTimer: number | null = null;
  let leaveTimer: number | null = null;
  let blurCollapseTimer: number | null = null;
  let expandAnimTimer: number | null = null;
  let collapseAnimTimer: number | null = null;
  let stripPopTimer: number | null = null;
  let dockSnapTimer: number | null = null;
  let searchTimer: number | null = null;
  let copyFeedbackTimer: number | null = null;
  let dropletRaf: number | null = null;
  let dragRaf: number | null = null;
  let resizeRaf: number | null = null;
  let pendingDropletY = PEEK_CENTER_Y;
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

  /** 等待两帧完成重绘，避免收起细条残影在窗口放大瞬间闪现。 */
  function waitForPaint(): Promise<void> {
    return new Promise((resolve) => {
      const fallback = window.setTimeout(resolve, 50);
      requestAnimationFrame(() =>
        requestAnimationFrame(() => {
          window.clearTimeout(fallback);
          resolve();
        }),
      );
    });
  }

  /** 计算从水滴原点覆盖整个展开浮窗所需的圆形揭示半径。 */
  function computeRevealRadius(originY: number, w: number, h: number): number {
    const maxDy = Math.max(originY, Math.abs(h - originY), h * 0.5);
    return Math.ceil(Math.hypot(w, maxDy)) + 24;
  }

  // ==================== 持久 DOM 骨架 ====================
  container.replaceChildren();

  const viewport = document.createElement('div');
  viewport.className = 'quick-viewport';

  // --- A. 边缘收起细条 / 36×180 有机水滴 SVG 按钮 ---
  const stripBtn = document.createElement('button');
  stripBtn.type = 'button';
  stripBtn.className = 'edge-handle-strip is-right hidden';
  stripBtn.setAttribute('aria-label', '展开 ZClip 快捷剪贴板');

  const glowBar = document.createElement('span');
  glowBar.className = 'edge-glow-bar';
  const unreadDot = document.createElement('span');
  unreadDot.className = 'edge-unread-dot hidden';

  const dropletSvg = document.createElementNS(SVG_NS, 'svg');
  dropletSvg.setAttribute('class', 'droplet-svg hidden');
  dropletSvg.setAttribute('viewBox', '0 0 36 180');
  dropletSvg.setAttribute('width', '36');
  dropletSvg.setAttribute('height', '180');
  dropletSvg.setAttribute('aria-hidden', 'true');

  const dropletPathEl = document.createElementNS(SVG_NS, 'path');
  dropletPathEl.setAttribute('class', 'droplet-body');
  const dropletSheenEl = document.createElementNS(SVG_NS, 'circle');
  dropletSheenEl.setAttribute('class', 'droplet-sheen');
  dropletSheenEl.setAttribute('r', '2.3');
  const dropletCountEl = document.createElementNS(SVG_NS, 'text');
  dropletCountEl.setAttribute('class', 'droplet-count');
  dropletCountEl.setAttribute('text-anchor', 'middle');
  dropletCountEl.setAttribute('dominant-baseline', 'central');
  const dropletIdleDotEl = document.createElementNS(SVG_NS, 'circle');
  dropletIdleDotEl.setAttribute('class', 'droplet-idle-dot');
  dropletIdleDotEl.setAttribute('r', '3');

  dropletSvg.append(dropletPathEl, dropletSheenEl, dropletCountEl, dropletIdleDotEl);
  stripBtn.append(glowBar, unreadDot, dropletSvg);

  // --- B. 展开态极简毛玻璃快捷浮窗 ---
  const shell = document.createElement('div');
  shell.className = 'quick-shell';

  const veil = document.createElement('div');
  veil.className = 'window-veil';

  const dockRim = document.createElement('div');
  dockRim.className = 'dock-fusion-rim hidden';

  const resizeSizePill = document.createElement('div');
  resizeSizePill.className = 'resize-size-pill hidden';

  const resizeLayer = document.createElement('div');

  const header = document.createElement('header');
  header.className = 'quick-header';

  const brand = document.createElement('div');
  brand.className = 'quick-brand';
  const brandMark = document.createElement('span');
  brandMark.className = 'quick-brand-mark';
  brandMark.append(createIcon('brand-z', 14));
  const brandTitle = document.createElement('span');
  brandTitle.textContent = 'ZClip';
  brand.append(brandMark, brandTitle);

  const headerActions = document.createElement('div');
  headerActions.className = 'quick-header-actions';

  const stackBtn = document.createElement('button');
  stackBtn.type = 'button';
  stackBtn.className = 'icon-btn';
  stackBtn.title = '开启顺序粘贴队列（Paste Stack）';
  stackBtn.append(createIcon('layers', 15));

  const pinBtn = document.createElement('button');
  pinBtn.type = 'button';
  pinBtn.className = 'icon-btn';

  const settingsBtn = document.createElement('button');
  settingsBtn.type = 'button';
  settingsBtn.className = 'icon-btn';
  settingsBtn.title = '打开设置';
  settingsBtn.append(createIcon('settings', 16));

  const closeBtn = document.createElement('button');
  closeBtn.type = 'button';
  closeBtn.className = 'icon-btn';
  closeBtn.title = '收起浮窗 (Esc)';
  closeBtn.append(createIcon('close', 16));

  headerActions.append(stackBtn, pinBtn, settingsBtn, closeBtn);
  header.append(brand, headerActions);

  // 搜索框
  const searchWrap = document.createElement('div');
  searchWrap.className = 'quick-search-wrap';
  const searchBox = document.createElement('div');
  searchBox.className = 'quick-search-box';
  searchBox.append(createIcon('search', 15));
  const searchInput = document.createElement('input');
  searchInput.type = 'search';
  searchInput.className = 'quick-search';
  searchInput.placeholder = '搜索剪贴板…';
  searchInput.autocomplete = 'off';
  searchBox.append(searchInput);
  searchWrap.append(searchBox);

  // 极简顺序粘贴队列条（未开启时隐藏，零高度占用）
  const pasteStackBar = document.createElement('div');
  pasteStackBar.className = 'paste-stack-bar hidden';
  const pasteStackInfo = document.createElement('div');
  pasteStackInfo.className = 'paste-stack-info';
  pasteStackInfo.append(createIcon('layers', 13));
  const pasteStackCountText = document.createElement('span');
  pasteStackCountText.textContent = '队列模式 · 剩余 0 项';
  pasteStackInfo.append(pasteStackCountText);

  const pasteStackActions = document.createElement('div');
  pasteStackActions.className = 'paste-stack-actions';
  const pasteStackPopBtn = document.createElement('button');
  pasteStackPopBtn.type = 'button';
  pasteStackPopBtn.className = 'paste-stack-btn primary';
  pasteStackPopBtn.textContent = '弹出下一项';
  const pasteStackClearBtn = document.createElement('button');
  pasteStackClearBtn.type = 'button';
  pasteStackClearBtn.className = 'paste-stack-btn';
  pasteStackClearBtn.textContent = '清空';
  pasteStackActions.append(pasteStackPopBtn, pasteStackClearBtn);
  pasteStackBar.append(pasteStackInfo, pasteStackActions);

  // 筛选胶囊栏（全部 / 文本 / 链接 / 图片 / 文件 / 收藏）
  const filtersBar = document.createElement('div');
  filtersBar.className = 'quick-filters';
  const filterDefs: Array<{ id: string; label: string; kind: ContentKind | null; fav?: boolean }> = [
    { id: 'all', label: '全部', kind: null },
    { id: 'text', label: '文本', kind: 'text' },
    { id: 'link', label: '链接', kind: 'link' },
    { id: 'image', label: '图片', kind: 'image_png' },
    { id: 'file', label: '文件', kind: 'file' },
    { id: 'fav', label: '收藏', kind: null, fav: true },
  ];
  const filterBtns = new Map<string, HTMLButtonElement>();
  for (const def of filterDefs) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'quick-chip';
    if (def.fav) {
      btn.append(createIcon('star', 12));
    }
    const label = document.createElement('span');
    label.textContent = def.label;
    btn.append(label);
    btn.addEventListener('click', () => {
      if (def.fav) {
        pinnedOnly = !pinnedOnly;
      } else {
        filterKind = def.kind;
        pinnedOnly = false;
      }
      syncFilterChips();
      void loadQuickHistory({ silent: true, preserveSelection: false });
    });
    filterBtns.set(def.id, btn);
    filtersBar.append(btn);
  }

  // 列表、空格快速预览浮层与脚栏
  const listEl = document.createElement('div');
  listEl.className = 'quick-list';

  const quickLookPopover = document.createElement('div');
  quickLookPopover.className = 'quick-look-popover hidden';
  quickLookPopover.setAttribute('role', 'dialog');
  quickLookPopover.setAttribute('aria-label', '快速预览');

  const footer = document.createElement('footer');
  footer.className = 'quick-footer';
  const hintSpan = document.createElement('span');
  hintSpan.className = 'quick-footer-hint';
  const stateSpan = document.createElement('span');
  stateSpan.className = 'quick-footer-state';
  footer.append(hintSpan, stateSpan);

  shell.append(
    veil,
    dockRim,
    resizeSizePill,
    resizeLayer,
    header,
    searchWrap,
    pasteStackBar,
    filtersBar,
    listEl,
    quickLookPopover,
    footer,
  );
  viewport.append(stripBtn, shell);
  container.append(viewport);

  /** 返回当前底栏默认快捷键提示文案。 */
  function getDefaultQuickHint(): string {
    return autoPasteEnabled ? QUICK_HINT_AUTO_PASTE : QUICK_HINT_COPY_ONLY;
  }

  /** 同步顶栏顺序队列按钮与搜索栏下方的极简队列条。 */
  function syncPasteStackBar(): void {
    stackBtn.className = `icon-btn${pasteStack.enabled ? ' active' : ''}`;
    stackBtn.title = pasteStack.enabled
      ? '关闭顺序粘贴队列（Paste Stack）'
      : '开启顺序粘贴队列（Paste Stack）';
    if (!pasteStack.enabled) {
      pasteStackBar.classList.add('hidden');
      return;
    }
    pasteStackBar.classList.remove('hidden');
    const count = pasteStack.items.length;
    pasteStackCountText.textContent = `队列模式 · 剩余 ${count} 项`;
    pasteStackPopBtn.disabled = pasteStackBusy || count === 0;
    pasteStackClearBtn.disabled = pasteStackBusy || count === 0;
  }

  /** 渲染覆盖在列表上方的空格键快速预览毛玻璃浮层（严守浮窗边界内）。 */
  function renderQuickLook(): void {
    if (!quickLookOpen) {
      quickLookPopover.classList.add('hidden');
      quickLookPopover.replaceChildren();
      return;
    }

    quickLookPopover.classList.remove('hidden');
    quickLookPopover.replaceChildren();

    const summaryItem =
      items.find((it) => it.eventId === quickLookEventId) ?? items[selectedIndex] ?? null;
    const detail = quickLookDetail;
    const kind = detail?.kind ?? summaryItem?.kind ?? 'text';

    // 顶栏：类型图标 + 标题 + 关闭按钮
    const head = document.createElement('div');
    head.className = 'quick-look-head';
    const headTitle = document.createElement('div');
    headTitle.className = 'quick-look-title';
    headTitle.append(createIcon(kindIconName(kind), 14));
    const headText = document.createElement('span');
    headText.textContent =
      kind === 'file' && summaryItem?.primaryFileName
        ? summaryItem.primaryFileName
        : `${formatContentKindLabel(kind)}快览`;
    headTitle.append(headText);

    const closePopBtn = document.createElement('button');
    closePopBtn.type = 'button';
    closePopBtn.className = 'icon-btn';
    closePopBtn.title = '关闭快览 (Space / Esc)';
    closePopBtn.append(createIcon('close', 14));
    closePopBtn.addEventListener('click', (evt) => {
      evt.stopPropagation();
      closeQuickLook();
    });
    head.append(headTitle, closePopBtn);
    quickLookPopover.append(head);

    if (quickLookLoading && !detail) {
      const loadingEl = document.createElement('div');
      loadingEl.className = 'quick-look-loading';
      loadingEl.textContent = '正在解密加载完整内容…';
      quickLookPopover.append(loadingEl);
      return;
    }

    // 短备注（如有）
    const noteText = (detail?.note ?? summaryItem?.note ?? '').trim();
    if (noteText) {
      const noteRow = document.createElement('div');
      noteRow.className = 'quick-look-note';
      noteRow.append(createIcon('tag', 12));
      const noteSpan = document.createElement('span');
      noteSpan.textContent = noteText;
      noteRow.append(noteSpan);
      quickLookPopover.append(noteRow);
    }

    // 颜色色块及 HEX / RGB 一键复制条（仅纯颜色文本）
    const rawColorCandidate = kind === 'text' ? (detail?.text ?? summaryItem?.previewSummary ?? '') : '';
    const parsedColor = rawColorCandidate ? parseClipboardColor(rawColorCandidate) : null;
    if (parsedColor) {
      const colorBar = document.createElement('div');
      colorBar.className = 'detail-color-bar quick-look-color-bar';

      const swatch = document.createElement('span');
      swatch.className = 'color-swatch-preview';
      swatch.style.setProperty('--swatch-color', parsedColor.css);

      const vals = document.createElement('div');
      vals.className = 'detail-color-values';
      const hexLine = document.createElement('div');
      hexLine.className = 'detail-color-hex';
      hexLine.textContent = parsedColor.hex;
      const rgbLine = document.createElement('div');
      rgbLine.className = 'detail-color-rgb';
      rgbLine.textContent = parsedColor.rgb;
      vals.append(hexLine, rgbLine);

      const btnRow = document.createElement('div');
      btnRow.className = 'detail-color-actions';
      const copyHexBtn = document.createElement('button');
      copyHexBtn.type = 'button';
      copyHexBtn.className = 'mini-action-btn';
      copyHexBtn.textContent = 'HEX';
      copyHexBtn.title = `复制 ${parsedColor.hex}`;
      copyHexBtn.addEventListener('click', (evt) => {
        evt.stopPropagation();
        void writePlainTextClipboard(parsedColor.hex).then((ok) => {
          if (!disposed) {
            statusHintOverride = ok ? `已复制 ${parsedColor.hex}` : '复制色值失败';
            syncChrome();
          }
        });
      });

      const copyRgbBtn = document.createElement('button');
      copyRgbBtn.type = 'button';
      copyRgbBtn.className = 'mini-action-btn';
      copyRgbBtn.textContent = 'RGB';
      copyRgbBtn.title = `复制 ${parsedColor.rgb}`;
      copyRgbBtn.addEventListener('click', (evt) => {
        evt.stopPropagation();
        void writePlainTextClipboard(parsedColor.rgb).then((ok) => {
          if (!disposed) {
            statusHintOverride = ok ? `已复制 ${parsedColor.rgb}` : '复制色值失败';
            syncChrome();
          }
        });
      });
      btnRow.append(copyHexBtn, copyRgbBtn);
      colorBar.append(swatch, vals, btnRow);
      quickLookPopover.append(colorBar);
    }

    // 主内容区（完整解密正文 / 大图 / 文件清单）
    const body = document.createElement('div');
    body.className = 'quick-look-body';
    if (kind === 'image_png' && detail?.imageDataUrl) {
      const img = document.createElement('img');
      img.className = 'quick-look-image';
      img.src = detail.imageDataUrl;
      img.alt = '快捷浮窗图片预览';
      body.append(img);
    } else if (kind === 'file') {
      if (detail?.imageDataUrl) {
        const thumb = document.createElement('img');
        thumb.className = 'quick-look-image';
        thumb.src = detail.imageDataUrl;
        thumb.alt = '照片文件预览';
        body.append(thumb);
      }
      const files = detail?.files ?? [];
      if (files.length > 0) {
        for (const f of files) {
          const line = document.createElement('div');
          line.className = 'quick-look-file-line';
          line.textContent = `${f.relativeName} · ${formatHumanBytes(f.sizeBytes)}`;
          body.append(line);
        }
      } else {
        body.textContent = summaryItem?.previewSummary || '共享文件';
      }
    } else {
      body.textContent = detail?.text ?? summaryItem?.previewSummary ?? '（空内容）';
    }
    quickLookPopover.append(body);

    // 底部元信息行
    const meta = document.createElement('div');
    meta.className = 'quick-look-meta';
    const createdMs = detail?.createdAtMs ?? summaryItem?.createdAtMs ?? Date.now();
    const isLocal = detail?.isLocal ?? summaryItem?.isLocal ?? true;
    const srcId = detail?.sourceDeviceShortId ?? summaryItem?.sourceDeviceShortId ?? '';
    const leftMeta = document.createElement('span');
    leftMeta.textContent = `${isLocal ? '本机' : srcId} · ${formatTimestamp(createdMs)}`;
    const rightMeta = document.createElement('span');
    const expMs = detail?.ephemeralExpiresAtMs ?? summaryItem?.ephemeralExpiresAtMs ?? null;
    const expText = formatEphemeralRemaining(expMs);
    rightMeta.textContent = expText ?? 'Space / Esc 关闭';
    if (expText) {
      rightMeta.className = 'ephemeral-text';
    }
    meta.append(leftMeta, rightMeta);
    quickLookPopover.append(meta);
  }

  /** 打开空格键快速预览并按需异步解密完整条目内容。 */
  function openQuickLook(item: HistorySummaryDto): void {
    quickLookOpen = true;
    quickLookEventId = item.eventId;
    quickLookDetail = null;
    quickLookLoading = isTauriRuntime();
    const seq = ++quickLookSeq;
    renderQuickLook();

    if (!isTauriRuntime()) {
      return;
    }
    void getHistoryDetail(item.eventId)
      .then((detail) => {
        if (disposed || seq !== quickLookSeq || !quickLookOpen) {
          return;
        }
        quickLookDetail = detail;
        quickLookLoading = false;
        renderQuickLook();
      })
      .catch(() => {
        if (disposed || seq !== quickLookSeq || !quickLookOpen) {
          return;
        }
        quickLookLoading = false;
        renderQuickLook();
      });
  }

  /** 关闭空格键快速预览浮层（不收起整个快捷抽屉）。 */
  function closeQuickLook(): void {
    if (!quickLookOpen) {
      return;
    }
    quickLookOpen = false;
    quickLookEventId = null;
    quickLookDetail = null;
    quickLookLoading = false;
    quickLookSeq += 1;
    renderQuickLook();
  }

  /** 更新水滴 SVG 路径与计数徽章坐标。 */
  function syncDropletSvg(): void {
    const side = drawerState.dockSide;
    const clampedY = Math.max(PEEK_MIN_Y, Math.min(PEEK_MAX_Y, dropletY));
    const cx = side === 'right' ? 16.2 : 19.8;
    dropletPathEl.setAttribute('d', buildDropletPath(side, clampedY));
    dropletSheenEl.setAttribute('cx', String(side === 'right' ? cx - 3.6 : cx + 3.6));
    dropletSheenEl.setAttribute('cy', String(clampedY - 4.2));

    if (historyTotalCount > 0) {
      dropletCountEl.textContent = historyTotalCount > 99 ? '99+' : String(historyTotalCount);
      dropletCountEl.setAttribute('x', String(cx));
      dropletCountEl.setAttribute('y', String(clampedY + 0.5));
      dropletCountEl.classList.remove('hidden');
      dropletIdleDotEl.classList.add('hidden');
    } else {
      dropletCountEl.classList.add('hidden');
      dropletIdleDotEl.setAttribute('cx', String(cx));
      dropletIdleDotEl.setAttribute('cy', String(clampedY));
      dropletIdleDotEl.classList.remove('hidden');
    }
  }

  /** 按当前吸附状态重建可用方向的透明缩放热区（停靠边本身禁止向外拉伸）。 */
  function syncResizeHandles(): void {
    resizeLayer.replaceChildren();
    if (drawerState.collapsed || !isTauriRuntime()) {
      return;
    }
    const edges = !drawerState.docked
      ? ALL_RESIZE_EDGES
      : drawerState.dockSide === 'right'
        ? DOCKED_RIGHT_EDGES
        : DOCKED_LEFT_EDGES;

    for (const edge of edges) {
      const handle = document.createElement('div');
      const isCorner = edge.length === 2;
      handle.className = `resize-handle is-${edge}${isCorner ? ' is-corner' : ''}`;
      handle.addEventListener('pointerdown', (evt) => void handleResizePointerDown(edge, evt));
      handle.addEventListener('pointermove', (evt) => handleResizePointerMove(evt));
      handle.addEventListener('pointerup', (evt) => void finishResize(evt));
      handle.addEventListener('pointercancel', (evt) => void finishResize(evt));
      resizeLayer.append(handle);
    }
  }

  /** 同步筛选胶囊激活态。 */
  function syncFilterChips(): void {
    for (const def of filterDefs) {
      const btn = filterBtns.get(def.id);
      if (!btn) {
        continue;
      }
      const active = def.fav
        ? pinnedOnly
        : !pinnedOnly && filterKind === def.kind;
      btn.className = `quick-chip${active ? ' active' : ''}`;
    }
  }

  /** 同步收起条、展开抽屉、固定按钮、磁吸微光与底栏文案。 */
  function syncChrome(): void {
    const collapsed = drawerState.collapsed && drawerState.edgeDockEnabled;
    const isLeft = drawerState.dockSide === 'left';

    viewport.className = `quick-viewport${isLeft ? ' is-left' : ''}`;

    if (collapsed) {
      shell.classList.add('hidden');
      stripBtn.classList.remove('hidden');
      stripBtn.className = [
        'edge-handle-strip',
        isLeft ? 'is-left' : 'is-right',
        isPeeking ? 'is-peeking' : '',
        stripPopping ? 'is-popping' : '',
        stripHidden ? 'is-hidden' : '',
      ]
        .filter(Boolean)
        .join(' ');
      if (!isPeeking) {
        stripBtn.style.setProperty('--collapsed-strip-width', `${collapsedStripWidth}px`);
      }
      glowBar.classList.toggle('hidden', isPeeking);
      unreadDot.classList.toggle('hidden', isPeeking || historyTotalCount === 0);
      dropletSvg.classList.toggle('hidden', !isPeeking);
      if (isPeeking) {
        syncDropletSvg();
      }
      return;
    }

    stripBtn.classList.add('hidden');
    shell.classList.remove('hidden');
    shell.className = [
      'quick-shell',
      drawerState.docked ? (isLeft ? 'is-docked-left' : 'is-docked-right') : '',
      isLeft ? 'is-dock-left' : 'is-dock-right',
      expandPhase === 'expanding' ? 'is-expanding' : '',
      expandPhase === 'collapsing' ? 'is-collapsing' : '',
    ]
      .filter(Boolean)
      .join(' ');
    shell.style.setProperty('--droplet-origin-y', `${expandOriginY}px`);
    shell.style.setProperty('--droplet-reveal-radius', `${expandRevealRadius}px`);

    // 磁吸接近外边缘时点亮对应侧微光边
    if (dockProxSide !== null && (dockProxStrength > 0.01 || dockSnapped)) {
      dockRim.className = `dock-fusion-rim is-${dockProxSide}${dockSnapped ? ' is-snapped' : ''}`;
      dockRim.style.setProperty('--dock-prox-strength', dockProxStrength.toFixed(3));
    } else {
      dockRim.className = 'dock-fusion-rim hidden';
    }

    // 顶栏固定图钉图标
    pinBtn.replaceChildren(createIcon(drawerState.pinned ? 'pin-filled' : 'pin', 15));
    pinBtn.className = `icon-btn${drawerState.pinned ? ' active' : ''}`;
    pinBtn.title = drawerState.pinned
      ? '已固定（点击取消固定）'
      : '固定浮窗（移出与失焦不自动收起）';

    syncPasteStackBar();

    hintSpan.textContent = statusHintOverride ?? getDefaultQuickHint();
    if (drawerState.pinned) {
      stateSpan.textContent = '已固定';
    } else if (drawerState.docked) {
      stateSpan.textContent = isLeft ? '已吸附左侧' : '已吸附右侧';
    } else {
      stateSpan.textContent = '自由悬浮';
    }

    syncFilterChips();
  }

  /** 渲染紧凑快捷历史列表（仅局部刷新 listEl，绝不干扰顶部搜索框和输入法）。 */
  function renderList(): void {
    listEl.replaceChildren();
    syncChrome();

    if (items.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'empty-state';
      empty.textContent = loading
        ? '正在检索…'
        : pinnedOnly
          ? '暂无收藏的剪贴板记录'
          : keyword.trim()
            ? '未找到匹配记录'
            : '暂无剪贴板历史记录';
      listEl.append(empty);
      return;
    }

    if (selectedIndex >= items.length) {
      selectedIndex = items.length - 1;
    }
    if (selectedIndex < 0) {
      selectedIndex = 0;
    }

    items.forEach((item, idx) => {
      const isSelected = idx === selectedIndex;
      const isCopied = copiedEventId === item.eventId;

      const card = document.createElement('div');
      card.className = `quick-item${isSelected ? ' selected' : ''}${isCopied ? ' copied' : ''}`;

      const row = document.createElement('div');
      row.className = 'quick-item-row';

      const iconWrap = document.createElement('div');
      iconWrap.className = 'quick-item-icon';
      iconWrap.append(createIcon(kindIconName(item.kind), 16));

      const content = document.createElement('div');
      content.className = 'quick-item-content';

      const rawSummary = (item.previewSummary || '').trim() || '（空内容）';
      const lines = rawSummary.split(/\r?\n/).filter((l) => l.trim().length > 0);
      const titleText =
        item.kind === 'file'
          ? item.primaryFileName
            ? item.fileCount > 1
              ? `${item.primaryFileName} 等 ${item.fileCount} 个文件`
              : item.primaryFileName
            : `${item.fileCount} 个共享文件`
          : lines[0] ?? rawSummary;
      const excerptText =
        item.kind === 'file'
          ? `${formatHumanBytes(item.totalFileBytes)}${item.filesReadyLocally ? ' · 已就绪' : ' · 需在主窗下载'}`
          : lines.length > 1
            ? lines.slice(1).join(' ')
            : rawSummary;

      const titleEl = document.createElement('div');
      titleEl.className = 'quick-item-title';
      if (idx < 9) {
        const kbd = document.createElement('span');
        kbd.className = 'quick-kbd';
        kbd.textContent = String(idx + 1);
        titleEl.append(kbd);
      }

      // 极简 10px 颜色圆点（仅纯颜色文本条目展示）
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

      const titleMainSpan = document.createElement('span');
      titleMainSpan.className = 'quick-item-title-text';
      titleMainSpan.textContent = `${item.pinned ? '★ ' : ''}${titleText}`;
      titleEl.append(titleMainSpan);

      // 短备注胶囊（克制灰色，有备注时展示）
      const noteText = item.note?.trim();
      if (noteText) {
        const notePill = document.createElement('span');
        notePill.className = 'note-pill quick-note-pill';
        notePill.title = noteText;
        notePill.append(createIcon('tag', 10));
        const noteSpan = document.createElement('span');
        noteSpan.textContent = noteText;
        notePill.append(noteSpan);
        titleEl.append(notePill);
      }

      const excerptEl = document.createElement('div');
      excerptEl.className = 'quick-item-excerpt';
      excerptEl.textContent = excerptText;

      const subEl = document.createElement('div');
      subEl.className = 'quick-item-sub';
      const sourceText = `${item.isLocal ? '本机' : item.sourceDeviceShortId} · ${formatRelativeTime(item.createdAtMs)}`;
      const leftSub = document.createElement('span');
      leftSub.textContent = sourceText;
      const rightSub = document.createElement('span');
      rightSub.className = 'quick-item-sub-right';
      if (isCopied) {
        rightSub.className = 'quick-item-copied';
        rightSub.textContent = copiedWasPasted ? '✓ 已粘贴' : '✓ 已复制';
      } else {
        if (item.ephemeralExpiresAtMs !== null) {
          const eph = document.createElement('span');
          eph.className = 'ephemeral-pill';
          eph.append(createIcon('clock', 10));
          const ephText = document.createElement('span');
          ephText.textContent = formatEphemeralRemaining(item.ephemeralExpiresAtMs) ?? '阅后即焚';
          eph.append(ephText);
          rightSub.append(eph);
        }
        const kindLabel = document.createElement('span');
        kindLabel.textContent = formatContentKindLabel(item.kind);
        rightSub.append(kindLabel);
      }
      subEl.append(leftSub, rightSub);

      content.append(titleEl, excerptEl, subEl);

      // 右上角扩展查看按钮（打开主窗口定位查看详情，不冒泡触发复制）
      const expandBtn = document.createElement('button');
      expandBtn.type = 'button';
      expandBtn.className = 'icon-btn';
      expandBtn.title = '在主窗口查看详情';
      expandBtn.append(createIcon('expand', 14));
      expandBtn.addEventListener('click', (evt) => {
        evt.stopPropagation();
        if (isTauriRuntime()) {
          void openMainWindowTab('history');
        }
      });

      row.append(iconWrap, content, expandBtn);
      card.append(row);

      card.addEventListener('mouseenter', () => {
        if (selectedIndex !== idx) {
          selectedIndex = idx;
          syncSelectionClass();
        }
      });
      card.addEventListener('click', (evt) => {
        selectedIndex = idx;
        syncSelectionClass();
        void triggerCopyAtIndex(idx, evt.shiftKey ? true : plainTextPasteDefault);
      });

      listEl.append(card);
    });
  }

  /** 仅原地更新高亮类，避免方向键连按重排列表。 */
  function syncSelectionClass(): void {
    const nodes = listEl.querySelectorAll<HTMLElement>('.quick-item');
    nodes.forEach((el, idx) => {
      el.classList.toggle('selected', idx === selectedIndex);
      if (idx === selectedIndex) {
        el.scrollIntoView({ block: 'nearest' });
      }
    });
  }

  /** 查询首屏 30 条快捷历史（静默刷新不闪烁并尽量保留选中项）。 */
  async function loadQuickHistory(options?: {
    silent?: boolean;
    preserveSelection?: boolean;
  }): Promise<void> {
    if (!isTauriRuntime() || disposed) {
      renderList();
      return;
    }
    const silent = options?.silent ?? true;
    const preserveSelection = options?.preserveSelection ?? true;
    const prevId = preserveSelection ? (items[selectedIndex]?.eventId ?? null) : null;
    const seq = ++querySeq;

    if (!silent && items.length === 0) {
      loading = true;
      renderList();
    }

    try {
      const page = await queryHistory({
        kind: filterKind,
        keyword: keyword.trim() || null,
        pinnedOnly,
        limit: 30,
      });
      if (disposed || seq !== querySeq) {
        return;
      }
      items = page.items;
      if (prevId && items.length > 0) {
        const hit = items.findIndex((i) => i.eventId === prevId);
        selectedIndex = hit >= 0 ? hit : Math.min(Math.max(selectedIndex, 0), items.length - 1);
      } else {
        selectedIndex = 0;
      }
    } catch (err) {
      if (!disposed && seq === querySeq) {
        statusHintOverride = toErrorMessage(err);
      }
    } finally {
      if (!disposed && seq === querySeq) {
        loading = false;
        renderList();
      }
    }
  }

  /** 拉取最新抽屉状态、外观设置与历史条数。 */
  async function syncMetaAndAppearance(): Promise<void> {
    if (!isTauriRuntime() || disposed) {
      syncChrome();
      return;
    }
    try {
      const [summary, settings, dState] = await Promise.all([
        getRuntimeSummary(),
        getDesktopSettings(),
        getDrawerState(),
      ]);
      if (disposed) {
        return;
      }
      historyTotalCount = summary.historyCount;
      currentTheme = settings.theme;
      collapsedStripWidth = settings.collapsedStripWidth === 10 ? 10 : 6;
      hoverExpandDelayMs = settings.hoverExpandDelayMs;
      leaveCollapseDelayMs = settings.leaveCollapseDelayMs;
      quickWidth = settings.quickWidth;
      quickHeight = settings.quickHeight;
      autoPasteEnabled = settings.autoPasteEnabled;
      plainTextPasteDefault = settings.plainTextPasteDefault;
      drawerState = dState;

      // 同步顺序粘贴队列状态（启用时拉取精确快照，未启用时零额外调用）
      if (summary.pasteStackEnabled) {
        try {
          pasteStack = await getPasteStackState();
        } catch {
          pasteStack = {
            enabled: summary.pasteStackEnabled,
            items: pasteStack.items,
          };
        }
      } else {
        pasteStack = { enabled: false, items: [] };
      }

      if (disposed) {
        return;
      }
      applyAppearance(settings.theme, settings.glassEnabled, settings.quickWindowTranslucency);
      syncResizeHandles();
      syncChrome();
    } catch {
      // 忽略瞬态同步失败。
    }
  }

  // ==================== 水滴悬停、展开与收起状态机 ====================

  function mapNativeYToDropletY(localY: number | null, windowHeight: number | null): number {
    if (prefersReducedMotion() || localY === null || !Number.isFinite(localY)) {
      return PEEK_CENTER_Y;
    }
    const offset =
      windowHeight !== null && windowHeight > 0
        ? Math.max(0, (180 - windowHeight) * 0.5)
        : isPeeking
          ? 0
          : 22;
    return Math.max(PEEK_MIN_Y, Math.min(PEEK_MAX_Y, localY + offset));
  }

  function enterStripPeek(mappedY: number): void {
    if (!drawerState.collapsed || !drawerState.edgeDockEnabled || stripHidden) {
      return;
    }
    if (isPeeking) {
      moveStripPeek(mappedY);
      return;
    }
    if (hoverTimer !== null) {
      window.clearTimeout(hoverTimer);
    }
    if (stripPopTimer !== null) {
      window.clearTimeout(stripPopTimer);
      stripPopTimer = null;
    }
    stripPopping = false;
    stripPeekEnteredAt = Date.now();
    dropletY = prefersReducedMotion()
      ? PEEK_CENTER_Y
      : Math.max(PEEK_MIN_Y, Math.min(PEEK_MAX_Y, mappedY));
    isPeeking = true;
    syncChrome();
    void drawerSetPeek(true);

    const delay = Math.max(0, hoverExpandDelayMs);
    hoverTimer = window.setTimeout(() => {
      hoverTimer = null;
      void expandFromDroplet(true);
    }, delay);
  }

  function moveStripPeek(mappedY: number): void {
    if (!isPeeking || prefersReducedMotion()) {
      return;
    }
    pendingDropletY = Math.max(PEEK_MIN_Y, Math.min(PEEK_MAX_Y, mappedY));
    if (dropletRaf !== null) {
      return;
    }
    dropletRaf = requestAnimationFrame(() => {
      dropletRaf = null;
      if (!isPeeking) {
        return;
      }
      dropletY = pendingDropletY;
      syncDropletSvg();
    });
  }

  function leaveStripPeek(): void {
    stripExpandSeq += 1;
    if (hoverTimer !== null) {
      window.clearTimeout(hoverTimer);
      hoverTimer = null;
    }
    if (dropletRaf !== null) {
      cancelAnimationFrame(dropletRaf);
      dropletRaf = null;
    }
    if (isPeeking) {
      isPeeking = false;
      syncChrome();
      void drawerSetPeek(false);
    }
  }

  async function expandFromDroplet(fromHover: boolean): Promise<void> {
    if (!drawerState.collapsed) {
      return;
    }
    if (fromHover && !nativeHoverInside && !stripDomHovered) {
      leaveStripPeek();
      return;
    }
    const seq = ++stripExpandSeq;
    const clampedY = Math.max(PEEK_MIN_Y, Math.min(PEEK_MAX_Y, dropletY));
    const targetW = Math.max(300, quickWidth);
    const targetH = Math.max(340, quickHeight);
    expandOriginY = Math.round(Math.max(0, (targetH - 180) * 0.5) + clampedY);
    expandRevealRadius = computeRevealRadius(expandOriginY, targetW, targetH);
    expandingFromFrontend = true;
    isPeeking = false;
    stripPopping = false;
    stripHidden = true;
    syncChrome();

    try {
      await waitForPaint();
      if (fromHover && (!drawerState.collapsed || seq !== stripExpandSeq || (!nativeHoverInside && !stripDomHovered))) {
        expandingFromFrontend = false;
        if (drawerState.collapsed) {
          void drawerSetPeek(false);
        }
        return;
      }
      const next = await drawerExpand();
      if (!disposed) {
        applyDrawerStateTransition(next);
      }
    } catch {
      expandingFromFrontend = false;
    } finally {
      stripHidden = false;
      if (!disposed) {
        syncChrome();
      }
    }
  }

  async function collapseWithAnimation(): Promise<void> {
    if (drawerState.collapsed || expandPhase === 'collapsing' || isDraggingDrawer || isResizing) {
      return;
    }
    if (leaveTimer !== null) {
      window.clearTimeout(leaveTimer);
      leaveTimer = null;
    }
    if (blurCollapseTimer !== null) {
      window.clearTimeout(blurCollapseTimer);
      blurCollapseTimer = null;
    }
    if (expandAnimTimer !== null) {
      window.clearTimeout(expandAnimTimer);
      expandAnimTimer = null;
    }

    if (!drawerState.edgeDockEnabled) {
      if (isTauriRuntime()) {
        await hideQuickWindow();
      }
      return;
    }

    const w = shell.clientWidth || quickWidth;
    const h = shell.clientHeight || quickHeight;
    expandOriginY = Math.round(h * 0.5);
    expandRevealRadius = computeRevealRadius(expandOriginY, w, h);
    collapsingFromFrontend = true;
    expandPhase = 'collapsing';
    syncChrome();
    void drawerPrepareCollapse();

    const animMs = prefersReducedMotion() ? 0 : COLLAPSE_ANIM_MS;
    if (collapseAnimTimer !== null) {
      window.clearTimeout(collapseAnimTimer);
    }
    collapseAnimTimer = window.setTimeout(() => {
      collapseAnimTimer = null;
      void drawerCollapse()
        .then((next) => {
          expandPhase = 'idle';
          collapsingFromFrontend = false;
          if (!disposed) {
            applyDrawerStateTransition(next);
            triggerStripPop();
          }
        })
        .catch(() => {
          expandPhase = 'idle';
          collapsingFromFrontend = false;
          if (!disposed) {
            syncChrome();
          }
        });
    }, animMs);
  }

  function triggerStripPop(): void {
    if (prefersReducedMotion()) {
      return;
    }
    stripPopping = true;
    syncChrome();
    if (stripPopTimer !== null) {
      window.clearTimeout(stripPopTimer);
    }
    stripPopTimer = window.setTimeout(() => {
      stripPopTimer = null;
      stripPopping = false;
      if (!disposed) {
        syncChrome();
      }
    }, STRIP_POP_MS);
  }

  /** 应用后端推送的抽屉状态切换（处理水滴展开过渡与历史刷新）。 */
  function applyDrawerStateTransition(next: DrawerStateDto): void {
    const wasCollapsed = drawerState.collapsed;
    const dockedChanged = drawerState.docked !== next.docked || drawerState.dockSide !== next.dockSide;
    drawerState = next;

    if (!next.docked) {
      if (leaveTimer !== null) {
        window.clearTimeout(leaveTimer);
        leaveTimer = null;
      }
      dockProxStrength = 0;
      dockProxSide = null;
      dockSnapped = false;
    }

    if (wasCollapsed && !next.collapsed) {
      if (!expandingFromFrontend) {
        expandOriginY = Math.round(quickHeight * 0.5);
        expandRevealRadius = computeRevealRadius(expandOriginY, quickWidth, quickHeight);
      }
      expandingFromFrontend = false;
      isPeeking = false;
      stripPopping = false;
      winFocused = true;
      expandPhase = prefersReducedMotion() ? 'idle' : 'expanding';
      syncResizeHandles();
      syncChrome();

      if (expandPhase === 'expanding') {
        if (expandAnimTimer !== null) {
          window.clearTimeout(expandAnimTimer);
        }
        expandAnimTimer = window.setTimeout(() => {
          expandAnimTimer = null;
          expandPhase = 'idle';
          if (!disposed) {
            syncChrome();
          }
        }, EXPAND_ANIM_MS);
      }

      searchInput.focus();
      searchInput.select();
      void loadQuickHistory({ silent: true, preserveSelection: true });
    } else if (!wasCollapsed && next.collapsed) {
      closeQuickLook();
      if (expandAnimTimer !== null) {
        window.clearTimeout(expandAnimTimer);
        expandAnimTimer = null;
      }
      if (leaveTimer !== null) {
        window.clearTimeout(leaveTimer);
        leaveTimer = null;
      }
      expandPhase = 'idle';
      isPeeking = false;
      syncResizeHandles();
      syncChrome();
      if (!collapsingFromFrontend) {
        triggerStripPop();
      }
    } else {
      if (dockedChanged) {
        syncResizeHandles();
      }
      syncChrome();
    }
  }

  /** 鼠标进入展开浮窗，取消待执行的移出收起计时。 */
  function handleDrawerEnter(): void {
    if (leaveTimer !== null) {
      window.clearTimeout(leaveTimer);
      leaveTimer = null;
    }
    if (blurCollapseTimer !== null && winFocused) {
      window.clearTimeout(blurCollapseTimer);
      blurCollapseTimer = null;
    }
  }

  /** 鼠标离开已吸附的未固定浮窗，延迟自动水滴收起。 */
  function handleDrawerLeave(): void {
    if (
      !drawerState.edgeDockEnabled ||
      !drawerState.docked ||
      drawerState.collapsed ||
      drawerState.pinned ||
      quickLookOpen ||
      isDraggingDrawer ||
      isResizing ||
      isComposingInput ||
      copiedEventId !== null ||
      keyword.trim().length > 0 ||
      expandPhase === 'collapsing'
    ) {
      return;
    }
    if (leaveTimer !== null) {
      return;
    }
    const baseDelay = Math.max(100, leaveCollapseDelayMs);
    const grace = Math.max(0, dragGraceUntil - Date.now());
    const delay = grace > 0 ? Math.max(baseDelay, grace + 80) : baseDelay;
    leaveTimer = window.setTimeout(() => {
      leaveTimer = null;
      if (
        disposed ||
        !drawerState.edgeDockEnabled ||
        !drawerState.docked ||
        drawerState.collapsed ||
        drawerState.pinned ||
        quickLookOpen ||
        isDraggingDrawer ||
        isResizing ||
        isComposingInput ||
        copiedEventId !== null ||
        keyword.trim().length > 0 ||
        expandPhase === 'collapsing'
      ) {
        return;
      }
      void collapseWithAnimation();
    }, delay);
  }

  /** 响应底层原生后台悬停事件（macOS NSTrackingArea / Windows WM_TIMER）。 */
  function handleNativeHover(evt: NativeHoverEvent): void {
    nativeHoverInside = evt.inside;
    if (!evt.inside) {
      stripDomHovered = false;
    }
    if (isDraggingDrawer || isResizing) {
      return;
    }
    if (drawerState.collapsed) {
      if (evt.inside) {
        enterStripPeek(mapNativeYToDropletY(evt.localY, evt.windowHeight));
      } else {
        leaveStripPeek();
      }
      return;
    }
    if (evt.inside) {
      handleDrawerEnter();
    } else {
      handleDrawerLeave();
    }
  }

  /** 响应拖动期间的磁吸接近度事件。 */
  function handleDockProximity(evt: DockProximityEvent): void {
    const strength = Math.max(0, Math.min(1, Number(evt.strength) || 0));
    if (evt.snapped) {
      dockProxSide = evt.side;
      dockProxStrength = 1;
      dockSnapped = true;
      syncChrome();
      if (dockSnapTimer !== null) {
        window.clearTimeout(dockSnapTimer);
      }
      dockSnapTimer = window.setTimeout(() => {
        dockSnapTimer = null;
        dockSnapped = false;
        dockProxStrength = 0;
        dockProxSide = null;
        if (!disposed) {
          syncChrome();
        }
      }, 340);
      return;
    }
    if (strength > 0.01) {
      if (dockSnapTimer !== null) {
        window.clearTimeout(dockSnapTimer);
        dockSnapTimer = null;
      }
      dockSnapped = false;
      dockProxSide = evt.side;
      dockProxStrength = strength;
    } else if (!dockSnapped) {
      dockProxStrength = 0;
      dockProxSide = null;
    }
    syncChrome();
  }

  // ==================== 指针捕获跨屏拖动 ====================

  header.addEventListener('pointerdown', (event: PointerEvent) => {
    if (event.button !== 0 || !isTauriRuntime()) {
      return;
    }
    const target = event.target as HTMLElement | null;
    if (target?.closest('button, input')) {
      return;
    }
    dragPointerDown = true;
    activeDragPointerId = event.pointerId;
    dragDownX = event.clientX;
    dragDownY = event.clientY;
    if (leaveTimer !== null) {
      window.clearTimeout(leaveTimer);
      leaveTimer = null;
    }
    try {
      header.setPointerCapture(event.pointerId);
    } catch {
      // 忽略合成指针捕获异常。
    }
  });

  header.addEventListener('pointermove', (event: PointerEvent) => {
    if (!dragPointerDown || event.pointerId !== activeDragPointerId) {
      return;
    }
    if (!isDraggingDrawer) {
      if (Math.hypot(event.clientX - dragDownX, event.clientY - dragDownY) < 4) {
        return;
      }
      isDraggingDrawer = true;
      void drawerDragStart(Math.round(dragDownX), Math.round(dragDownY))
        .then(() => {
          if (isDraggingDrawer) {
            void drawerDragMove().catch(() => {});
          }
        })
        .catch(() => {});
      return;
    }
    if (dragRaf === null) {
      dragRaf = requestAnimationFrame(() => {
        dragRaf = null;
        if (isDraggingDrawer) {
          void drawerDragMove().catch(() => {});
        }
      });
    }
  });

  async function finishHeaderDrag(event?: PointerEvent): Promise<void> {
    if (event && event.pointerId !== activeDragPointerId) {
      return;
    }
    const pointerId = activeDragPointerId;
    dragPointerDown = false;
    activeDragPointerId = -1;
    if (pointerId >= 0) {
      try {
        header.releasePointerCapture(pointerId);
      } catch {
        // 忽略释放异常。
      }
    }
    if (dragRaf !== null) {
      cancelAnimationFrame(dragRaf);
      dragRaf = null;
    }
    if (!isDraggingDrawer) {
      return;
    }
    isDraggingDrawer = false;
    dragGraceUntil = Date.now() + 900;
    try {
      const next = await drawerDragEnd();
      if (!disposed) {
        applyDrawerStateTransition(next);
      }
    } catch {
      // 忽略瞬态结束错误。
    }
  }

  header.addEventListener('pointerup', (evt) => void finishHeaderDrag(evt));
  header.addEventListener('pointercancel', (evt) => void finishHeaderDrag(evt));

  // ==================== 指针捕获 8 方向缩放 ====================

  async function handleResizePointerDown(edge: DrawerResizeEdge, event: PointerEvent): Promise<void> {
    if (event.button !== 0 || isResizing || drawerState.collapsed || !isTauriRuntime()) {
      return;
    }
    event.preventDefault();
    event.stopPropagation();
    if (leaveTimer !== null) {
      window.clearTimeout(leaveTimer);
      leaveTimer = null;
    }
    const target = event.currentTarget as HTMLElement;
    activeResizePointerId = event.pointerId;
    activeResizeTarget = target;
    try {
      target.setPointerCapture(event.pointerId);
    } catch {
      // 忽略捕获失败。
    }
    isResizing = true;
    resizeSizePill.textContent = `${Math.round(shell.clientWidth || quickWidth)} × ${Math.round(shell.clientHeight || quickHeight)}`;
    resizeSizePill.classList.remove('hidden');

    try {
      await drawerResizeStart(edge);
    } catch {
      isResizing = false;
      resizeSizePill.classList.add('hidden');
      activeResizePointerId = -1;
      activeResizeTarget = null;
    }
  }

  function pumpResizeMove(): void {
    if (!isResizing) {
      return;
    }
    if (resizeMoveInFlight) {
      resizeMoveQueued = true;
      return;
    }
    resizeMoveInFlight = true;
    resizeMoveQueued = false;
    void drawerResizeMove()
      .then((size) => {
        if (isResizing && Number.isFinite(size.width) && Number.isFinite(size.height)) {
          quickWidth = Math.round(size.width);
          quickHeight = Math.round(size.height);
          resizeSizePill.textContent = `${quickWidth} × ${quickHeight}`;
        }
      })
      .catch(() => {})
      .finally(() => {
        resizeMoveInFlight = false;
        if (isResizing && resizeMoveQueued && resizeRaf === null) {
          resizeMoveQueued = false;
          resizeRaf = requestAnimationFrame(() => {
            resizeRaf = null;
            pumpResizeMove();
          });
        }
      });
  }

  function handleResizePointerMove(event: PointerEvent): void {
    if (!isResizing || event.pointerId !== activeResizePointerId) {
      return;
    }
    if (resizeRaf !== null) {
      return;
    }
    resizeRaf = requestAnimationFrame(() => {
      resizeRaf = null;
      pumpResizeMove();
    });
  }

  async function finishResize(event?: PointerEvent): Promise<void> {
    if (event && activeResizePointerId >= 0 && event.pointerId !== activeResizePointerId) {
      return;
    }
    if (!isResizing) {
      return;
    }
    const pid = activeResizePointerId;
    const target = activeResizeTarget;
    isResizing = false;
    activeResizePointerId = -1;
    activeResizeTarget = null;
    resizeMoveQueued = false;
    resizeSizePill.classList.add('hidden');
    if (resizeRaf !== null) {
      cancelAnimationFrame(resizeRaf);
      resizeRaf = null;
    }
    if (pid >= 0 && target) {
      try {
        if (target.hasPointerCapture(pid)) {
          target.releasePointerCapture(pid);
        }
      } catch {
        // 忽略释放失败。
      }
    }
    dragGraceUntil = Date.now() + 600;
    try {
      const updated = await drawerResizeEnd();
      if (!disposed) {
        quickWidth = updated.quickWidth;
        quickHeight = updated.quickHeight;
      }
    } catch {
      // 忽略瞬态保存错误。
    }
  }

  // ==================== 边缘条 DOM 鼠标交互（与原生 NSTrackingArea / WM_TIMER 互补） ====================

  stripBtn.addEventListener('mouseenter', (evt: MouseEvent) => {
    stripDomHovered = true;
    const rect = stripBtn.getBoundingClientRect();
    const offset = isPeeking ? 0 : 22;
    enterStripPeek(evt.clientY - rect.top + offset);
  });

  stripBtn.addEventListener('mousemove', (evt: MouseEvent) => {
    stripDomHovered = true;
    if (!isPeeking || prefersReducedMotion()) {
      return;
    }
    const rect = stripBtn.getBoundingClientRect();
    moveStripPeek(evt.clientY - rect.top);
  });

  stripBtn.addEventListener('mouseleave', () => {
    stripDomHovered = false;
    if (nativeHoverInside) {
      return;
    }
    if (isTauriRuntime() && isPeeking && Date.now() - stripPeekEnteredAt < 220) {
      return;
    }
    leaveStripPeek();
  });

  stripBtn.addEventListener('click', () => {
    void expandFromDroplet(false);
  });

  shell.addEventListener('mouseenter', () => handleDrawerEnter());
  shell.addEventListener('mouseleave', () => handleDrawerLeave());

  // ==================== 按钮、搜索框与串行复制 ====================

  /** 统一处理直贴 / 复制结果的底栏提示与非固定态收起节奏。 */
  function applyCopyAndPasteFeedback(
    res: CopyAndPasteResultDto,
    eventId: string,
    kind: ContentKind | null,
    plainText: boolean,
    requestGen: number,
  ): void {
    if (!res.ok) {
      statusHintOverride = res.error ?? '复制失败';
      syncChrome();
      return;
    }

    copiedEventId = eventId;
    copiedWasPasted = res.pasted;
    if (res.pasted) {
      statusHintOverride = '已自动粘贴';
    } else if (res.permissionRequired) {
      statusHintOverride = '已复制（开启辅助功能权限后可自动直贴）';
    } else if (kind === 'file') {
      statusHintOverride = '已将文件写入剪贴板';
    } else {
      statusHintOverride = plainText ? '已复制纯文本到剪贴板' : '已复制到剪贴板';
    }
    renderList();

    if (copyFeedbackTimer !== null) {
      window.clearTimeout(copyFeedbackTimer);
    }
    const feedbackMs = drawerState.pinned
      ? 1400
      : res.permissionRequired
        ? 1500
        : 320;
    copyFeedbackTimer = window.setTimeout(() => {
      copyFeedbackTimer = null;
      if (disposed) {
        return;
      }
      copiedEventId = null;
      copiedWasPasted = false;
      statusHintOverride = null;
      renderList();
      if (!drawerState.pinned && requestGen === Math.max(1, drawerState.generation)) {
        if (drawerState.edgeDockEnabled) {
          void collapseWithAnimation();
        } else {
          void hideQuickAfterCopy(requestGen);
        }
      }
    }, feedbackMs);
  }

  /** 串行复制或自动直贴指定下标条目（支持强制纯文本）。 */
  async function triggerCopyAtIndex(index: number, plainText: boolean): Promise<void> {
    const target = items[index];
    if (!target || !isTauriRuntime() || disposed) {
      return;
    }
    closeQuickLook();
    const requestGen = Math.max(1, drawerState.generation);
    try {
      const res = await copyAndPasteItem(
        target.eventId,
        requestGen,
        plainText,
        autoPasteEnabled,
      );
      if (disposed) {
        return;
      }
      applyCopyAndPasteFeedback(res, target.eventId, target.kind, plainText, requestGen);
    } catch (err) {
      if (!disposed) {
        statusHintOverride = toErrorMessage(err);
        syncChrome();
      }
    }
  }

  stackBtn.addEventListener('click', () => {
    if (!isTauriRuntime() || pasteStackBusy) {
      return;
    }
    const nextEnabled = !pasteStack.enabled;
    pasteStackBusy = true;
    syncPasteStackBar();
    void setPasteStackEnabled(nextEnabled)
      .then((snap) => {
        if (!disposed) {
          pasteStack = snap;
          statusHintOverride = snap.enabled ? '已开启顺序粘贴队列' : '已关闭顺序粘贴队列';
          syncChrome();
        }
      })
      .catch((err) => {
        if (!disposed) {
          statusHintOverride = toErrorMessage(err);
          syncChrome();
        }
      })
      .finally(() => {
        pasteStackBusy = false;
        if (!disposed) {
          syncPasteStackBar();
        }
      });
  });

  pasteStackPopBtn.addEventListener('click', () => {
    if (!isTauriRuntime() || pasteStackBusy || pasteStack.items.length === 0) {
      return;
    }
    pasteStackBusy = true;
    syncPasteStackBar();
    const requestGen = Math.max(1, drawerState.generation);
    void pasteStackPopAndCopy(plainTextPasteDefault, autoPasteEnabled)
      .then((popRes) => {
        if (disposed) {
          return;
        }
        if (popRes.entry && popRes.copyResult) {
          pasteStack = {
            enabled: pasteStack.enabled,
            items: pasteStack.items.filter((it) => it.eventId !== popRes.entry?.eventId),
          };
          applyCopyAndPasteFeedback(
            popRes.copyResult,
            popRes.entry.eventId,
            null,
            plainTextPasteDefault,
            requestGen,
          );
        } else {
          statusHintOverride = '顺序粘贴队列已为空';
          syncChrome();
        }
        void getPasteStackState()
          .then((snap) => {
            if (!disposed) {
              pasteStack = snap;
              syncPasteStackBar();
            }
          })
          .catch(() => {});
      })
      .catch((err) => {
        if (!disposed) {
          statusHintOverride = toErrorMessage(err);
          syncChrome();
        }
      })
      .finally(() => {
        pasteStackBusy = false;
        if (!disposed) {
          syncPasteStackBar();
        }
      });
  });

  pasteStackClearBtn.addEventListener('click', () => {
    if (!isTauriRuntime() || pasteStackBusy || pasteStack.items.length === 0) {
      return;
    }
    pasteStackBusy = true;
    syncPasteStackBar();
    void pasteStackClear()
      .then((snap) => {
        if (!disposed) {
          pasteStack = snap;
          statusHintOverride = '已清空顺序粘贴队列';
          syncChrome();
        }
      })
      .catch((err) => {
        if (!disposed) {
          statusHintOverride = toErrorMessage(err);
          syncChrome();
        }
      })
      .finally(() => {
        pasteStackBusy = false;
        if (!disposed) {
          syncPasteStackBar();
        }
      });
  });

  pinBtn.addEventListener('click', () => {
    const nextPinned = !drawerState.pinned;
    drawerState = { ...drawerState, pinned: nextPinned };
    syncChrome();
    if (!isTauriRuntime()) {
      return;
    }
    void drawerSetPinned(nextPinned)
      .then((next) => {
        if (!disposed) {
          drawerState = next;
          syncChrome();
        }
      })
      .catch((err) => {
        if (!disposed) {
          drawerState = { ...drawerState, pinned: !nextPinned };
          statusHintOverride = toErrorMessage(err);
          syncChrome();
        }
      });
  });

  settingsBtn.addEventListener('click', () => {
    if (!isTauriRuntime()) {
      return;
    }
    void openMainWindowTab('settings');
    if (!drawerState.pinned) {
      void collapseWithAnimation();
    }
  });

  closeBtn.addEventListener('click', () => {
    void collapseWithAnimation();
  });

  searchInput.addEventListener('compositionstart', () => {
    isComposingInput = true;
  });
  searchInput.addEventListener('compositionend', () => {
    isComposingInput = false;
  });
  searchInput.addEventListener('input', () => {
    keyword = searchInput.value;
    if (searchTimer !== null) {
      window.clearTimeout(searchTimer);
    }
    searchTimer = window.setTimeout(() => {
      searchTimer = null;
      void loadQuickHistory({ silent: true, preserveSelection: false });
    }, 200);
  });

  /** 键盘导航、Enter / Shift+Enter 直贴、Space 快览、Alt+1-9 速选与 Esc 收起（兼容中文 IME）。 */
  const onKeyDown = (event: KeyboardEvent): void => {
    if (drawerState.collapsed || event.isComposing || event.keyCode === 229) {
      return;
    }

    if (event.key === 'Escape') {
      event.preventDefault();
      if (quickLookOpen) {
        closeQuickLook();
      } else {
        void collapseWithAnimation();
      }
      return;
    }

    const withModifier = event.altKey || event.ctrlKey || event.metaKey;
    const activeEl = document.activeElement;
    const focusInInput =
      activeEl === searchInput ||
      activeEl instanceof HTMLInputElement ||
      activeEl instanceof HTMLTextAreaElement;

    // 空格键快速预览：打开态按 Space 关闭；非输入态、搜索框为空或随时 Alt+Space 打开当前项快览
    const isSpaceKey = event.key === ' ' || event.code === 'Space';
    if (isSpaceKey) {
      if (quickLookOpen) {
        event.preventDefault();
        closeQuickLook();
        return;
      }
      const canTriggerSpace =
        event.altKey ||
        !focusInInput ||
        (activeEl === searchInput && searchInput.value.length === 0);
      if (canTriggerSpace && items[selectedIndex]) {
        event.preventDefault();
        openQuickLook(items[selectedIndex]);
        return;
      }
    }

    const digitIndex = parseQuickDigitIndex(event, withModifier);
    if (digitIndex !== null && (withModifier || !focusInInput) && digitIndex < items.length) {
      event.preventDefault();
      selectedIndex = digitIndex;
      syncSelectionClass();
      void triggerCopyAtIndex(digitIndex, event.shiftKey ? true : plainTextPasteDefault);
      return;
    }

    if (event.key === 'ArrowDown') {
      event.preventDefault();
      if (items.length > 0) {
        selectedIndex = (selectedIndex + 1) % items.length;
        syncSelectionClass();
        if (quickLookOpen && items[selectedIndex]) {
          openQuickLook(items[selectedIndex]);
        }
      }
      return;
    }
    if (event.key === 'ArrowUp') {
      event.preventDefault();
      if (items.length > 0) {
        selectedIndex = (selectedIndex - 1 + items.length) % items.length;
        syncSelectionClass();
        if (quickLookOpen && items[selectedIndex]) {
          openQuickLook(items[selectedIndex]);
        }
      }
      return;
    }
    if (event.key === 'Enter') {
      event.preventDefault();
      void triggerCopyAtIndex(selectedIndex, event.shiftKey ? true : plainTextPasteDefault);
    }
  };
  window.addEventListener('keydown', onKeyDown);

  // ==================== 订阅后端抽屉与原生事件 ====================

  registerUnlisten(
    subscribeDrawerState((next) => {
      if (!disposed) {
        applyDrawerStateTransition(next);
      }
    }),
  );

  registerUnlisten(
    subscribeNativeHover((evt) => {
      if (!disposed) {
        handleNativeHover(evt);
      }
    }),
  );

  registerUnlisten(
    subscribeDockProximity((evt) => {
      if (!disposed) {
        handleDockProximity(evt);
      }
    }),
  );

  registerUnlisten(
    subscribeDrawerFocus((evt) => {
      if (disposed) {
        return;
      }
      winFocused = evt.focused;
      if (evt.focused) {
        if (blurCollapseTimer !== null) {
          window.clearTimeout(blurCollapseTimer);
          blurCollapseTimer = null;
        }
        return;
      }

      if (isDraggingDrawer) {
        void finishHeaderDrag();
      }
      if (isPeeking && !nativeHoverInside) {
        leaveStripPeek();
      }
      if (
        drawerState.edgeDockEnabled &&
        drawerState.docked &&
        !drawerState.collapsed &&
        !drawerState.pinned &&
        !quickLookOpen &&
        !isDraggingDrawer &&
        !isResizing &&
        !isComposingInput &&
        copiedEventId === null &&
        expandPhase !== 'collapsing'
      ) {
        if (blurCollapseTimer !== null) {
          window.clearTimeout(blurCollapseTimer);
        }
        blurCollapseTimer = window.setTimeout(() => {
          blurCollapseTimer = null;
          if (
            disposed ||
            winFocused ||
            !drawerState.edgeDockEnabled ||
            !drawerState.docked ||
            drawerState.collapsed ||
            drawerState.pinned ||
            quickLookOpen ||
            isDraggingDrawer ||
            isResizing ||
            isComposingInput ||
            copiedEventId !== null ||
            expandPhase === 'collapsing'
          ) {
            return;
          }
          void collapseWithAnimation();
        }, 120);
      }
    }),
  );

  registerUnlisten(
    subscribeQuickShown((payload) => {
      if (disposed) {
        return;
      }
      drawerState = {
        ...drawerState,
        generation: payload.generation,
        pinned: payload.pinned,
      };
      copiedEventId = null;
      copiedWasPasted = false;
      statusHintOverride = null;
      closeQuickLook();
      syncChrome();
      if (!drawerState.collapsed) {
        searchInput.focus();
        searchInput.select();
        void loadQuickHistory({ silent: true, preserveSelection: true });
      }
    }),
  );

  registerUnlisten(
    subscribeStateChanged(() => {
      if (disposed) {
        return;
      }
      void syncMetaAndAppearance().then(() => {
        if (!drawerState.collapsed) {
          void loadQuickHistory({ silent: true, preserveSelection: true });
        }
      });
    }),
  );

  registerUnlisten(
    subscribeAppearanceSync((evt) => {
      if (disposed) {
        return;
      }
      if (evt.theme) {
        currentTheme = evt.theme;
      }
      if (evt.collapsedStripWidth !== null) {
        collapsedStripWidth = evt.collapsedStripWidth === 10 ? 10 : 6;
      }
      if (evt.hoverExpandDelayMs !== null) {
        hoverExpandDelayMs = evt.hoverExpandDelayMs;
      }
      if (evt.leaveCollapseDelayMs !== null) {
        leaveCollapseDelayMs = evt.leaveCollapseDelayMs;
      }
      if (evt.quickWidth !== null) {
        quickWidth = evt.quickWidth;
      }
      if (evt.quickHeight !== null) {
        quickHeight = evt.quickHeight;
      }
      applyAppearance(currentTheme, evt.glassEnabled, evt.quickWindowTranslucency);
      syncChrome();
    }),
  );

  // 初始化同步
  syncChrome();
  void syncMetaAndAppearance().then(() => {
    if (!drawerState.collapsed) {
      searchInput.focus();
      void loadQuickHistory({ silent: false, preserveSelection: false });
    }
  });

  /** 卸载视图时彻底释放全部监听、定时器与动画帧。 */
  return (): void => {
    disposed = true;
    window.removeEventListener('keydown', onKeyDown);
    const timers = [
      hoverTimer,
      leaveTimer,
      blurCollapseTimer,
      expandAnimTimer,
      collapseAnimTimer,
      stripPopTimer,
      dockSnapTimer,
      searchTimer,
      copyFeedbackTimer,
    ];
    for (const t of timers) {
      if (t !== null) {
        window.clearTimeout(t);
      }
    }
    if (dropletRaf !== null) {
      cancelAnimationFrame(dropletRaf);
    }
    if (dragRaf !== null) {
      cancelAnimationFrame(dragRaf);
    }
    if (resizeRaf !== null) {
      cancelAnimationFrame(resizeRaf);
    }
    while (unlisteners.length > 0) {
      unlisteners.pop()?.();
    }
  };
}
