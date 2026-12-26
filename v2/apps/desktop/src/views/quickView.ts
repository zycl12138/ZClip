/**
 * ZClip v2 快捷浮窗视图模块（`#/quick`）。
 *
 * 交互与低内存要点：
 * - 顶部自动聚焦搜索框（200ms 防抖）+ 仅看收藏切换 + 固定图钉切换 + 关闭按钮；
 * - 焦点在搜索框内时纯按 `1`–`9` 正常输入数字（便于搜索 IP、端口、验证码与年份），
 *   仅按住修饰键（`Alt/Ctrl/Cmd + 1..9`）或焦点不在输入框内时触发速选复制；
 * - 后台静默刷新不先清屏闪「正在检索…」，并尽量按当前选中项的 `eventId` 保留高亮游标；
 * - 严格尊重中文输入法组词态（`event.isComposing || event.keyCode === 229`），按 `Esc` 优先取消候选词绝不误关窗；
 * - 每次复制请求携带最新 `windowGeneration`，并在卸载时通过返回的 `teardown()` 彻底释放监听与定时器。
 */
import type { UnlistenFn } from '@tauri-apps/api/event';
import {
  copyHistoryItem,
  formatContentKindLabel,
  formatHumanBytes,
  formatTimestamp,
  getDesktopSettings,
  getRuntimeSummary,
  hideQuickAfterCopy,
  hideQuickWindow,
  isTauriRuntime,
  queryHistory,
  setQuickPinned,
  subscribeQuickShown,
  subscribeStateChanged,
  toErrorMessage,
  type HistorySummaryDto,
  type ThemeMode,
} from '../api';

const DEFAULT_QUICK_HINT = '↑↓ 选择 · Enter / Alt+1-9 复制 · Esc 关闭';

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

/** 挂载快捷浮窗视图到目标容器，并返回完整清理函数。 */
export function mountQuickView(
  container: HTMLElement,
  applyAppearance: (theme: ThemeMode, glassEnabled: boolean) => void,
): () => void {
  let disposed = false;
  let items: HistorySummaryDto[] = [];
  let selectedIndex = 0;
  let keyword = '';
  let pinnedOnly = false;
  let pinned = false;
  let windowGeneration = 1;
  let copiedEventId: string | null = null;
  let statusHint = DEFAULT_QUICK_HINT;
  let loading = false;
  let searchTimer: number | null = null;
  let copyHideTimer: number | null = null;
  let querySeq = 0;
  const unlisteners: UnlistenFn[] = [];

  /** 安全注册后端事件监听，若组件已卸载则立即反注册。 */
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

  // 创建稳定骨架 DOM，避免搜索输入过程中重建输入框导致中文输入法组词中断。
  container.replaceChildren();
  const shell = document.createElement('div');
  shell.className = 'quick-shell';

  const header = document.createElement('header');
  header.className = 'quick-header';
  header.setAttribute('data-tauri-drag-region', '');

  const searchInput = document.createElement('input');
  searchInput.type = 'search';
  searchInput.className = 'quick-search';
  searchInput.placeholder = '快速搜索历史（支持 Alt+1-9 速选）…';
  searchInput.autocomplete = 'off';

  const favBtn = document.createElement('button');
  favBtn.type = 'button';
  favBtn.className = 'icon-btn';
  favBtn.textContent = '★';

  const pinBtn = document.createElement('button');
  pinBtn.type = 'button';
  pinBtn.className = 'icon-btn';
  pinBtn.textContent = '📌';

  const closeBtn = document.createElement('button');
  closeBtn.type = 'button';
  closeBtn.className = 'icon-btn';
  closeBtn.title = '关闭浮窗 (Esc)';
  closeBtn.textContent = '×';

  header.append(searchInput, favBtn, pinBtn, closeBtn);

  const listEl = document.createElement('div');
  listEl.className = 'quick-list';

  const footer = document.createElement('footer');
  footer.className = 'quick-footer';
  const hintSpan = document.createElement('span');
  const pinStateSpan = document.createElement('span');
  footer.append(hintSpan, pinStateSpan);

  shell.append(header, listEl, footer);
  container.append(shell);

  /** 更新收藏筛选、固定按钮与底栏提示状态。 */
  function renderChrome(): void {
    favBtn.className = `icon-btn${pinnedOnly ? ' pinned' : ''}`;
    favBtn.title = pinnedOnly ? '当前仅显示收藏项（点击查看全部）' : '仅查看收藏置顶条目';
    pinBtn.className = `icon-btn${pinned ? ' pinned' : ''}`;
    pinBtn.title = pinned ? '已固定（失焦不自动隐藏，点击取消固定）' : '固定浮窗（失焦不自动隐藏）';
    hintSpan.textContent = statusHint;
    pinStateSpan.textContent = pinned ? '已固定' : '自动隐藏';
  }

  /** 仅局部刷新列表区域，绝不干扰顶部搜索框和中文输入法状态。 */
  function renderList(): void {
    listEl.replaceChildren();
    renderChrome();

    if (items.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'empty-state quick-empty';
      empty.textContent = loading
        ? '正在检索…'
        : !isTauriRuntime()
          ? '纯浏览器预览模式：请在桌面应用中使用快捷浮窗'
          : pinnedOnly
            ? '暂无已收藏的历史条目'
            : keyword.trim()
              ? '未找到匹配的历史条目'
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

      const row = document.createElement('div');
      row.className = `quick-item${isSelected ? ' selected' : ''}${isCopied ? ' copied' : ''}`;
      row.dataset.index = String(idx);

      const meta = document.createElement('div');
      meta.className = 'quick-item-meta';

      const leftMeta = document.createElement('span');
      if (idx < 9) {
        const kbd = document.createElement('span');
        kbd.className = 'quick-kbd';
        kbd.textContent = String(idx + 1);
        leftMeta.append(kbd);
      }

      const kindLabel =
        item.kind === 'file'
          ? `${formatContentKindLabel(item.kind)} · ${formatHumanBytes(item.totalFileBytes)}${
              item.filesReadyLocally ? '' : '（待下载）'
            }`
          : formatContentKindLabel(item.kind);
      const labelNode = document.createElement('span');
      labelNode.textContent = `${item.pinned ? '★ ' : ''}${
        isCopied ? `${kindLabel} · 已复制` : kindLabel
      }`;
      if (isCopied) {
        labelNode.className = 'quick-item-copied-label';
      }
      leftMeta.append(labelNode);

      const rightMeta = document.createElement('span');
      rightMeta.textContent = formatTimestamp(item.createdAtMs);
      meta.append(leftMeta, rightMeta);

      const textEl = document.createElement('div');
      textEl.className = 'quick-item-text';
      textEl.textContent = item.previewSummary || '（空内容）';

      row.append(meta, textEl);
      row.addEventListener('mouseenter', () => {
        if (selectedIndex !== idx) {
          selectedIndex = idx;
          syncSelectionClass();
        }
      });
      row.addEventListener('click', () => {
        selectedIndex = idx;
        syncSelectionClass();
        void triggerCopyAtIndex(idx);
      });

      listEl.append(row);
    });
  }

  /** 仅切换选中高亮类名，减少方向键连按时的 DOM 重排开销。 */
  function syncSelectionClass(): void {
    const children = listEl.querySelectorAll<HTMLElement>('.quick-item');
    children.forEach((el, idx) => {
      el.classList.toggle('selected', idx === selectedIndex);
      if (idx === selectedIndex) {
        el.scrollIntoView({ block: 'nearest' });
      }
    });
  }

  /**
   * 刷新快捷浮窗历史列表（限制首屏 30 条保持低内存）。
   *
   * 静默刷新或已有列表时不先清屏闪「正在检索…」，并尽量按当前选中条目的 `eventId` 保持光标位置。
   */
  async function loadQuickHistory(options?: {
    silent?: boolean;
    preserveSelection?: boolean;
  }): Promise<void> {
    if (!isTauriRuntime()) {
      renderList();
      return;
    }
    const silent = options?.silent ?? true;
    const preserveSelection = options?.preserveSelection ?? true;
    const prevSelectedEventId = preserveSelection ? (items[selectedIndex]?.eventId ?? null) : null;
    const seq = ++querySeq;

    // 仅在首次空列表且非静默场景展示加载态，避免已有内容被清屏闪烁。
    if (!silent && items.length === 0) {
      loading = true;
      renderList();
    }

    try {
      const page = await queryHistory({
        keyword: keyword.trim() || null,
        pinnedOnly,
        limit: 30,
      });
      if (disposed || seq !== querySeq) {
        return;
      }
      items = page.items;
      if (prevSelectedEventId && items.length > 0) {
        const matchedIdx = items.findIndex((item) => item.eventId === prevSelectedEventId);
        if (matchedIdx >= 0) {
          selectedIndex = matchedIdx;
        } else {
          selectedIndex = Math.min(Math.max(selectedIndex, 0), items.length - 1);
        }
      } else {
        selectedIndex = 0;
      }
    } catch (err) {
      if (!disposed && seq === querySeq) {
        statusHint = toErrorMessage(err);
      }
    } finally {
      if (!disposed && seq === querySeq) {
        loading = false;
        renderList();
      }
    }
  }

  /** 同步最新运行态（窗口展示代次、固定态与主题外观）。 */
  async function syncMetaAndAppearance(): Promise<void> {
    if (!isTauriRuntime() || disposed) {
      renderChrome();
      return;
    }
    try {
      const [summary, settings] = await Promise.all([
        getRuntimeSummary(),
        getDesktopSettings(),
      ]);
      if (disposed) {
        return;
      }
      pinned = summary.windowState.quickPinned;
      windowGeneration = Math.max(1, summary.windowState.quickGeneration);
      applyAppearance(settings.theme, settings.glassEnabled);
      renderChrome();
    } catch {
      // 忽略瞬态同步失败，保持当前交互可用。
    }
  }

  /** 串行复制指定下标条目；非固定态展示短暂“已复制”反馈后按展示代次请求隐藏。 */
  async function triggerCopyAtIndex(index: number): Promise<void> {
    const target = items[index];
    if (!target || !isTauriRuntime() || disposed) {
      return;
    }
    const requestGen = windowGeneration;
    try {
      const res = await copyHistoryItem(target.eventId, requestGen);
      if (disposed) {
        return;
      }
      if (!res.ok) {
        statusHint = res.error ?? '复制失败';
        renderChrome();
        return;
      }
      copiedEventId = target.eventId;
      statusHint = target.kind === 'file' ? '已将文件写入系统剪贴板' : '已复制到系统剪贴板';
      renderList();

      if (copyHideTimer !== null) {
        window.clearTimeout(copyHideTimer);
      }
      copyHideTimer = window.setTimeout(() => {
        copyHideTimer = null;
        if (disposed) {
          return;
        }
        copiedEventId = null;
        statusHint = DEFAULT_QUICK_HINT;
        renderList();
        if (!pinned && requestGen === windowGeneration) {
          void hideQuickAfterCopy(requestGen);
        }
      }, 180);
    } catch (err) {
      if (!disposed) {
        statusHint = toErrorMessage(err);
        renderChrome();
      }
    }
  }

  // 搜索框 200ms 防抖查询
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

  // 仅看收藏切换
  favBtn.addEventListener('click', () => {
    pinnedOnly = !pinnedOnly;
    void loadQuickHistory({ silent: true, preserveSelection: false });
  });

  // 切换固定图钉状态
  pinBtn.addEventListener('click', () => {
    const nextPinned = !pinned;
    pinned = nextPinned;
    renderChrome();
    if (!isTauriRuntime()) {
      return;
    }
    void setQuickPinned(nextPinned)
      .then((ws) => {
        if (disposed) {
          return;
        }
        pinned = ws.quickPinned;
        renderChrome();
      })
      .catch((err) => {
        if (disposed) {
          return;
        }
        pinned = !nextPinned;
        statusHint = toErrorMessage(err);
        renderChrome();
      });
  });

  // 关闭按钮显式收起浮窗
  closeBtn.addEventListener('click', () => {
    if (isTauriRuntime()) {
      void hideQuickWindow();
    }
  });

  /** 键盘导航、速选与 Esc 保护（严格兼容中文输入法组词态，不劫持搜索框数字输入）。 */
  const onKeyDown = (event: KeyboardEvent): void => {
    if (event.isComposing || event.keyCode === 229) {
      return;
    }

    if (event.key === 'Escape') {
      event.preventDefault();
      if (isTauriRuntime()) {
        void hideQuickWindow();
      }
      return;
    }

    // 焦点位于搜索框或其他输入控件内时，纯按 1-9 必须正常输入数字；
    // 仅按住 Alt/Ctrl/Meta 修饰键，或焦点不在输入框内时触发 1-9 速选复制。
    const withModifier = event.altKey || event.ctrlKey || event.metaKey;
    const activeEl = document.activeElement;
    const focusInInput =
      activeEl === searchInput ||
      activeEl instanceof HTMLInputElement ||
      activeEl instanceof HTMLTextAreaElement ||
      (activeEl instanceof HTMLElement && activeEl.isContentEditable);
    const digitIndex = parseQuickDigitIndex(event, withModifier);
    if (digitIndex !== null && (withModifier || !focusInInput)) {
      if (digitIndex < items.length) {
        event.preventDefault();
        selectedIndex = digitIndex;
        syncSelectionClass();
        void triggerCopyAtIndex(digitIndex);
        return;
      }
    }

    if (event.key === 'ArrowDown') {
      event.preventDefault();
      if (items.length > 0) {
        selectedIndex = (selectedIndex + 1) % items.length;
        syncSelectionClass();
      }
      return;
    }

    if (event.key === 'ArrowUp') {
      event.preventDefault();
      if (items.length > 0) {
        selectedIndex = (selectedIndex - 1 + items.length) % items.length;
        syncSelectionClass();
      }
      return;
    }

    if (event.key === 'Enter') {
      event.preventDefault();
      void triggerCopyAtIndex(selectedIndex);
    }
  };
  window.addEventListener('keydown', onKeyDown);

  // 每次浮窗从隐藏热态重新唤出时：更新展示代次、聚焦搜索框并静默拉取最新历史。
  registerUnlisten(
    subscribeQuickShown((payload) => {
      if (disposed) {
        return;
      }
      windowGeneration = payload.generation;
      pinned = payload.pinned;
      copiedEventId = null;
      statusHint = DEFAULT_QUICK_HINT;
      renderChrome();
      searchInput.focus();
      searchInput.select();
      void loadQuickHistory({ silent: true, preserveSelection: true });
    }),
  );

  // 仅当浮窗可见时才会收到后端状态刷新事件（隐藏态后端停止推送）。
  registerUnlisten(
    subscribeStateChanged(() => {
      if (disposed) {
        return;
      }
      void syncMetaAndAppearance().then(() =>
        loadQuickHistory({ silent: true, preserveSelection: true }),
      );
    }),
  );

  // 首次创建自动聚焦搜索框并加载首屏记录。
  renderChrome();
  searchInput.focus();
  void syncMetaAndAppearance().then(() =>
    loadQuickHistory({ silent: false, preserveSelection: false }),
  );

  /** 清理所有全局键盘事件、Tauri 事件监听与定时器。 */
  return (): void => {
    disposed = true;
    window.removeEventListener('keydown', onKeyDown);
    if (searchTimer !== null) {
      window.clearTimeout(searchTimer);
      searchTimer = null;
    }
    if (copyHideTimer !== null) {
      window.clearTimeout(copyHideTimer);
      copyHideTimer = null;
    }
    while (unlisteners.length > 0) {
      const fn = unlisteners.pop();
      fn?.();
    }
  };
}
