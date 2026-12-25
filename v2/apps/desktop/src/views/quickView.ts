/**
 * ZClip v2 快捷浮窗视图模块（`#/quick`）。
 *
 * 交互与低内存要点：
 * - 顶部自动聚焦搜索框（200ms 防抖）+ 固定图钉切换按钮 + 关闭按钮；
 * - 支持键盘上下方向键移动选中项、回车或单击立即触发串行复制（展示“已复制”高亮后非固定态自动隐藏）；
 * - 严格尊重中文输入法组词态（`event.isComposing || event.keyCode === 229`），按 `Esc` 优先取消候选词绝不误关窗；
 * - 每次复制请求携带最新 `windowGeneration`，彻底杜绝慢复制回调误关新唤出的浮窗。
 */
import {
  copyHistoryItem,
  formatContentKindLabel,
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

/** 挂载快捷浮窗视图到目标容器。 */
export function mountQuickView(
  container: HTMLElement,
  applyAppearance: (theme: ThemeMode, glassEnabled: boolean) => void,
): void {
  let items: HistorySummaryDto[] = [];
  let selectedIndex = 0;
  let keyword = '';
  let pinned = false;
  let windowGeneration = 1;
  let copiedEventId: string | null = null;
  let statusHint = '↑↓ 选择 · Enter 复制 · Esc 关闭';
  let loading = false;
  let searchTimer: number | null = null;
  let copyHideTimer: number | null = null;
  let querySeq = 0;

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
  searchInput.placeholder = '快速搜索历史剪贴板…';
  searchInput.autocomplete = 'off';

  const pinBtn = document.createElement('button');
  pinBtn.type = 'button';
  pinBtn.className = 'icon-btn';
  pinBtn.textContent = '📌';

  const closeBtn = document.createElement('button');
  closeBtn.type = 'button';
  closeBtn.className = 'icon-btn';
  closeBtn.title = '关闭浮窗 (Esc)';
  closeBtn.textContent = '×';

  header.append(searchInput, pinBtn, closeBtn);

  const listEl = document.createElement('div');
  listEl.className = 'quick-list';

  const footer = document.createElement('footer');
  footer.className = 'quick-footer';
  const hintSpan = document.createElement('span');
  const pinStateSpan = document.createElement('span');
  footer.append(hintSpan, pinStateSpan);

  shell.append(header, listEl, footer);
  container.append(shell);

  /** 更新固定按钮与底栏提示状态。 */
  function renderChrome(): void {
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
      empty.className = 'empty-state';
      empty.style.padding = '32px 14px';
      empty.textContent = loading
        ? '正在检索…'
        : !isTauriRuntime()
          ? '纯浏览器预览模式：请在桌面应用中使用快捷浮窗'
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
      leftMeta.textContent = isCopied
        ? `${formatContentKindLabel(item.kind)} · 已复制`
        : formatContentKindLabel(item.kind);
      if (isCopied) {
        leftMeta.style.color = 'var(--success)';
        leftMeta.style.fontWeight = '600';
      }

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
        void triggerCopySelected();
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

  /** 刷新快捷浮窗历史列表（限制首屏 30 条保持低内存）。 */
  async function loadQuickHistory(): Promise<void> {
    if (!isTauriRuntime()) {
      renderList();
      return;
    }
    const seq = ++querySeq;
    loading = true;
    renderList();
    try {
      const page = await queryHistory({
        keyword: keyword.trim() || null,
        limit: 30,
      });
      if (seq !== querySeq) {
        return;
      }
      items = page.items;
      selectedIndex = 0;
    } catch (err) {
      if (seq === querySeq) {
        statusHint = toErrorMessage(err);
      }
    } finally {
      if (seq === querySeq) {
        loading = false;
        renderList();
      }
    }
  }

  /** 同步最新运行态（窗口展示代次、固定态与主题外观）。 */
  async function syncMetaAndAppearance(): Promise<void> {
    if (!isTauriRuntime()) {
      renderChrome();
      return;
    }
    try {
      const [summary, settings] = await Promise.all([
        getRuntimeSummary(),
        getDesktopSettings(),
      ]);
      pinned = summary.windowState.quickPinned;
      windowGeneration = Math.max(1, summary.windowState.quickGeneration);
      applyAppearance(settings.theme, settings.glassEnabled);
      renderChrome();
    } catch {
      // 忽略瞬态同步失败，保持当前交互可用。
    }
  }

  /** 串行复制当前选中条目；非固定态展示短暂“已复制”反馈后按展示代次请求隐藏。 */
  async function triggerCopySelected(): Promise<void> {
    const target = items[selectedIndex];
    if (!target || !isTauriRuntime()) {
      return;
    }
    const requestGen = windowGeneration;
    try {
      const res = await copyHistoryItem(target.eventId, requestGen);
      if (!res.ok) {
        statusHint = res.error ?? '复制失败';
        renderChrome();
        return;
      }
      copiedEventId = target.eventId;
      statusHint = '已复制到系统剪贴板';
      renderList();

      if (copyHideTimer !== null) {
        window.clearTimeout(copyHideTimer);
      }
      copyHideTimer = window.setTimeout(() => {
        copiedEventId = null;
        statusHint = '↑↓ 选择 · Enter 复制 · Esc 关闭';
        renderList();
        if (!pinned && requestGen === windowGeneration) {
          void hideQuickAfterCopy(requestGen);
        }
      }, 180);
    } catch (err) {
      statusHint = toErrorMessage(err);
      renderChrome();
    }
  }

  // 搜索框 200ms 防抖查询
  searchInput.addEventListener('input', () => {
    keyword = searchInput.value;
    if (searchTimer !== null) {
      window.clearTimeout(searchTimer);
    }
    searchTimer = window.setTimeout(() => {
      void loadQuickHistory();
    }, 200);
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
        pinned = ws.quickPinned;
        renderChrome();
      })
      .catch((err) => {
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

  // 键盘导航与 Esc 保护（严格兼容中文输入法组词态，不误关窗）
  window.addEventListener('keydown', (event: KeyboardEvent) => {
    // 中文/日文等输入法正在组词时，交由输入法自行处理 Escape / Enter / 方向键。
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
      void triggerCopySelected();
    }
  });

  // 每次浮窗从隐藏热态重新唤出时：更新展示代次、聚焦搜索框并拉取最新历史。
  void subscribeQuickShown((payload) => {
    windowGeneration = payload.generation;
    pinned = payload.pinned;
    copiedEventId = null;
    statusHint = '↑↓ 选择 · Enter 复制 · Esc 关闭';
    renderChrome();
    searchInput.focus();
    searchInput.select();
    void loadQuickHistory();
  });

  // 仅当浮窗可见时才会收到后端状态刷新事件（隐藏态后端停止推送）。
  void subscribeStateChanged(() => {
    void syncMetaAndAppearance().then(() => loadQuickHistory());
  });

  // 首次创建自动聚焦搜索框并加载首屏记录。
  renderChrome();
  searchInput.focus();
  void syncMetaAndAppearance().then(() => loadQuickHistory());
}
