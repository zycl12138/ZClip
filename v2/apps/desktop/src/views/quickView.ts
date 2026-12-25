/**
 * ZClip v2 快捷浮窗视图模块（`#/quick`）。
 *
 * 交互与低内存要点：
 * - 顶部自动聚焦搜索框（200ms 防抖）+ 仅看收藏切换 + 固定图钉切换 + 关闭按钮；
 * - 支持键盘上下方向键移动选中项、`Enter` 复制、以及 `1`–`9` 数字键（搜索框为空时直按，或任意时刻 `Alt/Ctrl/Cmd + 1..9`）瞬时复制；
 * - 严格尊重中文输入法组词态（`event.isComposing || event.keyCode === 229`），按 `Esc` 优先取消候选词绝不误关窗；
 * - 每次复制请求携带最新 `windowGeneration`，彻底杜绝慢复制回调误关新唤出的浮窗。
 */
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

/** 挂载快捷浮窗视图到目标容器。 */
export function mountQuickView(
  container: HTMLElement,
  applyAppearance: (theme: ThemeMode, glassEnabled: boolean) => void,
): void {
  let items: HistorySummaryDto[] = [];
  let selectedIndex = 0;
  let keyword = '';
  let pinnedOnly = false;
  let pinned = false;
  let windowGeneration = 1;
  let copiedEventId: string | null = null;
  let statusHint = '↑↓ 选择 · 1-9/Enter 复制 · Esc 关闭';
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
  searchInput.placeholder = '快速搜索历史（支持 1-9 速选）…';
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
      empty.className = 'empty-state';
      empty.style.padding = '32px 14px';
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
        labelNode.style.color = 'var(--success)';
        labelNode.style.fontWeight = '600';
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
        pinnedOnly,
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

  /** 串行复制指定下标条目；非固定态展示短暂“已复制”反馈后按展示代次请求隐藏。 */
  async function triggerCopyAtIndex(index: number): Promise<void> {
    const target = items[index];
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
      statusHint = target.kind === 'file' ? '已将文件写入系统剪贴板' : '已复制到系统剪贴板';
      renderList();

      if (copyHideTimer !== null) {
        window.clearTimeout(copyHideTimer);
      }
      copyHideTimer = window.setTimeout(() => {
        copiedEventId = null;
        statusHint = '↑↓ 选择 · 1-9/Enter 复制 · Esc 关闭';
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

  // 仅看收藏切换
  favBtn.addEventListener('click', () => {
    pinnedOnly = !pinnedOnly;
    void loadQuickHistory();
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

  // 键盘导航、1-9 速选与 Esc 保护（严格兼容中文输入法组词态，不误关窗）
  window.addEventListener('keydown', (event: KeyboardEvent) => {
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

    // 数字键 1-9 速选复制：搜索框为空时直接按 1-9，或任意时刻 Alt/Ctrl/Cmd + 1..9 均可触发。
    if (event.key >= '1' && event.key <= '9') {
      const withModifier = event.altKey || event.ctrlKey || event.metaKey;
      const searchEmpty = searchInput.value.length === 0;
      if (withModifier || searchEmpty) {
        const idx = Number(event.key) - 1;
        if (idx < items.length) {
          event.preventDefault();
          selectedIndex = idx;
          syncSelectionClass();
          void triggerCopyAtIndex(idx);
          return;
        }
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
  });

  // 每次浮窗从隐藏热态重新唤出时：更新展示代次、聚焦搜索框并拉取最新历史。
  void subscribeQuickShown((payload) => {
    windowGeneration = payload.generation;
    pinned = payload.pinned;
    copiedEventId = null;
    statusHint = '↑↓ 选择 · 1-9/Enter 复制 · Esc 关闭';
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
