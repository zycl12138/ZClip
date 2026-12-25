/**
 * ZClip v2 主窗口视图模块（`#/main`）。
 *
 * 包含左侧导航栏（历史 / 设备 / 设置 + 底部同步状态点与暂停开关）及三大核心业务页：
 * - 历史页：全部/收藏/文本/链接/图片/文件筛选、拖拽或选择发送文件/照片、按需流式下载进度条、
 *   另存并定位目录、链接浏览器直开、收藏置顶、串行复制与详情预览；
 * - 设备页：本机身份与通道徽章、局域网/跨网双模式配对（离线 SVG 二维码 + 6 位核对码）、
 *   并发隔离成员审批、逐设备实时通道路由徽章、NAT/P2P 诊断与打洞控制、远程自建中转配置；
 * - 设置页：浅/深/跟随系统主题、毛玻璃总开关、开机静默自启、脱敏通知、全局快捷键回滚、
 *   智能休眠、密码管理器排除应用黑名单、P2P/STUN 开关与历史自动清理/磁盘缓存管理。
 */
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
  saveAndRevealHistoryFiles,
  sendFiles,
  setHistoryPinned,
  setSyncPaused,
  subscribeFilesDragHover,
  subscribeFilesDropped,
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

/** 挂载主窗口视图到目标容器。 */
export function mountMainView(
  container: HTMLElement,
  applyAppearance: (theme: ThemeMode, glassEnabled: boolean) => void,
): void {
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
  const transferProgressMap = new Map<string, TransferProgressDto>();

  // 详情弹窗与二次确认弹窗状态
  let previewDetail: HistoryDetailDto | null = null;
  let previewLoading = false;
  let confirmDialog: {
    title: string;
    message: string;
    confirmLabel: string;
    secondaryLabel?: string;
    onSecondary?: () => Promise<void>;
    onConfirm: () => Promise<void>;
  } | null = null;

  // 设备页配对与诊断状态
  let activeInvite: LanPairingInviteDto | null = null;
  let nearbyDevices: NearbyDeviceDto[] = [];
  let pairingBusy = false;
  let diagBusy = false;

  // 顶部反馈提示条
  let notice: NoticeBanner | null = null;
  let noticeTimer: number | null = null;

  /** 显示瞬时操作反馈横幅。 */
  function showNotice(tone: NoticeBanner['tone'], text: string): void {
    notice = { tone, text };
    if (noticeTimer !== null) {
      window.clearTimeout(noticeTimer);
    }
    noticeTimer = window.setTimeout(() => {
      notice = null;
      render();
    }, 3800);
    render();
  }

  /** 拉取运行态总览与设置，刷新界面外观。 */
  async function loadCoreMeta(): Promise<void> {
    if (!isTauriRuntime()) {
      render();
      return;
    }
    try {
      const [rtSummary, rtSettings] = await Promise.all([
        getRuntimeSummary(),
        getDesktopSettings(),
      ]);
      summary = rtSummary;
      settings = rtSettings;
      applyAppearance(rtSettings.theme, rtSettings.glassEnabled);
    } catch (err) {
      showNotice('error', toErrorMessage(err));
    }
  }

  /** 按当前筛选条件与游标加载历史列表。 */
  async function loadHistory(append: boolean): Promise<void> {
    if (!isTauriRuntime()) {
      return;
    }
    const currentSeq = ++searchSeq;
    historyLoading = true;
    render();
    try {
      const page = await queryHistory({
        kind: filterKind,
        keyword: keyword.trim() || null,
        pinnedOnly,
        cursor: append ? nextCursor : null,
        limit: 30,
      });
      if (currentSeq !== searchSeq) {
        return;
      }
      historyItems = append ? [...historyItems, ...page.items] : page.items;
      nextCursor = page.nextCursor;
    } catch (err) {
      if (currentSeq === searchSeq) {
        showNotice('error', toErrorMessage(err));
      }
    } finally {
      if (currentSeq === searchSeq) {
        historyLoading = false;
        render();
      }
    }
  }

  /** 加载设备组详情与 NAT/P2P 诊断信息。 */
  async function loadDeviceGroupAndDiag(): Promise<void> {
    if (!isTauriRuntime()) {
      return;
    }
    try {
      const [grp, diag] = await Promise.all([getDeviceGroupInfo(), getNetworkDiagnostics()]);
      deviceGroup = grp;
      diagnostics = diag;
      cacheUsage = diag.cacheUsage;
      render();
    } catch (err) {
      showNotice('error', toErrorMessage(err));
    }
  }

  /** 加载本地磁盘缓存占用（用于设置页展示）。 */
  async function loadCacheStats(): Promise<void> {
    if (!isTauriRuntime()) {
      return;
    }
    try {
      cacheUsage = await getCacheUsage();
      render();
    } catch {
      // 忽略瞬时读取错误。
    }
  }

  /** 刷新当前激活标签页所需数据。 */
  async function refreshCurrentTab(): Promise<void> {
    await loadCoreMeta();
    if (activeTab === 'history') {
      await loadHistory(false);
    } else if (activeTab === 'devices') {
      await loadDeviceGroupAndDiag();
    } else {
      await loadCacheStats();
      render();
    }
  }

  /** 触发单条历史串行复制并展示短暂高亮反馈。 */
  async function handleCopyCard(eventId: string): Promise<void> {
    try {
      const res = await copyHistoryItem(eventId, 0);
      if (res.ok) {
        copiedEventId = eventId;
        if (copiedTimer !== null) {
          window.clearTimeout(copiedTimer);
        }
        copiedTimer = window.setTimeout(() => {
          copiedEventId = null;
          render();
        }, 1400);
        render();
      } else {
        showNotice('error', res.error ?? '复制失败');
      }
    } catch (err) {
      showNotice('error', toErrorMessage(err));
    }
  }

  /** 按需加载单条完整历史详情并打开单纵向滚动预览弹窗。 */
  async function handleOpenPreview(eventId: string): Promise<void> {
    previewLoading = true;
    previewDetail = null;
    render();
    try {
      const detail = await getHistoryDetail(eventId);
      if (!detail) {
        previewLoading = false;
        showNotice('error', '该历史记录不存在或已被删除');
        return;
      }
      previewDetail = detail;
    } catch (err) {
      showNotice('error', toErrorMessage(err));
    } finally {
      previewLoading = false;
      render();
    }
  }

  /** 切换单条历史的收藏置顶状态。 */
  async function handleTogglePin(eventId: string, nextPinned: boolean): Promise<void> {
    try {
      const ok = await setHistoryPinned(eventId, nextPinned);
      if (ok) {
        historyItems = historyItems.map((it) =>
          it.eventId === eventId ? { ...it, pinned: nextPinned } : it,
        );
        if (pinnedOnly && !nextPinned) {
          historyItems = historyItems.filter((it) => it.eventId !== eventId);
        }
        if (previewDetail && previewDetail.eventId === eventId) {
          previewDetail = { ...previewDetail, pinned: nextPinned };
        }
        showNotice('info', nextPinned ? '已加入收藏（防自动清理）' : '已取消收藏');
      }
    } catch (err) {
      showNotice('error', toErrorMessage(err));
    }
  }

  /** 删除单条历史并更新列表与计数。 */
  async function handleDeleteItem(eventId: string): Promise<void> {
    try {
      const deleted = await deleteHistoryItem(eventId);
      if (deleted) {
        historyItems = historyItems.filter((item) => item.eventId !== eventId);
        if (previewDetail?.eventId === eventId) {
          previewDetail = null;
        }
        await loadCoreMeta();
        render();
      }
    } catch (err) {
      showNotice('error', toErrorMessage(err));
    }
  }

  /** 触发按需下载跨网文件分块。 */
  async function handleDownloadFiles(eventId: string): Promise<void> {
    try {
      showNotice('info', '开始流式拉取加密文件分块…');
      await downloadHistoryFiles(eventId);
      transferProgressMap.delete(eventId);
      await loadHistory(false);
      if (previewDetail?.eventId === eventId) {
        previewDetail = await getHistoryDetail(eventId);
      }
      showNotice('success', '文件已下载并完成端到端 SHA-256 完整性校验');
    } catch (err) {
      showNotice('error', toErrorMessage(err));
    }
  }

  /** 将已下载文件保存到下载目录并在文件管理器中定位。 */
  async function handleSaveAndReveal(eventId: string): Promise<void> {
    try {
      const paths = await saveAndRevealHistoryFiles(eventId);
      showNotice('success', `已还原保存 ${paths.length} 个文件并在文件管理器中定位`);
    } catch (err) {
      showNotice('error', toErrorMessage(err));
    }
  }

  /** 通过系统文件选择器发送本地文件或照片。 */
  async function handlePickAndSendFiles(): Promise<void> {
    try {
      const res = await pickFilesAndSend();
      if (res) {
        await loadCoreMeta();
        await loadHistory(false);
        showNotice('success', `已流式加密发送：${res.previewSummary}`);
      }
    } catch (err) {
      showNotice('error', toErrorMessage(err));
    }
  }

  /** 切换同步暂停/恢复。 */
  async function handleTogglePause(): Promise<void> {
    if (!summary) {
      return;
    }
    try {
      summary = await setSyncPaused(!summary.paused);
      showNotice('info', summary.paused ? '已暂停剪贴板同步' : '已恢复剪贴板同步');
    } catch (err) {
      showNotice('error', toErrorMessage(err));
    }
  }

  /** 渲染左侧导航栏。 */
  function buildSidebar(): HTMLElement {
    const aside = document.createElement('aside');
    aside.className = 'sidebar';

    const top = document.createElement('div');

    const brandRow = document.createElement('div');
    brandRow.className = 'brand-row';
    const mark = document.createElement('div');
    mark.className = 'brand-mark';
    mark.textContent = 'Z';
    const brandText = document.createElement('div');
    const title = document.createElement('div');
    title.className = 'brand-title';
    title.textContent = 'ZClip';
    const sub = document.createElement('div');
    sub.className = 'brand-sub';
    sub.textContent = summary ? summary.deviceShortId : 'v2 轻量桌面端';
    brandText.append(title, sub);
    brandRow.append(mark, brandText);

    const nav = document.createElement('nav');
    nav.className = 'nav-list';
    const tabs: Array<{ id: MainTab; label: string; badge?: string }> = [
      { id: 'history', label: '历史', badge: summary ? String(summary.historyCount) : undefined },
      {
        id: 'devices',
        label: '设备',
        badge: summary ? String(summary.pairedDeviceCount + 1) : undefined,
      },
      { id: 'settings', label: '设置' },
    ];
    for (const tab of tabs) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = `nav-item${activeTab === tab.id ? ' active' : ''}`;
      const labelSpan = document.createElement('span');
      labelSpan.textContent = tab.label;
      btn.append(labelSpan);
      if (tab.badge !== undefined) {
        const countSpan = document.createElement('span');
        countSpan.className = 'nav-count';
        countSpan.textContent = tab.badge;
        btn.append(countSpan);
      }
      btn.addEventListener('click', () => {
        if (activeTab === tab.id) {
          return;
        }
        activeTab = tab.id;
        void refreshCurrentTab();
      });
      nav.append(btn);
    }

    top.append(brandRow, nav);

    const footer = document.createElement('div');
    footer.className = 'sidebar-footer';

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
    const dot = document.createElement('span');
    dot.className = `status-dot${summary?.paused ? ' paused' : ''}`;
    const statusText = document.createElement('span');
    statusText.textContent = summary?.paused ? '已暂停' : '运行中';
    indicator.append(dot, statusText);

    const pauseBtn = document.createElement('button');
    pauseBtn.type = 'button';
    pauseBtn.className = 'btn btn-ghost btn-sm';
    pauseBtn.textContent = summary?.paused ? '恢复' : '暂停';
    pauseBtn.disabled = !isTauriRuntime();
    pauseBtn.addEventListener('click', () => {
      void handleTogglePause();
    });

    statusRow.append(indicator, pauseBtn);
    footer.append(quickBtn, statusRow);
    aside.append(top, footer);
    return aside;
  }

  /** 渲染历史页内容。 */
  function buildHistoryTab(): HTMLElement {
    const frag = document.createElement('div');

    // 筛选胶囊 + 防抖关键字搜索 + 发送文件 + 清空操作
    const toolbar = document.createElement('div');
    toolbar.className = 'toolbar';

    const pillGroup = document.createElement('div');
    pillGroup.className = 'pill-group';
    const filters: Array<{
      label: string;
      kind: ContentKind | null;
      pinned: boolean;
    }> = [
      { label: '全部', kind: null, pinned: false },
      { label: '★ 收藏', kind: null, pinned: true },
      { label: '文本', kind: 'text', pinned: false },
      { label: '链接', kind: 'link', pinned: false },
      { label: '图片', kind: 'image_png', pinned: false },
      { label: '文件', kind: 'file', pinned: false },
    ];
    for (const f of filters) {
      const isActive = filterKind === f.kind && pinnedOnly === f.pinned;
      const pill = document.createElement('button');
      pill.type = 'button';
      pill.className = `pill${isActive ? ' active' : ''}`;
      pill.textContent = f.label;
      pill.addEventListener('click', () => {
        filterKind = f.kind;
        pinnedOnly = f.pinned;
        void loadHistory(false);
      });
      pillGroup.append(pill);
    }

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
        void loadHistory(false);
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
    clearBtn.disabled = !isTauriRuntime() || historyItems.length === 0;
    clearBtn.addEventListener('click', () => {
      confirmDialog = {
        title: '清空本地剪贴板历史？',
        message: '默认保留所有“★ 收藏”条目并自动回收孤立加密文件缓存；不影响设备配对关系。',
        confirmLabel: '清空未收藏项',
        secondaryLabel: '彻底清空全部',
        onConfirm: async () => {
          const cleared = await clearHistory(true);
          await loadCoreMeta();
          await loadHistory(false);
          showNotice('success', `已清空 ${cleared} 条未收藏历史（收藏项已保留）`);
        },
        onSecondary: async () => {
          const cleared = await clearHistory(false);
          historyItems = [];
          nextCursor = null;
          await loadCoreMeta();
          showNotice('success', `已彻底清空全部 ${cleared} 条历史记录`);
        },
      };
      render();
    });

    toolbar.append(pillGroup, searchInput, sendFileBtn, clearBtn);
    frag.append(toolbar);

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
      frag.append(empty);
      return frag;
    }

    const list = document.createElement('div');
    list.className = 'history-list';

    for (const item of historyItems) {
      const isCopied = copiedEventId === item.eventId;
      const progress = transferProgressMap.get(item.eventId);
      const card = document.createElement('article');
      card.className = `history-card${isCopied ? ' copied' : ''}${item.pinned ? ' pinned' : ''}`;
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

      if (isCopied) {
        const copiedBadge = document.createElement('span');
        copiedBadge.className = 'badge badge-success';
        copiedBadge.textContent = '已复制';
        meta.append(copiedBadge);
      }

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

      if (item.kind === 'file') {
        if (!item.filesReadyLocally) {
          const dlBtn = document.createElement('button');
          dlBtn.type = 'button';
          dlBtn.className = 'btn btn-primary btn-sm';
          dlBtn.textContent = progress && !progress.done ? '下载中…' : '下载文件';
          dlBtn.disabled = Boolean(progress && !progress.done && !progress.error);
          dlBtn.addEventListener('click', (e) => {
            e.stopPropagation();
            void handleDownloadFiles(item.eventId);
          });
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

      if (progress && !progress.done) {
        const pct =
          progress.totalChunks > 0
            ? Math.min(100, Math.round((progress.completedChunks / progress.totalChunks) * 100))
            : 0;
        const pWrap = document.createElement('div');
        pWrap.className = 'progress-wrap';
        const bar = document.createElement('div');
        bar.className = 'progress-bar';
        const fill = document.createElement('div');
        fill.className = 'progress-fill';
        fill.style.width = `${pct}%`;
        bar.append(fill);
        const lbl = document.createElement('div');
        lbl.className = 'progress-label';
        lbl.textContent = progress.error
          ? `下载失败：${progress.error}`
          : `流式加密分块传输：${progress.completedChunks}/${progress.totalChunks} (${pct}%)`;
        pWrap.append(bar, lbl);
        card.append(pWrap);
      }

      list.append(card);
    }

    frag.append(list);

    if (nextCursor) {
      const moreRow = document.createElement('div');
      moreRow.className = 'load-more-row';
      const moreBtn = document.createElement('button');
      moreBtn.type = 'button';
      moreBtn.className = 'btn';
      moreBtn.textContent = historyLoading ? '正在加载…' : '加载更多';
      moreBtn.disabled = historyLoading;
      moreBtn.addEventListener('click', () => {
        void loadHistory(true);
      });
      moreRow.append(moreBtn);
      frag.append(moreRow);
    }

    return frag;
  }

  /** 渲染设备页内容。 */
  function buildDevicesTab(): HTMLElement {
    const stack = document.createElement('div');
    stack.className = 'section-stack';

    // 卡片 1：本机身份与通道状态
    const localCard = document.createElement('section');
    localCard.className = 'panel-card';

    const localHeader = document.createElement('div');
    localHeader.className = 'history-card-top';
    const localTitle = document.createElement('h3');
    localTitle.className = 'panel-title';
    localTitle.textContent = '本机身份与三层智能路由';

    const channelBadge = document.createElement('span');
    const channelStatus = deviceGroup?.channelStatus ?? 'local_only';
    channelBadge.className = `badge ${
      channelStatus === 'local_only'
        ? 'badge-warning'
        : channelStatus === 'p2p_direct'
          ? 'badge-accent'
          : 'badge-success'
    }`;
    channelBadge.textContent = formatChannelLabel(channelStatus);
    localHeader.append(localTitle, channelBadge);

    const localDesc = document.createElement('p');
    localDesc.className = 'panel-desc';
    localDesc.textContent =
      '每台设备独立持有 Ed25519/X25519 私钥，自动按「局域网直连 → QUIC P2P UDP 打洞 → 密文中转」逐目标择路，安全失败绝不降级。';

    const infoGrid = document.createElement('div');
    infoGrid.className = 'info-grid';
    const cells = [
      { label: '本机名称', value: deviceGroup?.deviceName ?? '—' },
      { label: '设备短码（脱敏）', value: deviceGroup?.deviceShortId ?? '—' },
      { label: '当前同步组短码', value: deviceGroup?.groupShortId ?? '—' },
    ];
    for (const c of cells) {
      const cell = document.createElement('div');
      cell.className = 'info-cell';
      const lbl = document.createElement('div');
      lbl.className = 'info-label';
      lbl.textContent = c.label;
      const val = document.createElement('div');
      val.className = 'info-value';
      val.textContent = c.value;
      cell.append(lbl, val);
      infoGrid.append(cell);
    }
    localCard.append(localHeader, localDesc, infoGrid);
    stack.append(localCard);

    // 卡片 2：无账号双模式配对（局域网 + 跨网 + 离线二维码）
    const pairCard = document.createElement('section');
    pairCard.className = 'panel-card';
    const pairHeader = document.createElement('div');
    pairHeader.className = 'panel-header-row';
    const pairTitle = document.createElement('h3');
    pairTitle.className = 'panel-title';
    pairTitle.style.marginBottom = '0';
    pairTitle.textContent = '添加设备（局域网 / 互联网跨网双签配对）';

    const syncNowBtn = document.createElement('button');
    syncNowBtn.type = 'button';
    syncNowBtn.className = 'btn btn-sm';
    syncNowBtn.textContent = '立即同步';
    syncNowBtn.disabled = !isTauriRuntime() || pairingBusy;
    syncNowBtn.addEventListener('click', () => {
      void triggerSyncNow()
        .then(async (res) => {
          await loadCoreMeta();
          await loadHistory(false);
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
    inviteRow.className = 'form-row';
    inviteRow.style.flexWrap = 'wrap';
    inviteRow.style.marginBottom = '12px';

    const genLanBtn = document.createElement('button');
    genLanBtn.type = 'button';
    genLanBtn.className = 'btn btn-primary btn-sm';
    genLanBtn.textContent = '生成局域网邀请码';
    genLanBtn.disabled = !isTauriRuntime() || pairingBusy;
    genLanBtn.addEventListener('click', () => {
      void createLanPairingInvite()
        .then((inv) => {
          activeInvite = inv;
          showNotice('success', `已开启局域网配对，6 位核对码：${inv.shortCode}`);
        })
        .catch((err) => showNotice('error', toErrorMessage(err)));
    });

    const genRelayBtn = document.createElement('button');
    genRelayBtn.type = 'button';
    genRelayBtn.className = 'btn btn-sm';
    genRelayBtn.textContent = '生成跨网邀请码';
    genRelayBtn.disabled = !isTauriRuntime() || pairingBusy;
    genRelayBtn.addEventListener('click', () => {
      pairingBusy = true;
      render();
      void createRelayPairingInvite()
        .then((inv) => {
          activeInvite = inv;
          showNotice('success', `已开启跨网配对，6 位核对码：${inv.shortCode}`);
        })
        .catch((err) => showNotice('error', toErrorMessage(err)))
        .finally(() => {
          pairingBusy = false;
          render();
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
          showNotice(
            'info',
            list.length > 0 ? `发现 ${list.length} 台附近未配对 ZClip 设备` : '暂未发现其他未配对局域网设备',
          );
        })
        .catch((err) => showNotice('error', toErrorMessage(err)));
    });

    inviteRow.append(genLanBtn, genRelayBtn, scanBtn);
    pairCard.append(pairHeader, pairDesc, inviteRow);

    if (activeInvite) {
      const inviteBox = document.createElement('div');
      inviteBox.className = 'pairing-invite-box';

      if (activeInvite.qrSvg) {
        const qrBox = document.createElement('div');
        qrBox.className = 'qr-box';
        qrBox.innerHTML = activeInvite.qrSvg;
        inviteBox.append(qrBox);
      }

      const metaCol = document.createElement('div');
      metaCol.className = 'pairing-invite-meta';

      const topInfo = document.createElement('div');
      topInfo.className = 'history-meta';
      const modeBadge = document.createElement('span');
      modeBadge.className = 'badge badge-accent';
      modeBadge.textContent = activeInvite.mode === 'relay' ? '互联网跨网邀请' : '局域网直连邀请';
      const addrSpan = document.createElement('span');
      addrSpan.textContent = activeInvite.addrs.join(', ');
      topInfo.append(modeBadge, addrSpan);

      const sasRow = document.createElement('div');
      sasRow.className = 'sas-code';
      sasRow.textContent = activeInvite.shortCode;

      const codeInput = document.createElement('input');
      codeInput.type = 'text';
      codeInput.className = 'input';
      codeInput.readOnly = true;
      codeInput.value = activeInvite.inviteCode;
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
        void (isRelay ? cancelRelayPairingInvite() : cancelLanPairingInvite()).then(() => {
          activeInvite = null;
          showNotice('info', '已关闭当前配对邀请窗口');
        });
      });

      btnRow.append(copyInvBtn, cancelInvBtn);
      metaCol.append(topInfo, sasRow, codeInput, btnRow);
      inviteBox.append(metaCol);
      pairCard.append(inviteBox);
    }

    if (nearbyDevices.length > 0) {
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
      pairCard.append(nearBox);
    }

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
    joinPwInput.className = 'input';
    joinPwInput.style.maxWidth = '160px';
    joinPwInput.placeholder = '跨网连接密码（可选）';
    const joinBtn = document.createElement('button');
    joinBtn.type = 'submit';
    joinBtn.className = 'btn btn-primary btn-sm';
    joinBtn.textContent = pairingBusy ? '配对中…' : '验证并加入';
    joinBtn.disabled = !isTauriRuntime() || pairingBusy;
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
      render();
      void joinByPairingCode(raw, joinPwInput.value.trim() || undefined)
        .then(async (updatedGroup) => {
          deviceGroup = updatedGroup;
          activeInvite = null;
          joinInput.value = '';
          joinPwInput.value = '';
          await loadCoreMeta();
          await loadDeviceGroupAndDiag();
          showNotice('success', '双签配对成功，已安全加入同步组');
        })
        .catch((err) => showNotice('error', toErrorMessage(err)))
        .finally(() => {
          pairingBusy = false;
          render();
        });
    });
    pairCard.append(joinForm);
    stack.append(pairCard);

    // 卡片 2.5：并发冲突待审批隔离成员卡片（存在隔离成员时自动出现）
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
              showNotice('info', `已移除隔离设备「${qm.displayName}」`);
            })
            .catch((err) => showNotice('error', toErrorMessage(err)));
        });
        right.append(approveBtn, rejBtn);
        row.append(left, right);
        qList.append(row);
      }
      qCard.append(qTitle, qDesc, qList);
      stack.append(qCard);
    }

    // 卡片 3：平等设备组成员列表（含逐设备实时通道路由徽章）
    const membersCard = document.createElement('section');
    membersCard.className = 'panel-card';
    const membersTitle = document.createElement('h3');
    membersTitle.className = 'panel-title';
    membersTitle.textContent = '同步组设备列表（平等成员模型）';
    const membersDesc = document.createElement('p');
    membersDesc.className = 'panel-desc';
    membersDesc.textContent =
      '组内所有有效设备平等拥有移除与退出权限，每台设备独立择路；退出同步组后本机历史 100% 保留。';

    const memberList = document.createElement('div');
    memberList.className = 'member-list';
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
              showNotice('success', `已移除设备「${member.displayName}」`);
            },
          };
          render();
        });
        right.append(removeBtn);
      }
      row.append(left, right);
      memberList.append(row);
    }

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
          showNotice('success', '已退出设备组并切换到全新单机模式');
        },
      };
      render();
    });

    membersCard.append(membersTitle, membersDesc, memberList, exitBtn);
    stack.append(membersCard);

    // 卡片 4：NAT / P2P 打洞与网络实时诊断面板
    const diagCard = document.createElement('section');
    diagCard.className = 'panel-card';
    const diagHeader = document.createElement('div');
    diagHeader.className = 'panel-header-row';
    const diagTitle = document.createElement('h3');
    diagTitle.className = 'panel-title';
    diagTitle.style.marginBottom = '0';
    diagTitle.textContent = 'NAT 类型与 QUIC P2P 打洞诊断';

    const diagBtns = document.createElement('div');
    diagBtns.className = 'form-row';
    const probeBtn = document.createElement('button');
    probeBtn.type = 'button';
    probeBtn.className = 'btn btn-sm';
    probeBtn.textContent = diagBusy ? '探测中…' : '探测 NAT';
    probeBtn.disabled = !isTauriRuntime() || diagBusy;
    probeBtn.addEventListener('click', () => {
      diagBusy = true;
      render();
      void probeNatNow()
        .then((d) => {
          diagnostics = d;
          showNotice('success', `NAT 探测完成：${formatNatKindLabel(d.natKind)}`);
        })
        .catch((err) => showNotice('error', toErrorMessage(err)))
        .finally(() => {
          diagBusy = false;
          render();
        });
    });

    const punchBtn = document.createElement('button');
    punchBtn.type = 'button';
    punchBtn.className = 'btn btn-sm';
    punchBtn.textContent = '尝试 P2P 打洞';
    punchBtn.disabled = !isTauriRuntime() || diagBusy;
    punchBtn.addEventListener('click', () => {
      diagBusy = true;
      render();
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
          render();
        });
    });
    diagBtns.append(probeBtn, punchBtn);
    diagHeader.append(diagTitle, diagBtns);

    const diagGrid = document.createElement('div');
    diagGrid.className = 'info-grid';
    const diagCells = [
      {
        label: 'NAT 映射类型',
        value: diagnostics ? formatNatKindLabel(diagnostics.natKind) : '—',
      },
      {
        label: '公网映射地址',
        value: diagnostics?.p2pExternalAddr ?? '未观测到',
      },
      {
        label: '本地 UDP / 局域网 TLS 端口',
        value: diagnostics
          ? `${diagnostics.p2pLocalUdpAddr ?? '—'} / :${diagnostics.lanListenPort ?? '—'}`
          : '—',
      },
      {
        label: 'P2P 直连设备 / 打洞统计',
        value: diagnostics
          ? `${diagnostics.p2pConnectedPeers} 台在线（成功 ${diagnostics.p2pPunchSuccesses}/${diagnostics.p2pPunchAttempts}）`
          : '—',
      },
      {
        label: '中转 WS 状态',
        value: diagnostics?.relayWsConnected
          ? '已连接在线'
          : diagnostics?.relayConfigured
            ? '待重连'
            : '未配置',
      },
      {
        label: '本地加密存储总占用',
        value: diagnostics ? formatHumanBytes(diagnostics.cacheUsage.totalBytes) : '—',
      },
    ];
    for (const c of diagCells) {
      const cell = document.createElement('div');
      cell.className = 'info-cell';
      const lbl = document.createElement('div');
      lbl.className = 'info-label';
      lbl.textContent = c.label;
      const val = document.createElement('div');
      val.className = 'info-value';
      val.style.fontSize = '12px';
      val.textContent = c.value;
      cell.append(lbl, val);
      diagGrid.append(cell);
    }
    diagCard.append(diagHeader, diagGrid);
    stack.append(diagCard);

    // 卡片 5：远程自建密文中转服务器配置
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
    urlGroup.append(urlLabel, urlInput);

    const pwGroup = document.createElement('div');
    pwGroup.className = 'form-group';
    const pwLabel = document.createElement('label');
    pwLabel.className = 'form-label';
    pwLabel.textContent = deviceGroup?.hasRelayPassword
      ? '连接密码（已加密保存，留空保持不变）'
      : '连接密码（可选）';
    const pwInput = document.createElement('input');
    pwInput.type = 'password';
    pwInput.className = 'input';
    pwInput.placeholder = deviceGroup?.hasRelayPassword
      ? '输入新密码以覆盖既有密码'
      : '输入自建中转服务访问密码';
    pwGroup.append(pwLabel, pwInput);

    const actionRow = document.createElement('div');
    actionRow.className = 'form-row';

    const saveRelayBtn = document.createElement('button');
    saveRelayBtn.type = 'submit';
    saveRelayBtn.className = 'btn btn-primary btn-sm';
    saveRelayBtn.textContent = '保存并热重连';
    saveRelayBtn.disabled = !isTauriRuntime();
    actionRow.append(saveRelayBtn);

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
    actionRow.append(testRelayBtn);

    if (deviceGroup?.hasRelayPassword) {
      const clearPwBtn = document.createElement('button');
      clearPwBtn.type = 'button';
      clearPwBtn.className = 'btn btn-sm';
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
      actionRow.append(clearPwBtn);
    }

    relayForm.addEventListener('submit', (e) => {
      e.preventDefault();
      void updateDesktopSettings({
        relayServerUrl: urlInput.value.trim(),
        relayPassword: pwInput.value.trim() || undefined,
      })
        .then(async (updated) => {
          settings = updated;
          await loadDeviceGroupAndDiag();
          pwInput.value = '';
          showNotice('success', '已加密保存中转配置并热重载通道与 NAT 探测');
        })
        .catch((err) => showNotice('error', toErrorMessage(err)));
    });

    relayForm.append(urlGroup, pwGroup, actionRow);
    relayCard.append(relayTitle, relayDesc, relayForm);
    stack.append(relayCard);

    return stack;
  }

  /** 渲染设置页内容。 */
  function buildSettingsTab(): HTMLElement {
    const stack = document.createElement('div');
    stack.className = 'section-stack';
    const currentSettings = settings;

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
    themeHint.className = 'panel-desc';
    themeHint.style.margin = '0';
    themeHint.textContent = '浅色、深色或自动跟随系统外观';
    themeInfo.append(themeLbl, themeHint);

    const themeSeg = document.createElement('div');
    themeSeg.className = 'segmented';
    const themeOptions: Array<{ value: ThemeMode; label: string }> = [
      { value: 'system', label: '跟随系统' },
      { value: 'light', label: '浅色' },
      { value: 'dark', label: '深色' },
    ];
    for (const opt of themeOptions) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = `segmented-btn${
        (currentSettings?.theme ?? 'system') === opt.value ? ' active' : ''
      }`;
      btn.textContent = opt.label;
      btn.addEventListener('click', () => {
        applyAppearance(opt.value, currentSettings?.glassEnabled ?? true);
        if (!isTauriRuntime()) {
          return;
        }
        void updateDesktopSettings({ theme: opt.value })
          .then((updated) => {
            settings = updated;
            applyAppearance(updated.theme, updated.glassEnabled);
            render();
          })
          .catch((err) => showNotice('error', toErrorMessage(err)));
      });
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
    glassHint.className = 'panel-desc';
    glassHint.style.margin = '0';
    glassHint.textContent = '统一控制主窗口与快捷浮窗的轻量化毛玻璃层次';
    glassInfo.append(glassLbl, glassHint);

    const glassSwitch = buildSwitch(currentSettings?.glassEnabled ?? true, (nextVal) => {
      applyAppearance(currentSettings?.theme ?? 'system', nextVal);
      if (!isTauriRuntime()) {
        return;
      }
      void updateDesktopSettings({ glassEnabled: nextVal })
        .then((updated) => {
          settings = updated;
          applyAppearance(updated.theme, updated.glassEnabled);
          render();
        })
        .catch((err) => showNotice('error', toErrorMessage(err)));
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
    asHint.className = 'panel-desc';
    asHint.style.margin = '0';
    asHint.textContent = '登录系统后自动以纯 Rust 托盘静默运行（零闲置 WebView，不弹主窗）';
    asInfo.append(asLbl, asHint);
    const asSwitch = buildSwitch(currentSettings?.autoStart ?? false, (nextVal) => {
      if (!isTauriRuntime()) {
        return;
      }
      void updateDesktopSettings({ autoStart: nextVal })
        .then((updated) => {
          settings = updated;
          showNotice('success', updated.autoStart ? '已开启登录静默自启动' : '已关闭登录自启动');
        })
        .catch((err) => showNotice('error', toErrorMessage(err)));
    });
    autoStartRow.append(asInfo, asSwitch);

    const notifyRow = document.createElement('div');
    notifyRow.className = 'setting-row';
    const nfInfo = document.createElement('div');
    const nfLbl = document.createElement('div');
    nfLbl.className = 'form-label';
    nfLbl.textContent = '脱敏系统通知';
    const nfHint = document.createElement('div');
    nfHint.className = 'panel-desc';
    nfHint.style.margin = '0';
    nfHint.textContent = '收到共享文件或设备加入时发送轻量提示（绝不在通知中显示剪贴板正文）';
    nfInfo.append(nfLbl, nfHint);
    const nfSwitch = buildSwitch(currentSettings?.notificationsEnabled ?? true, (nextVal) => {
      if (!isTauriRuntime()) {
        return;
      }
      void updateDesktopSettings({ notificationsEnabled: nextVal })
        .then((updated) => {
          settings = updated;
          render();
        })
        .catch((err) => showNotice('error', toErrorMessage(err)));
    });
    notifyRow.append(nfInfo, nfSwitch);

    const blacklistGroup = document.createElement('div');
    blacklistGroup.className = 'form-group';
    blacklistGroup.style.marginTop = '12px';
    const blLabel = document.createElement('div');
    blLabel.className = 'form-label';
    blLabel.textContent = '应用排除黑名单（除系统隐藏剪贴板自动过滤外，前台为以下应用时不采集）';

    const tagList = document.createElement('div');
    tagList.className = 'tag-list';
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
        const nextList = excludedApps.filter((x) => x !== appName);
        void updateDesktopSettings({ excludedApps: nextList })
          .then((updated) => {
            settings = updated;
            render();
          })
          .catch((err) => showNotice('error', toErrorMessage(err)));
      });
      chip.append(txt, rm);
      tagList.append(chip);
    }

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
      const nextList = [...excludedApps, val];
      void updateDesktopSettings({ excludedApps: nextList })
        .then((updated) => {
          settings = updated;
          blInput.value = '';
          showNotice('success', `已将「${val}」加入排除黑名单并热生效`);
        })
        .catch((err) => showNotice('error', toErrorMessage(err)));
    });
    blacklistGroup.append(blLabel, tagList, blForm);

    privacyCard.append(privacyTitle, autoStartRow, notifyRow, blacklistGroup);
    stack.append(privacyCard);

    // 卡片 3：P2P 打洞、文件传输与本地缓存管理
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
    p2pHint.className = 'panel-desc';
    p2pHint.style.margin = '0';
    p2pHint.textContent = '跨网设备优先经 UDP 打洞直连（支持 500 MiB 流式文件），失败无缝回退密文中转';
    p2pInfo.append(p2pLbl, p2pHint);
    const p2pSwitch = buildSwitch(currentSettings?.p2pEnabled ?? true, (nextVal) => {
      if (!isTauriRuntime()) {
        return;
      }
      void updateDesktopSettings({ p2pEnabled: nextVal })
        .then((updated) => {
          settings = updated;
          showNotice('success', updated.p2pEnabled ? '已启用 QUIC P2P 打洞' : '已关闭 P2P 打洞');
        })
        .catch((err) => showNotice('error', toErrorMessage(err)));
    });
    p2pRow.append(p2pInfo, p2pSwitch);

    const quotaForm = document.createElement('form');
    quotaForm.style.marginTop = '12px';

    const grid3 = document.createElement('div');
    grid3.className = 'form-grid-3';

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
    miInput.value = String(currentSettings?.maxHistoryItems ?? 500);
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
    mdInput.value = String(currentSettings?.maxHistoryDays ?? 30);
    maxDaysGroup.append(mdLbl, mdInput);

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
    adInput.value = String(currentSettings?.autoDownloadRelayFileMb ?? 2);
    autoDlGroup.append(adLbl, adInput);

    grid3.append(maxItemsGroup, maxDaysGroup, autoDlGroup);

    const stunGroup = document.createElement('div');
    stunGroup.className = 'form-group';
    const stunLbl = document.createElement('label');
    stunLbl.className = 'form-label';
    stunLbl.textContent = '备用公共 STUN 服务器（逗号分隔，自建中转内置 UDP STUN 会自动优先）';
    const stunInput = document.createElement('input');
    stunInput.type = 'text';
    stunInput.className = 'input';
    stunInput.value = (currentSettings?.stunServers ?? []).join(', ');
    stunInput.placeholder = 'stun.cloudflare.com:3478, stun.l.google.com:19302';
    stunGroup.append(stunLbl, stunInput);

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
    pruneBtn.textContent = cacheUsage
      ? `立即清理缓存（当前 ${formatHumanBytes(cacheUsage.totalBytes)}）`
      : '立即清理过期历史与缓存';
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

    quotaForm.append(grid3, stunGroup, cacheRow);
    quotaForm.addEventListener('submit', (e) => {
      e.preventDefault();
      const stunList = stunInput.value
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      void updateDesktopSettings({
        maxHistoryItems: Math.max(0, Number(miInput.value) || 0),
        maxHistoryDays: Math.max(0, Number(mdInput.value) || 0),
        autoDownloadRelayFileMb: Math.max(0, Number(adInput.value) || 0),
        stunServers: stunList,
      })
        .then((updated) => {
          settings = updated;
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
    scInput.value = currentSettings?.quickShortcut ?? 'CommandOrControl+Shift+V';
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
          showNotice('success', `全局快捷键已更新为 ${updated.quickShortcut}`);
        })
        .catch((err) => {
          scInput.value = settings?.quickShortcut ?? 'CommandOrControl+Shift+V';
          showNotice('error', toErrorMessage(err));
        });
    });

    const sleepLabel = document.createElement('div');
    sleepLabel.className = 'form-label';
    sleepLabel.style.marginBottom = '8px';
    sleepLabel.textContent = '快捷浮窗隐藏后休眠策略';

    const sleepGrid = document.createElement('div');
    sleepGrid.className = 'sleep-options';
    const activeSleepMode = currentSettings?.sleepMode.mode ?? 'after_idle_secs';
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
      btn.className = `sleep-option${activeSleepMode === preset.key ? ' active' : ''}`;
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
            showNotice('success', `快捷浮窗休眠策略已切换为「${preset.title}」`);
          })
          .catch((err) => showNotice('error', toErrorMessage(err)));
      });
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
    nameInput.value = currentSettings?.deviceName ?? '';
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
          await loadCoreMeta();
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
    pauseHint.className = 'panel-desc';
    pauseHint.style.margin = '0';
    pauseHint.textContent = '暂停期间不记录、不收发剪贴板正文，恢复后不补采暂停期内容';
    pauseInfo.append(pauseLbl, pauseHint);

    const pauseSwitch = buildSwitch(Boolean(summary?.paused), () => {
      void handleTogglePause();
    });
    pauseRow.append(pauseInfo, pauseSwitch);

    generalCard.append(genTitle, nameForm, pauseRow);
    stack.append(generalCard);

    return stack;
  }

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
        render();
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
      render();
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
          metaP.className = 'panel-desc';
          metaP.style.marginTop = '8px';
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
          previewDetail.filesReadyLocally ? '已全部校验落盘到本地密文仓' : '等待从对端或中转按需下载'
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
        void handleCopyCard(target.eventId).then(() => {
          showNotice('success', '已通过串行队列写入系统剪贴板');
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
      render();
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
        render();
      }
    });

    const card = document.createElement('div');
    card.className = 'modal-card';
    card.style.maxWidth = '440px';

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
      render();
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
        render();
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
      render();
      void dialog.onConfirm().catch((err) => showNotice('error', toErrorMessage(err)));
    });
    footer.append(confirmBtn);

    card.append(header, body, footer);
    backdrop.append(card);
    return backdrop;
  }

  /** 全量重绘主窗口结构（原生轻量 DOM，无虚拟 DOM 内存开销）。 */
  function render(): void {
    const activeEl = document.activeElement;
    const restoreSearchFocus =
      activeEl instanceof HTMLInputElement && activeEl.classList.contains('search-box');
    const selectionStart = restoreSearchFocus ? activeEl.selectionStart : null;
    const selectionEnd = restoreSearchFocus ? activeEl.selectionEnd : null;

    container.replaceChildren();

    const shell = document.createElement('div');
    shell.className = 'main-shell';
    shell.append(buildSidebar());

    const workspace = document.createElement('main');
    workspace.className = 'workspace';

    const header = document.createElement('header');
    header.className = 'workspace-header';
    const h1 = document.createElement('h1');
    h1.className = 'workspace-title';
    h1.textContent =
      activeTab === 'history'
        ? '剪贴板与文件历史'
        : activeTab === 'devices'
          ? '设备、P2P 与同步通道'
          : '桌面端设置';

    const headerRight = document.createElement('div');
    headerRight.className = 'history-meta';
    if (summary) {
      const badge = document.createElement('span');
      badge.className = 'badge';
      badge.textContent = formatChannelLabel(summary.channelStatus);
      headerRight.append(badge);
    }
    header.append(h1, headerRight);

    const body = document.createElement('div');
    body.className = 'workspace-body';

    if (!isTauriRuntime()) {
      const previewBanner = document.createElement('div');
      previewBanner.className = 'banner banner-info';
      previewBanner.textContent =
        '当前为纯浏览器静态预览模式；运行 ZClip 桌面应用即可使用本地加密库、P2P 打洞与文件流式共享。';
      body.append(previewBanner);
    }

    if (notice) {
      const banner = document.createElement('div');
      banner.className = `banner banner-${notice.tone}`;
      banner.textContent = notice.text;
      body.append(banner);
    }

    if (activeTab === 'history') {
      body.append(buildHistoryTab());
    } else if (activeTab === 'devices') {
      body.append(buildDevicesTab());
    } else {
      body.append(buildSettingsTab());
    }

    workspace.append(header, body);
    shell.append(workspace);
    container.append(shell);

    if (dragHovering) {
      const overlay = document.createElement('div');
      overlay.className = 'drop-overlay';
      const card = document.createElement('div');
      card.className = 'drop-overlay-card';
      card.textContent = '松手即可流式端到端加密发送文件 / 照片至同步组（直连支持 500 MiB）';
      overlay.append(card);
      container.append(overlay);
    }

    const detailModal = buildDetailModal();
    if (detailModal) {
      container.append(detailModal);
    }
    const confirmModal = buildConfirmModal();
    if (confirmModal) {
      container.append(confirmModal);
    }

    if (restoreSearchFocus) {
      const nextInput = container.querySelector<HTMLInputElement>('.search-box');
      if (nextInput) {
        nextInput.focus();
        if (selectionStart !== null && selectionEnd !== null) {
          nextInput.setSelectionRange(selectionStart, selectionEnd);
        }
      }
    }
  }

  // 订阅后端状态变更、流式文件下载进度与系统原生文件拖拽事件。
  void subscribeStateChanged(() => {
    void refreshCurrentTab();
  });

  void subscribeTransferProgress((progress) => {
    if (progress.done) {
      transferProgressMap.delete(progress.eventId);
      void loadHistory(false);
    } else {
      transferProgressMap.set(progress.eventId, progress);
      render();
    }
  });

  void subscribeFilesDragHover((hovering) => {
    if (dragHovering !== hovering) {
      dragHovering = hovering;
      render();
    }
  });

  void subscribeFilesDropped((paths) => {
    dragHovering = false;
    if (paths.length === 0) {
      render();
      return;
    }
    void sendFiles(paths)
      .then(async (res) => {
        activeTab = 'history';
        await loadCoreMeta();
        await loadHistory(false);
        showNotice('success', `已流式加密发送：${res.previewSummary}`);
      })
      .catch((err) => showNotice('error', toErrorMessage(err)));
  });

  // 首次挂载立即加载首屏数据。
  render();
  void refreshCurrentTab();
}

/** 构造通用简洁拨动开关。 */
function buildSwitch(checked: boolean, onToggle: (next: boolean) => void): HTMLButtonElement {
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.role = 'switch';
  btn.ariaChecked = String(checked);
  btn.className = `switch-btn${checked ? ' on' : ''}`;
  const knob = document.createElement('span');
  knob.className = 'switch-knob';
  btn.append(knob);
  btn.addEventListener('click', () => onToggle(!checked));
  return btn;
}
