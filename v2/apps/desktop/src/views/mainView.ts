/**
 * ZClip v2 主窗口视图模块（`#/main`）。
 *
 * 包含左侧简洁导航栏（历史 / 设备 / 设置 + 底部同步状态点与暂停开关）及三大核心业务页：
 * - 历史页：类型筛选胶囊、200ms 防抖搜索、单击串行复制反馈、按需详情预览弹窗、删除不冒泡与游标翻页；
 * - 设备页：本机信息与脱敏设备 ID、通道徽章、平等成员管理（移除/退组）与远程自建中转配置表单；
 * - 设置页：浅/深/跟随系统主题、毛玻璃总开关、全局快捷键回滚保护、智能休眠策略与同步开关。
 */
import {
  addDemoItem,
  cancelLanPairingInvite,
  clearHistory,
  copyHistoryItem,
  createLanPairingInvite,
  deleteHistoryItem,
  exitDeviceGroup,
  formatChannelLabel,
  formatContentKindLabel,
  formatTimestamp,
  getDesktopSettings,
  getDeviceGroupInfo,
  getHistoryDetail,
  getRuntimeSummary,
  isTauriRuntime,
  joinByPairingCode,
  listNearbyDevices,
  queryHistory,
  removeGroupMember,
  setSyncPaused,
  subscribeStateChanged,
  testRelayConnection,
  toErrorMessage,
  toggleQuickWindow,
  triggerSyncNow,
  updateDesktopSettings,
  type ContentKind,
  type DesktopSettingsView,
  type DeviceGroupInfoDto,
  type HistoryCursorDto,
  type HistoryDetailDto,
  type HistorySummaryDto,
  type LanPairingInviteDto,
  type NearbyDeviceDto,
  type QuickWindowSleepMode,
  type RuntimeSummaryDto,
  type ThemeMode,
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

  // 历史页独立状态
  let filterKind: ContentKind | null = null;
  let keyword = '';
  let historyItems: HistorySummaryDto[] = [];
  let nextCursor: HistoryCursorDto | null = null;
  let historyLoading = false;
  let copiedEventId: string | null = null;
  let copiedTimer: number | null = null;
  let searchDebounceTimer: number | null = null;
  let searchSeq = 0;

  // 详情弹窗与二次确认弹窗状态
  let previewDetail: HistoryDetailDto | null = null;
  let previewLoading = false;
  let confirmDialog: {
    title: string;
    message: string;
    confirmLabel: string;
    onConfirm: () => Promise<void>;
  } | null = null;

  // 设备页配对状态
  let activeInvite: LanPairingInviteDto | null = null;
  let nearbyDevices: NearbyDeviceDto[] = [];
  let pairingBusy = false;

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
    }, 3600);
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

  /** 按当前筛选条件与游标加载历史列表（`append = false` 时重置第一页）。 */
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
        cursor: append ? nextCursor : null,
        limit: 30,
      });
      // 丢弃过期搜索回调，避免慢查询覆盖最新关键字结果。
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

  /** 加载设备组详情。 */
  async function loadDeviceGroup(): Promise<void> {
    if (!isTauriRuntime()) {
      return;
    }
    try {
      deviceGroup = await getDeviceGroupInfo();
      render();
    } catch (err) {
      showNotice('error', toErrorMessage(err));
    }
  }

  /** 刷新当前激活标签页所需数据。 */
  async function refreshCurrentTab(): Promise<void> {
    await loadCoreMeta();
    if (activeTab === 'history') {
      await loadHistory(false);
    } else if (activeTab === 'devices') {
      await loadDeviceGroup();
    } else {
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

    // 筛选胶囊 + 防抖关键字搜索 + 清空操作
    const toolbar = document.createElement('div');
    toolbar.className = 'toolbar';

    const pillGroup = document.createElement('div');
    pillGroup.className = 'pill-group';
    const kinds: Array<{ value: ContentKind | null; label: string }> = [
      { value: null, label: '全部' },
      { value: 'text', label: '文本' },
      { value: 'link', label: '链接' },
      { value: 'image_png', label: '图片' },
    ];
    for (const k of kinds) {
      const pill = document.createElement('button');
      pill.type = 'button';
      pill.className = `pill${filterKind === k.value ? ' active' : ''}`;
      pill.textContent = k.label;
      pill.addEventListener('click', () => {
        filterKind = k.value;
        void loadHistory(false);
      });
      pillGroup.append(pill);
    }

    const searchInput = document.createElement('input');
    searchInput.type = 'search';
    searchInput.className = 'input search-box';
    searchInput.placeholder = '搜索历史内容（自动防抖）…';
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

    const clearBtn = document.createElement('button');
    clearBtn.type = 'button';
    clearBtn.className = 'btn btn-danger btn-sm';
    clearBtn.textContent = '清空历史';
    clearBtn.disabled = !isTauriRuntime() || historyItems.length === 0;
    clearBtn.addEventListener('click', () => {
      confirmDialog = {
        title: '确认清空本地历史？',
        message: '此操作会清除本机全部剪贴板历史记录，不会影响设备组配对关系与安全状态。',
        confirmLabel: '确认清空',
        onConfirm: async () => {
          const cleared = await clearHistory();
          historyItems = [];
          nextCursor = null;
          await loadCoreMeta();
          showNotice('success', `已清空 ${cleared} 条历史记录`);
        },
      };
      render();
    });

    toolbar.append(pillGroup, searchInput, clearBtn);
    frag.append(toolbar);

    // 单机试用：手动添加演示剪贴板条目栏（在未接入原生剪贴板监听前方便体验与验收）
    const composer = document.createElement('form');
    composer.className = 'demo-composer';
    const demoInput = document.createElement('input');
    demoInput.type = 'text';
    demoInput.className = 'input';
    demoInput.placeholder = '单机体验：输入文本或 https:// 链接后回车添加测试条目';
    const addTextBtn = document.createElement('button');
    addTextBtn.type = 'submit';
    addTextBtn.className = 'btn btn-sm';
    addTextBtn.textContent = '添加条目';
    addTextBtn.disabled = !isTauriRuntime();

    const addImgBtn = document.createElement('button');
    addImgBtn.type = 'button';
    addImgBtn.className = 'btn btn-sm';
    addImgBtn.textContent = '+ 演示图片';
    addImgBtn.disabled = !isTauriRuntime();
    addImgBtn.addEventListener('click', () => {
      void addDemoItem({ kind: 'image_png' })
        .then(async () => {
          await loadCoreMeta();
          await loadHistory(false);
          showNotice('success', '已添加演示 PNG 图片条目');
        })
        .catch((err) => showNotice('error', toErrorMessage(err)));
    });

    composer.addEventListener('submit', (e) => {
      e.preventDefault();
      const val = demoInput.value.trim();
      if (!val) {
        return;
      }
      void addDemoItem({ text: val })
        .then(async () => {
          demoInput.value = '';
          await loadCoreMeta();
          await loadHistory(false);
        })
        .catch((err) => showNotice('error', toErrorMessage(err)));
    });

    composer.append(demoInput, addTextBtn, addImgBtn);
    frag.append(composer);

    // 历史卡片列表
    if (historyItems.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'empty-state';
      empty.textContent = historyLoading
        ? '正在加密检索本地历史…'
        : keyword.trim()
          ? '没有匹配当前筛选条件的历史记录'
          : '暂无剪贴板历史记录，可在上方添加测试条目或复制内容体验。';
      frag.append(empty);
      return frag;
    }

    const list = document.createElement('div');
    list.className = 'history-list';

    for (const item of historyItems) {
      const isCopied = copiedEventId === item.eventId;
      const card = document.createElement('article');
      card.className = `history-card${isCopied ? ' copied' : ''}`;
      card.title = '单击复制该条目';
      card.addEventListener('click', () => {
        void handleCopyCard(item.eventId);
      });

      const topRow = document.createElement('div');
      topRow.className = 'history-card-top';

      const meta = document.createElement('div');
      meta.className = 'history-meta';

      const kindBadge = document.createElement('span');
      kindBadge.className = 'badge';
      kindBadge.textContent = formatContentKindLabel(item.kind);
      meta.append(kindBadge);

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

      const previewBtn = document.createElement('button');
      previewBtn.type = 'button';
      previewBtn.className = 'btn btn-ghost btn-sm';
      previewBtn.textContent = '预览';
      // 阻止事件冒泡，点击预览绝不误触整卡复制。
      previewBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        void handleOpenPreview(item.eventId);
      });

      const deleteBtn = document.createElement('button');
      deleteBtn.type = 'button';
      deleteBtn.className = 'btn btn-ghost btn-sm';
      deleteBtn.textContent = '删除';
      // 阻止事件冒泡，点击删除绝不误触整卡复制。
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
    localTitle.textContent = '本机身份与同步通道';

    const channelBadge = document.createElement('span');
    const channelStatus = deviceGroup?.channelStatus ?? 'local_only';
    channelBadge.className = `badge ${
      channelStatus === 'local_only' ? 'badge-warning' : 'badge-success'
    }`;
    channelBadge.textContent = formatChannelLabel(channelStatus);
    localHeader.append(localTitle, channelBadge);

    const localDesc = document.createElement('p');
    localDesc.className = 'panel-desc';
    localDesc.textContent =
      '每台设备独立持有 Ed25519/X25519 私钥，全路径保持应用层端到端加密；单机模式下可直接零配置使用。';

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

    // 卡片 1.5：无账号局域网配对（生成邀请码 / 粘贴加入 / 附近设备扫描）
    const pairCard = document.createElement('section');
    pairCard.className = 'panel-card';
    const pairHeader = document.createElement('div');
    pairHeader.className = 'panel-header-row';
    const pairTitle = document.createElement('h3');
    pairTitle.className = 'panel-title';
    pairTitle.style.marginBottom = '0';
    pairTitle.textContent = '添加设备（局域网 TLS 1.3 双签配对）';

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
      '任一设备点击“生成局域网邀请码”，另一台设备粘贴邀请码即可经端到端加密双签加入同一设备组（邀请码 5 分钟内单次有效）。';

    const inviteRow = document.createElement('div');
    inviteRow.className = 'form-row';
    inviteRow.style.marginBottom = '12px';

    const genInviteBtn = document.createElement('button');
    genInviteBtn.type = 'button';
    genInviteBtn.className = 'btn btn-primary btn-sm';
    genInviteBtn.textContent = activeInvite ? '重新生成邀请码' : '生成局域网邀请码';
    genInviteBtn.disabled = !isTauriRuntime() || pairingBusy;
    genInviteBtn.addEventListener('click', () => {
      void createLanPairingInvite()
        .then((inv) => {
          activeInvite = inv;
          showNotice('success', `已开启配对窗口，6 位核对码：${inv.shortCode}`);
        })
        .catch((err) => showNotice('error', toErrorMessage(err)));
    });
    inviteRow.append(genInviteBtn);

    if (activeInvite) {
      const copyInvBtn = document.createElement('button');
      copyInvBtn.type = 'button';
      copyInvBtn.className = 'btn btn-sm';
      copyInvBtn.textContent = '复制完整邀请码';
      copyInvBtn.addEventListener('click', () => {
        if (!activeInvite) {
          return;
        }
        void navigator.clipboard
          ?.writeText(activeInvite.inviteCode)
          .then(() => showNotice('success', '邀请码已复制，请粘贴到另一台设备的加入框'))
          .catch(() => showNotice('info', '请手动全选下方邀请码复制'));
      });

      const cancelInvBtn = document.createElement('button');
      cancelInvBtn.type = 'button';
      cancelInvBtn.className = 'btn btn-ghost btn-sm';
      cancelInvBtn.textContent = '取消邀请';
      cancelInvBtn.addEventListener('click', () => {
        void cancelLanPairingInvite().then(() => {
          activeInvite = null;
          showNotice('info', '已关闭当前局域网配对窗口');
        });
      });
      inviteRow.append(copyInvBtn, cancelInvBtn);
    }

    const scanBtn = document.createElement('button');
    scanBtn.type = 'button';
    scanBtn.className = 'btn btn-sm';
    scanBtn.textContent = '刷新附近设备';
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
    inviteRow.append(scanBtn);
    pairCard.append(pairHeader, pairDesc, inviteRow);

    if (activeInvite) {
      const inviteBox = document.createElement('div');
      inviteBox.className = 'form-group';
      inviteBox.style.padding = '10px 12px';
      inviteBox.style.borderRadius = '8px';
      inviteBox.style.border = '1px solid var(--border-subtle)';
      inviteBox.style.background = 'var(--surface-elevated)';

      const codeMeta = document.createElement('div');
      codeMeta.className = 'form-label';
      codeMeta.textContent = `6 位核对码：${activeInvite.shortCode}  ·  监听地址：${activeInvite.addrs.join(', ')}`;

      const codeInput = document.createElement('input');
      codeInput.type = 'text';
      codeInput.className = 'input';
      codeInput.readOnly = true;
      codeInput.value = activeInvite.inviteCode;
      codeInput.addEventListener('focus', () => codeInput.select());

      inviteBox.append(codeMeta, codeInput);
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
        row.textContent = `设备指纹 ${dev.deviceFingerprint}  ·  ${dev.addresses.join(', ')}`;
        nearBox.append(row);
      }
      pairCard.append(nearBox);
    }

    const joinForm = document.createElement('form');
    joinForm.className = 'form-group';
    const joinLabel = document.createElement('label');
    joinLabel.className = 'form-label';
    joinLabel.textContent = '加入已有设备组（粘贴对方生成的 zclip-lan://... 邀请码）';
    const joinRow = document.createElement('div');
    joinRow.className = 'form-row';
    const joinInput = document.createElement('input');
    joinInput.type = 'text';
    joinInput.className = 'input';
    joinInput.placeholder = '粘贴 zclip-lan://... 邀请码';
    const joinBtn = document.createElement('button');
    joinBtn.type = 'submit';
    joinBtn.className = 'btn btn-primary btn-sm';
    joinBtn.textContent = pairingBusy ? '配对中…' : '验证并加入';
    joinBtn.disabled = !isTauriRuntime() || pairingBusy;
    joinRow.append(joinInput, joinBtn);
    joinForm.append(joinLabel, joinRow);
    joinForm.addEventListener('submit', (e) => {
      e.preventDefault();
      const raw = joinInput.value.trim();
      if (!raw) {
        showNotice('error', '请先粘贴对方生成的局域网邀请码');
        return;
      }
      pairingBusy = true;
      render();
      void joinByPairingCode(raw)
        .then(async (updatedGroup) => {
          deviceGroup = updatedGroup;
          activeInvite = null;
          joinInput.value = '';
          await loadCoreMeta();
          showNotice('success', '局域网双签配对成功，已加入同步组');
        })
        .catch((err) => showNotice('error', toErrorMessage(err)))
        .finally(() => {
          pairingBusy = false;
          render();
        });
    });
    pairCard.append(joinForm);
    stack.append(pairCard);

    // 卡片 2：平等设备组成员列表
    const membersCard = document.createElement('section');
    membersCard.className = 'panel-card';
    const membersTitle = document.createElement('h3');
    membersTitle.className = 'panel-title';
    membersTitle.textContent = '同步组设备列表（平等成员模型）';
    const membersDesc = document.createElement('p');
    membersDesc.className = 'panel-desc';
    membersDesc.textContent =
      '组内所有有效设备平等拥有移除与退出权限；退出同步组后本机历史记录 100% 保留。';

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
      if (member.isSelf) {
        const selfBadge = document.createElement('span');
        selfBadge.className = 'badge badge-accent';
        selfBadge.textContent = '本机';
        right.append(selfBadge);
      } else {
        const removeBtn = document.createElement('button');
        removeBtn.type = 'button';
        removeBtn.className = 'btn btn-danger btn-sm';
        removeBtn.textContent = '移除设备';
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

    // 卡片 3：远程自建中转服务器配置
    const relayCard = document.createElement('section');
    relayCard.className = 'panel-card';
    const relayTitle = document.createElement('h3');
    relayTitle.className = 'panel-title';
    relayTitle.textContent = '远程自建密文中转服务器（可选）';
    const relayDesc = document.createElement('p');
    relayDesc.className = 'panel-desc';
    relayDesc.textContent =
      '局域网直连不依赖服务器；如需跨网同步可配置自建中转地址与访问密码（加密保存，绝不写明文日志）。';

    const relayForm = document.createElement('form');

    const urlGroup = document.createElement('div');
    urlGroup.className = 'form-group';
    const urlLabel = document.createElement('label');
    urlLabel.className = 'form-label';
    urlLabel.textContent = '中转服务器地址';
    const urlInput = document.createElement('input');
    urlInput.type = 'text';
    urlInput.className = 'input';
    urlInput.placeholder = '例如 https://relay.example.com（留空则仅用局域网）';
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
            deviceGroup = await getDeviceGroupInfo();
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
          deviceGroup = await getDeviceGroupInfo();
          pwInput.value = '';
          showNotice('success', '已加密保存远程中转配置');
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

    // 卡片 1：外观与毛玻璃（第一版减法原则：不做逐窗通透度滑杆）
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

    // 卡片 2：快捷浮窗、快捷键与智能休眠策略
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
    scInput.placeholder = '例如 CommandOrControl+Shift+V';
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

    // 卡片 3：设备名称与同步开关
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

  /** 构建单纵向滚动详情预览弹窗。 */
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
          metaP.style.marginTop = '10px';
          metaP.textContent = `尺寸：${previewDetail.imageWidth} × ${previewDetail.imageHeight} 像素`;
          body.append(metaP);
        }
      } else {
        const pre = document.createElement('pre');
        pre.className = 'detail-text';
        pre.textContent = previewDetail.text ?? '';
        body.append(pre);
      }
    }

    const footer = document.createElement('div');
    footer.className = 'modal-footer';
    if (previewDetail) {
      const targetId = previewDetail.eventId;
      const copyBtn = document.createElement('button');
      copyBtn.type = 'button';
      copyBtn.className = 'btn btn-primary btn-sm';
      copyBtn.textContent = '复制到剪贴板';
      copyBtn.addEventListener('click', () => {
        void handleCopyCard(targetId).then(() => {
          showNotice('success', '已通过串行队列复制到剪贴板');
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

  /** 构建内联二次确认弹窗（避免原生 confirm 破坏桌面质感）。 */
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
    card.style.maxWidth = '420px';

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
    const confirmBtn = document.createElement('button');
    confirmBtn.type = 'button';
    confirmBtn.className = 'btn btn-danger btn-sm';
    confirmBtn.textContent = dialog.confirmLabel;
    confirmBtn.addEventListener('click', () => {
      confirmDialog = null;
      render();
      void dialog.onConfirm().catch((err) => showNotice('error', toErrorMessage(err)));
    });
    footer.append(cancelBtn, confirmBtn);

    card.append(header, body, footer);
    backdrop.append(card);
    return backdrop;
  }

  /** 全量重绘主窗口结构（原生轻量 DOM，无虚拟 DOM 内存开销）。 */
  function render(): void {
    // 保留搜索框聚焦与光标位置，避免防抖输入时失焦。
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
      activeTab === 'history' ? '剪贴板历史' : activeTab === 'devices' ? '设备与同步通道' : '桌面端设置';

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
        '当前为纯浏览器静态预览模式；运行 ZClip 桌面应用即可连接本地加密数据库与全局快捷键。';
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

  // 订阅后端轻量状态变更通知（例如托盘切换暂停、快捷浮窗修改固定态等）。
  void subscribeStateChanged(() => {
    void refreshCurrentTab();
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
