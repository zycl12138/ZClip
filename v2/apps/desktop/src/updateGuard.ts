/**
 * 自动更新重启前安全态守护模块（参考 ZMemo updateGuard 设计，适配 ZClip 业务场景）。
 *
 * 在开启「发现新版本时自动更新」时，避免在用户正在编辑备注/设置、核对 6 位配对安全码、
 * 发送内容或进行大文件分片传输的过程中突然重启打断操作。
 */

/** 后端在安全暂缓自动更新时返回的统一错误前缀。 */
export const UPDATE_DEFERRED_PREFIX = 'UPDATE_DEFERRED:';

/** 窗口安全态评估结果。 */
export interface WindowUpdateSafetyResult {
  safe: boolean;
  reason?: string;
}

/** 后端广播的安装前安全态探测载荷。 */
export interface UpdateSafetyProbeEvent {
  requestId: string;
  version: string;
  phase: 'pre-download' | 'pre-install';
}

/** 窗口向后端回传的安全态确认载荷。 */
export interface UpdateSafetyReplyEvent {
  requestId: string;
  windowLabel: string;
  safe: boolean;
  reason?: string;
}

/** 主窗口当前可能被重启打断的活跃操作状态快照。 */
export interface MainWindowUpdateSafetyState {
  /** 是否存在进行中的文件分片传输或下载任务。 */
  hasActiveTransfers: boolean;
  /** 是否正在显示 6 位配对安全码（SAS）人工确认弹窗。 */
  hasPairingConfirmModal: boolean;
  /** 是否已开启尚未结束的局域网/跨网配对邀请窗口。 */
  hasActivePairingInvite: boolean;
  /** 是否打开了发送内容弹窗或确认对话框。 */
  hasInteractiveModal: boolean;
  /** 用户当前是否聚焦在文本输入框/文本域且正在输入内容。 */
  isEditingInput: boolean;
}

/** 评估主窗口当前是否处于可安全自动重启更新的空闲态。 */
export function evaluateMainWindowUpdateSafety(
  state: MainWindowUpdateSafetyState,
): WindowUpdateSafetyResult {
  if (state.hasActiveTransfers) {
    return { safe: false, reason: '存在进行中的加密文件传输，已暂缓自动更新' };
  }
  if (state.hasPairingConfirmModal || state.hasActivePairingInvite) {
    return { safe: false, reason: '正在进行设备配对确认，已暂缓自动更新' };
  }
  if (state.hasInteractiveModal) {
    return { safe: false, reason: '当前存在打开的交互弹窗，已暂缓自动更新' };
  }
  if (state.isEditingInput) {
    return { safe: false, reason: '正在输入或编辑内容，已暂缓自动更新' };
  }
  return { safe: true };
}

/** 提取未知错误对象的非空文本消息。 */
function extractErrorText(err: unknown): string {
  if (err instanceof Error && err.message.trim()) {
    return err.message.trim();
  }
  if (typeof err === 'string' && err.trim()) {
    return err.trim();
  }
  return '';
}

/** 判断异常是否属于安全暂缓自动更新（而非真实下载或安装错误）。 */
export function isUpdateDeferredError(err: unknown): boolean {
  return extractErrorText(err).includes(UPDATE_DEFERRED_PREFIX);
}

/** 从暂缓异常中提取面向用户的简洁中文提示。 */
export function formatUpdateDeferredMessage(err: unknown): string {
  const raw = extractErrorText(err);
  const idx = raw.indexOf(UPDATE_DEFERRED_PREFIX);
  if (idx >= 0) {
    const rest = raw.slice(idx + UPDATE_DEFERRED_PREFIX.length).trim();
    if (rest) {
      return rest;
    }
  }
  return '检测到正在进行中的操作，已安全暂缓自动更新';
}
