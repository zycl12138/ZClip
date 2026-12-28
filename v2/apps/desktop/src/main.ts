/**
 * ZClip v2 桌面端前端入口模块。
 *
 * 负责加载宿主平台标识、外观主题、毛玻璃总开关与独立窗口背景通透度，
 * 按 URL Hash 路由至主窗口（`#/main`）或单窗吸附快捷抽屉（`#/quick`），
 * 并在视图切换或页面卸载时主动释放全部事件监听与定时器，杜绝内存泄漏。
 */
import './styles.css';
import {
  getDesktopSettings,
  getPlatformInfo,
  isTauriRuntime,
  type HostPlatform,
  type ThemeMode,
} from './api';
import { mountMainView } from './views/mainView';
import { mountQuickView } from './views/quickView';

/** 同步主题模式、毛玻璃开关与当前窗口背景通透度（0–100，只调背景遮罩绝不降低文字与图片清晰度）。 */
export type ApplyAppearanceFn = (
  theme: ThemeMode,
  glassEnabled: boolean,
  translucency?: number,
) => void;

/** 将主题模式、毛玻璃开关、通透度遮罩和宿主平台属性写入文档根节点。 */
export function applyAppearance(
  theme: ThemeMode,
  glassEnabled: boolean,
  translucency = 100,
): void {
  const root = document.documentElement;
  const clamped = Math.min(100, Math.max(0, Math.round(translucency)));
  const effectiveGlass = glassEnabled && clamped > 0;
  // 通透度 100% -> 遮罩 0（系统原生毛玻璃最通透）；0% -> 遮罩 1（完全不透明纯色表面）。
  const veilOpacity = effectiveGlass ? (100 - clamped) / 100 : 1;
  root.setAttribute('data-theme', theme);
  root.setAttribute('data-glass', effectiveGlass ? 'true' : 'false');
  root.style.setProperty('--veil-opacity', veilOpacity.toFixed(3));
}

/** 启动并挂载当前窗口对应的轻量原生 DOM 视图。 */
async function bootstrap(): Promise<void> {
  const container = document.getElementById('app');
  if (!container) {
    return;
  }

  const isQuick = window.location.hash.toLowerCase().startsWith('#/quick');
  const platform: HostPlatform = await getPlatformInfo().catch(() => 'macos' as HostPlatform);
  document.documentElement.setAttribute('data-platform', platform);
  document.documentElement.setAttribute('data-window', isQuick ? 'quick' : 'main');
  document.documentElement.setAttribute('data-runtime', isTauriRuntime() ? 'tauri' : 'browser');

  // 启动时读取持久化外观设置；纯浏览器预览时保持默认浅色/跟随系统与毛玻璃开启。
  if (isTauriRuntime()) {
    try {
      const settings = await getDesktopSettings();
      const t = isQuick ? settings.quickWindowTranslucency : settings.mainWindowTranslucency;
      applyAppearance(settings.theme, settings.glassEnabled, t);
    } catch {
      applyAppearance('system', true, 100);
    }
  } else {
    applyAppearance('system', true, 100);
  }

  let currentTeardown: (() => void) | null = null;

  /** 释放当前已挂载视图的资源与事件订阅。 */
  const teardownCurrentView = (): void => {
    if (currentTeardown) {
      currentTeardown();
      currentTeardown = null;
    }
  };

  /** 按当前 Hash 路由重新挂载视图。 */
  const mountByHash = (): void => {
    teardownCurrentView();
    container.replaceChildren();
    const hash = window.location.hash.toLowerCase();
    const nextIsQuick = hash.startsWith('#/quick');
    document.documentElement.setAttribute('data-window', nextIsQuick ? 'quick' : 'main');
    if (nextIsQuick) {
      currentTeardown = mountQuickView(container, platform, applyAppearance);
    } else {
      currentTeardown = mountMainView(container, platform, applyAppearance);
    }
  };

  mountByHash();
  window.addEventListener('hashchange', mountByHash);
  window.addEventListener('beforeunload', teardownCurrentView);
}

void bootstrap();
