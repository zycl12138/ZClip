/**
 * ZClip v2 桌面端前端入口模块。
 *
 * 负责加载外观主题与毛玻璃开关，按 URL Hash 路由至主窗口（`#/main`）或快捷浮窗（`#/quick`），
 * 并在视图切换或页面卸载时主动释放全部事件监听与定时器，杜绝内存泄漏。
 */
import './styles.css';
import { getDesktopSettings, isTauriRuntime, type ThemeMode } from './api';
import { mountMainView } from './views/mainView';
import { mountQuickView } from './views/quickView';

/** 将主题模式与毛玻璃总开关应用到文档根节点。 */
export function applyAppearance(theme: ThemeMode, glassEnabled: boolean): void {
  const root = document.documentElement;
  root.setAttribute('data-theme', theme);
  root.setAttribute('data-glass', glassEnabled ? 'true' : 'false');
}

/** 启动并挂载当前窗口对应的轻量原生 DOM 视图。 */
async function bootstrap(): Promise<void> {
  const container = document.getElementById('app');
  if (!container) {
    return;
  }

  // 启动时读取持久化外观设置；纯浏览器预览时保持默认跟随系统与毛玻璃开启。
  if (isTauriRuntime()) {
    try {
      const settings = await getDesktopSettings();
      applyAppearance(settings.theme, settings.glassEnabled);
    } catch {
      applyAppearance('system', true);
    }
  } else {
    applyAppearance('system', true);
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
    if (hash.startsWith('#/quick')) {
      currentTeardown = mountQuickView(container, applyAppearance);
    } else {
      currentTeardown = mountMainView(container, applyAppearance);
    }
  };

  mountByHash();
  window.addEventListener('hashchange', mountByHash);
  window.addEventListener('beforeunload', teardownCurrentView);
}

void bootstrap();
