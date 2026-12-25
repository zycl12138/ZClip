/**
 * ZClip v2 桌面端前端入口模块。
 *
 * 负责加载外观主题与毛玻璃开关，并按 URL Hash 路由至主窗口（`#/main`）或快捷浮窗（`#/quick`）。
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

  const mountByHash = (): void => {
    container.replaceChildren();
    const hash = window.location.hash.toLowerCase();
    if (hash.startsWith('#/quick')) {
      mountQuickView(container, applyAppearance);
    } else {
      mountMainView(container, applyAppearance);
    }
  };

  mountByHash();
  window.addEventListener('hashchange', mountByHash);
}

void bootstrap();
