#!/usr/bin/env node
// 通过真实 Chrome（CDP）验证原型滑杆的保存时机与重载持久化，不注入业务代码。
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { readFile, mkdtemp, rm } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve, extname, normalize } from 'node:path';

const ROOT = resolve(process.cwd());
const CHROME = '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
const PAGE = '/doc/prototype/macos.html';
const OUT = process.argv.find((a) => a.startsWith('--out='))?.slice(6) ?? '/tmp/prototype-slider-result.json';
const SKIP = process.argv.includes('--skip-mouse-fallback');

if (!existsSync(CHROME)) {
  console.error('缺少 Google Chrome，无法执行浏览器复现。');
  process.exit(2);
}

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
};

/** 启动只读静态服务器，限定在仓库根目录内。 */
function startServer() {
  const server = createServer(async (req, res) => {
    try {
      const pathname = decodeURIComponent(new URL(req.url, 'http://127.0.0.1').pathname);
      const file = normalize(join(ROOT, pathname));
      if (!file.startsWith(ROOT)) {
        res.writeHead(403).end('forbidden');
        return;
      }
      const body = await readFile(file);
      res.writeHead(200, { 'content-type': MIME[extname(file)] ?? 'application/octet-stream' });
      res.end(body);
    } catch {
      res.writeHead(404).end('not found');
    }
  });
  return new Promise((resolveServer) => {
    server.listen(0, '127.0.0.1', () => resolveServer(server));
  });
}

/** 轮询 HTTP 接口直到 DevTools 就绪。 */
async function waitJson(url, timeout = 10000) {
  const start = Date.now();
  while (Date.now() - start < timeout) {
    try {
      const response = await fetch(url);
      if (response.ok) return await response.json();
    } catch {}
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`等待 ${url} 超时`);
}

/** 极简 CDP 客户端，只实现本轮需要的命令与事件。 */
class Cdp {
  constructor(url) {
    this.ws = new WebSocket(url);
    this.nextId = 1;
    this.pending = new Map();
    this.events = new Map();
  }

  /** 建立连接并消费消息。 */
  async open() {
    await new Promise((resolveOpen, reject) => {
      this.ws.addEventListener('open', resolveOpen, { once: true });
      this.ws.addEventListener('error', reject, { once: true });
    });
    this.ws.addEventListener('message', (event) => {
      const message = JSON.parse(event.data);
      if (message.id) {
        const waiting = this.pending.get(message.id);
        if (!waiting) return;
        this.pending.delete(message.id);
        message.error ? waiting.reject(new Error(message.error.message)) : waiting.resolve(message.result);
        return;
      }
      const listeners = this.events.get(message.method) ?? [];
      for (const listener of listeners) listener(message.params);
    });
  }

  /** 发送 CDP 命令并等待结果。 */
  send(method, params = {}) {
    const id = this.nextId++;
    return new Promise((resolveSend, reject) => {
      this.pending.set(id, { resolve: resolveSend, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  /** 关闭连接。 */
  close() {
    this.ws.close();
  }
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** 运行一次浏览器验收，返回逐场景结果。 */
async function run() {
  const server = await startServer();
  const pageUrl = `http://127.0.0.1:${server.address().port}${PAGE}`;
  const profile = await mkdtemp(join(tmpdir(), 'zclip-chrome-'));
  const debugPort = 9300 + Math.floor(Math.random() * 500);
  const chrome = spawn(
    CHROME,
    [
      '--headless=new',
      '--disable-gpu',
      '--no-first-run',
      '--no-default-browser-check',
      '--disable-extensions',
      '--disable-background-networking',
      '--mute-audio',
      '--window-size=1400,1000',
      `--remote-debugging-port=${debugPort}`,
      `--user-data-dir=${profile}`,
      'about:blank',
    ],
    { stdio: 'ignore' },
  );

  const cleanup = async () => {
    try { chrome.kill('SIGTERM'); } catch {}
    await new Promise((done) => {
      if (chrome.exitCode !== null) return done();
      chrome.once('exit', done);
      setTimeout(done, 3000);
    });
    await new Promise((r) => server.close(r));
    for (let attempt = 0; attempt < 5; attempt++) {
      try {
        await rm(profile, { recursive: true, force: true });
        break;
      } catch {
        await sleep(200);
      }
    }
  };

  try {
    const targets = await waitJson(`http://127.0.0.1:${debugPort}/json/list`);
    const page = targets.find((t) => t.type === 'page');
    if (!page) throw new Error('未找到可用的浏览器页面');
    const cdp = new Cdp(page.webSocketDebuggerUrl);
    await cdp.open();
    await cdp.send('Page.enable');
    await cdp.send('Runtime.enable');

    /** 执行页面表达式并按值返回。 */
    const evaluate = async (expression) => {
      const result = await cdp.send('Runtime.evaluate', {
        expression,
        returnByValue: true,
        awaitPromise: true,
      });
      if (result.exceptionDetails) {
        const detail =
          result.exceptionDetails.exception?.description ??
          result.exceptionDetails.text ??
          '页面脚本执行失败';
        throw new Error(detail);
      }
      return result.result.value;
    };

    /** 轮询页面条件，直到成立或超时。 */
    const waitFor = async (expression, timeout = 8000) => {
      const start = Date.now();
      while (Date.now() - start < timeout) {
        try {
          if (await evaluate(expression)) return;
        } catch {}
        await sleep(50);
      }
      throw new Error(`等待页面条件超时：${expression}`);
    };

    const ready = async () => {
      await waitFor(`document.readyState === 'complete' && typeof state !== 'undefined'`);
    };

    await cdp.send('Page.navigate', { url: pageUrl });
    await ready();

    // 捕获 console 错误用于证据留档。
    const consoleErrors = [];
    await cdp.send('Log.enable');
    cdp.events.set('Log.entryAdded', [
      (entry) => {
        if (entry.entry.level === 'error') consoleErrors.push(entry.entry.text);
      },
    ]);

    /** 重新加载并打开设置页。 */
    const reset = async () => {
      await evaluate(
        `localStorage.removeItem('zclip-prototype-mainWindowTranslucency');` +
          `localStorage.removeItem('zclip-prototype-floatingWindowTranslucency');`,
      );
      await cdp.send('Page.reload', { ignoreCache: true });
      await ready();
      await waitFor(`!!document.querySelector('[data-action="navigate"][data-view="settings"]')`);
      await evaluate(
        `document.querySelector('[data-action="navigate"][data-view="settings"]').click()`,
      );
      await waitFor(`!!document.querySelector('[data-slider="mainWindowTranslucency"]')`);
    };

    const focusSlider = (key) =>
      evaluate(`document.querySelector('[data-slider="${key}"]').focus()`);

    const pressKey = async (key, code, vk) => {
      await cdp.send('Input.dispatchKeyEvent', {
        type: 'keyDown',
        key,
        code,
        windowsVirtualKeyCode: vk,
        nativeVirtualKeyCode: vk,
      });
      await cdp.send('Input.dispatchKeyEvent', {
        type: 'keyUp',
        key,
        code,
        windowsVirtualKeyCode: vk,
        nativeVirtualKeyCode: vk,
      });
    };

    const arrowLeft = () => pressKey('ArrowLeft', 'ArrowLeft', 37);

    const snapshot = () =>
      evaluate(`({
        main: state.mainWindowTranslucency,
        floating: state.floatingWindowTranslucency,
        storedMain: localStorage.getItem('zclip-prototype-mainWindowTranslucency'),
        storedFloating: localStorage.getItem('zclip-prototype-floatingWindowTranslucency')
      })`);

    const cases = [];

    // F-C 主场景：两条滑杆在 200ms 内先后键盘调节。
    await reset();
    await focusSlider('mainWindowTranslucency');
    await arrowLeft();
    await sleep(45);
    await focusSlider('floatingWindowTranslucency');
    await arrowLeft();
    await sleep(320);
    const beforeReload = await snapshot();
    await cdp.send('Page.reload', { ignoreCache: true });
    await ready();
    await evaluate(
      `document.querySelector('[data-action="navigate"][data-view="settings"]').click()`,
    );
    await waitFor(`!!document.querySelector('[data-slider="mainWindowTranslucency"]')`);
    const afterReload = await snapshot();
    cases.push({
      case_id: 'main-then-floating-within-200ms',
      expected: { beforeReload: [99, 99], afterReload: [99, 99] },
      observed: {
        beforeReload: [beforeReload.main, beforeReload.floating],
        afterReload: [afterReload.main, afterReload.floating],
        stored: [beforeReload.storedMain, beforeReload.storedFloating],
      },
      status:
        beforeReload.main === 99 &&
        beforeReload.floating === 99 &&
        afterReload.main === 99 &&
        afterReload.floating === 99
          ? 'pass'
          : 'fail',
    });

    // 反向顺序：先快捷列表，再主窗口。
    await reset();
    await focusSlider('floatingWindowTranslucency');
    await arrowLeft();
    await sleep(45);
    await focusSlider('mainWindowTranslucency');
    await arrowLeft();
    await sleep(320);
    const reverseBefore = await snapshot();
    await cdp.send('Page.reload', { ignoreCache: true });
    await ready();
    await evaluate(
      `document.querySelector('[data-action="navigate"][data-view="settings"]').click()`,
    );
    await waitFor(`!!document.querySelector('[data-slider="mainWindowTranslucency"]')`);
    const reverseAfter = await snapshot();
    cases.push({
      case_id: 'floating-then-main-within-200ms',
      expected: { beforeReload: [99, 99], afterReload: [99, 99] },
      observed: {
        beforeReload: [reverseBefore.main, reverseBefore.floating],
        afterReload: [reverseAfter.main, reverseAfter.floating],
        stored: [reverseBefore.storedMain, reverseBefore.storedFloating],
      },
      status:
        reverseBefore.main === 99 &&
        reverseBefore.floating === 99 &&
        reverseAfter.main === 99 &&
        reverseAfter.floating === 99
          ? 'pass'
          : 'fail',
    });

    // 同一字段连续三次方向键，只应保存最终值。
    await reset();
    await focusSlider('mainWindowTranslucency');
    for (let i = 0; i < 3; i++) {
      await arrowLeft();
      await sleep(60);
    }
    await sleep(320);
    const repeated = await snapshot();
    cases.push({
      case_id: 'same-field-repeated-keys',
      expected: { main: 97, storedMain: '97' },
      observed: {
        main: repeated.main,
        storedMain: repeated.storedMain,
        floating: repeated.floating,
        storedFloating: repeated.storedFloating,
      },
      status:
        repeated.main === 97 &&
        repeated.storedMain === '97' &&
        repeated.floating === 100 &&
        repeated.storedFloating === null
          ? 'pass'
          : 'fail',
    });

    if (!SKIP) {
      // 有效指针拖动后立即键盘调节：键盘值必须等到 200ms 防抖后才保存。
      await reset();
      await evaluate(
        `document.querySelector('[data-slider="mainWindowTranslucency"]').scrollIntoView({block:'center'})`,
      );
      await sleep(100);
      const rect = await evaluate(
        `(()=>{const r=document.querySelector('[data-slider="mainWindowTranslucency"]').getBoundingClientRect();return {x:r.x,y:r.y,w:r.width,h:r.height};})()`,
      );
      const y = Math.round(rect.y + rect.h / 2);
      const startX = Math.round(rect.x + rect.w * 0.85);
      const endX = Math.round(startX - rect.w * 0.2);
      await cdp.send('Input.dispatchMouseEvent', {
        type: 'mousePressed',
        x: startX,
        y,
        button: 'left',
        buttons: 1,
        clickCount: 1,
      });
      await cdp.send('Input.dispatchMouseEvent', {
        type: 'mouseMoved',
        x: endX,
        y,
        button: 'left',
        buttons: 1,
      });
      await cdp.send('Input.dispatchMouseEvent', {
        type: 'mouseReleased',
        x: endX,
        y,
        button: 'left',
        buttons: 0,
        clickCount: 1,
      });
      const afterMouse = await snapshot();
      await focusSlider('mainWindowTranslucency');
      await arrowLeft();
      await sleep(90);
      const duringDebounce = await snapshot();
      await sleep(260);
      const afterDebounce = await snapshot();
      cases.push({
        case_id: 'mouse-then-keyboard-debounce',
        expected: {
          storedImmediatelyAfterKey: String(afterMouse.main),
          storedAfterDebounce: String(afterMouse.main - 1),
        },
        observed: {
          afterMouseMain: afterMouse.main,
          duringDebounceStored: duringDebounce.storedMain,
          afterDebounceStored: afterDebounce.storedMain,
        },
        status:
          duringDebounce.storedMain === String(afterMouse.main) &&
          afterDebounce.storedMain === String(afterMouse.main - 1) &&
          afterDebounce.main === afterMouse.main - 1
            ? 'pass'
            : 'fail',
      });

      // 有效指针取消：恢复按下前的显示，不持久化拖动值。
      await reset();
      await evaluate(
        `window.__zclipTestPointerId=null;` +
          `document.addEventListener('pointerdown',e=>{if(e.target.dataset?.slider)window.__zclipTestPointerId=e.pointerId;},{capture:true,once:true});`,
      );
      await evaluate(
        `document.querySelector('[data-slider="mainWindowTranslucency"]').scrollIntoView({block:'center'})`,
      );
      await sleep(100);
      const rectCancel = await evaluate(
        `(()=>{const r=document.querySelector('[data-slider="mainWindowTranslucency"]').getBoundingClientRect();return {x:r.x,y:r.y,w:r.width,h:r.height};})()`,
      );
      const cancelY = Math.round(rectCancel.y + rectCancel.h / 2);
      const cancelStart = Math.round(rectCancel.x + rectCancel.w * 0.85);
      const cancelEnd = Math.round(cancelStart - rectCancel.w * 0.2);
      await cdp.send('Input.dispatchMouseEvent', {
        type: 'mousePressed',
        x: cancelStart,
        y: cancelY,
        button: 'left',
        buttons: 1,
        clickCount: 1,
      });
      await cdp.send('Input.dispatchMouseEvent', {
        type: 'mouseMoved',
        x: cancelEnd,
        y: cancelY,
        button: 'left',
        buttons: 1,
      });
      await evaluate(
        `document.querySelector('[data-slider="mainWindowTranslucency"]').dispatchEvent(new PointerEvent('pointercancel',{pointerId:window.__zclipTestPointerId,bubbles:true}))`,
      );
      await cdp.send('Input.dispatchMouseEvent', {
        type: 'mouseReleased',
        x: cancelEnd,
        y: cancelY,
        button: 'left',
        buttons: 0,
        clickCount: 1,
      });
      await sleep(300);
      const cancelled = await snapshot();
      const cancelDisplay = await evaluate(
        `document.querySelector('[data-slider="mainWindowTranslucency"]').value`,
      );
      cases.push({
        case_id: 'pointer-cancel-restores-previous',
        expected: { value: 100, display: '100', stored: 'null or 100' },
        observed: {
          value: cancelled.main,
          display: cancelDisplay,
          stored: cancelled.storedMain,
        },
        status:
          cancelled.main === 100 &&
          cancelDisplay === '100' &&
          (cancelled.storedMain === null || cancelled.storedMain === '100')
            ? 'pass'
            : 'fail',
      });

      // 无效按钮：右键抬起后立即键盘调节仍遵守键盘防抖。
      await reset();
      await evaluate(
        `document.querySelector('[data-slider="floatingWindowTranslucency"]').scrollIntoView({block:'center'})`,
      );
      await sleep(100);
      const rect2 = await evaluate(
        `(()=>{const r=document.querySelector('[data-slider="floatingWindowTranslucency"]').getBoundingClientRect();return {x:r.x,y:r.y,w:r.width,h:r.height};})()`,
      );
      const y2 = Math.round(rect2.y + rect2.h / 2);
      const x2 = Math.round(rect2.x + rect2.w * 0.5);
      await cdp.send('Input.dispatchMouseEvent', {
        type: 'mousePressed',
        x: x2,
        y: y2,
        button: 'right',
        buttons: 2,
        clickCount: 1,
      });
      await cdp.send('Input.dispatchMouseEvent', {
        type: 'mouseReleased',
        x: x2,
        y: y2,
        button: 'right',
        buttons: 0,
        clickCount: 1,
      });
      await focusSlider('floatingWindowTranslucency');
      await arrowLeft();
      await sleep(90);
      const rightDuring = await snapshot();
      await sleep(260);
      const rightAfter = await snapshot();
      cases.push({
        case_id: 'secondary-button-then-keyboard-debounce',
        expected: { storedAt90ms: null, storedAfterDebounce: '99' },
        observed: {
          storedAt90ms: rightDuring.storedFloating,
          storedAfterDebounce: rightAfter.storedFloating,
          value: rightAfter.floating,
        },
        status:
          rightDuring.storedFloating === null &&
          rightAfter.storedFloating === '99' &&
          rightAfter.floating === 99
            ? 'pass'
            : 'fail',
      });
    }

    cdp.close();
    return {
      tool: 'Google Chrome headless + CDP',
      page: pageUrl,
      chrome_version: (await waitJson(`http://127.0.0.1:${debugPort}/json/version`)).Browser,
      console_errors: consoleErrors,
      cases,
      status: cases.every((item) => item.status === 'pass') ? 'pass' : 'fail',
    };
  } finally {
    await cleanup();
  }
}

run()
  .then(async (result) => {
    const body = JSON.stringify({ generated_at: new Date().toISOString(), ...result }, null, 2);
    await import('node:fs/promises').then((fs) => fs.writeFile(OUT, body + '\n'));
    console.log(body);
    process.exit(result.status === 'pass' ? 0 : 1);
  })
  .catch((error) => {
    console.error(error.stack ?? error);
    process.exit(2);
  });
