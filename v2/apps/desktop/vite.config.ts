import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vite';

const rootDir = fileURLToPath(new URL('.', import.meta.url));
const pkg = JSON.parse(readFileSync(resolve(rootDir, 'package.json'), 'utf-8')) as {
  version?: string;
};

/** 编译期打包进前端的单条版本更新日志结构。 */
interface BundledReleaseNote {
  version: string;
  date: string | null;
  body: string;
}

/** 从仓库根目录 CHANGELOG.md 提取最近若干个版本的面向用户更新说明（构建期零运行时磁盘开销）。 */
function loadBundledReleaseNotes(maxEntries = 5): BundledReleaseNote[] {
  const changelogPath = resolve(rootDir, '../../../CHANGELOG.md');
  if (!existsSync(changelogPath)) {
    return [];
  }
  try {
    const raw = readFileSync(changelogPath, 'utf-8').replace(/\r\n?/g, '\n');
    const headingRe = /^##\s+\[([^\]]+)\](?:\s*-\s*([^\n]+))?[ \t]*$/gm;
    const matches: Array<{
      version: string;
      date: string | null;
      start: number;
      bodyStart: number;
    }> = [];
    let m: RegExpExecArray | null;
    while ((m = headingRe.exec(raw)) !== null) {
      matches.push({
        version: m[1].trim().replace(/^v/i, ''),
        date: m[2] ? m[2].trim() : null,
        start: m.index,
        bodyStart: m.index + m[0].length,
      });
    }
    const out: BundledReleaseNote[] = [];
    for (let i = 0; i < matches.length && out.length < maxEntries; i += 1) {
      const cur = matches[i];
      const end = i + 1 < matches.length ? matches[i + 1].start : raw.length;
      const body = raw.slice(cur.bodyStart, end).trim();
      if (!cur.version || !body) {
        continue;
      }
      out.push({
        version: cur.version,
        date: cur.date,
        body,
      });
    }
    return out;
  } catch {
    return [];
  }
}

/**
 * ZClip v2 桌面端 Vite 6 构建配置。
 * 保持零重型框架依赖与紧凑产物输出，并在编译期注入版本号与最近更新亮点，适配 Tauri 2 本地资源加载协议。
 */
export default defineConfig({
  base: './',
  define: {
    __APP_VERSION__: JSON.stringify(pkg.version ?? '0.0.0'),
    __RELEASE_NOTES__: JSON.stringify(loadBundledReleaseNotes(5)),
  },
  clearScreen: false,
  server: {
    port: 1420,
    strictPort: true,
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    target: 'es2022',
    minify: 'esbuild',
    sourcemap: false,
  },
});
