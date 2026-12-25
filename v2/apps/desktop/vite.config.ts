import { defineConfig } from 'vite';

/**
 * ZClip v2 桌面端 Vite 6 构建配置。
 * 保持零重型框架依赖与紧凑产物输出，适配 Tauri 2 本地资源加载协议。
 */
export default defineConfig({
  base: './',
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
