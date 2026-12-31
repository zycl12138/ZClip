/** Vite 构建期注入的当前应用版本号（与 package.json / tauri.conf.json 同步）。 */
declare const __APP_VERSION__: string;

/** Vite 构建期从仓库根目录 CHANGELOG.md 提取的最近版本更新说明数组。 */
declare const __RELEASE_NOTES__: ReadonlyArray<{
  version: string;
  date: string | null;
  body: string;
}>;
