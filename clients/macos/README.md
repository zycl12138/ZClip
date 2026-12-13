# ZClip · macos

独立 Flutter 应用入口及 macOS 原生工程。Dart 层通过 `packages/zclip_desktop` 共享主控制器、浮窗代理、有界复制队列、图片缓存预算和通道服务适配，注入 macOS 默认配置（`我的 Mac`、`⌘⇧V` 与菜单栏提示）；原生层位于 `native/`（独立 Swift 包）与 `macos/Runner/`（双引擎主/副窗口、菜单栏、全局快捷键两阶段事务、吸附收起与加密存储分页/取消）。

在仓库根目录运行 `flutter pub get`，随后：

```sh
cd clients/macos
flutter run -d macos
```

也可在根目录运行 `bash scripts/run-client.sh macos`、`bash scripts/check.sh clients`、`bash scripts/check-macos-native.sh` 与 `bash scripts/build-macos.sh release`。原生构建需要完整 Xcode 工具链；业务边界、详细设计与当前验收范围见根目录及 `doc/mocos/` 文档。
