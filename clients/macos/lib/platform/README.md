# macos 平台装配

此目录复用 `packages/zclip_desktop` 共享桌面运行时，为 macOS 装配 `MacServices`（`zclip/native` 与 `zclip/events` 通道适配）、`MacController`（注入 `DesktopDefaults.macos()` 默认名称、快捷键与菜单栏提示）和 `FloatingController`（纯代理副引擎），并透出共享 `CopyRequestQueue`。

公共平台枚举见 `packages/zclip_platform`，纯 Dart 业务编排见 `packages/zclip_core`，共享界面见 `packages/zclip_ui`，具体原生实现由 `clients/macos/native` 与 `clients/macos/macos/Runner` 承接。平台标识只用于装配和布局，不授予管理权限。
