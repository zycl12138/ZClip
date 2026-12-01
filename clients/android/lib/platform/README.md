# android 平台装配

此目录预留平台适配实现与装配。公共边界见 `packages/zclip_platform`，业务编排进入 `packages/zclip_core`，共享页面进入 `packages/zclip_ui`。

当前没有原生能力实现，不监听剪贴板、不注册快捷键、不执行分享或网络操作。平台标识只用于装配和布局，不授予管理权限。
