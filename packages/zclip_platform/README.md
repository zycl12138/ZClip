# zclip_platform

平台标识与平台适配公共边界，保持纯 Dart，不依赖 Flutter。当前只实现 `ClientPlatform`，用于应用装配和布局选择，不代表实际系统能力，不决定管理角色或设备授权。原生插件、Flutter 方法通道等实现放在对应客户端的适配层。

| 目录 | 后续职责 |
|---|---|
| `lib/src/clipboard` | 剪贴板读写、变化监听、同步写入来源标记 |
| `lib/src/desktop` | 托盘/菜单栏、全局快捷键、独立浮窗与显示器工作区 |
| `lib/src/sharing` | Android 分享与 iOS 分享扩展接入边界 |
| `lib/src/lifecycle` | 前后台状态与桌面常驻生命周期 |
| `lib/src/secure_storage` | 系统安全存储与受控密钥访问 |

各客户端的 `lib/platform` 放置其平台装配和实现；原生代码保留在对应原生工程。待能力验证后再决定插件与方法通道，不以空实现报告操作成功。
