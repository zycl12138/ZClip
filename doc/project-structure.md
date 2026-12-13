# ZClip 工程结构与模块接入

更新日期：2026-10-25。行为约束见 [总体架构](architecture.md)，macOS最终设计及后续实现入口见 [doc/mocos](mocos/README.md)，协议和存储见 [详细设计](mocos/design.md)，实际验证范围见 [当前验收](mocos/acceptance.md)。`doc/macos` 保留为兼容符号链接，不维护第二份设计。

## 应用和依赖方向

四个独立入口位于 clients/windows、clients/macos、clients/android、clients/ios。macOS 装配真实核心和原生能力；Windows 已装配真实控制器、原生服务、双引擎 Runner 与构建脚本，完成 2026-11-06 本机 x64 自动验收并持续修复网络与窗口缺陷（真实 Mac 联调、人工交互、Win10 与 ARM64 仍待验收）；Android、iOS 继续使用无业务能力的页面骨架，不载入演示设备或历史。

| 目录 | 实际责任 |
|---|---|
| packages/zclip_core | 纯 Dart 模型、契约、SyncEngine、信任及投递状态机 |
| packages/zclip_platform | 纯 Dart 平台标识，只影响装配和布局 |
| packages/zclip_ui | 可注入控制器的历史、设备、设置、发送弹窗及浮窗正文；支持游标分页、主副窗独立搜索取消、按历史版本抑制无关重搜，以及 Windows 206/66 DIP、Ctrl+Shift+V 和 Segoe UI 参数 |
| packages/zclip_desktop | macOS 与 Windows 共用的桌面主控制器（含并发命令在途计数、O(1) 历史摘要与线性零拷贝任务/成员摘要去重）、浮窗代理、通道服务适配、有界串行复制队列、版本对齐的可见性感知快照同步、平台默认配置和图片缓存预算；不依赖客户端源码 |
| clients/macos/lib/platform | 基于 `zclip_desktop` 装配的 `MacServices`、`MacController` 与 `FloatingController`，注入 macOS 默认配置（`我的 Mac`、`⌘⇧V`、菜单栏提示）并保留旧设置迁移 |
| clients/macos/native | 独立 Swift 包：剪贴板、应用密钥文件、密码运算、支持类型/游标/作用域取消的加密 SQLite、Bonjour/TLS、快捷键事务协调器，以及可内存测试的窗口表面、原生按钮和吸附状态 |
| clients/macos/macos/Runner | 主窗口、菜单栏、全局快捷键两阶段事务、独立浮窗、按可见性同步快照、生命周期和方法通道 |
| clients/windows/lib | Windows 双入口、方法通道适配和真实控制器装配 |
| clients/windows/native | C++17 独立服务库：OpenSSL 密码、Windows ACL 密钥、支持类型/游标/提前取消的加密 SQLite、Win32 剪贴板/WIC、mdns/TLS；含 GoogleTest |
| clients/windows/windows/runner | 双 Flutter 引擎、主/副窗口、托盘、快捷键事务、按可见性同步快照、浮窗吸附和生命周期 |
| server | Go 健康检查及服务骨架，局域网能力不依赖它 |

应用入口注入平台实现，UI 依赖核心模型和控制器边界，具体平台能力实现核心契约。核心不依赖 Flutter、SQLite 或原生网络库。平台枚举不能授予管理员权限。客户端之间不互相依赖。

根目录 Pub workspace 统一解析四个应用与四个共享包（`zclip_core`、`zclip_platform`、`zclip_ui`、`zclip_desktop`），仅保留根 pubspec.lock。原生依赖使用 Swift Package Manager 的 Package.resolved；TLS 证书采用固定 swift-certificates 1.21.0。项目 SDK、缓存和构建位于忽略目录 .tools 与各平台 build，不提交运行资料或密钥。

## 核心入口

- models.dart：内容载荷、事件标识、稳定签名字节、容量和事务变更。
- contracts.dart：LocalStore、CryptoProvider、Transport、PlatformAdapter。
- sync_engine.dart：恢复、设置、本机采集、历史查询及生命周期。
- trust_engine.dart：建组、配对、管理授权、撤销、认证和时序测量。
- delivery_engine.dart：可靠发送、逐目标任务、签名确认、防重放、自动写入和清理。

原有 capture、sync、trust、crypto、storage 和 transport 子目录的说明保留作演进索引；实际实现集中在上述文件，避免为尚未实现的远程能力创建空服务。

## macOS 运行边界

首次启动直接显示历史，单机使用不要求同步组或网络发现。在设备页主动搜索或创建同步配置后才启动首次网络服务；已有组恢复自动发现和连接。

主引擎拥有唯一数据库、剪贴板监听和网络服务，通过 `zclip_desktop` 与 Windows 共享控制器和有界复制队列，并在退出时拒绝新请求、等待已接纳请求落定。原生仅接收轻量元数据维护顶栏与菜单栏，副引擎只使用 zclip/ui 在可见或显式展开时获取增量/最新快照并提交命令，隐藏期间不传输历史与任务大快照；正文按需查询，不启动第二个核心。主窗口关闭只是隐藏；明确退出先停止核心再释放原生服务。

应用使用自己的私有文件自动保管密钥，不访问系统钥匙串。默认数据目录为应用沙盒的 Application Support/ZClip/Local-v1；业务 SQLite 值经过认证加密。密钥目录 0700、文件 0600。完整目录被取得后，不提供额外主密码保护。

所有传输内容先做应用层端到端加密，再进入获批身份绑定的 TLS 1.3 连接。管理身份签发成员授权；安全失败阻断对应设备。任务、历史、去重进度分别保存，历史删除不能破坏有效投递或恢复实时资格。

## 检查和构建

在根目录执行：

```sh
bash scripts/install-flutter.sh
bash scripts/bootstrap.sh
bash scripts/check.sh clients
bash scripts/check-macos-native.sh
bash scripts/build-macos.sh release
bash scripts/check.sh server
```

toolchain.sh 选择项目 SDK、隔离缓存和完整 Xcode 的 DEVELOPER_DIR，不修改全局 shell 配置。纯 Dart 包执行 dart test，Flutter 界面执行 flutter test；Swift 包执行 swift test。单元测试采用内存替身，不访问数据库；系统功能另行实际运行验收。

## 后续能力边界

Android、iOS 的平台能力、移动分享和 iOS 扩展尚未接入；Windows 已接入本机与局域网原生能力，但仍待真机人工交互、Win10/ARM64 及真实跨端验收。Go 的健康检查只表示服务可响应，认证、信令、P2P、中转、密文队列和服务存储仍为预留目录，没有业务表或虚构成功实现。

后续所有内容路径均须保持应用层端到端加密。通道迁移保留事件身份和补发属性，服务器确认不能代替目标签名保存回执。当前 macOS 仅使用局域网，真实双机和多显示器验收尚需对应硬件；模拟测试不能替代这些验收。

自维护注释和方法文档使用中文，工具管理文件、第三方脚本、标准标识符、版权和工具识别标记保持原样，范围见根目录贡献指南。
