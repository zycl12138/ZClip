# ZClip

面向个人多设备的剪贴板工具。macOS 已接入本机历史、桌面集成和局域网加密同步实现；Windows 已接入共享桌面运行时、原生服务、双引擎窗口、水滴外壳与通透度实现，并完成 2026-11-06 本机 x64 自动验收与后续 P0/P1 代码缺陷修复（仍待 Windows 真机复检、人工交互、真实 Mac 双机联调与 ARM64 实测）。设计入口分别为 [macOS 文档集](doc/mocos/README.md) 和 [Windows 实现基准](doc/windows/README.md)。共同原则见 [总体架构](doc/architecture.md)。

## 项目结构

```text
clients/
  windows/              Windows 独立 Flutter 应用及原生工程
  macos/                macOS 独立 Flutter 应用及原生工程
  android/              Android 独立 Flutter 应用及原生工程
  ios/                  iOS 独立 Flutter 应用及原生工程
packages/
  zclip_core/           纯 Dart 信任、投递、去重及恢复核心
  zclip_platform/       纯 Dart 平台标识及原生能力适配边界
  zclip_ui/             共享主题、业务三页及独立浮窗
  zclip_desktop/        macOS 与 Windows 共享桌面主控制器、浮窗代理与有界复制队列
server/                Go 服务进程及业务模块边界
scripts/               依赖、检查和开发启动命令
doc/                   架构、原型及工程说明
```

模块职责、依赖方向及接入位置见 [工程结构说明](doc/project-structure.md)。客户端由根目录 Pub workspace 统一解析依赖，提交根目录 `pubspec.lock`；服务端使用独立 Go module。

## 当前能力

- macOS 首次启动直接使用本机历史，无需建组。支持文字、网页链接、PNG 图片采集、搜索、预览、复制、清理和持久设置。
- 菜单栏、全局快捷键、关闭主窗口继续运行、独立快捷浮窗、固定与四边收起已接入原生能力。
- 同步通过设备页手动配置，包含双端核对、管理授权、TLS 1.3、应用层加密、逐目标签名确认、离线补发及防回环。真实双机尚未验收，不能将代码级模拟当成双机通过。
- 应用自行生成并保管本机私有密钥文件，自动解锁，**不访问本机钥匙串**。自动解锁的文件保护边界见详细设计。
- Windows 已接入共享业务壳、真实控制器、原生私钥/ACL、加密 SQLite、变化通知剪贴板、WIC、mDNS/TLS 1.3、双 Flutter 引擎、托盘、快捷键事务、水滴外壳与逐窗通透度分层合成；已在 Win11 x64 完成本机自动验收并继续修复网络、窗口与多屏缺陷，但人工交互、真实 Mac 双向联调、Win10 与 ARM64 尚未验收，具体边界见 [Windows 验收状态](doc/windows/acceptance.md)。
- Android、iOS 保留独立入口、共享页面骨架和主题；没有虚构的平台能力。
- Go 服务能够启动、响应 `GET /healthz` 和优雅退出，健康检查仅表示进程可响应。
- P2P、信令、密文中转、管理身份备份和移动分享尚未实现。

## 开发环境

项目锁定 Flutter **3.47.7**（随附 Dart **3.13.5**）和 Go **1.27.3**。执行 `bash scripts/install-flutter.sh` 恢复项目隔离的 `.tools/flutter` 及缓存；脚本不修改全局 PATH。macOS 原生构建使用完整 Xcode，脚本显式设置 `DEVELOPER_DIR`。

原生运行另需对应工具链：Windows 的 Visual Studio C++ 工具、macOS/iOS 的完整 Xcode、Android SDK/JDK。iOS 真机还需配置签名；仓库不包含签名或配对凭据。

## 启动与检查

在仓库根目录执行：

```sh
# 统一安装客户端与共享包依赖
bash scripts/install-flutter.sh
bash scripts/bootstrap.sh

# 启动对应平台客户端（需要本机支持目标平台）
bash scripts/run-client.sh macos
bash scripts/run-client.sh windows
flutter devices
bash scripts/run-client.sh android -d <设备ID>
bash scripts/run-client.sh ios -d <设备ID>

# 服务端：默认监听 127.0.0.1:8080
bash scripts/run-server.sh
```

另开终端检查服务：

```sh
curl http://127.0.0.1:8080/healthz
```

依赖安装后运行检查：

```sh
bash scripts/check.sh          # 客户端及服务端
bash scripts/check.sh clients  # 格式、分析及按 Dart/Flutter 包类型执行测试
bash scripts/check.sh server   # Go 格式检查、vet、测试及构建
bash scripts/check.sh windows  # 非 Windows 宿主的 PowerShell/PE/MinGW 预检（需 pwsh 与 mingw-w64）
bash scripts/check-macos-native.sh  # 原生纯内存测试
bash scripts/build-macos.sh release # 生成本机运行签名的 ZClip.app
```

Windows 使用独立 PowerShell 入口：

```powershell
.\scripts\bootstrap-windows.ps1
.\scripts\check-windows.ps1
.\scripts\check-windows-native.ps1
.\scripts\build-windows.ps1 -Architecture x64 -Mode release
```

客户端也可在对应应用目录直接运行 `flutter run`；Go 的 `go run`、`go test`、`go build` 需在 `server` 中执行。Docker 开发入口见 [服务端说明](server/README.md)。

## 验证范围

所有单元测试使用模拟仓储、文件、网络、剪贴板和时钟，不访问数据库。原生 Swift 包测试使用真实密码库及公开向量。macOS 的本机实际运行、Release 构建和待验证项目分别记录在 [当前验收状态](doc/mocos/acceptance.md)，使用、配对与故障说明见 [使用手册](doc/mocos/usage.md)。旧 `doc/macos` 路径保留兼容符号链接，不单独维护副本。

自维护源码及注释使用中文；工具管理文件、第三方脚本、标准标识符和版权声明保持原样，具体范围见 [贡献指南](AGENTS.md)。Linux CI 执行 Dart/Flutter 与 Go 代码检查，不替代原生、跨设备或安全验收。
