# ZClip · Windows

Windows 独立 Flutter 应用、C++17 原生服务库和双引擎 Runner。

## 组成

- `lib/main.dart`：主入口 `main` 与副入口 `floatingMain`；两个入口共享同一 `zclip/ui` 通道，副引擎不创建第二个业务核心。
- `lib/platform/windows_services.dart`：把 `zclip/native` 方法通道和 `zclip/events` 事件通道适配为共享核心契约。
- `packages/zclip_desktop`：与 macOS 共用的主控制器、浮窗代理、有界复制队列、可见性感知快照同步、平台默认名称/快捷键和图片缓存预算。
- `native/`：OpenSSL 密码、Windows ACL 私有密钥、加密 SQLite、Win32 剪贴板/WIC、mdns + TLS 1.3 和 GoogleTest。
- `windows/runner/`：主/副 Flutter 引擎、16 DIP 圆角窗口、原生顶部栏、托盘、快捷键事务、单实例和浮窗吸附/收起。

## 构建

Windows 10 1809+、Flutter 3.47.7、Visual Studio 2022 Desktop C++ 和 Windows SDK。依赖由 `vcpkg.json` 固定，使用 `windows-static-md`。

```powershell
cd <repo>
.\scripts\bootstrap-windows.ps1
. .\.tools\windows-env.ps1
.\scripts\check-windows.ps1
.\scripts\check-windows-native.ps1
.\scripts\run-windows.ps1
```

Release ZIP：

```powershell
.\scripts\build-windows.ps1 -Architecture x64 -Mode release
.\scripts\verify-windows-release.ps1 -Architecture x64
```

ARM64 必须在 Windows ARM64 环境原生构建，不能用 x64 仿真冒充。

## 当前状态

- Dart/Flutter 层已接入真实控制器、Windows 平台适配和原生通道测试。
- 原生 C++ 与 Runner 源码已写入，但本机为 macOS，尚未在 Windows 编译或运行。
- 水滴外壳与逐窗背景通透度已接入源码和本地状态机测试；Snap Layout、真实 ACL/WAL/剪贴板/TLS/跨端和资源验收仍未验证。
- 完整边界见 [Windows 验收状态](../../doc/windows/acceptance.md)，产品与设计见 [Windows 文档](../../doc/windows/README.md)。

不要在源码、日志或发行包中写入剪贴板明文、私钥、完整核对码或配对凭据。
