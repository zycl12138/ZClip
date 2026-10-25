# ZClip · android

独立 Flutter 应用入口，仅包含 android 平台原生工程。主入口装配共享 `ZClipApp`，当前只提供剪贴板、设备、设置页面骨架和会话内主题切换。

在仓库根目录运行 `flutter pub get`，随后：

```sh
cd clients/android
flutter run -d <设备 ID>
```

移动设备 ID 可通过 `flutter devices` 查看。原生构建需要对应系统工具链；此目录不实现同步、配对、加密、SQLite 或系统分享。桌面托盘常驻与浮窗尚未接入。业务状态和能力矩阵见根目录文档。
