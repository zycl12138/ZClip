import 'package:flutter/material.dart';
import 'package:zclip_desktop/zclip_desktop.dart';
import 'package:zclip_platform/zclip_platform.dart';
import 'package:zclip_ui/zclip_ui.dart';

import 'platform/windows_services.dart';

/// 装配并启动 Windows 主窗口和唯一业务核心。
void main() {
  WidgetsFlutterBinding.ensureInitialized();
  configureDesktopImageBudget();
  // 错误诊断不展开可能包含剪贴板正文的控件树。
  FlutterError.onError = (_) => debugPrint('ZClip 界面发生错误，请检查本机诊断状态。');
  final controller = WindowsController(WindowsServices());
  runApp(ZClipApp(platform: ClientPlatform.windows, controller: controller));
  controller.initialize();
}

/// 为独立浮窗启动纯界面引擎，不创建第二个业务核心。
@pragma('vm:entry-point')
void floatingMain() {
  WidgetsFlutterBinding.ensureInitialized();
  configureDesktopImageBudget();
  FlutterError.onError = (_) => debugPrint('ZClip 浮窗发生界面错误。');
  final controller = WindowsFloatingController();
  runApp(
    ZClipApp(
      platform: ClientPlatform.windows,
      controller: controller,
      floating: true,
    ),
  );
  controller.initialize();
}
