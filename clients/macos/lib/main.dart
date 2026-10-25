import 'package:flutter/material.dart';
import 'package:zclip_platform/zclip_platform.dart';
import 'package:zclip_ui/zclip_ui.dart';

import 'platform/macos_services.dart';
import 'runtime_preferences.dart';

/// 装配并启动 macos 客户端的共享应用外壳。
void main() {
  WidgetsFlutterBinding.ensureInitialized();
  configureImageBudget();
  // 错误诊断不展开可能包含剪贴板正文的控件树。
  FlutterError.onError = (_) => debugPrint('ZClip 界面发生错误，请检查本机诊断状态。');
  final controller = MacController(MacServices());
  runApp(ZClipApp(platform: ClientPlatform.macos, controller: controller));
  controller.initialize();
}

/// 为独立浮窗启动纯界面引擎，不创建第二个业务核心。
@pragma('vm:entry-point')
void floatingMain() {
  WidgetsFlutterBinding.ensureInitialized();
  configureImageBudget();
  FlutterError.onError = (_) => debugPrint('ZClip 浮窗发生界面错误。');
  final controller = FloatingController();
  runApp(
    ZClipApp(
      platform: ClientPlatform.macos,
      controller: controller,
      floating: true,
    ),
  );
  controller.initialize();
}
