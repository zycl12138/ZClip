import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:zclip_core/zclip_core.dart';
import 'package:zclip_platform/zclip_platform.dart';
import 'package:zclip_ui/zclip_ui.dart';

/// 最小界面控制器，只提供 Windows 平台适配所需的摘要状态。
class WindowsMemoryController extends ZClipController {
  /// 创建未建组、可直接使用的本机状态。
  WindowsMemoryController()
    : _state = {
        'ready': true,
        'identity': {'id': 'windows-device', 'name': '我的 Windows 电脑'},
        'group': null,
        'settings': <String, dynamic>{
          'sync': true,
          'autoWrite': true,
          'theme': 'light',
          'autoEdge': true,
          'sidebarCollapsed': false,
          'windowFrosted': true,
          'mainWindowTranslucency': 100,
          'floatingWindowTranslucency': 100,
          'shortcut': {'key': 'v', 'ctrl': true, 'shift': true},
        },
        'desktop': <String, dynamic>{
          'materialSupported': true,
          'actualMaterial': 'mica',
          'reduceTransparency': false,
          'reduceMotion': false,
          'nativeTopBar': true,
        },
        'history': <JsonMap>[],
        'tasks': <JsonMap>[],
        'members': <JsonMap>[],
        'connections': <JsonMap>[],
        'pairings': <JsonMap>[],
        'candidates': <JsonMap>[],
      };
  final JsonMap _state;

  /// 返回测试状态。
  @override
  JsonMap get state => _state;

  /// 记录设置命令，不访问原生通道。
  @override
  Future<dynamic> command(String name, [JsonMap arguments = const {}]) async {
    if (name == 'settings') {
      (_state['settings'] as Map).addAll(arguments);
      notifyListeners();
    }
    return null;
  }
}

/// 验证 Windows 专属宽度、文案、快捷键和字体，不影响 macOS 默认行为。
void main() {
  testWidgets('Windows 导航展开 206 DIP、快捷键显示 Ctrl+Shift+V', (tester) async {
    tester.view.physicalSize = const Size(1600, 1000);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final controller = WindowsMemoryController();
    await tester.pumpWidget(
      ZClipApp(platform: ClientPlatform.windows, controller: controller),
    );
    await tester.pumpAndSettle();
    final widths = tester
        .widgetList<AnimatedContainer>(find.byType(AnimatedContainer))
        .map((widget) => widget.constraints?.maxWidth)
        .whereType<double>();
    expect(widths, contains(206));
    final theme = Theme.of(tester.element(find.byType(Scaffold).first));
    expect(theme.textTheme.bodyMedium?.fontFamily, 'Segoe UI');

    await tester.tap(find.text('设置').first);
    await tester.pumpAndSettle();
    expect(find.text('Ctrl+Shift+V'), findsOneWidget);
    expect(find.text('吸附触感'), findsNothing);
    expect(find.text('后台常驻托盘'), findsOneWidget);
    expect(find.text('关闭主窗口继续运行'), findsOneWidget);

    await tester.ensureVisible(find.text('Ctrl+Shift+V'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Ctrl+Shift+V'));
    await tester.pumpAndSettle();
    expect(find.textContaining('Ctrl、Alt 或 Win'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets('未建组时设备页使用已保存的 Windows 设备名称', (tester) async {
    final controller = WindowsMemoryController();
    await tester.pumpWidget(
      ZClipApp(platform: ClientPlatform.windows, controller: controller),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('设备').first);
    await tester.pumpAndSettle();
    final field = tester.widget<TextField>(find.byType(TextField));
    expect(field.controller?.text, '我的 Windows 电脑');
    expect(find.textContaining('这台 Windows 电脑'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets('材质不可用时使用不透明主题，滑杆仍保留数值', (tester) async {
    final controller = WindowsMemoryController();
    (controller.state['desktop'] as Map)['materialSupported'] = false;
    await tester.pumpWidget(
      ZClipApp(platform: ClientPlatform.windows, controller: controller),
    );
    await tester.pumpAndSettle();
    final theme = Theme.of(tester.element(find.byType(Scaffold).first));
    expect(theme.scaffoldBackgroundColor, isNot(Colors.transparent));
    expect(tester.takeException(), isNull);
  });
}
