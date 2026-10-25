import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:zclip_platform/zclip_platform.dart';
import 'package:zclip_ui/zclip_ui.dart';

/// 验证共享外壳在四端的导航、主题选择和公共页面布局。
void main() {
  for (final platform in ClientPlatform.values) {
    testWidgets('${platform.name} 默认进入剪贴板并支持导航和全部主题', (tester) async {
      final width = switch (platform) {
        ClientPlatform.windows => 1100.0,
        ClientPlatform.macos => 700.0,
        ClientPlatform.android => 320.0,
        ClientPlatform.ios => 390.0,
      };
      tester.view.devicePixelRatio = 1;
      tester.view.physicalSize = Size(width, 800);
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      await tester.pumpWidget(ZClipApp(platform: platform));
      await tester.pumpAndSettle();

      expect(find.text('本地历史尚未接入'), findsOneWidget);
      expect(find.text(platform.displayName), findsOneWidget);
      expect(
        find.byType(NavigationRail),
        platform.isDesktop ? findsOneWidget : findsNothing,
      );
      expect(
        find.byType(NavigationBar),
        platform.isDesktop ? findsNothing : findsOneWidget,
      );

      await tester.tap(find.text('设备').last);
      await tester.pumpAndSettle();
      expect(find.text('设备管理尚未接入'), findsOneWidget);

      await tester.tap(find.text('设置').last);
      await tester.pumpAndSettle();
      expect(find.text('界面主题'), findsOneWidget);

      for (final selection in {
        '深色': ThemeMode.dark,
        '浅色': ThemeMode.light,
        '跟随系统': ThemeMode.system,
      }.entries) {
        await tester.tap(find.text(selection.key));
        await tester.pumpAndSettle();
        expect(
          tester.widget<MaterialApp>(find.byType(MaterialApp)).themeMode,
          selection.value,
        );
        final selectedChip = tester.widget<ChoiceChip>(
          find.widgetWithText(ChoiceChip, selection.key),
        );
        expect(selectedChip.selected, isTrue);
        expect(find.text('界面主题'), findsOneWidget);
      }

      await tester.tap(find.text('剪贴板').last);
      await tester.pumpAndSettle();
      expect(find.text('本地历史尚未接入'), findsOneWidget);
      expect(tester.takeException(), isNull);
    });
  }

  testWidgets('窄屏设置页能滚动到全部主题且无布局溢出', (tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(320, 400);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    await tester.pumpWidget(const ZClipApp(platform: ClientPlatform.android));
    await tester.pumpAndSettle();
    await tester.tap(find.text('设置').last);
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.text('深色'));
    await tester.tap(find.text('深色'));
    await tester.pumpAndSettle();
    expect(
      tester.widget<MaterialApp>(find.byType(MaterialApp)).themeMode,
      ThemeMode.dark,
    );
    expect(tester.takeException(), isNull);
  });
}
