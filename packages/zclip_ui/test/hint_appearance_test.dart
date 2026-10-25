import 'dart:math' as math;

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:zclip_ui/src/business/hint.dart';

/// 提示外观使用内存窗口与虚拟时间，验证主题可读性及实际边界。
void main() {
  for (final brightness in Brightness.values) {
    testWidgets('帮助标签随 $brightness 外观显示，小字对比度保持充足', (tester) async {
      final hints = HintController();
      await tester.pumpWidget(
        MaterialApp(
          theme: ThemeData(brightness: brightness),
          home: HintHost(
            controller: hints,
            child: const Scaffold(body: SizedBox.expand()),
          ),
        ),
      );
      hints.hoverMouse(
        Object(),
        '复制到本机',
        const Offset(50, 50),
        const Size(800, 600),
      );
      await tester.pump(const Duration(milliseconds: 510));
      final text = find.text('复制到本机');
      final box = tester.widget<Container>(
        find.ancestor(of: text, matching: find.byType(Container)).first,
      );
      final background = (box.decoration! as BoxDecoration).color!;
      final foreground = tester.widget<Text>(text).style!.color!;
      final dark = brightness == Brightness.dark;
      expect(
        background.computeLuminance(),
        dark ? lessThan(0.2) : greaterThan(0.8),
      );
      final lightest = math.max(
        background.computeLuminance(),
        foreground.computeLuminance(),
      );
      final darkest = math.min(
        background.computeLuminance(),
        foreground.computeLuminance(),
      );
      expect((lightest + 0.05) / (darkest + 0.05), greaterThan(7));
      await tester.pumpWidget(const SizedBox());
      hints.dispose();
    });
  }

  testWidgets('紧凑帮助标签的描边与阴影不改变长说明的避让边界', (tester) async {
    tester.view.physicalSize = const Size(320, 300);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final hints = HintController();
    final message = List.filled(70, '说明').join();
    await tester.pumpWidget(
      MaterialApp(
        home: HintHost(
          controller: hints,
          child: const Scaffold(body: SizedBox.expand()),
        ),
      ),
    );
    hints.hoverMouse(
      Object(),
      message,
      const Offset(316, 296),
      const Size(320, 300),
    );
    await tester.pump(const Duration(milliseconds: 510));
    final box = find
        .ancestor(of: find.text(message), matching: find.byType(Container))
        .first;
    final rect = tester.getRect(box);
    expect(rect.left, greaterThanOrEqualTo(8));
    expect(rect.top, greaterThanOrEqualTo(8));
    expect(rect.right, lessThanOrEqualTo(312));
    expect(rect.bottom, lessThanOrEqualTo(292));
    expect(rect.width, lessThanOrEqualTo(280));
    expect(tester.takeException(), isNull);
    await tester.pumpWidget(const SizedBox());
    hints.dispose();
  });
}
