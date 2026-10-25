import 'dart:async';

import 'package:flutter/gestures.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:zclip_core/zclip_core.dart';
import 'package:zclip_platform/zclip_platform.dart';
import 'package:zclip_ui/zclip_ui.dart';

import 'business_test.dart' as fixtures;

/// 首次 settings 保存保持等待，后续保存立即完成；用于跨绘制帧验证保存态。
class PausedSettingsController extends fixtures.MemoryController {
  /// 放行第一次设置保存的信号。
  final Completer<void> firstSaveGate = Completer<void>();

  /// 是否已经拦截第一次设置保存。
  bool firstSaveStarted = false;

  /// 拦截第一次设置保存，其余命令沿用内存替身。
  @override
  Future<dynamic> command(String name, [JsonMap arguments = const {}]) async {
    if (name == 'settings' && !firstSaveStarted) {
      firstSaveStarted = true;
      await firstSaveGate.future;
    }
    return super.command(name, arguments);
  }
}

/// 第一次设置保存跨帧后失败，用于验证失败恢复与后续键盘调节。
class PausedFailureController extends PausedSettingsController {
  /// 放行后让第一次设置保存失败，第二次及以后正常完成。
  @override
  Future<dynamic> command(String name, [JsonMap arguments = const {}]) async {
    if (name == 'settings' && !firstSaveStarted) {
      firstSaveStarted = true;
      await firstSaveGate.future;
      throw const ZClipException('settings', '模拟保存失败');
    }
    return super.command(name, arguments);
  }
}

/// 打开设置页并把目标滑杆滚动到可见区域。
Future<Finder> openSlider(
  WidgetTester tester,
  fixtures.MemoryController controller, {
  required int index,
}) async {
  tester.view.devicePixelRatio = 1;
  tester.view.physicalSize = const Size(1160, 1000);
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);
  await tester.pumpWidget(
    ZClipApp(platform: ClientPlatform.macos, controller: controller),
  );
  await tester.pumpAndSettle();
  await tester.tap(find.text('设置').first);
  await tester.pumpAndSettle();
  final slider = find.byType(Slider).at(index);
  await tester.ensureVisible(slider);
  await tester.pumpAndSettle();
  return slider;
}

/// 取得滑杆内部真实键盘焦点节点。
FocusNode sliderFocus(WidgetTester tester, Finder slider) {
  final detector = find
      .descendant(of: slider, matching: find.byType(FocusableActionDetector))
      .first;
  return tester.widget<FocusableActionDetector>(detector).focusNode!;
}

/// 统计 settings 命令次数，不读取数据库。
int settingsCalls(fixtures.MemoryController controller) =>
    controller.calls.where((name) => name == 'settings').length;

/// F-A：次要按钮按下并抬起不得留下拖动状态。
void secondaryButtonScenarios() {
  testWidgets('复检输入：主窗口滑杆右键松开后连续方向键只保存一次', (tester) async {
    final c = fixtures.MemoryController();
    final slider = await openSlider(tester, c, index: 0);
    final secondary = await tester.startGesture(
      tester.getCenter(slider),
      kind: PointerDeviceKind.mouse,
      buttons: kSecondaryMouseButton,
    );
    await secondary.up();
    await tester.pump();
    sliderFocus(tester, slider).requestFocus();
    await tester.pump();
    final before = settingsCalls(c);
    for (var i = 0; i < 4; i++) {
      await tester.sendKeyEvent(LogicalKeyboardKey.arrowLeft);
      await tester.pump(const Duration(milliseconds: 30));
    }
    final during = settingsCalls(c) - before;
    await tester.pump(const Duration(milliseconds: 210));
    await tester.pump();
    final total = settingsCalls(c) - before;
    final value = c.state['settings']['mainWindowTranslucency'];
    await tester.pumpWidget(const SizedBox());
    expect(during, 0, reason: '连续键盘调节期间不得落盘；累计保存=$total');
    expect(total, 1, reason: '停止后只允许一次合并保存；最终值=$value');
    expect(value, 96);
  });

  testWidgets('复检输入：快捷列表滑杆右键松开后连续方向键只保存一次', (tester) async {
    final c = fixtures.MemoryController();
    final slider = await openSlider(tester, c, index: 1);
    final secondary = await tester.startGesture(
      tester.getCenter(slider),
      kind: PointerDeviceKind.mouse,
      buttons: kSecondaryMouseButton,
    );
    await secondary.up();
    await tester.pump();
    sliderFocus(tester, slider).requestFocus();
    await tester.pump();
    final before = settingsCalls(c);
    for (var i = 0; i < 4; i++) {
      await tester.sendKeyEvent(LogicalKeyboardKey.arrowLeft);
      await tester.pump(const Duration(milliseconds: 30));
    }
    final during = settingsCalls(c) - before;
    await tester.pump(const Duration(milliseconds: 210));
    await tester.pump();
    final total = settingsCalls(c) - before;
    final value = c.state['settings']['floatingWindowTranslucency'];
    await tester.pumpWidget(const SizedBox());
    expect(during, 0, reason: '连续键盘调节期间不得落盘；累计保存=$total');
    expect(total, 1, reason: '停止后只允许一次合并保存；最终值=$value');
    expect(value, 96);
  });
}

/// F-B：保存跨过禁用绘制帧后，原键盘用户无需重新定位即可继续调节。
void crossFrameSaveScenarios() {
  testWidgets('复检输入：主窗口滑杆跨帧保存成功后继续方向键到 98', (tester) async {
    final c = PausedSettingsController();
    final slider = await openSlider(tester, c, index: 0);
    final focus = sliderFocus(tester, slider);
    focus.requestFocus();
    await tester.pump();
    await tester.sendKeyEvent(LogicalKeyboardKey.arrowLeft);
    await tester.pump(const Duration(milliseconds: 210));
    await tester.pump(const Duration(milliseconds: 20));
    expect(c.firstSaveStarted, isTrue, reason: '防抖后第一次设置保存应已开始');
    final focusedWhileSaving = focus.hasFocus;
    c.firstSaveGate.complete();
    await tester.pumpAndSettle();
    final focusedAfterSave = focus.hasFocus;
    await tester.sendKeyEvent(LogicalKeyboardKey.arrowLeft);
    await tester.pump(const Duration(milliseconds: 210));
    await tester.pumpAndSettle();
    final value = c.state['settings']['mainWindowTranslucency'];
    final shown = find.text('$value%').evaluate().isNotEmpty;
    await tester.pumpWidget(const SizedBox());
    expect(
      value,
      98,
      reason:
          '保存期间焦点=$focusedWhileSaving，保存完成后焦点=$focusedAfterSave；'
          '未重新定位时第二次方向键应把 99 调为 98',
    );
    expect(shown, isTrue, reason: '显示值应与最终保存值一致');
  });

  testWidgets('复检输入：快捷列表滑杆跨帧保存成功后继续方向键到 98', (tester) async {
    final c = PausedSettingsController();
    final slider = await openSlider(tester, c, index: 1);
    final focus = sliderFocus(tester, slider);
    focus.requestFocus();
    await tester.pump();
    await tester.sendKeyEvent(LogicalKeyboardKey.arrowLeft);
    await tester.pump(const Duration(milliseconds: 210));
    await tester.pump(const Duration(milliseconds: 20));
    expect(c.firstSaveStarted, isTrue, reason: '防抖后第一次设置保存应已开始');
    final focusedWhileSaving = focus.hasFocus;
    c.firstSaveGate.complete();
    await tester.pumpAndSettle();
    final focusedAfterSave = focus.hasFocus;
    await tester.sendKeyEvent(LogicalKeyboardKey.arrowLeft);
    await tester.pump(const Duration(milliseconds: 210));
    await tester.pumpAndSettle();
    final value = c.state['settings']['floatingWindowTranslucency'];
    final shown = find.text('$value%').evaluate().isNotEmpty;
    await tester.pumpWidget(const SizedBox());
    expect(
      value,
      98,
      reason:
          '保存期间焦点=$focusedWhileSaving，保存完成后焦点=$focusedAfterSave；'
          '未重新定位时第二次方向键应把 99 调为 98',
    );
    expect(shown, isTrue, reason: '显示值应与最终保存值一致');
  });
}

/// CP-A02：无效按钮、取消、离开页面和主按钮拖动都不得遗留拖动状态。
void pointerLifecycleScenarios() {
  testWidgets('复检输入：中键松开后连续方向键只保存一次', (tester) async {
    final c = fixtures.MemoryController();
    final slider = await openSlider(tester, c, index: 0);
    final middle = await tester.startGesture(
      tester.getCenter(slider),
      kind: PointerDeviceKind.mouse,
      buttons: kMiddleMouseButton,
    );
    await middle.up();
    await tester.pump();
    sliderFocus(tester, slider).requestFocus();
    await tester.pump();
    final before = settingsCalls(c);
    for (var i = 0; i < 4; i++) {
      await tester.sendKeyEvent(LogicalKeyboardKey.arrowLeft);
      await tester.pump(const Duration(milliseconds: 30));
    }
    final during = settingsCalls(c) - before;
    await tester.pump(const Duration(milliseconds: 210));
    await tester.pump();
    final total = settingsCalls(c) - before;
    final value = c.state['settings']['mainWindowTranslucency'];
    await tester.pumpWidget(const SizedBox());
    expect(during, 0, reason: '中键不得被视为拖动；累计保存=$total');
    expect(total, 1);
    expect(value, 96);
  });

  testWidgets('复检输入：主按钮拖动期间只预览，松开只保存一次', (tester) async {
    final c = fixtures.MemoryController();
    final slider = await openSlider(tester, c, index: 0);
    final before = settingsCalls(c);
    final gesture = await tester.startGesture(
      tester.getCenter(slider),
      kind: PointerDeviceKind.mouse,
      buttons: kPrimaryMouseButton,
    );
    await gesture.moveBy(const Offset(-40, 0));
    await tester.pump(const Duration(milliseconds: 250));
    expect(settingsCalls(c), before, reason: '按住期间不得保存');
    await gesture.moveBy(const Offset(-20, 0));
    await tester.pump(const Duration(milliseconds: 250));
    expect(settingsCalls(c), before, reason: '继续拖动时不得保存');
    await gesture.up();
    await tester.pump();
    expect(settingsCalls(c), before + 1, reason: '松开后只提交一次');
    final saved = c.state['settings']['mainWindowTranslucency'] as int;
    final shown = find.text('$saved%').evaluate().isNotEmpty;
    await tester.pumpWidget(const SizedBox());
    expect(shown, isTrue, reason: '显示值应与保存值一致');
    expect(saved, lessThan(100));
  });

  testWidgets('复检输入：指针取消后恢复已保存值并继续键盘调节', (tester) async {
    final c = fixtures.MemoryController();
    final slider = await openSlider(tester, c, index: 0);
    final before = settingsCalls(c);
    final gesture = await tester.startGesture(
      tester.getCenter(slider),
      kind: PointerDeviceKind.mouse,
      buttons: kPrimaryMouseButton,
    );
    await gesture.moveBy(const Offset(-60, 0));
    await tester.pump();
    expect(settingsCalls(c), before, reason: '拖动期间不得保存');
    await gesture.cancel();
    await tester.pump();
    expect(settingsCalls(c), before, reason: '取消不得保存');
    expect(
      find.text('100%').evaluate().isNotEmpty,
      isTrue,
      reason: '取消后显示恢复已保存值',
    );
    sliderFocus(tester, slider).requestFocus();
    await tester.pump();
    for (var i = 0; i < 4; i++) {
      await tester.sendKeyEvent(LogicalKeyboardKey.arrowLeft);
      await tester.pump(const Duration(milliseconds: 30));
    }
    final during = settingsCalls(c) - before;
    await tester.pump(const Duration(milliseconds: 210));
    await tester.pump();
    final total = settingsCalls(c) - before;
    final value = c.state['settings']['mainWindowTranslucency'];
    await tester.pumpWidget(const SizedBox());
    expect(during, 0, reason: '取消后键盘仍按防抖合并');
    expect(total, 1);
    expect(value, 96);
  });

  testWidgets('复检输入：拖动中离开设置页再返回，数值恢复且键盘只保存一次', (tester) async {
    final c = fixtures.MemoryController();
    final slider = await openSlider(tester, c, index: 0);
    final before = settingsCalls(c);
    final gesture = await tester.startGesture(
      tester.getCenter(slider),
      kind: PointerDeviceKind.mouse,
      buttons: kPrimaryMouseButton,
    );
    await gesture.moveBy(const Offset(-60, 0));
    await tester.pump();
    await tester.tap(find.text('设备').first);
    await tester.pumpAndSettle();
    expect(settingsCalls(c), before, reason: '离开设置页不得落盘');
    await gesture.up();
    await tester.pump();
    expect(settingsCalls(c), before, reason: '离开后的抬起不得迟到保存');
    await tester.tap(find.text('设置').first);
    await tester.pumpAndSettle();
    expect(
      find.text('100%').evaluate().isNotEmpty,
      isTrue,
      reason: '返回设置页应显示已保存值',
    );
    final returned = find.byType(Slider).first;
    sliderFocus(tester, returned).requestFocus();
    await tester.pump();
    for (var i = 0; i < 4; i++) {
      await tester.sendKeyEvent(LogicalKeyboardKey.arrowLeft);
      await tester.pump(const Duration(milliseconds: 30));
    }
    final during = settingsCalls(c) - before;
    await tester.pump(const Duration(milliseconds: 210));
    await tester.pump();
    final total = settingsCalls(c) - before;
    final value = c.state['settings']['mainWindowTranslucency'];
    await tester.pumpWidget(const SizedBox());
    expect(during, 0, reason: '返回后键盘仍按防抖合并');
    expect(total, 1);
    expect(value, 96);
  });

  testWidgets('复检输入：同帧移动并松开只保存一次', (tester) async {
    final c = fixtures.MemoryController();
    final slider = await openSlider(tester, c, index: 1);
    final before = settingsCalls(c);
    final gesture = await tester.startGesture(
      tester.getCenter(slider),
      kind: PointerDeviceKind.mouse,
      buttons: kPrimaryMouseButton,
    );
    await gesture.moveBy(const Offset(-30, 0));
    await gesture.up();
    await tester.pump();
    final total = settingsCalls(c) - before;
    final saved = c.state['settings']['floatingWindowTranslucency'] as int;
    await tester.pumpWidget(const SizedBox());
    expect(total, 1, reason: '同帧移动松开只保存一次');
    expect(saved, lessThan(100));
  });
}

/// CP-A03：跨帧失败、用户转移焦点、离开页面与释放都不得破坏后续键盘操作。
void crossFrameFocusScenarios() {
  testWidgets('复检输入：跨帧保存失败后恢复 100 并可继续调到 99', (tester) async {
    final c = PausedFailureController();
    final slider = await openSlider(tester, c, index: 0);
    final focus = sliderFocus(tester, slider);
    focus.requestFocus();
    await tester.pump();
    await tester.sendKeyEvent(LogicalKeyboardKey.arrowLeft);
    await tester.pump(const Duration(milliseconds: 210));
    await tester.pump(const Duration(milliseconds: 20));
    expect(c.firstSaveStarted, isTrue);
    c.firstSaveGate.complete();
    await tester.pumpAndSettle();
    expect(find.text('模拟保存失败'), findsOneWidget, reason: '失败应提示一次');
    expect(
      find.text('100%').evaluate().isNotEmpty,
      isTrue,
      reason: '失败后显示恢复已保存值',
    );
    final focusedAfterFailure = focus.hasFocus;
    await tester.sendKeyEvent(LogicalKeyboardKey.arrowLeft);
    await tester.pump(const Duration(milliseconds: 210));
    await tester.pumpAndSettle();
    final value = c.state['settings']['mainWindowTranslucency'];
    final shown = find.text('$value%').evaluate().isNotEmpty;
    await tester.pumpWidget(const SizedBox());
    expect(focusedAfterFailure, isTrue, reason: '失败后原滑杆仍保持键盘焦点');
    expect(value, 99, reason: '失败后无需重新定位即可继续调节');
    expect(shown, isTrue, reason: '保存值等于最后显示值');
  });

  testWidgets('复检输入：保存等待期间继续调节，最终值进入下一轮串行保存', (tester) async {
    final c = PausedSettingsController();
    final slider = await openSlider(tester, c, index: 0);
    final focus = sliderFocus(tester, slider);
    focus.requestFocus();
    await tester.pump();
    await tester.sendKeyEvent(LogicalKeyboardKey.arrowLeft);
    await tester.pump(const Duration(milliseconds: 210));
    await tester.pump(const Duration(milliseconds: 20));
    expect(c.firstSaveStarted, isTrue);
    // 第一次保存仍被暂停时继续调到 98；防抖到期只登记下一轮，不并发提交。
    await tester.sendKeyEvent(LogicalKeyboardKey.arrowLeft);
    await tester.pump(const Duration(milliseconds: 210));
    await tester.pump(const Duration(milliseconds: 20));
    expect(settingsCalls(c), 0, reason: '第一轮未完成前不得开始第二轮提交');
    c.firstSaveGate.complete();
    await tester.pumpAndSettle();
    final value = c.state['settings']['mainWindowTranslucency'];
    final shown = find.text('$value%').evaluate().isNotEmpty;
    await tester.pumpWidget(const SizedBox());
    expect(settingsCalls(c), 2, reason: '两轮修改各提交一次');
    expect(value, 98, reason: '最终保存值应为最后一次显示值');
    expect(shown, isTrue);
  });

  testWidgets('复检输入：保存等待时用户切换控件，完成后不得抢回焦点', (tester) async {
    final c = PausedSettingsController();
    final first = await openSlider(tester, c, index: 0);
    final mainFocus = sliderFocus(tester, first);
    mainFocus.requestFocus();
    await tester.pump();
    await tester.sendKeyEvent(LogicalKeyboardKey.arrowLeft);
    await tester.pump(const Duration(milliseconds: 210));
    await tester.pump(const Duration(milliseconds: 20));
    expect(c.firstSaveStarted, isTrue);
    final floating = find.byType(Slider).at(1);
    final floatingFocus = sliderFocus(tester, floating);
    floatingFocus.requestFocus();
    await tester.pump();
    c.firstSaveGate.complete();
    await tester.pumpAndSettle();
    final stolen = mainFocus.hasFocus;
    final kept = floatingFocus.hasFocus;
    await tester.pumpWidget(const SizedBox());
    expect(kept, isTrue, reason: '用户已切换到的控件应保持焦点');
    expect(stolen, isFalse, reason: '保存回调不得抢回旧滑杆焦点');
  });

  testWidgets('复检输入：保存等待时离开设置页，完成后不得抢回旧焦点', (tester) async {
    final c = PausedSettingsController();
    final slider = await openSlider(tester, c, index: 0);
    final focus = sliderFocus(tester, slider);
    focus.requestFocus();
    await tester.pump();
    await tester.sendKeyEvent(LogicalKeyboardKey.arrowLeft);
    await tester.pump(const Duration(milliseconds: 210));
    await tester.pump(const Duration(milliseconds: 20));
    expect(c.firstSaveStarted, isTrue);
    await tester.tap(find.text('设备').first);
    await tester.pumpAndSettle();
    final whileAway = focus.hasFocus;
    c.firstSaveGate.complete();
    await tester.pumpAndSettle();
    final afterSave = focus.hasFocus;
    expect(tester.takeException(), isNull);
    await tester.tap(find.text('设置').first);
    await tester.pumpAndSettle();
    final value = c.state['settings']['mainWindowTranslucency'];
    final shown = find.text('$value%').evaluate().isNotEmpty;
    await tester.pumpWidget(const SizedBox());
    expect(whileAway, isFalse, reason: '离开页面后旧滑杆不应保留焦点');
    expect(afterSave, isFalse, reason: '保存完成不得把焦点抢回旧滑杆');
    expect(value, 99, reason: '离开页面不影响已经开始的保存');
    expect(shown, isTrue);
  });

  testWidgets('复检输入：保存等待时释放 Widget，完成后无释放后回调错误', (tester) async {
    final c = PausedSettingsController();
    final slider = await openSlider(tester, c, index: 0);
    final focus = sliderFocus(tester, slider);
    focus.requestFocus();
    await tester.pump();
    await tester.sendKeyEvent(LogicalKeyboardKey.arrowLeft);
    await tester.pump(const Duration(milliseconds: 210));
    await tester.pump(const Duration(milliseconds: 20));
    expect(c.firstSaveStarted, isTrue);
    await tester.pumpWidget(const SizedBox());
    c.firstSaveGate.complete();
    await tester.pump();
    await tester.pump(const Duration(seconds: 1));
    expect(tester.takeException(), isNull, reason: '释放后不得 setState 或访问失效焦点');
    expect(settingsCalls(c), 1, reason: '只允许释放前已开始的保存完成，不得追加保存');
    expect(
      c.previewCalls.where((p) => p['name'] == 'appearancePreviewEnd').length,
      lessThanOrEqualTo(1),
      reason: '同一会话只结束一次',
    );
  });
}

/// 主入口：覆盖本轮三个缺陷及指针生命周期回归。
void main() {
  secondaryButtonScenarios();
  pointerLifecycleScenarios();
  crossFrameSaveScenarios();
  crossFrameFocusScenarios();
}
