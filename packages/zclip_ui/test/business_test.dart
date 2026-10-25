import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/gestures.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:zclip_core/zclip_core.dart';
import 'package:zclip_platform/zclip_platform.dart';
import 'package:zclip_ui/src/business/hint.dart';
import 'package:zclip_ui/zclip_ui.dart';

/// 自行构造的一像素 PNG，测试不读取本机图片。
const mockPng =
    'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGNgYGD4DwABBAEAX+XDSwAAAABJRU5ErkJggg==';

/// 仅模拟界面控制器，不启动数据库、网络或剪贴板。
class MemoryController extends ZClipController {
  /// 创建未配置同步的本机状态。
  MemoryController({String theme = 'light'})
    : _state = {
        'ready': true,
        'identity': {'id': 'mock-device', 'name': '模拟 Mac'},
        'group': null,
        'settings': <String, dynamic>{
          'sync': true,
          'autoWrite': true,
          'theme': theme,
          'autoEdge': true,
          'sidebarCollapsed': false,
          'mainWindowTranslucency': 100,
          'floatingWindowTranslucency': 100,
        },
        'history': <JsonMap>[],
        'tasks': <JsonMap>[],
        'members': <JsonMap>[],
        'connections': <JsonMap>[],
        'pairings': <JsonMap>[],
        'candidates': <JsonMap>[],
      };
  final JsonMap _state;

  /// 捕获真实界面发出的命令名称。
  final calls = <String>[];

  /// 捕获浮窗交互参数以验证焦点和真实输入的区别。
  final desktopCalls = <JsonMap>[];

  /// 捕获复制请求，真实结果按预设队列返回。
  final copyCalls = <JsonMap>[];
  final copyResults = <bool>[];

  /// 捕获外观预览与结束会话。
  final previewCalls = <JsonMap>[];

  /// 置为真时设置保存失败，用于回滚与错误展示验证。
  bool failSettings = false;

  /// 可替换的内存载荷，同时用于详情和图片选择器。
  JsonMap payload = {'kind': 'text', 'text': '模拟正文'};

  /// 捕获发送参数以核对预览缩略后仍提交完整载荷。
  JsonMap? sent;

  /// 模拟原生窗口隐藏和展开事件，不更换控制器。
  void setVisible(bool visible) {
    _state['floatingVisible'] = visible;
    notifyListeners();
  }

  /// 返回测试状态。
  @override
  JsonMap get state => _state;

  /// 返回内存查询结果并记录命令，不产生系统副作用。
  @override
  Future<dynamic> command(String name, [JsonMap arguments = const {}]) async {
    calls.add(name);
    if (name == 'send') sent = arguments;
    if (name == 'desktop') desktopCalls.add(arguments);
    if (name == 'copy') {
      copyCalls.add(arguments);
      return copyResults.isEmpty ? true : copyResults.removeAt(0);
    }
    if (name == 'appearancePreview' || name == 'appearancePreviewEnd') {
      previewCalls.add({'name': name, ...arguments});
      return null;
    }
    if (name == 'search') return <JsonMap>[];
    if (name == 'settings') {
      if (failSettings) throw const ZClipException('settings', '模拟保存失败');
      (state['settings'] as Map).addAll(arguments);
      notifyListeners();
      return null;
    }
    if (name == 'content' || name == 'selectImage') return payload;
    return null;
  }
}

/// 验证独立本机功能和按需配置设备的页面边界。
void originalMain() {
  testWidgets('隐藏浮窗停用动画和焦点，展开后保留搜索及控件状态', (tester) async {
    final externalSemantics = tester.ensureSemantics();
    try {
      final c = MemoryController();
      await tester.pumpWidget(
        ZClipApp(platform: ClientPlatform.macos, controller: c, floating: true),
      );
      await tester.pumpAndSettle();
      await tester.enterText(find.byType(TextField), '保持模拟查询');
      await tester.pumpAndSettle();
      final original = tester.widget<TextField>(find.byType(TextField));
      expect(original.focusNode!.hasFocus, isTrue);
      final beforeHidden = c.calls.where((call) => call == 'search').length;
      c.setVisible(false);
      await tester.pumpAndSettle();
      await c.command('settings', {'theme': 'dark'});
      await tester.pumpAndSettle();
      final hidden = tester.widget<TextField>(find.byType(TextField));
      expect(
        TickerMode.valuesOf(tester.element(find.byType(TextField))).enabled,
        isFalse,
      );
      expect(hidden.focusNode!.hasFocus, isFalse);
      expect(hidden.controller!.text, '保持模拟查询');
      final hiddenRoot = tester
          .element(find.byType(Scaffold))
          .findRenderObject()!
          .owner!
          .semanticsOwner!
          .rootSemanticsNode!;
      expect(hiddenRoot.toStringDeep(), isNot(contains('保持模拟查询')));
      expect(
        c.calls.where((call) => call == 'search'),
        hasLength(beforeHidden),
      );
      c.state['focusGeneration'] = 'mock-focus-after-reopen';
      c.setVisible(true);
      await tester.pumpAndSettle();
      final restored = tester.widget<TextField>(find.byType(TextField));
      expect(
        TickerMode.valuesOf(tester.element(find.byType(TextField))).enabled,
        isTrue,
      );
      expect(identical(original.controller, restored.controller), isTrue);
      expect(restored.controller!.text, '保持模拟查询');
      expect(restored.focusNode!.hasFocus, isTrue);
      final restoredRoot = tester
          .element(find.byType(Scaffold))
          .findRenderObject()!
          .owner!
          .semanticsOwner!
          .rootSemanticsNode!;
      expect(restoredRoot.toStringDeep(), contains('保持模拟查询'));
      expect(
        c.calls.where((call) => call == 'search'),
        hasLength(beforeHidden + 1),
      );
      expect(tester.takeException(), isNull);
    } finally {
      externalSemantics.dispose();
    }
  });

  testWidgets('详情重建复用图片字节和缓存键，缩略图按可见范围保留比例', (tester) async {
    tester.view.devicePixelRatio = 2;
    tester.view.physicalSize = const Size(2320, 1600);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final c = MemoryController();
    c.payload = {'kind': 'image', 'png': mockPng};
    (c.state['history'] as List).add({
      'id': 'mock-image',
      'kind': 'image',
      'title': '模拟图片',
      'preview': 'PNG 图片',
      'sourceName': '模拟 Mac',
      'created': 0,
      'bytes': 70,
    });
    await tester.pumpWidget(
      ZClipApp(platform: ClientPlatform.macos, controller: c),
    );
    await tester.pumpAndSettle();
    final first = tester.widget<Image>(find.byType(Image)).image as ResizeImage;
    final bytes = (first.imageProvider as MemoryImage).bytes;
    expect(first.policy, ResizeImagePolicy.fit);
    expect(first.height, 440);
    expect(first.width, lessThanOrEqualTo(4096));
    await c.command('settings', {'theme': 'dark'});
    await tester.pumpAndSettle();
    final next = tester.widget<Image>(find.byType(Image)).image as ResizeImage;
    expect(identical(bytes, (next.imageProvider as MemoryImage).bytes), isTrue);
    expect(next, first);
    expect(c.calls.where((call) => call == 'content'), hasLength(1));
    expect(tester.takeException(), isNull);
  });

  testWidgets('图片发送表单重建不反复解码，提交仍包含完整图片', (tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1160, 900);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final c = MemoryController();
    c.payload = {'kind': 'image', 'png': mockPng};
    (c.state['members'] as List).add({'id': 'mock-peer', 'name': '模拟另一台 Mac'});
    await tester.pumpWidget(
      ZClipApp(platform: ClientPlatform.macos, controller: c),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('发送内容'));
    await tester.pumpAndSettle();
    await tester.tap(
      find.descendant(
        of: find.byType(Dialog),
        matching: find.widgetWithText(ChoiceChip, '图片'),
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('从本机选择图片'));
    await tester.pumpAndSettle();
    final first = tester.widget<Image>(find.byType(Image)).image as ResizeImage;
    final bytes = (first.imageProvider as MemoryImage).bytes;
    await tester.tap(find.widgetWithText(CheckboxListTile, '模拟另一台 Mac'));
    await tester.pumpAndSettle();
    final next = tester.widget<Image>(find.byType(Image)).image as ResizeImage;
    expect(identical(bytes, (next.imageProvider as MemoryImage).bytes), isTrue);
    expect(next.policy, ResizeImagePolicy.fit);
    await tester.tap(find.widgetWithText(CheckboxListTile, '模拟另一台 Mac'));
    await tester.pumpAndSettle();
    await tester.tap(
      find.descendant(
        of: find.byType(Dialog),
        matching: find.widgetWithText(FilledButton, '发送内容'),
      ),
    );
    await tester.pumpAndSettle();
    expect(c.calls.where((call) => call == 'selectImage'), hasLength(1));
    expect(c.calls, contains('send'));
    expect((c.sent!['content'] as Map)['png'], mockPng);
    expect(tester.takeException(), isNull);
  });

  for (final theme in ['light', 'dark', 'system']) {
    testWidgets('未建组首次启动直接显示历史，主题为 $theme', (tester) async {
      tester.view.devicePixelRatio = 1;
      tester.view.physicalSize = const Size(1160, 800);
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);
      final controller = MemoryController(theme: theme);
      await tester.pumpWidget(
        ZClipApp(platform: ClientPlatform.macos, controller: controller),
      );
      await tester.pumpAndSettle();
      expect(find.text('LOCAL COLLECTION'), findsNothing);
      expect(find.byTooltip('收起主窗口'), findsNothing);
      expect(find.text('ZClip  /  模拟 Mac'), findsNothing);
      expect(find.text('快捷列表'), findsNothing);
      expect(find.text('添加同步设备').hitTestable(), findsNothing);
      expect(controller.calls, isEmpty);
      expect(
        tester
            .widget<FilledButton>(find.widgetWithText(FilledButton, '发送内容'))
            .onPressed,
        isNull,
      );
      await tester.tap(find.text('设备').first);
      await tester.pumpAndSettle();
      expect(find.text('添加同步设备').hitTestable(), findsOneWidget);
      await tester.ensureVisible(find.text('搜索局域网设备'));
      await tester.tap(find.text('搜索局域网设备'));
      expect(controller.calls, ['discover']);
      expect(tester.takeException(), isNull);
    });
  }

  testWidgets('未建组快捷浮窗仍显示历史和搜索', (tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(380, 510);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    await tester.pumpWidget(
      ZClipApp(
        platform: ClientPlatform.macos,
        controller: MemoryController(),
        floating: true,
      ),
    );
    await tester.pumpAndSettle();
    expect(find.byType(TextField), findsOneWidget);
    expect(find.textContaining('请先在主窗口'), findsNothing);
    expect(tester.takeException(), isNull);
  });

  testWidgets('窄窗口列表同时保留部分成功、等待和异常', (tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(700, 640);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final controller = MemoryController();
    controller.state['history'] = [
      {
        'id': 'mock-event',
        'kind': 'text',
        'title': '模拟标题',
        'preview': '模拟摘要',
        'sourceName': '模拟 Mac',
        'created': 1000,
      },
    ];
    controller.state['tasks'] = [
      for (final status in ['written', 'pending', 'expired'])
        {'eventId': 'mock-event', 'status': status},
    ];
    await tester.pumpWidget(
      ZClipApp(platform: ClientPlatform.macos, controller: controller),
    );
    await tester.pumpAndSettle();
    expect(find.text('1/3 台已保存 · 1 台已写入 · 1 台等待 · 1 台异常'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });
  testWidgets('浮窗默认毛玻璃，关闭偏好及减少透明度立即恢复不透明', (tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(380, 510);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final c = MemoryController(theme: 'dark');
    await tester.pumpWidget(
      ZClipApp(platform: ClientPlatform.macos, controller: c, floating: true),
    );
    await tester.pumpAndSettle();
    expect(
      tester.widget<Scaffold>(find.byType(Scaffold)).backgroundColor,
      Colors.transparent,
    );
    expect(find.text('↑↓ 选择 · 回车复制'), findsNothing);
    expect(find.byTooltip('固定浮窗'), findsNothing);
    await c.command('settings', {'windowFrosted': false});
    await tester.pumpAndSettle();
    expect(
      tester.widget<Scaffold>(find.byType(Scaffold)).backgroundColor,
      isNot(Colors.transparent),
    );
    c.state['desktop'] = {'reduceTransparency': true};
    await c.command('settings', {'windowFrosted': true});
    await tester.pumpAndSettle();
    expect(
      tester.widget<Scaffold>(find.byType(Scaffold)).backgroundColor,
      isNot(Colors.transparent),
    );
    expect(tester.takeException(), isNull);
  });

  testWidgets('最窄主窗口不重复绘制原生顶部栏，说明使用跟随鼠标提示区域', (tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(680, 520);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    await tester.pumpWidget(
      ZClipApp(platform: ClientPlatform.macos, controller: MemoryController()),
    );
    await tester.pumpAndSettle();
    final hint = tester
        .widgetList<HintRegion>(find.byType(HintRegion))
        .firstWhere((t) => t.message == '一点灵感，一段文字，都在这里。');
    expect(find.text('一点灵感，一段文字，都在这里。'), findsNothing);
    expect(find.text('ZClip  /  模拟 Mac'), findsNothing);
    expect(find.text('快捷列表'), findsNothing);
    expect(tester.takeException(), isNull);
    expect(hint, isNotNull);
  });
  testWidgets('搜索焦点不启动输入保护，真实文字变化才通知原生', (tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(380, 510);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final c = MemoryController();
    await tester.pumpWidget(
      ZClipApp(platform: ClientPlatform.macos, controller: c, floating: true),
    );
    await tester.pumpAndSettle();
    expect(c.desktopCalls.where((a) => a['action'] == 'activity'), isEmpty);
    await tester.enterText(find.byType(TextField), '输入模拟');
    await tester.pumpAndSettle();
    expect(c.desktopCalls.where((a) => a['action'] == 'activity'), isNotEmpty);
    expect(c.desktopCalls.any((a) => a.containsKey('editing')), isFalse);
  });
  testWidgets('主窗口和浮窗共用毛玻璃开关且不丢失浮窗搜索', (tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(680, 600);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final c = MemoryController();
    for (final floating in [false, true]) {
      await c.command('settings', {'windowFrosted': true});
      await tester.pumpWidget(
        ZClipApp(
          key: ValueKey(floating),
          platform: ClientPlatform.macos,
          controller: c,
          floating: floating,
        ),
      );
      await tester.pumpAndSettle();
      expect(
        Theme.of(tester.element(find.byType(Scaffold))).scaffoldBackgroundColor,
        Colors.transparent,
      );
      if (floating) await tester.enterText(find.byType(TextField), '保持模拟查询');
      await c.command('settings', {'windowFrosted': false});
      await tester.pumpAndSettle();
      expect(
        Theme.of(tester.element(find.byType(Scaffold))).scaffoldBackgroundColor,
        isNot(Colors.transparent),
      );
      if (floating) expect(find.text('保持模拟查询'), findsOneWidget);
    }
    expect(tester.takeException(), isNull);
  });

  testWidgets('主窗口单击记录即复制，等待真实结果后显示已复制', (tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1160, 800);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final c = MemoryController();
    (c.state['history'] as List).add(_record());
    c.copyResults.add(true);
    await tester.pumpWidget(
      ZClipApp(platform: ClientPlatform.macos, controller: c),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('模拟标题').first);
    await tester.pump(const Duration(milliseconds: 30));
    expect(c.copyCalls, hasLength(1));
    // 主窗口的反馈完全由窗口级状态负责，不经过原生反馈命令。
    expect(c.desktopCalls.where((a) => a['action'] == 'copyFeedback'), isEmpty);
    expect(find.text('已复制'), findsOneWidget);
    await tester.pump(const Duration(milliseconds: 1300));
    expect(find.text('已复制'), findsNothing);
    expect(tester.takeException(), isNull);
  });

  testWidgets('复制失败不伪报成功，保留手动取用弹窗', (tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1160, 800);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final c = MemoryController();
    (c.state['history'] as List).add(_record());
    c.copyResults.add(false);
    await tester.pumpWidget(
      ZClipApp(platform: ClientPlatform.macos, controller: c),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('模拟标题').first);
    await tester.pumpAndSettle();
    expect(find.text('已复制'), findsNothing);
    expect(find.text('复制失败'), findsOneWidget);
    expect(find.text('复制失败，请手动取用'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets('预览、删除、拖动和滚动不触发复制；窄窗单击不再自动打开预览', (tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(700, 640);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final c = MemoryController();
    (c.state['history'] as List).add(_record());
    await tester.pumpWidget(
      ZClipApp(platform: ClientPlatform.macos, controller: c),
    );
    await tester.pumpAndSettle();
    // 预览按钮只打开详情，不执行复制。
    await tester.tap(_cardButton('预览'));
    await tester.pumpAndSettle();
    expect(find.text('内容预览'), findsOneWidget);
    expect(c.copyCalls, isEmpty);
    await tester.tap(find.byIcon(Icons.close));
    await tester.pumpAndSettle();
    // 删除按钮只进入确认流程。
    await tester.tap(_cardButton('本机删除'));
    await tester.pumpAndSettle();
    expect(find.text('删除本机记录？'), findsOneWidget);
    expect(c.copyCalls, isEmpty);
    await tester.tap(find.widgetWithText(TextButton, '取消'));
    await tester.pumpAndSettle();
    // 列表拖动和滚动取消点击，不复制。
    await tester.drag(find.text('模拟标题').first, const Offset(60, 0));
    await tester.pumpAndSettle();
    await tester.fling(find.text('模拟标题').first, const Offset(0, -120), 800);
    await tester.pumpAndSettle();
    expect(c.copyCalls, isEmpty);
    // 窄窗单击复制，不再自动打开预览。
    c.copyResults.add(true);
    await tester.tap(find.text('模拟标题').first);
    await tester.pump(const Duration(milliseconds: 30));
    expect(c.copyCalls, hasLength(1));
    expect(find.text('内容预览'), findsNothing);
    await tester.pump(const Duration(milliseconds: 1300));
    expect(tester.takeException(), isNull);
  });

  testWidgets('浮窗单击复制经原生反馈：开始与成功阶段成对提交', (tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(380, 510);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final c = MemoryController();
    (c.state['history'] as List).add(_record());
    c.copyResults.add(true);
    await tester.pumpWidget(
      ZClipApp(platform: ClientPlatform.macos, controller: c, floating: true),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('模拟标题').first);
    await tester.pump(const Duration(milliseconds: 30));
    expect(c.copyCalls, hasLength(1));
    final phases = c.desktopCalls
        .where((a) => a['action'] == 'copyFeedback')
        .map((a) => a['phase'])
        .toList();
    expect(phases, ['begin', 'succeeded']);
    expect(find.text('已复制'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets('底部信息带包含来源、时间与投递状态，最窄窗口不溢出', (tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(700, 640);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final c = MemoryController();
    (c.state['history'] as List).add({
      ..._record(),
      'sourceName': '一台名称特别长的设备超出常规显示宽度需要省略',
    });
    (c.state['history'] as List).add({..._record(), 'id': 'mock-record-2'});
    (c.state['tasks'] as List).addAll(<JsonMap>[
      {'eventId': 'mock-record', 'status': 'written'},
      {'eventId': 'mock-record', 'status': 'pending'},
      {'eventId': 'mock-record', 'status': 'expired'},
    ]);
    await tester.pumpWidget(
      ZClipApp(platform: ClientPlatform.macos, controller: c),
    );
    await tester.pumpAndSettle();
    expect(find.text('1/3 台已保存 · 1 台已写入 · 1 台等待 · 1 台异常'), findsOneWidget);
    expect(find.text('仅本机'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets('预览弹窗只有一个纵向滚动区域，复制按钮固定可见', (tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1160, 800);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final c = MemoryController();
    c.payload = {'kind': 'text', 'text': List.filled(200, '长正文行').join('\n')};
    (c.state['history'] as List).add(_record());
    await tester.pumpWidget(
      ZClipApp(platform: ClientPlatform.macos, controller: c),
    );
    await tester.pumpAndSettle();
    await tester.tap(_cardButton('预览'));
    await tester.pumpAndSettle();
    final dialog = find.byType(Dialog);
    expect(dialog, findsOneWidget);
    // 只有一条绑定滚动条的滚动区域；正文可选择但不产生第二条滚动条。
    expect(
      find.descendant(of: dialog, matching: find.byType(Scrollbar)),
      findsOneWidget,
    );
    expect(
      find.descendant(of: dialog, matching: find.text('内容预览')),
      findsOneWidget,
    );
    expect(
      find.descendant(of: dialog, matching: find.byType(SelectionArea)),
      findsOneWidget,
    );
    // 复制按钮固定在滚动区之外，长正文无需滚到底即可复制。
    final copy = find.descendant(
      of: dialog,
      matching: find.widgetWithText(FilledButton, '复制到本机'),
    );
    expect(copy, findsOneWidget);
    c.copyResults.add(true);
    await tester.tap(copy);
    // 关闭动画在按键帧之后推进，分两帧等待弹窗完全退场。
    await tester.pump(const Duration(milliseconds: 200));
    await tester.pump(const Duration(milliseconds: 300));
    expect(find.byType(Dialog), findsNothing);
    expect(c.copyCalls, hasLength(1));
    await tester.pump(const Duration(milliseconds: 1300));
    expect(tester.takeException(), isNull);
  });

  testWidgets('悬停说明延迟五百毫秒显示，目标内跟随鼠标并随滚动关闭', (tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1160, 800);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final c = MemoryController();
    (c.state['history'] as List).add(_record());
    await tester.pumpWidget(
      ZClipApp(platform: ClientPlatform.macos, controller: c),
    );
    await tester.pumpAndSettle();
    final gesture = await tester.createGesture(
      kind: PointerDeviceKind.mouse,
      pointer: 7,
    );
    await gesture.addPointer(location: const Offset(2, 2));
    await tester.pump();
    final heading = tester.getCenter(find.text('剪贴板').last);
    await gesture.moveTo(heading);
    await tester.pump();
    // 未到延迟不显示。
    expect(find.text('一点灵感，一段文字，都在这里。'), findsNothing);
    await tester.pump(const Duration(milliseconds: 500));
    expect(find.text('一点灵感，一段文字，都在这里。'), findsOneWidget);
    // 同一目标内移动跟随鼠标。
    final before = tester.getTopLeft(find.text('一点灵感，一段文字，都在这里。'));
    await gesture.moveTo(heading + const Offset(14, 0));
    await tester.pump();
    final after = tester.getTopLeft(find.text('一点灵感，一段文字，都在这里。'));
    expect(after.dx, greaterThan(before.dx));
    // 滚动立即关闭。
    await tester.fling(find.text('模拟标题').first, const Offset(0, -120), 800);
    await tester.pump(const Duration(milliseconds: 300));
    expect(find.text('一点灵感，一段文字，都在这里。'), findsNothing);
    await gesture.removePointer();
    expect(tester.takeException(), isNull);
  });

  testWidgets('切换悬停目标不残留旧提示，点击立即关闭', (tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1160, 800);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final c = MemoryController();
    (c.state['history'] as List).add(_record());
    await tester.pumpWidget(
      ZClipApp(platform: ClientPlatform.macos, controller: c),
    );
    await tester.pumpAndSettle();
    final gesture = await tester.createGesture(
      kind: PointerDeviceKind.mouse,
      pointer: 8,
    );
    await gesture.addPointer(location: const Offset(2, 2));
    await tester.pump();
    await gesture.moveTo(tester.getCenter(find.text('剪贴板').last));
    await tester.pump(const Duration(milliseconds: 500));
    expect(find.text('一点灵感，一段文字，都在这里。'), findsOneWidget);
    // 切换目标：旧提示立即消失，新目标重新计时。
    await gesture.moveTo(tester.getCenter(find.text('发送内容')));
    await tester.pump();
    expect(find.text('一点灵感，一段文字，都在这里。'), findsNothing);
    expect(find.text('先保存在本机，再逐个目标投递并确认。'), findsNothing);
    await tester.pump(const Duration(milliseconds: 500));
    expect(find.text('先保存在本机，再逐个目标投递并确认。'), findsNothing);
    // 点击关闭一切提示。
    c.copyResults.add(true);
    await tester.tap(find.text('模拟标题').first);
    await tester.pump(const Duration(milliseconds: 600));
    expect(find.text('先保存在本机，再逐个目标投递并确认。'), findsNothing);
    await tester.pump(const Duration(milliseconds: 1300));
    await gesture.removePointer();
    expect(tester.takeException(), isNull);
  });

  testWidgets('导航栏手动展开收起：保存成功后变更，失败回滚', (tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(680, 520);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final c = MemoryController();
    (c.state['history'] as List).add(_record());
    await tester.pumpWidget(
      ZClipApp(platform: ClientPlatform.macos, controller: c),
    );
    await tester.pumpAndSettle();
    // 默认展开，显示页面名称与连接摘要。
    expect(find.text('剪贴板'), findsWidgets);
    expect(find.text('0 台设备已连接'), findsOneWidget);
    // 输入搜索内容，折叠后重新展开必须保留。
    await tester.enterText(find.byType(TextField), '保留模拟查询');
    await tester.pumpAndSettle();
    await tester.tap(_navToggle('收起导航栏'));
    await tester.pumpAndSettle();
    expect((c.state['settings'] as Map)['sidebarCollapsed'], isTrue);
    expect(find.text('0 台设备已连接'), findsNothing);
    // 页面标题仍在，侧栏标签隐藏。
    expect(find.text('剪贴板'), findsOneWidget);
    expect(find.text('设备'), findsNothing);
    // 收起状态仍显示简洁连接状态。
    expect(find.byIcon(Icons.chevron_right), findsOneWidget);
    // 保存失败保持原状态并显示错误。
    c.failSettings = true;
    await tester.tap(_navToggle('展开导航栏'));
    await tester.pumpAndSettle();
    expect((c.state['settings'] as Map)['sidebarCollapsed'], isTrue);
    expect(find.text('模拟保存失败'), findsOneWidget);
    c.failSettings = false;
    // 等待提示条计时并完成退场，避免遮挡左下角按钮。
    await tester.pump(const Duration(seconds: 4));
    await tester.pump(const Duration(milliseconds: 400));
    // 重新展开后业务状态保留。
    await tester.tap(_navToggle('展开导航栏'));
    await tester.pumpAndSettle();
    expect(find.text('剪贴板'), findsNWidgets(2));
    expect(find.text('保留模拟查询'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets('重启恢复收起导航偏好', (tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(680, 520);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final c = MemoryController();
    (c.state['settings'] as Map)['sidebarCollapsed'] = true;
    await tester.pumpWidget(
      ZClipApp(platform: ClientPlatform.macos, controller: c),
    );
    await tester.pumpAndSettle();
    expect(find.text('设备'), findsNothing);
    expect(find.text('0 台设备已连接'), findsNothing);
    expect(find.text('剪贴板'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets('通透度滑杆实时预览、防抖保存一次，失败回滚显示错误', (tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1160, 800);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final c = MemoryController();
    await tester.pumpWidget(
      ZClipApp(platform: ClientPlatform.macos, controller: c),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('设置').first);
    await tester.pumpAndSettle();
    expect(find.byType(Slider), findsNWidgets(2));
    expect(find.text('100%'), findsNWidgets(2));
    final slider = find.byType(Slider).first;
    await tester.drag(slider, const Offset(-240, 0));
    await tester.pump();
    // 松开后只保存一次，预览命令携带会话标识。
    final previews = c.previewCalls
        .where((p) => p['name'] == 'appearancePreview')
        .toList();
    expect(previews, isNotEmpty);
    expect(previews.last['sessionId'], isA<String>());
    expect((previews.last['mainWindowTranslucency'] as int), lessThan(100));
    expect(c.calls.where((call) => call == 'settings'), hasLength(1));
    await tester.pump(const Duration(milliseconds: 260));
    expect(
      c.previewCalls.where((p) => p['name'] == 'appearancePreviewEnd'),
      isNotEmpty,
    );
    final saved = c.state['settings']['mainWindowTranslucency'] as int;
    expect(saved, lessThan(100));
    expect(find.text('$saved%'), findsOneWidget);
    // 保存失败恢复已保存数值和外观，并显示错误。
    c.failSettings = true;
    await tester.drag(slider, const Offset(-120, 0));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 260));
    expect(find.text('模拟保存失败'), findsOneWidget);
    expect(c.state['settings']['mainWindowTranslucency'], saved);
    expect(find.text('$saved%'), findsWidgets);
    c.failSettings = false;
    expect(tester.takeException(), isNull);
  });

  testWidgets('毛玻璃关闭时滑杆禁用但保留数值；离开设置页撤销未提交预览', (tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1160, 800);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final c = MemoryController();
    await tester.pumpWidget(
      ZClipApp(platform: ClientPlatform.macos, controller: c),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('设置').first);
    await tester.pumpAndSettle();
    final slider = find.byType(Slider).first;
    // 按住期间离开页面：撤销未提交预览，不提交保存。
    final gesture = await tester.startGesture(tester.getCenter(slider));
    await gesture.moveBy(const Offset(-160, 0));
    await tester.pump();
    await tester.tap(find.text('设备').first);
    await tester.pumpAndSettle();
    expect(
      c.previewCalls.where((p) => p['name'] == 'appearancePreviewEnd'),
      isNotEmpty,
    );
    expect(c.calls.where((call) => call == 'settings'), isEmpty);
    await gesture.up();
    await tester.pump();
    // 开关关闭或系统减少透明度时滑杆禁用，数值保留。
    await c.command('settings', {'windowFrosted': false});
    await tester.tap(find.text('设置').first);
    await tester.pumpAndSettle();
    expect(tester.widget<Slider>(slider).onChanged, isNull);
    expect(find.text('100%'), findsNWidgets(2));
    c.state['desktop'] = {'reduceTransparency': true};
    await c.command('settings', {'windowFrosted': true});
    await tester.pumpAndSettle();
    expect(tester.widget<Slider>(slider).onChanged, isNull);
    expect(find.text('100%'), findsNWidgets(2));
    expect(tester.takeException(), isNull);
  });
}

/// 复制结果由测试控制的延迟控制器，不访问系统剪贴板。
class DelayedCopyController extends MemoryController {
  /// 创建未完成的复制请求。
  DelayedCopyController() : pendingCopy = Completer<bool>();

  /// 挂起中的复制结果。
  final Completer<bool> pendingCopy;

  /// 其余命令沿用仓库内存替身。
  @override
  Future<dynamic> command(String name, [JsonMap arguments = const {}]) {
    if (name == 'copy') {
      calls.add(name);
      copyCalls.add(arguments);
      return pendingCopy.future;
    }
    return super.command(name, arguments);
  }
}

/// 返修验收场景独立分组，复用上方内存替身。
void reworkScenarios() {
  testWidgets('返修：固定浮窗已复制反馈在 1200ms 后恢复预览入口', (tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(380, 510);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final c = MemoryController();
    (c.state['settings'] as Map)['floatingPinned'] = true;
    (c.state['history'] as List).add(_record());
    await tester.pumpWidget(
      ZClipApp(platform: ClientPlatform.macos, controller: c, floating: true),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('模拟标题').first);
    await tester.pumpAndSettle();
    expect(find.text('已复制'), findsOneWidget);
    await tester.pump(const Duration(milliseconds: 1300));
    // 反馈到期恢复操作区，预览按钮重新可用。
    expect(find.text('已复制'), findsNothing);
    expect(find.byIcon(Icons.open_in_full), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets('返修：浮窗隐藏再打开后旧复制不能显示成功反馈', (tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(380, 510);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final c = DelayedCopyController();
    (c.state['history'] as List).add(_record());
    await tester.pumpWidget(
      ZClipApp(platform: ClientPlatform.macos, controller: c, floating: true),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('模拟标题').first);
    await tester.pump();
    // 隐藏使旧请求与反馈失效，重新打开后旧成功不能写入新展示。
    c.setVisible(false);
    await tester.pump();
    c.setVisible(true);
    await tester.pump();
    c.pendingCopy.complete(true);
    await tester.pumpAndSettle();
    expect(
      c.desktopCalls.where((call) => call['phase'] == 'succeeded'),
      isEmpty,
    );
    expect(find.text('已复制'), findsNothing);
    expect(tester.takeException(), isNull);
  });

  testWidgets('返修：复制失败弹窗关闭后仍保留预览和删除入口', (tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1160, 800);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final c = MemoryController();
    (c.state['history'] as List).add(_record());
    c.copyResults.add(false);
    await tester.pumpWidget(
      ZClipApp(platform: ClientPlatform.macos, controller: c),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('模拟标题').first);
    await tester.pumpAndSettle();
    await tester.tap(find.byIcon(Icons.close));
    await tester.pumpAndSettle();
    expect(find.byIcon(Icons.open_in_full), findsOneWidget);
    expect(find.byIcon(Icons.delete_outline), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets('返修：预览按钮可获得键盘焦点并通过 Enter 预览', (tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1160, 800);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final c = MemoryController();
    (c.state['history'] as List).add(_record());
    await tester.pumpWidget(
      ZClipApp(platform: ClientPlatform.macos, controller: c),
    );
    await tester.pumpAndSettle();
    // 先断言按钮确实可聚焦，不能只假定 requestFocus 成功。
    final focus = Focus.of(tester.element(find.byIcon(Icons.open_in_full)));
    expect(focus.canRequestFocus, isTrue);
    focus.requestFocus();
    await tester.pump();
    expect(focus.hasFocus, isTrue);
    await tester.sendKeyEvent(LogicalKeyboardKey.enter);
    await tester.pumpAndSettle();
    expect(c.copyCalls, isEmpty);
    expect(find.byType(Dialog), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets('返修：折叠导航栏的设备图标仍有悬停说明与语义名称', (tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(680, 520);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final c = MemoryController();
    (c.state['settings'] as Map)['sidebarCollapsed'] = true;
    await tester.pumpWidget(
      ZClipApp(platform: ClientPlatform.macos, controller: c),
    );
    await tester.pumpAndSettle();
    final mouse = await tester.createGesture(kind: PointerDeviceKind.mouse);
    await mouse.addPointer(location: Offset.zero);
    await mouse.moveTo(tester.getCenter(find.byIcon(Icons.devices_outlined)));
    await tester.pump(const Duration(milliseconds: 510));
    final hints = tester.widget<HintHost>(find.byType(HintHost)).controller;
    expect(hints.layout?.message, '设备');
    await mouse.removePointer();
    expect(tester.takeException(), isNull);
  });

  testWidgets('返修：滑杆预览请求必须携带原生要求的 sessionId', (tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1160, 1000);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final c = MemoryController();
    await tester.pumpWidget(
      ZClipApp(platform: ClientPlatform.macos, controller: c),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('设置').first);
    await tester.pumpAndSettle();
    final slider = find.byType(Slider).first;
    await tester.ensureVisible(slider);
    await tester.pumpAndSettle();
    tester.widget<Slider>(slider).onChanged!(40);
    await tester.pump();
    final calls = c.previewCalls
        .where((call) => call['name'] == 'appearancePreview')
        .toList();
    expect(calls, isNotEmpty);
    expect(calls.last['sessionId'], isA<String>());
    expect(calls.last['mainWindowTranslucency'], 40);
    expect(tester.takeException(), isNull);
  });

  testWidgets('返修：鼠标仍按住滑杆时不能提前持久化，松开后仅保存一次', (tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1160, 1000);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final c = MemoryController();
    await tester.pumpWidget(
      ZClipApp(platform: ClientPlatform.macos, controller: c),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('设置').first);
    await tester.pumpAndSettle();
    final slider = find.byType(Slider).first;
    await tester.ensureVisible(slider);
    await tester.pumpAndSettle();
    final before = c.calls.where((name) => name == 'settings').length;
    // 按住拖动：即使暂停超过 200ms 也只预览，不落盘。
    final gesture = await tester.startGesture(tester.getCenter(slider));
    await gesture.moveBy(const Offset(-30, 0));
    await tester.pump(const Duration(milliseconds: 250));
    expect(c.calls.where((name) => name == 'settings').length, before);
    await gesture.moveBy(const Offset(-20, 0));
    await tester.pump(const Duration(milliseconds: 250));
    expect(c.calls.where((name) => name == 'settings').length, before);
    // 松开后仅提交一次。
    await gesture.up();
    await tester.pump(const Duration(milliseconds: 400));
    expect(c.calls.where((name) => name == 'settings').length, before + 1);
    expect(tester.takeException(), isNull);
  });

  testWidgets('返修：真实 macOS 平台的长正文预览只生成一条滚动条', (tester) async {
    debugDefaultTargetPlatformOverride = TargetPlatform.macOS;
    addTearDown(() => debugDefaultTargetPlatformOverride = null);
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(380, 510);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final c = MemoryController();
    (c.state['history'] as List).add(_record());
    c.payload = {'kind': 'text', 'text': List.filled(400, '返修长正文').join('\n')};
    await tester.pumpWidget(
      ZClipApp(platform: ClientPlatform.macos, controller: c, floating: true),
    );
    await tester.pumpAndSettle();
    await tester.tap(_cardButton('预览'));
    await tester.pumpAndSettle();
    final bars = find.descendant(
      of: find.byType(Dialog),
      matching: find.byType(Scrollbar),
    );
    expect(bars, findsOneWidget);
    expect(tester.takeException(), isNull);
    // 基础调试变量在测试体内复位，不留给框架收尾校验。
    debugDefaultTargetPlatformOverride = null;
  });

  testWidgets('返修：非原点提示区域仍以全局鼠标坐标加偏移定位', (tester) async {
    final hints = HintController();
    await tester.pumpWidget(
      MaterialApp(
        home: HintHost(
          controller: hints,
          child: Scaffold(
            body: Stack(
              children: [
                Positioned(
                  left: 100,
                  top: 100,
                  width: 200,
                  height: 80,
                  child: HintRegion(
                    message: '返修提示',
                    child: Container(color: Colors.white),
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
    final mouse = await tester.createGesture(kind: PointerDeviceKind.mouse);
    await mouse.addPointer(location: Offset.zero);
    await mouse.moveTo(const Offset(120, 120));
    await tester.pump(const Duration(milliseconds: 510));
    expect(hints.layout!.left, 132);
    expect(hints.layout!.top, 138);
    await mouse.removePointer();
    await tester.pumpWidget(const SizedBox());
    hints.dispose();
  });

  testWidgets('返修：导航折叠的页面入口在展开时同样提供悬停说明', (tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1160, 800);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final c = MemoryController();
    await tester.pumpWidget(
      ZClipApp(platform: ClientPlatform.macos, controller: c),
    );
    await tester.pumpAndSettle();
    final mouse = await tester.createGesture(kind: PointerDeviceKind.mouse);
    await mouse.addPointer(location: Offset.zero);
    await mouse.moveTo(tester.getCenter(find.byIcon(Icons.devices_outlined)));
    await tester.pump(const Duration(milliseconds: 510));
    final hints = tester.widget<HintHost>(find.byType(HintHost)).controller;
    expect(hints.layout?.message, '设备');
    await mouse.removePointer();
    expect(tester.takeException(), isNull);
  });
}

/// 按原生当前协议模拟预览会话顺序，仅保存安全的外观元数据。
class PreviewOrderController extends MemoryController {
  /// 原生侧仍存活的活动预览会话（会话到字段值）。
  final active = <String, Map<String, int>>{};

  /// 按到达顺序记录的命令序列。
  final events = <String>[];

  /// 重现原生按会话覆盖和结束的顺序。
  @override
  Future<dynamic> command(String name, [JsonMap arguments = const {}]) async {
    if (name == 'appearancePreview') {
      final id = arguments['sessionId'] as String;
      active.putIfAbsent(id, () => <String, int>{});
      for (final field in [
        'mainWindowTranslucency',
        'floatingWindowTranslucency',
      ]) {
        if (arguments[field] is int) {
          active[id]![field] = arguments[field] as int;
        }
      }
      events.add('preview:$id');
    }
    if (name == 'appearancePreviewEnd') {
      final id = arguments['sessionId'] as String;
      active.remove(id);
      events.add('end:$id');
    }
    return super.command(name, arguments);
  }
}

/// 第二轮复检场景：预览会话顺序、复制与展示/预览生命周期、提示边界。
void recheckScenarios() {
  for (final fail in [false, true]) {
    testWidgets('复检：同一帧松开滑杆后会话必须结束，保存失败=$fail', (tester) async {
      tester.view.devicePixelRatio = 1;
      tester.view.physicalSize = const Size(1160, 1000);
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);
      final c = PreviewOrderController()..failSettings = fail;
      await tester.pumpWidget(
        ZClipApp(platform: ClientPlatform.macos, controller: c),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.text('设置').first);
      await tester.pumpAndSettle();
      final finder = find.byType(Slider).first;
      await tester.ensureVisible(finder);
      await tester.pumpAndSettle();
      // 真实手势在同一帧内移动并松开；存储快速完成，但当前帧的预览尚未投递。
      final gesture = await tester.startGesture(tester.getCenter(finder));
      await gesture.moveBy(const Offset(-60, 0));
      await gesture.up();
      await tester.idle();
      await tester.pump();
      await tester.idle();
      final remaining = c.active.map(
        (key, value) => MapEntry(key, Map<String, int>.of(value)),
      );
      final order = List<String>.of(c.events);
      await tester.pumpWidget(const SizedBox());
      expect(remaining, isEmpty, reason: '会话命令顺序：${order.join(' → ')}');
      // 同一会话内不得出现 end 之后的 preview。
      for (var i = 0; i < order.length; i++) {
        if (order[i].startsWith('end:')) {
          final session = order[i].substring(4);
          expect(
            order.skip(i + 1).where((e) => e == 'preview:$session'),
            isEmpty,
            reason: 'end 之后出现同会话 preview',
          );
        }
      }
    });
  }

  testWidgets('复检：连续调节二十次与双窗口字段，最终无活动会话', (tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1160, 1000);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final c = PreviewOrderController();
    await tester.pumpWidget(
      ZClipApp(platform: ClientPlatform.macos, controller: c),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('设置').first);
    await tester.pumpAndSettle();
    final sliders = find.byType(Slider);
    await tester.ensureVisible(sliders.first);
    await tester.pumpAndSettle();
    for (var i = 0; i < 20; i++) {
      // 每轮真实手势同帧移动并松开，值从 90 递减到 71。
      final gesture = await tester.startGesture(
        tester.getCenter(sliders.first),
      );
      await gesture.moveBy(const Offset(-3, 0));
      await gesture.up();
      await tester.idle();
      await tester.pump();
      await tester.idle();
    }
    // 第二轮调节换到浮窗字段：第二次设置不被第一次会话覆盖。
    final floatGesture = await tester.startGesture(
      tester.getCenter(sliders.last),
    );
    await floatGesture.moveBy(const Offset(-45, 0));
    await floatGesture.up();
    await tester.idle();
    await tester.pump();
    await tester.idle();
    expect(c.active, isEmpty, reason: '活动会话：${c.active.keys.toList()}');
    // 手势位移换算的数值存在取整，按范围断言最终参数。
    final mainSaved = c.state['settings']['mainWindowTranslucency'] as int;
    expect(mainSaved, inInclusiveRange(30, 99), reason: '主窗口最终值低于初始');
    final floatSaved = c.state['settings']['floatingWindowTranslucency'] as int;
    expect(floatSaved, inInclusiveRange(1, 99), reason: '快捷列表最终值低于初始');
    // 每个会话的 end 都在其最后一个 preview 之后。
    final ended = <String>{};
    for (final event in c.events) {
      if (event.startsWith('end:')) {
        ended.add(event.substring(4));
      }
    }
    for (final session in ended) {
      final previewIdx = c.events.lastIndexWhere(
        (e) => e == 'preview:$session',
      );
      final endIdx = c.events.indexOf('end:$session');
      expect(endIdx, greaterThan(previewIdx), reason: '会话 $session 顺序');
    }
  });

  testWidgets('复检：复制 A 未完成时打开 B 预览，A 不得再触发成功关闭', (tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(380, 510);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final c = DelayedCopyController();
    for (final id in ['A', 'B']) {
      (c.state['history'] as List).add({
        'id': id,
        'kind': 'text',
        'title': '复检记录 $id',
        'preview': '模拟摘要',
        'sourceName': '模拟设备',
        'created': 0,
      });
    }
    await tester.pumpWidget(
      ZClipApp(platform: ClientPlatform.macos, controller: c, floating: true),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('复检记录 A'));
    await tester.pump();
    // 打开 B 的预览：切换展示使旧复制反馈资格失效。
    await tester.tap(find.byIcon(Icons.open_in_full));
    await tester.pump(const Duration(milliseconds: 300));
    final previewWasOpen = find.byType(Dialog).evaluate().isNotEmpty;
    c.pendingCopy.complete(true);
    await tester.pumpAndSettle();
    final staleSuccess = c.desktopCalls
        .where((event) => event['phase'] == 'succeeded')
        .length;
    await tester.pumpWidget(const SizedBox());
    expect(previewWasOpen, isTrue);
    expect(staleSuccess, 0, reason: '新预览已打开，旧复制不得触发原生延迟关闭');
  });

  testWidgets('复检：已显示浮窗再次显式唤回后，旧复制反馈必须失效', (tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(380, 510);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final c = DelayedCopyController();
    (c.state['history'] as List).add({
      'id': 'R4',
      'kind': 'text',
      'title': '复检唤回记录',
      'preview': '模拟摘要',
      'sourceName': '模拟设备',
      'created': 0,
    });
    await tester.pumpWidget(
      ZClipApp(platform: ClientPlatform.macos, controller: c, floating: true),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('复检唤回记录'));
    await tester.pump();
    // 已可见时再次显式唤回：focusGeneration 变化即代表新展示代次。
    c.state['focusGeneration'] = 'explicit-reveal-2';
    c.setVisible(true);
    await tester.pump();
    c.pendingCopy.complete(true);
    await tester.pumpAndSettle();
    final staleSuccess = c.desktopCalls
        .where((event) => event['phase'] == 'succeeded')
        .length;
    await tester.pumpWidget(const SizedBox());
    expect(staleSuccess, 0);
  });

  testWidgets('复检：长悬停说明实际边界仍应保留八像素间距', (tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(320, 300);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final hints = HintController();
    final message = List.filled(90, '测').join();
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
    final actual = tester.getRect(box);
    await tester.pumpWidget(const SizedBox());
    hints.dispose();
    expect(actual.bottom, lessThanOrEqualTo(292), reason: '实际提示矩形：$actual');
    expect(actual.left, greaterThanOrEqualTo(8));
    expect(actual.right, lessThanOrEqualTo(312));
  });
}

/// 键盘调节滑杆：真实焦点与方向键事件，验证停止约 200ms 后只合并保存一次。
/// scope 指定调节的滑杆序号（0=主窗口、1=快捷列表）。
Future<void> keyboardSaveScenario(
  WidgetTester tester,
  MemoryController c, {
  required int sliderIndex,
  required String field,
  required String label,
}) async {
  tester.view.devicePixelRatio = 1;
  tester.view.physicalSize = const Size(1160, 1000);
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);
  await tester.pumpWidget(
    ZClipApp(platform: ClientPlatform.macos, controller: c),
  );
  await tester.pumpAndSettle();
  await tester.tap(find.text('设置').first);
  await tester.pumpAndSettle();
  final slider = find.byType(Slider).at(sliderIndex);
  await tester.ensureVisible(slider);
  await tester.pumpAndSettle();
  // 真实键盘路径：取得滑杆内部焦点节点后发送方向键，不直接调用 onChanged。
  final focus = find
      .descendant(of: slider, matching: find.byType(FocusableActionDetector))
      .first;
  tester.widget<FocusableActionDetector>(focus).focusNode!.requestFocus();
  await tester.pump();
  final before = c.calls.where((name) => name == 'settings').length;
  for (var i = 0; i < 4; i++) {
    await tester.sendKeyEvent(LogicalKeyboardKey.arrowLeft);
    await tester.pump(const Duration(milliseconds: 30));
  }
  // 连续输入期间不落盘；防抖窗口结束前仍不落盘。
  final during = c.calls.where((name) => name == 'settings').length - before;
  await tester.pump(const Duration(milliseconds: 150));
  final beforeWindowEnd =
      c.calls.where((name) => name == 'settings').length - before;
  await tester.pump(const Duration(milliseconds: 260));
  await tester.pump();
  final after = c.calls.where((name) => name == 'settings').length - before;
  await tester.pumpWidget(const SizedBox());
  expect(during, 0, reason: '$label：连续键盘调节期间不得落盘');
  expect(beforeWindowEnd, 0, reason: '$label：防抖窗口结束前不得落盘');
  expect(after, 1, reason: '$label：停止后应只保存一次');
  expect(c.state['settings'][field], isA<int>(), reason: '$label：最终值已保存');
}

/// 第三轮复检场景：键盘合并保存（F-01）。
void keyboardScenarios() {
  testWidgets('复检键盘：主窗口通透度连续方向键只合并保存一次', (tester) async {
    final c = MemoryController();
    await keyboardSaveScenario(
      tester,
      c,
      sliderIndex: 0,
      field: 'mainWindowTranslucency',
      label: '主窗口',
    );
    expect(tester.takeException(), isNull);
  });

  testWidgets('复检键盘：快捷列表通透度连续方向键只合并保存一次', (tester) async {
    final c = MemoryController();
    await keyboardSaveScenario(
      tester,
      c,
      sliderIndex: 1,
      field: 'floatingWindowTranslucency',
      label: '快捷列表',
    );
    expect(tester.takeException(), isNull);
  });

  testWidgets('复检键盘：防抖窗口内切换两条滑杆，两字段最终参数均正确', (tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1160, 1000);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final c = MemoryController();
    await tester.pumpWidget(
      ZClipApp(platform: ClientPlatform.macos, controller: c),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('设置').first);
    await tester.pumpAndSettle();
    final sliders = find.byType(Slider);
    await tester.ensureVisible(sliders.first);
    await tester.pumpAndSettle();
    final mainFocus = find
        .descendant(
          of: sliders.first,
          matching: find.byType(FocusableActionDetector),
        )
        .first;
    final floatFocus = find
        .descendant(
          of: sliders.last,
          matching: find.byType(FocusableActionDetector),
        )
        .first;
    tester.widget<FocusableActionDetector>(mainFocus).focusNode!.requestFocus();
    await tester.pump();
    await tester.sendKeyEvent(LogicalKeyboardKey.arrowLeft);
    await tester.pump(const Duration(milliseconds: 60));
    // 防抖窗口未结束就切换另一条滑杆继续键盘调节。
    tester
        .widget<FocusableActionDetector>(floatFocus)
        .focusNode!
        .requestFocus();
    await tester.pump();
    await tester.sendKeyEvent(LogicalKeyboardKey.arrowLeft);
    await tester.pump(const Duration(milliseconds: 60));
    await tester.sendKeyEvent(LogicalKeyboardKey.arrowLeft);
    await tester.pump(const Duration(milliseconds: 60));
    final before = c.calls.where((name) => name == 'settings').length;
    await tester.pump(const Duration(milliseconds: 300));
    await tester.pump();
    final after = c.calls.where((name) => name == 'settings').length - before;
    await tester.pumpWidget(const SizedBox());
    // 停止后合并保存一次，两个字段的最终值都不丢。
    expect(after, 1);
    expect(c.state['settings']['mainWindowTranslucency'], 99);
    expect(c.state['settings']['floatingWindowTranslucency'], 98);
    expect(tester.takeException(), isNull);
  });

  testWidgets('复检键盘：鼠标按住超过 250ms 不保存，松开只保存一次', (tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1160, 1000);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final c = MemoryController();
    await tester.pumpWidget(
      ZClipApp(platform: ClientPlatform.macos, controller: c),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('设置').first);
    await tester.pumpAndSettle();
    final slider = find.byType(Slider).first;
    await tester.ensureVisible(slider);
    await tester.pumpAndSettle();
    final before = c.calls.where((name) => name == 'settings').length;
    final gesture = await tester.startGesture(tester.getCenter(slider));
    await gesture.moveBy(const Offset(-30, 0));
    await tester.pump(const Duration(milliseconds: 250));
    expect(c.calls.where((name) => name == 'settings').length, before);
    await gesture.moveBy(const Offset(-20, 0));
    await tester.pump(const Duration(milliseconds: 250));
    expect(c.calls.where((name) => name == 'settings').length, before);
    await gesture.up();
    await tester.pump(const Duration(milliseconds: 300));
    await tester.pump();
    expect(
      c.calls.where((name) => name == 'settings').length,
      before + 1,
      reason: '松开后只提交一次',
    );
    expect(tester.takeException(), isNull);
  });

  testWidgets('复检键盘：键盘防抖未结束就离开设置页，不发生迟到保存', (tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1160, 1000);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final c = MemoryController();
    await tester.pumpWidget(
      ZClipApp(platform: ClientPlatform.macos, controller: c),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('设置').first);
    await tester.pumpAndSettle();
    final slider = find.byType(Slider).first;
    await tester.ensureVisible(slider);
    await tester.pumpAndSettle();
    final focus = find
        .descendant(of: slider, matching: find.byType(FocusableActionDetector))
        .first;
    tester.widget<FocusableActionDetector>(focus).focusNode!.requestFocus();
    await tester.pump();
    await tester.sendKeyEvent(LogicalKeyboardKey.arrowLeft);
    await tester.pump(const Duration(milliseconds: 30));
    final previewCount = c.previewCalls
        .where((p) => p['name'] == 'appearancePreview')
        .length;
    expect(previewCount, greaterThan(0));
    // 防抖窗口内离开设置页：取消未提交预览并结束会话，不发生迟到保存。
    await tester.tap(find.text('设备').first);
    await tester.pumpAndSettle();
    await tester.pump(const Duration(milliseconds: 300));
    await tester.pump();
    expect(c.calls.where((name) => name == 'settings'), isEmpty);
    expect(
      c.previewCalls.where((p) => p['name'] == 'appearancePreviewEnd'),
      isNotEmpty,
    );
    expect(tester.takeException(), isNull);
  });

  testWidgets('复检键盘：键盘调节保存失败只处理一次并恢复显示与外观', (tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1160, 1000);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final c = MemoryController();
    await tester.pumpWidget(
      ZClipApp(platform: ClientPlatform.macos, controller: c),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('设置').first);
    await tester.pumpAndSettle();
    final slider = find.byType(Slider).first;
    await tester.ensureVisible(slider);
    await tester.pumpAndSettle();
    final focus = find
        .descendant(of: slider, matching: find.byType(FocusableActionDetector))
        .first;
    tester.widget<FocusableActionDetector>(focus).focusNode!.requestFocus();
    await tester.pump();
    c.failSettings = true;
    await tester.sendKeyEvent(LogicalKeyboardKey.arrowLeft);
    await tester.pump(const Duration(milliseconds: 30));
    await tester.pump(const Duration(milliseconds: 300));
    await tester.pump();
    // 失败只处理一次：错误提示与结束命令各一次，无重复保存尝试。
    expect(find.text('模拟保存失败'), findsOneWidget);
    expect(
      c.previewCalls.where((p) => p['name'] == 'appearancePreviewEnd'),
      hasLength(1),
    );
    expect(c.state['settings']['mainWindowTranslucency'], 100);
    // 显示值恢复已保存数值，控件重新可用。
    expect(find.text('100%'), findsWidgets);
    c.failSettings = false;
    await tester.pumpWidget(const SizedBox());
    expect(tester.takeException(), isNull);
  });
}

/// 主入口依次执行原有场景、第一轮返修场景与第二轮复检场景。
void main() {
  originalMain();
  reworkScenarios();
  recheckScenarios();
  keyboardScenarios();
}

/// 统一的模拟记录。
JsonMap _record() => {
  'id': 'mock-record',
  'kind': 'text',
  'title': '模拟标题',
  'preview': '模拟摘要',
  'sourceName': '模拟 Mac',
  'created': 1000,
};

/// 定位记录卡片上由提示区域包裹的图标按钮。
Finder _cardButton(String message) => find
    .descendant(
      of: find.byWidgetPredicate(
        (w) => w is HintRegion && w.message == message,
      ),
      matching: find.byType(IconButton),
    )
    .first;

/// 定位导航栏底部标注为指定说明的折叠按钮。
Finder _navToggle(String message) => find
    .descendant(
      of: find.byWidgetPredicate(
        (w) => w is HintRegion && w.message == message,
      ),
      matching: find.byType(IconButton),
    )
    .first;
