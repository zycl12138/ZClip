import 'dart:async';

import 'package:flutter/painting.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:zclip_core/zclip_core.dart';
import 'package:zclip_desktop/zclip_desktop.dart';

import 'fakes.dart';

/// 装配全部内存替身，不访问数据库、剪贴板或网络。
Future<DesktopController> createController({
  FakeStore? store,
  FakeBridge? bridge,
  Future<void> Function()? prepareBridge,
}) async {
  final controller = DesktopController(
    store: store ?? FakeStore(),
    crypto: FakeCrypto(),
    transport: FakeTransport(),
    platform: FakePlatform(),
    bridge: bridge ?? FakeBridge(),
    defaults: DesktopDefaults.windows(),
    prepareBridge: prepareBridge,
  );
  await controller.initialize();
  addTearDown(() async {
    await controller.engine.close();
    controller.dispose();
  });
  return controller;
}

/// 第一次剪贴板写入被门闩挡住，用于验证退出等待与拒绝新请求。
class GatedPlatform extends FakePlatform {
  /// 第一次写入的完成门闩。
  final gate = Completer<void>();

  /// 实际执行的写入次数。
  int writes = 0;

  /// 第一次写入等待门闩，其余立即成功。
  @override
  Future<bool> writeClipboard(
    ClipboardContent content, {
    int? expectedChangeCount,
  }) async {
    writes++;
    if (writes == 1) await gate.future;
    return true;
  }
}

/// 检查 Windows 默认值、快捷键事务和浮窗代理的行为。
void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test('原生通道就绪前不初始化服务，等待失败以受控错误展示', () async {
    final gate = Completer<void>();
    final bridge = FakeBridge();
    final initializing = createController(
      bridge: bridge,
      prepareBridge: () => gate.future,
    );
    await Future<void>.delayed(Duration.zero);
    expect(bridge.calls, isEmpty);
    gate.complete();
    expect((await initializing).state['ready'], isTrue);
    final failedBridge = FakeBridge();
    final failed = await createController(
      bridge: failedBridge,
      prepareBridge: () async {
        throw const ZClipException('native', '模拟通道未就绪');
      },
    );
    expect(failed.state['ready'], isFalse);
    expect(failed.state['error'], '模拟通道未就绪');
    expect(failedBridge.calls, isEmpty);
  });

  test('副引擎等待失败时展示错误，不抛出未处理的通道异常', () async {
    final floating = DesktopFloatingController(
      prepareBridge: () async {
        throw const ZClipException('native', '模拟副通道未就绪');
      },
    );
    await floating.initialize();
    expect(floating.state['ready'], isFalse);
    expect(floating.state['error'], '模拟副通道未就绪');
    floating.dispose();
  });

  test('首次启动注入 Windows 默认名称与 Ctrl+Shift+V，已有设置不被覆盖', () async {
    final first = await createController();
    expect(first.state['ready'], isTrue);
    expect(first.state['identity']['name'], '我的 Windows 电脑');
    expect(first.engine.settings['shortcut'], {
      'key': 'v',
      'ctrl': true,
      'alt': false,
      'shift': true,
      'meta': false,
    });
    expect(first.state['desktop']['materialSupported'], isTrue);

    final store = FakeStore();
    store.values['meta|settings'] = {
      'name': '书房 PC',
      'shortcut': {'key': 'k', 'ctrl': true, 'alt': true},
    };
    final second = await createController(store: store);
    expect(second.state['identity']['name'], '书房 PC');
    expect(second.engine.settings['shortcut']['key'], 'k');
  });

  test('快捷键先准备、保存成功后提交，并应用桌面能力', () async {
    final bridge = FakeBridge();
    final controller = await createController(bridge: bridge);
    bridge.calls.clear();
    await controller.command('settings', {
      'shortcut': {'key': 'K', 'ctrl': true, 'alt': true, 'shift': false},
    });
    expect(bridge.calls, [
      'desktop.shortcut.prepare',
      'desktop.shortcut.commit',
      'desktop.apply',
    ]);
    expect(controller.engine.settings['shortcut']['key'], 'k');
    expect(controller.engine.settings['shortcut']['alt'], isTrue);
  });

  test('保存设置失败时撤销新注册并继续使用旧组合', () async {
    final store = FakeStore();
    final bridge = FakeBridge();
    final controller = await createController(store: store, bridge: bridge);
    final before = Map<String, dynamic>.from(
      controller.engine.settings['shortcut'] as Map,
    );
    store.failNext = true;
    bridge.calls.clear();
    await expectLater(
      controller.command('settings', {
        'shortcut': {'key': 'j', 'ctrl': true, 'shift': true},
      }),
      throwsA(isA<ZClipException>()),
    );
    expect(bridge.calls, [
      'desktop.shortcut.prepare',
      'desktop.shortcut.rollback',
    ]);
    expect(controller.engine.settings['shortcut'], before);
    expect(
      (store.values['meta|settings'] ?? {})['shortcut'],
      isNot(containsPair('key', 'j')),
    );
  });

  test('新组合准备失败时不保存设置，也不提交或回滚', () async {
    final bridge = FakeBridge()..failPrepare = true;
    final controller = await createController(bridge: bridge);
    final before = Map<String, dynamic>.from(controller.engine.settings);
    bridge.calls.clear();
    await expectLater(
      controller.command('settings', {
        'shortcut': {'key': 'j', 'ctrl': true},
      }),
      throwsA(isA<ZClipException>()),
    );
    expect(bridge.calls, ['desktop.shortcut.prepare']);
    expect(controller.engine.settings['shortcut'], before['shortcut']);
  });

  test('退出开始后拒绝新复制，等待已接纳复制且重复退出只清理一次', () async {
    final store = FakeStore();
    store.values['history|fixture'] = {
      'id': 'fixture',
      'created': 1,
      'content': {'kind': 'text', 'text': 'ZCLIP-SYNTHETIC-FIXTURE'},
    };
    final platform = GatedPlatform();
    final bridge = FakeBridge();
    final controller = DesktopController(
      store: store,
      crypto: FakeCrypto(),
      transport: FakeTransport(),
      platform: platform,
      bridge: bridge,
      defaults: DesktopDefaults.windows(),
    );
    await controller.initialize();
    final first = controller.command('copy', {'id': 'fixture'});
    await Future<void>.delayed(Duration.zero);
    final quitting = controller.command('quit');
    final repeated = controller.command('quit');
    var lateRejected = false;
    final late = controller
        .command('copy', {'id': 'fixture'})
        .then<void>(
          (_) {},
          onError: (Object error) {
            lateRejected = error is ZClipException && error.code == 'quitting';
          },
        );
    platform.gate.complete();
    await first;
    await late;
    await quitting;
    await repeated;
    expect(lateRejected, isTrue);
    expect(platform.writes, 1);
    expect(bridge.calls.where((call) => call == 'desktop.quit'), hasLength(1));
    controller.dispose();
  });

  test('复制请求按顺序执行，容量为 128 时受控拒绝第 129 项', () async {
    var running = 0;
    var maximum = 0;
    final gate = Completer<void>();
    final queue = CopyRequestQueue((id) async {
      running++;
      maximum = running > maximum ? running : maximum;
      if (id == 'first') await gate.future;
      running--;
      return true;
    });
    final results = <Future<bool>>[];
    for (var i = 0; i < 128; i++) {
      results.add(queue.submit('id-$i'));
    }
    await expectLater(
      queue.submit('overflow'),
      throwsA(
        isA<ZClipException>().having((error) => error.code, 'code', 'busy'),
      ),
    );
    gate.complete();
    expect(await Future.wait(results), everyElement(isTrue));
    expect(maximum, 1);
    await queue.awaitIdle();
  });

  test('复制单次失败返回 false 但不阻断后续，awaitIdle 等待全部落定', () async {
    final writes = <String>[];
    final queue = CopyRequestQueue((id) async {
      writes.add(id);
      if (id == 'A') throw StateError('模拟失败');
      return true;
    });
    final first = queue.submit('A');
    final second = queue.submit('B');
    expect(await first, isFalse);
    expect(await second, isTrue);
    await queue.awaitIdle();
    expect(writes, ['A', 'B']);
  });

  test('图片缓存预算每次配置保持 24MiB 与 64 项', () {
    configureDesktopImageBudget();
    configureDesktopImageBudget();
    final cache = PaintingBinding.instance.imageCache;
    expect(cache.maximumSizeBytes, 24 * 1024 * 1024);
    expect(cache.maximumSize, 64);
  });

  test('浮窗代理接收快照、可见性与焦点，销毁后不保留状态', () async {
    final binding = TestWidgetsFlutterBinding.ensureInitialized();
    const channel = MethodChannel('zclip/ui');
    const codec = StandardMethodCodec();
    binding.defaultBinaryMessenger.setMockMethodCallHandler(channel, (
      call,
    ) async {
      if (call.method == 'snapshot') {
        return {'ready': true, 'floatingVisible': true, 'history': <Object>[]};
      }
      if (call.method == 'command') return 'forwarded';
      return null;
    });
    addTearDown(
      () => binding.defaultBinaryMessenger.setMockMethodCallHandler(
        channel,
        null,
      ),
    );
    final controller = DesktopFloatingController();
    expect(controller.state['floatingVisible'], isFalse);
    await controller.initialize();
    expect(controller.state['floatingVisible'], isTrue);
    await binding.defaultBinaryMessenger.handlePlatformMessage(
      'zclip/ui',
      codec.encodeMethodCall(const MethodCall('visibility', false)),
      (_) {},
    );
    expect(controller.state['floatingVisible'], isFalse);
    await binding.defaultBinaryMessenger.handlePlatformMessage(
      'zclip/ui',
      codec.encodeMethodCall(
        const MethodCall('state', {
          'ready': true,
          'floatingVisible': true,
          'history': <Object>[],
        }),
      ),
      (_) {},
    );
    expect(controller.state['history'], isEmpty);
    await binding.defaultBinaryMessenger.handlePlatformMessage(
      'zclip/ui',
      codec.encodeMethodCall(const MethodCall('focus')),
      (_) {},
    );
    expect(controller.state['focusGeneration'], isA<String>());
    expect(await controller.command('copy', {'id': 'x'}), 'forwarded');
    controller.dispose();
    expect(controller.state['ready'], isFalse);
    expect(controller.state.containsKey('history'), isFalse);
  });

  test('副窗隐藏时不传输历史快照，仅元数据变化更新原生，显式展开恢复最新快照', () async {
    final binding = TestWidgetsFlutterBinding.ensureInitialized();
    const channel = MethodChannel('zclip/ui');
    const codec = StandardMethodCodec();
    final uiCalls = <MethodCall>[];
    final appliedVersions = <String, int>{};
    void recordVersions(Map<dynamic, dynamic> map) {
      for (final key in [
        'historyVersion',
        'tasksVersion',
        'membersVersion',
        'appearanceVersion',
      ]) {
        if (map[key] is int) appliedVersions[key] = map[key] as int;
      }
    }

    binding.defaultBinaryMessenger.setMockMethodCallHandler(channel, (
      call,
    ) async {
      uiCalls.add(call);
      if (call.method == 'publishFloating' && call.arguments is Map) {
        recordVersions(call.arguments as Map);
        return {
          'delivered': true,
          'versions': Map<String, int>.of(appliedVersions),
        };
      }
      return null;
    });
    addTearDown(
      () => binding.defaultBinaryMessenger.setMockMethodCallHandler(
        channel,
        null,
      ),
    );
    final store = FakeStore();
    store.values['history|h1'] = {
      'id': 'h1',
      'created': DateTime.now().millisecondsSinceEpoch,
      'kind': 'text',
      'title': '初始记录',
      'preview': '初始记录',
      'sourceName': '测试电脑',
      'bytes': 12,
      'content': {'kind': 'text', 'text': '初始记录'},
    };
    final controller = await createController(store: store);
    // 初始化只推送必要原生元数据，隐藏期间不推送历史和任务。
    expect(uiCalls.where((c) => c.method == 'publishMeta'), hasLength(1));
    expect(uiCalls.where((c) => c.method == 'publishFloating'), isEmpty);
    final meta = Map<String, dynamic>.from(
      uiCalls.firstWhere((c) => c.method == 'publishMeta').arguments as Map,
    );
    expect(meta['ready'], isTrue);
    expect(meta.containsKey('history'), isFalse);
    expect(meta.containsKey('tasks'), isFalse);
    uiCalls.clear();

    // 成功复制不改变任何业务状态，不触发重复通知或通道推送。
    var notifications = 0;
    controller.addListener(() => notifications++);
    expect(await controller.command('copy', {'id': 'h1'}), isTrue);
    expect(notifications, 0);
    expect(uiCalls, isEmpty);

    // 隐藏期间修改仅主窗口关心的偏好（如侧栏折叠），只触发一次主窗通知，不推副窗。
    await controller.command('settings', {'sidebarCollapsed': true});
    expect(notifications, 1);
    expect(uiCalls.where((c) => c.method == 'publishFloating'), isEmpty);
    // 隐藏期间切换同步开关：更新原生托盘/菜单栏元数据，不推副窗大快照。
    await controller.command('toggleSync');
    expect(uiCalls.where((c) => c.method == 'publishMeta'), hasLength(1));
    expect(uiCalls.where((c) => c.method == 'publishFloating'), isEmpty);
    uiCalls.clear();

    // 隐藏期间删除历史：不向副窗传输。
    await controller.command('delete', {'id': 'h1'});
    expect(uiCalls.where((c) => c.method == 'publishFloating'), isEmpty);

    // 显式展开浮窗：携带空的已确认版本，返回最新完整快照。
    Map<String, dynamic>? revealReply;
    await binding.defaultBinaryMessenger.handlePlatformMessage(
      'zclip/ui',
      codec.encodeMethodCall(
        MethodCall('floatingVisibility', {
          'visible': true,
          'versions': Map<String, int>.of(appliedVersions),
        }),
      ),
      (data) {
        revealReply = Map<String, dynamic>.from(
          codec.decodeEnvelope(data!) as Map,
        );
      },
    );
    expect(revealReply?['ready'], isTrue);
    expect(revealReply?['history'], isEmpty);
    expect(revealReply?['historyVersion'], controller.state['historyVersion']);
    expect(revealReply?['appearanceVersion'], isA<int>());
    recordVersions(revealReply!);

    // 再次隐藏再展开（携带已确认版本且无变化）：返回 unchanged，不再复制历史。
    await binding.defaultBinaryMessenger.handlePlatformMessage(
      'zclip/ui',
      codec.encodeMethodCall(
        MethodCall('floatingVisibility', {
          'visible': false,
          'versions': Map<String, int>.of(appliedVersions),
        }),
      ),
      (_) {},
    );
    Map<String, dynamic>? unchangedReply;
    await binding.defaultBinaryMessenger.handlePlatformMessage(
      'zclip/ui',
      codec.encodeMethodCall(
        MethodCall('floatingVisibility', {
          'visible': true,
          'versions': Map<String, int>.of(appliedVersions),
        }),
      ),
      (data) {
        unchangedReply = Map<String, dynamic>.from(
          codec.decodeEnvelope(data!) as Map,
        );
      },
    );
    expect(unchangedReply?['unchanged'], isTrue);

    // 浮窗可见时修改主题：仅发送增量 partial 状态，不重复复制 history 和 tasks。
    uiCalls.clear();
    await controller.command('settings', {'theme': 'dark'});
    final floatingPushes = uiCalls
        .where((c) => c.method == 'publishFloating')
        .toList();
    expect(floatingPushes, hasLength(1));
    final partial = Map<String, dynamic>.from(
      floatingPushes.single.arguments as Map,
    );
    expect(partial['partial'], isTrue);
    expect(partial.containsKey('history'), isFalse);
    expect(partial.containsKey('tasks'), isFalse);
    expect(partial.containsKey('historyVersion'), isFalse);
    expect(partial['appearanceVersion'], isA<int>());
    expect((partial['settings'] as Map)['theme'], 'dark');
  });

  test('快速显隐丢弃推送或展开回复时按轻量版本对齐补齐，不丢快照也不重复全量传输', () async {
    final binding = TestWidgetsFlutterBinding.ensureInitialized();
    const channel = MethodChannel('zclip/ui');
    const codec = StandardMethodCodec();
    final appliedVersions = <String, int>{};
    var dropNextPublish = false;
    void recordVersions(Map<dynamic, dynamic> map) {
      for (final key in [
        'historyVersion',
        'tasksVersion',
        'membersVersion',
        'appearanceVersion',
      ]) {
        if (map[key] is int) appliedVersions[key] = map[key] as int;
      }
    }

    binding.defaultBinaryMessenger.setMockMethodCallHandler(channel, (
      call,
    ) async {
      if (call.method == 'publishFloating' && call.arguments is Map) {
        if (dropNextPublish) {
          return {
            'delivered': false,
            'versions': Map<String, int>.of(appliedVersions),
          };
        }
        recordVersions(call.arguments as Map);
        return {
          'delivered': true,
          'versions': Map<String, int>.of(appliedVersions),
        };
      }
      return null;
    });
    addTearDown(
      () => binding.defaultBinaryMessenger.setMockMethodCallHandler(
        channel,
        null,
      ),
    );
    final store = FakeStore();
    store.values['history|h1'] = {
      'id': 'h1',
      'created': DateTime.now().millisecondsSinceEpoch,
      'kind': 'text',
      'title': '初始记录',
      'preview': '初始记录',
      'sourceName': '测试电脑',
      'bytes': 12,
      'content': {'kind': 'text', 'text': '初始记录'},
    };
    final controller = await createController(store: store);

    Future<Map<String, dynamic>?> notifyVisibility(bool visible) async {
      Map<String, dynamic>? reply;
      await binding.defaultBinaryMessenger.handlePlatformMessage(
        'zclip/ui',
        codec.encodeMethodCall(
          MethodCall('floatingVisibility', {
            'visible': visible,
            'versions': Map<String, int>.of(appliedVersions),
          }),
        ),
        (data) {
          final decoded = codec.decodeEnvelope(data!);
          if (decoded is Map) reply = Map<String, dynamic>.from(decoded);
        },
      );
      return reply;
    }

    // 首次展开并由副窗确认收到完整快照。
    final initial = await notifyVisibility(true);
    expect(initial?['history'], hasLength(1));
    recordVersions(initial!);

    // 场景 1：原生刚隐藏但主引擎尚未收到隐藏事件，publishFloating 被原生丢弃。
    dropNextPublish = true;
    await controller.command('delete', {'id': 'h1'});
    await Future<void>.delayed(Duration.zero);
    await notifyVisibility(false);
    dropNextPublish = false;

    // 再次展开：仅增量补发变化的 history，不重发未变化的 tasks 与 members。
    final recoveredHistory = await notifyVisibility(true);
    expect(recoveredHistory?['unchanged'], isNot(true));
    expect(recoveredHistory?['partial'], isTrue);
    expect(recoveredHistory?['history'], isEmpty);
    expect(recoveredHistory?.containsKey('tasks'), isFalse);
    expect(recoveredHistory?.containsKey('members'), isFalse);
    recordVersions(recoveredHistory!);

    // 场景 2：隐藏期间改主题，快速“展开->立刻隐藏”导致展开回复被原生丢弃（未更新 appliedVersions）。
    await notifyVisibility(false);
    await controller.command('settings', {'theme': 'dark'});
    final droppedReveal = await notifyVisibility(true);
    expect(droppedReveal?['partial'], isTrue);
    expect((droppedReveal?['settings'] as Map)['theme'], 'dark');
    // 故意不调用 recordVersions，模拟原生隐藏丢弃该次回复。
    await notifyVisibility(false);

    // 再次真正展开：因副窗确认版本仍落后，主引擎补发该增量，确认后再次显隐返回 unchanged。
    final recoveredTheme = await notifyVisibility(true);
    expect(recoveredTheme?['unchanged'], isNot(true));
    expect(recoveredTheme?['partial'], isTrue);
    expect((recoveredTheme?['settings'] as Map)['theme'], 'dark');
    expect(recoveredTheme?.containsKey('history'), isFalse);
    recordVersions(recoveredTheme!);

    await notifyVisibility(false);
    final aligned = await notifyVisibility(true);
    expect(aligned?['unchanged'], isTrue);
  });

  test('并发异步命令重叠退出后在途计数归零，失败和初始化重叠均不吞后续通知', () async {
    // 复现主窗口用例：两个并发 refreshDesktop 重叠后，核心更新设置仍必须通知监听者。
    final controller = await createController();
    var count = 0;
    controller.addListener(() => count++);
    await Future.wait([
      controller.command('refreshDesktop'),
      controller.command('refreshDesktop'),
    ]);
    count = 0;
    await controller.engine.updateSettings({'theme': 'dark'});
    expect(count, 1);
    expect((controller.state['settings'] as Map)['theme'], 'dark');

    // 并发重叠中一个先完成修改状态，另一个后完成抛错：最后离开时合并通知一次，且不阻塞后续。
    final overlapBridge = _GatedDesktopBridge();
    final overlap = await createController(bridge: overlapBridge);
    var overlapCount = 0;
    overlap.addListener(() => overlapCount++);
    final applyGate = Completer<void>();
    overlapBridge.applyGate = applyGate;
    overlapBridge.failGatedApply = true;
    final failing = overlap.command('refreshDesktop');
    final succeeding = overlap.command('openSettings');
    await succeeding;
    expect(overlapCount, 0);
    applyGate.complete();
    await expectLater(failing, throwsA(isA<ZClipException>()));
    expect(overlapCount, 1);
    expect(overlap.state['requestedPage'], isNotNull);
    overlapCount = 0;
    await overlap.engine.updateSettings({'theme': 'dark'});
    expect(overlapCount, 1);

    // 初始化与命令并发重叠时，初始化通知与后续变更通知均不丢失。
    final initGate = Completer<void>();
    final initBridge = _GatedDesktopBridge()..initGate = initGate;
    final boot = DesktopController(
      store: FakeStore(),
      crypto: FakeCrypto(),
      transport: FakeTransport(),
      platform: FakePlatform(),
      bridge: initBridge,
      defaults: DesktopDefaults.windows(),
    );
    var bootCount = 0;
    boot.addListener(() => bootCount++);
    addTearDown(() async {
      await boot.engine.close();
      boot.dispose();
    });
    final initializing = boot.initialize();
    await Future<void>.delayed(Duration.zero);
    await boot.command('shortcutFailed');
    initGate.complete();
    await initializing;
    expect(boot.state['ready'], isTrue);
    expect(boot.state['notice'], contains('全局快捷键注册失败'));
    expect(bootCount, greaterThanOrEqualTo(1));
    bootCount = 0;
    await boot.engine.updateSettings({'theme': 'dark'});
    expect(bootCount, 1);
  });

  test('浮窗代理合并增量快照时不丢历史，且 state 更新保留焦点代次', () async {
    final binding = TestWidgetsFlutterBinding.ensureInitialized();
    const channel = MethodChannel('zclip/ui');
    const codec = StandardMethodCodec();
    binding.defaultBinaryMessenger.setMockMethodCallHandler(channel, (
      call,
    ) async {
      if (call.method == 'snapshot') {
        return {
          'ready': true,
          'floatingVisible': true,
          'historyVersion': 1,
          'history': [
            {'id': 'h1', 'title': '保留记录'},
          ],
          'tasks': <Object>[],
          'settings': {'theme': 'light'},
        };
      }
      return null;
    });
    addTearDown(
      () => binding.defaultBinaryMessenger.setMockMethodCallHandler(
        channel,
        null,
      ),
    );
    final controller = DesktopFloatingController();
    await controller.initialize();
    await binding.defaultBinaryMessenger.handlePlatformMessage(
      'zclip/ui',
      codec.encodeMethodCall(const MethodCall('focus')),
      (_) {},
    );
    final focusBefore = controller.state['focusGeneration'];
    expect(focusBefore, isA<String>());
    Map<String, dynamic>? ackVersions;
    await binding.defaultBinaryMessenger.handlePlatformMessage(
      'zclip/ui',
      codec.encodeMethodCall(
        const MethodCall('state', {
          'partial': true,
          'ready': true,
          'floatingVisible': true,
          'appearanceVersion': 2,
          'settings': {'theme': 'dark'},
        }),
      ),
      (data) {
        ackVersions = Map<String, dynamic>.from(
          codec.decodeEnvelope(data!) as Map,
        );
      },
    );
    expect((controller.state['history'] as List), hasLength(1));
    expect((controller.state['settings'] as Map)['theme'], 'dark');
    expect(controller.state['focusGeneration'], focusBefore);
    expect(ackVersions, {'historyVersion': 1, 'appearanceVersion': 2});
    controller.dispose();
  });

  test('按作用域取消过期搜索且主副窗互不串扰', () async {
    final firstMain = Completer<void>();
    final floatingQuery = Completer<void>();
    final store = _GatedSearchStore({
      'main:a': firstMain,
      'floating:keep': floatingQuery,
    });
    store.values['history|h1'] = {
      'id': 'h1',
      'created': 10,
      'kind': 'text',
      'title': 'a keep',
      'content': {'kind': 'text', 'text': 'a keep'},
    };
    final bridge = FakeBridge();
    final controller = DesktopController(
      store: store,
      crypto: FakeCrypto(),
      transport: FakeTransport(),
      platform: FakePlatform(),
      bridge: bridge,
      defaults: DesktopDefaults.windows(),
    );
    await controller.initialize();
    addTearDown(() async {
      await controller.engine.close();
      controller.dispose();
    });

    final staleMain = controller.command('search', {
      'query': 'a',
      'scope': 'main',
    });
    final activeFloating = controller.command('search', {
      'query': 'keep',
      'scope': 'floating',
    });
    // 主窗发起更新查询，旧主窗结果应被丢弃，但不影响副窗。
    final freshMain = controller.command('search', {
      'query': 'keep',
      'scope': 'main',
    });
    firstMain.complete();
    floatingQuery.complete();
    expect(await staleMain, isEmpty);
    expect(await freshMain, hasLength(1));
    expect(await activeFloating, hasLength(1));

    // 主动取消主窗搜索会通知原生层。
    bridge.calls.clear();
    await controller.command('searchCancel', {'scope': 'main'});
    expect(bridge.calls, contains('store.cancelSearch'));
  });

  test('macOS 默认值、菜单栏提示及首次无显式快捷键在冲突与失败下均正确回滚', () async {
    final store = FakeStore();
    final bridge = FakeBridge();
    final controller = DesktopController(
      store: store,
      crypto: FakeCrypto('mac-test'),
      transport: FakeTransport(),
      platform: FakePlatform(),
      bridge: bridge,
      defaults: DesktopDefaults.macos(),
      seedDefaults: false,
    );
    await controller.initialize();
    addTearDown(() async {
      await controller.engine.close();
      controller.dispose();
    });
    expect(controller.engine.settings['shortcut'], isNull);

    // 首次无显式快捷键 + 准备冲突：保持无显式快捷键，不提交也不回滚。
    bridge.failPrepare = true;
    bridge.calls.clear();
    await expectLater(
      controller.command('settings', {
        'shortcut': {'key': 'k', 'meta': true, 'shift': true},
      }),
      throwsA(isA<ZClipException>()),
    );
    expect(bridge.calls, ['desktop.shortcut.prepare']);
    expect(controller.engine.settings['shortcut'], isNull);
    bridge.failPrepare = false;

    // 首次无显式快捷键 + 存储保存失败：调用 rollback，保持无显式快捷键。
    store.failNext = true;
    bridge.calls.clear();
    await expectLater(
      controller.command('settings', {
        'shortcut': {'key': 'k', 'meta': true, 'shift': true},
      }),
      throwsA(isA<ZClipException>()),
    );
    expect(bridge.calls, [
      'desktop.shortcut.prepare',
      'desktop.shortcut.rollback',
    ]);
    expect(controller.engine.settings['shortcut'], isNull);

    // 首次无显式快捷键 + commit 失败：调用 rollback 并清除刚写入的新快捷键。
    bridge.failCommit = true;
    bridge.calls.clear();
    await expectLater(
      controller.command('settings', {
        'shortcut': {'key': 'k', 'meta': true, 'shift': true},
      }),
      throwsA(isA<ZClipException>()),
    );
    expect(bridge.calls, [
      'desktop.shortcut.prepare',
      'desktop.shortcut.commit',
      'desktop.shortcut.rollback',
    ]);
    expect(controller.engine.settings['shortcut'], isNull);
    bridge.failCommit = false;

    // macOS 快捷键失败提示文案保留“菜单栏入口”。
    await controller.command('shortcutFailed');
    expect(controller.state['notice'], contains('菜单栏入口'));
  });
}

/// 可阻塞初始化或桌面应用的内存桥接替身，用于验证并发命令与失败重叠场景。
class _GatedDesktopBridge extends FakeBridge {
  /// 初始化阻塞门闩。
  Completer<void>? initGate;

  /// `desktop.apply` 阻塞门闩。
  Completer<void>? applyGate;

  /// `desktop.apply` 放行后是否模拟失败。
  bool failGatedApply = false;

  /// 在指定方法上按测试门闩挂起或抛出受控错误。
  @override
  Future<dynamic> call(String method, [JsonMap arguments = const {}]) async {
    if (method == 'initialize' && initGate != null) {
      await initGate!.future;
    }
    if (method == 'desktop.apply' && applyGate != null) {
      final gate = applyGate!;
      applyGate = null;
      await gate.future;
      if (failGatedApply) {
        failGatedApply = false;
        throw const ZClipException('desktop', '模拟桌面应用失败');
      }
    }
    return super.call(method, arguments);
  }
}

/// 可按 `scope:query` 阻塞指定查询的内存存储替身，用于验证并发搜索隔离。
class _GatedSearchStore extends FakeStore {
  /// 注入需手动放行的查询门闩映射。
  _GatedSearchStore(this.gates);

  /// 键为 `scope:query` 的阻塞门闩。
  final Map<String, Completer<void>> gates;

  /// 若命中测试门闩则先挂起，放行后再返回内存分页结果。
  @override
  Future<List<JsonMap>> list(
    String collection, {
    int offset = 0,
    int limit = 10000,
    String query = '',
    String? kind,
    int? beforeCreated,
    String? beforeId,
    String? scope,
  }) async {
    final gate = gates['${scope ?? ''}:$query'];
    if (gate != null) await gate.future;
    return super.list(
      collection,
      offset: offset,
      limit: limit,
      query: query,
      kind: kind,
      beforeCreated: beforeCreated,
      beforeId: beforeId,
      scope: scope,
    );
  }
}
