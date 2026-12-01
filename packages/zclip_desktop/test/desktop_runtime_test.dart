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
}
