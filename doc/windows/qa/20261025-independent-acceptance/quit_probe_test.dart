import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:zclip_core/zclip_core.dart';
import 'package:zclip_desktop/zclip_desktop.dart';

import '../../../../packages/zclip_desktop/test/fakes.dart';

/// 用内存门闩控制第一次复制完成，不访问真实剪贴板。
class GatedPlatform extends FakePlatform {
  /// 第一次写入的完成门闩。
  final gate = Completer<void>();

  /// 已执行的写入次数。
  int writes = 0;

  /// 第一次复制等待门闩，其余立即成功。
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

/// 独立复现退出期间仍接纳新复制的行为。
void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  test('退出开始后拒绝新复制，同时等待已经接纳的复制落定', () async {
    final store = FakeStore();
    store.values['history|fixture'] = {
      'id': 'fixture',
      'created': 1,
      'content': {'kind': 'text', 'text': 'ZCLIP-SYNTHETIC-FIXTURE'},
    };
    final platform = GatedPlatform();
    final controller = DesktopController(
      store: store,
      crypto: FakeCrypto(),
      transport: FakeTransport(),
      platform: platform,
      bridge: FakeBridge(),
      defaults: DesktopDefaults.windows(),
    );
    await controller.initialize();
    final first = controller.command('copy', {'id': 'fixture'});
    await Future<void>.delayed(Duration.zero);
    final quitting = controller.command('quit');
    var lateRejected = false;
    final late = controller.command('copy', {'id': 'fixture'}).then<void>(
      (_) {},
      onError: (Object _) { lateRejected = true; },
    );
    platform.gate.complete();
    await first;
    await late;
    await quitting;
    controller.dispose();
    expect(lateRejected, isTrue, reason: '退出请求后不得继续接纳复制');
    expect(platform.writes, 1, reason: '只有退出前接纳的一次请求可以写入');
  });
}
