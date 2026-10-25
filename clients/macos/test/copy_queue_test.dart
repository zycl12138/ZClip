import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:zclip_macos/platform/macos_services.dart';

/// 仅用内存延迟模拟慢速复制，不访问剪贴板、数据库或网络。
void main() {
  test('慢请求 A 未完成时提交 B，B 等待 A 完成后才写入', () async {
    final writes = <String>[];
    final gate = Completer<void>();
    final queue = CopyRequestQueue((id) async {
      writes.add(id);
      if (id == 'A') await gate.future;
      return true;
    });
    final first = queue.submit('A');
    // A 已开始执行并阻塞，此时提交更快的 B。
    await Future<void>.delayed(Duration.zero);
    final second = queue.submit('B');
    gate.complete();
    expect(await first, isTrue);
    expect(await second, isTrue);
    // 较慢的旧请求不会最后覆盖新请求的顺序。
    expect(writes, ['A', 'B']);
  });

  test('相邻相同记录不被合并，A→B→A 各自执行', () async {
    final writes = <String>[];
    final queue = CopyRequestQueue((id) async {
      writes.add(id);
      return true;
    });
    final results = [queue.submit('A'), queue.submit('B'), queue.submit('A')];
    for (final result in results) {
      expect(await result, isTrue);
    }
    expect(writes, ['A', 'B', 'A']);
  });

  test('单次失败返回 false 且不阻断后续请求', () async {
    final writes = <String>[];
    var shouldFail = true;
    final queue = CopyRequestQueue((id) async {
      writes.add(id);
      if (shouldFail) {
        shouldFail = false;
        throw StateError('模拟写入失败');
      }
      return true;
    });
    final failed = queue.submit('A');
    final next = queue.submit('B');
    expect(await failed, isFalse);
    expect(await next, isTrue);
    expect(writes, ['A', 'B']);
  });

  test('awaitIdle 等待全部已接纳请求落定', () async {
    final writes = <String>[];
    final queue = CopyRequestQueue((id) async {
      writes.add(id);
      return true;
    });
    unawaited(queue.submit('A'));
    unawaited(queue.submit('B'));
    await queue.awaitIdle();
    expect(writes, ['A', 'B']);
    await queue.awaitIdle();
    expect(writes, ['A', 'B']);
  });
}
