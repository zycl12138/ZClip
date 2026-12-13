import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:zclip_core/zclip_core.dart';
import 'package:zclip_windows/platform/windows_services.dart';

/// 验证 Windows 原生通道参数与核心契约一致，不启动真实原生服务。
void main() {
  final binding = TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('zclip/native');
  final calls = <MethodCall>[];

  setUp(() {
    calls.clear();
    binding.defaultBinaryMessenger.setMockMethodCallHandler(channel, (
      call,
    ) async {
      calls.add(call);
      switch (call.method) {
        case 'crypto.identity':
          return {
            'id': 'windows-test',
            'signingKey': 'sign',
            'exchangeKey': 'exchange',
            'tlsPin': 'pin',
          };
        case 'store.get':
          return {'id': 'row-1', 'changed': true};
        case 'store.list':
          return [
            {'id': 'row-1', 'title': '测试'},
          ];
        case 'clipboard.capture':
          return {
            'operation': {'boot': 'boot-1', 'count': 7},
          };
        case 'clipboard.write':
          return true;
        case 'clipboard.clock':
          return {'tick': 100, 'changeCount': 7, 'lastLocalTick': 90};
        case 'crypto.verify':
          return true;
        case 'crypto.seal':
          return {'header': call.arguments['header'], 'signature': 'sig'};
        case 'crypto.open':
          return base64Encode(utf8.encode('{"kind":"text","text":"hi"}'));
        default:
          return null;
      }
    });
    addTearDown(
      () => binding.defaultBinaryMessenger.setMockMethodCallHandler(
        channel,
        null,
      ),
    );
  });

  test('存储、密码、剪贴板参数与返回类型符合既有契约', () async {
    final services = WindowsServices();
    final identity = await services.identity();
    expect(identity['id'], 'windows-test');
    expect((await services.get('history', 'row-1'))?['changed'], isTrue);
    expect(
      await services.list(
        'history',
        offset: 10,
        limit: 20,
        query: 'key',
        kind: 'link',
        beforeCreated: 500,
        beforeId: 'prev-id',
        scope: 'main',
      ),
      hasLength(1),
    );
    final listCall = calls.firstWhere((call) => call.method == 'store.list');
    expect(listCall.arguments['kind'], 'link');
    expect(listCall.arguments['beforeCreated'], 500);
    expect(listCall.arguments['beforeId'], 'prev-id');
    expect(listCall.arguments['scope'], 'main');
    await services.commit([
      const StoreMutation('meta', 'settings', {'sync': true}),
    ]);
    final commit = calls.firstWhere((call) => call.method == 'store.commit');
    expect(commit.arguments['mutations'][0]['id'], 'settings');

    final baseline = await services.setCaptureEnabled(
      true,
      captureCurrent: true,
      policy: const CapacityPolicy(textBytes: 2048),
    );
    expect(baseline['operation']['count'], 7);
    final capture = calls.firstWhere(
      (call) => call.method == 'clipboard.capture',
    );
    expect(capture.arguments['capacity']['textBytes'], 2048);

    expect(
      await services.writeClipboard(
        const ClipboardContent(kind: ContentKind.text, text: '内容'),
        expectedChangeCount: 7,
      ),
      isTrue,
    );
    final write = calls.firstWhere((call) => call.method == 'clipboard.write');
    expect(write.arguments['content']['text'], '内容');
    expect(write.arguments['expectedChangeCount'], 7);
    expect((await services.clipboardClock())['tick'], 100);
  });

  test('签名验证与加解密使用 Base64 和稳定头字节', () async {
    final services = WindowsServices();
    final header = {'version': 1, 'id': 'event-1'};
    expect(
      await services.verify(Uint8List.fromList([1, 2]), 'signature', 'public'),
      isTrue,
    );
    final envelope = await services.seal(header, Uint8List.fromList([3, 4]), [
      {'id': 'peer', 'exchangeKey': 'exchange'},
    ]);
    expect(envelope['signature'], 'sig');
    final seal = calls.firstWhere((call) => call.method == 'crypto.seal');
    expect(base64Decode(seal.arguments['headerBytes']), canonicalBytes(header));
    expect(await services.open(envelope, 'source', 'own'), isNotEmpty);
  });

  test('原生受控错误转换为 ZClipException，不泄露底部异常', () async {
    binding.defaultBinaryMessenger.setMockMethodCallHandler(channel, (
      call,
    ) async {
      throw PlatformException(code: 'storage', message: '本机存储不可用');
    });
    final services = WindowsServices();
    await expectLater(
      services.identity(),
      throwsA(
        isA<ZClipException>()
            .having((error) => error.code, 'code', 'storage')
            .having((error) => error.message, 'message', '本机存储不可用'),
      ),
    );
  });
}
