import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:zclip_core/zclip_core.dart';
import 'package:zclip_windows/platform/windows_services.dart';

/// 验证启动注册竞态的有限等待与安全错误传播，不调用真实系统能力。
void main() {
  final binding = TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('zclip/startup-test');
  tearDown(
    () =>
        binding.defaultBinaryMessenger.setMockMethodCallHandler(channel, null),
  );

  test('主副引擎注册稍晚时等待成功，不把未注册当成永久失败', () async {
    var calls = 0;
    binding.defaultBinaryMessenger.setMockMethodCallHandler(channel, (_) async {
      calls++;
      if (calls < 3) throw MissingPluginException();
      return true;
    });
    await waitForWindowsBridge(
      channel.name,
      'ready',
      retryDelay: Duration.zero,
    );
    expect(calls, 3);
  });

  test('通道持续缺失时有限失败，不无限轮询', () async {
    var calls = 0;
    binding.defaultBinaryMessenger.setMockMethodCallHandler(channel, (_) async {
      calls++;
      throw MissingPluginException();
    });
    await expectLater(
      waitForWindowsBridge(
        channel.name,
        'ready',
        attempts: 2,
        retryDelay: Duration.zero,
      ),
      throwsA(isA<ZClipException>()),
    );
    expect(calls, 2);
  });

  test('真实安全失败立即上抛，不等待或重复初始化身份', () async {
    var calls = 0;
    binding.defaultBinaryMessenger.setMockMethodCallHandler(channel, (_) async {
      calls++;
      throw PlatformException(code: 'security', message: '安全校验失败');
    });
    await expectLater(
      waitForWindowsBridge(channel.name, 'ready', retryDelay: Duration.zero),
      throwsA(isA<PlatformException>()),
    );
    expect(calls, 1);
  });
}
