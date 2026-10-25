import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:zclip_macos/platform/macos_services.dart';

/// 模拟主副引擎通道，不启动网络、剪贴板或数据库。
void main() {
  final binding = TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('zclip/ui');
  const codec = StandardMethodCodec();

  test('初始可见性、隐藏、快照及重新唤出保持一致，销毁释放通道状态', () async {
    binding.defaultBinaryMessenger.setMockMethodCallHandler(channel, (
      call,
    ) async {
      if (call.method == 'snapshot') {
        return {'ready': true, 'floatingVisible': true, 'history': <Object>[]};
      }
      return null;
    });
    addTearDown(
      () => binding.defaultBinaryMessenger.setMockMethodCallHandler(
        channel,
        null,
      ),
    );
    final controller = FloatingController();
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
          'floatingVisible': false,
          'history': <Object>[],
        }),
      ),
      (_) {},
    );
    expect(controller.state['floatingVisible'], isFalse);
    await binding.defaultBinaryMessenger.handlePlatformMessage(
      'zclip/ui',
      codec.encodeMethodCall(const MethodCall('visibility', true)),
      (_) {},
    );
    expect(controller.state['floatingVisible'], isTrue);
    controller.dispose();
    expect(controller.state['ready'], isFalse);
    expect(controller.state.containsKey('history'), isFalse);
  });
}
