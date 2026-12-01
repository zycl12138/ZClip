import 'package:flutter/services.dart';
import 'package:zclip_core/zclip_core.dart';
import 'package:zclip_desktop/zclip_desktop.dart';

/// 仅在启动时等待原生通道注册；真实平台错误直接上抛，不绕过安全失败。
Future<void> waitForWindowsBridge(
  String channelName,
  String method, {
  int attempts = 200,
  Duration retryDelay = const Duration(milliseconds: 25),
}) async {
  final channel = MethodChannel(channelName);
  for (var attempt = 0; attempt < attempts; attempt++) {
    try {
      await channel.invokeMethod<dynamic>(method);
      return;
    } on MissingPluginException {
      if (attempt + 1 < attempts) await Future<void>.delayed(retryDelay);
    }
  }
  throw const ZClipException('native', 'Windows 原生通道未能就绪，请重新启动应用');
}

/// Windows 主引擎原生服务装配；副引擎不创建该对象。
class WindowsServices extends MethodChannelDesktopServices {
  /// 使用 Windows Runner 注册的方法通道和事件通道。
  WindowsServices()
    : super(nativeChannel: 'zclip/native', eventsChannel: 'zclip/events');
}

/// Windows 主窗口控制器，持有唯一业务核心。
class WindowsController extends DesktopController {
  /// 注入 Windows 原生服务与平台默认值。
  WindowsController(WindowsServices services)
    : super(
        store: services,
        crypto: services,
        transport: services,
        platform: services,
        bridge: services,
        defaults: DesktopDefaults.windows(),
        prepareBridge: () =>
            waitForWindowsBridge('zclip/native', 'desktop.ready'),
      );
}

/// Windows 独立浮窗控制器，只代理快照和命令。
class WindowsFloatingController extends DesktopFloatingController {
  /// 使用主副窗口共享通道创建代理。
  WindowsFloatingController()
    : super(prepareBridge: () => waitForWindowsBridge('zclip/ui', 'snapshot'));
}
