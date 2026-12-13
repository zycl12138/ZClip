import 'package:zclip_desktop/zclip_desktop.dart';

export 'package:zclip_desktop/zclip_desktop.dart' show CopyRequestQueue;

/// macOS 主引擎原生服务装配；副引擎不创建该对象。
class MacServices extends MethodChannelDesktopServices {
  /// 使用 macOS Runner 注册的方法通道和事件通道。
  MacServices()
    : super(nativeChannel: 'zclip/native', eventsChannel: 'zclip/events');
}

/// macOS 主窗口业务控制器，复用共享桌面运行时并保留 macOS 默认配置。
class MacController extends DesktopController {
  /// 使用 macOS 原生通道服务创建主控制器。
  MacController(
    MacServices services, {
    super.copyCapacity,
    super.uiChannelName,
    super.prepareBridge,
    super.seedDefaults,
  }) : super(
         store: services,
         crypto: services,
         transport: services,
         platform: services,
         bridge: services,
         defaults: DesktopDefaults.macos(),
       );

  /// 注入纯内存替身创建 macOS 主控制器，供回归单元测试使用。
  MacController.custom({
    required super.store,
    required super.crypto,
    required super.transport,
    required super.platform,
    required super.bridge,
    super.copyCapacity,
    super.uiChannelName,
    super.prepareBridge,
    super.seedDefaults,
  }) : super(defaults: DesktopDefaults.macos());
}

/// macOS 独立浮窗控制器，只代理主引擎快照和用户命令，不创建第二套核心。
class FloatingController extends DesktopFloatingController {
  /// 使用主副窗口共享通道创建代理。
  FloatingController({super.uiChannelName, super.prepareBridge});
}
