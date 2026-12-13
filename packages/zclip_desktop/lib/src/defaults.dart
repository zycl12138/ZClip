import 'package:zclip_core/zclip_core.dart';

/// 桌面端注入的平台默认值，避免核心或共享界面硬编码单一平台名称。
class DesktopDefaults {
  /// 创建一个平台默认配置；快捷键必须包含字母或数字及至少一个修饰键。
  const DesktopDefaults({
    required this.deviceName,
    required this.shortcut,
    required this.platformLabel,
    required this.expandedNavigationWidth,
    required this.collapsedNavigationWidth,
    this.trayLabel = '托盘',
  });

  /// Windows 默认设备名称与 `Ctrl+Shift+V` 快捷键。
  factory DesktopDefaults.windows() => const DesktopDefaults(
    deviceName: '我的 Windows 电脑',
    shortcut: {'key': 'v', 'ctrl': true, 'shift': true},
    platformLabel: 'Windows',
    expandedNavigationWidth: 206,
    collapsedNavigationWidth: 66,
  );

  /// macOS 默认设备名称与 `⌘+⇧+V` 快捷键。
  factory DesktopDefaults.macos() => const DesktopDefaults(
    deviceName: '我的 Mac',
    shortcut: {'key': 'v', 'meta': true, 'shift': true},
    platformLabel: 'macOS',
    expandedNavigationWidth: 192,
    collapsedNavigationWidth: 66,
    trayLabel: '菜单栏',
  );

  /// 默认设备名称，只在既有设置缺少名称时写入。
  final String deviceName;

  /// 默认全局快捷键，只在既有设置缺少快捷键时写入。
  final JsonMap shortcut;

  /// 界面展示的平台名称。
  final String platformLabel;

  /// 导航展开宽度，单位为 DIP。
  final double expandedNavigationWidth;

  /// 导航收起宽度，单位为 DIP。
  final double collapsedNavigationWidth;

  /// 系统后台入口名称，用于界面文案。
  final String trayLabel;

  /// 校验并返回快捷键配置的独立副本。
  JsonMap validatedShortcut(JsonMap value) {
    final key = value['key'];
    if (key is! String || !RegExp(r'^[a-zA-Z0-9]$').hasMatch(key)) {
      throw const ZClipException('shortcut', '快捷键需要是字母或数字组合');
    }
    final modifiers =
        value['ctrl'] == true || value['alt'] == true || value['meta'] == true;
    if (!modifiers) {
      throw const ZClipException('shortcut', '快捷键至少需要一个修饰键');
    }
    return {
      'key': key.toLowerCase(),
      'ctrl': value['ctrl'] == true,
      'alt': value['alt'] == true,
      'shift': value['shift'] == true,
      'meta': value['meta'] == true,
    };
  }
}

/// 在既有加密设置中补齐平台默认值；已有用户名称与快捷键始终优先。
Future<JsonMap> seedDesktopSettings(
  LocalStore store,
  DesktopDefaults defaults,
) async {
  final saved = await store.get('meta', 'settings') ?? <String, dynamic>{};
  final merged = Map<String, dynamic>.of(saved);
  var changed = false;
  if (merged['name'] is! String || (merged['name'] as String).trim().isEmpty) {
    merged['name'] = defaults.deviceName;
    changed = true;
  }
  if (merged['shortcut'] is! Map) {
    merged['shortcut'] = defaults.validatedShortcut(defaults.shortcut);
    changed = true;
  }
  if (changed) {
    await store.commit([StoreMutation('meta', 'settings', merged)]);
  }
  return merged;
}
