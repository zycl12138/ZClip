import 'dart:async';

import 'package:flutter/services.dart';
import 'package:zclip_core/zclip_core.dart';
import 'package:zclip_ui/zclip_ui.dart';

import 'copy_queue.dart';
import 'defaults.dart';

/// 主引擎访问原生窗口与系统能力的最小桥接边界。
abstract interface class DesktopBridge {
  /// 调用受控原生方法；失败时抛出 `ZClipException`。
  Future<dynamic> call(String method, [JsonMap arguments = const {}]);
}

/// 桌面主窗口唯一业务控制器；副引擎只能代理快照和命令。
class DesktopController extends ZClipController {
  /// 注入核心契约、原生桥接和平台默认值。
  DesktopController({
    required this.store,
    required this.crypto,
    required this.transport,
    required this.platform,
    required this.bridge,
    required this.defaults,
    this.copyCapacity = 128,
    this.uiChannelName = 'zclip/ui',
    this.prepareBridge,
  }) {
    engine = SyncEngine(
      store: store,
      crypto: crypto,
      transport: transport,
      platform: platform,
    );
    _copies = CopyRequestQueue((id) => engine.copy(id), capacity: copyCapacity);
  }

  /// 加密本机存储。
  final LocalStore store;

  /// 不暴露私钥的密码能力。
  final CryptoProvider crypto;

  /// 局域网传输能力。
  final Transport transport;

  /// 剪贴板和系统事件能力。
  final PlatformAdapter platform;

  /// 原生窗口与系统命令桥接。
  final DesktopBridge bridge;

  /// 平台默认名称与快捷键。
  final DesktopDefaults defaults;

  /// 复制队列容量，包含正在执行的一项。
  final int copyCapacity;

  /// 主副窗口通道名称。
  final String uiChannelName;

  /// 平台可选的通道就绪等待，在订阅事件前完成；缺省不改变原有启动行为。
  final Future<void> Function()? prepareBridge;

  /// 唯一业务核心。
  late final SyncEngine engine;
  late final CopyRequestQueue _copies;
  late final MethodChannel _ui = MethodChannel(uiChannelName);
  StreamSubscription<void>? _changes;
  StreamSubscription<JsonMap>? _desktopEvents;
  bool _ready = false;
  bool _closed = false;
  bool _quitting = false;
  Future<void>? _quitFuture;
  String? _error;
  String? _systemNotice;
  String? _requestedPage;
  JsonMap _desktop = {};

  /// 恢复数据并建立主副窗口状态同步。
  Future<void> initialize() async {
    try {
      await prepareBridge?.call();
      _ui.setMethodCallHandler((call) async {
        if (call.method == 'command') {
          final args = Map<String, dynamic>.from(call.arguments as Map);
          return command(
            args['name'] as String,
            Map<String, dynamic>.from(args['arguments'] as Map? ?? {}),
          );
        }
        return null;
      });
      _changes = engine.changes.listen((_) => _publish());
      _desktopEvents = platform.events.listen((event) {
        if (event['type'] == 'desktopCommand') {
          final name = event['name'];
          if (name is String && name.isNotEmpty) {
            unawaited(command(name).catchError((Object _) => null));
          }
        }
      });
      await bridge.call('initialize');
      await seedDesktopSettings(store, defaults);
      await engine.initialize();
      _desktop = await _applyDesktop();
      _ready = true;
    } catch (error) {
      _error = error is ZClipException
          ? error.message
          : '初始化失败，请检查应用密钥文件、存储和系统权限';
    }
    _publish();
  }

  /// 生成界面和副窗口所需的元数据快照。
  @override
  JsonMap get state => {
    'ready': _ready,
    'desktop': _desktop,
    'error': _error,
    'identity': engine.identity,
    'group': engine.group?['body'],
    'settings': engine.settings,
    'notice': _systemNotice ?? engine.notice,
    'requestedPage': _requestedPage,
    'history': engine.history,
    'tasks': engine.tasks,
    'members': engine.members,
    'candidates': engine.candidates,
    'pairings': engine.pairings,
    'connections': engine.connections,
    'isAdmin': engine.isAdmin,
    'pairingEnabled': engine.pairingEnabled,
  };

  /// 分发界面命令；系统能力返回真实结果，错误传递给调用方。
  @override
  Future<dynamic> command(String name, [JsonMap arguments = const {}]) async {
    if (name == 'quit') {
      final existing = _quitFuture;
      if (existing != null) return existing;
      // 同步进入退出状态，后续命令在任何 await 之前即被拒绝。
      _quitting = true;
      final future = _quit();
      _quitFuture = future;
      return future;
    }
    if (_quitting) {
      throw const ZClipException('quitting', '应用正在退出，不再接纳新操作');
    }
    switch (name) {
      case 'discover':
        await engine.discoverDevices();
      case 'createGroup':
        await engine.createGroup(arguments['name'] as String);
      case 'join':
        await engine.join(
          arguments['id'] as String,
          arguments['name'] as String,
        );
      case 'allowPairing':
        await engine.allowPairing(arguments['allow'] as bool);
      case 'confirmPairing':
        await engine.confirmPairing(arguments['id'] as String);
      case 'rejectPairing':
        await engine.rejectPairing(arguments['id'] as String);
      case 'revoke':
        await engine.revoke(arguments['id'] as String);
      case 'resetGroup':
        await engine.resetGroup();
      case 'settings':
        await _saveSettings(arguments);
      case 'refreshDesktop':
        _desktop = await _applyDesktop();
      case 'toggleSync':
        await engine.updateSettings({'sync': !engine.enabled});
        _desktop = await _applyDesktop();
      case 'openSettings':
        _requestedPage = 'settings:${newId()}';
      case 'shortcutFailed':
        _systemNotice = '全局快捷键注册失败，可在设置中选择其他组合；托盘入口仍然可用';
      case 'copy':
        return _copies.submit(arguments['id'] as String);
      case 'appearancePreview':
        return bridge.call('desktop.appearancePreview', arguments);
      case 'appearancePreviewEnd':
        return bridge.call('desktop.appearancePreviewEnd', arguments);
      case 'content':
        return (await engine.content(arguments['id'] as String)).toMap();
      case 'search':
        return engine.search(
          arguments['query'] as String? ?? '',
          kind: arguments['kind'] == null
              ? null
              : ContentKind.values.byName(arguments['kind'] as String),
          offset: arguments['offset'] as int? ?? 0,
        );
      case 'delete':
        await engine.deleteHistory(arguments['id'] as String);
      case 'clear':
        await engine.clearHistory();
      case 'send':
        await engine.send(
          ClipboardContent.fromMap(
            Map<String, dynamic>.from(arguments['content'] as Map),
          ),
          List<String>.from(arguments['targets'] as List),
        );
      case 'selectImage':
        return bridge.call('clipboard.selectImage');
      case 'desktop':
        return bridge.call('desktop.action', arguments);
      default:
        throw const ZClipException('command', '不支持的操作');
    }
    _publish();
    return null;
  }

  /// 等待已接纳复制和核心持久化落定，再释放原生资源。
  Future<void> _quit() async {
    await _copies.awaitIdle();
    await engine.close();
    _closed = true;
    await bridge.call('desktop.quit');
  }

  /// 快捷键先注册新组合，设置保存成功后提交，失败则回滚并恢复旧设置。
  Future<void> _saveSettings(JsonMap arguments) async {
    final patch = Map<String, dynamic>.of(arguments);
    String? ticket;
    final previousShortcut = engine.settings['shortcut'];
    var settingsSaved = false;
    if (patch.containsKey('shortcut')) {
      final shortcut = defaults.validatedShortcut(
        Map<String, dynamic>.from(patch['shortcut'] as Map),
      );
      patch['shortcut'] = shortcut;
      final prepared = await bridge.call('desktop.shortcut.prepare', {
        'shortcut': shortcut,
      });
      if (prepared is! Map || prepared['ticket'] is! String) {
        throw const ZClipException('shortcut', '快捷键注册失败，请选择其他组合');
      }
      ticket = prepared['ticket'] as String;
    }
    try {
      await engine.updateSettings(patch);
      settingsSaved = true;
    } catch (error) {
      if (ticket != null) {
        try {
          await bridge.call('desktop.shortcut.rollback', {'ticket': ticket});
        } catch (_) {
          // 回滚失败不能掩盖原始错误；原生仍保留旧组合。
        }
      }
      rethrow;
    }
    if (ticket != null) {
      try {
        await bridge.call('desktop.shortcut.commit', {'ticket': ticket});
      } catch (error) {
        try {
          await bridge.call('desktop.shortcut.rollback', {'ticket': ticket});
        } catch (_) {
          // 新组合已准备但无法可靠提交，仍尝试撤销。
        }
        if (settingsSaved && previousShortcut is Map) {
          try {
            await engine.updateSettings({
              'shortcut': Map<String, dynamic>.from(previousShortcut),
            });
          } catch (_) {
            // 恢复失败时保留真实错误，由界面提示用户重新设置。
          }
        }
        rethrow;
      }
    }
    _systemNotice = null;
    _desktop = await _applyDesktop();
  }

  /// 将已保存设置交给原生应用并取得能力快照。
  Future<JsonMap> _applyDesktop() async {
    final value = await bridge.call('desktop.apply', engine.settings);
    return value is Map ? Map<String, dynamic>.from(value) : {};
  }

  /// 主动发布最新快照；副窗口不读取数据库。
  void _publish() {
    notifyListeners();
    if (_closed) return;
    try {
      unawaited(_ui.invokeMethod<void>('publish', state).catchError((_) {}));
    } on MissingPluginException {
      // 单元测试或尚未注册原生通道时不保留未处理异常。
    }
  }

  /// 释放界面监听；实际退出由明确退出命令处理。
  @override
  void dispose() {
    _ui.setMethodCallHandler(null);
    unawaited(_changes?.cancel());
    unawaited(_desktopEvents?.cancel());
    super.dispose();
  }
}

/// 独立浮窗控制器，只代理主引擎快照与用户命令。
class DesktopFloatingController extends ZClipController {
  /// 使用默认主副窗口通道创建代理。
  DesktopFloatingController({
    this.uiChannelName = 'zclip/ui',
    this.prepareBridge,
  });

  /// 平台可选的副引擎通道就绪等待。
  final Future<void> Function()? prepareBridge;

  /// 主副窗口通道名称。
  final String uiChannelName;
  late final MethodChannel _ui = MethodChannel(uiChannelName);
  JsonMap _state = {'ready': false, 'floatingVisible': false};

  /// 获取主引擎快照并订阅后续变化。
  Future<void> initialize() async {
    try {
      await prepareBridge?.call();
      _ui.setMethodCallHandler((call) async {
        if (call.method == 'state') {
          _state = Map<String, dynamic>.from(call.arguments as Map);
          notifyListeners();
        } else if (call.method == 'focus') {
          _state = {..._state, 'focusGeneration': newId()};
          notifyListeners();
        } else if (call.method == 'visibility') {
          _state = {..._state, 'floatingVisible': call.arguments == true};
          notifyListeners();
        }
        return null;
      });
      final snapshot = await _ui.invokeMethod<dynamic>('snapshot');
      if (snapshot is Map) _state = Map<String, dynamic>.from(snapshot);
    } catch (error) {
      _state = {
        'ready': false,
        'floatingVisible': false,
        'error': error is ZClipException ? error.message : '浮窗通道尚未就绪，请重新唤出',
      };
    }
    notifyListeners();
  }

  /// 展示主引擎已经提交的快照。
  @override
  JsonMap get state => _state;

  /// 将操作转发到主引擎并保留其错误和结果。
  @override
  Future<dynamic> command(String name, [JsonMap arguments = const {}]) => _ui
      .invokeMethod<dynamic>('command', {'name': name, 'arguments': arguments});

  /// 销毁副界面时解除通道闭包并释放快照。
  @override
  void dispose() {
    _ui.setMethodCallHandler(null);
    _state = {'ready': false, 'floatingVisible': false};
    super.dispose();
  }
}
