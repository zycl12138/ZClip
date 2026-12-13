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
    this.seedDefaults = true,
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

  /// 启动时是否向缺失字段补齐平台默认名称和快捷键；默认开启。
  final bool seedDefaults;

  /// 唯一业务核心。
  late final SyncEngine engine;
  late final CopyRequestQueue _copies;
  late final MethodChannel _ui = MethodChannel(uiChannelName);
  final Map<String, int> _searchGenerations = <String, int>{};
  StreamSubscription<void>? _changes;
  StreamSubscription<JsonMap>? _desktopEvents;
  bool _ready = false;
  bool _closed = false;
  bool _quitting = false;
  bool _inCommand = false;
  bool _engineDirtyInCommand = false;
  bool _floatingVisible = false;
  bool _floatingSynced = false;
  Future<void>? _quitFuture;
  String? _error;
  String? _systemNotice;
  String? _requestedPage;
  JsonMap _desktop = {};
  int _historyVersion = 0;
  (int, Object?, Object?, Object?) _historySig = (0, null, null, null);
  int _tasksVersion = 0;
  int _tasksDigest = 0;
  int _membersVersion = 0;
  int _membersDigest = 0;
  int _floatingAppearanceVersion = 0;
  Object? _floatingAppearanceKey;
  Object? _lastSentNativeMetaKey;
  Object? _lastMainUiKey;
  int _lastSentFloatingHistoryVersion = -1;
  int _lastSentFloatingTasksVersion = -1;
  int _lastSentFloatingMembersVersion = -1;
  int _lastSentFloatingAppearanceVersion = -1;

  /// 恢复数据并建立主副窗口状态同步。
  Future<void> initialize() async {
    try {
      await prepareBridge?.call();
      _ui.setMethodCallHandler(_handleUiCall);
      _changes = engine.changes.listen((_) {
        if (_inCommand) {
          _engineDirtyInCommand = true;
          return;
        }
        _publish();
      });
      _desktopEvents = platform.events.listen((event) {
        if (event['type'] == 'desktopCommand') {
          final name = event['name'];
          if (name is String && name.isNotEmpty) {
            unawaited(command(name).catchError((Object _) => null));
          }
        }
      });
      _inCommand = true;
      try {
        await bridge.call('initialize');
        if (seedDefaults) {
          await seedDesktopSettings(store, defaults);
        }
        await engine.initialize();
        _desktop = await _applyDesktop();
        _ready = true;
      } finally {
        _inCommand = false;
        _engineDirtyInCommand = false;
      }
    } catch (error) {
      _error = error is ZClipException
          ? error.message
          : '初始化失败，请检查应用密钥文件、存储和系统权限';
    }
    _publish(forceNotify: true);
  }

  /// 处理来自原生桥接或副窗口的受控通道调用。
  Future<dynamic> _handleUiCall(MethodCall call) async {
    if (call.method == 'command') {
      final args = Map<String, dynamic>.from(call.arguments as Map);
      return command(
        args['name'] as String,
        Map<String, dynamic>.from(args['arguments'] as Map? ?? {}),
      );
    }
    if (call.method == 'floatingVisibility') {
      final visible = call.arguments == true;
      _floatingVisible = visible;
      if (!visible) return null;
      _refreshVersions();
      final payload = _buildFloatingPayload(full: !_floatingSynced);
      return payload ?? <String, dynamic>{'unchanged': true};
    }
    if (call.method == 'floatingSnapshot') {
      _floatingVisible = true;
      _refreshVersions();
      return _buildFloatingPayload(full: true);
    }
    return null;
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
    'historyVersion': _historyVersion,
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
      case 'copy':
        return _copies.submit(arguments['id'] as String);
      case 'appearancePreview':
        return bridge.call('desktop.appearancePreview', arguments);
      case 'appearancePreviewEnd':
        return bridge.call('desktop.appearancePreviewEnd', arguments);
      case 'content':
        return (await engine.content(arguments['id'] as String)).toMap();
      case 'search':
        return _search(arguments);
      case 'searchCancel':
        await _cancelSearch(arguments['scope'] as String?);
        return null;
      case 'selectImage':
        return bridge.call('clipboard.selectImage');
      case 'desktop':
        return bridge.call('desktop.action', arguments);
      default:
        break;
    }
    final previousInCommand = _inCommand;
    _inCommand = true;
    var mutated = false;
    try {
      switch (name) {
        case 'discover':
          await engine.discoverDevices();
          mutated = true;
        case 'createGroup':
          await engine.createGroup(arguments['name'] as String);
          mutated = true;
        case 'join':
          await engine.join(
            arguments['id'] as String,
            arguments['name'] as String,
          );
          mutated = true;
        case 'allowPairing':
          await engine.allowPairing(arguments['allow'] as bool);
          mutated = true;
        case 'confirmPairing':
          await engine.confirmPairing(arguments['id'] as String);
          mutated = true;
        case 'rejectPairing':
          await engine.rejectPairing(arguments['id'] as String);
          mutated = true;
        case 'revoke':
          await engine.revoke(arguments['id'] as String);
          mutated = true;
        case 'resetGroup':
          await engine.resetGroup();
          mutated = true;
        case 'settings':
          await _saveSettings(arguments);
          mutated = true;
        case 'refreshDesktop':
          _desktop = await _applyDesktop();
          mutated = true;
        case 'toggleSync':
          await engine.updateSettings({'sync': !engine.enabled});
          _desktop = await _applyDesktop();
          mutated = true;
        case 'openSettings':
          _requestedPage = 'settings:${newId()}';
          mutated = true;
        case 'shortcutFailed':
          _systemNotice = '全局快捷键注册失败，可在设置中选择其他组合；${defaults.trayLabel}入口仍然可用';
          mutated = true;
        case 'delete':
          await engine.deleteHistory(arguments['id'] as String);
          mutated = true;
        case 'clear':
          await engine.clearHistory();
          mutated = true;
        case 'send':
          await engine.send(
            ClipboardContent.fromMap(
              Map<String, dynamic>.from(arguments['content'] as Map),
            ),
            List<String>.from(arguments['targets'] as List),
          );
          mutated = true;
        default:
          throw const ZClipException('command', '不支持的操作');
      }
    } finally {
      _inCommand = previousInCommand;
      final dirty = _engineDirtyInCommand;
      if (!previousInCommand) _engineDirtyInCommand = false;
      if (!previousInCommand && (mutated || dirty)) {
        _publish();
      }
    }
    return null;
  }

  /// 按窗口作用域执行有界分页搜索，过期响应直接丢弃避免串扰。
  Future<List<JsonMap>> _search(JsonMap arguments) async {
    final rawScope = arguments['scope'] as String?;
    final scope = rawScope != null && rawScope.isNotEmpty ? rawScope : null;
    int? generation;
    if (scope != null) {
      generation = (_searchGenerations[scope] ?? 0) + 1;
      _searchGenerations[scope] = generation;
    }
    final rows = await engine.search(
      arguments['query'] as String? ?? '',
      kind: arguments['kind'] == null
          ? null
          : ContentKind.values.byName(arguments['kind'] as String),
      offset: arguments['offset'] as int? ?? 0,
      limit: arguments['limit'] as int? ?? 100,
      beforeCreated: arguments['beforeCreated'] as int?,
      beforeId: arguments['beforeId'] as String?,
      scope: scope,
    );
    if (_closed || (scope != null && _searchGenerations[scope] != generation)) {
      return <JsonMap>[];
    }
    return rows;
  }

  /// 通知原生层尽早中止对应作用域的过期搜索。
  Future<void> _cancelSearch(String? rawScope) async {
    if (rawScope == null || rawScope.isEmpty) return;
    _searchGenerations[rawScope] = (_searchGenerations[rawScope] ?? 0) + 1;
    try {
      await bridge.call('store.cancelSearch', {'scope': rawScope});
    } catch (_) {
      // 旧桥接或测试替身不支持主动取消时静默忽略，代次校验仍会丢弃过期结果。
    }
  }

  /// 等待已接纳复制和核心持久化落定，再释放原生资源。
  Future<void> _quit() async {
    for (final scope in _searchGenerations.keys.toList()) {
      await _cancelSearch(scope);
    }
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
        if (settingsSaved) {
          try {
            await engine.updateSettings({
              'shortcut': previousShortcut is Map
                  ? Map<String, dynamic>.from(previousShortcut)
                  : null,
            });
          } catch (_) {
            // 恢复失败时保留真实错误，由界面提示用户重新设置。
          }
        }
        rethrow;
      }
      _systemNotice = null;
    }
    _desktop = await _applyDesktop();
  }

  /// 将已保存设置交给原生应用并取得能力快照。
  Future<JsonMap> _applyDesktop() async {
    final value = await bridge.call('desktop.apply', engine.settings);
    return value is Map ? Map<String, dynamic>.from(value) : {};
  }

  /// 以 O(1) 首尾签名和轻量摘要推进各区域版本号，避免全量深比较。
  void _refreshVersions() {
    final nextHistorySig = _historySignature();
    if (nextHistorySig != _historySig) {
      _historySig = nextHistorySig;
      _historyVersion++;
    }
    final nextTasksDigest = _tasksDigestOf();
    if (nextTasksDigest != _tasksDigest) {
      _tasksDigest = nextTasksDigest;
      _tasksVersion++;
    }
    final nextMembersDigest = _membersDigestOf();
    if (nextMembersDigest != _membersDigest) {
      _membersDigest = nextMembersDigest;
      _membersVersion++;
    }
    final nextAppearanceKey = _floatingAppearanceKeyOf();
    if (nextAppearanceKey != _floatingAppearanceKey) {
      _floatingAppearanceKey = nextAppearanceKey;
      _floatingAppearanceVersion++;
    }
  }

  /// 仅抽取历史长度、首尾标识与实时写入标记，实现常数级历史变更检测。
  (int, Object?, Object?, Object?) _historySignature() {
    final items = engine.history;
    if (items.isEmpty) return (0, null, null, null);
    final first = items.first;
    final last = items.last;
    return (items.length, first['id'], first['historyOnly'], last['id']);
  }

  /// 对任务投递关键字段做零分配摘要，不复制任务映射。
  int _tasksDigestOf() {
    final items = engine.tasks;
    var hash = items.length;
    for (final task in items) {
      hash = Object.hash(
        hash,
        task['id'],
        task['status'],
        task['phase'],
        task['historyOnly'],
      );
    }
    return hash;
  }

  /// 对受信成员关键字段做零分配摘要。
  int _membersDigestOf() {
    final items = engine.members;
    var hash = items.length;
    for (final member in items) {
      hash = Object.hash(hash, member['id'], member['name'], member['role']);
    }
    return hash;
  }

  /// 提取浮窗渲染依赖的轻量外观和能力字段。
  Object _floatingAppearanceKeyOf() {
    final settings = engine.settings;
    return (
      _ready,
      _error,
      settings['theme'],
      settings['windowFrosted'],
      settings['floatingPinned'],
      settings['floatingWindowTranslucency'],
      _desktop['materialSupported'],
      _desktop['reduceTransparency'],
      _desktop['reduceMotion'],
    );
  }

  /// 提取各端原生顶栏、托盘/菜单栏与固定按钮依赖的状态字段。
  Object _nativeMetaKeyOf() {
    final settings = engine.settings;
    return (
      _ready,
      engine.identity['name'],
      settings['sync'],
      settings['floatingPinned'],
    );
  }

  /// 提取主窗口状态变更摘要，过滤成功复制等无状态变化的重复通知。
  Object _mainUiKeyOf() {
    final settings = engine.settings;
    var settingsHash = settings.length;
    for (final entry in settings.entries) {
      final value = entry.value;
      if (value is Map) {
        var nested = value.length;
        for (final item in value.entries) {
          nested = Object.hash(nested, item.key, item.value);
        }
        settingsHash = Object.hash(settingsHash, entry.key, nested);
      } else {
        settingsHash = Object.hash(settingsHash, entry.key, value);
      }
    }
    var desktopHash = _desktop.length;
    for (final entry in _desktop.entries) {
      desktopHash = Object.hash(desktopHash, entry.key, entry.value);
    }
    var netHash = Object.hash(
      engine.candidates.length,
      engine.pairings.length,
      engine.connections.length,
    );
    for (final item in engine.candidates) {
      netHash = Object.hash(netHash, item['id'], item['name'], item['pairing']);
    }
    for (final item in engine.pairings) {
      netHash = Object.hash(
        netHash,
        item['id'],
        item['localConfirmed'],
        item['remoteConfirmed'],
        item['code'],
      );
    }
    for (final item in engine.connections) {
      netHash = Object.hash(
        netHash,
        item['id'],
        item['peerId'],
        item['authorized'],
        item['error'],
      );
    }
    final groupBody = engine.group?['body'] as Map?;
    return (
      _ready,
      _error,
      _systemNotice ?? engine.notice,
      _requestedPage,
      engine.identity['id'],
      engine.identity['name'],
      groupBody?['id'],
      groupBody?['revision'],
      engine.isAdmin,
      engine.pairingEnabled,
      _historyVersion,
      _tasksVersion,
      _membersVersion,
      _floatingAppearanceVersion,
      settingsHash,
      desktopHash,
      netHash,
    );
  }

  /// 按需构造副窗口快照：无变更返回空，增量变更省略未改动的大列表。
  JsonMap? _buildFloatingPayload({required bool full}) {
    final sendFull = full || !_floatingSynced;
    final includeHistory =
        sendFull || _historyVersion != _lastSentFloatingHistoryVersion;
    final includeTasks =
        sendFull || _tasksVersion != _lastSentFloatingTasksVersion;
    final includeMembers =
        sendFull || _membersVersion != _lastSentFloatingMembersVersion;
    final appearanceChanged =
        sendFull ||
        _floatingAppearanceVersion != _lastSentFloatingAppearanceVersion;
    if (!includeHistory &&
        !includeTasks &&
        !includeMembers &&
        !appearanceChanged) {
      return null;
    }
    _floatingSynced = true;
    _lastSentFloatingHistoryVersion = _historyVersion;
    _lastSentFloatingTasksVersion = _tasksVersion;
    _lastSentFloatingMembersVersion = _membersVersion;
    _lastSentFloatingAppearanceVersion = _floatingAppearanceVersion;
    return {
      'ready': _ready,
      'desktop': _desktop,
      'error': _error,
      'settings': engine.settings,
      'historyVersion': _historyVersion,
      'tasksVersion': _tasksVersion,
      'membersVersion': _membersVersion,
      if (!sendFull) 'partial': true,
      if (includeHistory) 'history': engine.history,
      if (includeTasks) 'tasks': engine.tasks,
      if (includeMembers) 'members': engine.members,
    };
  }

  /// 仅向原生推送必要元数据，仅在副窗可见且相关字段变化时推送副窗状态。
  void _publish({bool forceNotify = false}) {
    _refreshVersions();
    final mainKey = _mainUiKeyOf();
    if (forceNotify || mainKey != _lastMainUiKey) {
      _lastMainUiKey = mainKey;
      notifyListeners();
    }
    if (_closed) return;
    final nativeMetaKey = _nativeMetaKeyOf();
    if (nativeMetaKey != _lastSentNativeMetaKey) {
      _lastSentNativeMetaKey = nativeMetaKey;
      _invokeUi('publishMeta', {
        'ready': _ready,
        'identity': engine.identity,
        'settings': engine.settings,
      });
    }
    if (_floatingVisible) {
      final floatingPayload = _buildFloatingPayload(full: !_floatingSynced);
      if (floatingPayload != null) {
        _invokeUi('publishFloating', floatingPayload);
      }
    }
  }

  /// 安全调用主副窗口通道；单元测试未注册通道时不产生未处理异常。
  void _invokeUi(String method, JsonMap payload) {
    try {
      unawaited(_ui.invokeMethod<void>(method, payload).catchError((_) {}));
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
          _applyIncomingState(Map<String, dynamic>.from(call.arguments as Map));
          notifyListeners();
        } else if (call.method == 'focus') {
          _state = {..._state, 'focusGeneration': newId()};
          notifyListeners();
        } else if (call.method == 'visibility') {
          final visible = call.arguments == true;
          if (_state['floatingVisible'] == visible) return null;
          _state = {..._state, 'floatingVisible': visible};
          notifyListeners();
        }
        return null;
      });
      final snapshot = await _ui.invokeMethod<dynamic>('snapshot');
      if (snapshot is Map) {
        _applyIncomingState(Map<String, dynamic>.from(snapshot));
      }
    } catch (error) {
      _state = {
        'ready': false,
        'floatingVisible': false,
        'error': error is ZClipException ? error.message : '浮窗通道尚未就绪，请重新唤出',
      };
    }
    notifyListeners();
  }

  /// 合并增量或全量快照，保留显式唤回焦点代次与未变化的大列表。
  void _applyIncomingState(JsonMap incoming) {
    final focus = _state['focusGeneration'];
    final partial = incoming.remove('partial') == true;
    if (partial) {
      _state = {..._state, ...incoming};
    } else {
      _state = incoming;
    }
    if (focus != null && !_state.containsKey('focusGeneration')) {
      _state['focusGeneration'] = focus;
    }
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
