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
  // 在途命令与初始化计数器：允许异步命令并发重叠，最后一个退出时合并通知。
  int _activeCommands = 0;
  bool _pendingPublish = false;
  bool _forceNotifyPending = false;
  bool _floatingVisible = false;
  int _floatingSendSeq = 0;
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
  _FloatingVersions _ackedFloating = _FloatingVersions.empty;
  _FloatingVersions _sentFloating = _FloatingVersions.empty;

  /// 恢复数据并建立主副窗口状态同步。
  Future<void> initialize() async {
    _activeCommands++;
    try {
      await prepareBridge?.call();
      _ui.setMethodCallHandler(_handleUiCall);
      _changes = engine.changes.listen((_) {
        if (_activeCommands > 0) {
          _pendingPublish = true;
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
      await bridge.call('initialize');
      if (seedDefaults) {
        await seedDesktopSettings(store, defaults);
      }
      await engine.initialize();
      _desktop = await _applyDesktop();
      _ready = true;
    } catch (error) {
      _error = error is ZClipException
          ? error.message
          : '初始化失败，请检查应用密钥文件、存储和系统权限';
    } finally {
      _finishCommand(forceNotify: true);
    }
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
      final raw = call.arguments;
      final visible = raw is Map ? raw['visible'] == true : raw == true;
      final versions = raw is Map && raw['versions'] is Map
          ? _FloatingVersions.fromMap(raw['versions'] as Map)
          : null;
      _floatingSendSeq++;
      if (versions != null) {
        _ackedFloating = versions;
        _sentFloating = versions;
      } else {
        // 未携带副窗确认版本时，回退到最近确认版本，避免隐藏期间丢弃的发送永久失步。
        _sentFloating = _ackedFloating;
      }
      _floatingVisible = visible;
      if (!visible) return null;
      final settings = engine.settings;
      _refreshVersions(settings);
      final built = _buildFloatingPayload(
        full: !_sentFloating.isComplete,
        settings: settings,
      );
      if (built == null) return <String, dynamic>{'unchanged': true};
      _sentFloating = built.target;
      return built.payload;
    }
    if (call.method == 'floatingSnapshot') {
      _floatingVisible = true;
      _floatingSendSeq++;
      final settings = engine.settings;
      _refreshVersions(settings);
      final built = _buildFloatingPayload(full: true, settings: settings);
      if (built == null) return null;
      _sentFloating = built.target;
      return built.payload;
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
    _activeCommands++;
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
      _finishCommand(mutated: mutated);
    }
    return null;
  }

  /// 退出命令或初始化临界区；最后一个在途调用离开时合并发布并发变更。
  void _finishCommand({bool mutated = false, bool forceNotify = false}) {
    if (mutated || forceNotify) _pendingPublish = true;
    if (forceNotify) _forceNotifyPending = true;
    if (_activeCommands > 0) _activeCommands--;
    if (_activeCommands == 0 && _pendingPublish) {
      final force = _forceNotifyPending;
      _pendingPublish = false;
      _forceNotifyPending = false;
      _publish(forceNotify: force);
    }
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

  /// 使用不复制历史/任务/成员列表的只读摘要推进版本号：历史检测为 O(1)，任务与成员按当前条目数线性计算。
  void _refreshVersions(JsonMap settings) {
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
    final nextAppearanceKey = _floatingAppearanceKeyOf(settings);
    if (nextAppearanceKey != _floatingAppearanceKey) {
      _floatingAppearanceKey = nextAppearanceKey;
      _floatingAppearanceVersion++;
    }
  }

  /// 读取核心历史长度与首尾标识只读摘要，真正 O(1) 且不复制列表。
  (int, Object?, Object?, Object?) _historySignature() => engine.historySummary;

  /// 读取核心任务状态只读摘要，不复制任务列表，按当前任务数线性遍历。
  int _tasksDigestOf() => engine.tasksDigest;

  /// 直接遍历当前组声明中的成员列表计算摘要，不复制成员列表或成员映射（按成员数线性计算）。
  int _membersDigestOf() {
    final items = engine.group?['body']?['members'] as List?;
    if (items == null || items.isEmpty) return 0;
    var hash = items.length;
    for (final item in items) {
      if (item is Map) {
        hash = Object.hash(hash, item['id'], item['name'], item['role']);
      }
    }
    return hash;
  }

  /// 提取浮窗渲染依赖的轻量外观和能力字段。
  Object _floatingAppearanceKeyOf(JsonMap settings) {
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
  Object _nativeMetaKeyOf(JsonMap settings, JsonMap identity) {
    return (
      _ready,
      identity['name'],
      settings['sync'],
      settings['floatingPinned'],
    );
  }

  /// 提取主窗口状态变更摘要，过滤成功复制等无状态变化的重复通知（小集合按当前条目数线性计算）。
  Object _mainUiKeyOf(JsonMap settings, JsonMap identity) {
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
    final candidates = engine.candidates;
    final pairings = engine.pairings;
    final connections = engine.connections;
    var netHash = Object.hash(
      candidates.length,
      pairings.length,
      connections.length,
    );
    for (final item in candidates) {
      netHash = Object.hash(netHash, item['id'], item['name'], item['pairing']);
    }
    for (final item in pairings) {
      netHash = Object.hash(
        netHash,
        item['id'],
        item['localConfirmed'],
        item['remoteConfirmed'],
        item['code'],
      );
    }
    for (final item in connections) {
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
      identity['id'],
      identity['name'],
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

  /// 按需构造副窗口快照：无变更返回空，增量变更仅携带实际变化区域及对应版本号，不提前标记已确认。
  ({JsonMap payload, _FloatingVersions target})? _buildFloatingPayload({
    required bool full,
    required JsonMap settings,
  }) {
    final sendFull = full || !_sentFloating.isComplete;
    final includeHistory = sendFull || _historyVersion != _sentFloating.history;
    final includeTasks = sendFull || _tasksVersion != _sentFloating.tasks;
    final includeMembers = sendFull || _membersVersion != _sentFloating.members;
    final appearanceChanged =
        sendFull || _floatingAppearanceVersion != _sentFloating.appearance;
    if (!includeHistory &&
        !includeTasks &&
        !includeMembers &&
        !appearanceChanged) {
      return null;
    }
    final target = _FloatingVersions(
      history: includeHistory ? _historyVersion : _sentFloating.history,
      tasks: includeTasks ? _tasksVersion : _sentFloating.tasks,
      members: includeMembers ? _membersVersion : _sentFloating.members,
      appearance: appearanceChanged
          ? _floatingAppearanceVersion
          : _sentFloating.appearance,
    );
    return (
      payload: {
        'ready': _ready,
        'desktop': _desktop,
        'error': _error,
        'settings': settings,
        if (!sendFull) 'partial': true,
        if (includeHistory) 'historyVersion': _historyVersion,
        if (includeTasks) 'tasksVersion': _tasksVersion,
        if (includeMembers) 'membersVersion': _membersVersion,
        if (appearanceChanged) 'appearanceVersion': _floatingAppearanceVersion,
        if (includeHistory) 'history': engine.history,
        if (includeTasks) 'tasks': engine.tasks,
        if (includeMembers) 'members': engine.members,
      },
      target: target,
    );
  }

  /// 仅向原生推送必要元数据，仅在副窗可见且相关字段变化时推送副窗状态。
  void _publish({bool forceNotify = false}) {
    final settings = engine.settings;
    final identity = engine.identity;
    _refreshVersions(settings);
    final mainKey = _mainUiKeyOf(settings, identity);
    if (forceNotify || mainKey != _lastMainUiKey) {
      _lastMainUiKey = mainKey;
      notifyListeners();
    }
    if (_closed) return;
    final nativeMetaKey = _nativeMetaKeyOf(settings, identity);
    if (nativeMetaKey != _lastSentNativeMetaKey) {
      _lastSentNativeMetaKey = nativeMetaKey;
      _invokeUi('publishMeta', {
        'ready': _ready,
        'identity': identity,
        'settings': settings,
      });
    }
    if (_floatingVisible) {
      final built = _buildFloatingPayload(
        full: !_sentFloating.isComplete,
        settings: settings,
      );
      if (built != null) {
        _publishFloating(built.payload, built.target);
      }
    }
  }

  /// 发送副窗快照并按原生回执维护确认版本；被隐藏丢弃时回退已发版本以便再次展开补齐。
  void _publishFloating(JsonMap payload, _FloatingVersions target) {
    final seq = ++_floatingSendSeq;
    _sentFloating = target;
    try {
      unawaited(
        _ui
            .invokeMethod<dynamic>('publishFloating', payload)
            .then(
              (reply) {
                if (_closed) return;
                if (reply == false) {
                  if (_floatingSendSeq == seq) {
                    _sentFloating = _ackedFloating;
                  }
                  return;
                }
                if (reply is Map) {
                  final versions = reply['versions'];
                  final delivered = reply['delivered'];
                  if (versions is Map) {
                    _ackedFloating = _ackedFloating.maxWith(
                      _FloatingVersions.fromMap(versions),
                    );
                  } else if (delivered == true) {
                    _ackedFloating = _ackedFloating.maxWith(target);
                  }
                  if (delivered == false && _floatingSendSeq == seq) {
                    _sentFloating = _ackedFloating;
                  }
                  return;
                }
                if (reply == true) {
                  _ackedFloating = _ackedFloating.maxWith(target);
                }
              },
              onError: (_) {
                if (!_closed && _floatingSendSeq == seq) {
                  _sentFloating = _ackedFloating;
                }
              },
            ),
      );
    } on MissingPluginException {
      if (_floatingSendSeq == seq) {
        _sentFloating = _ackedFloating;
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
          // 返回实际落地的轻量版本向量，供原生与主引擎对齐快照进度。
          return _appliedVersions();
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

  /// 返回副窗当前已实际应用的四类版本号，便于快速显隐切换时按需补齐。
  JsonMap _appliedVersions() => {
    if (_state['historyVersion'] is int)
      'historyVersion': _state['historyVersion'],
    if (_state['tasksVersion'] is int) 'tasksVersion': _state['tasksVersion'],
    if (_state['membersVersion'] is int)
      'membersVersion': _state['membersVersion'],
    if (_state['appearanceVersion'] is int)
      'appearanceVersion': _state['appearanceVersion'],
  };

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

/// 副窗口已确认或最近发送的四类区域版本号，用于显隐切换时轻量版本对齐。
final class _FloatingVersions {
  /// 创建四类版本号记录；-1 表示副窗口尚未持有该区域快照。
  const _FloatingVersions({
    required this.history,
    required this.tasks,
    required this.members,
    required this.appearance,
  });

  /// 从通道版本字典解析副窗口实际持有的各区域版本号。
  factory _FloatingVersions.fromMap(Map<dynamic, dynamic> map) {
    int read(String key) => map[key] is int ? map[key] as int : -1;
    return _FloatingVersions(
      history: read('historyVersion'),
      tasks: read('tasksVersion'),
      members: read('membersVersion'),
      appearance: read('appearanceVersion'),
    );
  }

  /// 尚未完成任何同步的初始版本向量。
  static const empty = _FloatingVersions(
    history: -1,
    tasks: -1,
    members: -1,
    appearance: -1,
  );

  /// 历史快照版本号。
  final int history;

  /// 任务快照版本号。
  final int tasks;

  /// 成员快照版本号。
  final int members;

  /// 外观与能力快照版本号。
  final int appearance;

  /// 是否已具备全部四类初始快照，决定后续能否仅发送增量 partial 更新。
  bool get isComplete =>
      history >= 0 && tasks >= 0 && members >= 0 && appearance >= 0;

  /// 逐项取较大版本，防止乱序异步回执回退已确认进度。
  _FloatingVersions maxWith(_FloatingVersions other) => _FloatingVersions(
    history: history >= other.history ? history : other.history,
    tasks: tasks >= other.tasks ? tasks : other.tasks,
    members: members >= other.members ? members : other.members,
    appearance: appearance >= other.appearance ? appearance : other.appearance,
  );
}
