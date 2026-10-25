import 'dart:async';
import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:zclip_core/zclip_core.dart';
import 'package:zclip_ui/zclip_ui.dart';

/// 主窗口独占的原生服务装配。
class MacServices
    implements LocalStore, CryptoProvider, Transport, PlatformAdapter {
  /// 使用已注册原生通道，并共享同一个事件订阅。
  MacServices() {
    _events = const EventChannel('zclip/events')
        .receiveBroadcastStream()
        .map((event) => Map<String, dynamic>.from(event as Map))
        .asBroadcastStream();
  }

  static const _channel = MethodChannel('zclip/native');
  late final Stream<JsonMap> _events;

  /// 发布原生剪贴板、网络和窗口命令。
  @override
  Stream<JsonMap> get events => _events;

  /// 通过受控通道调用后台原生实现。
  Future<dynamic> call(String method, [JsonMap arguments = const {}]) async {
    try {
      return await _channel.invokeMethod<dynamic>(method, arguments);
    } on PlatformException catch (error) {
      throw ZClipException(error.code, error.message ?? '系统能力操作失败');
    }
  }

  /// 读取加密保存的完整对象。
  @override
  Future<JsonMap?> get(String collection, String id) async {
    final value = await call('store.get', {'collection': collection, 'id': id});
    return value == null ? null : Map<String, dynamic>.from(value as Map);
  }

  /// 查询分页摘要，正文搜索由原生后台扫描执行。
  @override
  Future<List<JsonMap>> list(
    String collection, {
    int offset = 0,
    int limit = 10000,
    String query = '',
  }) async {
    final rows = await call('store.list', {
      'collection': collection,
      'offset': offset,
      'limit': limit,
      'query': query,
    }) as List;
    return rows.map((row) => Map<String, dynamic>.from(row as Map)).toList();
  }

  /// 将全部变更交给原生短事务处理。
  @override
  Future<void> commit(List<StoreMutation> mutations) async {
    await call('store.commit', {
      'mutations': mutations.map((m) => m.toMap()).toList(),
    });
  }

  /// 获取本机公开身份，应用密钥文件不可用时直接失败。
  @override
  Future<JsonMap> identity() async =>
      Map<String, dynamic>.from(await call('crypto.identity') as Map);

  /// 首次生成独立管理密钥。
  @override
  Future<String> createAdminKey(String groupId) async =>
      await call('crypto.admin', {'groupId': groupId}) as String;

  /// 使用指定身份对字节签名。
  @override
  Future<String> sign(Uint8List bytes, {String? groupId}) async => await call(
    'crypto.sign',
    {'bytes': base64Encode(bytes), 'groupId': groupId},
  ) as String;

  /// 验证不可信输入的签名。
  @override
  Future<bool> verify(
    Uint8List bytes,
    String signature,
    String publicKey,
  ) async => await call('crypto.verify', {
    'bytes': base64Encode(bytes),
    'signature': signature,
    'publicKey': publicKey,
  }) as bool;

  /// 一次加密内容，并对每个目标封装独立的密钥访问资料。
  @override
  Future<JsonMap> seal(
    JsonMap header,
    Uint8List plaintext,
    List<JsonMap> recipients,
  ) async => Map<String, dynamic>.from(
    await call('crypto.seal', {
      'header': header,
      'headerBytes': base64Encode(canonicalBytes(header)),
      'plaintext': base64Encode(plaintext),
      'recipients': recipients,
    }) as Map,
  );

  /// 使用本机私钥解封已验签的目标内容。
  @override
  Future<Uint8List> open(
    JsonMap envelope,
    String sourceSigningKey,
    String ownId,
  ) async => base64Decode(
    await call('crypto.open', {
      'envelope': envelope,
      'sourceKey': sourceSigningKey,
      'ownId': ownId,
    }) as String,
  );

  /// 设置 Bonjour 与可信证书绑定。
  @override
  Future<void> configure(JsonMap configuration) async {
    await call('network.configure', configuration);
  }

  /// 连接指定候选，配对模式不影响其他连接。
  @override
  Future<void> connect(String candidateId, {bool pairing = false}) async {
    await call('network.connect', {'id': candidateId, 'pairing': pairing});
  }

  /// 发送已受保护的协议消息。
  @override
  Future<void> send(String connectionId, JsonMap message) async {
    await call('network.send', {'id': connectionId, 'message': message});
  }

  /// 取得本次实际 TLS 会话的安全核对码。
  @override
  Future<String> pairingCode(String connectionId, Uint8List transcript) async =>
      await call('network.code', {
        'id': connectionId,
        'transcript': base64Encode(transcript),
      }) as String;

  /// 关闭对应连接。
  @override
  Future<void> disconnect(String connectionId) async {
    await call('network.disconnect', {'id': connectionId});
  }

  /// 关闭网络服务。
  @override
  Future<void> stop() async {
    await call('network.stop');
  }

  /// 开关采集并建立变化编号基线。
  @override
  Future<JsonMap> setCaptureEnabled(
    bool enabled, {
    bool captureCurrent = false,
    CapacityPolicy? policy,
  }) async => Map<String, dynamic>.from(
    await call('clipboard.capture', {
      'enabled': enabled,
      'captureCurrent': captureCurrent,
      if (policy != null) 'capacity': policy.toMap(),
    }) as Map,
  );

  /// 使用真实剪贴板回执，并在自动写入时原子核对变化编号。
  @override
  Future<bool> writeClipboard(
    ClipboardContent content, {
    int? expectedChangeCount,
  }) async => await call('clipboard.write', {
    'content': content.toMap(),
    'expectedChangeCount': expectedChangeCount,
  }) as bool;

  /// 获取原生单调时钟及最近本机操作。
  @override
  Future<JsonMap> clipboardClock() async =>
      Map<String, dynamic>.from(await call('clipboard.clock') as Map);
}

/// 主引擎业务控制器，浮窗与系统入口的命令统一经过这里。
class MacController extends ZClipController {
  /// 组装唯一同步核心和原生能力。
  MacController(this.services) {
    engine = SyncEngine(
      store: services,
      crypto: services,
      transport: services,
      platform: services,
    );
  }

  /// 本机能力。
  final MacServices services;

  /// 唯一业务核心。
  late final SyncEngine engine;
  static const _ui = MethodChannel('zclip/ui');
  StreamSubscription<void>? _changes;
  StreamSubscription<JsonMap>? _desktopEvents;
  bool _ready = false;
  String? _error;
  String? _systemNotice;
  String? _requestedPage;
  JsonMap _desktop = {};

  /// 主副窗口的复制请求统一排队执行；队列只保存记录标识。
  late final CopyRequestQueue _copies = CopyRequestQueue(
    (id) => engine.copy(id),
  );

  /// 恢复数据并建立主副窗口状态同步。
  Future<void> initialize() async {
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
    _desktopEvents = services.events.listen((event) {
      if (event['type'] == 'desktopCommand') {
        unawaited(
          command(event['name'] as String).catchError((Object _) => null),
        );
      }
    });
    try {
      await services.call('initialize');
      await engine.initialize();
      _desktop = Map<String, dynamic>.from(
        await services.call('desktop.apply', engine.settings) as Map,
      );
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

  /// 分发界面命令，平台命令仍返回真实执行结果。
  @override
  Future<dynamic> command(String name, [JsonMap arguments = const {}]) async {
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
        if (arguments.containsKey('shortcut')) {
          await services.call(
            'desktop.shortcut',
            Map<String, dynamic>.from(arguments['shortcut'] as Map),
          );
          _systemNotice = null;
        }
        await engine.updateSettings(arguments);
        _desktop = Map<String, dynamic>.from(
          await services.call('desktop.apply', engine.settings) as Map,
        );
      case 'refreshDesktop':
        _desktop = Map<String, dynamic>.from(
          await services.call('desktop.apply', engine.settings) as Map,
        );
      case 'toggleSync':
        await engine.updateSettings({'sync': !engine.enabled});
      case 'openSettings':
        _requestedPage = 'settings:${newId()}';
      case 'shortcutFailed':
        _systemNotice = '全局快捷键注册失败，可在设置中选择其他组合；菜单栏入口仍然可用';
      case 'copy':
        return _copies.submit(arguments['id'] as String);
      case 'appearancePreview':
        return services.call('desktop.appearancePreview', arguments);
      case 'appearancePreviewEnd':
        return services.call('desktop.appearancePreviewEnd', arguments);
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
        return services.call('clipboard.selectImage');
      case 'desktop':
        return services.call('desktop.action', arguments);
      case 'quit':
        // 退出前等待已接纳的复制操作完成，再关闭业务核心。
        await _copies.awaitIdle();
        await engine.close();
        await services.call('desktop.quit');
      default:
        throw const ZClipException('command', '不支持的操作');
    }
    _publish();
    return null;
  }

  /// 主动发布最新快照，副窗口不读取数据库。
  void _publish() {
    notifyListeners();
    unawaited(_ui.invokeMethod<void>('publish', state));
  }

  /// 释放界面监听；实际退出由明确退出命令处理。
  @override
  void dispose() {
    unawaited(_changes?.cancel());
    unawaited(_desktopEvents?.cancel());
    super.dispose();
  }
}

/// 按发起顺序串行执行复制请求的队列；队列只保存记录标识，轮到执行时才读取载荷。
class CopyRequestQueue {
  /// 绑定真实复制执行入口。
  CopyRequestQueue(this._execute);

  final Future<bool> Function(String id) _execute;
  final List<_CopyRequest> _queue = [];
  bool _draining = false;

  /// 提交一次复制请求，返回真实写入结果；相邻相同记录不会被合并。
  Future<bool> submit(String id) {
    final request = _CopyRequest(id);
    _queue.add(request);
    unawaited(_drain());
    return request.completer.future;
  }

  /// 逐个执行排队请求；单次失败不阻断后续请求。
  Future<void> _drain() async {
    if (_draining) return;
    _draining = true;
    try {
      while (_queue.isNotEmpty) {
        final request = _queue.removeAt(0);
        var result = false;
        try {
          result = await _execute(request.id);
        } catch (_) {
          result = false;
        }
        if (!request.completer.isCompleted) request.completer.complete(result);
      }
    } finally {
      _draining = false;
    }
  }

  /// 等待全部已接纳请求落定，供退出流程使用。
  Future<void> awaitIdle() async {
    while (_draining || _queue.isNotEmpty) {
      await Future<void>.delayed(Duration.zero);
    }
  }
}

/// 排队中的单次复制请求，队列只保存记录标识。
class _CopyRequest {
  /// 创建待执行请求并准备真实结果回调。
  _CopyRequest(this.id) : completer = Completer<bool>();

  /// 目标记录标识。
  final String id;

  /// 真实剪贴板写入结果。
  final Completer<bool> completer;
}

/// 浮窗只代理用户命令，不创建第二套核心或存储。
class FloatingController extends ZClipController {
  static const _ui = MethodChannel('zclip/ui');
  JsonMap _state = {'ready': false, 'floatingVisible': false};

  /// 获取主引擎快照并订阅后续变化。
  Future<void> initialize() async {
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
    notifyListeners();
  }

  /// 展示主引擎已经提交的快照。
  @override
  JsonMap get state => _state;

  /// 将操作转发到主引擎并保留其错误和结果。
  @override
  Future<dynamic> command(String name, [JsonMap arguments = const {}]) => _ui
      .invokeMethod<dynamic>('command', {'name': name, 'arguments': arguments});

  /// 销毁副界面时解除通道闭包并释放快照，不保留控制器或历史摘要。
  @override
  void dispose() {
    _ui.setMethodCallHandler(null);
    _state = {'ready': false, 'floatingVisible': false};
    super.dispose();
  }
}
