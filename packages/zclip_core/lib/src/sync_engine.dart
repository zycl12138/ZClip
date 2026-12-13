import 'dart:async';
import 'dart:convert';

import 'contracts.dart';
import 'models.dart';

part 'trust_engine.dart';
part 'delivery_engine.dart';

/// 单一业务核心，串行处理外部事件并可靠保存进度。
class SyncEngine {
  /// 注入可替换的平台能力、时间和巡检间隔，供实际应用与纯内存单元测试使用。
  SyncEngine({
    required this.store,
    required this.crypto,
    required this.transport,
    required this.platform,
    DateTime Function()? now,
    this.maintenanceInterval = const Duration(seconds: 5),
  }) : now = now ?? DateTime.now;

  /// 受保护的事务存储。
  final LocalStore store;

  /// 不暴露私钥的密码能力。
  final CryptoProvider crypto;

  /// 仅局域网的传输能力。
  final Transport transport;

  /// 系统剪贴板能力。
  final PlatformAdapter platform;

  /// 可替换的墙上时钟，仅用于保留期限。
  final DateTime Function() now;

  /// 后台清理与补发巡检周期，默认 5 秒。
  final Duration maintenanceInterval;
  final _updates = StreamController<void>.broadcast(sync: true);
  final _sessions = <String, JsonMap>{};
  final _history = <JsonMap>[];
  final _tasks = <JsonMap>[];
  final _candidates = <String, JsonMap>{};
  final _pairings = <String, JsonMap>{};
  final _recoveryGrants = <String, JsonMap>{};
  final _watermarks = <String, int>{};
  final _envelopeIds = <String>{};
  final _receiptExpiries = <String, int>{};
  final _blockedDevices = <String, JsonMap>{};
  final _subscriptions = <StreamSubscription<JsonMap>>[];
  Future<void> _tail = Future.value();
  Timer? _timer;
  JsonMap _identity = {};
  JsonMap? _group;
  JsonMap? _activeGrant;
  JsonMap _settings = {
    'sync': true,
    'autoWrite': true,
    'theme': 'system',
    'autoEdge': true,
    'windowFrosted': true,
    'dockingHaptics': true,
    'sidebarCollapsed': false,
    'mainWindowTranslucency': 100,
    'floatingWindowTranslucency': 100,
  };
  JsonMap? _captureCheckpoint;
  int _sequence = 0;
  int _pairUntil = 0;
  int _issuedGroupRevision = 0;
  int _lastAppliedUpper = 0;
  int _configureRetryTicks = 0;
  int _configureBackoffTicks = 1;
  bool _networkNeedsConfigure = false;
  bool _closed = false;
  bool _discoveryEnabled = false;
  String _notice = '';

  /// 只发送状态更新信号，避免向订阅者复制全部载荷。
  Stream<void> get changes => _updates.stream;

  /// 当前安全的用户提示。
  String get notice => _notice;

  /// 本机公开身份与名称。
  JsonMap get identity => {..._identity, 'name': _settings['name'] ?? '本机设备'};

  /// 当前组的已验证签名资料。
  JsonMap? get group => _group;

  /// 当前持久设置的副本。
  JsonMap get settings => Map.of(_settings);

  /// 当前容量限制。
  CapacityPolicy get policy => CapacityPolicy.fromMap(
    Map<String, dynamic>.from(_settings['capacity'] as Map? ?? {}),
  );

  /// 是否允许采集与内容收发。
  bool get enabled => _settings['sync'] == true;

  /// 本机是否持有当前组管理角色。
  bool get isAdmin =>
      members.any((m) => m['id'] == _identity['id'] && m['role'] == 'admin');

  /// 已验证且未被撤销的成员。
  List<JsonMap> get members => List<JsonMap>.from(
    (_group?['body']?['members'] as List? ?? []).map(
      (m) => Map<String, dynamic>.from(m as Map),
    ),
  );

  /// 历史元数据，不包含完整正文和图片。
  List<JsonMap> get history => List.unmodifiable(_history);

  /// 历史列表长度与首尾关键字段的只读摘要，不复制历史列表，供通知去重使用。
  (int, Object?, Object?, Object?) get historySummary {
    if (_history.isEmpty) return (0, null, null, null);
    final first = _history.first;
    final last = _history.last;
    return (_history.length, first['id'], first['historyOnly'], last['id']);
  }

  /// 包含真实逐目标阶段的任务。
  List<JsonMap> get tasks => List.unmodifiable(_tasks);

  /// 任务列表关键投递状态的只读摘要，直接遍历内部任务而不复制列表（按任务数线性计算）。
  int get tasksDigest {
    var hash = _tasks.length;
    for (final task in _tasks) {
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

  /// 未授权的发现候选，不能作为信任依据。
  List<JsonMap> get candidates => List.unmodifiable(_candidates.values);

  /// 等待双端确认的配对请求。
  List<JsonMap> get pairings => List.unmodifiable(_pairings.values);

  /// 当前配对窗口是否仍有效。
  bool get pairingEnabled => now().millisecondsSinceEpoch < _pairUntil;

  /// 当前有效业务连接的状态，供界面显示。
  List<JsonMap> get connections => [
    ..._sessions.values.map(
      (s) => {
        'id': s['id'],
        'peerId': s['peer']?['id'],
        'authorized': s['authorized'] == true,
        'name': s['peer']?['name'],
        'error': s['error'],
      },
    ),
    ..._blockedDevices.values,
  ];

  /// 恢复本机进度，再开始外部事件订阅和网络发现。
  Future<void> initialize() => _run(() async {
    _identity = await crypto.identity();
    final savedSettings = await store.get('meta', 'settings') ?? {};
    _settings.addAll(savedSettings);
    if (!savedSettings.containsKey('windowFrosted')) {
      _settings['windowFrosted'] =
          savedSettings['floatingFrosted'] as bool? ?? true;
    }
    _settings.remove('floatingFrosted');
    if (!savedSettings.containsKey('windowFrosted') ||
        !savedSettings.containsKey('dockingHaptics') ||
        savedSettings.containsKey('floatingFrosted')) {
      // 旧偏好在原设置记录中迁移，保留名称、容量和其他业务设置。
      await store.commit([StoreMutation('meta', 'settings', _settings)]);
    }
    _sequence = (await store.get('meta', 'sequence'))?['value'] as int? ?? 0;
    _captureCheckpoint = await store.get('meta', 'captureCheckpoint');
    final saved = await store.get('meta', 'group');
    if (saved != null) await _validateGroup(saved);
    _group = saved;
    final savedGroupRevision =
        (await store.get('meta', 'groupRevision'))?['value'] as int? ?? 0;
    final groupRevision = saved?['body']?['revision'] as int? ?? 0;
    // 兼容旧存储（无 meta|groupRevision）并防止管理员重启后复签同一 revision。
    _issuedGroupRevision = savedGroupRevision > groupRevision
        ? savedGroupRevision
        : groupRevision;
    _discoveryEnabled = saved != null;
    _history
      ..addAll(await store.list('history', limit: 0x7fffffff))
      ..sort(_compareHistoryRecords);
    _tasks.addAll(await store.list('tasks', limit: 0x7fffffff));
    for (final row in await store.list('envelopes', limit: 0x7fffffff)) {
      _envelopeIds.add(row['id'] as String);
    }
    for (final row in await store.list('receipts', limit: 0x7fffffff)) {
      _receiptExpiries[row['id'] as String] = row['body']['expires'] as int;
    }
    for (final row in await store.list('watermarks', limit: 0x7fffffff)) {
      _watermarks[row['id'] as String] = row['sequence'] as int;
    }
    final recovered = <StoreMutation>[];
    for (final task in _tasks.where((t) => t['status'] == 'pending')) {
      task['phase'] = 'backfill';
      task.remove('inFlight');
      recovered.add(StoreMutation('tasks', task['id'] as String, task));
    }
    if (recovered.isNotEmpty) await store.commit(recovered);
    _subscriptions.add(
      transport.events.listen((event) => _enqueue(() => _networkEvent(event))),
    );
    _subscriptions.add(
      platform.events.listen(
        (event) => _enqueue(() async {
          if (event['type'] == 'clipboard' && enabled) {
            final operation = Map<String, dynamic>.from(
              event['operation'] as Map? ?? {},
            );
            if (operation['boot'] is! String || operation['count'] is! int) {
              throw const ZClipException('capture', '无法确认剪贴板操作标识，未创建历史');
            }
            if (_captureCheckpoint?['boot'] == operation['boot'] &&
                (operation['count'] as int) <=
                    (_captureCheckpoint?['count'] as int? ?? -1)) {
              return;
            }
            await _createEvent(
              ClipboardContent.fromMap(
                Map<String, dynamic>.from(event['content'] as Map),
              ),
              members.any((m) => m['id'] == _identity['id'])
                  ? members
                        .where((m) => m['id'] != _identity['id'])
                        .map((m) => m['id'] as String)
                        .toList()
                  : [],
              sourceTick: event['tick'] as int?,
              captureOperation: operation,
              historyOnly: event['reason'] == 'startup',
            );
          } else if (event['type'] == 'error') {
            _notice = event['message'] as String? ?? '系统能力暂时不可用';
            _notify();
          }
        }),
      ),
    );
    // 启动阶段仅对临时网络配置失败降级，保障本机采集与历史；密钥、授权与存储错误仍阻断。
    try {
      await _configure();
    } on ZClipException catch (error) {
      if (error.code != 'network') rethrow;
      _networkNeedsConfigure = true;
      _configureRetryTicks = 0;
      _configureBackoffTicks = 1;
      _notice = error.message.isEmpty
          ? '局域网暂时不可用，本机采集与历史仍可正常使用'
          : '${error.message}，本机采集与历史仍可正常使用';
    }
    await platform.setCaptureEnabled(
      enabled,
      captureCurrent: enabled,
      policy: policy,
    );
    await _cleanup();
    _timer = Timer.periodic(maintenanceInterval, (_) => _enqueue(_maintain));
    _notify();
  });

  /// 保存设置后应用系统行为；暂停时永久降级已有实时任务。
  Future<void> updateSettings(JsonMap patch) => _run(() async {
    final updated = {..._settings, ...patch};
    if (patch.containsKey('capacity')) {
      CapacityPolicy.fromMap(
        Map<String, dynamic>.from(patch['capacity'] as Map),
      );
    }
    // 通透度只接受 0-100 的整数，非法输入返回受控错误且不落盘。
    for (final key in const [
      'mainWindowTranslucency',
      'floatingWindowTranslucency',
    ]) {
      if (!patch.containsKey(key)) continue;
      final value = patch[key];
      if (value is! int || value < 0 || value > 100) {
        throw const ZClipException('settings', '通透度需要是 0 到 100 之间的整数');
      }
    }
    final captureChanged = enabled != (updated['sync'] == true);
    final changes = <StoreMutation>[StoreMutation('meta', 'settings', updated)];
    final pending = _tasks.where((t) => t['status'] == 'pending').toList();
    if (captureChanged && updated['sync'] != true) {
      for (final task in pending) {
        changes.add(
          StoreMutation('tasks', task['id'] as String, {
            ...task,
            'phase': 'backfill',
          }),
        );
      }
    }
    JsonMap? operation;
    if (captureChanged) {
      final baseline = await platform.setCaptureEnabled(
        updated['sync'] == true,
        policy: CapacityPolicy.fromMap(
          Map<String, dynamic>.from(updated['capacity'] as Map? ?? {}),
        ),
      );
      operation = Map<String, dynamic>.from(baseline['operation'] as Map);
      changes.add(StoreMutation('meta', 'captureCheckpoint', operation));
    }
    try {
      // 恢复设置与基线在同一事务落盘，失败时恢复原监听状态。
      await store.commit(changes);
    } catch (_) {
      if (captureChanged) {
        await platform.setCaptureEnabled(enabled, policy: policy);
      }
      rethrow;
    }
    _settings = updated;
    if (operation != null) _captureCheckpoint = operation;
    if (!enabled) {
      for (final task in pending) {
        task['phase'] = 'backfill';
      }
    }
    if (patch.isNotEmpty &&
        patch.keys.every(
          const {
            'windowFrosted',
            'dockingHaptics',
            'floatingPinned',
            'theme',
            'shortcut',
            'sidebarCollapsed',
            'mainWindowTranslucency',
            'floatingWindowTranslucency',
          }.contains,
        )) {
      // 窗口偏好只需可靠落盘，网络故障不能阻塞按钮，也不重设采集基线。
      _notify();
      return;
    }
    if (!captureChanged) {
      await platform.setCaptureEnabled(enabled, policy: policy);
    }
    await _configure();
    await _cleanup();
    await _pump();
    _notify();
  });

  /// 用户从设备页主动搜索后才开启首次局域网发现。
  Future<void> discoverDevices() => _run(() async {
    _discoveryEnabled = true;
    await _configure();
    _notify();
  });

  /// 按类型、关键字和游标执行有界原生分页搜索；空查询同样下推分页，并按窗口作用域取消旧查询。
  Future<List<JsonMap>> search(
    String query, {
    ContentKind? kind,
    int offset = 0,
    int limit = 100,
    int? beforeCreated,
    String? beforeId,
    String? scope,
  }) async {
    if (offset < 0 || limit <= 0) {
      throw const ZClipException('invalid', '分页参数无效');
    }
    if ((beforeCreated == null) != (beforeId == null) ||
        (beforeId != null && beforeId.isEmpty)) {
      throw const ZClipException('invalid', '分页游标不完整');
    }
    final normalizedQuery = query.trim().isEmpty ? '' : query;
    final pageLimit = limit > 100 ? 100 : limit;
    final boundedLimit = pageLimit > policy.historyCount
        ? policy.historyCount
        : pageLimit;
    return store.list(
      'history',
      offset: offset,
      limit: boundedLimit,
      query: normalizedQuery,
      kind: kind?.name,
      beforeCreated: beforeCreated,
      beforeId: beforeId,
      scope: scope,
    );
  }

  /// 获取完整内容，只在预览或取用时解密加载。
  Future<ClipboardContent> content(String id) async {
    final row = await store.get('history', id);
    if (row == null) throw const ZClipException('missing', '这条记录已被清理');
    return ClipboardContent.fromMap(
      Map<String, dynamic>.from(row['content'] as Map),
    );
  }

  /// 历史取用仅写入本机，平台负责抑制重新采集。
  /// 成功反馈由窗口级交互状态负责，这里只在失败时保留提示。
  Future<bool> copy(String id) async {
    final result = await platform.writeClipboard(await content(id));
    if (!result) _notice = '剪贴板写入失败，请重试或手动复制';
    _notify();
    return result;
  }

  /// 创建一次明确的新发送操作，正文相同也使用新事件身份。
  Future<void> send(ClipboardContent content, List<String> targets) => _run(
    () async {
      if (!enabled) throw const ZClipException('paused', '同步已暂停，请先恢复同步');
      if (_group == null) throw const ZClipException('group', '请先创建或加入同步组');
      if (targets.isEmpty) throw const ZClipException('target', '请至少选择一台受信设备');
      await _createEvent(content, targets);
    },
  );

  /// 删除本机历史；有待发引用的受保护内容仍由队列保存。
  Future<void> deleteHistory(String id) => _run(() async {
    await store.commit([StoreMutation('history', id, null)]);
    _history.removeWhere((r) => r['id'] == id);
    await _cleanup();
    _notify();
  });

  /// 批量清理本机历史，不影响有效任务和其他设备。
  Future<void> clearHistory() => _run(() async {
    await store.commit(
      _history
          .map((r) => StoreMutation('history', r['id'] as String, null))
          .toList(),
    );
    _history.clear();
    await _cleanup();
    _notify();
  });

  /// 停止事件源并等待已有持久化操作完成。
  Future<void> close() async {
    if (_closed) return;
    _timer?.cancel();
    for (final subscription in _subscriptions) {
      await subscription.cancel();
    }
    await _tail;
    await platform.setCaptureEnabled(false);
    await transport.stop();
    _closed = true;
    await _updates.close();
  }

  /// 将用户命令加入相同串行执行链，并向调用方传播错误。
  Future<void> _run(Future<void> Function() action) {
    final result = _tail.then((_) => action());
    _tail = result.catchError((Object error) {
      _notice = error is ZClipException ? error.message : '操作失败，已保留现有数据';
      _notify();
    });
    return result;
  }

  /// 事件错误只发布受控提示，不输出异常中的潜在业务数据。
  void _enqueue(Future<void> Function() action) {
    unawaited(_run(action).catchError((Object _) {}));
  }

  /// 发布已提交的界面状态。
  void _notify() {
    if (!_closed) _updates.add(null);
  }

  /// 周期巡检配对窗口、网络配置恢复、有界清理与待发推进；仅在实际变更时通知界面。
  Future<void> _maintain() async {
    var changed = false;
    if (_pairUntil > 0 && !pairingEnabled) {
      _pairUntil = 0;
      changed = true;
      try {
        await _configure();
      } on ZClipException catch (error) {
        if (error.code != 'network') rethrow;
        _networkNeedsConfigure = true;
        _configureRetryTicks = 0;
        _configureBackoffTicks = 1;
      }
    } else if (_networkNeedsConfigure &&
        (_group != null || _discoveryEnabled)) {
      _configureRetryTicks++;
      if (_configureRetryTicks >= _configureBackoffTicks) {
        _configureRetryTicks = 0;
        try {
          await _configure();
          _notice = '局域网连接已恢复';
          changed = true;
        } on ZClipException catch (error) {
          if (error.code != 'network') rethrow;
          final doubled = _configureBackoffTicks * 2;
          _configureBackoffTicks = doubled > 6 ? 6 : doubled;
        }
      }
    }
    if (await _cleanup()) changed = true;
    if (await _pump()) changed = true;
    if (changed) _notify();
  }

  /// 应用当前信任绑定和限时配对状态，成功后清除网络待恢复标记。
  Future<void> _configure() async {
    await transport.configure({
      'identity': identity,
      'groupId': _group?['body']?['id'],
      'members': members,
      'pairUntil': _pairUntil,
      'enabled': enabled,
      'discover': _group != null || _discoveryEnabled,
      'blocked': _blockedDevices.keys.toList(),
    });
    _networkNeedsConfigure = false;
    _configureRetryTicks = 0;
    _configureBackoffTicks = 1;
  }
}
