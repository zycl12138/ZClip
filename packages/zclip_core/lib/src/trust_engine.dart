part of 'sync_engine.dart';

/// 建组、成员授权、限时配对及连接认证。
extension TrustOperations on SyncEngine {
  /// 创建独立同步组，初始设备具有管理角色。
  Future<void> createGroup(String name) => _run(() async {
    if (name.trim().isEmpty) throw const ZClipException('name', '请输入本机名称');
    if (_group != null) throw const ZClipException('group', '请先解除本机当前同步组');
    final id = newId();
    final adminKey = await crypto.createAdminKey(id);
    final body = <String, dynamic>{
      'id': id,
      'revision': 1,
      'adminKey': adminKey,
      'members': [
        {..._identity, 'name': name.trim(), 'role': 'admin'},
      ],
    };
    final snapshot = {
      'body': body,
      'signature': await crypto.sign(canonicalBytes(body), groupId: id),
    };
    final settings = {..._settings, 'name': name.trim()};
    await store.commit([
      StoreMutation('meta', 'group', snapshot),
      StoreMutation('meta', 'groupRevision', {'value': 1}),
      StoreMutation('meta', 'settings', settings),
    ]);
    _group = snapshot;
    _issuedGroupRevision = 1;
    _settings = settings;
    await _configure();
    await platform.setCaptureEnabled(enabled);
    _notice = '同步组已创建，可以在设备页允许新设备配对';
    _notify();
  });

  /// 解除本机旧组关系并终止旧任务，保留本机历史。
  Future<void> resetGroup() => _run(() async {
    final pending = _tasks.where((t) => t['status'] == 'pending').toList();
    await store.commit([
      const StoreMutation('meta', 'group', null),
      const StoreMutation('meta', 'groupRevision', null),
      const StoreMutation('meta', 'peerCapabilities', null),
      for (final task in pending)
        StoreMutation('tasks', task['id'] as String, {
          ...task,
          'status': 'revoked',
        }),
    ]);
    for (final task in pending) {
      task['status'] = 'revoked';
    }
    _group = null;
    _pairUntil = 0;
    _issuedGroupRevision = 0;
    _activeGrant = null;
    _pairings.clear();
    _recoveryGrants.clear();
    _peerCapabilities.clear();
    _blockedDevices.clear();
    for (final id in _sessions.keys.toList()) {
      await _dropSession(id, disconnect: true, degradeTasks: false);
    }
    _sessions.clear();
    await platform.setCaptureEnabled(enabled);
    await _configure();
    _notify();
  });

  /// 管理设备主动开启或关闭五分钟配对窗口。
  Future<void> allowPairing(bool allow) => _run(() async {
    if (!isAdmin) throw const ZClipException('role', '只有管理设备可以允许配对');
    _pairUntil = allow
        ? now().add(const Duration(minutes: 5)).millisecondsSinceEpoch
        : 0;
    if (!allow) {
      _activeGrant = null;
      _recoveryGrants.clear();
      final pendingIds = <String>{
        ..._pairings.keys,
        for (final entry in _sessions.entries)
          if (entry.value['pendingGrant'] != null) entry.key,
      };
      for (final id in pendingIds) {
        await _dropSession(id, disconnect: true, degradeTasks: false);
      }
      _pairings.clear();
    }
    await _configure();
    _notify();
  });

  /// 未入组设备选择一个发现候选并建立独立配对连接。
  Future<void> join(String candidateId, String name) => _run(() async {
    if (_group != null) throw const ZClipException('group', '本机已经加入同步组');
    if (name.trim().isEmpty) throw const ZClipException('name', '请输入本机名称');
    final settings = {..._settings, 'name': name.trim()};
    await store.commit([StoreMutation('meta', 'settings', settings)]);
    _settings = settings;
    await _configure();
    await transport.connect(candidateId, pairing: true);
  });

  /// 用户确认核对码；管理侧在双方确认后签发授权。
  Future<void> confirmPairing(String connectionId) => _run(() async {
    final pairing = _pairings[connectionId];
    if (pairing == null ||
        (pairing['expires'] as int) <= now().millisecondsSinceEpoch ||
        (isAdmin && !pairingEnabled)) {
      throw const ZClipException('pairing', '配对已失效，请重新发起');
    }
    try {
      await transport.send(connectionId, {'type': 'pairConfirm'});
    } on ZClipException catch (error) {
      if (error.code != 'network') rethrow;
      await _dropSession(connectionId, disconnect: true, degradeTasks: false);
      throw const ZClipException('network', '配对确认发送失败，请重新发起配对');
    }
    pairing['localConfirmed'] = true;
    await _completePairing(connectionId);
    _notify();
  });

  /// 拒绝本次未授权请求。
  Future<void> rejectPairing(String connectionId) => _run(() async {
    await _dropSession(connectionId, disconnect: true, degradeTasks: false);
    _notify();
  });

  /// 管理设备撤销其他成员，签名发布完整的新成员状态。
  Future<void> revoke(String deviceId) => _run(() async {
    if (!isAdmin || deviceId == _identity['id']) {
      throw const ZClipException('role', '不能执行这项设备管理操作');
    }
    final currentRevision = _group!['body']['revision'] as int;
    final nextRevision =
        (currentRevision > _issuedGroupRevision
            ? currentRevision
            : _issuedGroupRevision) +
        1;
    final next = {
      ...Map<String, dynamic>.from(_group!['body'] as Map),
      'revision': nextRevision,
      'members': members.where((m) => m['id'] != deviceId).toList(),
    };
    await _adoptGroup({
      'body': next,
      'signature': await crypto.sign(
        canonicalBytes(next),
        groupId: next['id'] as String,
      ),
    });
    await _broadcastGroup();
    await _advancePendingPairing();
  });

  /// 校验管理签名和成员绑定，拒绝畸形或重复身份。
  Future<void> _validateGroup(JsonMap snapshot) async {
    final body = Map<String, dynamic>.from(snapshot['body'] as Map);
    if (body['id'] is! String ||
        body['revision'] is! int ||
        (body['revision'] as int) < 1 ||
        body['adminKey'] is! String ||
        body['members'] is! List ||
        !await crypto.verify(
          canonicalBytes(body),
          snapshot['signature'] as String,
          body['adminKey'] as String,
        )) {
      throw const ZClipException('authorization', '成员授权签名校验失败');
    }
    final ids = <String>{};
    final pins = <String>{};
    var admins = 0;
    for (final member in body['members'] as List) {
      final m = Map<String, dynamic>.from(member as Map);
      for (final key in [
        'id',
        'name',
        'signingKey',
        'exchangeKey',
        'tlsPin',
        'role',
      ]) {
        if (m[key] is! String || (m[key] as String).isEmpty) {
          throw const ZClipException('authorization', '成员身份资料不完整');
        }
      }
      if (!ids.add(m['id'] as String) ||
          !pins.add(m['tlsPin'] as String) ||
          !['admin', 'member'].contains(m['role'])) {
        throw const ZClipException('authorization', '成员身份存在冲突');
      }
      if (m['role'] == 'admin') admins++;
    }
    if (admins != 1) {
      throw const ZClipException('authorization', '同步组必须有一台管理设备');
    }
  }

  /// 提交较新状态，拒绝旧版本回退和同版本冲突。
  Future<void> _adoptGroup(JsonMap snapshot) async {
    await _validateGroup(snapshot);
    final body = Map<String, dynamic>.from(snapshot['body'] as Map);
    if (_group != null) {
      final old = _group!['body'] as Map;
      if (body['id'] != old['id'] || body['adminKey'] != old['adminKey']) {
        throw const ZClipException('authorization', '同步组信任根不一致');
      }
      if ((body['revision'] as int) < (old['revision'] as int)) return;
      if (body['revision'] == old['revision']) {
        if (base64Encode(canonicalBytes(body)) !=
            base64Encode(canonicalBytes(old))) {
          throw const ZClipException('authorization', '相同授权版本出现冲突，已阻断');
        }
        return;
      }
    }
    final allowed = (body['members'] as List)
        .map((m) => (m as Map)['id'])
        .toSet();
    final revokedTasks = _tasks
        .where(
          (t) =>
              t['status'] == 'pending' &&
              (!allowed.contains(t['target']) ||
                  !allowed.contains(_identity['id'])),
        )
        .toList();
    final adoptedRevision = body['revision'] as int;
    final nextIssued = adoptedRevision > _issuedGroupRevision
        ? adoptedRevision
        : _issuedGroupRevision;
    final selfIsAdmin = (body['members'] as List).any(
      (m) =>
          (m as Map)['id'] == _identity['id'] &&
          (m['role'] as String) == 'admin',
    );
    final nextCapabilities = <String, List<String>>{};
    var capabilitiesChanged = false;
    for (final entry in _peerCapabilities.entries) {
      if (allowed.contains(entry.key)) {
        nextCapabilities[entry.key] = entry.value.toList()..sort();
      } else {
        capabilitiesChanged = true;
      }
    }
    await store.commit([
      StoreMutation('meta', 'group', snapshot),
      if (selfIsAdmin || nextIssued > _issuedGroupRevision)
        StoreMutation('meta', 'groupRevision', {'value': nextIssued}),
      if (capabilitiesChanged || nextCapabilities.isNotEmpty)
        StoreMutation('meta', 'peerCapabilities', nextCapabilities),
      for (final task in revokedTasks)
        StoreMutation('tasks', task['id'] as String, {
          ...task,
          'status': 'revoked',
        }),
    ]);
    _group = snapshot;
    _issuedGroupRevision = nextIssued;
    _peerCapabilities.removeWhere((key, _) => !allowed.contains(key));
    for (final task in revokedTasks) {
      task['status'] = 'revoked';
    }
    // 成员状态推进后立即作废基于旧版本的挂起 grant 与失效会话，防止迟到确认复活被撤销成员或覆盖新名单。
    final activeGrant = _activeGrant;
    if (activeGrant != null &&
        ((activeGrant['baseRevision'] as int) != adoptedRevision ||
            (activeGrant['snapshot']['body']['revision'] as int) <=
                adoptedRevision)) {
      final staleId = activeGrant['connectionId'] as String?;
      _activeGrant = null;
      if (staleId != null &&
          _sessions.containsKey(staleId) &&
          _sessions[staleId]?['authorized'] != true) {
        await _dropSession(staleId, disconnect: true, degradeTasks: false);
      }
    }
    _recoveryGrants.removeWhere(
      (_, entry) =>
          (entry['baseRevision'] as int) != adoptedRevision ||
          (entry['snapshot']['body']['revision'] as int) <= adoptedRevision,
    );
    for (final entry in _sessions.entries.toList()) {
      final pendingGrant = entry.value['pendingGrant'] as JsonMap?;
      if (pendingGrant != null &&
          ((pendingGrant['baseRevision'] as int) != adoptedRevision ||
              (pendingGrant['snapshot']['body']['revision'] as int) <=
                  adoptedRevision)) {
        await _dropSession(entry.key, disconnect: true, degradeTasks: false);
      }
    }
    await _configure();
    await platform.setCaptureEnabled(enabled);
    final selfAllowed = allowed.contains(_identity['id']);
    for (final entry in _sessions.entries.toList()) {
      final peerId = entry.value['peer']?['id'];
      final isAuthorized = entry.value['authorized'] == true;
      final shouldClose = !selfAllowed
          ? isAuthorized
          : (peerId != null && !allowed.contains(peerId) && isAuthorized);
      if (shouldClose) {
        // 立即从内存移除失效会话再断开底层连接，防止同轮广播向已撤销会话发送。
        await _dropSession(entry.key, disconnect: true, degradeTasks: false);
      }
    }
    _notify();
  }

  /// 记录并按需持久化经签名握手验证的对端协议能力，能力未变时不写库。
  Future<void> _recordPeerCapabilities(String peerId, JsonMap helloBody) async {
    final raw = helloBody['capabilities'];
    final next = raw is List ? raw.whereType<String>().toSet() : <String>{};
    final previous = _peerCapabilities[peerId];
    final unchanged =
        previous != null &&
        previous.length == next.length &&
        previous.containsAll(next);
    _peerCapabilities[peerId] = next;
    if (unchanged || !members.any((m) => m['id'] == peerId)) return;
    final persisted = <String, List<String>>{
      for (final entry in _peerCapabilities.entries)
        if (members.any((m) => m['id'] == entry.key))
          entry.key: (entry.value.toList()..sort()),
    };
    await store.commit([StoreMutation('meta', 'peerCapabilities', persisted)]);
  }

  /// 立即剔除失效会话并按需降级无其他在线连接的待发任务，最后关闭底层连接。
  Future<void> _dropSession(
    String id, {
    bool disconnect = false,
    bool degradeTasks = true,
    bool preserveRecoveryGrant = false,
  }) async {
    final session = _sessions.remove(id);
    _pairings.remove(id);
    if (_activeGrant?['connectionId'] == id) {
      final grant = _activeGrant!;
      _activeGrant = null;
      if (preserveRecoveryGrant &&
          pairingEnabled &&
          (grant['expires'] as int) > now().millisecondsSinceEpoch &&
          (grant['baseRevision'] as int) ==
              (_group?['body']?['revision'] as int? ?? -1)) {
        _recoveryGrants[grant['peer']['id'] as String] = grant;
      }
    }
    final peerId = session?['peer']?['id'];
    if (degradeTasks && peerId != null) {
      final hasOtherAuthorized = _sessions.values.any(
        (s) => s['authorized'] == true && s['peer']?['id'] == peerId,
      );
      if (!hasOtherAuthorized) {
        final affected = _tasks
            .where((t) => t['target'] == peerId && t['status'] == 'pending')
            .toList();
        if (affected.isNotEmpty) {
          await store.commit([
            for (final task in affected)
              StoreMutation('tasks', task['id'] as String, {
                ...task,
                'phase': 'backfill',
                'inFlight': false,
              }),
          ]);
          for (final task in affected) {
            task['phase'] = 'backfill';
            task['inFlight'] = false;
          }
        }
      }
    }
    if (disconnect) {
      try {
        await transport.disconnect(id);
      } on ZClipException catch (error) {
        if (error.code != 'network') rethrow;
      }
    }
  }

  /// 向当前有效成员逐个独立发布已签名授权，单个连接失败时立即剔除且不阻断其他成员。
  Future<void> _broadcastGroup({String? excludeConnectionId}) async {
    final validMembers = members.map((m) => m['id']).toSet();
    final targets = _sessions.values
        .where(
          (s) =>
              s['authorized'] == true &&
              s['id'] != excludeConnectionId &&
              validMembers.contains(s['peer']?['id']) &&
              !_blockedDevices.containsKey(s['peer']?['id']),
        )
        .toList();
    for (final session in targets) {
      final sessionId = session['id'] as String;
      if (!_sessions.containsKey(sessionId)) continue;
      try {
        await transport.send(sessionId, {
          'type': 'membership',
          'snapshot': _group,
        });
      } on ZClipException catch (error) {
        if (error.code != 'network') rethrow;
        await _dropSession(sessionId, disconnect: true);
      }
    }
  }

  /// 双方明确核对后，管理端串行签发并发送 grant，先持久化已用版本号再等待对端确认入组。
  Future<void> _completePairing(String id) async {
    final pairing = _pairings[id];
    if (pairing == null ||
        pairing['localConfirmed'] != true ||
        pairing['remoteConfirmed'] != true ||
        !isAdmin) {
      return;
    }
    final current = now().millisecondsSinceEpoch;
    if (!pairingEnabled || (pairing['expires'] as int) <= current) {
      throw const ZClipException('pairing', '管理设备的配对窗口已关闭');
    }
    if (_activeGrant != null) {
      // 同时只允许一笔未决 grant 在途；其他已确认配对保留在队列中等待当前入组提交后再基于最新名单签发。
      return;
    }
    final peer = Map<String, dynamic>.from(pairing['peer'] as Map);
    if (members.any((m) => m['id'] == peer['id'])) {
      throw const ZClipException('pairing', '这台设备已经是成员');
    }
    final baseRevision = _group!['body']['revision'] as int;
    final nextRevision =
        (baseRevision > _issuedGroupRevision
            ? baseRevision
            : _issuedGroupRevision) +
        1;
    final body = {
      ...Map<String, dynamic>.from(_group!['body'] as Map),
      'revision': nextRevision,
      'members': [
        ...members,
        {...peer, 'role': 'member'},
      ],
    };
    final snapshot = {
      'body': body,
      'signature': await crypto.sign(
        canonicalBytes(body),
        groupId: body['id'] as String,
      ),
    };
    // 发送前先持久化已签发版本号，防止管理员重启后对同一 revision 重签不同成员状态。
    await store.commit([
      StoreMutation('meta', 'groupRevision', {'value': nextRevision}),
    ]);
    _issuedGroupRevision = nextRevision;
    // 先发送 grant，不提前写入本地成员名单，防止发送阶段断网后重试被误判为已入组或公钥冲突。
    try {
      await transport.send(id, {'type': 'grant', 'snapshot': snapshot});
    } on ZClipException catch (error) {
      if (error.code != 'network') rethrow;
      await _dropSession(id, disconnect: true, degradeTasks: false);
      await _advancePendingPairing();
      throw const ZClipException('network', '配对授权发送失败，请重新发起配对');
    }
    _activeGrant = {
      'connectionId': id,
      'peer': peer,
      'snapshot': snapshot,
      'baseRevision': baseRevision,
      'expires': pairing['expires'],
    };
  }

  /// 在无在途 grant 时按序推进下一笔双方已确认的有效配对，保证基于最新已提交成员名单串行签发。
  Future<void> _advancePendingPairing() async {
    while (_activeGrant == null && isAdmin && pairingEnabled) {
      final current = now().millisecondsSinceEpoch;
      String? nextId;
      for (final entry in _pairings.entries) {
        final pairing = entry.value;
        if (pairing['localConfirmed'] == true &&
            pairing['remoteConfirmed'] == true &&
            (pairing['expires'] as int) > current &&
            _sessions.containsKey(entry.key)) {
          nextId = entry.key;
          break;
        }
      }
      if (nextId == null) return;
      try {
        await _completePairing(nextId);
      } on ZClipException catch (error) {
        if (error.code == 'network') continue;
        if (error.code == 'pairing') {
          await _dropSession(nextId, disconnect: true, degradeTasks: false);
          continue;
        }
        rethrow;
      }
    }
  }

  /// 处理原生发现和网络状态，所有消息仍需业务授权。
  Future<void> _networkEvent(JsonMap event) async {
    final type = event['type'];
    final id = event['id'] as String? ?? '';
    if (type == 'candidate') {
      _candidates[id] = event;
      if (_group != null && enabled) {
        final deviceId = event['deviceId'];
        if (!_blockedDevices.containsKey(deviceId) &&
            members.any((m) => m['id'] == deviceId) &&
            !_sessions.values.any((s) => s['peer']?['id'] == deviceId)) {
          await transport.connect(id);
        }
      }
    } else if (type == 'candidateRemoved') {
      _candidates.remove(id);
    } else if (type == 'connected') {
      final hello = <String, dynamic>{
        'version': 1,
        'device': identity,
        'nonce': newId(),
        'groupId': _group?['body']?['id'],
        'adminKey': _group?['body']?['adminKey'],
        'capabilities': const ['notAcceptedReceipt', 'canonicalEnvelope'],
      };
      _sessions[id] = {
        'id': id,
        'pin': event['pin'],
        'hello': hello,
        'authorized': false,
      };
      try {
        await transport.send(id, {
          'type': 'hello',
          'body': hello,
          'signature': await crypto.sign(canonicalBytes(hello)),
        });
      } on ZClipException catch (error) {
        if (error.code != 'network') rethrow;
        await _dropSession(id, disconnect: true);
      }
    } else if (type == 'disconnected') {
      final hadActiveGrant = _activeGrant?['connectionId'] == id;
      await _dropSession(id, preserveRecoveryGrant: true);
      if (hadActiveGrant) await _advancePendingPairing();
    } else if (type == 'message') {
      try {
        await _message(id, Map<String, dynamic>.from(event['message'] as Map));
      } catch (error) {
        final session = _sessions[id];
        final securityFailure =
            error is FormatException ||
            error is TypeError ||
            (error is ZClipException &&
                const {
                  'identity',
                  'authorization',
                  'delivery',
                  'event',
                  'receipt',
                  'security',
                  'pairing',
                  'protocol',
                  'replay',
                }.contains(error.code));
        if (securityFailure && session != null) {
          final peer =
              session['peer'] as Map? ??
              members.where((m) => m['tlsPin'] == session['pin']).firstOrNull;
          if (peer?['id'] is String) {
            _blockedDevices[peer!['id'] as String] = {
              'peerId': peer['id'],
              'name': peer['name'],
              'authorized': false,
              'error': '安全校验失败，请核对授权后重新配对',
            };
            await _configure();
          }
          _notice = '连接校验失败，已阻断对应设备';
        }
        await _dropSession(id, disconnect: true);
        if (securityFailure && error is! ZClipException) {
          // 畸形消息触发的类型或格式异常转为受控安全错误，防止外层覆盖阻断提示。
          throw const ZClipException('security', '连接校验失败，已阻断对应设备');
        }
        rethrow;
      }
    } else if (type == 'error') {
      _notice = event['message'] as String? ?? '局域网暂时不可用';
    }
    _notify();
  }

  /// 按认证状态分发协议消息，未授权连接只允许限时配对。
  Future<void> _message(String id, JsonMap message) async {
    final session = _sessions[id];
    if (session == null) return;
    final type = message['type'];
    if (type == 'hello') {
      final body = Map<String, dynamic>.from(message['body'] as Map);
      final peer = Map<String, dynamic>.from(body['device'] as Map);
      if (body['version'] != 1 ||
          _blockedDevices.containsKey(peer['id']) ||
          peer['id'] == _identity['id'] ||
          peer['tlsPin'] != session['pin'] ||
          !await crypto.verify(
            canonicalBytes(body),
            message['signature'] as String,
            peer['signingKey'] as String,
          )) {
        throw const ZClipException('identity', '连接设备身份校验失败');
      }
      session['peer'] = peer;
      session['remoteHello'] = body;
      await _recordPeerCapabilities(peer['id'] as String, body);
      final known = members.where((m) => m['id'] == peer['id']).firstOrNull;
      if (known != null) {
        if (known['signingKey'] != peer['signingKey'] ||
            known['exchangeKey'] != peer['exchangeKey'] ||
            known['tlsPin'] != peer['tlsPin'] ||
            body['groupId'] != _group?['body']?['id']) {
          throw const ZClipException('identity', '获批公钥与实际连接不一致');
        }
        await _authorizeSession(id);
      } else {
        final current = now().millisecondsSinceEpoch;
        final recoveryGrant = _recoveryGrants[peer['id']];
        if (isAdmin &&
            pairingEnabled &&
            _activeGrant == null &&
            recoveryGrant != null &&
            (recoveryGrant['expires'] as int) > current &&
            (recoveryGrant['baseRevision'] as int) ==
                (_group?['body']?['revision'] as int? ?? -1) &&
            body['groupId'] == _group?['body']?['id'] &&
            body['adminKey'] == _group?['body']?['adminKey'] &&
            recoveryGrant['peer']['signingKey'] == peer['signingKey'] &&
            recoveryGrant['peer']['exchangeKey'] == peer['exchangeKey'] &&
            recoveryGrant['peer']['tlsPin'] == peer['tlsPin']) {
          // 仅允许在无并发签发、基础版本未变更且配对未过期时恢复确认中断的同设备授权，仍需核对签名快照后才放行业务。
          session['pendingGrant'] = recoveryGrant;
          return;
        }
        if (body['groupId'] == null) {
          _recoveryGrants.remove(peer['id']);
        }
        if (!((_group == null &&
                body['groupId'] is String &&
                body['adminKey'] is String) ||
            (isAdmin && pairingEnabled && body['groupId'] == null))) {
          throw const ZClipException('pairing', '当前不允许这台设备配对');
        }
        final hellos =
            [Map<String, dynamic>.from(session['hello'] as Map), body]..sort(
              (a, b) => (a['device']['id'] as String).compareTo(
                b['device']['id'] as String,
              ),
            );
        final defaultExpires = now()
            .add(const Duration(minutes: 5))
            .millisecondsSinceEpoch;
        final expires = isAdmin && _pairUntil < defaultExpires
            ? _pairUntil
            : defaultExpires;
        _pairings[id] = {
          'id': id,
          'peer': peer,
          'code': await transport.pairingCode(id, canonicalBytes(hellos)),
          'expires': expires,
          'localConfirmed': false,
          'remoteConfirmed': false,
        };
      }
      return;
    }
    if (type == 'pairConfirm') {
      final pairing = _pairings[id];
      if (pairing == null ||
          (pairing['expires'] as int) <= now().millisecondsSinceEpoch ||
          (isAdmin && !pairingEnabled)) {
        throw const ZClipException('pairing', '配对请求已失效');
      }
      pairing['remoteConfirmed'] = true;
      await _completePairing(id);
      return;
    }
    if (type == 'grant' && _group == null) {
      final pairing = _pairings[id];
      final remote = session['remoteHello'] as Map?;
      final snapshot = Map<String, dynamic>.from(message['snapshot'] as Map);
      final body = snapshot['body'] as Map;
      if (pairing == null ||
          (pairing['expires'] as int) <= now().millisecondsSinceEpoch ||
          pairing['localConfirmed'] != true ||
          pairing['remoteConfirmed'] != true ||
          body['id'] != remote?['groupId'] ||
          body['adminKey'] != remote?['adminKey']) {
        throw const ZClipException('pairing', '成员授权未绑定已确认的配对');
      }
      await _validateGroup(snapshot);
      final own = (body['members'] as List)
          .where((m) => (m as Map)['id'] == _identity['id'])
          .firstOrNull;
      final manager = (body['members'] as List)
          .where(
            (m) =>
                (m as Map)['id'] == session['peer']['id'] &&
                m['role'] == 'admin',
          )
          .firstOrNull;
      if (own == null ||
          manager == null ||
          own['tlsPin'] != _identity['tlsPin'] ||
          own['signingKey'] != _identity['signingKey'] ||
          own['exchangeKey'] != _identity['exchangeKey']) {
        throw const ZClipException('pairing', '成员授权与本机密钥不一致');
      }
      await _adoptGroup(snapshot);
      _pairings.remove(id);
      await _authorizeSession(id);
      return;
    }
    if (type == 'membership' && session['authorized'] != true && isAdmin) {
      final peerId = session['peer']?['id'] as String?;
      JsonMap? pending;
      var fromActive = false;
      if (_activeGrant != null && _activeGrant!['connectionId'] == id) {
        pending = _activeGrant;
        fromActive = true;
      } else if (_activeGrant == null &&
          peerId != null &&
          session['pendingGrant'] != null &&
          identical(_recoveryGrants[peerId], session['pendingGrant'])) {
        pending = session['pendingGrant'] as JsonMap;
      }
      final current = now().millisecondsSinceEpoch;
      if (pending != null &&
          pairingEnabled &&
          (pending['expires'] as int) > current &&
          (pending['baseRevision'] as int) ==
              (_group?['body']?['revision'] as int? ?? -1)) {
        final pendingSnapshot = pending['snapshot'] as JsonMap;
        final incoming = Map<String, dynamic>.from(message['snapshot'] as Map);
        if (incoming['signature'] != pendingSnapshot['signature'] ||
            base64Encode(canonicalBytes(incoming['body'])) !=
                base64Encode(canonicalBytes(pendingSnapshot['body']))) {
          throw const ZClipException('authorization', '配对授权确认与签发状态不一致');
        }
        if (fromActive) _activeGrant = null;
        _pairings.remove(id);
        session.remove('pendingGrant');
        if (peerId != null) _recoveryGrants.remove(peerId);
        await _adoptGroup(pendingSnapshot);
        await _authorizeSession(id);
        await _broadcastGroup(excludeConnectionId: id);
        await _advancePendingPairing();
        return;
      }
    }
    if (session['authorized'] != true) {
      throw const ZClipException('authorization', '设备尚未获得授权');
    }
    if (type == 'membership') {
      await _adoptGroup(Map<String, dynamic>.from(message['snapshot'] as Map));
    } else if (type == 'probe') {
      final tick = (await platform.clipboardClock())['tick'];
      try {
        await transport.send(id, {
          'type': 'probeReply',
          'echo': message['tick'],
          'received': tick,
          'sent': (await platform.clipboardClock())['tick'],
        });
      } on ZClipException catch (error) {
        if (error.code != 'network') rethrow;
        await _dropSession(id, disconnect: true);
      }
    } else if (type == 'probeReply') {
      final tick = (await platform.clipboardClock())['tick'] as int;
      final start = session.remove('probeTick');
      if (start == null ||
          message['echo'] != start ||
          tick - (start as int) > 5000) {
        return;
      }
      session['offsetLow'] = (message['sent'] as int) - tick;
      session['offsetHigh'] = (message['received'] as int) - start;
      session['probeAt'] = tick;
      await _pump();
    } else if (type == 'content' && enabled) {
      await _receive(id, message);
    } else if (type == 'receipt' && enabled) {
      await _receipt(id, message);
    } else if (type != 'content' && type != 'receipt') {
      throw const ZClipException('protocol', '不支持的协议消息');
    }
  }

  /// 将获批连接升级为业务连接，并启动认证会话时序探测。
  Future<void> _authorizeSession(String id) async {
    final session = _sessions[id];
    if (session == null) return;
    final peerId = session['peer']?['id'];
    if (!members.any((m) => m['id'] == peerId) ||
        !members.any((m) => m['id'] == _identity['id'])) {
      return;
    }
    // 同一对设备只保留确定性选择的一条连接，避免重复业务流。
    final duplicates = _sessions.values
        .where(
          (s) =>
              s['id'] != id &&
              s['peer']?['id'] == peerId &&
              s['authorized'] == true,
        )
        .toList();
    if (duplicates.isNotEmpty) {
      final ownNonce = session['hello']['nonce'] as String;
      final remoteNonce = session['remoteHello']['nonce'] as String;
      final newKey = ([ownNonce, remoteNonce]..sort()).join();
      final existing = duplicates.first;
      final oldKey = ([
        existing['hello']['nonce'] as String,
        existing['remoteHello']['nonce'] as String,
      ]..sort()).join();
      if (newKey.compareTo(oldKey) > 0) {
        await _dropSession(id, disconnect: true, degradeTasks: false);
        return;
      }
      await _dropSession(
        existing['id'] as String,
        disconnect: true,
        degradeTasks: false,
      );
    }
    session['authorized'] = true;
    try {
      await transport.send(id, {'type': 'membership', 'snapshot': _group});
      final tick = (await platform.clipboardClock())['tick'];
      session['probeTick'] = tick;
      await transport.send(id, {'type': 'probe', 'tick': tick});
    } on ZClipException catch (error) {
      if (error.code != 'network') rethrow;
      await _dropSession(id, disconnect: true);
      return;
    }
    await _pump();
  }
}
