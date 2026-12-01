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
      StoreMutation('meta', 'settings', settings),
    ]);
    _group = snapshot;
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
    _pairings.clear();
    _blockedDevices.clear();
    for (final id in _sessions.keys.toList()) {
      await transport.disconnect(id);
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
      for (final id in _pairings.keys.toList()) {
        await transport.disconnect(id);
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
        (pairing['expires'] as int) <= now().millisecondsSinceEpoch) {
      throw const ZClipException('pairing', '配对已失效，请重新发起');
    }
    pairing['localConfirmed'] = true;
    await transport.send(connectionId, {'type': 'pairConfirm'});
    await _completePairing(connectionId);
    _notify();
  });

  /// 拒绝本次未授权请求。
  Future<void> rejectPairing(String connectionId) => _run(() async {
    _pairings.remove(connectionId);
    await transport.disconnect(connectionId);
    _notify();
  });

  /// 管理设备撤销其他成员，签名发布完整的新成员状态。
  Future<void> revoke(String deviceId) => _run(() async {
    if (!isAdmin || deviceId == _identity['id']) {
      throw const ZClipException('role', '不能执行这项设备管理操作');
    }
    final next = {
      ...Map<String, dynamic>.from(_group!['body'] as Map),
      'revision': (_group!['body']['revision'] as int) + 1,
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
    await store.commit([
      StoreMutation('meta', 'group', snapshot),
      for (final task in revokedTasks)
        StoreMutation('tasks', task['id'] as String, {
          ...task,
          'status': 'revoked',
        }),
    ]);
    _group = snapshot;
    for (final task in revokedTasks) {
      task['status'] = 'revoked';
    }
    await _configure();
    await platform.setCaptureEnabled(enabled);
    for (final entry in _sessions.entries.toList()) {
      final peerId = entry.value['peer']?['id'];
      if (peerId != null &&
          !allowed.contains(peerId) &&
          entry.value['authorized'] == true) {
        await transport.disconnect(entry.key);
      }
    }
    _notify();
  }

  /// 向当前有效连接发布已签名授权，不信任远端自报角色。
  Future<void> _broadcastGroup() async {
    for (final session
        in _sessions.values.where((s) => s['authorized'] == true).toList()) {
      await transport.send(session['id'] as String, {
        'type': 'membership',
        'snapshot': _group,
      });
    }
  }

  /// 双方明确核对后，管理端原子签发成员加入。
  Future<void> _completePairing(String id) async {
    final pairing = _pairings[id];
    if (pairing == null ||
        pairing['localConfirmed'] != true ||
        pairing['remoteConfirmed'] != true ||
        !isAdmin) {
      return;
    }
    if (!pairingEnabled) throw const ZClipException('pairing', '管理设备的配对窗口已关闭');
    final peer = Map<String, dynamic>.from(pairing['peer'] as Map);
    if (members.any((m) => m['id'] == peer['id'])) {
      throw const ZClipException('pairing', '这台设备已经是成员');
    }
    final body = {
      ...Map<String, dynamic>.from(_group!['body'] as Map),
      'revision': (_group!['body']['revision'] as int) + 1,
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
    await _adoptGroup(snapshot);
    await transport.send(id, {'type': 'grant', 'snapshot': snapshot});
    _pairings.remove(id);
    await _authorizeSession(id);
    await _broadcastGroup();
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
      };
      _sessions[id] = {
        'id': id,
        'pin': event['pin'],
        'hello': hello,
        'authorized': false,
      };
      await transport.send(id, {
        'type': 'hello',
        'body': hello,
        'signature': await crypto.sign(canonicalBytes(hello)),
      });
    } else if (type == 'disconnected') {
      final session = _sessions.remove(id);
      _pairings.remove(id);
      final affected = _tasks
          .where(
            (t) =>
                t['target'] == session?['peer']?['id'] &&
                t['status'] == 'pending',
          )
          .toList();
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
        await transport.disconnect(id);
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
        _pairings[id] = {
          'id': id,
          'peer': peer,
          'code': await transport.pairingCode(id, canonicalBytes(hellos)),
          'expires': now()
              .add(const Duration(minutes: 5))
              .millisecondsSinceEpoch,
          'localConfirmed': false,
          'remoteConfirmed': false,
        };
      }
      return;
    }
    if (type == 'pairConfirm') {
      final pairing = _pairings[id];
      if (pairing == null ||
          (pairing['expires'] as int) <= now().millisecondsSinceEpoch) {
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
      if (pairing?['localConfirmed'] != true ||
          pairing?['remoteConfirmed'] != true ||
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
    if (session['authorized'] != true) {
      throw const ZClipException('authorization', '设备尚未获得授权');
    }
    if (type == 'membership') {
      await _adoptGroup(Map<String, dynamic>.from(message['snapshot'] as Map));
    } else if (type == 'probe') {
      final tick = (await platform.clipboardClock())['tick'];
      await transport.send(id, {
        'type': 'probeReply',
        'echo': message['tick'],
        'received': tick,
        'sent': (await platform.clipboardClock())['tick'],
      });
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
        await transport.disconnect(id);
        return;
      }
      await transport.disconnect(existing['id'] as String);
    }
    session['authorized'] = true;
    await transport.send(id, {'type': 'membership', 'snapshot': _group});
    final tick = (await platform.clipboardClock())['tick'];
    session['probeTick'] = tick;
    await transport.send(id, {'type': 'probe', 'tick': tick});
    await _pump();
  }
}
