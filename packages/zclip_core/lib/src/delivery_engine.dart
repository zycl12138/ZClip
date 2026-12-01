part of 'sync_engine.dart';

/// 内容事件、逐目标确认、防重放和有界清理。
extension DeliveryOperations on SyncEngine {
  /// 先原子接纳本机记录和任务，再开始网络发送。
  Future<void> _createEvent(
    ClipboardContent content,
    List<String> targets, {
    int? sourceTick,
    JsonMap? captureOperation,
    bool historyOnly = false,
  }) async {
    content.validate(policy);
    final active = members
        .where((m) => targets.contains(m['id']) && m['id'] != _identity['id'])
        .toList();
    if (targets.toSet().length != active.length ||
        (targets.isNotEmpty &&
            !members.any((m) => m['id'] == _identity['id']))) {
      throw const ZClipException('authorization', '目标或本机授权已经失效');
    }
    await _cleanup();
    final current = now().millisecondsSinceEpoch;
    final clock = await platform.clipboardClock();
    final id = newId();
    final sequence = _sequence + 1;
    final header = <String, dynamic>{
      'version': 1,
      'id': id,
      'groupId': _group?['body']['id'],
      'source': _identity['id'],
      'sequence': sequence,
      'created': current,
      'expires': current + Duration(days: policy.queueDays).inMilliseconds,
      'tick': sourceTick ?? clock['tick'],
      'targets': active.map((m) => m['id']).toList()..sort(),
    };
    final record = <String, dynamic>{
      ...header,
      'kind': content.kind.name,
      'title': content.title,
      'preview': content.preview,
      'bytes': content.byteLength,
      'sourceName': identity['name'],
      'content': content.toMap(),
      'received': false,
    };
    final pending = _tasks.where((t) => t['status'] == 'pending').toList();
    final events = <String, int>{
      for (final task in pending)
        task['eventId'] as String: task['bytes'] as int,
    };
    final accepted =
        active.isEmpty ||
        (events.length < policy.queueCount &&
            events.values.fold<int>(0, (a, b) => a + b) + content.byteLength <=
                policy.queueBytes);
    final createdTasks = <JsonMap>[];
    JsonMap? envelope;
    if (accepted && active.isNotEmpty) {
      envelope = await crypto.seal(
        header,
        canonicalBytes(content.toMap()),
        active,
      );
    }
    for (final target in active) {
      final online = _sessions.values.any(
        (s) => s['authorized'] == true && s['peer']?['id'] == target['id'],
      );
      createdTasks.add({
        'id': '$id:${target['id'] as String}',
        'eventId': id,
        'target': target['id'],
        'groupId': header['groupId'],
        'sequence': sequence,
        'created': current,
        'expires': header['expires'],
        'bytes': content.byteLength,
        'status': accepted ? 'pending' : 'notAccepted',
        'phase': online && !historyOnly ? 'live' : 'backfill',
      });
    }
    await store.commit([
      StoreMutation('history', id, record),
      StoreMutation('meta', 'sequence', {'value': sequence}),
      if (captureOperation != null)
        StoreMutation('meta', 'captureCheckpoint', captureOperation),
      if (envelope != null) StoreMutation('envelopes', id, envelope),
      for (final task in createdTasks)
        StoreMutation('tasks', task['id'] as String, task),
    ]);
    _sequence = sequence;
    if (captureOperation != null) _captureCheckpoint = captureOperation;
    if (envelope != null) _envelopeIds.add(id);
    _history.insert(0, {...record}..remove('content'));
    _tasks.addAll(createdTasks);
    _notice = !accepted
        ? '已保存本机历史，待发容量不足，投递未接纳'
        : active.isEmpty
        ? '已记录到本机历史'
        : '发送任务已保存，可查看逐设备结果';
    await _cleanup();
    await _pump();
    _notify();
  }

  /// 每个目标同时只发送一项，确认丢失时保持事件身份重传。
  Future<void> _pump() async {
    if (!enabled || _group == null) return;
    // 无活跃已授权会话时直接跳过，避免空闲状态周期性跨通道查询时钟。
    final authorized = _sessions.values
        .where((s) => s['authorized'] == true)
        .toList();
    if (authorized.isEmpty) return;
    final tick = (await platform.clipboardClock())['tick'] as int;
    for (final session in authorized) {
      if (session['offsetLow'] == null ||
          tick - (session['probeAt'] as int? ?? 0) > 30000) {
        if (session['probeTick'] == null ||
            tick - (session['probeTick'] as int) > 5000) {
          session['probeTick'] = tick;
          await transport.send(session['id'] as String, {
            'type': 'probe',
            'tick': tick,
          });
        }
        continue;
      }
      final peerId = session['peer']['id'];
      if (_blockedDevices.containsKey(peerId) ||
          !members.any((m) => m['id'] == peerId)) {
        continue;
      }
      final pending =
          _tasks
              .where(
                (t) =>
                    t['target'] == peerId &&
                    t['status'] == 'pending' &&
                    t['groupId'] == _group!['body']['id'],
              )
              .toList()
            ..sort(
              (a, b) => (a['sequence'] as int).compareTo(b['sequence'] as int),
            );
      if (pending.isEmpty) continue;
      final task = pending.first;
      if (task['inFlight'] == true && tick - (task['sentTick'] as int) < 5000) {
        continue;
      }
      final envelope = await store.get('envelopes', task['eventId'] as String);
      if (envelope == null) {
        throw const ZClipException('storage', '待发内容缺失，已停止投递');
      }
      // 任何确认超时都保守转为补发，绝不恢复实时资格。
      if (task['inFlight'] == true) {
        await store.commit([
          StoreMutation('tasks', task['id'] as String, {
            ...task,
            'phase': 'backfill',
          }),
        ]);
        task['phase'] = 'backfill';
      }
      final delivery = <String, dynamic>{
        'eventId': task['eventId'],
        'target': peerId,
        'phase': task['phase'],
        'senderNonce': session['hello']['nonce'],
        'receiverNonce': session['remoteHello']['nonce'],
      };
      try {
        await transport.send(session['id'] as String, {
          'type': 'content',
          'envelope': envelope,
          'delivery': delivery,
          'signature': await crypto.sign(canonicalBytes(delivery)),
        });
      } on ZClipException catch (error) {
        if (error.code != 'network') rethrow;
        final next = {...task, 'phase': 'backfill', 'inFlight': false};
        await store.commit([
          StoreMutation('tasks', task['id'] as String, next),
        ]);
        task.addAll(next);
        _notice = '发送任务已保存，等待网络恢复';
        await transport.disconnect(session['id'] as String);
        continue;
      }
      task['inFlight'] = true;
      task['sentTick'] = tick;
    }
  }

  /// 校验并保存内容后确认；自动写入资格在最终写入前再次核对。
  Future<void> _receive(String connectionId, JsonMap message) async {
    final session = _sessions[connectionId]!;
    final peer = members
        .where((m) => m['id'] == session['peer']['id'])
        .firstOrNull;
    if (peer == null || !members.any((m) => m['id'] == _identity['id'])) {
      throw const ZClipException('authorization', '设备已被撤销');
    }
    final delivery = Map<String, dynamic>.from(message['delivery'] as Map);
    if (delivery['target'] != _identity['id'] ||
        delivery['senderNonce'] != session['remoteHello']['nonce'] ||
        delivery['receiverNonce'] != session['hello']['nonce'] ||
        !['live', 'backfill'].contains(delivery['phase']) ||
        !await crypto.verify(
          canonicalBytes(delivery),
          message['signature'] as String,
          peer['signingKey'] as String,
        )) {
      throw const ZClipException('delivery', '投递与当前连接身份不一致');
    }
    final envelope = Map<String, dynamic>.from(message['envelope'] as Map);
    final header = Map<String, dynamic>.from(envelope['header'] as Map);
    if (header['version'] != 1 ||
        header['source'] != peer['id'] ||
        header['groupId'] != _group!['body']['id'] ||
        header['id'] != delivery['eventId'] ||
        !(header['targets'] as List).contains(_identity['id']) ||
        header['sequence'] is! int ||
        (header['sequence'] as int) < 1 ||
        header['created'] is! int ||
        header['expires'] is! int ||
        (header['expires'] as int) <= (header['created'] as int)) {
      throw const ZClipException('event', '事件身份或有效期无效');
    }
    final before = await platform.clipboardClock();
    final plaintext = await crypto.open(
      envelope,
      peer['signingKey'] as String,
      _identity['id'] as String,
    );
    final eventId = header['id'] as String;
    final receiptId = '${peer['id'] as String}:$eventId';
    final previous = await store.get('receipts', receiptId);
    final sequence = header['sequence'] as int;
    if (previous != null) {
      if (previous['body']['sequence'] != sequence) {
        throw const ZClipException('replay', '事件标识发生冲突');
      }
      await transport.send(connectionId, {'type': 'receipt', ...previous});
      return;
    }
    if (sequence <= (_watermarks[peer['id']] ?? 0)) {
      throw const ZClipException('replay', '旧事件不能重新作为内容接纳');
    }
    if ((header['expires'] as int) <= now().millisecondsSinceEpoch) {
      throw const ZClipException('expired', '收到的内容已经过期');
    }
    final payload = ClipboardContent.fromMap(
      Map<String, dynamic>.from(jsonDecode(utf8.decode(plaintext)) as Map),
    );
    payload.validate(policy);
    final record = <String, dynamic>{
      ...header,
      'kind': payload.kind.name,
      'title': payload.title,
      'preview': payload.preview,
      'bytes': payload.byteLength,
      'sourceName': peer['name'],
      'content': payload.toMap(),
      'received': true,
      'historyOnly': true,
    };
    var receipt = await _signedReceipt(header, 'received', true);
    await store.commit([
      StoreMutation('history', eventId, record),
      StoreMutation('watermarks', peer['id'] as String, {
        'id': peer['id'],
        'sequence': sequence,
      }),
      StoreMutation('receipts', receiptId, receipt),
    ]);
    _watermarks[peer['id'] as String] = sequence;
    _receiptExpiries[receiptId] = header['expires'] as int;
    _history.insert(0, {...record}..remove('content'));
    final after = await platform.clipboardClock();
    final tick = after['tick'] as int;
    final low = session['offsetLow'] as int?;
    final high = session['offsetHigh'] as int?;
    final sourceTick = header['tick'] as int;
    // 会话测量只在短窗口有效；时序有歧义时一律保留历史。
    final uncertainty = session['probeAt'] == null
        ? 5000
        : ((tick - (session['probeAt'] as int)).abs() ~/ 1000) + 2;
    final earliest = high == null ? 0 : sourceTick - high - uncertainty;
    final latest = low == null ? 0 : sourceTick - low + uncertainty;
    final eligible =
        delivery['phase'] == 'live' &&
        _settings['autoWrite'] == true &&
        low != null &&
        high != null &&
        tick - (session['probeAt'] as int) <= 30000 &&
        tick - earliest >= 0 &&
        tick - earliest <= 5000 &&
        latest <= tick &&
        earliest > (after['lastLocalTick'] as int) &&
        earliest > _lastAppliedUpper &&
        before['changeCount'] == after['changeCount'];
    if (eligible) {
      final written = await platform.writeClipboard(
        payload,
        expectedChangeCount: after['changeCount'] as int,
      );
      if (written) _lastAppliedUpper = latest;
      record['historyOnly'] = !written;
      receipt = await _signedReceipt(
        header,
        written ? 'written' : 'writeFailed',
        !written,
      );
      await store.commit([
        StoreMutation('history', eventId, record),
        StoreMutation('receipts', receiptId, receipt),
      ]);
      _history.first['historyOnly'] = !written;
    }
    await transport.send(connectionId, {'type': 'receipt', ...receipt});
    await _cleanup();
    _notice = record['historyOnly'] == true ? '已收到内容，仅保留为历史' : '已收到并写入剪贴板';
    _notify();
  }

  /// 为真实保存或写入结果签发事件绑定的回执。
  Future<JsonMap> _signedReceipt(
    JsonMap header,
    String status,
    bool historyOnly,
  ) async {
    final body = <String, dynamic>{
      'eventId': header['id'],
      'sequence': header['sequence'],
      'groupId': header['groupId'],
      'source': header['source'],
      'target': _identity['id'],
      'status': status,
      'historyOnly': historyOnly,
      'expires': header['expires'],
    };
    return {'body': body, 'signature': await crypto.sign(canonicalBytes(body))};
  }

  /// 只有有效目标回执可以推进逐设备结果。
  Future<void> _receipt(String connectionId, JsonMap message) async {
    final session = _sessions[connectionId]!;
    final peer = members
        .where((m) => m['id'] == session['peer']['id'])
        .firstOrNull;
    if (peer == null) throw const ZClipException('authorization', '回执目标授权无效');
    final body = Map<String, dynamic>.from(message['body'] as Map);
    final task = _tasks
        .where(
          (t) => t['eventId'] == body['eventId'] && t['target'] == peer['id'],
        )
        .firstOrNull;
    if (task == null || task['status'] != 'pending') return;
    if (body['target'] != peer['id'] ||
        body['source'] != _identity['id'] ||
        body['groupId'] != task['groupId'] ||
        body['sequence'] != task['sequence'] ||
        !['received', 'written', 'writeFailed'].contains(body['status']) ||
        !await crypto.verify(
          canonicalBytes(body),
          message['signature'] as String,
          peer['signingKey'] as String,
        )) {
      throw const ZClipException('receipt', '目标接收确认校验失败');
    }
    final next = {
      ...task,
      'status': body['status'],
      'historyOnly': body['historyOnly'],
      'inFlight': false,
    };
    await store.commit([StoreMutation('tasks', task['id'] as String, next)]);
    task.addAll(next);
    await _cleanup();
    await _pump();
    _notify();
  }

  /// 清理历史和到期任务，分别维护载荷引用及防重放进度。
  Future<void> _cleanup() async {
    final current = now().millisecondsSinceEpoch;
    final mutations = <StoreMutation>[];
    final expired = _tasks
        .where(
          (t) => t['status'] == 'pending' && (t['expires'] as int) <= current,
        )
        .toList();
    for (final task in expired) {
      mutations.add(
        StoreMutation('tasks', task['id'] as String, {
          ...task,
          'status': 'expired',
        }),
      );
    }
    // 先做单趟轻量扫描，历史未过期且未超限时跳过整表拷贝与排序。
    final historyCutoff =
        current - Duration(days: policy.historyDays).inMilliseconds;
    var historyNeedsTrim = _history.length > policy.historyCount;
    if (!historyNeedsTrim) {
      var totalBytes = 0;
      for (final record in _history) {
        totalBytes += record['bytes'] as int;
        if ((record['created'] as int) < historyCutoff ||
            totalBytes > policy.historyBytes) {
          historyNeedsTrim = true;
          break;
        }
      }
    }
    final removed = <String>{};
    if (historyNeedsTrim) {
      var size = 0;
      var count = 0;
      final sorted = _history.toList()
        ..sort((a, b) => (b['created'] as int).compareTo(a['created'] as int));
      for (final record in sorted) {
        size += record['bytes'] as int;
        count++;
        if ((record['created'] as int) < historyCutoff ||
            count > policy.historyCount ||
            size > policy.historyBytes) {
          removed.add(record['id'] as String);
          mutations.add(StoreMutation('history', record['id'] as String, null));
        }
      }
    }
    final removedEnvelopes = <String>{};
    if (_envelopeIds.isNotEmpty) {
      final retainedEnvelopes = _tasks
          .where((t) => t['status'] == 'pending' && !expired.contains(t))
          .map((t) => t['eventId'])
          .toSet();
      // 启动时恢复引用摘要，周期清理不再反复扫描解密数据库。
      for (final id in _envelopeIds) {
        if (!retainedEnvelopes.contains(id)) {
          mutations.add(StoreMutation('envelopes', id, null));
          removedEnvelopes.add(id);
        }
      }
    }
    final obsoleteTasks = <JsonMap>[];
    if (_tasks.isNotEmpty) {
      final retainedHistory = _history
          .where((r) => !removed.contains(r['id']))
          .map((r) => r['id'])
          .toSet();
      for (final task in _tasks) {
        if (!retainedHistory.contains(task['eventId']) &&
            (task['status'] != 'pending' || expired.contains(task))) {
          obsoleteTasks.add(task);
          mutations.add(StoreMutation('tasks', task['id'] as String, null));
        }
      }
    }
    final removedReceipts = <String>{};
    for (final receipt in _receiptExpiries.entries) {
      if (receipt.value <= current) {
        mutations.add(StoreMutation('receipts', receipt.key, null));
        removedReceipts.add(receipt.key);
      }
    }
    if (mutations.isEmpty) return;
    await store.commit(mutations);
    _envelopeIds.removeAll(removedEnvelopes);
    _receiptExpiries.removeWhere((key, _) => removedReceipts.contains(key));
    for (final task in expired) {
      task['status'] = 'expired';
    }
    _history.removeWhere((r) => removed.contains(r['id']));
    _tasks.removeWhere(obsoleteTasks.contains);
  }
}
