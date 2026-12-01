import 'package:test/test.dart';
import 'package:zclip_core/zclip_core.dart';

import 'fakes.dart';

/// 覆盖业务可靠性和安全失败路径，全部外部能力均为内存替身。
void main() {
  late FakeClock clock;
  late TestNode a;
  late TestNode b;

  setUp(() async {
    clock = FakeClock();
    final network = <String, FakeTransport>{};
    a = TestNode('a', clock, network);
    b = TestNode('b', clock, network);
    await a.engine.initialize();
    await b.engine.initialize();
  });

  tearDown(() async {
    await a.engine.close();
    await b.engine.close();
  });

  test('窗口偏好可靠保存后不重新配置网络或采集', () async {
    final connections = a.transport.configureCalls;
    final captures = a.platform.captureCalls;
    await a.engine.updateSettings({
      'floatingPinned': true,
      'windowFrosted': false,
      'dockingHaptics': false,
      'sidebarCollapsed': true,
      'mainWindowTranslucency': 50,
      'floatingWindowTranslucency': 0,
    });
    expect(a.transport.configureCalls, connections);
    expect(a.platform.captureCalls, captures);
    expect(a.store.values['meta|settings']?['floatingPinned'], isTrue);
    expect(a.engine.settings['sidebarCollapsed'], isTrue);
    expect(a.engine.settings['mainWindowTranslucency'], 50);
    expect(a.engine.settings['floatingWindowTranslucency'], 0);
  });

  test('通透度缺省 100%，非法类型或范围返回受控错误且不落盘', () async {
    expect(a.engine.settings['mainWindowTranslucency'], 100);
    expect(a.engine.settings['floatingWindowTranslucency'], 100);
    await expectLater(
      a.engine.updateSettings({'mainWindowTranslucency': 101}),
      throwsA(
        isA<ZClipException>().having(
          (error) => error.message,
          'message',
          '通透度需要是 0 到 100 之间的整数',
        ),
      ),
    );
    await expectLater(
      a.engine.updateSettings({'floatingWindowTranslucency': '50'}),
      throwsA(isA<ZClipException>()),
    );
    expect(a.engine.settings['mainWindowTranslucency'], 100);
    expect(a.store.values['meta|settings']?['mainWindowTranslucency'], 100);
  });

  test('窗口毛玻璃继承旧关闭偏好并迁移到同一加密设置记录', () async {
    await a.engine.close();
    a.store.values['meta|settings'] = {
      'sync': true,
      'floatingFrosted': false,
      'name': '迁移模拟',
    };
    await a.restart();
    expect(a.engine.settings['windowFrosted'], isFalse);
    expect(a.engine.settings.containsKey('floatingFrosted'), isFalse);
    expect(a.store.values['meta|settings']?['windowFrosted'], isFalse);
    expect(a.engine.settings['name'], '迁移模拟');
  });

  test('窗口毛玻璃新值优先，缺省材质及吸附触感开启', () async {
    expect(a.engine.settings['windowFrosted'], isTrue);
    expect(a.engine.settings['dockingHaptics'], isTrue);
    await a.engine.close();
    a.store.values['meta|settings'] = {
      'windowFrosted': true,
      'floatingFrosted': false,
    };
    await a.restart();
    expect(a.engine.settings['windowFrosted'], isTrue);
    await a.engine.updateSettings({
      'windowFrosted': false,
      'dockingHaptics': false,
    });
    await a.restart();
    expect(a.engine.settings['windowFrosted'], isFalse);
    expect(a.engine.settings['dockingHaptics'], isFalse);
  });

  test('启动导入当前内容，反复重启去重，相同正文再次复制仍是新操作', () async {
    await a.engine.close();
    a.platform.externalCopy('启动模拟内容');
    await a.restart();
    expect(a.engine.history, hasLength(1));
    await a.restart();
    expect(a.engine.history, hasLength(1));
    a.platform.externalCopy('启动模拟内容');
    await settle();
    expect(a.engine.history, hasLength(2));
    await a.restart();
    expect(a.engine.history, hasLength(2));
  });

  test('在线连接中的启动事件也永久仅历史，不自动写入', () async {
    await pair(a, b);
    a.platform.current = {'kind': 'text', 'text': '在线启动模拟'};
    a.platform.changeCount++;
    await a.platform.setCaptureEnabled(true, captureCurrent: true);
    await settle(() => b.engine.history.isNotEmpty);
    expect(a.engine.tasks.single['phase'], 'backfill');
    expect(b.engine.history, hasLength(1));
    expect(b.platform.writes, 0);
  });

  test('恢复同步存储失败保持暂停，重启后仍不读取暂停正文', () async {
    await a.engine.updateSettings({'sync': false});
    a.platform.externalCopy('暂停事务模拟');
    final checkpoint = clone(a.store.values['meta|captureCheckpoint']!);
    a.store.failNext = true;
    await expectLater(
      a.engine.updateSettings({'sync': true}),
      throwsA(isA<ZClipException>()),
    );
    expect(a.engine.enabled, isFalse);
    expect(a.platform.capturing, isFalse);
    expect(a.store.values['meta|captureCheckpoint'], checkpoint);
    await a.restart();
    expect(a.engine.history, isEmpty);
  });

  test('启动发送的所有任务永久仅历史，连接后也不写入目标', () async {
    await pair(a, b);
    await a.engine.close();
    a.platform.externalCopy('启动补发模拟');
    await a.restart();
    expect(a.engine.tasks.single['phase'], 'backfill');
    await a.transport.connect('b');
    await settle(() => b.engine.history.isNotEmpty);
    expect(b.engine.history, hasLength(1));
    expect(b.platform.writes, 0);
  });

  test('暂停启动和恢复均不补采暂停内容，恢复基线跨重启保留', () async {
    await a.engine.updateSettings({'sync': false});
    a.platform.externalCopy('暂停模拟');
    await a.restart();
    expect(a.engine.history, isEmpty);
    await a.engine.updateSettings({'sync': true});
    await a.restart();
    expect(a.engine.history, isEmpty);
    a.platform.externalCopy('恢复后的操作');
    await settle();
    expect(a.engine.history, hasLength(1));
  });

  test('自身写入的来源标记在重启后仍抑制启动采集', () async {
    a.platform.externalCopy('模拟取用');
    await settle();
    await a.engine.copy(a.engine.history.single['id'] as String);
    await a.restart();
    expect(a.engine.history, hasLength(1));
  });

  test('启动保存失败不提交操作检查点，下次启动可以重新接纳', () async {
    await a.engine.close();
    a.platform.externalCopy('模拟启动事务');
    a.store.failNext = true;
    await a.restart();
    expect(a.engine.history, isEmpty);
    expect(a.store.values['meta|captureCheckpoint'], isNull);
    expect(a.engine.notice, contains('存储失败'));
    await a.restart();
    expect(a.engine.history, hasLength(1));
  });

  test('系统启动代次变化后相同编号不会被误去重，毛玻璃缺省开启', () async {
    a.platform.externalCopy('代次一');
    await settle();
    await a.engine.close();
    a.platform.boot = 'another-boot';
    await a.restart();
    expect(a.engine.history, hasLength(2));
    expect(a.engine.settings['windowFrosted'], isTrue);
    await a.engine.updateSettings({'windowFrosted': false});
    await a.restart();
    expect(a.engine.settings['windowFrosted'], isFalse);
  });

  test('首次启动无需建组即可采集、搜索和复制本机历史', () async {
    expect(a.engine.group, isNull);
    expect(a.transport.configuration['discover'], isFalse);
    a.platform.externalCopy('模拟文字');
    await settle(() => a.engine.history.length == 1);
    expect(a.engine.history.single['title'], '模拟文字');
    expect(a.engine.tasks, isEmpty);
    expect(await a.engine.search('模拟'), hasLength(1));
    expect(
      await a.engine.copy(a.engine.history.single['id'] as String),
      isTrue,
    );
    expect(a.platform.writes, 1);
    expect(a.engine.group, isNull);
  });

  test('手动搜索才开启首次发现，解除同步关系仍继续本机采集', () async {
    await a.engine.discoverDevices();
    expect(a.transport.configuration['discover'], isTrue);
    await a.engine.createGroup('测试 Mac');
    await a.engine.resetGroup();
    a.platform.externalCopy('解除关系后的模拟内容');
    await settle(() => a.engine.history.length == 1);
    expect(a.engine.group, isNull);
    expect(a.engine.tasks, isEmpty);
  });

  test('双端核对后管理签名授权，普通成员不能撤销', () async {
    await pair(a, b);
    expect(a.engine.members.length, 2);
    expect(b.engine.isAdmin, isFalse);
    expect(b.engine.group!['body']['id'], a.engine.group!['body']['id']);
    await expectLater(b.engine.revoke('a'), throwsA(isA<ZClipException>()));
  });

  test('暂停停止采集与新发送，恢复不补采', () async {
    await a.engine.createGroup('测试 Mac');
    await a.engine.updateSettings({'sync': false});
    a.platform.externalCopy('暂停期间模拟内容');
    await settle();
    expect(a.engine.history, isEmpty);
    await expectLater(
      a.engine.send(
        const ClipboardContent(kind: ContentKind.text, text: '模拟'),
        ['b'],
      ),
      throwsA(isA<ZClipException>()),
    );
    await a.engine.updateSettings({'sync': true});
    expect(a.engine.history, isEmpty);
  });

  test('历史复制只取用本机，相同正文再次主动发送是新事件', () async {
    await pair(a, b);
    const content = ClipboardContent(kind: ContentKind.text, text: '重复的模拟正文');
    await a.engine.send(content, ['b']);
    await settle(() => b.engine.history.length == 1);
    final first = a.engine.history.single['id'];
    await a.engine.copy(first as String);
    expect(a.engine.history.length, 1);
    await a.engine.send(content, ['b']);
    await settle(() => b.engine.history.length == 2);
    expect(a.engine.history[0]['id'], isNot(first));
    expect(b.engine.history.length, 2);
  });

  test('重复投递不增加历史，不再次写入剪贴板', () async {
    await pair(a, b);
    await a.engine.send(
      const ClipboardContent(kind: ContentKind.text, text: '幂等模拟内容'),
      ['b'],
    );
    await settle(() => b.engine.history.length == 1);
    final writes = b.platform.writes;
    final message = a.transport.sent.firstWhere((m) => m['type'] == 'content');
    await a.transport.send('a-b', message);
    await settle();
    expect(b.engine.history.length, 1);
    expect(b.platform.writes, writes);
  });

  test('存储事务失败不能发布历史或发送业务内容', () async {
    await pair(a, b);
    a.store.failNext = true;
    await expectLater(
      a.engine.send(
        const ClipboardContent(kind: ContentKind.text, text: '事务模拟'),
        ['b'],
      ),
      throwsA(isA<ZClipException>()),
    );
    expect(a.engine.history, isEmpty);
    expect(b.engine.history, isEmpty);
    expect(a.transport.sent.where((m) => m['type'] == 'content'), isEmpty);
  });

  test('历史清理保留尚未确认的密文任务', () async {
    await pair(a, b);
    b.transport.dropReceipts = true;
    await a.engine.send(
      const ClipboardContent(kind: ContentKind.text, text: '待确认模拟'),
      ['b'],
    );
    await settle(() => b.engine.history.length == 1);
    final id = a.engine.history.single['id'] as String;
    await a.engine.clearHistory();
    expect(a.engine.history, isEmpty);
    expect(a.engine.tasks.single['status'], 'pending');
    expect(await a.store.get('envelopes', id), isNotNull);
  });

  test('伪造确认不能推进接收状态', () async {
    await pair(a, b);
    b.transport.dropReceipts = true;
    await a.engine.send(
      const ClipboardContent(kind: ContentKind.text, text: '回执模拟'),
      ['b'],
    );
    await settle(() => b.engine.history.length == 1);
    final receipt = clone(
      b.transport.sent.firstWhere((m) => m['type'] == 'receipt'),
    );
    receipt['signature'] = '伪造签名';
    b.transport.dropReceipts = false;
    await b.transport.send('a-b', receipt);
    await settle();
    expect(a.engine.tasks.single['status'], 'pending');
    expect(a.engine.notice, contains('失败'));
    expect(a.transport.configuration['blocked'], contains('b'));
    expect(
      a.engine.connections.any((s) => s['peerId'] == 'b' && s['error'] != null),
      isTrue,
    );
  });

  test('超过实时窗口的事件只进入历史', () async {
    await pair(a, b);
    a.platform.lastLocalTick = 0;
    b.platform.lastLocalTick = clock.tick + 10000;
    await a.engine.send(
      const ClipboardContent(kind: ContentKind.text, text: '并发本机操作模拟'),
      ['b'],
    );
    await settle(() => b.engine.history.length == 1);
    expect(b.platform.writes, 0);
    expect(b.engine.history.single['historyOnly'], isTrue);
  });

  test('容量满时保留旧任务，新内容显示投递未接纳', () async {
    await pair(a, b);
    b.transport.dropReceipts = true;
    await a.engine.updateSettings({
      'capacity': const CapacityPolicy(queueCount: 1).toMap(),
    });
    await a.engine.send(
      const ClipboardContent(kind: ContentKind.text, text: '首条模拟'),
      ['b'],
    );
    await settle();
    await a.engine.send(
      const ClipboardContent(kind: ContentKind.text, text: '超额模拟'),
      ['b'],
    );
    expect(a.engine.tasks.where((t) => t['status'] == 'pending').length, 1);
    expect(a.engine.tasks.where((t) => t['status'] == 'notAccepted').length, 1);
    expect(a.engine.history.length, 2);
  });

  test('不允许无效链接、空白正文或无界容量', () {
    expect(
      () => const ClipboardContent(
        kind: ContentKind.link,
        text: 'file:///mock',
      ).validate(const CapacityPolicy()),
      throwsA(isA<ZClipException>()),
    );
    expect(
      () => const ClipboardContent(
        kind: ContentKind.text,
        text: '  ',
      ).validate(const CapacityPolicy()),
      throwsA(isA<ZClipException>()),
    );
    expect(
      () => CapacityPolicy.fromMap({'queueCount': 0}),
      throwsA(isA<ZClipException>()),
    );
  });

  test('已认证实时内容可靠保存后才写入并返回真实成功结果', () async {
    await pair(a, b);
    clock.tick += 100;
    await a.engine.send(
      const ClipboardContent(kind: ContentKind.text, text: '实时写入模拟'),
      ['b'],
    );
    await settle(() => a.engine.tasks.single['status'] != 'pending');
    expect(b.platform.writes, 1);
    expect(a.engine.tasks.single['status'], 'written');
    expect(b.engine.history.single['historyOnly'], isFalse);
    expect(
      b.store.values.keys.any((key) => key.startsWith('watermarks|')),
      isTrue,
    );
  });

  test('目标拒绝剪贴板写入仍保留历史并反馈失败', () async {
    await pair(a, b);
    clock.tick += 100;
    b.platform.rejectWrites = true;
    await a.engine.send(
      const ClipboardContent(kind: ContentKind.text, text: '写入失败模拟'),
      ['b'],
    );
    await settle(() => a.engine.tasks.single['status'] != 'pending');
    expect(a.engine.tasks.single['status'], 'writeFailed');
    expect(b.engine.history, hasLength(1));
    expect(b.platform.writes, 0);
  });

  test('离线任务重新连接后只保存历史，不重新取得实时资格', () async {
    await pair(a, b);
    await a.transport.disconnect('a-b');
    await settle(
      () => a.engine.connections.isEmpty && b.engine.connections.isEmpty,
    );
    await a.engine.send(
      const ClipboardContent(kind: ContentKind.text, text: '离线补发模拟'),
      ['b'],
    );
    expect(a.engine.tasks.single['phase'], 'backfill');
    await a.transport.connect('b');
    await settle(() => b.engine.history.isNotEmpty);
    expect(b.engine.history, hasLength(1));
    expect(b.platform.writes, 0);
    expect(b.engine.history.single['historyOnly'], isTrue);
  });

  test('来源重启恢复原事件，接收方清理历史后仍不会重复接纳', () async {
    await pair(a, b);
    b.transport.dropReceipts = true;
    await a.engine.send(
      const ClipboardContent(kind: ContentKind.text, text: '重启去重模拟'),
      ['b'],
    );
    await settle(() => b.engine.history.isNotEmpty);
    final writes = b.platform.writes;
    await b.engine.clearHistory();
    await a.engine.close();
    a.engine = SyncEngine(
      store: a.store,
      crypto: FakeCrypto('a'),
      transport: a.transport,
      platform: a.platform,
      now: clock.now,
    );
    await a.engine.initialize();
    expect(a.engine.tasks.single['phase'], 'backfill');
    b.transport.dropReceipts = false;
    await a.transport.connect('b');
    await settle(() => a.engine.tasks.single['status'] != 'pending');
    expect(a.engine.tasks.single['status'], isNot('pending'));
    expect(b.engine.history, isEmpty);
    expect(b.platform.writes, writes);
  });

  test('到期停止重试，降低队列容量不删除已接纳任务', () async {
    await pair(a, b);
    await a.transport.disconnect('a-b');
    await settle();
    await a.engine.send(
      const ClipboardContent(kind: ContentKind.text, text: '到期任务模拟'),
      ['b'],
    );
    await a.engine.updateSettings({
      'capacity': const CapacityPolicy(queueBytes: 1).toMap(),
    });
    expect(a.engine.tasks.single['status'], 'pending');
    clock.tick += const Duration(days: 8).inMilliseconds;
    await a.engine.updateSettings({});
    expect(a.engine.tasks.single['status'], 'expired');
    expect(a.engine.history, hasLength(1));
    expect(
      a.store.values.keys.where((key) => key.startsWith('envelopes|')),
      isEmpty,
    );
  });

  test('撤销目标终止未完成任务且保留本机历史', () async {
    await pair(a, b);
    b.transport.dropReceipts = true;
    await a.engine.send(
      const ClipboardContent(kind: ContentKind.text, text: '撤销模拟'),
      ['b'],
    );
    await settle(() => b.engine.history.isNotEmpty);
    await a.engine.revoke('b');
    expect(a.engine.tasks.single['status'], 'revoked');
    expect(a.engine.history, hasLength(1));
    expect(a.engine.members.map((m) => m['id']), ['a']);
  });

  test('任务提交后遇到断网仍返回已创建，保留原事件等待补发', () async {
    await pair(a, b);
    a.transport.failContentOnce = true;
    await a.engine.send(
      const ClipboardContent(kind: ContentKind.text, text: '发送竞争模拟'),
      ['b'],
    );
    expect(a.engine.history, hasLength(1));
    expect(a.engine.tasks.single['status'], 'pending');
    expect(a.engine.tasks.single['phase'], 'backfill');
    expect(b.engine.history, isEmpty);
  });

  test('多目标部分成功保留独立结果，撤销不影响已成功目标', () async {
    await pair(a, b);
    final c = TestNode('c', clock, a.transport.network);
    addTearDown(c.engine.close);
    await c.engine.initialize();
    await c.engine.join('a', '第三台模拟 Mac');
    await settle(
      () => a.engine.pairings.isNotEmpty && c.engine.pairings.isNotEmpty,
    );
    await a.engine.confirmPairing('a-c');
    await c.engine.confirmPairing('a-c');
    await settle(
      () => c.engine.connections.any((s) => s['authorized'] == true),
    );
    await settle();
    b.transport.dropReceipts = true;
    clock.tick += 100;
    await a.engine.send(
      const ClipboardContent(kind: ContentKind.text, text: '部分成功模拟'),
      ['b', 'c'],
    );
    await settle(
      () => a.engine.tasks.any(
        (t) => t['target'] == 'c' && t['status'] != 'pending',
      ),
    );
    expect(
      a.engine.tasks.firstWhere((t) => t['target'] == 'b')['status'],
      'pending',
    );
    final result = a.engine.tasks.firstWhere(
      (t) => t['target'] == 'c',
    )['status'];
    expect(result, isIn(['received', 'written']));
    await a.engine.revoke('b');
    expect(
      a.engine.tasks.firstWhere((t) => t['target'] == 'b')['status'],
      'revoked',
    );
    expect(
      a.engine.tasks.firstWhere((t) => t['target'] == 'c')['status'],
      result,
    );
  });

  test('拒绝或过期的配对不能获得成员授权，本机采集继续可用', () async {
    await a.engine.createGroup('管理模拟 Mac');
    await a.engine.allowPairing(true);
    await b.engine.join('a', '待加入模拟 Mac');
    await settle(
      () => a.engine.pairings.isNotEmpty && b.engine.pairings.isNotEmpty,
    );
    clock.tick += const Duration(minutes: 6).inMilliseconds;
    await expectLater(
      a.engine.confirmPairing('a-b'),
      throwsA(isA<ZClipException>()),
    );
    await a.engine.rejectPairing('a-b');
    await settle();
    expect(b.engine.group, isNull);
    b.platform.externalCopy('配对失败后的模拟内容');
    await settle(() => b.engine.history.isNotEmpty);
    expect(b.engine.history, hasLength(1));
    expect(a.engine.members, hasLength(1));
  });

  test('未配置名称时使用跨平台中性默认名', () {
    expect(a.engine.identity['name'], '本机设备');
  });

  test('无活跃连接时空闲周期巡检不跨通道读取时钟且不写库', () async {
    final idleNode = TestNode(
      'idle',
      clock,
      <String, FakeTransport>{},
      maintenanceInterval: const Duration(milliseconds: 10),
    );
    addTearDown(idleNode.engine.close);
    await idleNode.engine.initialize();
    await idleNode.engine.createGroup('空闲节点');
    idleNode.platform.externalCopy('有效历史内容');
    await settle(() => idleNode.engine.history.length == 1);
    final clockBefore = idleNode.platform.clockCalls;
    final commitsBefore = idleNode.store.commitCalls;
    await Future<void>.delayed(const Duration(milliseconds: 55));
    expect(idleNode.platform.clockCalls, clockBefore);
    expect(idleNode.store.commitCalls, commitsBefore);
  });

  test('畸形消息触发安全阻断时保留受控安全提示', () async {
    await pair(a, b);
    await b.transport.send('a-b', {'type': 'content', 'delivery': 'malformed'});
    await settle(
      () => a.engine.connections.any(
        (s) => s['peerId'] == 'b' && s['error'] != null,
      ),
    );
    expect(a.engine.notice, '连接校验失败，已阻断对应设备');
  });
}
