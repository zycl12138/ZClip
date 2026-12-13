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

  test('单条超过历史总限额不误删旧记录并给出准确反馈，兼容旧配置', () async {
    const oneMiB = 1024 * 1024;
    await a.engine.close();
    // 模拟已落盘的旧配置：historyBytes=1MiB、textBytes=2MiB。
    a.store.values['meta|settings'] = {
      'sync': true,
      'capacity': const CapacityPolicy(
        historyBytes: oneMiB,
        textBytes: 2 * oneMiB,
      ).toMap(),
    };
    await a.restart();
    a.platform.externalCopy('旧记录一');
    await settle(() => a.engine.history.length == 1);
    a.platform.externalCopy('旧记录二');
    await settle(() => a.engine.history.length == 2);

    final oversized = 'a' * (oneMiB + 1);
    a.platform.externalCopy(oversized);
    await settle(() => a.engine.notice.contains('历史容量上限'));
    expect(a.engine.history.map((r) => r['title']).toList(), ['旧记录二', '旧记录一']);
    expect(a.engine.notice, isNot(contains('已记录')));
    expect(a.engine.notice, isNot(contains('已保存')));

    await pair(a, b);
    await expectLater(
      a.engine.send(ClipboardContent(kind: ContentKind.text, text: oversized), [
        'b',
      ]),
      throwsA(
        isA<ZClipException>().having((error) => error.code, 'code', 'size'),
      ),
    );
    expect(a.engine.history.map((r) => r['title']).toList(), ['旧记录二', '旧记录一']);
    expect(a.engine.tasks, isEmpty);
  });

  test('调低历史上限仅清理超限记录，保留小历史与待发密文引用', () async {
    await pair(a, b);
    await a.transport.disconnect('a-b');
    await settle(() => a.engine.connections.isEmpty);
    await a.engine.updateSettings({
      'capacity': const CapacityPolicy(
        historyBytes: 4096,
        textBytes: 2048,
      ).toMap(),
    });
    a.platform.externalCopy('小历史一');
    await settle(() => a.engine.history.length == 1);
    a.platform.externalCopy('小历史二');
    await settle(() => a.engine.history.length == 2);
    await a.engine.send(
      ClipboardContent(kind: ContentKind.text, text: 'x' * 1500),
      ['b'],
    );
    final largeEventId = a.engine.history.first['id'] as String;
    expect(a.engine.history, hasLength(3));

    // 将历史总上限调低到低于大记录但可容纳两条小历史。
    await a.engine.updateSettings({
      'capacity': const CapacityPolicy(
        historyBytes: 512,
        textBytes: 2048,
      ).toMap(),
    });
    expect(a.engine.history.map((r) => r['title']).toList(), ['小历史二', '小历史一']);
    // 大记录待发任务及密文引用必须保留，直到对端确认或任务过期。
    expect(
      a.engine.tasks.any(
        (t) => t['eventId'] == largeEventId && t['status'] == 'pending',
      ),
      isTrue,
    );
    expect(await a.store.get('envelopes', largeEventId), isNotNull);
  });

  test('撤销在线成员立即剔除失效连接，独立传播给其他有效成员且隔离单点断网', () async {
    await pair(a, b);
    final c = TestNode('c', clock, a.transport.network);
    final d = TestNode('d', clock, a.transport.network);
    addTearDown(c.engine.close);
    addTearDown(d.engine.close);
    await c.engine.initialize();
    await d.engine.initialize();

    // 管理员 A 依次配对 C 和 D。
    await c.engine.join('a', '成员 C');
    await settle(
      () => a.engine.pairings.isNotEmpty && c.engine.pairings.isNotEmpty,
    );
    await a.engine.confirmPairing('a-c');
    await c.engine.confirmPairing('a-c');
    await settle(
      () =>
          c.engine.group != null &&
          c.engine.connections.any((s) => s['authorized'] == true),
    );

    await d.engine.join('a', '成员 D');
    await settle(
      () => a.engine.pairings.isNotEmpty && d.engine.pairings.isNotEmpty,
    );
    await a.engine.confirmPairing('a-d');
    await d.engine.confirmPairing('a-d');
    await settle(
      () =>
          d.engine.group != null &&
          d.engine.connections.any((s) => s['authorized'] == true),
    );
    await settle();

    // A、C 均持有发往 B 的未完成任务，且模拟 D 的连接已陈旧失效。
    b.transport.dropReceipts = true;
    await a.engine.send(
      const ClipboardContent(kind: ContentKind.text, text: 'A 发往 B'),
      ['b'],
    );
    await c.engine.send(
      const ClipboardContent(kind: ContentKind.text, text: 'C 发往 B'),
      ['b'],
    );
    await settle(() => a.engine.tasks.isNotEmpty && c.engine.tasks.isNotEmpty);
    a.transport.failSendConnections.add('a-d');

    await a.engine.revoke('b');
    await settle(() => !c.engine.members.any((m) => m['id'] == 'b'));

    expect(a.engine.members.map((m) => m['id']), containsAll(['a', 'c', 'd']));
    expect(a.engine.members.any((m) => m['id'] == 'b'), isFalse);
    expect(a.engine.connections.any((s) => s['peerId'] == 'b'), isFalse);
    expect(
      a.engine.tasks.firstWhere((t) => t['target'] == 'b')['status'],
      'revoked',
    );
    // C 必须收到新成员快照，不再信任 B，且终止发往 B 的待发任务。
    expect(c.engine.members.any((m) => m['id'] == 'b'), isFalse);
    expect(
      c.engine.tasks.firstWhere((t) => t['target'] == 'b')['status'],
      'revoked',
    );
    // 发送失败的失效连接 a-d 已被剔除，不阻塞传播给 C。
    expect(a.engine.connections.any((s) => s['peerId'] == 'd'), isFalse);
  });

  test('规范编码对真实长度十六进制设备标识按 UTF-8 字典序稳定排列并拒绝浮点', () {
    const id02 = '02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
    const id10 = '10aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
    const id2 = '2aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
    const id9f = '9fffffffffffffffffffffffffffffff';
    final encoded = String.fromCharCodes(
      canonicalBytes({
        'keys': {id2: 'v2', id9f: 'v9', id10: 'v10', id02: 'v02'},
        'header': {'version': 1, 'id': 'evt'},
      }),
    );
    expect(
      encoded,
      '{"header":{"id":"evt","version":1},"keys":{"$id02":"v02","$id10":"v10","$id2":"v2","$id9f":"v9"}}',
    );
    expect(() => canonicalBytes({'bad': 1.5}), throwsFormatException);

    // 验证旧版 Apple 五字段编码：仅键序确实不同时返回字节，覆盖 2aaa/10aaa 与超 UInt64 回绕。
    final legacyInput = <String, dynamic>{
      'body': 'AQ==',
      'ephemeral': 'AQ==',
      'header': {'id': 'evt', 'version': 1},
      'headerBytes': 'eyJpZCI6ImV2dCIsInZlcnNpb24iOjF9',
      'keys': {id2: 'v2', id10: 'v10', id02: 'v02'},
    };
    final legacyText = String.fromCharCodes(
      legacyAppleEnvelopeBytes(legacyInput)!,
    );
    expect(
      legacyText.indexOf('"$id2":'),
      lessThan(legacyText.indexOf('"$id10":')),
    );
    // 超 UInt64 长数字串（2^64 回绕为 0 排在 UInt64 最大值前）与 Foundation/C++ 完全一致。
    const u64Max = '18446744073709551615aaaaaaaaaaaa';
    const u64Wrap = '18446744073709551616aaaaaaaaaaaa';
    final longLegacyText = String.fromCharCodes(
      legacyAppleEnvelopeBytes({
        ...legacyInput,
        'keys': {u64Max: 'm', u64Wrap: 'w'},
      })!,
    );
    expect(
      longLegacyText.indexOf('"$u64Wrap":'),
      lessThan(longLegacyText.indexOf('"$u64Max":')),
    );
    // 键序与规范编码相同时返回 null（零额外大缓冲分配）；包含未知字段时严格返回 null。
    expect(
      legacyAppleEnvelopeBytes({
        ...legacyInput,
        'keys': {'aaaa': '1', 'bbbb': '2'},
      }),
      isNull,
    );
    expect(
      legacyAppleEnvelopeBytes({...legacyInput, 'extra': 'unexpected'}),
      isNull,
    );
  });

  test('目标容量不足返回可验证 notAccepted 终态且不卡住后续投递', () async {
    const oneMiB = 1024 * 1024;
    await pair(a, b);
    await a.engine.updateSettings({
      'capacity': const CapacityPolicy(
        textBytes: 2 * oneMiB,
        historyBytes: 8 * oneMiB,
      ).toMap(),
    });
    await b.engine.updateSettings({
      'capacity': const CapacityPolicy(
        textBytes: oneMiB,
        historyBytes: 4 * oneMiB,
      ).toMap(),
    });
    b.platform.externalCopy('B 原有历史');
    await settle(() => b.engine.history.length == 1);

    clock.tick += 100;
    await a.engine.send(
      ClipboardContent(kind: ContentKind.text, text: 'z' * (oneMiB + 1)),
      ['b'],
    );
    await a.engine.send(
      const ClipboardContent(kind: ContentKind.text, text: '后续短文本'),
      ['b'],
    );
    await settle(
      () =>
          a.engine.tasks.length == 2 &&
          a.engine.tasks.every((t) => t['status'] != 'pending'),
    );

    final firstTask = a.engine.tasks.firstWhere((t) => t['sequence'] == 1);
    final secondTask = a.engine.tasks.firstWhere((t) => t['sequence'] == 2);
    expect(firstTask['status'], 'notAccepted');
    expect(secondTask['status'], isIn(['written', 'received']));
    expect(
      b.engine.history.map((r) => r['title']).toList(),
      containsAll(['后续短文本', 'B 原有历史']),
    );
    expect(b.engine.history, hasLength(2));
    // 第一条超限事件的密文在终态后已被清理。
    expect(
      await a.store.get('envelopes', firstTask['eventId'] as String),
      isNull,
    );
  });

  test('notAccepted 回执丢失后重试可幂等恢复，伪造拒收回执仍被阻断', () async {
    const oneMiB = 1024 * 1024;
    await pair(a, b);
    await a.engine.updateSettings({
      'capacity': const CapacityPolicy(
        textBytes: 2 * oneMiB,
        historyBytes: 8 * oneMiB,
      ).toMap(),
    });
    // B 的单条限制允许 2MiB，但历史总限额仅 1MiB，同样应安全拒收并保留旧历史。
    await b.engine.updateSettings({
      'capacity': const CapacityPolicy(
        textBytes: 2 * oneMiB,
        historyBytes: oneMiB,
      ).toMap(),
    });
    b.platform.externalCopy('B 已有小记录');
    await settle(() => b.engine.history.length == 1);

    b.transport.dropReceipts = true;
    await a.engine.send(
      ClipboardContent(kind: ContentKind.text, text: 'm' * (oneMiB + 1)),
      ['b'],
    );
    await settle(() => b.transport.sent.any((m) => m['type'] == 'receipt'));
    expect(a.engine.tasks.single['status'], 'pending');
    expect(b.engine.history.map((r) => r['title']).toList(), ['B 已有小记录']);

    // 伪造签名的 notAccepted 回执不能推进终态且必须触发安全阻断。
    final forged = clone(
      b.transport.sent.lastWhere((m) => m['type'] == 'receipt'),
    );
    expect(forged['body']['status'], 'notAccepted');
    forged['signature'] = '伪造拒收签名';
    b.transport.dropReceipts = false;
    await b.transport.send('a-b', forged);
    await settle(
      () => a.engine.connections.any(
        (s) => s['peerId'] == 'b' && s['error'] != null,
      ),
    );
    expect(a.engine.tasks.single['status'], 'pending');

    // 使用新节点验证回执丢失后重启重连可从持久化 receipts 幂等重发真实签名回执。
    final clock2 = FakeClock();
    final net2 = <String, FakeTransport>{};
    final s1 = TestNode('a', clock2, net2);
    final s2 = TestNode('b', clock2, net2);
    addTearDown(s1.engine.close);
    addTearDown(s2.engine.close);
    await s1.engine.initialize();
    await s2.engine.initialize();
    await pair(s1, s2);
    await s1.engine.updateSettings({
      'capacity': const CapacityPolicy(
        textBytes: 2 * oneMiB,
        historyBytes: 8 * oneMiB,
      ).toMap(),
    });
    await s2.engine.updateSettings({
      'capacity': const CapacityPolicy(textBytes: oneMiB).toMap(),
    });
    s2.transport.dropReceipts = true;
    await s1.engine.send(
      ClipboardContent(kind: ContentKind.text, text: 'k' * (oneMiB + 1)),
      ['b'],
    );
    await settle(() => s2.transport.sent.any((m) => m['type'] == 'receipt'));
    await s2.restart();
    s2.transport.dropReceipts = false;
    await s1.transport.connect('b');
    await settle(() => s1.engine.tasks.single['status'] != 'pending');
    expect(s1.engine.tasks.single['status'], 'notAccepted');
    expect(s2.engine.history, isEmpty);
  });

  test('旧端不声明 notAcceptedReceipt 能力时，新接收端不回传未知回执状态', () async {
    const oneMiB = 1024 * 1024;
    a.transport.legacyHello = true;
    await pair(a, b);
    await a.engine.updateSettings({
      'capacity': const CapacityPolicy(
        textBytes: 2 * oneMiB,
        historyBytes: 8 * oneMiB,
      ).toMap(),
    });
    await b.engine.updateSettings({
      'capacity': const CapacityPolicy(textBytes: oneMiB).toMap(),
    });
    await a.engine.send(
      ClipboardContent(kind: ContentKind.text, text: 'q' * (oneMiB + 1)),
      ['b'],
    );
    await settle(() => a.engine.connections.isEmpty);
    expect(
      b.transport.sent.where(
        (m) => m['type'] == 'receipt' && m['body']?['status'] == 'notAccepted',
      ),
      isEmpty,
    );
    // 旧端不会因收到不认识的回执状态而安全阻断新端。
    expect(a.transport.configuration['blocked'], isEmpty);
  });

  test('配对 grant 发送阶段断网不提前入组，重试可正常完成入组', () async {
    await a.engine.createGroup('管理 Mac');
    await a.engine.allowPairing(true);
    await b.engine.join('a', '待加入 Mac');
    await settle(
      () => a.engine.pairings.isNotEmpty && b.engine.pairings.isNotEmpty,
    );

    // 模拟管理端发送 grant 阶段网络断开。
    a.transport.failSendTypeOnce = 'grant';
    await b.engine.confirmPairing('a-b');
    await settle();
    await expectLater(
      a.engine.confirmPairing('a-b'),
      throwsA(
        isA<ZClipException>().having((error) => error.code, 'code', 'network'),
      ),
    );
    await settle();
    // 双方都未提前入组且未被安全阻断。
    expect(a.engine.members.map((m) => m['id']), ['a']);
    expect(b.engine.group, isNull);
    expect(a.transport.configuration['blocked'], isEmpty);

    // 重新发起配对并确认后成功入组。
    await b.engine.join('a', '待加入 Mac');
    await settle(
      () => a.engine.pairings.isNotEmpty && b.engine.pairings.isNotEmpty,
    );
    await a.engine.confirmPairing('a-b');
    await b.engine.confirmPairing('a-b');
    await settle(
      () =>
          b.engine.group != null &&
          a.engine.members.length == 2 &&
          a.engine.connections.any((c) => c['authorized'] == true),
    );
    expect(a.engine.members.map((m) => m['id']), ['a', 'b']);
    expect(b.engine.group!['body']['id'], a.engine.group!['body']['id']);
  });

  test('配对 grant 在途丢包或确认回包中断均支持期限内安全恢复且未授权拒绝业务', () async {
    await a.engine.createGroup('管理 Mac');
    await a.engine.allowPairing(true);
    await b.engine.join('a', '成员 Mac');
    await settle(
      () => a.engine.pairings.isNotEmpty && b.engine.pairings.isNotEmpty,
    );

    // 场景一：grant 已提交发送但网络丢包未到 B，未获授权前发送业务消息须被阻断。
    a.transport.dropSendTypeOnce = 'grant';
    await a.engine.confirmPairing('a-b');
    await b.engine.confirmPairing('a-b');
    await settle(() => a.transport.sent.any((m) => m['type'] == 'grant'));
    expect(a.engine.members.map((m) => m['id']), ['a']);
    expect(b.engine.group, isNull);

    // 未完成授权前 B 若违规发来 content，管理端必须拒绝并阻断。
    final rogue = TestNode('r', clock, a.transport.network);
    addTearDown(rogue.engine.close);
    await rogue.engine.initialize();
    await rogue.engine.join('a', '未授权设备');
    await settle(() => a.engine.pairings.any((p) => p['id'] == 'a-r'));
    await rogue.transport.send('a-r', {'type': 'content', 'delivery': {}});
    await settle(
      () => a.engine.connections.any(
        (s) => s['peerId'] == 'r' && s['error'] != null,
      ),
    );
    expect(a.engine.history, isEmpty);

    // 断开原连接后 B 重新发起配对即可完成入组。
    await a.transport.disconnect('a-b');
    await settle(() => a.engine.pairings.isEmpty && b.engine.pairings.isEmpty);
    await b.engine.join('a', '成员 Mac');
    await settle(
      () => a.engine.pairings.isNotEmpty && b.engine.pairings.isNotEmpty,
    );
    // 场景二：B 已收到并落盘 grant，但回传 membership 确认时断网，在配对期限内重连可恢复完成入组。
    b.transport.failSendTypeOnce = 'membership';
    await a.engine.confirmPairing('a-b');
    await b.engine.confirmPairing('a-b');
    await settle(
      () =>
          b.engine.group != null &&
          a.engine.connections.every((c) => c['peerId'] != 'b'),
    );
    expect(a.engine.members.map((m) => m['id']), ['a']);

    await b.transport.connect('a');
    await settle(
      () =>
          a.engine.members.any((m) => m['id'] == 'b') &&
          a.engine.connections.any(
            (c) => c['peerId'] == 'b' && c['authorized'] == true,
          ),
    );
    expect(a.engine.members.map((m) => m['id']), ['a', 'b']);

    // 场景三：待确认 grant 超过安全期限后即使重连也不允许恢复入组。
    final latePeer = TestNode('l', clock, a.transport.network);
    addTearDown(latePeer.engine.close);
    await latePeer.engine.initialize();
    await latePeer.engine.join('a', '超期恢复设备');
    await settle(() => a.engine.pairings.any((p) => p['id'] == 'a-l'));
    latePeer.transport.failSendTypeOnce = 'membership';
    await a.engine.confirmPairing('a-l');
    await latePeer.engine.confirmPairing('a-l');
    await settle(() => latePeer.engine.group != null);
    clock.tick += const Duration(minutes: 6).inMilliseconds;
    await latePeer.transport.connect('a');
    await settle();
    expect(a.engine.members.any((m) => m['id'] == 'l'), isFalse);
  });

  test('初始化网络配置抛 network 不阻断本机采集与历史，网络恢复后可自动与手动恢复', () async {
    await a.engine.createGroup('本机设备');
    a.platform.externalCopy('已有本地历史');
    await settle(() => a.engine.history.length == 1);
    await a.engine.close();

    final node = TestNode(
      'a',
      clock,
      <String, FakeTransport>{},
      maintenanceInterval: const Duration(milliseconds: 10),
    );
    node.store.values.addAll(a.store.values);
    node.transport.configureError = const ZClipException(
      'network',
      '局域网监听暂不可用',
    );
    addTearDown(node.engine.close);

    await node.engine.initialize();
    expect(node.engine.history, hasLength(1));
    expect(node.platform.capturing, isTrue);
    expect(node.engine.notice, contains('本机采集与历史仍可正常使用'));
    node.platform.externalCopy('断网启动后新复制');
    await settle(() => node.engine.history.length == 2);
    expect(
      await node.engine.copy(node.engine.history.first['id'] as String),
      isTrue,
    );

    // 恢复网络后，周期巡检自动重新配置并提示恢复。
    node.transport.configureError = null;
    await settle(() => node.engine.notice == '局域网连接已恢复');
    expect(node.transport.configuration['discover'], isTrue);

    // 手动 discoverDevices 也能在网络恢复后立即重配。
    node.transport.configureError = const ZClipException('network', '暂时不可用');
    await expectLater(
      node.engine.discoverDevices(),
      throwsA(
        isA<ZClipException>().having((error) => error.code, 'code', 'network'),
      ),
    );
    node.transport.configureError = null;
    await node.engine.discoverDevices();
    expect(node.transport.configuration['discover'], isTrue);
  });

  test('初始化遇到密钥、授权或存储错误仍严格阻断', () async {
    final net = <String, FakeTransport>{};
    // 1. 密钥错误阻断
    final badKey = TestNode('k1', clock, net);
    badKey.crypto.identityError = const ZClipException('security', '私钥缺失');
    await expectLater(
      badKey.engine.initialize(),
      throwsA(
        isA<ZClipException>().having((error) => error.code, 'code', 'security'),
      ),
    );
    await badKey.engine.close();

    // 2. 网络配置抛出 security（如 TLS 密钥损坏）阻断
    final badTls = TestNode('k2', clock, net);
    badTls.transport.configureError = const ZClipException(
      'security',
      'TLS 身份不可用',
    );
    await expectLater(
      badTls.engine.initialize(),
      throwsA(
        isA<ZClipException>().having((error) => error.code, 'code', 'security'),
      ),
    );
    await badTls.engine.close();

    // 3. 存储读取错误阻断
    final badStore = TestNode('k3', clock, net);
    badStore.store.failNextGet = true;
    await expectLater(
      badStore.engine.initialize(),
      throwsA(
        isA<ZClipException>().having((error) => error.code, 'code', 'storage'),
      ),
    );
    await badStore.engine.close();

    // 4. 篡改的组授权快照阻断
    final badGroup = TestNode('k4', clock, net);
    badGroup.store.values['meta|group'] = {
      'body': {
        'id': 'g1',
        'revision': 1,
        'adminKey': 'admin:g1',
        'members': <JsonMap>[],
      },
      'signature': '篡改签名',
    };
    await expectLater(
      badGroup.engine.initialize(),
      throwsA(
        isA<ZClipException>().having(
          (error) => error.code,
          'code',
          'authorization',
        ),
      ),
    );
    await badGroup.engine.close();
  });

  test('周期清理在历史、任务或配对过期时及时通知并清理过期请求，空闲静默', () async {
    final net = <String, FakeTransport>{};
    final manager = TestNode(
      'm',
      clock,
      net,
      maintenanceInterval: const Duration(milliseconds: 10),
    );
    final joiner = TestNode(
      'j',
      clock,
      net,
      maintenanceInterval: const Duration(milliseconds: 10),
    );
    addTearDown(manager.engine.close);
    addTearDown(joiner.engine.close);
    await manager.engine.initialize();
    await joiner.engine.initialize();
    await manager.engine.createGroup('巡检管理');

    var notifications = 0;
    final sub = manager.engine.changes.listen((_) => notifications++);
    addTearDown(sub.cancel);

    // 1. 空闲状态不通知也不写库。
    manager.platform.externalCopy('将过期历史');
    await settle(() => manager.engine.history.length == 1);
    final notifyAfterCopy = notifications;
    final commitsAfterCopy = manager.store.commitCalls;
    await Future<void>.delayed(const Duration(milliseconds: 55));
    expect(notifications, notifyAfterCopy);
    expect(manager.store.commitCalls, commitsAfterCopy);

    // 2. 配对请求与窗口到期时自动清理并通知界面。
    await manager.engine.allowPairing(true);
    await joiner.engine.join('m', '超时访客');
    await settle(
      () =>
          manager.engine.pairings.isNotEmpty &&
          joiner.engine.pairings.isNotEmpty,
    );
    final notifyBeforePairExpire = notifications;
    clock.tick += const Duration(minutes: 6).inMilliseconds;
    await settle(
      () =>
          manager.engine.pairings.isEmpty &&
          !manager.engine.pairingEnabled &&
          joiner.engine.pairings.isEmpty,
    );
    expect(notifications, greaterThan(notifyBeforePairExpire));

    // 3. 配对后制造离线待发任务，到期由周期清理标记 expired 并通知，随后历史到期也通知。
    await manager.engine.allowPairing(true);
    await joiner.engine.join('m', '成员设备');
    await settle(
      () =>
          manager.engine.pairings.isNotEmpty &&
          joiner.engine.pairings.isNotEmpty,
    );
    await manager.engine.confirmPairing('j-m');
    await joiner.engine.confirmPairing('j-m');
    await settle(
      () =>
          joiner.engine.group != null &&
          manager.engine.connections.any((c) => c['authorized'] == true),
    );
    await manager.transport.disconnect('j-m');
    await settle(() => manager.engine.connections.isEmpty);
    await manager.engine.send(
      const ClipboardContent(kind: ContentKind.text, text: '等待过期任务'),
      ['j'],
    );
    final notifyBeforeTaskExpire = notifications;
    clock.tick += const Duration(days: 8).inMilliseconds;
    await settle(
      () => manager.engine.tasks.any((t) => t['status'] == 'expired'),
    );
    expect(notifications, greaterThan(notifyBeforeTaskExpire));

    final notifyBeforeHistoryExpire = notifications;
    clock.tick += const Duration(days: 31).inMilliseconds;
    await settle(() => manager.engine.history.isEmpty);
    expect(notifications, greaterThan(notifyBeforeHistoryExpire));
  });

  test('离线补发旧记录与延迟实时记录均按 created DESC、id ASC 排序且不误改首条历史', () async {
    await pair(a, b);
    // 1. 离线补发旧记录：A 先在旧时间创建记录，B 后在新时间创建本地记录，重连补发后内存与重启顺序一致。
    await a.transport.disconnect('a-b');
    await settle(
      () => a.engine.connections.isEmpty && b.engine.connections.isEmpty,
    );
    await a.engine.send(
      const ClipboardContent(kind: ContentKind.text, text: '离线旧记录'),
      ['b'],
    );
    clock.tick += 5000;
    b.platform.externalCopy('B 较新本地记录');
    await settle(() => b.engine.history.length == 1);
    await a.transport.connect('b');
    await settle(() => b.engine.history.length == 2);
    expect(b.engine.history.map((r) => r['title']).toList(), [
      'B 较新本地记录',
      '离线旧记录',
    ]);
    await b.restart();
    expect(b.engine.history.map((r) => r['title']).toList(), [
      'B 较新本地记录',
      '离线旧记录',
    ]);

    // 2. 实时到达记录时间戳早于 B 现有首条记录（模拟跨机墙上时钟偏移）：
    //    写入剪贴板并回执后，必须精确更新该条记录的 historyOnly，不能误改 _history.first。
    final clockA = FakeClock();
    final clockB = FakeClock()..tick = 100000;
    final skewedNet = <String, FakeTransport>{};
    final sender = TestNode('a', clockA, skewedNet);
    final receiver = TestNode('b', clockB, skewedNet);
    addTearDown(sender.engine.close);
    addTearDown(receiver.engine.close);
    await sender.engine.initialize();
    await receiver.engine.initialize();
    await pair(sender, receiver);

    // 在接收端预置一条墙上时间更晚但仅历史的记录，同时保持单调 tick 允许新实时事件写入。
    final futureCreated = clockB.now().millisecondsSinceEpoch + 60000;
    const newerRecordId = '00000000000000000000000000000001';
    receiver.store.values['history|$newerRecordId'] = {
      'id': newerRecordId,
      'created': futureCreated,
      'kind': 'text',
      'title': 'B 未来时间戳记录',
      'preview': 'B 未来时间戳记录',
      'bytes': 12,
      'sourceName': '本机设备',
      'received': true,
      'historyOnly': true,
      'content': {'kind': 'text', 'text': 'B 未来时间戳记录'},
    };
    await receiver.restart();
    await sender.transport.connect('b');
    await settle(
      () =>
          sender.engine.connections.any((c) => c['authorized'] == true) &&
          receiver.engine.connections.any((c) => c['authorized'] == true),
    );
    await settle();

    clockA.tick += 100;
    clockB.tick += 100;
    await sender.engine.send(
      const ClipboardContent(kind: ContentKind.text, text: '实时延迟时间戳记录'),
      ['b'],
    );
    await settle(() => sender.engine.tasks.single['status'] != 'pending');
    expect(sender.engine.tasks.single['status'], 'written');
    expect(receiver.engine.history.map((r) => r['title']).toList(), [
      'B 未来时间戳记录',
      '实时延迟时间戳记录',
    ]);
    // 索引 0 的记录保持 historyOnly=true，索引 1 的实时记录精准更新为 historyOnly=false。
    expect(receiver.engine.history[0]['historyOnly'], isTrue);
    expect(receiver.engine.history[1]['historyOnly'], isFalse);

    // 3. 相同 created 时间戳按 id ASC 排序，重启前后完全一致。
    const sameTime = 9999999999999;
    receiver.store.values['history|bbbb'] = {
      'id': 'bbbb',
      'created': sameTime,
      'kind': 'text',
      'title': '同刻 B',
      'preview': '同刻 B',
      'bytes': 6,
      'sourceName': '本机设备',
      'received': false,
      'content': {'kind': 'text', 'text': '同刻 B'},
    };
    receiver.store.values['history|aaaa'] = {
      'id': 'aaaa',
      'created': sameTime,
      'kind': 'text',
      'title': '同刻 A',
      'preview': '同刻 A',
      'bytes': 6,
      'sourceName': '本机设备',
      'received': false,
      'content': {'kind': 'text', 'text': '同刻 A'},
    };
    await receiver.restart();
    expect(
      receiver.engine.history.take(4).map((r) => r['id']).toList(),
      containsAllInOrder(['aaaa', 'bbbb', newerRecordId]),
    );
    expect(receiver.engine.history[2]['historyOnly'], isTrue);
    expect(receiver.engine.history[3]['historyOnly'], isFalse);
  });

  test('并发配对入组串行签发不丢成员，三端最终名单与版本一致', () async {
    final c = TestNode('c', clock, a.transport.network);
    addTearDown(c.engine.close);
    await c.engine.initialize();
    await a.engine.createGroup('管理 Mac');
    await a.engine.allowPairing(true);
    await b.engine.join('a', '成员 B');
    await c.engine.join('a', '成员 C');
    await settle(
      () =>
          a.engine.pairings.length == 2 &&
          b.engine.pairings.isNotEmpty &&
          c.engine.pairings.isNotEmpty,
    );
    await a.engine.confirmPairing('a-b');
    await a.engine.confirmPairing('a-c');
    // 未收到成员确认前，未确认成员不得进入管理员有效名单。
    expect(a.engine.members.map((m) => m['id']), ['a']);

    await Future.wait([
      b.engine.confirmPairing('a-b'),
      c.engine.confirmPairing('a-c'),
    ]);
    await settle(
      () =>
          a.engine.members.length == 3 &&
          b.engine.members.length == 3 &&
          c.engine.members.length == 3,
    );
    expect(a.engine.members.map((m) => m['id']).toSet(), {'a', 'b', 'c'});
    expect(b.engine.members.map((m) => m['id']).toSet(), {'a', 'b', 'c'});
    expect(c.engine.members.map((m) => m['id']).toSet(), {'a', 'b', 'c'});
    expect(a.engine.group!['body']['revision'], 3);
    expect(b.engine.group!['body']['revision'], 3);
    expect(c.engine.group!['body']['revision'], 3);
  });

  test('挂起 grant 期间撤销旧成员会作废并清理失效会话，迟到旧确认不能复活被撤销成员', () async {
    await pair(a, b);
    final c = TestNode('c', clock, a.transport.network);
    addTearDown(c.engine.close);
    await c.engine.initialize();
    await c.engine.join('a', '待加入 C');
    await settle(
      () => a.engine.pairings.isNotEmpty && c.engine.pairings.isNotEmpty,
    );

    // 模拟 C 收到包含 B 的 grant（rev 3），但回包中断使 grant 处于挂起态。
    c.transport.failSendTypeOnce = 'membership';
    await a.engine.confirmPairing('a-c');
    await c.engine.confirmPairing('a-c');
    await settle(
      () =>
          c.engine.group != null &&
          a.engine.connections.every((s) => s['peerId'] != 'c'),
    );
    expect(c.engine.group!['body']['revision'], 3);
    expect(c.engine.members.map((m) => m['id']), contains('b'));

    // 管理员在挂起期间撤销旧成员 B -> rev 4，仅剩 [a]。
    await a.engine.revoke('b');
    expect(a.engine.group!['body']['revision'], 4);
    expect(a.engine.members.map((m) => m['id']), ['a']);

    // C 稍后重连并发送旧 rev 3 快照（含已撤销的 B），管理端必须拒绝且不能复活 B。
    await c.transport.connect('a');
    await settle();
    expect(a.engine.members.map((m) => m['id']), ['a']);
    expect(a.engine.members.any((m) => m['id'] == 'b'), isFalse);
    expect(
      a.engine.connections.any(
        (s) => s['peerId'] == 'c' && s['authorized'] == true,
      ),
      isFalse,
    );

    // 另一场景：D 正在在线会话中等待含旧成员 E 的 grant 确认，此时管理员撤销 E 须立即作废并清理 D 的挂起会话。
    await a.engine.allowPairing(true);
    final e = TestNode('e', clock, a.transport.network);
    addTearDown(e.engine.close);
    await e.engine.initialize();
    await e.engine.join('a', '旧成员 E');
    await settle(() => a.engine.pairings.any((p) => p['id'] == 'a-e'));
    await a.engine.confirmPairing('a-e');
    await e.engine.confirmPairing('a-e');
    await settle(() => a.engine.members.any((m) => m['id'] == 'e'));

    final d = TestNode('d', clock, a.transport.network);
    addTearDown(d.engine.close);
    await d.engine.initialize();
    await d.engine.join('a', '在线挂起 D');
    await settle(() => a.engine.pairings.any((p) => p['id'] == 'a-d'));
    a.transport.dropSendTypeOnce = 'grant';
    await a.engine.confirmPairing('a-d');
    await d.engine.confirmPairing('a-d');
    await settle(() => a.transport.sent.any((m) => m['type'] == 'grant'));
    await a.engine.revoke('e');
    expect(a.engine.members.map((m) => m['id']), ['a']);
    expect(a.engine.pairings, isEmpty);
    expect(a.engine.connections.any((s) => s['peerId'] == 'd'), isFalse);
    await a.engine.allowPairing(false);
  });

  test('管理员签发 grant 后重启保留已用 revision，不与已签快照发生同版本冲突且兼容旧存储', () async {
    await a.engine.createGroup('管理 Mac');
    await a.engine.allowPairing(true);
    await b.engine.join('a', '成员 B');
    await settle(
      () => a.engine.pairings.isNotEmpty && b.engine.pairings.isNotEmpty,
    );

    // B 收到并落盘 rev 2（[a, b]），但回传确认断网，A 本地仍停留在 rev 1（[a]）。
    b.transport.failSendTypeOnce = 'membership';
    await a.engine.confirmPairing('a-b');
    await b.engine.confirmPairing('a-b');
    await settle(() => b.engine.group != null);
    expect(a.engine.group!['body']['revision'], 1);
    expect(b.engine.group!['body']['revision'], 2);

    // 管理员重启后必须记住 revision 2 已签发，再配对 C 时必须签发 revision 3 而非复签 2。
    await a.restart();
    await a.engine.allowPairing(true);
    final c = TestNode('c', clock, a.transport.network);
    addTearDown(c.engine.close);
    await c.engine.initialize();
    await c.engine.join('a', '成员 C');
    await settle(
      () => a.engine.pairings.isNotEmpty && c.engine.pairings.isNotEmpty,
    );
    await a.engine.confirmPairing('a-c');
    await c.engine.confirmPairing('a-c');
    await settle(
      () =>
          c.engine.group != null &&
          a.engine.members.length == 2 &&
          a.engine.connections.any(
            (s) => s['peerId'] == 'c' && s['authorized'] == true,
          ),
    );
    expect(a.engine.group!['body']['revision'], 3);
    expect(c.engine.group!['body']['revision'], 3);

    // 旧存储缺少 meta|groupRevision 时重启仍可正常恢复并按既有 group.revision 递增。
    a.store.values.remove('meta|groupRevision');
    await a.restart();
    expect(a.engine.group!['body']['revision'], 3);
    await a.engine.revoke('c');
    expect(a.engine.group!['body']['revision'], 4);
  });

  test('关闭配对窗口或配对过期后拒绝迟到确认并清理挂起会话', () async {
    await a.engine.createGroup('管理 Mac');
    await a.engine.allowPairing(true);
    await b.engine.join('a', '成员 B');
    await settle(
      () => a.engine.pairings.isNotEmpty && b.engine.pairings.isNotEmpty,
    );
    b.transport.failSendTypeOnce = 'membership';
    await a.engine.confirmPairing('a-b');
    await b.engine.confirmPairing('a-b');
    await settle(
      () =>
          b.engine.group != null &&
          a.engine.connections.every((s) => s['peerId'] != 'b'),
    );

    // 关闭配对窗口后，即使 B 携带已签发快照重连也必须被拒绝。
    await a.engine.allowPairing(false);
    await b.transport.connect('a');
    await settle();
    expect(a.engine.members.map((m) => m['id']), ['a']);
    expect(
      a.engine.connections.any(
        (s) => s['peerId'] == 'b' && s['authorized'] == true,
      ),
      isFalse,
    );
  });

  test('多目标含离线旧端与新旧混合目标均只落盘一份信封，投递时按会话能力单键投影并正确重试清理', () async {
    const oneMiB = 1024 * 1024;
    const id02 = '02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
    const id10 = '10aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
    const id2 = '2aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
    final net = <String, FakeTransport>{};
    final admin = TestNode('a', clock, net);
    final oldB = TestNode(id2, clock, net);
    final oldC = TestNode(id10, clock, net);
    addTearDown(admin.engine.close);
    addTearDown(oldB.engine.close);
    addTearDown(oldC.engine.close);
    await admin.engine.initialize();
    await oldB.engine.initialize();
    await oldC.engine.initialize();

    // 1. 两个旧端（legacyHello=true）配对后均离线，queueBytes=1MiB 发送 1MiB 模拟正文。
    oldB.transport.legacyHello = true;
    oldC.transport.legacyHello = true;
    await admin.engine.createGroup('管理 Mac');
    await admin.engine.allowPairing(true);
    await oldB.engine.join('a', '旧端 B');
    await settle(
      () => admin.engine.pairings.isNotEmpty && oldB.engine.pairings.isNotEmpty,
    );
    await admin.engine.confirmPairing('$id2-a');
    await oldB.engine.confirmPairing('$id2-a');
    await settle(
      () => oldB.engine.group != null && admin.engine.members.length == 2,
    );

    await oldC.engine.join('a', '旧端 C');
    await settle(
      () => admin.engine.pairings.isNotEmpty && oldC.engine.pairings.isNotEmpty,
    );
    await admin.engine.confirmPairing('$id10-a');
    await oldC.engine.confirmPairing('$id10-a');
    await settle(
      () =>
          oldC.engine.group != null &&
          admin.engine.members.length == 3 &&
          admin.engine.connections
                  .where((c) => c['authorized'] == true)
                  .length ==
              2,
    );
    await admin.transport.disconnect('$id2-a');
    await admin.transport.disconnect('$id10-a');
    await settle(() => admin.engine.connections.isEmpty);

    // 不落盘任何 peerCapabilities 缓存。
    expect(admin.store.values.containsKey('meta|peerCapabilities'), isFalse);

    await admin.engine.updateSettings({
      'capacity': const CapacityPolicy(
        queueBytes: oneMiB,
        textBytes: oneMiB,
        historyBytes: 4 * oneMiB,
      ).toMap(),
    });
    final bigPayload = 'm' * oneMiB;
    await admin.engine.send(
      ClipboardContent(kind: ContentKind.text, text: bigPayload),
      [id2, id10],
    );

    // 必须只 seal 一次、只持久化 1 份完整共享信封，且保留完整 targets 与两目标 keys。
    final storedEnvelopeKeys = admin.store.values.keys
        .where((key) => key.startsWith('envelopes|'))
        .toList();
    expect(storedEnvelopeKeys, hasLength(1));
    final eventId = admin.engine.history.first['id'] as String;
    final storedEnvelope = admin.store.values['envelopes|$eventId']!;
    expect(storedEnvelope['header']['targets'], [id10, id2]);
    expect((storedEnvelope['keys'] as Map).keys.toSet(), {id2, id10});

    // 重启管理员后先重连旧端 B：B 收到保留原 header/body/ephemeral 的单键签名投影，旧端 C 未确认前共享信封须保留。
    await admin.restart();
    await admin.transport.connect(id2);
    await settle(
      () =>
          oldB.engine.history.length == 1 &&
          admin.engine.tasks.any(
            (t) => t['target'] == id2 && t['status'] != 'pending',
          ),
    );
    final sentToOldB = admin.transport.sent
        .where((m) => m['type'] == 'content' && m['delivery']?['target'] == id2)
        .last;
    expect(sentToOldB['envelope']['header']['targets'], [id10, id2]);
    expect(sentToOldB['envelope']['body'], storedEnvelope['body']);
    expect(sentToOldB['envelope']['ephemeral'], storedEnvelope['ephemeral']);
    expect(
      sentToOldB['envelope']['headerBytes'],
      storedEnvelope['headerBytes'],
    );
    expect((sentToOldB['envelope']['keys'] as Map).keys.toList(), [id2]);
    expect(await admin.store.get('envelopes', eventId), isNotNull);

    // 再重连旧端 C：C 收到其单键投影并回执后，唯一共享信封彻底清理。
    await admin.transport.connect(id10);
    await settle(
      () =>
          oldC.engine.history.length == 1 &&
          admin.engine.tasks.every((t) => t['status'] != 'pending'),
    );
    final sentToOldC = admin.transport.sent
        .where(
          (m) => m['type'] == 'content' && m['delivery']?['target'] == id10,
        )
        .last;
    expect((sentToOldC['envelope']['keys'] as Map).keys.toList(), [id10]);
    expect(
      admin.store.values.keys.where((key) => key.startsWith('envelopes|')),
      isEmpty,
    );

    // 2. 新旧混合目标（oldB + newD + newE）：仍只持久化 1 份信封；旧端拿单键投影，新端直发原多键信封不重签。
    final newD = TestNode(id02, clock, net);
    addTearDown(newD.engine.close);
    await newD.engine.initialize();
    await admin.engine.allowPairing(true);
    await newD.engine.join('a', '新版端 D');
    await settle(
      () => admin.engine.pairings.isNotEmpty && newD.engine.pairings.isNotEmpty,
    );
    await admin.engine.confirmPairing('$id02-a');
    await newD.engine.confirmPairing('$id02-a');
    await settle(
      () =>
          newD.engine.group != null &&
          admin.engine.members.length == 4 &&
          admin.engine.connections
                  .where((c) => c['authorized'] == true)
                  .length ==
              3,
    );
    await settle();

    // 暂停自动回执以便在投递瞬间断言存储中只有 1 份信封。
    oldB.transport.dropReceipts = true;
    newD.transport.dropReceipts = true;
    await admin.engine.send(
      const ClipboardContent(kind: ContentKind.text, text: '新旧混合共享载荷'),
      [id2, id02],
    );
    await settle(
      () => oldB.engine.history.length == 2 && newD.engine.history.length == 1,
    );
    final mixEventId = admin.engine.history.first['id'] as String;
    final mixEnvelopeKeys = admin.store.values.keys
        .where((key) => key.startsWith('envelopes|'))
        .toList();
    expect(mixEnvelopeKeys, ['envelopes|$mixEventId']);
    final mixStored = admin.store.values['envelopes|$mixEventId']!;

    final mixSentOld = admin.transport.sent
        .where(
          (m) =>
              m['type'] == 'content' &&
              m['delivery']?['eventId'] == mixEventId &&
              m['delivery']?['target'] == id2,
        )
        .last;
    final mixSentNew = admin.transport.sent
        .where(
          (m) =>
              m['type'] == 'content' &&
              m['delivery']?['eventId'] == mixEventId &&
              m['delivery']?['target'] == id02,
        )
        .last;
    expect((mixSentOld['envelope']['keys'] as Map).keys.toList(), [id2]);
    expect(mixSentNew['envelope']['signature'], mixStored['signature']);
    expect((mixSentNew['envelope']['keys'] as Map).keys.toSet(), {id02, id2});

    // 3. 原有历史队列中的旧格式多目标信封（对精确旧 Apple 五字段字节的真实有效签名，非任意字符串）
    //    重启后向旧端投递时，经原签名严格复验通过后再投影单键送达。
    oldB.transport.dropReceipts = false;
    newD.transport.dropReceipts = false;
    await admin.transport.disconnect('$id2-a');
    await admin.transport.disconnect('$id10-a');
    await admin.transport.disconnect('$id02-a');
    await settle(() => admin.engine.connections.isEmpty);
    await admin.engine.send(
      const ClipboardContent(kind: ContentKind.text, text: '历史旧签名队列正例'),
      [id2, id10],
    );
    final legacyQueueEventId = admin.engine.history.first['id'] as String;
    final legacyQueueEnvelope = clone(
      admin.store.values['envelopes|$legacyQueueEventId']!,
    );
    final legacySignedBody = {...legacyQueueEnvelope}..remove('signature');
    final exactLegacyBytes = legacyAppleEnvelopeBytes(legacySignedBody);
    expect(exactLegacyBytes, isNotNull);
    legacyQueueEnvelope['signature'] = await admin.crypto.sign(
      exactLegacyBytes!,
    );
    admin.store.values['envelopes|$legacyQueueEventId'] = legacyQueueEnvelope;

    await admin.restart();
    await admin.transport.connect(id2);
    await settle(
      () => admin.engine.tasks.any(
        (t) =>
            t['eventId'] == legacyQueueEventId &&
            t['target'] == id2 &&
            t['status'] != 'pending',
      ),
    );
    expect(
      admin.engine.tasks.firstWhere(
        (t) => t['eventId'] == legacyQueueEventId && t['target'] == id2,
      )['status'],
      isIn(['received', 'written']),
    );
    expect(
      oldB.engine.history.any((r) => r['id'] == legacyQueueEventId),
      isTrue,
    );

    // 4. 负例安全阻断：仅篡改原签名、仅篡改 body 或篡改 source 时，均须严格阻断，
    //    绝不重新签名、绝不发送，也不当作普通网络错误降级重试。
    Future<void> expectTamperedBlocked(
      String label,
      void Function(JsonMap stored) tamper,
      String expectedNoticePart,
    ) async {
      await admin.transport.disconnect('$id2-a');
      await settle(() => admin.engine.connections.isEmpty);
      await admin.engine.send(
        ClipboardContent(kind: ContentKind.text, text: '负例-$label'),
        [id2, id10],
      );
      final badEventId = admin.engine.history.first['id'] as String;
      // 跳过前面无关待发项，保证本次 badEventId 位于队列首位。
      for (final task in admin.engine.tasks) {
        if (task['target'] == id2 &&
            task['eventId'] != badEventId &&
            task['status'] == 'pending') {
          task['status'] = 'revoked';
          admin.store.values['tasks|${task['id']}'] = clone(task);
        }
      }
      final badEnvelope = clone(admin.store.values['envelopes|$badEventId']!);
      tamper(badEnvelope);
      admin.store.values['envelopes|$badEventId'] = badEnvelope;

      final signsBeforeConnect = admin.crypto.signCalls;
      await admin.transport.connect(id2);
      await settle(() => admin.engine.notice.contains(expectedNoticePart));
      // 建连阶段只签发 1 次 hello，绝不重签被篡改的待发信封或发送业务内容。
      expect(admin.crypto.signCalls, signsBeforeConnect + 1);
      expect(
        admin.transport.sent.where(
          (m) =>
              m['type'] == 'content' &&
              m['delivery']?['eventId'] == badEventId &&
              m['delivery']?['target'] == id2,
        ),
        isEmpty,
      );
      // 在已认证就绪的连接上直接触发 _pump，断言严格抛出 security、0 次重签、不误封禁对端也不按网络错误降级。
      final signsBefore = admin.crypto.signCalls;
      await expectLater(
        admin.engine.updateSettings({}),
        throwsA(
          isA<ZClipException>().having(
            (error) => error.code,
            'code',
            'security',
          ),
        ),
      );
      expect(admin.crypto.signCalls, signsBefore);
      expect(
        admin.engine.connections.any(
          (c) => c['peerId'] == id2 && c['authorized'] == true,
        ),
        isTrue,
      );
      expect(
        admin.engine.connections.any(
          (c) => c['peerId'] == id2 && c['error'] != null,
        ),
        isFalse,
      );
      final badTask = admin.engine.tasks.firstWhere(
        (t) => t['eventId'] == badEventId && t['target'] == id2,
      );
      expect(badTask['status'], 'pending');
      expect(badTask['inFlight'], isNot(true));
    }

    // 负例 A：仅将原签名替换为任意无效字符串（不能绕过原始签名校验）。
    await expectTamperedBlocked(
      '仅改签名',
      (stored) => stored['signature'] = 'legacy-old-macos-signature',
      '原始签名校验失败',
    );
    // 负例 B：保留原签名与头，仅篡改 body 密文（原签名校验必须失败并阻断重签）。
    await expectTamperedBlocked(
      '仅改正文',
      (stored) => stored['body'] = 'dGFtcGVyZWQ=',
      '原始签名校验失败',
    );
    // 负例 C：篡改 header.source（身份与头绑定校验必须阻断重签）。
    await expectTamperedBlocked(
      '篡改来源',
      (stored) => stored['header']['source'] = 'spoofed-device',
      '身份或目标绑定校验失败',
    );
  });
}
