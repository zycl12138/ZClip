import 'package:test/test.dart';
import 'package:zclip_core/zclip_core.dart';

import 'fakes.dart';

/// 记录每次 `list` 调用参数及实际扫描条数的内存仓储替身，不访问任何数据库。
class SpyStore extends FakeStore {
  /// 使用共享虚拟时钟创建可观测内存仓储。
  SpyStore(super.clock);

  /// 记录收到的每次分页查询参数。
  final List<JsonMap> listCalls = <JsonMap>[];

  /// 记录每次 `list` 实际经过游标后扫描的条数，用于验证游标续扫不重扫前页。
  final List<int> scannedCounts = <int>[];

  /// 转发到内存分页并统计游标后的真实扫描行数。
  @override
  Future<List<JsonMap>> list(
    String collection, {
    int offset = 0,
    int limit = 10000,
    String query = '',
    String? kind,
    int? beforeCreated,
    String? beforeId,
    String? scope,
  }) async {
    listCalls.add({
      'collection': collection,
      'offset': offset,
      'limit': limit,
      'query': query,
      'kind': kind,
      'beforeCreated': beforeCreated,
      'beforeId': beforeId,
      'scope': scope,
    });
    if (collection == 'history') {
      final ordered =
          values.entries.where((entry) => entry.key.startsWith('history|')).map(
            (entry) {
              final row = clone(entry.value);
              row['id'] ??= entry.key.substring('history|'.length);
              return row;
            },
          ).toList()..sort((a, b) {
            final byCreated = (b['created'] as int? ?? 0).compareTo(
              a['created'] as int? ?? 0,
            );
            if (byCreated != 0) return byCreated;
            return (a['id'] as String).compareTo(b['id'] as String);
          });
      var scanned = 0;
      var matched = 0;
      var taken = 0;
      final normalizedQuery = query.toLowerCase();
      for (final row in ordered) {
        if (beforeCreated != null && beforeId != null) {
          final created = row['created'] as int? ?? 0;
          final id = row['id'] as String;
          if (created > beforeCreated ||
              (created == beforeCreated && id.compareTo(beforeId) <= 0)) {
            continue;
          }
        }
        scanned++;
        final rowKind =
            row['kind'] as String? ??
            (row['content'] is Map
                ? (row['content'] as Map)['kind'] as String?
                : null);
        if (kind != null && kind.isNotEmpty && rowKind != kind) continue;
        if (normalizedQuery.isNotEmpty &&
            !'${row['title']} ${row['sourceName']} ${row['content']?['text']}'
                .toLowerCase()
                .contains(normalizedQuery)) {
          continue;
        }
        if (matched < offset) {
          matched++;
          continue;
        }
        taken++;
        if (taken == limit) break;
      }
      scannedCounts.add(scanned);
    }
    return super.list(
      collection,
      offset: offset,
      limit: limit,
      query: query,
      kind: kind,
      beforeCreated: beforeCreated,
      beforeId: beforeId,
      scope: scope,
    );
  }
}

/// 构造一条合成历史记录，不涉及真实剪贴板或敏感明文。
JsonMap syntheticHistory({
  required String id,
  required int created,
  required String kind,
  required String title,
  required String text,
  bool includeTopKind = true,
}) => {
  'id': id,
  'created': created,
  if (includeTopKind) 'kind': kind,
  'title': title,
  'preview': title,
  'sourceName': '测试 Mac',
  'bytes': text.length,
  'received': false,
  'content': {'kind': kind, 'text': text},
};

/// 独立验证 `SyncEngine.search` 的有界分页、类型组合、游标续扫、旧记录兼容和作用域透传。
void main() {
  test('search 下推有界 limit、类型和游标，翻页不重扫前页且处理同时间戳并列', () async {
    final clock = FakeClock();
    final store = SpyStore(clock);
    final engine = SyncEngine(
      store: store,
      crypto: FakeCrypto('a'),
      transport: FakeTransport('a', clock, <String, FakeTransport>{}),
      platform: FakePlatform(clock),
      now: clock.now,
    );
    await engine.initialize();
    addTearDown(engine.close);

    // 写入多条混合类型记录，包含相同 created 的多条记录及缺顶层 kind 的旧记录。
    store.values['history|r1'] = syntheticHistory(
      id: 'r1',
      created: 100,
      kind: 'link',
      title: 'alpha legacy',
      text: 'https://legacy.example',
      includeTopKind: false,
    );
    store.values['history|r2'] = syntheticHistory(
      id: 'r2',
      created: 200,
      kind: 'text',
      title: 'alpha text',
      text: 'alpha note',
    );
    store.values['history|r3'] = syntheticHistory(
      id: 'r3',
      created: 200,
      kind: 'link',
      title: 'alpha tie b',
      text: 'https://b.example',
    );
    store.values['history|r4'] = syntheticHistory(
      id: 'r4',
      created: 200,
      kind: 'link',
      title: 'alpha tie a',
      text: 'https://a.example',
    );
    store.values['history|r5'] = syntheticHistory(
      id: 'r5',
      created: 300,
      kind: 'link',
      title: 'alpha newest',
      text: 'https://top.example',
    );
    store.listCalls.clear();
    store.scannedCounts.clear();

    // 第一页：按 link + alpha 组合取 2 条，不能请求全库 policy.historyCount。
    final page1 = await engine.search(
      'alpha',
      kind: ContentKind.link,
      limit: 2,
      scope: 'main',
    );
    expect(page1.map((r) => r['id']), ['r5', 'r3']);
    expect(page1.every((r) => !r.containsKey('content')), isTrue);
    expect(store.listCalls.last['limit'], 2);
    expect(store.listCalls.last['kind'], 'link');
    expect(store.listCalls.last['scope'], 'main');
    expect(store.scannedCounts.last, 3); // r5(命中) -> r2(类型跳过) -> r3(命中) 即停止

    // 第二页：携带 r3 游标继续扫描，跳过 r5/r2/r3，仅扫描 r4 与 r1。
    final page2 = await engine.search(
      'alpha',
      kind: ContentKind.link,
      limit: 2,
      beforeCreated: page1.last['created'] as int,
      beforeId: page1.last['id'] as String,
      scope: 'main',
    );
    expect(page2.map((r) => r['id']), ['r4', 'r1']);
    expect(page2.last['kind'], 'link');
    expect(page2.last.containsKey('content'), isFalse);
    expect(store.scannedCounts.last, 2);
  });

  test('limit 超过 100 时封顶为 100，空查询与纯空白查询同样有界分页', () async {
    final clock = FakeClock();
    final store = SpyStore(clock);
    final engine = SyncEngine(
      store: store,
      crypto: FakeCrypto('a'),
      transport: FakeTransport('a', clock, <String, FakeTransport>{}),
      platform: FakePlatform(clock),
      now: clock.now,
    );
    await engine.initialize();
    addTearDown(engine.close);

    for (var i = 0; i < 120; i++) {
      store.values['history|h${i.toString().padLeft(3, '0')}'] =
          syntheticHistory(
            id: 'h${i.toString().padLeft(3, '0')}',
            created: i,
            kind: i.isEven ? 'text' : 'link',
            title: '条目 $i',
            text: '内容 $i',
          );
    }
    store.listCalls.clear();

    final blank = await engine.search('   ', limit: 500, scope: 'floating');
    expect(blank, hasLength(100));
    expect(store.listCalls.last['query'], '');
    expect(store.listCalls.last['limit'], 100);
    expect(store.listCalls.last['scope'], 'floating');

    final second = await engine.search(
      '',
      beforeCreated: blank.last['created'] as int,
      beforeId: blank.last['id'] as String,
      limit: 100,
    );
    expect(second, hasLength(20));
    expect(second.first['id'], 'h019');
    expect(second.last['id'], 'h000');
  });

  test('非法分页参数和不完整游标返回受控错误', () async {
    final clock = FakeClock();
    final store = SpyStore(clock);
    final engine = SyncEngine(
      store: store,
      crypto: FakeCrypto('a'),
      transport: FakeTransport('a', clock, <String, FakeTransport>{}),
      platform: FakePlatform(clock),
      now: clock.now,
    );
    await engine.initialize();
    addTearDown(engine.close);

    await expectLater(
      engine.search('a', offset: -1),
      throwsA(isA<ZClipException>().having((e) => e.code, 'code', 'invalid')),
    );
    await expectLater(
      engine.search('a', limit: 0),
      throwsA(isA<ZClipException>().having((e) => e.code, 'code', 'invalid')),
    );
    await expectLater(
      engine.search('a', beforeCreated: 100),
      throwsA(isA<ZClipException>().having((e) => e.code, 'code', 'invalid')),
    );
    await expectLater(
      engine.search('a', beforeCreated: 100, beforeId: ''),
      throwsA(isA<ZClipException>().having((e) => e.code, 'code', 'invalid')),
    );
  });

  test('只读摘要 historySummary 与 tasksDigest 准确反映变化且不复制列表', () async {
    final clock = FakeClock();
    final store = SpyStore(clock);
    final platform = FakePlatform(clock);
    final engine = SyncEngine(
      store: store,
      crypto: FakeCrypto('a'),
      transport: FakeTransport('a', clock, <String, FakeTransport>{}),
      platform: platform,
      now: clock.now,
    );
    await engine.initialize();
    addTearDown(engine.close);

    expect(engine.historySummary, (0, null, null, null));
    final emptyTasksDigest = engine.tasksDigest;

    // 新增两条历史记录，首尾摘要与长度应同步推进。
    platform.externalCopy('第一条');
    await Future<void>.delayed(Duration.zero);
    final afterFirst = engine.historySummary;
    expect(afterFirst.$1, 1);
    expect(afterFirst.$2, isA<String>());
    expect(afterFirst.$4, afterFirst.$2);

    platform.externalCopy('第二条');
    await Future<void>.delayed(Duration.zero);
    final afterSecond = engine.historySummary;
    expect(afterSecond.$1, 2);
    expect(afterSecond.$2, isNot(afterFirst.$2));
    expect(afterSecond.$4, afterFirst.$2);

    // 仅改设置不影响历史摘要与任务摘要。
    await engine.updateSettings({'theme': 'dark'});
    expect(engine.historySummary, afterSecond);
    expect(engine.tasksDigest, emptyTasksDigest);

    // 删除最新一条后首部退回第一条，清空后恢复空摘要。
    await engine.deleteHistory(afterSecond.$2 as String);
    expect(engine.historySummary, afterFirst);
    await engine.clearHistory();
    expect(engine.historySummary, (0, null, null, null));

    // 从存储恢复含任务的引擎并验证任务摘要随任务集合变化。
    final taskStore = SpyStore(clock);
    final nowMillis = clock.now().millisecondsSinceEpoch;
    taskStore.values['tasks|e1:peer-1'] = {
      'id': 'e1:peer-1',
      'eventId': 'e1',
      'target': 'peer-1',
      'status': 'pending',
      'phase': 'live',
      'created': nowMillis,
      'expires': nowMillis + 60000,
    };
    final withTasks = SyncEngine(
      store: taskStore,
      crypto: FakeCrypto('b'),
      transport: FakeTransport('b', clock, <String, FakeTransport>{}),
      platform: FakePlatform(clock),
      now: clock.now,
    );
    await withTasks.initialize();
    addTearDown(withTasks.close);
    expect(withTasks.tasksDigest, isNot(emptyTasksDigest));
  });
}
