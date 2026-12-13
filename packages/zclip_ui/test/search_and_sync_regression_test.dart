import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:zclip_core/zclip_core.dart';
import 'package:zclip_platform/zclip_platform.dart';
import 'package:zclip_ui/zclip_ui.dart';

/// 支持分页、作用域取消和版本号控制的纯内存界面控制器替身，不访问数据库或剪贴板。
class SearchableMemoryController extends ZClipController {
  /// 使用预置历史构造可测控制器。
  SearchableMemoryController(List<JsonMap> history)
    : _state = {
        'ready': true,
        'floatingVisible': true,
        'identity': {'id': 'mock-device', 'name': '模拟设备'},
        'group': null,
        'settings': <String, dynamic>{
          'sync': true,
          'autoWrite': true,
          'theme': 'light',
          'autoEdge': true,
          'sidebarCollapsed': false,
          'mainWindowTranslucency': 100,
          'floatingWindowTranslucency': 100,
        },
        'history': history,
        'historyVersion': 1,
        'tasks': <JsonMap>[],
        'members': <JsonMap>[],
        'connections': <JsonMap>[],
        'pairings': <JsonMap>[],
        'candidates': <JsonMap>[],
      };

  final JsonMap _state;

  /// 记录每次 search 命令参数。
  final List<JsonMap> searchCalls = <JsonMap>[];

  /// 记录每次 searchCancel 作用域。
  final List<String> cancelledScopes = <String>[];

  /// 记录每次复制的目标记录标识。
  final List<String> copiedIds = <String>[];

  /// 按 `scope:query` 挂起指定查询，模拟慢查询与快速输入竞争。
  final Map<String, Completer<void>> searchGates = <String, Completer<void>>{};

  /// 返回当前状态。
  @override
  JsonMap get state => _state;

  /// 模拟历史记录变化并推进版本号。
  void pushHistory(JsonMap item) {
    final list = List<JsonMap>.from(_state['history'] as List);
    list.insert(0, item);
    _state['history'] = list;
    _state['historyVersion'] = (_state['historyVersion'] as int) + 1;
    notifyListeners();
  }

  /// 模拟任务状态更新，不改变历史版本号。
  void updateTasks(List<JsonMap> tasks) {
    _state['tasks'] = tasks;
    notifyListeners();
  }

  /// 模拟浮窗可见性切换。
  void setFloatingVisible(bool visible, {String? focusGeneration}) {
    _state['floatingVisible'] = visible;
    if (focusGeneration != null) _state['focusGeneration'] = focusGeneration;
    notifyListeners();
  }

  /// 在内存中执行有界游标搜索，并记录取消与设置变更。
  @override
  Future<dynamic> command(String name, [JsonMap arguments = const {}]) async {
    if (name == 'searchCancel') {
      final scope = arguments['scope'] as String?;
      if (scope != null) cancelledScopes.add(scope);
      return null;
    }
    if (name == 'search') {
      final copy = Map<String, dynamic>.from(arguments);
      searchCalls.add(copy);
      final gateKey = '${copy['scope'] ?? ''}:${copy['query'] ?? ''}';
      final gate = searchGates[gateKey];
      if (gate != null && !gate.isCompleted) await gate.future;
      final query = (copy['query'] as String? ?? '').toLowerCase();
      final kind = copy['kind'] as String?;
      final beforeCreated = copy['beforeCreated'] as int?;
      final beforeId = copy['beforeId'] as String?;
      final offset = copy['offset'] as int? ?? 0;
      final limit = copy['limit'] as int? ?? 100;
      final ordered = List<JsonMap>.from(_state['history'] as List)
        ..sort((a, b) {
          final byCreated = (b['created'] as int).compareTo(
            a['created'] as int,
          );
          if (byCreated != 0) return byCreated;
          return (a['id'] as String).compareTo(b['id'] as String);
        });
      final matches = <JsonMap>[];
      var skipped = 0;
      for (final row in ordered) {
        if (beforeCreated != null && beforeId != null) {
          final created = row['created'] as int;
          final id = row['id'] as String;
          if (created > beforeCreated ||
              (created == beforeCreated && id.compareTo(beforeId) <= 0)) {
            continue;
          }
        }
        if (kind != null && row['kind'] != kind) continue;
        if (query.isNotEmpty &&
            !'${row['title']} ${row['preview']}'.toLowerCase().contains(
              query,
            )) {
          continue;
        }
        if (skipped < offset) {
          skipped++;
          continue;
        }
        matches.add(Map<String, dynamic>.from(row));
        if (matches.length == limit) break;
      }
      return matches;
    }
    if (name == 'settings') {
      (_state['settings'] as Map).addAll(arguments);
      notifyListeners();
      return null;
    }
    if (name == 'copy') {
      final id = arguments['id'] as String?;
      if (id != null) copiedIds.add(id);
      notifyListeners();
      return true;
    }
    return null;
  }
}

/// 生成合成历史记录列表。
List<JsonMap> buildRecords(int count, {String kind = 'text'}) => [
  for (var i = count; i >= 1; i--)
    {
      'id': 'rec-${i.toString().padLeft(3, '0')}',
      'kind': kind,
      'title': '关键字记录 $i',
      'preview': '预览摘要 $i',
      'sourceName': '测试 Mac',
      'created': i * 10,
      'bytes': 16,
    },
];

/// 验证 #7 与 #8 在界面层的翻页游标、类型切换、快速输入取消、主副窗隔离与防反复重搜。
void main() {
  testWidgets('关键字翻页携带游标续扫，切换类型重置页且重复点击同类型不重搜', (tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1160, 800);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final records = [
      ...buildRecords(125, kind: 'text'),
      {
        'id': 'link-001',
        'kind': 'link',
        'title': '关键字链接',
        'preview': 'https://example.com',
        'sourceName': '测试 Mac',
        'created': 9999,
        'bytes': 20,
      },
    ];
    final controller = SearchableMemoryController(records);
    await tester.pumpWidget(
      ZClipApp(platform: ClientPlatform.macos, controller: controller),
    );
    await tester.pumpAndSettle();

    await tester.enterText(find.byType(TextField), '关键字');
    await tester.pump(const Duration(milliseconds: 220));
    await tester.pumpAndSettle();
    expect(controller.searchCalls, hasLength(1));
    expect(controller.searchCalls.first['scope'], 'main');
    expect(controller.searchCalls.first['limit'], 100);
    expect(controller.searchCalls.first.containsKey('beforeCreated'), isFalse);

    // 滚动到接近列表末尾，触发第二页游标续扫。
    final listView = find.byType(ListView);
    final scrollable = tester.widget<ListView>(listView).controller!;
    scrollable.jumpTo(scrollable.position.maxScrollExtent);
    await tester.pumpAndSettle();
    expect(controller.searchCalls, hasLength(2));
    expect(controller.searchCalls.last['offset'], 0);
    expect(controller.searchCalls.last['beforeCreated'], isA<int>());
    expect(controller.searchCalls.last['beforeId'], isA<String>());

    // 切换到“链接”类型：立即按 kind=link 重新查询且清除游标。
    await tester.tap(find.widgetWithText(ChoiceChip, '链接'));
    await tester.pumpAndSettle();
    expect(controller.searchCalls, hasLength(3));
    expect(controller.searchCalls.last['kind'], 'link');
    expect(controller.searchCalls.last.containsKey('beforeCreated'), isFalse);
    expect(find.text('关键字链接'), findsWidgets);

    // 再次点击已选中的“链接”筛选不重复触发搜索。
    await tester.tap(find.widgetWithText(ChoiceChip, '链接'));
    await tester.pumpAndSettle();
    expect(controller.searchCalls, hasLength(3));
  });

  testWidgets('快速输入合并去抖并立即取消在途旧查询，非历史变更不反复重搜', (tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1160, 800);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final controller = SearchableMemoryController(buildRecords(5));
    final slowFirst = Completer<void>();
    controller.searchGates['main:关键'] = slowFirst;
    await tester.pumpWidget(
      ZClipApp(platform: ClientPlatform.macos, controller: controller),
    );
    await tester.pumpAndSettle();

    // 快速连续输入：200ms 内的中间输入被去抖合并为一次查询。
    await tester.enterText(find.byType(TextField), '关');
    await tester.pump(const Duration(milliseconds: 50));
    await tester.enterText(find.byType(TextField), '关键');
    await tester.pump(const Duration(milliseconds: 220));
    expect(controller.searchCalls, hasLength(1));
    expect(controller.searchCalls.single['query'], '关键');

    // 旧查询尚在执行时继续输入：立即发送 main 作用域取消信号，避免后台空扫。
    await tester.enterText(find.byType(TextField), '关键字');
    await tester.pump(const Duration(milliseconds: 220));
    slowFirst.complete();
    await tester.pumpAndSettle();
    expect(controller.cancelledScopes, contains('main'));
    expect(controller.searchCalls, hasLength(2));
    expect(controller.searchCalls.last['query'], '关键字');

    // 主题、任务状态、侧栏折叠与复制等非历史通知均不得触发重搜，同时投递文案正常更新。
    final beforeNonHistory = controller.searchCalls.length;
    await controller.command('settings', {'theme': 'dark'});
    await controller.command('settings', {'sidebarCollapsed': true});
    controller.updateTasks([
      {'eventId': 'rec-005', 'status': 'written'},
    ]);
    await tester.pumpAndSettle();
    expect(controller.searchCalls, hasLength(beforeNonHistory));
    expect(find.textContaining('1/1 台已保存'), findsOneWidget);

    // 真正有新历史时才重新搜索。
    controller.pushHistory({
      'id': 'rec-999',
      'kind': 'text',
      'title': '关键字新项',
      'preview': '最新内容',
      'sourceName': '测试 Mac',
      'created': 99999,
      'bytes': 12,
    });
    await tester.pumpAndSettle();
    expect(controller.searchCalls, hasLength(beforeNonHistory + 1));
    expect(find.text('关键字新项'), findsWidgets);
  });

  testWidgets('浮窗隐藏取消在途搜索，无历史变更展开不重搜，有历史变更展开刷新一次，主副窗作用域互不串扰', (tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1200, 700);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final controller = SearchableMemoryController(buildRecords(3));
    final floatingSlow = Completer<void>();
    controller.searchGates['floating:关键'] = floatingSlow;

    await tester.pumpWidget(
      Row(
        textDirection: TextDirection.ltr,
        children: [
          SizedBox(
            width: 780,
            height: 700,
            child: ZClipApp(
              platform: ClientPlatform.macos,
              controller: controller,
            ),
          ),
          SizedBox(
            width: 380,
            height: 700,
            child: ZClipApp(
              platform: ClientPlatform.macos,
              controller: controller,
              floating: true,
            ),
          ),
        ],
      ),
    );
    await tester.pumpAndSettle();

    final fields = find.byType(TextField);
    expect(fields, findsNWidgets(2));
    // 副窗发起慢查询，主窗同时发起独立查询：作用域互不串扰。
    await tester.enterText(fields.last, '关键');
    await tester.pump(const Duration(milliseconds: 220));
    await tester.enterText(fields.first, '关键字');
    await tester.pump(const Duration(milliseconds: 220));
    await tester.pump();
    expect(controller.cancelledScopes, isEmpty);
    expect(
      controller.searchCalls.map((c) => c['scope']),
      containsAll(['floating', 'main']),
    );

    // 隐藏浮窗：仅取消 floating 作用域，不影响 main。
    controller.setFloatingVisible(false);
    await tester.pump();
    expect(controller.cancelledScopes, ['floating']);
    floatingSlow.complete();
    await tester.pumpAndSettle();

    // 展开浮窗：因隐藏期间中断过查询，需补查一次。
    final beforeReveal = controller.searchCalls
        .where((c) => c['scope'] == 'floating')
        .length;
    controller.setFloatingVisible(true, focusGeneration: 'reveal-1');
    await tester.pumpAndSettle();
    expect(
      controller.searchCalls.where((c) => c['scope'] == 'floating'),
      hasLength(beforeReveal + 1),
    );

    // 再次隐藏并在无历史变更时展开：historyVersion 未变，不重复搜索。
    controller.setFloatingVisible(false);
    await tester.pump();
    controller.setFloatingVisible(true, focusGeneration: 'reveal-2');
    await tester.pumpAndSettle();
    expect(
      controller.searchCalls.where((c) => c['scope'] == 'floating'),
      hasLength(beforeReveal + 1),
    );

    // 隐藏期间新增历史，再展开时只重新搜索一次并呈现最新内容。
    controller.setFloatingVisible(false);
    await tester.pump();
    controller.pushHistory({
      'id': 'rec-888',
      'kind': 'text',
      'title': '关键新历史',
      'preview': '最新',
      'sourceName': '测试 Mac',
      'created': 88888,
      'bytes': 12,
    });
    await tester.pump();
    expect(
      controller.searchCalls.where((c) => c['scope'] == 'floating'),
      hasLength(beforeReveal + 1),
    );
    controller.setFloatingVisible(true, focusGeneration: 'reveal-3');
    await tester.pumpAndSettle();
    expect(
      controller.searchCalls.where((c) => c['scope'] == 'floating'),
      hasLength(beforeReveal + 2),
    );
  });

  testWidgets('浮窗输入未满 200ms 即隐藏再展开，historyVersion 未变仍重新查询且复制匹配项', (
    tester,
  ) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(420, 640);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final controller = SearchableMemoryController([
      {
        'id': 'rec-apple',
        'kind': 'text',
        'title': '苹果笔记',
        'preview': '第一项内容',
        'sourceName': '测试 Mac',
        'created': 200,
        'bytes': 12,
      },
      {
        'id': 'rec-banana',
        'kind': 'text',
        'title': '香蕉清单',
        'preview': '目标匹配项',
        'sourceName': '测试 Mac',
        'created': 100,
        'bytes': 12,
      },
    ]);

    await tester.pumpWidget(
      ZClipApp(
        platform: ClientPlatform.macos,
        controller: controller,
        floating: true,
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('苹果笔记'), findsOneWidget);
    expect(find.text('香蕉清单'), findsOneWidget);

    // 输入“香蕉”后在 200ms 去抖到期前立即隐藏浮窗。
    await tester.enterText(find.byType(TextField), '香蕉');
    await tester.pump(const Duration(milliseconds: 50));
    expect(controller.searchCalls, isEmpty);

    controller.setFloatingVisible(false);
    await tester.pump(const Duration(milliseconds: 300));
    // 隐藏期间去抖已取消，不得触发后台搜索。
    expect(controller.searchCalls, isEmpty);

    // historyVersion 未变时重新展开：必须立即补齐“香蕉”查询，列表与输入保持一致。
    controller.setFloatingVisible(true, focusGeneration: 'reopen-pending');
    await tester.pumpAndSettle();
    expect(controller.searchCalls, hasLength(1));
    expect(controller.searchCalls.single['query'], '香蕉');
    expect(find.text('香蕉清单'), findsOneWidget);
    expect(find.text('苹果笔记'), findsNothing);

    // 回车复制的是当前匹配项“香蕉清单”，绝不会复制隐藏前的第一项“苹果笔记”。
    await tester.sendKeyEvent(LogicalKeyboardKey.enter);
    await tester.pumpAndSettle();
    expect(controller.copiedIds, ['rec-banana']);

    // 清空搜索词后同样在 200ms 内隐藏再展开，historyVersion 未变也应恢复完整列表。
    await tester.enterText(find.byType(TextField), '');
    await tester.pump(const Duration(milliseconds: 50));
    controller.setFloatingVisible(false);
    await tester.pump(const Duration(milliseconds: 300));
    controller.setFloatingVisible(true, focusGeneration: 'reopen-clear');
    await tester.pumpAndSettle();
    expect(find.text('苹果笔记'), findsOneWidget);
    expect(find.text('香蕉清单'), findsOneWidget);
  });
}
