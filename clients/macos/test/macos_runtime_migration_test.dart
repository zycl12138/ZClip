import 'dart:async';
import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:zclip_core/zclip_core.dart';
import 'package:zclip_desktop/zclip_desktop.dart';
import 'package:zclip_macos/platform/macos_services.dart';

/// 深复制测试映射，避免测试替身共享可变引用。
JsonMap _clone(JsonMap value) =>
    Map<String, dynamic>.from(jsonDecode(jsonEncode(value)) as Map);

/// 纯内存 macOS 回归存储替身，不访问任何 SQLite 数据库。
class _MacFakeStore implements LocalStore {
  final values = <String, JsonMap>{};
  bool failNext = false;

  /// 读取独立副本。
  @override
  Future<JsonMap?> get(String collection, String id) async {
    final row = values['$collection|$id'];
    return row == null ? null : _clone(row);
  }

  /// 按创建时间倒序与标识升序返回摘要。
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
    final ordered =
        values.entries
            .where((entry) => entry.key.startsWith('$collection|'))
            .map((entry) {
              final row = _clone(entry.value);
              row['id'] ??= entry.key.substring(collection.length + 1);
              return row;
            })
            .toList()
          ..sort((a, b) {
            final byCreated = (b['created'] as int? ?? 0).compareTo(
              a['created'] as int? ?? 0,
            );
            if (byCreated != 0) return byCreated;
            return (a['id'] as String).compareTo(b['id'] as String);
          });
    final result = <JsonMap>[];
    var matched = 0;
    for (final row in ordered) {
      if (beforeCreated != null && beforeId != null) {
        final created = row['created'] as int? ?? 0;
        final id = row['id'] as String;
        if (created > beforeCreated ||
            (created == beforeCreated && id.compareTo(beforeId) <= 0)) {
          continue;
        }
      }
      final rowKind =
          row['kind'] as String? ??
          (row['content'] is Map
              ? (row['content'] as Map)['kind'] as String?
              : null);
      if (kind != null && kind.isNotEmpty && rowKind != kind) continue;
      if (query.isNotEmpty &&
          !'${row['title']} ${row['sourceName']} ${row['content']?['text']}'
              .toLowerCase()
              .contains(query.toLowerCase())) {
        continue;
      }
      if (matched < offset) {
        matched++;
        continue;
      }
      if (collection == 'history') row.remove('content');
      result.add(row);
      if (result.length == limit) break;
    }
    return result;
  }

  /// 原子提交或模拟持久化失败。
  @override
  Future<void> commit(List<StoreMutation> mutations) async {
    if (failNext) {
      failNext = false;
      throw const ZClipException('storage', '模拟磁盘写入失败');
    }
    for (final change in mutations) {
      final key = '${change.collection}|${change.id}';
      if (change.value == null) {
        values.remove(key);
      } else {
        values[key] = _clone(change.value!);
      }
    }
  }
}

/// 纯内存密码替身。
class _MacFakeCrypto implements CryptoProvider {
  /// 返回固定公开身份。
  @override
  Future<JsonMap> identity() async => {
    'id': 'mac-test',
    'signingKey': 'sign:mac',
    'exchangeKey': 'exchange:mac',
    'tlsPin': 'tls:mac',
  };

  /// 返回测试管理公钥。
  @override
  Future<String> createAdminKey(String groupId) async => 'admin:$groupId';

  /// 返回测试签名。
  @override
  Future<String> sign(Uint8List bytes, {String? groupId}) async =>
      '${groupId ?? 'mac'}:${base64Encode(bytes)}';

  /// 核对测试签名。
  @override
  Future<bool> verify(
    Uint8List bytes,
    String signature,
    String publicKey,
  ) async => true;

  /// 返回最小信封。
  @override
  Future<JsonMap> seal(
    JsonMap header,
    Uint8List plaintext,
    List<JsonMap> recipients,
  ) async => {
    'header': _clone(header),
    'data': base64Encode(plaintext),
    'signature': 'mac',
  };

  /// 解码测试信封。
  @override
  Future<Uint8List> open(
    JsonMap envelope,
    String sourceSigningKey,
    String ownId,
  ) async => base64Decode(envelope['data'] as String);
}

/// 不访问网络的传输替身。
class _MacFakeTransport implements Transport {
  final _events = StreamController<JsonMap>.broadcast();

  /// 返回内存事件流。
  @override
  Stream<JsonMap> get events => _events.stream;

  /// 空实现。
  @override
  Future<void> configure(JsonMap configuration) async {}

  /// 空实现。
  @override
  Future<void> connect(String candidateId, {bool pairing = false}) async {}

  /// 空实现。
  @override
  Future<void> send(String connectionId, JsonMap message) async {}

  /// 返回固定核对码。
  @override
  Future<String> pairingCode(String connectionId, Uint8List transcript) async =>
      'MAC1 2345 TEST';

  /// 空实现。
  @override
  Future<void> disconnect(String connectionId) async {}

  /// 空实现。
  @override
  Future<void> stop() async {}
}

/// 不操作真实剪贴板的平台替身，可挂起首次写入验证退出守卫。
class _MacFakePlatform implements PlatformAdapter {
  final _events = StreamController<JsonMap>.broadcast();
  Completer<void>? firstWriteGate;
  int writes = 0;

  /// 返回内存事件流。
  @override
  Stream<JsonMap> get events => _events.stream;

  /// 返回固定基线。
  @override
  Future<JsonMap> setCaptureEnabled(
    bool enabled, {
    bool captureCurrent = false,
    CapacityPolicy? policy,
  }) async => {
    'operation': {'boot': 'mac-boot', 'count': 0},
  };

  /// 模拟剪贴板写入。
  @override
  Future<bool> writeClipboard(
    ClipboardContent content, {
    int? expectedChangeCount,
  }) async {
    writes++;
    if (writes == 1 && firstWriteGate != null) {
      await firstWriteGate!.future;
    }
    return true;
  }

  /// 返回固定单调时间。
  @override
  Future<JsonMap> clipboardClock() async => {
    'tick': 1000,
    'changeCount': 0,
    'lastLocalTick': 0,
  };
}

/// 模拟 macOS 原生快捷键两阶段事务与系统桥接。
class _MacFakeBridge implements DesktopBridge {
  final calls = <String>[];
  final activeTickets = <String, JsonMap>{};
  JsonMap? committedShortcut;
  bool failPrepare = false;
  bool failCommit = false;
  int _serial = 0;

  /// 记录调用并模拟 prepare/commit/rollback 语义。
  @override
  Future<dynamic> call(String method, [JsonMap arguments = const {}]) async {
    calls.add(method);
    switch (method) {
      case 'desktop.apply':
        if (activeTickets.isEmpty && committedShortcut == null) {
          committedShortcut = arguments['shortcut'] is Map
              ? Map<String, dynamic>.from(arguments['shortcut'] as Map)
              : {'key': 'v', 'meta': true, 'shift': true};
        }
        return {'reduceTransparency': false, 'reduceMotion': false};
      case 'desktop.shortcut.prepare':
        if (failPrepare) {
          throw const ZClipException('shortcut', '快捷键已被其他应用占用，请选择其他组合');
        }
        final ticket = 'mac-ticket-${++_serial}';
        activeTickets[ticket] = Map<String, dynamic>.from(
          arguments['shortcut'] as Map,
        );
        return {'ticket': ticket};
      case 'desktop.shortcut.commit':
        final ticket = arguments['ticket'] as String;
        if (failCommit) {
          throw const ZClipException('shortcut', '无法释放旧快捷键，已保留原设置');
        }
        final next = activeTickets.remove(ticket);
        if (next != null) committedShortcut = next;
        return null;
      case 'desktop.shortcut.rollback':
        activeTickets.remove(arguments['ticket']);
        return null;
      default:
        return null;
    }
  }
}

/// 验证 macOS 迁移到共享 `zclip_desktop` 后的默认值、旧设置、有界队列、退出和快捷键事务。
void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test('macOS 默认名称与 ⌘⇧V 注入不覆盖旧用户设置并保留 floatingFrosted 迁移', () async {
    final fresh = MacController.custom(
      store: _MacFakeStore(),
      crypto: _MacFakeCrypto(),
      transport: _MacFakeTransport(),
      platform: _MacFakePlatform(),
      bridge: _MacFakeBridge(),
    );
    await fresh.initialize();
    addTearDown(() async {
      await fresh.engine.close();
      fresh.dispose();
    });
    expect(fresh.state['ready'], isTrue);
    expect(fresh.state['identity']['name'], '我的 Mac');
    expect(fresh.engine.settings['shortcut'], {
      'key': 'v',
      'ctrl': false,
      'alt': false,
      'shift': true,
      'meta': true,
    });
    await fresh.command('shortcutFailed');
    expect(fresh.state['notice'], contains('菜单栏入口'));

    // 旧 macOS 配置：保留既有名称、旧快捷方式并完成 floatingFrosted -> windowFrosted 迁移。
    final legacyStore = _MacFakeStore();
    legacyStore.values['meta|settings'] = {
      'name': '工作 Mac',
      'floatingFrosted': false,
      'shortcut': {'key': 'k', 'meta': true},
    };
    final migrated = MacController.custom(
      store: legacyStore,
      crypto: _MacFakeCrypto(),
      transport: _MacFakeTransport(),
      platform: _MacFakePlatform(),
      bridge: _MacFakeBridge(),
    );
    await migrated.initialize();
    addTearDown(() async {
      await migrated.engine.close();
      migrated.dispose();
    });
    expect(migrated.state['identity']['name'], '工作 Mac');
    expect(migrated.engine.settings['windowFrosted'], isFalse);
    expect(migrated.engine.settings.containsKey('floatingFrosted'), isFalse);
    expect(migrated.engine.settings['shortcut'], {'key': 'k', 'meta': true});
  });

  test('macOS 复制队列有界 128，退出同步拒绝新请求并等待已接纳复制完成', () async {
    final store = _MacFakeStore();
    store.values['history|item'] = {
      'id': 'item',
      'created': 1,
      'kind': 'text',
      'title': '测试',
      'content': {'kind': 'text', 'text': 'SYNTHETIC-MAC'},
    };
    final platform = _MacFakePlatform()..firstWriteGate = Completer<void>();
    final bridge = _MacFakeBridge();
    final controller = MacController.custom(
      store: store,
      crypto: _MacFakeCrypto(),
      transport: _MacFakeTransport(),
      platform: platform,
      bridge: bridge,
    );
    await controller.initialize();
    final accepted = <Future<dynamic>>[];
    for (var i = 0; i < 128; i++) {
      accepted.add(controller.command('copy', {'id': 'item'}));
    }
    await expectLater(
      controller.command('copy', {'id': 'item'}),
      throwsA(isA<ZClipException>().having((e) => e.code, 'code', 'busy')),
    );
    // 开始退出后新命令被同步拒绝，但已接纳的 128 项仍全部完成。
    final quitFuture = controller.command('quit');
    final duplicateQuit = controller.command('quit');
    await expectLater(
      controller.command('copy', {'id': 'item'}),
      throwsA(isA<ZClipException>().having((e) => e.code, 'code', 'quitting')),
    );
    platform.firstWriteGate!.complete();
    expect(await Future.wait(accepted), everyElement(isTrue));
    await quitFuture;
    await duplicateQuit;
    expect(platform.writes, 128);
    expect(bridge.calls.where((c) => c == 'desktop.quit'), hasLength(1));
    controller.dispose();
  });

  test('macOS 快捷键支持首次无显式快捷键、冲突与保存/提交失败回滚并恢复旧快捷键', () async {
    // 场景 A：首次无显式快捷键。
    final unseededStore = _MacFakeStore();
    final unseededBridge = _MacFakeBridge();
    final first = MacController.custom(
      store: unseededStore,
      crypto: _MacFakeCrypto(),
      transport: _MacFakeTransport(),
      platform: _MacFakePlatform(),
      bridge: unseededBridge,
      seedDefaults: false,
    );
    await first.initialize();
    addTearDown(() async {
      await first.engine.close();
      first.dispose();
    });
    expect(first.engine.settings['shortcut'], isNull);
    // 冲突时不落盘、不提交。
    unseededBridge.failPrepare = true;
    await expectLater(
      first.command('settings', {
        'shortcut': {'key': 'j', 'meta': true, 'shift': true},
      }),
      throwsA(isA<ZClipException>().having((e) => e.code, 'code', 'shortcut')),
    );
    expect(first.engine.settings['shortcut'], isNull);
    expect(unseededBridge.activeTickets, isEmpty);
    unseededBridge.failPrepare = false;

    // 保存失败时回滚临时快捷键，保持无显式快捷键且默认热键未丢失。
    unseededStore.failNext = true;
    await expectLater(
      first.command('settings', {
        'shortcut': {'key': 'j', 'meta': true, 'shift': true},
      }),
      throwsA(isA<ZClipException>()),
    );
    expect(first.engine.settings['shortcut'], isNull);
    expect(unseededBridge.activeTickets, isEmpty);
    expect(unseededBridge.committedShortcut?['key'], 'v');

    // 场景 B：已有快捷键，修改保存失败与提交失败均恢复旧快捷键和旧设置。
    final store = _MacFakeStore();
    final bridge = _MacFakeBridge();
    final controller = MacController.custom(
      store: store,
      crypto: _MacFakeCrypto(),
      transport: _MacFakeTransport(),
      platform: _MacFakePlatform(),
      bridge: bridge,
    );
    await controller.initialize();
    addTearDown(() async {
      await controller.engine.close();
      controller.dispose();
    });
    final original = Map<String, dynamic>.from(
      controller.engine.settings['shortcut'] as Map,
    );
    bridge.failCommit = true;
    await expectLater(
      controller.command('settings', {
        'shortcut': {'key': 'k', 'meta': true, 'alt': true},
      }),
      throwsA(isA<ZClipException>()),
    );
    expect(controller.engine.settings['shortcut'], original);
    expect(bridge.activeTickets, isEmpty);
    expect(bridge.committedShortcut?['key'], 'v');

    // 恢复正常后可顺利切换新快捷键。
    bridge.failCommit = false;
    await controller.command('settings', {
      'shortcut': {'key': 'k', 'meta': true, 'alt': true},
    });
    expect(controller.engine.settings['shortcut']['key'], 'k');
    expect(bridge.committedShortcut?['key'], 'k');
  });

  test('MacServices 复用共享通道适配并透传分页过滤参数', () async {
    final binding = TestWidgetsFlutterBinding.ensureInitialized();
    const channel = MethodChannel('zclip/native');
    MethodCall? lastCall;
    binding.defaultBinaryMessenger.setMockMethodCallHandler(channel, (
      call,
    ) async {
      lastCall = call;
      if (call.method == 'store.list') {
        return [
          {'id': 'row-1', 'kind': 'link', 'title': '示例'},
        ];
      }
      return null;
    });
    addTearDown(
      () => binding.defaultBinaryMessenger.setMockMethodCallHandler(
        channel,
        null,
      ),
    );
    final services = MacServices();
    expect(services, isA<MethodChannelDesktopServices>());
    final rows = await services.list(
      'history',
      offset: 0,
      limit: 50,
      query: 'example',
      kind: 'link',
      beforeCreated: 12345,
      beforeId: 'prev-1',
      scope: 'floating',
    );
    expect(rows, hasLength(1));
    expect(lastCall?.method, 'store.list');
    expect(lastCall?.arguments, {
      'collection': 'history',
      'offset': 0,
      'limit': 50,
      'query': 'example',
      'kind': 'link',
      'beforeCreated': 12345,
      'beforeId': 'prev-1',
      'scope': 'floating',
    });
  });
}
