import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:zclip_core/zclip_core.dart';
import 'package:zclip_desktop/zclip_desktop.dart';

/// 深复制测试对象，避免替身之间共享可变引用。
JsonMap cloneMap(JsonMap value) =>
    Map<String, dynamic>.from(jsonDecode(jsonEncode(value)) as Map);

/// 不连接 SQLite 的内存仓储。
class FakeStore implements LocalStore {
  /// 保存测试记录。
  final values = <String, JsonMap>{};

  /// 下一次提交模拟失败。
  bool failNext = false;

  /// 读取独立副本。
  @override
  Future<JsonMap?> get(String collection, String id) async {
    final value = values['$collection|$id'];
    return value == null ? null : cloneMap(value);
  }

  /// 按创建时间倒序与标识升序返回有界摘要，支持类型过滤和游标续扫。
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
    if (offset < 0 || limit <= 0) {
      throw const ZClipException('invalid', '分页参数无效');
    }
    if ((beforeCreated == null) != (beforeId == null) ||
        (beforeId != null && beforeId.isEmpty)) {
      throw const ZClipException('invalid', '分页游标不完整');
    }
    final ordered =
        values.entries
            .where((entry) => entry.key.startsWith('$collection|'))
            .map((entry) {
              final row = cloneMap(entry.value);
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
    final normalizedQuery = query.toLowerCase();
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
      if (collection == 'history') {
        if (row['kind'] == null && rowKind != null) row['kind'] = rowKind;
        row.remove('content');
      }
      result.add(row);
      if (result.length == limit) break;
    }
    return result;
  }

  /// 原子替换测试记录。
  @override
  Future<void> commit(List<StoreMutation> mutations) async {
    if (failNext) {
      failNext = false;
      throw const ZClipException('storage', '模拟存储失败');
    }
    for (final change in mutations) {
      final key = '${change.collection}|${change.id}';
      if (change.value == null) {
        values.remove(key);
      } else {
        values[key] = cloneMap(change.value!);
      }
    }
  }
}

/// 仅实现测试所需格式的密码替身。
class FakeCrypto implements CryptoProvider {
  /// 创建固定测试身份。
  FakeCrypto([this.id = 'windows-test']);

  /// 设备标识。
  final String id;

  /// 返回固定公开材料。
  @override
  Future<JsonMap> identity() async => {
    'id': id,
    'signingKey': 'sign:$id',
    'exchangeKey': 'exchange:$id',
    'tlsPin': 'tls:$id',
  };

  /// 返回测试管理公钥。
  @override
  Future<String> createAdminKey(String groupId) async => 'admin:$groupId';

  /// 返回可核对的测试签名。
  @override
  Future<String> sign(Uint8List bytes, {String? groupId}) async =>
      '${groupId ?? 'device'}:${base64Encode(bytes)}';

  /// 核对测试签名格式。
  @override
  Future<bool> verify(
    Uint8List bytes,
    String signature,
    String publicKey,
  ) async => signature == 'device:${base64Encode(bytes)}';

  /// 返回最小测试信封。
  @override
  Future<JsonMap> seal(
    JsonMap header,
    Uint8List plaintext,
    List<JsonMap> recipients,
  ) async => {
    'header': cloneMap(header),
    'data': base64Encode(plaintext),
    'signature': 'device:${base64Encode(canonicalBytes(header))}',
  };

  /// 解码测试信封。
  @override
  Future<Uint8List> open(
    JsonMap envelope,
    String sourceSigningKey,
    String ownId,
  ) async => base64Decode(envelope['data'] as String);
}

/// 不创建连接的内存传输替身。
class FakeTransport implements Transport {
  final _events = StreamController<JsonMap>.broadcast();

  /// 最近一次配置。
  JsonMap configuration = {};

  /// 返回内存事件流。
  @override
  Stream<JsonMap> get events => _events.stream;

  /// 记录配置，不访问网络。
  @override
  Future<void> configure(JsonMap configuration) async {
    this.configuration = cloneMap(configuration);
  }

  /// 测试不需要真实连接。
  @override
  Future<void> connect(String candidateId, {bool pairing = false}) async {}

  /// 测试不需要真实发送。
  @override
  Future<void> send(String connectionId, JsonMap message) async {}

  /// 返回固定核对码。
  @override
  Future<String> pairingCode(String connectionId, Uint8List transcript) async =>
      'ABCD 1234 EFGH';

  /// 测试不需要真实断开。
  @override
  Future<void> disconnect(String connectionId) async {}

  /// 测试不需要真实停止。
  @override
  Future<void> stop() async {}
}

/// 不读写系统剪贴板的内存平台替身。
class FakePlatform implements PlatformAdapter {
  final _events = StreamController<JsonMap>.broadcast();

  /// 返回内存事件流。
  @override
  Stream<JsonMap> get events => _events.stream;

  /// 记录采集开关。
  bool capturing = false;

  /// 返回固定操作基线。
  @override
  Future<JsonMap> setCaptureEnabled(
    bool enabled, {
    bool captureCurrent = false,
    CapacityPolicy? policy,
  }) async {
    capturing = enabled;
    return {
      'operation': {'boot': 'test-boot', 'count': 0},
    };
  }

  /// 模拟真实写入成功。
  @override
  Future<bool> writeClipboard(
    ClipboardContent content, {
    int? expectedChangeCount,
  }) async => true;

  /// 返回固定单调时间。
  @override
  Future<JsonMap> clipboardClock() async => {
    'tick': 1000,
    'changeCount': 0,
    'lastLocalTick': 0,
  };
}

/// 记录桌面原生调用并可注入快捷键失败。
class FakeBridge implements DesktopBridge {
  /// 按顺序记录的方法名。
  final calls = <String>[];

  /// 最近一次方法参数。
  final arguments = <String, JsonMap>{};

  /// 模拟快捷键注册失败。
  bool failPrepare = false;

  /// 模拟快捷键提交失败。
  bool failCommit = false;

  /// 桌面能力快照。
  JsonMap desktop = {
    'materialSupported': true,
    'actualMaterial': 'mica',
    'reduceTransparency': false,
    'reduceMotion': false,
    'nativeTopBar': true,
  };

  /// 模拟受控原生方法。
  @override
  Future<dynamic> call(String method, [JsonMap args = const {}]) async {
    calls.add(method);
    arguments[method] = Map<String, dynamic>.of(args);
    switch (method) {
      case 'initialize':
        return null;
      case 'desktop.apply':
        return Map<String, dynamic>.of(desktop);
      case 'desktop.shortcut.prepare':
        if (failPrepare) {
          throw const ZClipException('shortcut', '模拟快捷键冲突');
        }
        return {'ticket': 'ticket-1'};
      case 'desktop.shortcut.commit':
        if (failCommit) {
          throw const ZClipException('shortcut', '模拟提交失败');
        }
        return null;
      case 'desktop.quit':
        return null;
      default:
        return null;
    }
  }
}
