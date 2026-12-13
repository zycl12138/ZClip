import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:zclip_core/zclip_core.dart';

/// 单元测试共享的虚拟时钟，不依赖真实等待或系统时间。
class FakeClock {
  /// 单调时间，单位毫秒。
  int tick = 100000;

  /// 转换为固定基点墙上时间。
  DateTime now() => DateTime.utc(2026, 1, 1).add(Duration(milliseconds: tick));
}

/// 深复制测试对象，避免测试替身共享引用掩盖事务错误。
JsonMap clone(JsonMap map) =>
    Map<String, dynamic>.from(jsonDecode(jsonEncode(map)) as Map);

/// 不连接 SQLite 的内存事务仓储。
class FakeStore implements LocalStore {
  /// 绑定测试时钟。
  FakeStore(this.clock);

  /// 共享虚拟时钟。
  final FakeClock clock;

  /// 模拟持久数据。
  final values = <String, JsonMap>{};

  /// 下一次提交模拟磁盘失败。
  bool failNext = false;

  /// 下一次读取模拟磁盘失败。
  bool failNextGet = false;

  /// 已提交事务次数，供空闲巡检断言使用。
  int commitCalls = 0;

  /// 读取独立对象副本。
  @override
  Future<JsonMap?> get(String collection, String id) async {
    if (failNextGet) {
      failNextGet = false;
      throw const ZClipException('storage', '模拟读取存储失败');
    }
    final value = values['$collection|$id'];
    return value == null ? null : clone(value);
  }

  /// 模拟原生摘要与有界搜索，支持类型过滤、游标续扫和旧记录兼容，所有数据均为测试构造。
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
              final row = clone(entry.value);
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
      if (collection == 'envelopes') {
        result.add(<String, dynamic>{'id': row['id'] ?? row['header']['id']});
      } else {
        result.add(row);
      }
      if (result.length == limit) break;
    }
    return result;
  }

  /// 先验证后原子替换，不访问任何数据库。
  @override
  Future<void> commit(List<StoreMutation> mutations) async {
    if (failNext) {
      failNext = false;
      throw const ZClipException('storage', '模拟存储失败');
    }
    commitCalls++;
    for (final change in mutations) {
      final key = '${change.collection}|${change.id}';
      if (change.value == null) {
        values.remove(key);
      } else {
        values[key] = clone(change.value!);
      }
    }
    clock.tick += 10;
  }
}

/// 仅用于状态机测试的可验证标记，不作为任何生产密码实现。
class FakeCrypto implements CryptoProvider {
  /// 创建固定模拟身份。
  FakeCrypto(this.id);

  /// 测试设备标识。
  final String id;

  /// 模拟已生成管理身份。
  final admins = <String, String>{};

  /// 累计签名调用次数，供断言校验失败时绝不触发重签。
  int signCalls = 0;

  /// 模拟读取本机密钥失败。
  ZClipException? identityError;

  /// 返回纯模拟公钥和证书标识。
  @override
  Future<JsonMap> identity() async {
    if (identityError != null) throw identityError!;
    return {
      'id': id,
      'signingKey': 'sign:$id',
      'exchangeKey': 'exchange:$id',
      'tlsPin': 'tls:$id',
    };
  }

  /// 为测试组分配管理标记。
  @override
  Future<String> createAdminKey(String groupId) async =>
      admins[groupId] = 'admin:$groupId';

  /// 生成只适用于测试替身的字节绑定标记。
  @override
  Future<String> sign(Uint8List bytes, {String? groupId}) async {
    signCalls++;
    return '${groupId == null ? 'sign:$id' : admins[groupId]}:${base64Encode(bytes)}';
  }

  /// 核对测试标记，允许模拟篡改和伪造回执。
  @override
  Future<bool> verify(
    Uint8List bytes,
    String signature,
    String publicKey,
  ) async => signature == '$publicKey:${base64Encode(bytes)}';

  /// 保存与生产一致的五字段模拟信封；真实加密由独立原生向量测试验证。
  @override
  Future<JsonMap> seal(
    JsonMap header,
    Uint8List plaintext,
    List<JsonMap> recipients,
  ) async {
    final copiedHeader = clone(header);
    final envelope = <String, dynamic>{
      'header': copiedHeader,
      'headerBytes': base64Encode(canonicalBytes(copiedHeader)),
      'body': base64Encode(plaintext),
      'ephemeral': 'ephemeral:$id',
      'keys': {
        for (final recipient in recipients)
          recipient['id'] as String: 'wrap:${recipient['id']}',
      },
    };
    return {...envelope, 'signature': await sign(canonicalBytes(envelope))};
  }

  /// 模拟完整信封验签、头字节校验与目标键绑定。
  @override
  Future<Uint8List> open(
    JsonMap envelope,
    String sourceSigningKey,
    String ownId,
  ) async {
    final signed = {...envelope}..remove('signature');
    final keys = envelope['keys'];
    final header = envelope['header'];
    if (header is! Map ||
        keys is! Map ||
        envelope['headerBytes'] !=
            base64Encode(canonicalBytes(Map<String, dynamic>.from(header))) ||
        !await verify(
          canonicalBytes(signed),
          envelope['signature'] as String,
          sourceSigningKey,
        ) ||
        !(header['targets'] as List).contains(ownId) ||
        keys[ownId] is! String) {
      throw const ZClipException('security', '模拟完整性校验失败');
    }
    return base64Decode(envelope['body'] as String);
  }
}

/// 不访问系统剪贴板的能力替身。
class FakePlatform implements PlatformAdapter {
  /// 使用共享虚拟时间。
  FakePlatform(this.clock);

  /// 虚拟时间。
  final FakeClock clock;
  final _events = StreamController<JsonMap>.broadcast();

  /// 统计监听配置调用，验证外观设置不干扰采集。
  int captureCalls = 0;

  /// 当前模拟剪贴板编号。
  int changeCount = 0;

  /// 当前模拟内容和来源标记，不访问系统剪贴板。
  JsonMap? current;
  bool ownContent = false;
  String boot = 'test-boot';

  /// 最近本机明确操作时间。
  int lastLocalTick = 0;

  /// 实际模拟写入次数。
  int writes = 0;

  /// 是否允许捕获。
  bool capturing = false;

  /// 是否模拟系统拒绝写入。
  bool rejectWrites = false;

  /// 返回内存事件源。
  @override
  Stream<JsonMap> get events => _events.stream;

  /// 切换采集能力，不导入之前内容。
  @override
  Future<JsonMap> setCaptureEnabled(
    bool enabled, {
    bool captureCurrent = false,
    CapacityPolicy? policy,
  }) async {
    captureCalls++;
    capturing = enabled;
    if (enabled && captureCurrent && current != null && !ownContent) {
      _events.add({
        'type': 'clipboard',
        'tick': clock.tick,
        'operation': {'boot': boot, 'count': changeCount},
        'reason': 'startup',
        'content': current,
      });
    }
    return {
      'operation': {'boot': boot, 'count': changeCount},
    };
  }

  /// 模拟外部应用产生一次明确复制。
  void externalCopy(String text) {
    changeCount++;
    current = {'kind': 'text', 'text': text};
    ownContent = false;
    clock.tick += 30;
    lastLocalTick = clock.tick;
    if (capturing) {
      _events.add({
        'type': 'clipboard',
        'operation': {'boot': boot, 'count': changeCount},
        'reason': 'change',
        'tick': clock.tick,
        'content': {'kind': 'text', 'text': text},
      });
    }
  }

  /// 模拟原子变化编号校验和真实成功回执。
  @override
  Future<bool> writeClipboard(
    ClipboardContent content, {
    int? expectedChangeCount,
  }) async {
    if (rejectWrites ||
        (expectedChangeCount != null && expectedChangeCount != changeCount)) {
      return false;
    }
    writes++;
    current = content.toMap();
    ownContent = true;
    changeCount++;
    if (expectedChangeCount == null) lastLocalTick = clock.tick;
    return true;
  }

  /// 读取单调时钟的次数，供空闲巡检断言使用。
  int clockCalls = 0;

  /// 返回虚拟单调时间，不读取系统资源。
  @override
  Future<JsonMap> clipboardClock() async {
    clockCalls++;
    return {
      'tick': clock.tick,
      'changeCount': changeCount,
      'lastLocalTick': lastLocalTick,
    };
  }
}

/// 完全内存的双向传输，不创建端口或访问网络。
class FakeTransport implements Transport {
  /// 将本机注册到测试网络。
  FakeTransport(this.id, this.clock, this.network) {
    network[id] = this;
  }

  /// 本机标识。
  final String id;

  /// 共享虚拟时钟。
  final FakeClock clock;

  /// 模拟网络节点表。
  final Map<String, FakeTransport> network;
  final _events = StreamController<JsonMap>.broadcast();

  /// 模拟连接映射。
  final peers = <String, FakeTransport>{};

  /// 捕获测试发送对象。
  final sent = <JsonMap>[];

  /// 模拟确认丢失。
  bool dropReceipts = false;

  /// 模拟发送与连接断开之间的竞争。
  bool failContentOnce = false;

  /// 模拟指定消息类型发送阶段触发一次网络断开。
  String? failSendTypeOnce;

  /// 模拟指定消息类型发出后在网络上丢弃（不抛本机错误，但对端未收到）。
  String? dropSendTypeOnce;

  /// 模拟指定连接已失效，发送时抛出网络错误。
  final failSendConnections = <String>{};

  /// 模拟网络配置失败；非空时 `configure` 抛出该错误。
  ZClipException? configureError;

  /// 模拟旧端行为：发送 `hello` 前移除新能力声明并保持旧签名。
  bool legacyHello = false;

  /// 配置调用次数，不实际访问网络。
  int configureCalls = 0;

  /// 最近下发的配置，用于验证首次启动不请求网络。
  JsonMap configuration = {};

  /// 返回内存事件。
  @override
  Stream<JsonMap> get events => _events.stream;

  /// 向本机注入模拟网络事件，供协议边界测试使用。
  void emitEvent(JsonMap event) => _events.add(clone(event));

  /// 配置不产生真实发现或网络请求。
  @override
  Future<void> configure(JsonMap configuration) async {
    configureCalls++;
    if (configureError != null) throw configureError!;
    this.configuration = clone(configuration);
  }

  /// 同时向两端发布已完成的模拟 TLS 连接。
  @override
  Future<void> connect(String candidateId, {bool pairing = false}) async {
    final other = network[candidateId]!;
    final connection = ([id, candidateId]..sort()).join('-');
    peers[connection] = other;
    other.peers[connection] = this;
    _events.add({
      'type': 'connected',
      'id': connection,
      'pin': 'tls:$candidateId',
    });
    other._events.add({
      'type': 'connected',
      'id': connection,
      'pin': 'tls:$id',
    });
  }

  /// 按顺序递送独立的消息副本；向已断开连接发送与原生一致抛出 network。
  @override
  Future<void> send(String connectionId, JsonMap message) async {
    if (failContentOnce && message['type'] == 'content') {
      failContentOnce = false;
      throw const ZClipException('network', '模拟网络断开');
    }
    if (failSendTypeOnce != null && message['type'] == failSendTypeOnce) {
      failSendTypeOnce = null;
      throw const ZClipException('network', '模拟发送阶段网络断开');
    }
    if (failSendConnections.contains(connectionId)) {
      throw const ZClipException('network', '模拟连接已失效');
    }
    final peer = peers[connectionId];
    if (peer == null) {
      throw const ZClipException('network', '局域网连接暂不可用');
    }
    final outbound = clone(message);
    if (legacyHello && outbound['type'] == 'hello') {
      final body = Map<String, dynamic>.from(outbound['body'] as Map)
        ..remove('capabilities');
      outbound['body'] = body;
      outbound['signature'] = 'sign:$id:${base64Encode(canonicalBytes(body))}';
    }
    sent.add(clone(outbound));
    if (dropSendTypeOnce != null && outbound['type'] == dropSendTypeOnce) {
      dropSendTypeOnce = null;
      return;
    }
    if (outbound['type'] == 'receipt' && dropReceipts) return;
    clock.tick += 5;
    peer._events.add({
      'type': 'message',
      'id': connectionId,
      'message': outbound,
    });
  }

  /// 返回仅用于配对状态机的固定模拟码。
  @override
  Future<String> pairingCode(String connectionId, Uint8List transcript) async =>
      'ABCD 1234 EFGH';

  /// 模拟双方断开连接；已关闭连接重复调用保持幂等。
  @override
  Future<void> disconnect(String connectionId) async {
    final other = peers.remove(connectionId);
    if (other == null) return;
    _events.add({'type': 'disconnected', 'id': connectionId});
    other.peers.remove(connectionId);
    other._events.add({'type': 'disconnected', 'id': connectionId});
  }

  /// 关闭模拟连接。
  @override
  Future<void> stop() async {
    for (final connection in peers.keys.toList()) {
      await disconnect(connection);
    }
  }
}

/// 一台不使用任何真实系统资源的测试设备。
class TestNode {
  /// 装配手写测试替身。
  TestNode(
    String id,
    FakeClock clock,
    Map<String, FakeTransport> network, {
    this.maintenanceInterval = const Duration(seconds: 5),
  }) {
    store = FakeStore(clock);
    crypto = FakeCrypto(id);
    platform = FakePlatform(clock);
    transport = FakeTransport(id, clock, network);
    engine = SyncEngine(
      store: store,
      crypto: crypto,
      transport: transport,
      platform: platform,
      now: clock.now,
      maintenanceInterval: maintenanceInterval,
    );
  }

  /// 巡检周期，默认与生产一致，可按用例缩短验证定时器行为。
  final Duration maintenanceInterval;

  /// 使用同一内存持久资料模拟重启，不查询数据库。
  Future<void> restart() async {
    final previous = engine;
    await previous.close();
    engine = SyncEngine(
      store: store,
      crypto: crypto,
      transport: transport,
      platform: platform,
      now: previous.now,
      maintenanceInterval: maintenanceInterval,
    );
    await engine.initialize();
    await settle();
  }

  /// 测试仓储。
  late final FakeStore store;

  /// 测试密码替身。
  late final FakeCrypto crypto;

  /// 测试剪贴板。
  late final FakePlatform platform;

  /// 测试传输。
  late final FakeTransport transport;

  /// 被测真实业务核心。
  late SyncEngine engine;
}

/// 等待异步状态链处理完成，超时由断言反馈。
Future<void> settle([bool Function()? complete]) async {
  for (var i = 0; i < 120; i++) {
    await Future<void>.delayed(const Duration(milliseconds: 1));
    if (complete != null && complete()) return;
  }
}

/// 执行真实配对状态机，只有密码和外部能力使用替身。
Future<void> pair(TestNode a, TestNode b) async {
  await a.engine.createGroup('管理 Mac');
  await a.engine.allowPairing(true);
  await b.engine.join('a', '成员 Mac');
  await settle(
    () => a.engine.pairings.isNotEmpty && b.engine.pairings.isNotEmpty,
  );
  await a.engine.confirmPairing('a-b');
  await b.engine.confirmPairing('a-b');
  await settle(
    () =>
        b.engine.group != null &&
        a.engine.connections.any((c) => c['authorized'] == true) &&
        b.engine.connections.any((c) => c['authorized'] == true),
  );
  await settle();
}
