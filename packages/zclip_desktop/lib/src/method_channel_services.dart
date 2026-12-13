import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:zclip_core/zclip_core.dart';

import 'desktop_controller.dart';

/// 通过受控方法通道访问主引擎原生能力，并复用一条事件订阅。
class MethodChannelDesktopServices
    implements
        LocalStore,
        CryptoProvider,
        Transport,
        PlatformAdapter,
        DesktopBridge {
  /// 使用原生方法通道、事件通道及错误前缀创建桥接。
  MethodChannelDesktopServices({
    String nativeChannel = 'zclip/native',
    String eventsChannel = 'zclip/events',
    this.errorPrefix = '',
  }) : _channel = MethodChannel(nativeChannel) {
    _events = EventChannel(eventsChannel)
        .receiveBroadcastStream()
        .map((event) => Map<String, dynamic>.from(event as Map))
        .asBroadcastStream();
  }

  final MethodChannel _channel;

  /// 错误信息前缀，用于区分不同原生实现。
  final String errorPrefix;
  late final Stream<JsonMap> _events;

  /// 原生剪贴板、网络和窗口命令。
  @override
  Stream<JsonMap> get events => _events;

  /// 调用受控原生方法；平台错误转换为不含敏感信息的业务错误。
  @override
  Future<dynamic> call(String method, [JsonMap arguments = const {}]) async {
    try {
      return await _channel.invokeMethod<dynamic>(method, arguments);
    } on PlatformException catch (error) {
      throw ZClipException(error.code, error.message ?? '$errorPrefix系统能力操作失败');
    } on MissingPluginException {
      throw ZClipException('native', '$errorPrefix系统能力尚未就绪');
    }
  }

  /// 读取加密保存的完整对象。
  @override
  Future<JsonMap?> get(String collection, String id) async {
    final value = await call('store.get', {'collection': collection, 'id': id});
    return value == null ? null : Map<String, dynamic>.from(value as Map);
  }

  /// 查询分页摘要；正文搜索、类型筛选与游标续扫由原生后台执行。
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
    final rows = await call('store.list', {
      'collection': collection,
      'offset': offset,
      'limit': limit,
      'query': query,
      if (kind != null && kind.isNotEmpty) 'kind': kind,
      'beforeCreated': ?beforeCreated,
      if (beforeId != null && beforeId.isNotEmpty) 'beforeId': beforeId,
      if (scope != null && scope.isNotEmpty) 'scope': scope,
    }) as List;
    return rows.map((row) => Map<String, dynamic>.from(row as Map)).toList();
  }

  /// 将全部变更交给原生短事务处理。
  @override
  Future<void> commit(List<StoreMutation> mutations) async {
    await call('store.commit', {
      'mutations': mutations.map((mutation) => mutation.toMap()).toList(),
    });
  }

  /// 获取本机公开身份，应用密钥文件不可用时直接失败。
  @override
  Future<JsonMap> identity() async =>
      Map<String, dynamic>.from(await call('crypto.identity') as Map);

  /// 首次生成独立管理密钥。
  @override
  Future<String> createAdminKey(String groupId) async =>
      await call('crypto.admin', {'groupId': groupId}) as String;

  /// 使用指定身份对字节签名。
  @override
  Future<String> sign(Uint8List bytes, {String? groupId}) async => await call(
    'crypto.sign',
    {'bytes': base64Encode(bytes), 'groupId': groupId},
  ) as String;

  /// 验证不可信输入的签名。
  @override
  Future<bool> verify(
    Uint8List bytes,
    String signature,
    String publicKey,
  ) async => await call('crypto.verify', {
    'bytes': base64Encode(bytes),
    'signature': signature,
    'publicKey': publicKey,
  }) as bool;

  /// 一次加密内容，并对每个目标封装独立的密钥访问资料。
  @override
  Future<JsonMap> seal(
    JsonMap header,
    Uint8List plaintext,
    List<JsonMap> recipients,
  ) async => Map<String, dynamic>.from(
    await call('crypto.seal', {
      'header': header,
      'headerBytes': base64Encode(canonicalBytes(header)),
      'plaintext': base64Encode(plaintext),
      'recipients': recipients,
    }) as Map,
  );

  /// 使用本机私钥解封已验签的目标内容。
  @override
  Future<Uint8List> open(
    JsonMap envelope,
    String sourceSigningKey,
    String ownId,
  ) async => base64Decode(
    await call('crypto.open', {
      'envelope': envelope,
      'sourceKey': sourceSigningKey,
      'ownId': ownId,
    }) as String,
  );

  /// 应用已验证成员证书绑定和限时配对状态。
  @override
  Future<void> configure(JsonMap configuration) async {
    await call('network.configure', configuration);
  }

  /// 连接指定候选，配对模式不影响其他连接。
  @override
  Future<void> connect(String candidateId, {bool pairing = false}) async {
    await call('network.connect', {'id': candidateId, 'pairing': pairing});
  }

  /// 发送已受保护的协议消息。
  @override
  Future<void> send(String connectionId, JsonMap message) async {
    await call('network.send', {'id': connectionId, 'message': message});
  }

  /// 取得本次实际 TLS 会话的安全核对码。
  @override
  Future<String> pairingCode(String connectionId, Uint8List transcript) async =>
      await call('network.code', {
        'id': connectionId,
        'transcript': base64Encode(transcript),
      }) as String;

  /// 关闭对应连接。
  @override
  Future<void> disconnect(String connectionId) async {
    await call('network.disconnect', {'id': connectionId});
  }

  /// 关闭网络服务。
  @override
  Future<void> stop() async {
    await call('network.stop');
  }

  /// 开关采集并建立变化编号基线。
  @override
  Future<JsonMap> setCaptureEnabled(
    bool enabled, {
    bool captureCurrent = false,
    CapacityPolicy? policy,
  }) async => Map<String, dynamic>.from(
    await call('clipboard.capture', {
      'enabled': enabled,
      'captureCurrent': captureCurrent,
      if (policy != null) 'capacity': policy.toMap(),
    }) as Map,
  );

  /// 使用真实剪贴板回执，并在自动写入时原子核对变化编号。
  @override
  Future<bool> writeClipboard(
    ClipboardContent content, {
    int? expectedChangeCount,
  }) async => await call('clipboard.write', {
    'content': content.toMap(),
    'expectedChangeCount': expectedChangeCount,
  }) as bool;

  /// 获取原生单调时钟及最近本机操作。
  @override
  Future<JsonMap> clipboardClock() async =>
      Map<String, dynamic>.from(await call('clipboard.clock') as Map);
}
