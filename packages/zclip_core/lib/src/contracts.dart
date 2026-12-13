import 'dart:typed_data';

import 'models.dart';

/// 本地加密存储边界；实现不得将敏感字段明文落盘。
abstract interface class LocalStore {
  /// 读取单条完整记录。
  Future<JsonMap?> get(String collection, String id);

  /// 分页查询；历史摘要必须移除完整载荷，支持类型过滤、游标续扫和按作用域取消旧查询。
  Future<List<JsonMap>> list(
    String collection, {
    int offset = 0,
    int limit = 10000,
    String query = '',
    String? kind,
    int? beforeCreated,
    String? beforeId,
    String? scope,
  });

  /// 原子提交全部变更，失败时整体回滚。
  Future<void> commit(List<StoreMutation> mutations);
}

/// 密码服务边界；私钥由实现持有。
abstract interface class CryptoProvider {
  /// 读取设备公开身份，不返回私钥。
  Future<JsonMap> identity();

  /// 为新同步组建立独立管理身份。
  Future<String> createAdminKey(String groupId);

  /// 对原始字节签名。
  Future<String> sign(Uint8List bytes, {String? groupId});

  /// 校验公钥对应的签名。
  Future<bool> verify(Uint8List bytes, String signature, String publicKey);

  /// 单次加密内容并为每个目标封装内容密钥。
  Future<JsonMap> seal(
    JsonMap header,
    Uint8List plaintext,
    List<JsonMap> recipients,
  );

  /// 在验证发送方和目标绑定后解开内容。
  Future<Uint8List> open(
    JsonMap envelope,
    String sourceSigningKey,
    String ownId,
  );
}

/// 局域网连接与身份绑定边界。
abstract interface class Transport {
  /// 候选、连接、消息与受控错误事件。
  Stream<JsonMap> get events;

  /// 启动发现并应用已验证成员的 TLS 公钥绑定。
  Future<void> configure(JsonMap configuration);

  /// 连接已发现候选；配对模式仅作用于本次连接。
  Future<void> connect(String candidateId, {bool pairing = false});

  /// 发送消息；只对已认证目标允许内容投递。
  Future<void> send(String connectionId, JsonMap message);

  /// 获取绑定实际 TLS 会话和双方资料的核对码。
  Future<String> pairingCode(String connectionId, Uint8List transcript);

  /// 关闭连接。
  Future<void> disconnect(String connectionId);

  /// 结束全部发现与连接。
  Future<void> stop();
}

/// 剪贴板及系统生命周期边界。
abstract interface class PlatformAdapter {
  /// 原生剪贴板和应用生命周期事件。
  Stream<JsonMap> get events;

  /// 切换采集并返回操作基线；仅初始化允许读取当前内容。
  Future<JsonMap> setCaptureEnabled(
    bool enabled, {
    bool captureCurrent = false,
    CapacityPolicy? policy,
  });

  /// 原子核对变化编号并写入；返回真实写入结果。
  Future<bool> writeClipboard(
    ClipboardContent content, {
    int? expectedChangeCount,
  });

  /// 读取系统单调时间和当前剪贴板变化编号。
  Future<JsonMap> clipboardClock();
}
