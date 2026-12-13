import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

/// 跨边界使用的 JSON 对象。
typedef JsonMap = Map<String, dynamic>;

/// 产生不包含业务内容的随机标识。
String newId() {
  final random = Random.secure();
  return List.generate(
    16,
    (_) => random.nextInt(256),
  ).map((value) => value.toRadixString(16).padLeft(2, '0')).join();
}

/// 64 位无符号整数掩码，用于精确复现旧版 Apple Foundation 超 UInt64 数字串回绕比较。
final BigInt _u64Mask = (BigInt.one << 64) - BigInt.one;
final BigInt _bigTen = BigInt.from(10);

/// 按 UTF-8 字节字典序比较两个键，与 macOS Swift 及 Windows C++ 规范编码保持逐字节一致。
int _compareUtf8Keys(String a, String b) {
  final left = utf8.encode(a);
  final right = utf8.encode(b);
  final length = left.length < right.length ? left.length : right.length;
  for (var i = 0; i < length; i++) {
    final diff = left[i] - right[i];
    if (diff != 0) return diff;
  }
  return left.length - right.length;
}

/// 比较两段连续 ASCII 数字串：18 位内走零分配整数，超长串按无符号 64 位回绕匹配 Foundation。
int _compareNumericRun(
  List<int> a,
  int startA,
  int endA,
  List<int> b,
  int startB,
  int endB,
) {
  if (endA - startA <= 18 && endB - startB <= 18) {
    var va = 0;
    for (var k = startA; k < endA; k++) {
      va = va * 10 + (a[k] - 0x30);
    }
    var vb = 0;
    for (var k = startB; k < endB; k++) {
      vb = vb * 10 + (b[k] - 0x30);
    }
    return va.compareTo(vb);
  }
  var va = BigInt.zero;
  for (var k = startA; k < endA; k++) {
    va = (va * _bigTen + BigInt.from(a[k] - 0x30)) & _u64Mask;
  }
  var vb = BigInt.zero;
  for (var k = startB; k < endB; k++) {
    vb = (vb * _bigTen + BigInt.from(b[k] - 0x30)) & _u64Mask;
  }
  return va.compareTo(vb);
}

/// 按旧版 Apple Foundation 数字键规则比较两个键，仅用于历史多目标信封验签。
int _compareAppleNumeric(String lhs, String rhs) {
  final a = utf8.encode(lhs);
  final b = utf8.encode(rhs);
  var i = 0;
  var j = 0;
  while (i < a.length && j < b.length) {
    final ca = a[i];
    final cb = b[j];
    final da = ca >= 0x30 && ca <= 0x39;
    final db = cb >= 0x30 && cb <= 0x39;
    if (da && db) {
      final startA = i;
      while (i < a.length && a[i] >= 0x30 && a[i] <= 0x39) {
        i++;
      }
      final startB = j;
      while (j < b.length && b[j] >= 0x30 && b[j] <= 0x39) {
        j++;
      }
      final cmp = _compareNumericRun(a, startA, i, b, startB, j);
      if (cmp != 0) return cmp;
      continue;
    }
    if (ca != cb) return ca - cb;
    i++;
    j++;
  }
  if (i != a.length || j != b.length) return i == a.length ? -1 : 1;
  return _compareUtf8Keys(lhs, rhs);
}

/// 递归排列对象键并拒绝浮点数与非字符串键，供规范编码与历史验签复用。
Object? _canonicalValue(Object? item) {
  if (item is Map) {
    final keys = item.keys.cast<String>().toList()..sort(_compareUtf8Keys);
    return {for (final key in keys) key: _canonicalValue(item[key])};
  }
  if (item is List) return item.map(_canonicalValue).toList();
  if (item is double) throw const FormatException('协议不接受浮点数');
  return item;
}

/// 将对象编码为键按 UTF-8 字节字典序稳定排列、仅包含 JSON 值的签名字节。
Uint8List canonicalBytes(Object? value) =>
    utf8.encode(jsonEncode(_canonicalValue(value)));

/// 为旧版 macOS `JSONSerialization.sortedKeys` 签发的历史多目标信封生成精确验签字节；
/// 严格要求五字段信封结构，且仅当 `keys` 旧排序与规范 UTF-8 顺序不同时分配并输出字节。
Uint8List? legacyAppleEnvelopeBytes(JsonMap signedEnvelope) {
  if (signedEnvelope.length != 5) return null;
  final body = signedEnvelope['body'];
  final ephemeral = signedEnvelope['ephemeral'];
  final header = signedEnvelope['header'];
  final headerBytes = signedEnvelope['headerBytes'];
  final keysRaw = signedEnvelope['keys'];
  if (body is! String ||
      ephemeral is! String ||
      header is! Map ||
      headerBytes is! String ||
      keysRaw is! Map) {
    return null;
  }
  final keys = <String, String>{};
  for (final entry in keysRaw.entries) {
    if (entry.key is! String || entry.value is! String) return null;
    keys[entry.key as String] = entry.value as String;
  }
  if (keys.length <= 1) return null;
  final canonicalKeys = keys.keys.toList()..sort(_compareUtf8Keys);
  final legacyKeys = keys.keys.toList()..sort(_compareAppleNumeric);
  var differs = false;
  for (var i = 0; i < canonicalKeys.length; i++) {
    if (canonicalKeys[i] != legacyKeys[i]) {
      differs = true;
      break;
    }
  }
  if (!differs) return null;
  // 按 LinkedHashMap 插入顺序直接一次编码，避免大图片 Base64 经过 StringBuffer 重复拷贝。
  final orderedEnvelope = <String, dynamic>{
    'body': body,
    'ephemeral': ephemeral,
    'header': _canonicalValue(header),
    'headerBytes': headerBytes,
    'keys': <String, String>{for (final key in legacyKeys) key: keys[key]!},
  };
  return utf8.encode(jsonEncode(orderedEnvelope));
}

/// 内容类别，不承载平台或设备权限。
enum ContentKind {
  /// 纯文本内容。
  text,

  /// 完整网页链接。
  link,

  /// PNG 图片。
  image,
}

/// 可向用户安全展示的业务错误，不包含剪贴板正文。
class ZClipException implements Exception {
  /// 使用稳定错误码和中文说明创建错误。
  const ZClipException(this.code, this.message);

  /// 错误类别。
  final String code;

  /// 不包含敏感内容的用户说明。
  final String message;

  /// 返回经过控制的中文说明。
  @override
  String toString() => message;
}

/// 已标准化的剪贴板内容。
class ClipboardContent {
  /// 创建文本或图片载荷。
  const ClipboardContent({required this.kind, this.text = '', this.png});

  /// 从平台或存储对象读取载荷。
  factory ClipboardContent.fromMap(JsonMap map) => ClipboardContent(
    kind: ContentKind.values.byName(map['kind'] as String),
    text: map['text'] as String? ?? '',
    png: map['png'] == null ? null : base64Decode(map['png'] as String),
  );

  /// 载荷类别。
  final ContentKind kind;

  /// 原始文本，保留空白和换行。
  final String text;

  /// 完整 PNG 编码。
  final Uint8List? png;

  /// 标准化后的字节数。
  int get byteLength =>
      kind == ContentKind.image ? png?.length ?? 0 : utf8.encode(text).length;

  /// 用于本机列表的标题。
  String get title => kind == ContentKind.image
      ? '图片'
      : text.trim().split('\n').first.charactersSafe(64);

  /// 本机预览摘要，不允许写入日志或网络元信息。
  String get preview =>
      kind == ContentKind.image ? 'PNG 图片' : text.charactersSafe(180);

  /// 按配置校验内容，链接只接受完整网页地址；单条超过历史总上限同样拒绝接纳。
  void validate(CapacityPolicy policy) {
    if (kind == ContentKind.image) {
      if (png == null ||
          png!.length < 8 ||
          base64Encode(png!.sublist(0, 8)) != 'iVBORw0KGgo=') {
        throw const ZClipException('image', '图片不是有效的 PNG 内容');
      }
      if (byteLength > policy.imageBytes) {
        throw const ZClipException('size', '图片超过当前大小限制');
      }
      if (byteLength > policy.historyBytes) {
        throw const ZClipException('size', '图片超过当前历史容量上限');
      }
    } else {
      if (text.trim().isEmpty) throw const ZClipException('empty', '请输入内容');
      if (byteLength > policy.textBytes) {
        throw const ZClipException('size', '文本超过当前大小限制');
      }
      if (byteLength > policy.historyBytes) {
        throw const ZClipException('size', '文本超过当前历史容量上限');
      }
      if (kind == ContentKind.link) {
        final uri = Uri.tryParse(text.trim());
        if (uri == null ||
            !['http', 'https'].contains(uri.scheme) ||
            uri.host.isEmpty) {
          throw const ZClipException('link', '请输入完整的 HTTP 或 HTTPS 链接');
        }
      }
    }
  }

  /// 转为需要加密保护的完整对象。
  JsonMap toMap() => {
    'kind': kind.name,
    if (kind != ContentKind.image) 'text': text,
    if (png != null) 'png': base64Encode(png!),
  };
}

/// 避免在 UTF-16 代理对中间截断文字。
extension SafeExcerpt on String {
  /// 按 Unicode 码点截取摘要。
  String charactersSafe(int limit) => String.fromCharCodes(runes.take(limit));
}

/// 本机历史与发送队列的有界容量设置。
class CapacityPolicy {
  /// 创建首版容量默认值。
  const CapacityPolicy({
    this.historyDays = 30,
    this.historyCount = 5000,
    this.historyBytes = 1024 * 1024 * 1024,
    this.queueDays = 7,
    this.queueCount = 1000,
    this.queueBytes = 512 * 1024 * 1024,
    this.textBytes = 1024 * 1024,
    this.imageBytes = 20 * 1024 * 1024,
  });

  /// 从已保存配置恢复，并拒绝无界或无效参数。
  factory CapacityPolicy.fromMap(JsonMap map) {
    final defaults = const CapacityPolicy().toMap();
    final values = <String, int>{};
    for (final entry in defaults.entries) {
      final value = map[entry.key] ?? entry.value;
      if (value is! int || value <= 0 || value > 0x1fffffffffffff) {
        throw const ZClipException('capacity', '容量设置必须是正整数');
      }
      values[entry.key] = value;
    }
    // 为有界分帧保留签名、逐目标封装及 JSON 编码空间。
    if (values['textBytes']! > 4 * 1024 * 1024 ||
        values['imageBytes']! > 24 * 1024 * 1024) {
      throw const ZClipException('capacity', '单条文本最多 4MB，图片最多 24MB');
    }
    return CapacityPolicy(
      historyDays: values['historyDays']!,
      historyCount: values['historyCount']!,
      historyBytes: values['historyBytes']!,
      queueDays: values['queueDays']!,
      queueCount: values['queueCount']!,
      queueBytes: values['queueBytes']!,
      textBytes: values['textBytes']!,
      imageBytes: values['imageBytes']!,
    );
  }

  /// 历史保留天数。
  final int historyDays;

  /// 历史最大条数。
  final int historyCount;

  /// 历史最大逻辑字节数。
  final int historyBytes;

  /// 待发有效天数。
  final int queueDays;

  /// 待发最大事件数。
  final int queueCount;

  /// 待发最大逻辑字节数。
  final int queueBytes;

  /// 单条文本最大字节数。
  final int textBytes;

  /// 单张图片最大字节数。
  final int imageBytes;

  /// 转为可持久化配置。
  JsonMap toMap() => {
    'historyDays': historyDays,
    'historyCount': historyCount,
    'historyBytes': historyBytes,
    'queueDays': queueDays,
    'queueCount': queueCount,
    'queueBytes': queueBytes,
    'textBytes': textBytes,
    'imageBytes': imageBytes,
  };
}

/// 同一事务内的存储变更。
class StoreMutation {
  /// 创建写入或删除操作；空值表示删除。
  const StoreMutation(this.collection, this.id, this.value);

  /// 数据所属业务集合。
  final String collection;

  /// 业务标识。
  final String id;

  /// 完整对象，交给平台加密保存。
  final JsonMap? value;

  /// 转换为原生事务参数。
  JsonMap toMap() => {'collection': collection, 'id': id, 'value': value};
}
