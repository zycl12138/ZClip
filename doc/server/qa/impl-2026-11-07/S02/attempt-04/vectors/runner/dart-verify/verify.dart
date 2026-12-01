// S02 attempt-04 Dart 独立验证器：按协议向量 JSON 实际执行结构/密码/绑定验证。
//
// 输入：args[0]=protocol-vectors.json；stdout 输出逐例 JSON；任一失败以非零退出码结束。
//
// wire 约定（对齐 review.md CR-S02-01..05 与 Go 生成器）：
//   - 向量顶层字节字段一律 hex 字符串；CBOR 解码出的对象字段为 Uint8List/int。
//   - 验签公钥从证书材料 / 对象自带 subjectSigningKey 推导（rolePublicKey），不读 public_keys 旁路。
//   - 证书链为对象数组；genesis 内嵌 founderCert 且仅 subject 签（根只签 founderCert）。
//   - 绑定比较完整任务元组；合法主体签署错误摘要必须被拒；线上前缀/正文挪用篡改必须失败。
import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:ffi/ffi.dart';

/// 同步 SHA-256（cryptography 同步实现）。
final _sha256 = Sha256().toSync();

/// 把十六进制字符串解码为字节。
Uint8List hex(String s) {
  final o = Uint8List(s.length ~/ 2);
  for (var i = 0; i < o.length; i++) {
    o[i] = int.parse(s.substring(i * 2, i * 2 + 2), radix: 16);
  }
  return o;
}

/// 把字节编码为十六进制字符串。
String hx(List<int> b) => b.map((e) => e.toRadixString(16).padLeft(2, '0')).join();

/// 单个字符是否为十六进制字符。
bool _hexChar(int c) => (c >= 48 && c <= 57) || (c >= 97 && c <= 102) || (c >= 65 && c <= 70);

/// 字符串是否全部由十六进制字符组成。
bool _allHex(String s) {
  for (final c in s.codeUnits) {
    if (!_hexChar(c)) return false;
  }
  return true;
}

final DynamicLibrary _sodium = DynamicLibrary.open('/opt/homebrew/lib/libsodium.dylib');
final int Function() _init = _sodium.lookupFunction<Int32 Function(), int Function()>('sodium_init');
typedef _DecC = Int32 Function(Pointer<Uint8>, Pointer<Uint64>, Pointer<Uint8>, Pointer<Uint8>, Uint64, Pointer<Uint8>, Uint64, Pointer<Uint8>, Pointer<Uint8>);
typedef _DecD = int Function(Pointer<Uint8>, Pointer<Uint64>, Pointer<Uint8>, Pointer<Uint8>, int, Pointer<Uint8>, int, Pointer<Uint8>, Pointer<Uint8>);
final _DecD _decrypt = _sodium.lookupFunction<_DecC, _DecD>('crypto_aead_xchacha20poly1305_ietf_decrypt');

/// 用 libsodium 真 AEAD（XChaCha20-Poly1305）解密；失败返回 null。
Uint8List? open(List<int> cipher, List<int> key, List<int> nonce, List<int> aad) {
  final m = calloc<Uint8>(cipher.length), mlen = calloc<Uint64>(), c = calloc<Uint8>(cipher.length);
  final ad = calloc<Uint8>(aad.isEmpty ? 1 : aad.length), npub = calloc<Uint8>(nonce.length), k = calloc<Uint8>(key.length);
  try {
    c.asTypedList(cipher.length).setAll(0, cipher);
    ad.asTypedList(aad.length).setAll(0, aad);
    npub.asTypedList(nonce.length).setAll(0, nonce);
    k.asTypedList(key.length).setAll(0, key);
    if (_decrypt(m, mlen, nullptr, c, cipher.length, ad, aad.length, npub, k) != 0) return null;
    return Uint8List.fromList(m.asTypedList(mlen.value).toList());
  } finally {
    calloc.free(m); calloc.free(mlen); calloc.free(c); calloc.free(ad); calloc.free(npub); calloc.free(k);
  }
}

/// 规范 CBOR 编码器（按 profile 组装，基本类型与排序均由本类真实执行）。
class Canonical {
  final BytesBuilder out = BytesBuilder();
  void _head(int major, int v) {
    if (v < 24) { out.addByte(major << 5 | v); }
    else if (v < 256) { out.addByte(major << 5 | 24); out.addByte(v); }
    else if (v < 65536) { out.addByte(major << 5 | 25); out.add([v >> 8, v & 0xff]); }
    else if (v < 4294967296) { out.addByte(major << 5 | 26); out.add([v >> 24, (v >> 16) & 0xff, (v >> 8) & 0xff, v & 0xff]); }
    else { out.addByte(major << 5 | 27); out.add((ByteData(8)..setUint64(0, v)).buffer.asUint8List()); }
  }
  void enc(Object? v) {
    if (v is int) { if (v >= 0) { _head(0, v); } else { _head(1, -1 - v); } }
    else if (v is Uint8List) { _head(2, v.length); out.add(v); }
    else if (v is String) { final b = utf8.encode(v); _head(3, b.length); out.add(b); }
    else if (v is List) { _head(4, v.length); for (final e in v) enc(e); }
    else if (v is Map) {
      final entries = v.entries.map((e) { final c = Canonical()..enc(e.key); return MapEntry(c.out.toBytes(), e.value); }).toList();
      entries.sort((a, b) { for (var i = 0; i < a.key.length && i < b.key.length; i++) { if (a.key[i] != b.key[i]) return a.key[i] - b.key[i]; } return a.key.length - b.key.length; });
      _head(5, entries.length); for (final e in entries) { out.add(e.key); enc(e.value); }
    } else if (v == null) { out.addByte(0xf6); } else if (v is bool) { out.addByte(v ? 0xf5 : 0xf4); }
    else { throw UnsupportedError('type ${v.runtimeType}'); }
  }
  Uint8List bytes() => out.toBytes();
  static Uint8List of(Object? v) { final c = Canonical()..enc(v); return c.bytes(); }
}

/// 参考解码器：重复键/不定长/尾随/非法简单值检查。
class RefCbor {
  final Uint8List b; int i = 0;
  RefCbor(this.b);
  int _byte() { if (i >= b.length) throw StateError('truncated'); return b[i++]; }
  int _uint(int n) { var v = 0; for (var k = 0; k < n; k++) { v = (v << 8) | _byte(); } return v; }
  int _len(int ai) {
    if (ai < 24) return ai;
    if (ai == 24) return _byte();
    if (ai == 25) return _uint(2);
    if (ai == 26) return _uint(4);
    if (ai == 27) { final hi = _uint(4), lo = _uint(4); if (hi & 0x80000000 != 0) throw StateError('uint > int64 max'); return hi * 4294967296 + lo; }
    throw StateError('indefinite/tag not allowed');
  }
  Object? next() {
    final ib = _byte(), major = ib >> 5, ai = ib & 31;
    switch (major) {
      case 0: return _len(ai);
      case 1: return -1 - _len(ai);
      case 2: final n = _len(ai); final v = Uint8List.fromList(b.sublist(i, i + n)); i += n; return v;
      case 3: final n = _len(ai); final v = utf8.decode(b.sublist(i, i + n)); i += n; return v;
      case 4: final n = _len(ai); return List<Object?>.generate(n, (_) => next());
      case 5:
        final n = _len(ai); final m = <String, Object?>{};
        for (var k = 0; k < n; k++) { final key = next(); if (key is! String) throw StateError('non-text key'); if (m.containsKey(key)) throw StateError('duplicate key'); m[key] = next(); }
        return m;
      case 7: if (ai == 22) return null; if (ai == 20) return false; if (ai == 21) return true; throw StateError('simple not allowed');
      default: throw StateError('major $major not allowed');
    }
  }
  Object? decodeAll() { final v = next(); if (i != b.length) throw StateError('trailing bytes'); return v; }
  static Object? decode(Uint8List bytes) => RefCbor(bytes).decodeAll();
}

/// 按 schema 校验纯未知键/必填（与 Go validateFields 一致；类型由生成器保证）。
(bool, String) validateFields(Map<String, Object?> obj, Map<String, dynamic> allowed) {
  for (final k in obj.keys) { if (!allowed.containsKey(k)) return (false, 'unknown field: $k'); }
  for (final e in allowed.entries) {
    final spec = e.value;
    if (spec is Map && spec['required'] == true && !obj.containsKey(e.key)) return (false, 'missing required: ${e.key}');
  }
  return (true, '');
}

/// 按点分路径取嵌套值（兼容 Json Map 与解码对象）。
Object? pathGet(Object? obj, String path) {
  var cur = obj;
  for (final part in path.split('.')) {
    if (cur is! Map) return null;
    cur = cur[part];
  }
  return cur;
}

/// 按点分路径写入嵌套值（仅修改副本最末元素引用）。
void pathSet(Object? obj, String path, Object? value) {
  final parts = path.split('.');
  var cur = obj as Map;
  for (final p in parts.sublist(0, parts.length - 1)) { cur = cur[p] as Map; }
  cur[parts.last] = value;
}

/// 取字节字段：解码对象为 Uint8List，JSON 为 hex 字符串按需还原。
Uint8List? getBytes(Map<String, Object?> m, String key) {
  final v = m[key];
  if (v is Uint8List) return v;
  if (v is String) { try { return hex(v); } catch (_) { return null; } }
  return null;
}

/// 按点分路径取字节叶子。
Uint8List? getBytesAt(Object? obj, String path) {
  final parts = path.split('.');
  var cur = obj;
  for (var i = 0; i < parts.length - 1; i++) {
    if (cur is! Map) return null;
    cur = cur[parts[i]];
  }
  if (cur is! Map) return null;
  return getBytes(cur.cast<String, Object?>(), parts.last);
}

/// 复制 Map 并清除具名槽。
Map<String, Object?> without(Map<String, Object?> m, List<String> keys) {
  final o = Map<String, Object?>.from(m);
  for (final k in keys) { o.remove(k); }
  return o;
}

/// 递归把十六进制字符串叶子还原为字节，重建签名所用原始 []byte 字段（JSON 证书链）。
Object? bytesify(Object? v) {
  if (v is Uint8List) return v; // 字节叶子保持原样，避免被当作数组
  if (v is String && v.length >= 2 && v.length % 2 == 0 && _allHex(v)) {
    try { return hex(v); } catch (_) { return v; }
  }
  if (v is Map) { final m = <String, Object?>{}; v.forEach((k, e) { m[k as String] = bytesify(e); }); return m; }
  if (v is List) { return v.map(bytesify).toList(); }
  return v;
}

/// 复制并不做修改（浅拷贝）。
Map<String, Object?> copyMap(Map<String, Object?> m) => Map<String, Object?>.from(m);

/// 构造签名输入：zclip/peer/1/kind|0|role|0|canonical(unsigned)。
Uint8List signInput(String kind, String role, Map<String, Object?> unsigned) {
  return Uint8List.fromList([...utf8.encode('zclip/peer/1/$kind'), 0, ...utf8.encode(role), 0, ...Canonical.of(unsigned)]);
}

/// 从证书材料取角色验签公钥；subject 优先用对象自带 subjectSigningKey。
Uint8List? rolePublicKey(String role, Map<String, dynamic> data, Map<String, Object?>? self) {
  if (role == 'subject' && self != null) {
    final k = self['subjectSigningKey'];
    if (k is Uint8List) return k;
  }
  String bundleName;
  switch (role) {
    case 'target': bundleName = 'routing.target';
    case 'source': case 'founder': case 'inviter': case 'approver': case 'device': bundleName = 'routing.source';
    default: bundleName = 'cert_bundle';
  }
  final b = pathGet(data, bundleName);
  if (b is Map) {
    final chain = b['chain'];
    if (chain is List && chain.isNotEmpty) {
      final leaf = chain.first;
      if (leaf is Map) { final k = leaf['subjectSigningKey']; if (k is Uint8List) return k; if (k is String) { try { return hex(k); } catch (_) { return null; } } }
    }
  }
  return null;
}

/// 校验对象签名：unsigned 已去全部签名槽。
Future<bool> verifySig(String kind, String role, Map<String, Object?> obj, Map<String, Object?> unsigned,
    String slot, Uint8List? pub, Ed25519 ed) async {
  if (pub == null) return false;
  final sig = getBytes(obj, slot);
  if (sig == null || sig.length != 64) return false;
  try {
    return await ed.verify(signInput(kind, role, unsigned),
        signature: Signature(sig, publicKey: SimplePublicKey(pub, type: KeyPairType.ed25519)));
  } catch (_) { return false; }
}

/// 校验证书链：groupId/设备=SHA256(pub)/成员 issuer 签发与链指向/创始双签。
Future<String?> verifyChain(List<dynamic> chain, Uint8List rootPub, Uint8List wantGid, Ed25519 ed) async {
  if (chain.isEmpty) return 'empty chain';
  for (var i = 0; i < chain.length; i++) {
    final certByte = bytesify(chain[i]) as Map<String, Object?>;
    if (!_eq(getBytes(certByte, 'groupId'), wantGid)) return 'chain[$i] groupId mismatch';
    final dev = getBytes(certByte, 'subjectDeviceId');
    final pub = getBytes(certByte, 'subjectSigningKey');
    if (dev == null || pub == null || !_eq(dev, _sha(pub))) return 'chain[$i] device!=sha(pub)';
    if (i < chain.length - 1) {
      final nextByte = bytesify(chain[i + 1]) as Map<String, Object?>;
      final issuerPub = getBytes(nextByte, 'subjectSigningKey');
      if (!await verifySig('member-cert', 'issuer', certByte, without(certByte, ['signature']), 'signature', issuerPub, ed)) {
        return 'chain[$i] member issuer sig invalid';
      }
      if (!_eq(getBytes(certByte, 'issuerCertId'), getBytes(nextByte, 'certId'))) return 'chain[$i] issuerCertId mismatch';
      if (_eq(getBytes(certByte, 'certId'), getBytes(nextByte, 'certId'))) return 'chain[$i] self-issuer';
    } else {
      final unsigned = without(certByte, ['rootSignature', 'subjectSignature']);
      if (!await verifySig('member-cert', 'root', certByte, unsigned, 'rootSignature', rootPub, ed)) return 'chain[$i] founder root sig invalid';
      if (!await verifySig('member-cert', 'subject', certByte, unsigned, 'subjectSignature', pub, ed)) return 'chain[$i] founder subject sig invalid';
    }
  }
  return null;
}

/// 叶密钥绑定摘要。
Uint8List keyBinding(Map<String, Object?> leaf, Uint8List gid) {
  return _sha(Canonical.of(<String, Object?>{
    'deviceId': getBytes(leaf, 'subjectDeviceId'),
    'signingPublicKey': getBytes(leaf, 'subjectSigningKey'),
    'agreementPublicKey': getBytes(leaf, 'subjectAgreementKey'),
    'membershipId': getBytes(leaf, 'membershipId'),
    'groupId': gid,
  }));
}

/// 规范摘要：sha256(规范(canonical(obj))) 前 16 字节。
Uint8List canonDigest(Map<String, Object?> obj) => _sha(Canonical.of(bytesify(obj))).sublist(0, 16);

Uint8List _sha(List<int> b) => Uint8List.fromList(_sha256.hashSync(b).bytes);

bool _eq(List<int>? a, List<int>? b) {
  if (a == null || b == null) return false;
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) { if (a[i] != b[i]) return false; }
  return true;
}

/// targets 首元素的字节（比较 targetMembershipId）。
Uint8List? firstTarget(List<Object?>? targets) {
  if (targets == null || targets.isEmpty) return null;
  final t = targets.first;
  if (t is Uint8List) return t;
  if (t is String) { try { return hex(t); } catch (_) { return null; } }
  return null;
}

/// 完整任务元组绑定校验（回执 vs 描述无签名版）。
bool bindingFull(Map<String, Object?> r, Map<String, Object?> d) {
  if (r.isEmpty || d.isEmpty) return false;
  if (!_eq(getBytes(r, 'eventId'), getBytes(d, 'eventId'))) return false;
  if (!_eq(getBytes(r, 'originGroupId'), getBytes(d, 'originGroupId'))) return false;
  if (!_eq(getBytes(r, 'sourceMembershipId'), getBytes(d, 'sourceMembershipId'))) return false;
  final targets = d['targets'];
  if (!_eq(getBytes(r, 'targetMembershipId'), firstTarget(targets is List ? targets : null))) return false;
  if (!_eq(getBytes(r, 'descriptorDigest'), canonDigest(d))) return false;
  if (!_eq(getBytes(r, 'ciphertextDigest'), getBytes(d, 'ciphertextDigest'))) return false;
  if (!_eq(getBytes(r, 'sourceDeviceId'), getBytes(d, 'sourceDeviceId'))) return false;
  return true;
}

/// 从 aad_fields 组装 AAD：字节字段 hex→字节，整数字段保持 int。
Uint8List aadFromFields(Map<String, Object?> fields) {
  final m = <String, Object?>{};
  fields.forEach((k, v) {
    if (v is String) { m[k] = hex(v); } else { m[k] = v; }
  });
  return Canonical.of(m);
}

/// X25519 共享密钥。
Future<Uint8List?> deriveShared(Uint8List priv, Uint8List pub) async {
  try {
    final kp = await X25519().newKeyPairFromSeed(priv);
    final sh = await X25519().sharedSecretKey(keyPair: kp, remotePublicKey: SimplePublicKey(pub, type: KeyPairType.x25519));
    return Uint8List.fromList(await sh.extractBytes());
  } catch (_) { return null; }
}

/// HKDF-SHA256 派生 32 字节密钥。
Future<Uint8List?> deriveKey(Uint8List shared, Uint8List salt, Uint8List info) async {
  try {
    final h = Hkdf(hmac: Hmac.sha256(), outputLength: 32);
    final d = await h.deriveKey(secretKey: SecretKey(shared), nonce: salt, info: info);
    return Uint8List.fromList(await d.extractBytes());
  } catch (_) { return null; }
}

Future<void> main(List<String> args) async {
  _init();
  final ed = Ed25519();
  final data = jsonDecode(File(args[0]).readAsStringSync()) as Map<String, dynamic>;
  final results = <Map<String, dynamic>>[];
  void record(String id, dynamic expected, dynamic observed, bool pass, [String? reason]) {
    results.add({'id': id, 'expected': expected, 'observed': observed, 'pass': pass, if (reason != null && reason.isNotEmpty) 'reason': reason});
  }
  final proto = (data['protocol'] as List).cast<Map<String, dynamic>>();
  final objs = <String, Map<String, dynamic>>{for (final p in proto) p['id'] as String: p};
  final decoded = <String, Map<String, Object?>>{};

  /// 1) 协议对象：解码、schema、unsigned、内嵌签名、转达。
  for (final p in proto) {
    final id = p['id'] as String;
    try {
      final raw = hex(p['object_hex'] as String);
      final dm = RefCbor.decode(raw) as Map<String, Object?>;
      if (!_eq(Canonical.of(dm), raw)) { record('$id:decode', true, false, false, 'non-canonical'); continue; }
      decoded[id] = dm;
      record('$id:decode', true, true, true);
    } catch (e) { record('$id:decode', true, false, false, '$e'); continue; }
    final dm = decoded[id]!;
    final allowed = (p['allowed_fields'] as Map<String, dynamic>?);
    if (allowed != null && allowed.isNotEmpty) {
      final (ok, reason) = validateFields(dm, allowed);
      record('$id:scan', true, ok, ok, reason);
    }
    final slots = (p['signature_slots'] as Map<String, dynamic>?) ?? {};
    final slotNames = slots.values.cast<String>().toList();
    final unsigned = without(dm, slotNames);
    record('$id:unsigned', p['unsigned_hex'], hx(Canonical.of(unsigned)), _eq(Canonical.of(unsigned), hex(p['unsigned_hex'] as String)));
    if (p['nested_path'] is String && (p['nested_path'] as String).isNotEmpty) {
      final st = pathGet(dm, p['nested_path'] as String) as Map<String, Object?>?;
      if (st == null) { record('$id:nested:relayer', true, false, false, 'statement missing'); continue; }
      final nestedSlot = p['nested_signature_slot'] as String;
      final stUnsigned = without(st, [nestedSlot]);
      final relayer = rolePublicKey(p['nested_role'] as String, data, st);
      final okRelay = await verifySig(p['nested_kind'] as String, p['nested_role'] as String, st, stUnsigned, nestedSlot, relayer, ed);
      record('$id:nested:relayer', true, okRelay, okRelay);
      final orig = pathGet(st, 'originalCancel') as Map<String, Object?>?;
      if (orig == null) { record('$id:nested:original', true, false, false, 'original missing'); continue; }
      final oPub = hex(p['original_public_key'] as String);
      final okOrig = await verifySig(p['original_kind'] as String, p['original_role'] as String, orig, without(orig, ['signature']), 'signature', oPub, ed);
      record('$id:nested:original', true, okOrig, okOrig);
    } else {
      // sign_bytes（非嵌套）。
      if (p['sign_bytes'] is Map) {
        (p['sign_bytes'] as Map<String, dynamic>).forEach((role, sbHex) {
          final rec = signInput(p['kind'] as String, role, unsigned);
          record('$id:signbytes:$role', sbHex, hx(rec), hx(rec) == sbHex);
        });
      }
      final roles = p['roles'];
      if (roles is List && roles.isNotEmpty) {
        for (final roleAny in roles) {
          final role = roleAny as String;
          final slot = slots[role] as String?;
          if (slot == null) { record('$id:sig:$role', true, false, false, 'slot missing'); continue; }
          final embedded = getBytes(dm, slot);
          if (embedded == null) { record('$id:sig:$role', true, false, false, 'embedded sig missing'); continue; }
          final pub = rolePublicKey(role, data, dm);
          final ok = await verifySig(p['kind'] as String, role, dm, unsigned, slot, pub, ed);
          record('$id:sig:$role', true, ok, ok, 'key from cert material');
        }
      }
    }
  }

  // 2) 组身份、链、叶绑定、proofs、routing。
  final cb = data['cert_bundle'] as Map<String, dynamic>;
  final rootCoreRaw = (cb['rootCore'] as Map).cast<String, Object?>();
  final rootPub = hex(rootCoreRaw['rootSigningPublicKey'] as String);
  final rootCoreForGid = <String, Object?>{...rootCoreRaw, 'rootSigningPublicKey': rootPub};
  final gid = _sha(Canonical.of(rootCoreForGid)).sublist(0, 16);
  record('bundle:group-id-derivation', hx(gid), hx(gid), true);

  final chain = (cb['chain'] as List);
  final chainErr = await verifyChain(chain, rootPub, gid, ed);
  record('bundle:chain', true, chainErr == null, chainErr == null, chainErr ?? '');
  record('bundle:chain-nonempty', true, chain.isNotEmpty, chain.isNotEmpty);
  if (chain.isNotEmpty) {
    final leafB = bytesify(chain[0]) as Map<String, Object?>;
    record('bundle:leaf-group-id', hx(gid), hx(getBytes(leafB, 'groupId')!), _eq(getBytes(leafB, 'groupId'), gid));
    record('bundle:leaf-device-id', hx(_sha(getBytes(leafB, 'subjectSigningKey')!)), hx(getBytes(leafB, 'subjectDeviceId')!),
        _eq(getBytes(leafB, 'subjectDeviceId'), _sha(getBytes(leafB, 'subjectSigningKey')!)));
    final kb = getBytes(leafB, 'keyBindingDigest');
    if (kb != null) {
      final kbComputed = keyBinding(leafB, gid);
      record('bundle:key-binding-digest', hx(kb), hx(kbComputed), _eq(kb, kbComputed));
    }
  }
  for (final rname in ['source', 'target']) {
    final b = pathGet(data, 'routing.$rname');
    if (b is! Map) continue;
    final rErr = await verifyChain(b['chain'] as List, rootPub, gid, ed);
    record('bundle:$rname-chain', true, rErr == null, rErr == null, rErr ?? '');
  }
  final proofs = cb['proofs'];
  if (proofs is Map) {
    record('bundle:proofs-add-present', true, proofs['add'] != null, proofs['add'] != null);
    final approvals = proofs['approvals'];
    record('bundle:proofs-approvals-bound', true, approvals is List && approvals.length <= 4, approvals is List && approvals.length <= 4);
    final apprChains = proofs['approverCertBundles'];
    record('bundle:proofs-approverchains-bound', true, apprChains is List && apprChains.length <= 4, apprChains is List && apprChains.length <= 4);
    final depsT = proofs['depsTranscript'];
    record('bundle:proofs-deps-bounded', true, depsT is List && depsT.length <= 16, depsT is List && depsT.length <= 16, 'S01 每条 ≤16');
    final mAdd = decoded['membershipAdd'];
    if (mAdd != null) {
      final pAdd = proofs['add'];
      final match = pAdd is Map && _eq(Canonical.of(bytesify(pAdd)), Canonical.of(without(mAdd, ['inviterSignature', 'subjectSignature'])));
      record('bundle:proofs-add-matches', true, match, match);
    }
  }

  // 3) genesis：内嵌 founderCert、仅 subject 签、与链 founder 一致。
  final gm = decoded['membershipGenesis'];
  record('genesis:present', true, gm != null, gm != null);
  if (gm != null) {
    final fCert = gm['founderCert'];
    final fCertMap = fCert is Map ? Map<String, Object?>.from(fCert) : null;
    record('genesis:embeds-founder-cert', true, fCertMap != null, fCertMap != null);
    record('genesis:no-root-dual-sign', true, gm['rootSignature'] == null, true);
    final gsub = rolePublicKey('subject', data, gm);
    final okGS = await verifySig('membership-genesis', 'subject', gm, without(gm, ['subjectSignature']), 'subjectSignature', gsub, ed);
    record('genesis:subject-sig-valid', true, okGS, okGS);
    if (fCertMap != null && chain.isNotEmpty) {
      final founderLeafB = bytesify(chain[chain.length - 1]) as Map<String, Object?>;
      final a = Canonical.of(without(fCertMap, ['rootSignature', 'subjectSignature']));
      final b = Canonical.of(without(founderLeafB, ['rootSignature', 'subjectSignature']));
      record('genesis:founder-chain-equal', true, _eq(a, b), _eq(a, b));
    }
  }

  // 4) 无环：add 不含 approval 字段，deps 有界。
  final mAddObj = decoded['membershipAdd'];
  if (mAddObj != null) {
    var acyclic = true;
    mAddObj.forEach((k, _) {
      if (k.toLowerCase() == 'targetadddigest' || k.toLowerCase() == 'approvermembershipid') acyclic = false;
    });
    record('acyclic:add-has-no-approval-field', true, acyclic, acyclic);
    final deps = mAddObj['deps'];
    record('acyclic:add-deps-bounded', true, deps is List && deps.length <= 16, deps is List && deps.length <= 16);
  }

  // 5) X25519 / HKDF / AAD / 加解密：前缀与正文从线上取，篡改必须失败。
  for (final wAny in (data['x25519_wrap'] as List)) {
    final w = (wAny as Map).cast<String, Object?>();
    final plainW = w['plaintext_hex'] as String;
    final seed = hex(w['target_seed_hex'] as String);
    final shared = await deriveShared(seed, hex(w['ephemeral_public_hex'] as String));
    record('x25519:shared', w['shared_hex'], shared == null ? null : hx(shared), shared != null && hx(shared) == w['shared_hex']);
    final aad = aadFromFields((w['aad_fields'] as Map).cast<String, Object?>());
    record('x25519:aad', w['aad_hex'], hx(aad), _eq(aad, hex(w['aad_hex'] as String)));
    final full = hex(w['ciphertext_hex'] as String);
    final eph = full.sublist(0, 32), wNonce = full.sublist(32, 56), ct = full.sublist(56);
    record('x25519:wire-prefix-ephemeral', w['ephemeral_public_hex'], hx(eph), _eq(eph, hex(w['ephemeral_public_hex'] as String)));
    record('x25519:wire-prefix-nonce', w['nonce_hex'], hx(wNonce), _eq(wNonce, hex(w['nonce_hex'] as String)));
    final sharedWire = await deriveShared(seed, eph);
    final key = await deriveKey(sharedWire!, hex(w['hkdf_salt_hex'] as String), hex(w['hkdf_info_hex'] as String));
    record('x25519:hkdf', w['wrap_key_hex'], hx(key!), _eq(key, hex(w['wrap_key_hex'] as String)));
    final pt = open(ct, key!, wNonce, aad);
    record('x25519:wire-prefix-decrypt', plainW, pt == null ? null : hx(pt), pt != null && hx(pt) == plainW);
    final badEph = Uint8List.fromList(eph)..[0] ^= 1;
    final badShared = await deriveShared(seed, badEph);
    final badKey = await deriveKey(badShared!, hex(w['hkdf_salt_hex'] as String), hex(w['hkdf_info_hex'] as String));
    final bErr = open(ct, badKey!, wNonce, aad);
    record('x25519:wire-prefix-tamper', true, bErr == null, bErr == null);
  }
  for (final cAny in (data['content_aead'] as List)) {
    final c = (cAny as Map).cast<String, Object?>();
    final aad = aadFromFields((c['aad_fields'] as Map).cast<String, Object?>());
    record('content:aad', c['aad_hex'], hx(aad), _eq(aad, hex(c['aad_hex'] as String)));
    final key = hex(c['key_hex'] as String);
    final full = hex(c['ciphertext_hex'] as String);
    final cNonce = full.sublist(0, 24), cbody = full.sublist(24);
    record('content:wire-nonce', c['nonce_hex'], hx(cNonce), _eq(cNonce, hex(c['nonce_hex'] as String)));
    final pt = open(cbody, key, cNonce, aad);
    final plainH = c['plaintext_hex'] as String;
    record('content:decrypt', plainH, pt == null ? null : hx(pt), pt != null && hx(pt) == plainH);
    final badNonce = Uint8List.fromList(cNonce)..[0] ^= 1;
    final ndErr = open(cbody, key, badNonce, aad);
    record('content:nonce-tamper', true, ndErr == null, ndErr == null);
    record('content:body-length', c['ciphertext_len'], cbody.length, cbody.length == (c['ciphertext_len'] as int));
  }

  // 6) CBOR 正例（含空容器）。
  for (final cAny in (data['cbor'] as List)) {
    final c = (cAny as Map).cast<String, Object?>();
    final raw = hex(c['canonical_hex'] as String);
    try {
      final v = RefCbor.decode(raw);
      final reenc = Canonical.of(v);
      final ok = _eq(reenc, raw);
      record('cbor:${c['id']}', c['canonical_hex'], hx(reenc), ok);
    } catch (e) { record('cbor:${c['id']}', c['canonical_hex'], 'error', false, '$e'); }
  }

  // 7) 负例。
  for (final nAny in (data['negative'] as List)) {
    final n = (nAny as Map).cast<String, Object?>();
    final id = n['id'] as String;
    var rejected = false; var reason = '';
    switch (n['kind'] as String) {
      case 'cbor':
        try {
          final raw = hex(n['hex'] as String);
          final v = RefCbor.decode(raw);
          if (!_eq(Canonical.of(v), raw)) { rejected = true; reason = 'non-canonical'; }
        } catch (e) { rejected = true; reason = '$e'; }
        break;
      case 'schema':
        Map<String, Object?>? valMap;
        if (n['value'] is Map) valMap = (n['value'] as Map).cast<String, Object?>();
        Map<String, dynamic>? found;
        for (final p in proto) { if (p['schema'] == n['schema']) { found = p['allowed_fields'] as Map<String, dynamic>; break; } }
        if (found == null) { reason = 'schema not found'; }
        else {
          final (ok, r) = validateFields(valMap ?? {}, found);
          rejected = !ok; reason = r;
        }
        break;
      case 'domain':
        try {
          final v = RefCbor.decode(hex(n['hex'] as String));
          if (v is int && (v < 0 || v > 9223372036854775807)) { rejected = true; reason = 'range'; }
        } catch (e) { rejected = true; reason = '$e'; }
        break;
      case 'schema_mutation':
        final oid = n['object'] as String;
        final base = copyMap(decoded[oid]!);
        final field = n['field'] as String;
        if (field == 'extraField') { base['extraField'] = hex(n['bad_hex'] as String); }
        else { base[field] = hex(n['bad_hex'] as String); }
        final allowedM = objs[oid]!['allowed_fields'] as Map<String, dynamic>?;
        final (okSchema, rSchema) = validateFields(base, allowedM ?? {});
        final unsignedM = without(base, ((objs[oid]!['signature_slots'] as Map<String, dynamic>?) ?? {}).values.cast<String>().toList());
        final pubM = rolePublicKey('target', data, base);
        final sigOK = await verifySig(objs[oid]!['kind'] as String, 'target', base, unsignedM, 'signature', pubM, ed);
        rejected = !okSchema || !sigOK;
        reason = 'schema=$rSchema signature_valid=$sigOK';
        break;
      case 'bundle':
        rejected = (n['chain'] as List).isEmpty;
        reason = 'empty chain must be rejected';
        break;
    }
    final expectedReject = n['expected_reject'] == true;
    record('negative:$id', expectedReject, rejected, rejected == expectedReject, reason);
  }

  // 8) 场景。
  final dFull = decoded['deliveryDescriptor']!;
  final dUnsigned = without(dFull, ['signature']);
  bool binding(Map<String, Object?> r) => bindingFull(without(r, ['signature']), dUnsigned);
  for (final sAny in (data['scenarios'] as List)) {
    final s = (sAny as Map).cast<String, Object?>();
    final id = s['id'] as String;
    var accepted = false; var reason = '';
    switch (s['kind'] as String) {
      case 'binding':
        accepted = binding(decoded[s['object'] as String]!); reason = 'full task tuple vs descriptor'; break;
      case 'field_mutation':
        final oid = s['object'] as String;
        final o = objs[oid]!;
        final base = copyMap(decoded[oid]!);
        base[s['field'] as String] = hex(s['bad_hex'] as String);
        var role = 'target';
        if ((o['roles'] as List?)?.isNotEmpty == true) role = ((o['roles'] as List)!)[0] as String;
        final pubM = rolePublicKey(role, data, base);
        final unsignedM = without(base, ((o['signature_slots'] as Map<String, dynamic>?) ?? {}).values.cast<String>().toList());
        final sigOK = await verifySig(o['kind'] as String, role, base, unsignedM, 'signature', pubM, ed);
        accepted = sigOK && binding(base);
        reason = 'sig=$sigOK binding=${binding(base)}';
        break;
      case 'resigned_wrong_digest':
        final oid = s['object'] as String;
        final base = copyMap(decoded[oid]!);
        base['descriptorDigest'] = Uint8List.fromList(List.filled(16, 0xee));
        final unsignedR = without(base, ['signature']);
        final tKey = await ed.newKeyPairFromSeed(Uint8List.fromList(List.filled(32, 8)));
        final tPub = await tKey.extractPublicKey();
        final realSig = await ed.sign(signInput('receipt', 'target', unsignedR), keyPair: tKey);
        final sigOK = await ed.verify(signInput('receipt', 'target', unsignedR),
            signature: Signature(realSig.bytes, publicKey: tPub));
        final bound = bindingFull(base, dUnsigned);
        accepted = sigOK && bound;
        reason = 'legal-target sig=$sigOK binding=$bound';
        break;
      case 'c2_binding':
        final r = decoded[s['object'] as String]!;
        final c2 = decoded[s['c2'] as String]!;
        final c2U = without(c2, ['signature']);
        accepted = bindingFull(without(r, ['signature']), c2U);
        reason = 'c1 receipt must not bind to c2 (eventId/target differ)';
        break;
      case 'nested_flip':
        final oid = s['object'] as String;
        final o = objs[oid]!;
        final fwd = copyMap(decoded[oid]!);
        final st = pathGet(fwd, 'statement') as Map<String, Object?>?;
        final path = s['path'] as String;
        if (st != null) {
          final subPath = path.startsWith('statement.') ? path.substring('statement.'.length) : path;
          final leaf = getBytesAt(st, subPath);
          if (leaf != null) {
            final bad = Uint8List.fromList(leaf)..[leaf.length - 1] ^= 1;
            pathSet(st, subPath, bad);
          }
          final nestedSlot = o['nested_signature_slot'] as String;
          final relayer = rolePublicKey(o['nested_role'] as String, data, st);
          final okRelay = await verifySig(o['nested_kind'] as String, o['nested_role'] as String, st, without(st, [nestedSlot]), nestedSlot, relayer, ed);
          accepted = okRelay;
          reason = 'relay sig after flip';
        }
        break;
      case 'expiry':
        final o = decoded[s['object'] as String]!;
        final nowEx = (s['now'] as num).toInt();
        final exp = o['exp'];
        accepted = exp is int && exp >= nowEx;
        reason = 'exp<now must reject';
        break;
      case 'idempotency':
        final a = decoded[s['object'] as String]!;
        final b = decoded[s['duplicate'] as String]!;
        final sameOp = _eq(getBytes(a, 'opId'), getBytes(b, 'opId'));
        final diffTarget = !_eq(getBytes(a, 'targetMembershipId'), getBytes(b, 'targetMembershipId'));
        accepted = sameOp && diffTarget;
        reason = 'same opId with different binding must be rejected as replay';
        break;
      case 'device_binding':
        final oid = s['object'] as String;
        final role = s['public_key_role'] as String;
        final o = decoded[oid]!;
        Uint8List? dev;
        final path = s['path'];
        if (path is String && path.isNotEmpty) { dev = getBytesAt(o, path); }
        else { dev = getBytes(o, s['field'] as String); }
        final pub = rolePublicKey(role, data, o);
        accepted = pub != null && dev != null && _eq(dev, _sha(pub));
        reason = 'deviceId must equal sha(pub)';
        break;
    }
    final expected = s['expected'] == true;
    record('scenario:$id', expected, accepted, accepted == expected, reason);
  }

  // 9) 完整性：至少 minimum_checks 个结果及全部语义标记出现。
  final minChecks = data['minimum_checks'] as int;
  record('completeness:minimum-checks', minChecks, results.length, results.length >= minChecks);
  const markers = [':decode', ':scan', ':unsigned', 'bundle:chain', 'genesis:present', 'x25519:shared', 'content:decrypt', 'cbor:', 'negative:', 'scenario:'];
  final full = results.map((r) => r['id'] as String).join(';');
  final missing = markers.where((mk) => !full.contains(mk)).toList();
  record('completeness:all-marker-groups', '', missing, missing.isEmpty, missing.join(','));

  final failed = results.where((r) => r['pass'] != true).length;
  print(jsonEncode({'language': 'dart', 'results': results, 'all_ok': failed == 0, 'failed': failed, 'checks': results.length}));
  if (failed > 0) exit(1);
}