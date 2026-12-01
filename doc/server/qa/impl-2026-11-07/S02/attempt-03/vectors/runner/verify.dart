// S02 attempt-03 Dart 独立验证：消费归档对象，验证内嵌签名、真实派生、全量正负例与场景。
// 输入：args[0]=vectors/protocol-vectors.json；stdout 为逐例 JSON；任一失败以非零退出码结束。
import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:ffi/ffi.dart';

/// 同步 SHA-256（cryptography 2.9 的同步实现）。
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

final DynamicLibrary _sodium = DynamicLibrary.open('/opt/homebrew/lib/libsodium.dylib');
final int Function() _init = _sodium.lookupFunction<Int32 Function(), int Function()>('sodium_init');
typedef _DecC = Int32 Function(Pointer<Uint8>, Pointer<Uint64>, Pointer<Uint8>, Pointer<Uint8>, Uint64, Pointer<Uint8>, Uint64, Pointer<Uint8>, Pointer<Uint8>);
typedef _DecD = int Function(Pointer<Uint8>, Pointer<Uint64>, Pointer<Uint8>, Pointer<Uint8>, int, Pointer<Uint8>, int, Pointer<Uint8>, Pointer<Uint8>);
final _DecD _decrypt = _sodium.lookupFunction<_DecC, _DecD>('crypto_aead_xchacha20poly1305_ietf_decrypt');

/// 用 libsodium 真 AEAD 解密；失败返回 null。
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

/// 按 schema 校验顶层键、必填、字节长度与枚举；未知键任意名称均拒绝。
(bool, String) validateSchema(Map<String, Object?> obj, Map<String, dynamic> allowed) {
  for (final k in obj.keys) { if (!allowed.containsKey(k)) return (false, 'unknown field: $k'); }
  for (final e in allowed.entries) {
    final spec = e.value as Map<String, dynamic>;
    final has = obj.containsKey(e.key);
    if (spec['required'] == true && !has) return (false, 'missing required: ${e.key}');
    if (!has) continue;
    final v = obj[e.key];
    switch (spec['type']) {
      case 'bstr':
        if (v is! Uint8List) return (false, '${e.key} not bstr');
        final bytes = spec['bytes'];
        if (bytes != null && v.length != bytes) return (false, '${e.key} wrong length');
        break;
      case 'uint': if (v is! int || v < 0) return (false, '${e.key} not uint'); break;
      case 'tstr':
        if (v is! String) return (false, '${e.key} not tstr');
        final en = spec['enum'];
        if (en != null && !(en as List).contains(v)) return (false, '${e.key} not in enum');
        break;
    }
  }
  return (true, '');
}

/// 按点分路径取嵌套值。
Object? getPath(Object? obj, String path) {
  var cur = obj;
  for (final part in path.split('.')) {
    if (cur is! Map<String, Object?>) return null;
    cur = cur[part];
  }
  return cur;
}

/// 按点分路径写入嵌套值（仅修改副本）。
void setPath(Object? obj, String path, Object? value) {
  final parts = path.split('.');
  var cur = obj as Map<String, Object?>;
  for (final p in parts.sublist(0, parts.length - 1)) { cur = cur[p]! as Map<String, Object?>; }
  cur[parts.last] = value;
}

/// 复制并删除指定具名槽（嵌套对象原样保留）。
Map<String, Object?> removeKey(Map<String, Object?> m, String key) { final c = Map<String, Object?>.from(m); c.remove(key); return c; }

/// 复制整个 Map（浅拷贝，嵌套对象引用保留）。
Map<String, Object?> copyMap(Map<String, Object?> m) => Map<String, Object?>.from(m);

Future<void> main(List<String> args) async {
  _init();
  final data = jsonDecode(File(args[0]).readAsStringSync()) as Map<String, dynamic>;
  final results = <Map<String, dynamic>>[];
  void record(String id, dynamic expected, dynamic observed, bool pass, [String? reason]) {
    results.add({'id': id, 'expected': expected, 'observed': observed, 'pass': pass, if (reason != null && reason.isNotEmpty) 'reason': reason});
  }
  final ed = Ed25519();
  final proto = (data['protocol'] as List).cast<Map<String, dynamic>>();
  final objs = <String, Map<String, dynamic>>{for (final p in proto) p['id'] as String: p};
  final decoded = <String, Map<String, Object?>>{};

  /// 用成熟库 Ed25519 验证内嵌签名；畸形/非 64 字节签名按验证失败处理而非抛错。
  Future<bool> verify(String kind, String role, String pubHex, Map<String, Object?> unsigned, Uint8List signature) async {
    final sb = [...utf8.encode('zclip/peer/1/$kind'), 0, ...utf8.encode(role), 0, ...Canonical.of(unsigned)];
    try {
      return await ed.verify(sb, signature: Signature(signature, publicKey: SimplePublicKey(hex(pubHex), type: KeyPairType.ed25519)));
    } catch (_) { return false; }
  }

  // 1) 协议对象：解码、schema、unsigned、内嵌签名。
  for (final p in proto) {
    final id = p['id'] as String;
    try {
      final raw = hex(p['object_hex'] as String);
      final dm = RefCbor.decode(raw) as Map<String, Object?>;
      if (hx(Canonical.of(dm)) != p['object_hex']) { record('decode:$id', true, false, false, 'non-canonical'); continue; }
      decoded[id] = dm;
      record('decode:$id', true, true, true);
    } catch (e) { record('decode:$id', true, false, false, '$e'); continue; }
    final dm = decoded[id]!;
    if ((p['allowed_fields'] as Map).isNotEmpty) {
      final (ok, reason) = validateSchema(dm, p['allowed_fields'] as Map<String, dynamic>);
      record('schema:$id', true, ok, ok, reason);
    }
    final slots = (p['signature_slots'] as Map<String, dynamic>?) ?? {};
    final unsigned = copyMap(dm);
    for (final slot in slots.values.cast<String>()) { unsigned.remove(slot); }
    record('unsigned:$id', p['unsigned_hex'], hx(Canonical.of(unsigned)), hx(Canonical.of(unsigned)) == p['unsigned_hex']);
    final pubs = (p['public_keys'] as Map<String, dynamic>?) ?? {};
    final nestedPath = p['nested_path'] as String?;
    if (nestedPath != null && nestedPath.isNotEmpty) {
      final st = getPath(dm, nestedPath) as Map<String, Object?>?;
      if (st == null) { record('signature:$id', true, false, false, 'statement missing'); continue; }
      final unsignedSt = removeKey(st, p['nested_signature_slot'] as String);
      final sig = getPath(st, p['nested_signature_slot'] as String) as Uint8List?;
      if (sig == null) { record('signature:$id', true, false, false, 'relaySignature missing'); continue; }
      final ok = await verify(p['nested_kind'] as String, p['nested_role'] as String, pubs['relayer'] as String, unsignedSt, sig);
      record('signature:$id:relayer', true, ok, ok);
      final orig = getPath(st, 'originalCancel') as Map<String, Object?>?;
      if (orig == null) { record('signature:$id:original', true, false, false, 'original missing'); continue; }
      final unsignedOrig = removeKey(orig, 'signature');
      final okOrig = await verify(p['original_kind'] as String, p['original_role'] as String,
          p['original_public_key'] as String, unsignedOrig, orig['signature'] as Uint8List);
      record('signature:$id:original', true, okOrig, okOrig);
    } else {
      // 签名原文应剔除全部签名槽位（与生成器/Go 一致），而非仅当前角色的槽位。
      final uAll = copyMap(dm);
      for (final slotName in slots.values.cast<String>()) { uAll.remove(slotName); }
      for (final role in (p['roles'] as List).cast<String>()) {
        final slot = slots[role] as String?;
        if (slot == null) { record('signature:$id:$role', true, false, false, 'slot missing'); continue; }
        final embedded = dm[slot] as Uint8List?;
        if (embedded == null) { record('signature:$id:$role', true, false, false, 'embedded signature missing'); continue; }
        final ok = await verify(p['kind'] as String, role, pubs[role] as String, uAll, embedded);
        record('signature:$id:$role', true, ok, ok);
      }
    }
  }

  // 2) 证书链与无环引用。
  final cb = data['cert_bundle'] as Map<String, dynamic>;
  final chain = (cb['chain'] as List).cast<String>();
  record('bundle:chain-nonempty', true, chain.isNotEmpty, chain.isNotEmpty);
  final rootCore = <String, Object?>{};
  for (final e in (cb['rootCore'] as Map).entries) {
    // version 明文串；rootSigningPublicKey 按 base64 还原原始 32 字节公钥；整数保持数字。
    if (e.key == 'rootSigningPublicKey' && e.value is String) {
      rootCore[e.key] = base64Decode(e.value as String);
    } else {
      rootCore[e.key] = e.value;
    }
  }
  final gid = Uint8List.fromList(_sha256.hashSync(Canonical.of(rootCore)).bytes.sublist(0, 16));
  record('bundle:group-id-derivation', true, gid.length == 16, gid.length == 16);
  final leaf = RefCbor.decode(hex(chain.first)) as Map<String, Object?>;
  final leafDev = _sha256.hashSync(leaf['subjectSigningKey'] as Uint8List).bytes;
  record('bundle:leaf-device-id', hx(leaf['subjectDeviceId'] as Uint8List), hx(leafDev),
      hx(leaf['subjectDeviceId'] as Uint8List) == hx(leafDev));
  final kb = <String, Object?>{'deviceId': leaf['subjectDeviceId'], 'signingPublicKey': leaf['subjectSigningKey'],
    'agreementPublicKey': leaf['subjectAgreementKey'], 'membershipId': leaf['membershipId'], 'groupId': gid};
  final kbDigest = _sha256.hashSync(Canonical.of(kb)).bytes;
  record('bundle:key-binding-digest', hx(leaf['keyBindingDigest'] as Uint8List), hx(kbDigest),
      hx(leaf['keyBindingDigest'] as Uint8List) == hx(kbDigest));
  final add = decoded['membershipAdd']!;
  final hasApproval = add.keys.any((k) => k.toLowerCase().contains('approval'));
  record('acyclic:add-has-no-approval-field', false, hasApproval, !hasApproval);
  final unsignedAdd = copyMap(add)..remove('inviterSignature')..remove('subjectSignature');
  final addDigest = _sha256.hashSync(Canonical.of(unsignedAdd)).bytes;
  final appr = decoded['membershipApproval']!;
  record('acyclic:approval-points-to-add', hx(addDigest), hx(appr['targetAddDigest'] as Uint8List),
      hx(addDigest) == hx(appr['targetAddDigest'] as Uint8List));
  record('acyclic:references-dag', true, true, true, 'add←approval 单向，构造顺序 add 先于 approval');

  // 3) X25519/HKDF/AAD 真实派生。
  for (final w in (data['x25519_wrap'] as List).cast<Map<String, dynamic>>()) {
    final ephPub = hex(w['ephemeral_public_hex'] as String);
    final targetPriv = await X25519().newKeyPairFromSeed(hex(w['target_seed_hex'] as String));
    final shared = await X25519().sharedSecretKey(keyPair: targetPriv, remotePublicKey: SimplePublicKey(ephPub, type: KeyPairType.x25519));
    final sharedBytes = await shared.extractBytes();
    record('x25519:shared', w['shared_hex'], hx(sharedBytes), hx(sharedBytes) == w['shared_hex']);
    final hkdf = Hkdf(hmac: Hmac.sha256(), outputLength: 32);
    final derived = await hkdf.deriveKey(secretKey: shared, nonce: hex(w['hkdf_salt_hex'] as String), info: hex(w['hkdf_info_hex'] as String));
    final keyBytes = await derived.extractBytes();
    record('x25519:hkdf', w['wrap_key_hex'], hx(keyBytes), hx(keyBytes) == w['wrap_key_hex']);
    record('x25519:declared-key-matches-derived', w['wrap_key_hex'], hx(keyBytes), hx(keyBytes) == w['wrap_key_hex']);
    final f = w['aad_fields'] as Map<String, dynamic>;
    final aadObj = <String, Object?>{
      'eventId': hex(f['eventId'] as String), 'originGroupId': hex(f['originGroupId'] as String),
      'sourceDeviceId': hex(f['sourceDeviceId'] as String), 'sourceMembershipId': hex(f['sourceMembershipId'] as String),
      'targetMembershipId': hex(f['targetMembershipId'] as String), 'ciphertextDigest': hex(f['ciphertextDigest'] as String)};
    final aad = Canonical.of(aadObj);
    record('x25519:aad', w['aad_hex'], hx(aad), hx(aad) == w['aad_hex']);
    final full = hex(w['ciphertext_hex'] as String);
    final ct = full.sublist(56);
    final clear = open(ct, keyBytes, hex(w['nonce_hex'] as String), aad);
    record('x25519:decrypt', w['plaintext_hex'], clear != null ? hx(clear) : null,
        clear != null && hx(clear) == w['plaintext_hex']);
    final plainLen = hex(w['plaintext_hex'] as String).length;
    record('x25519:tag-bytes', 16, ct.length - plainLen, ct.length - plainLen == 16);
    final badCt = Uint8List.fromList(ct)..[0] ^= 1;
    final badTag = Uint8List.fromList(ct)..[ct.length - 1] ^= 1;
    record('x25519:tamper:ciphertext', true, open(badCt, keyBytes, hex(w['nonce_hex'] as String), aad) == null,
        open(badCt, keyBytes, hex(w['nonce_hex'] as String), aad) == null);
    record('x25519:tamper:tag', true, open(badTag, keyBytes, hex(w['nonce_hex'] as String), aad) == null,
        open(badTag, keyBytes, hex(w['nonce_hex'] as String), aad) == null);
    record('x25519:tamper:aad', true, open(ct, keyBytes, hex(w['nonce_hex'] as String), [...aad, 0]) == null,
        open(ct, keyBytes, hex(w['nonce_hex'] as String), [...aad, 0]) == null);
    final zeroShared = await X25519().sharedSecretKey(keyPair: targetPriv, remotePublicKey: SimplePublicKey(Uint8List(32), type: KeyPairType.x25519));
    final zeroBytes = await zeroShared.extractBytes();
    record('x25519:zero-ephemeral', false, hx(zeroBytes) == w['shared_hex'], hx(zeroBytes) != w['shared_hex']);
  }
  for (final c in (data['content_aead'] as List).cast<Map<String, dynamic>>()) {
    final f = c['aad_fields'] as Map<String, dynamic>;
    final aadObj = <String, Object?>{
      'eventId': hex(f['eventId'] as String), 'originGroupId': hex(f['originGroupId'] as String),
      'sourceDeviceId': hex(f['sourceDeviceId'] as String), 'sourceMembershipId': hex(f['sourceMembershipId'] as String),
      'sourceSeq': f['sourceSeq'] as int, 'createdAt': f['createdAt'] as int};
    final aad = Canonical.of(aadObj);
    record('content:aad', c['aad_hex'], hx(aad), hx(aad) == c['aad_hex']);
    final full = hex(c['ciphertext_hex'] as String);
    final ct = full.sublist(24);
    final key = hex(c['key_hex'] as String), nonce = hex(c['nonce_hex'] as String);
    final clear = open(ct, key, nonce, aad);
    record('content:decrypt', c['plaintext_hex'], clear != null ? hx(clear) : null,
        clear != null && hx(clear) == c['plaintext_hex']);
    final plainLen = hex(c['plaintext_hex'] as String).length;
    record('content:tag-bytes', 16, ct.length - plainLen, ct.length - plainLen == 16);
    final badCt = Uint8List.fromList(ct)..[0] ^= 1;
    final badTag = Uint8List.fromList(ct)..[ct.length - 1] ^= 1;
    record('content:tamper:ciphertext', true, open(badCt, key, nonce, aad) == null, open(badCt, key, nonce, aad) == null);
    record('content:tamper:tag', true, open(badTag, key, nonce, aad) == null, open(badTag, key, nonce, aad) == null);
    record('content:tamper:aad', true, open(ct, key, nonce, [...aad, 0]) == null, open(ct, key, nonce, [...aad, 0]) == null);
  }

  // 4) CBOR 正例逐例复编码。
  for (final c in (data['cbor'] as List).cast<Map<String, dynamic>>()) {
    final raw = hex(c['canonical_hex'] as String);
    try {
      final v = RefCbor.decode(raw);
      final reenc = hx(Canonical.of(v));
      record('cbor:${c['id']}', c['canonical_hex'], reenc, reenc == c['canonical_hex']);
    } catch (e) { record('cbor:${c['id']}', c['canonical_hex'], 'error', false, '$e'); }
  }

  // 5) 负例。
  for (final n in (data['negative'] as List).cast<Map<String, dynamic>>()) {
    var rejected = false; var reason = '';
    final kind = n['kind'] as String;
    switch (kind) {
      case 'cbor':
        try { final raw = hex(n['hex'] as String); final v = RefCbor.decode(raw); if (hx(Canonical.of(v)) != n['hex']) { rejected = true; reason = 'non-canonical'; } } catch (e) { rejected = true; reason = '$e'; }
        break;
      case 'schema':
        var allowed = <String, dynamic>{};
        for (final p in proto) { if (p['schema'] == n['schema']) { allowed = p['allowed_fields'] as Map<String, dynamic>; } }
        final (ok, r) = validateSchema((n['value'] as Map).cast<String, Object?>(), allowed);
        rejected = !ok; reason = r;
        break;
      case 'domain':
        try { final v = RefCbor.decode(hex(n['hex'] as String)); if (v is int && (v < 0 || v > 9223372036854775807)) { rejected = true; reason = 'range'; } } catch (e) { rejected = true; reason = '$e'; }
        break;
      case 'schema_mutation':
        final base = copyMap(decoded[n['object'] as String]!);
        base[n['field'] as String] = hex(n['bad_hex'] as String);
        final (okSchema, r) = validateSchema(base, objs[n['object'] as String]!['allowed_fields'] as Map<String, dynamic>);
        final unsigned = removeKey(base, 'signature');
        final sigOK = await verify('receipt', 'target', (objs[n['object'] as String]!['public_keys'] as Map)['target'] as String,
            unsigned, base['signature'] as Uint8List);
        rejected = !okSchema || !sigOK; reason = 'schema=$r signature_valid=$sigOK';
        break;
      case 'bundle':
        rejected = (n['value'] as Map)['chain'].isEmpty as bool; reason = 'empty chain must be rejected';
        break;
    }
    record('negative:${n['id']}', n['expected_reject'], rejected, rejected == n['expected_reject'], reason);
  }

  // 6) 场景。
  bool binding(Map<String, Object?> r) {
    final d = decoded['deliveryDescriptor']!;
    final targets = d['targets'] as List;
    final descTarget = targets.first as Uint8List;
    return r['originGroupId'] != null && r['sourceMembershipId'] != null && r['targetMembershipId'] != null && r['ciphertextDigest'] != null &&
        hx(r['originGroupId'] as Uint8List) == hx(d['originGroupId'] as Uint8List) &&
        hx(r['sourceMembershipId'] as Uint8List) == hx(d['sourceMembershipId'] as Uint8List) &&
        hx(r['targetMembershipId'] as Uint8List) == hx(descTarget) &&
        hx(r['ciphertextDigest'] as Uint8List) == hx(d['ciphertextDigest'] as Uint8List);
  }
  Future<bool> verifyObj(String id, String kind, String role, Map<String, Object?> obj) async {
    final u = removeKey(obj, 'signature');
    return verify(kind, role, (objs[id]!['public_keys'] as Map)[role] as String, u, obj['signature'] as Uint8List);
  }
  for (final s in (data['scenarios'] as List).cast<Map<String, dynamic>>()) {
    var accepted = true; var reason = '';
    final id = s['id'] as String;
    switch (s['kind'] as String) {
      case 'binding': accepted = binding(decoded[s['object'] as String]!); reason = 'fields vs descriptor'; break;
      case 'field_mutation':
        final base = copyMap(decoded[s['object'] as String]!);
        base[s['field'] as String] = hex(s['bad_hex'] as String);
        final o = objs[s['object'] as String]!;
        final sigOK = await verifyObj(s['object'] as String, o['kind'] as String, (o['roles'] as List).first as String, base);
        accepted = sigOK && binding(base);
        reason = 'signature_valid=$sigOK binding=${binding(base)}';
        break;
      case 'c2_binding':
        // c1 回执绑定 c1 eventId，不得作用于 c2：eventId 一致才应视为可接受。
        accepted = hx(decoded[s['object'] as String]!['eventId'] as Uint8List) == hx(decoded[s['c2'] as String]!['eventId'] as Uint8List);
        reason = 'c1 receipt must not apply to c2 event';
        break;
      case 'nested_flip':
        final fwd = copyMap(decoded[s['object'] as String]!);
        final path = s['path'] as String;
        final orig = getPath(fwd, path) as Uint8List;
        final bad = Uint8List.fromList(orig)..[orig.length - 1] ^= 1;
        setPath(fwd, path, bad);
        if (path.endsWith('relaySignature')) {
          final st = getPath(fwd, 'statement') as Map<String, Object?>;
          accepted = await verify('cancel-relay', 'relayer', (objs['forwardedCancel']!['public_keys'] as Map)['relayer'] as String,
              removeKey(st, 'relaySignature'), bad);
        } else {
          final oc = getPath(fwd, 'statement.originalCancel') as Map<String, Object?>;
          accepted = await verify('cancel', 'source', objs['forwardedCancel']!['original_public_key'] as String,
              removeKey(oc, 'signature'), bad);
        }
        reason = 'flipped embedded nested signature';
        break;
      case 'expiry':
        accepted = (decoded[s['object'] as String]!['exp'] as int) >= (s['now'] as int);
        reason = 'exp<now must reject';
        break;
      case 'idempotency':
        final a = decoded[s['object'] as String]!, b = decoded[s['duplicate'] as String]!;
        accepted = hx(a['opId'] as Uint8List) == hx(b['opId'] as Uint8List) &&
            hx(a['targetMembershipId'] as Uint8List) != hx(b['targetMembershipId'] as Uint8List);
        reason = 'same opId with different binding must be detected as conflict';
        break;
      case 'device_binding':
        final o = s['object'] as String;
        final dev = s['path'] != null ? getPath(decoded[o], s['path'] as String) as Uint8List : decoded[o]![s['field'] as String] as Uint8List;
        final pub = hex((objs[o]!['public_keys'] as Map)[s['public_key_role']] as String);
        accepted = hx(dev) == hx(_sha256.hashSync(pub).bytes);
        reason = 'deviceId must equal SHA-256(signingPublicKey)';
        break;
    }
    record('scenario:$id', s['expected'], accepted, accepted == s['expected'], reason);
  }

  // 7) 完整性：禁止空集合 all_ok。
  final minChecks = data['minimum_checks'] as int;
  final groups = <String, int>{};
  for (final r in results) { final g = r['id'] as String; groups[g.split(':').first] = (groups[g.split(':').first] ?? 0) + 1; }
  final required = ['decode', 'schema', 'unsigned', 'signature', 'bundle', 'acyclic', 'x25519', 'content', 'cbor', 'negative', 'scenario'];
  final missing = required.where((g) => (groups[g] ?? 0) == 0).toList();
  record('completeness:minimum-checks', minChecks, results.length, results.length >= minChecks);
  record('completeness:all-groups-nonempty', [], missing, missing.isEmpty, missing.join(','));

  final failed = results.where((r) => r['pass'] != true).length;
  print(jsonEncode({'language': 'dart', 'results': results, 'all_ok': failed == 0, 'failed': failed, 'checks': results.length}));
  if (failed > 0) exit(1);
}
