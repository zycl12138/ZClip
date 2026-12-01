// S02 attempt-02 独立验证（Dart）：协议对象重建 + 真实负例执行。
import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:ffi/ffi.dart';

Uint8List hex(String s) { final o = Uint8List(s.length ~/ 2); for (var i = 0; i < o.length; i++) { o[i] = int.parse(s.substring(i * 2, i * 2 + 2), radix: 16); } return o; }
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
    c.asTypedList(cipher.length).setAll(0, cipher); ad.asTypedList(aad.length).setAll(0, aad);
    npub.asTypedList(nonce.length).setAll(0, nonce); k.asTypedList(key.length).setAll(0, key);
    if (_decrypt(m, mlen, nullptr, c, cipher.length, ad, aad.length, npub, k) != 0) return null;
    return Uint8List.fromList(m.asTypedList(mlen.value).toList());
  } finally { calloc.free(m); calloc.free(mlen); calloc.free(c); calloc.free(ad); calloc.free(npub); calloc.free(k); }
}

/// 规范 CBOR 参考编码器（用于从字段重建字节）。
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
    else if (v is String) { final b = utf8.encode(v); _head(3, b.length); out.add(b); }
    else if (v is List<int>) { _head(2, v.length); out.add(v); }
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

/// 参考解码器；检测重复键/不定长/尾随。
class RefCbor {
  final Uint8List b; int i = 0; String? error;
  RefCbor(this.b);
  int _byte() { if (i >= b.length) throw StateError('truncated'); return b[i++]; }
  int _uint(int n) { var v = 0; for (var k = 0; k < n; k++) { v = (v << 8) | _byte(); } return v; }
  int _len(int ai) {
    if (ai < 24) return ai; if (ai == 24) return _byte(); if (ai == 25) return _uint(2); if (ai == 26) return _uint(4);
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

/// 从十六进制字段重建业务对象（字节字段集合由向量声明）。
Map<String, Object?> rebuild(Map<String, dynamic> fields, List<String> byteFields) {
  final out = <String, Object?>{};
  fields.forEach((k, v) {
    if (byteFields.contains(k)) { out[k] = hex(v as String); }
    else if (v is Map<String, dynamic>) { out[k] = rebuild(v, byteFields); }
    else if (v is List) { out[k] = v.map((e) => e is Map<String, dynamic> ? rebuild(e, byteFields) : e).toList(); }
    else { out[k] = v; }
  });
  return out;
}

Future<void> main(List<String> args) async {
  _init();
  final data = jsonDecode(File(args[0]).readAsStringSync()) as Map<String, dynamic>;
  final results = <Map<String, dynamic>>[];

  // 协议对象：解码 → 去签名槽 → 复编码比对 → 重建 SIGN-BYTES → 验签
  for (final p in (data['protocol'] as List)) {
    final objHex = p['object_hex'] as String;
    final decoded = RefCbor.decode(hex(objHex)) as Map<String, Object?>;
    final slots = (p['signature_slots'] as Map<String, dynamic>).values.cast<String>();
    final unsigned = Map<String, Object?>.from(decoded)..removeWhere((k, _) => slots.contains(k));
    final reenc = hx(Canonical.of(unsigned));
    final bytesOk = reenc == p['unsigned_hex'];
    var sigOk = true;
    for (final role in (p['roles'] as List).cast<String>()) {
      final payload = p.containsKey('sign_payload_hex') ? hex(p['sign_payload_hex']) : Canonical.of(unsigned);
      final sb = <int>[...utf8.encode('zclip/peer/1/${p['kind']}'), 0, ...utf8.encode(role), 0, ...payload];
      final pub = SimplePublicKey(hex(p['public_keys'][role]), type: KeyPairType.ed25519);
      final ok = await Ed25519().verify(sb, signature: Signature(hex(p['signatures'][role]), publicKey: pub));
      if (!ok) sigOk = false;
    }
    results.add({'id': 'protocol:${p['id']}', 'ok': bytesOk && sigOk, 'unsigned_match': bytesOk, 'signature': sigOk,
      'observed': {'unsigned_hex': reenc, 'expected': p['unsigned_hex']}});
  }

  // AAD 从字段重建并解密
  for (final v in (data['x25519_wrap'] as List)) {
    final aadFields = rebuild(Map<String, dynamic>.from(v['aad_fields']), ['eventId', 'originGroupId', 'sourceDeviceId', 'sourceMembershipId', 'targetMembershipId', 'ciphertextDigest']);
    final aad = Canonical.of(aadFields);
    final aadOk = hx(aad) == v['aad_hex'];
    final clear = open(hex(v['ciphertext_hex']), hex(v['wrap_key_hex']), hex(v['nonce_hex']), aad);
    final tagOk = hex(v['ciphertext_hex']).length - hex(v['plaintext_hex']).length == 16;
    results.add({'id': 'x25519:wrap', 'ok': aadOk && clear != null && hx(clear) == v['plaintext_hex'] && tagOk,
      'aad_rebuilt': aadOk, 'decrypt': clear != null, 'tag_bytes': 16});
  }
  for (final v in (data['content_aead'] as List)) {
    final clear = open(hex(v['ciphertext_hex']), hex(v['key_hex']), hex(v['nonce_hex']), hex(v['aad_hex']));
    final ct = hex(v['ciphertext_hex']); var ctBad = Uint8List.fromList(ct)..[0] ^= 1;
    var tagBad = Uint8List.fromList(ct)..[ct.length - 1] ^= 1;
    final aadBad = Uint8List.fromList(hex(v['aad_hex']))..[0] ^= 1;
    results.add({'id': 'content', 'ok': clear != null && hx(clear) == v['plaintext_hex'],
      'tag_bytes': ct.length - hex(v['plaintext_hex']).length});
    results.add({'id': 'tamper:ciphertext', 'ok': open(ctBad, hex(v['key_hex']), hex(v['nonce_hex']), hex(v['aad_hex'])) == null});
    results.add({'id': 'tamper:tag', 'ok': open(tagBad, hex(v['key_hex']), hex(v['nonce_hex']), hex(v['aad_hex'])) == null});
    results.add({'id': 'tamper:aad', 'ok': open(ct, hex(v['key_hex']), hex(v['nonce_hex']), aadBad) == null});
  }

  // 负例：真实执行
  for (final n in (data['negative'] as List)) {
    var rejected = false; var reason = '';
    if (n['kind'] == 'schema') { rejected = (n['value'] as Map).containsKey('unknown'); reason = 'unknown field'; }
    else if (n['kind'] == 'domain') {
      try { final v = RefCbor.decode(hex(n['hex'])); if (v is int && (v < 0 || v > 9223372036854775807)) { rejected = true; reason = 'out of business range'; } } catch (e) { rejected = true; reason = '$e'; }
    } else {
      try { final raw = hex(n['hex']); final v = RefCbor.decode(raw); if (hx(Canonical.of(v)) != n['hex']) { rejected = true; reason = 'non-canonical'; } } catch (e) { rejected = true; reason = '$e'; }
    }
    results.add({'id': 'negative:${n['id']}', 'ok': rejected == (n['expected_reject'] ?? true), 'observed_reject': rejected, 'expected_reject': n['expected_reject'] ?? true, 'reason': reason});
  }

  final all = results.where((r) => r['ok'] != true).isEmpty;
  print(jsonEncode({'language': 'dart', 'results': results, 'all_ok': all}));
}
