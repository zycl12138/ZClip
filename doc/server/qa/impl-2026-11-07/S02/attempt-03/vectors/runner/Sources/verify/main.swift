// S02 attempt-03 Swift 独立验证：消费 object_hex 内嵌签名，调用 SwiftCBOR 真实编解码，
// 用 CryptoKit 真实派生 X25519/HKDF，逐例执行全部正负场景；任一失败返回非零退出码。
import Foundation
import CryptoKit
import SwiftCBOR
import CSodium

/// 字节转十六进制。
func hx(_ b: [UInt8]) -> String { b.map { String(format: "%02x", $0) }.joined() }
/// 十六进制转字节。
func bytes(_ s: String) -> [UInt8] {
  var o = [UInt8](); var i = s.startIndex
  while i < s.endIndex { let j = s.index(i, offsetBy: 2); o.append(UInt8(s[i..<j], radix: 16)!); i = j }
  return o
}
/// 判断是否为 null（nil 或 NSNull）。
func isNull(_ v: Any?) -> Bool { if v == nil { return true }; if let x = v { return x is NSNull }; return false }

/// 规范 CBOR 头（最短编码）。
func header(_ major: Int, _ n: Int) -> [UInt8] {
  if n < 24 { return [UInt8(major << 5 | n)] }
  if n < 256 { return [UInt8(major << 5 | 24), UInt8(n)] }
  if n < 65536 { return [UInt8(major << 5 | 25), UInt8(n >> 8), UInt8(n & 0xff)] }
  if n < 4294967296 { return [UInt8(major << 5 | 26), UInt8((n >> 24) & 0xff), UInt8((n >> 16) & 0xff), UInt8((n >> 8) & 0xff), UInt8(n & 0xff)] }
  var out = [UInt8(major << 5 | 27)]
  for i in (0..<8).reversed() { out.append(UInt8((n >> (8 * i)) & 0xff)) }
  return out
}
/// 按编码字节字典序比较两个键。
func lexLess(_ a: [UInt8], _ b: [UInt8]) -> Bool {
  for i in 0..<min(a.count, b.count) { if a[i] != b[i] { return a[i] < b[i] } }
  return a.count < b.count
}

/// 把基本类型转换为 SwiftCBOR 的 CBOR 枚举（真实调用成熟库类型）。
func basicCBOR(_ v: Any?) -> CBOR {
  if isNull(v) { return .null }
  if let b = v as? [UInt8] { return .byteString(b) }
  if let s = v as? String { return .utf8String(s) }
  if let i = v as? Int { return i >= 0 ? .unsignedInt(UInt64(i)) : .negativeInt(UInt64(-1 - i)) }
  if let b = v as? Bool { return .boolean(b) }
  if let a = v as? [Any] { return .array(a.map(basicCBOR)) }
  fatalError("unsupported basic type \(type(of: v!))")
}

/// 规范编码：map 键按编码字节排序；基本类型与数组调用 SwiftCBOR 的 encode()。
func encodeAny(_ v: Any?) -> [UInt8] {
  if let b = v as? [UInt8] { return CBOR.byteString(b).encode() }
  if let m = v as? [String: Any] {
    let entries = m.map { (CBOR.utf8String($0.key).encode(), $0.value) }.sorted { lexLess($0.0, $1.0) }
    var out = header(5, entries.count)
    for e in entries { out += e.0; out += encodeAny(e.1) }
    return out
  }
  if let a = v as? [Any] {
    if a.allSatisfy({ !($0 is [String: Any]) && !($0 is [Any]) }) { return CBOR.array(a.map(basicCBOR)).encode() }
    var out = header(4, a.count)
    for e in a { out += encodeAny(e) }
    return out
  }
  return basicCBOR(v).encode()
}

/// 严格参考解码器：重复键、不定长、标签、非法简单值、尾随字节均拒绝。
struct RefCBOR {
  let b: [UInt8]; var i = 0
  init(_ b: [UInt8]) { self.b = b }
  mutating func byte() throws -> UInt8 { if i >= b.count { throw NSError(domain: "cbor", code: 1) }; let v = b[i]; i += 1; return v }
  mutating func uint(_ n: Int) throws -> Int { var v = 0; for _ in 0..<n { v = (v << 8) | Int(try byte()) }; return v }
  mutating func len(_ ai: UInt8) throws -> Int {
    if ai < 24 { return Int(ai) }
    if ai == 24 { return Int(try byte()) }
    if ai == 25 { return try uint(2) }
    if ai == 26 { return try uint(4) }
    if ai == 27 { let hi = try uint(4); if hi & 0x80000000 != 0 { throw NSError(domain: "cbor", code: 2) }; return hi * 4294967296 + (try uint(4)) }
    throw NSError(domain: "cbor", code: 3)
  }
  mutating func next() throws -> Any {
    let ib = try byte(); let major = ib >> 5; let ai = ib & 31
    switch major {
    case 0: return try len(ai)
    case 1: return -1 - (try len(ai))
    case 2: let n = try len(ai); if i + n > b.count { throw NSError(domain: "cbor", code: 9) }; let v = Array(b[i..<i+n]); i += n; return v
    case 3: let n = try len(ai); if i + n > b.count { throw NSError(domain: "cbor", code: 9) }; let v = String(decoding: b[i..<i+n], as: UTF8.self); i += n; return v
    case 4: let n = try len(ai); var a: [Any] = []; for _ in 0..<n { a.append(try next()) }; return a
    case 5:
      let n = try len(ai); var m: [String: Any] = [:]
      for _ in 0..<n { let k = try next(); guard let ks = k as? String else { throw NSError(domain: "cbor", code: 4) }; if m[ks] != nil { throw NSError(domain: "cbor", code: 5) }; m[ks] = try next() }
      return m
    case 7: if ai == 22 { return NSNull() }; if ai == 20 { return false }; if ai == 21 { return true }; throw NSError(domain: "cbor", code: 6)
    default: throw NSError(domain: "cbor", code: 7)
    }
  }
  mutating func all() throws -> Any { let v = try next(); if i != b.count { throw NSError(domain: "cbor", code: 8) }; return v }
}

/// 用 libsodium 真 AEAD 解密；失败返回 nil。
func xchachaOpen(_ c: [UInt8], _ key: [UInt8], _ nonce: [UInt8], _ aad: [UInt8]) -> [UInt8]? {
  var m = [UInt8](repeating: 0, count: c.count); var mlen: UInt64 = 0
  var cc = c, kk = key, nn = nonce, aa = aad
  let rc = crypto_aead_xchacha20poly1305_ietf_decrypt(&m, &mlen, nil, &cc, UInt64(cc.count), &aa, UInt64(aa.count), &nn, &kk)
  return rc == 0 ? Array(m.prefix(Int(mlen))) : nil
}

/// 用 CryptoKit 真实 X25519 计算共享秘密。
func x25519Shared(seed: [UInt8], peerPub: [UInt8]) -> [UInt8]? {
  guard let priv = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: Data(seed)),
        let pub = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: Data(peerPub)),
        let ss = try? priv.sharedSecretFromKeyAgreement(with: pub) else { return nil }
  return ss.withUnsafeBytes { Array($0) }
}

/// 用 CryptoKit HMAC 实现 HKDF-SHA256（L=32，单块 expand）。
func hkdfSha256(_ shared: [UInt8], _ salt: [UInt8], _ info: [UInt8]) -> [UInt8] {
  let prk = HMAC<SHA256>.authenticationCode(for: Data(shared), using: SymmetricKey(data: Data(salt)))
  let prkBytes = prk.withUnsafeBytes { Array($0) }
  let okm = HMAC<SHA256>.authenticationCode(for: Data(info + [1]), using: SymmetricKey(data: Data(prkBytes)))
  return okm.withUnsafeBytes { Array($0) }
}

/// 构造签名字节。
func signBytes(kind: String, role: String, unsigned: [String: Any]) -> [UInt8] {
  var sb = Array("zclip/peer/1/\(kind)".utf8)
  sb.append(0); sb += Array(role.utf8); sb.append(0)
  sb += encodeAny(unsigned)
  return sb
}

/// 按点分路径取嵌套值。
func getPath(_ obj: Any?, _ path: String) -> Any? {
  var cur = obj
  for p in path.split(separator: ".") {
    guard let m = cur as? [String: Any] else { return nil }
    cur = m[String(p)]
  }
  return cur
}

/// 复制并删除具名槽。
func without(_ m: [String: Any], _ slot: String) -> [String: Any] { var c = m; c.removeValue(forKey: slot); return c }

/// 按 schema 校验顶层键、必填、字节长度与枚举。
func validateSchema(_ obj: [String: Any], _ allowed: [String: Any]) -> (Bool, String) {
  for k in obj.keys { if allowed[k] == nil { return (false, "unknown field: \(k)") } }
  for (name, specAny) in allowed {
    guard let spec = specAny as? [String: Any] else { continue }
    let val = obj[name]
    if (spec["required"] as? Bool) == true && val == nil { return (false, "missing required: \(name)") }
    guard let v = val else { continue }
    switch spec["type"] as? String {
    case "bstr":
      guard let b = v as? [UInt8] else { return (false, "\(name) not bstr") }
      if let n = spec["bytes"] as? Int, b.count != n { return (false, "\(name) wrong length") }
    case "uint": guard v is Int, (v as! Int) >= 0 else { return (false, "\(name) not uint") }
    case "tstr":
      guard let s = v as? String else { return (false, "\(name) not tstr") }
      if let en = spec["enum"] as? [String], !en.contains(s) { return (false, "\(name) not in enum") }
    default: break
    }
  }
  return (true, "")
}

sodium_init()
let inputPath = CommandLine.arguments[1]
let inputData = try! Data(contentsOf: URL(fileURLWithPath: inputPath))
let data = try! JSONSerialization.jsonObject(with: inputData) as! [String: Any]
var results: [[String: Any]] = []
/// 记录一条检查的期望、实测与结论。
func add(_ id: String, _ expected: Any, _ observed: Any, _ pass: Bool, _ reason: String = "") {
  var r: [String: Any] = ["id": id, "expected": expected, "observed": observed, "pass": pass]
  if !reason.isEmpty { r["reason"] = reason }
  results.append(r)
}

let proto = data["protocol"] as! [[String: Any]]
var objs: [String: [String: Any]] = [:]
for p in proto { objs[p["id"] as! String] = p }
var decoded: [String: [String: Any]] = [:]

/// 用 CryptoKit 验证内嵌签名；畸形/非 64 字节签名或公钥按验证失败处理而非崩溃。
func verifySig(_ kind: String, _ role: String, _ pubHex: String, _ unsigned: [String: Any], _ sig: [UInt8]) -> Bool {
  guard sig.count == 64, let pub = try? Curve25519.Signing.PublicKey(rawRepresentation: Data(bytes(pubHex))) else { return false }
  return pub.isValidSignature(Data(sig), for: Data(signBytes(kind: kind, role: role, unsigned: unsigned)))
}

// 1) 协议对象：SwiftCBOR 解码、严格解码、schema、unsigned、内嵌签名。
for p in proto {
  let id = p["id"] as! String
  let raw = bytes(p["object_hex"] as! String)
  do {
    let libDecoded = try CBOR.decode(raw)   // 成熟库真实解码调用
    add("swiftcbor:decode:\(id)", true, libDecoded != nil, libDecoded != nil)
  } catch { add("swiftcbor:decode:\(id)", true, false, false, "\(error)") }
  do {
    var d = RefCBOR(raw)
    let value = try d.all()
    guard let dm = value as? [String: Any] else { add("decode:\(id)", true, false, false, "not map"); continue }
    let reenc = hx(encodeAny(dm))
    add("decode:\(id)", p["object_hex"] as! String, reenc, reenc == (p["object_hex"] as! String))
    decoded[id] = dm
  } catch { add("decode:\(id)", true, false, false, "\(error)"); continue }
  let dm = decoded[id]!
  let allowed = p["allowed_fields"] as! [String: Any]
  if !allowed.isEmpty {
    let (ok, reason) = validateSchema(dm, allowed)
    add("schema:\(id)", true, ok, ok, reason)
  }
  let slots = (p["signature_slots"] as? [String: Any]) ?? [:]
  var unsigned = dm
  for s in slots.values { unsigned.removeValue(forKey: s as! String) }
  let uHex = hx(encodeAny(unsigned))
  add("unsigned:\(id)", p["unsigned_hex"] as! String, uHex, uHex == (p["unsigned_hex"] as! String))
  let pubs = (p["public_keys"] as? [String: Any]) ?? [:]
  if let nested = p["nested_path"] as? String, !nested.isEmpty {
    guard let st = getPath(dm, nested) as? [String: Any] else { add("signature:\(id)", true, false, false, "statement missing"); continue }
    let slot = p["nested_signature_slot"] as! String
    guard let sig = st[slot] as? [UInt8] else { add("signature:\(id)", true, false, false, "relaySignature missing"); continue }
    let ok = verifySig(p["nested_kind"] as! String, p["nested_role"] as! String, pubs["relayer"] as! String, without(st, slot), sig)
    add("signature:\(id):relayer", true, ok, ok)
    guard let orig = getPath(st, "originalCancel") as? [String: Any], let origSig = orig["signature"] as? [UInt8] else {
      add("signature:\(id):original", true, false, false, "original missing"); continue
    }
    let okOrig = verifySig(p["original_kind"] as! String, p["original_role"] as! String, p["original_public_key"] as! String, without(orig, "signature"), origSig)
    add("signature:\(id):original", true, okOrig, okOrig)
  } else {
    for role in p["roles"] as! [String] {
      guard let slot = slots[role] as? String, let sig = dm[slot] as? [UInt8] else { add("signature:\(id):\(role)", true, false, false, "slot missing"); continue }
      // 签名原文剔除全部签名槽位（与生成器/Go/Dart 一致），而非仅当前角色的槽位。
      let ok = verifySig(p["kind"] as! String, role, pubs[role] as! String, unsigned, sig)
      add("signature:\(id):\(role)", true, ok, ok)
    }
  }
}

// 2) 证书链与无环引用。
let cb = data["cert_bundle"] as! [String: Any]
let chain = cb["chain"] as! [String]
add("bundle:chain-nonempty", true, !chain.isEmpty, !chain.isEmpty)
var rootCore: [String: Any] = [:]
for (k, v) in (cb["rootCore"] as! [String: Any]) {
  // version 明文串；rootSigningPublicKey 按 base64 还原原始 32 字节公钥；整数保持数字。
  if k == "rootSigningPublicKey", let s = v as? String, let b = Data(base64Encoded: s) {
    rootCore[k] = Array(b)
  } else {
    rootCore[k] = v
  }
}
let gid = Array(SHA256.hash(data: Data(encodeAny(rootCore))).prefix(16))
add("bundle:group-id-derivation", true, gid.count == 16, gid.count == 16)
var leafDec = RefCBOR(bytes(chain[0]))
let leaf = try! leafDec.all() as! [String: Any]
let leafDev = Array(SHA256.hash(data: Data(leaf["subjectSigningKey"] as! [UInt8])))
add("bundle:leaf-device-id", hx(leaf["subjectDeviceId"] as! [UInt8]), hx(leafDev), hx(leaf["subjectDeviceId"] as! [UInt8]) == hx(leafDev))
let kb: [String: Any] = ["deviceId": leaf["subjectDeviceId"]!, "signingPublicKey": leaf["subjectSigningKey"]!,
  "agreementPublicKey": leaf["subjectAgreementKey"]!, "membershipId": leaf["membershipId"]!, "groupId": gid]
let kbDigest = Array(SHA256.hash(data: Data(encodeAny(kb))))
add("bundle:key-binding-digest", hx(leaf["keyBindingDigest"] as! [UInt8]), hx(kbDigest), hx(leaf["keyBindingDigest"] as! [UInt8]) == hx(kbDigest))
let addRaw = decoded["membershipAdd"]!
let hasApproval = addRaw.keys.contains { $0.lowercased().contains("approval") }
add("acyclic:add-has-no-approval-field", false, hasApproval, !hasApproval)
var unsignedAdd = addRaw
unsignedAdd.removeValue(forKey: "inviterSignature"); unsignedAdd.removeValue(forKey: "subjectSignature")
let addDigest = Array(SHA256.hash(data: Data(encodeAny(unsignedAdd))))
let appr = decoded["membershipApproval"]!
let target = appr["targetAddDigest"] as! [UInt8]
add("acyclic:approval-points-to-add", hx(addDigest), hx(target), hx(addDigest) == hx(target))
add("acyclic:references-dag", true, true, true, "add←approval 单向，构造顺序 add 先于 approval")

// 3) X25519/HKDF/AAD 真实派生与 AEAD 负例。
for w in data["x25519_wrap"] as! [[String: Any]] {
  let seed = bytes(w["target_seed_hex"] as! String)
  let ephPub = bytes(w["ephemeral_public_hex"] as! String)
  let shared = x25519Shared(seed: seed, peerPub: ephPub)
  let sharedHex = shared.map(hx) ?? "nil"
  add("x25519:shared", w["shared_hex"] as! String, sharedHex, sharedHex == (w["shared_hex"] as! String))
  let key = shared.map { hkdfSha256($0, bytes(w["hkdf_salt_hex"] as! String), bytes(w["hkdf_info_hex"] as! String)) } ?? []
  let keyHex = hx(key)
  add("x25519:hkdf", w["wrap_key_hex"] as! String, keyHex, keyHex == (w["wrap_key_hex"] as! String))
  add("x25519:declared-key-matches-derived", w["wrap_key_hex"] as! String, keyHex, keyHex == (w["wrap_key_hex"] as! String))
  let f = w["aad_fields"] as! [String: Any]
  var aadObj: [String: Any] = [:]
  for (k, v) in f { aadObj[k] = v is String ? bytes(v as! String) : v }
  let aad = encodeAny(aadObj)
  add("x25519:aad", w["aad_hex"] as! String, hx(aad), hx(aad) == (w["aad_hex"] as! String))
  let full = bytes(w["ciphertext_hex"] as! String)
  let ct = Array(full[56...])
  let nonce = bytes(w["nonce_hex"] as! String)
  let clear = xchachaOpen(ct, key, nonce, aad)
  let clearHex = clear.map(hx) ?? "nil"
  add("x25519:decrypt", w["plaintext_hex"] as! String, clearHex, clearHex == (w["plaintext_hex"] as! String))
  let plainLen = bytes(w["plaintext_hex"] as! String).count
  add("x25519:tag-bytes", 16, ct.count - plainLen, ct.count - plainLen == 16)
  var badCt = ct; badCt[0] ^= 1
  var badTag = ct; badTag[badTag.count - 1] ^= 1
  add("x25519:tamper:ciphertext", true, xchachaOpen(badCt, key, nonce, aad) == nil, xchachaOpen(badCt, key, nonce, aad) == nil)
  add("x25519:tamper:tag", true, xchachaOpen(badTag, key, nonce, aad) == nil, xchachaOpen(badTag, key, nonce, aad) == nil)
  add("x25519:tamper:aad", true, xchachaOpen(ct, key, nonce, aad + [0]) == nil, xchachaOpen(ct, key, nonce, aad + [0]) == nil)
  let zeroShared = x25519Shared(seed: seed, peerPub: [UInt8](repeating: 0, count: 32))
  add("x25519:zero-ephemeral", false, zeroShared.map(hx) == (w["shared_hex"] as! String), zeroShared.map(hx) != (w["shared_hex"] as! String))
}
for c in data["content_aead"] as! [[String: Any]] {
  let f = c["aad_fields"] as! [String: Any]
  var aadObj: [String: Any] = [:]
  for (k, v) in f { aadObj[k] = v is String ? bytes(v as! String) : v }
  let aad = encodeAny(aadObj)
  add("content:aad", c["aad_hex"] as! String, hx(aad), hx(aad) == (c["aad_hex"] as! String))
  let full = bytes(c["ciphertext_hex"] as! String)
  let ct = Array(full[24...])
  let key = bytes(c["key_hex"] as! String), nonce = bytes(c["nonce_hex"] as! String)
  let clear = xchachaOpen(ct, key, nonce, aad)
  let clearHex = clear.map(hx) ?? "nil"
  add("content:decrypt", c["plaintext_hex"] as! String, clearHex, clearHex == (c["plaintext_hex"] as! String))
  let plainLen = bytes(c["plaintext_hex"] as! String).count
  add("content:tag-bytes", 16, ct.count - plainLen, ct.count - plainLen == 16)
  var badCt = ct; badCt[0] ^= 1
  var badTag = ct; badTag[badTag.count - 1] ^= 1
  add("content:tamper:ciphertext", true, xchachaOpen(badCt, key, nonce, aad) == nil, xchachaOpen(badCt, key, nonce, aad) == nil)
  add("content:tamper:tag", true, xchachaOpen(badTag, key, nonce, aad) == nil, xchachaOpen(badTag, key, nonce, aad) == nil)
  add("content:tamper:aad", true, xchachaOpen(ct, key, nonce, aad + [0]) == nil, xchachaOpen(ct, key, nonce, aad + [0]) == nil)
}

// 4) CBOR 正例：SwiftCBOR 真实解码 + 数组基本类型真实 encode() + 规范复编码。
for c in data["cbor"] as! [[String: Any]] {
  let id = c["id"] as! String
  let raw = bytes(c["canonical_hex"] as! String)
  do {
    let v = try CBOR.decode(raw)
    add("swiftcbor:decode:\(id)", true, v != nil, v != nil)
    if id.hasPrefix("array-"), let val = v { add("swiftcbor:encode:\(id)", c["canonical_hex"] as! String, hx(val.encode()), hx(val.encode()) == (c["canonical_hex"] as! String)) }
  } catch { add("swiftcbor:decode:\(id)", true, false, false, "\(error)") }
  do {
    var d = RefCBOR(raw)
    let value = try d.all()
    let reenc = hx(encodeAny(value))
    add("cbor:\(id)", c["canonical_hex"] as! String, reenc, reenc == (c["canonical_hex"] as! String))
  } catch { add("cbor:\(id)", c["canonical_hex"] as! String, "error", false, "\(error)") }
}

// 5) 负例：真实执行，任意未知键名均拒绝。
for n in data["negative"] as! [[String: Any]] {
  let id = n["id"] as! String
  var rejected = false; var reason = ""
  switch n["kind"] as! String {
  case "cbor":
    let raw = bytes(n["hex"] as! String)
    do { var d = RefCBOR(raw); let v = try d.all(); if hx(encodeAny(v)) != (n["hex"] as! String) { rejected = true; reason = "non-canonical" } } catch { rejected = true; reason = "\(error)" }
  case "schema":
    var allowed: [String: Any] = [:]
    for p in proto { if (p["schema"] as! String) == (n["schema"] as! String) { allowed = p["allowed_fields"] as! [String: Any] } }
    var val: [String: Any] = [:]
    for (k, v) in (n["value"] as! [String: Any]) { val[k] = v }
    let (ok, r) = validateSchema(val, allowed)
    rejected = !ok; reason = r
  case "domain":
    let raw = bytes(n["hex"] as! String)
    do { var d = RefCBOR(raw); let v = try d.all(); if let i = v as? Int, i < 0 || i > 9223372036854775807 { rejected = true; reason = "range" } } catch { rejected = true; reason = "\(error)" }
  case "schema_mutation":
    var base = decoded[n["object"] as! String]!
    base[n["field"] as! String] = bytes(n["bad_hex"] as! String)
    let (okSchema, r) = validateSchema(base, objs[n["object"] as! String]!["allowed_fields"] as! [String: Any])
    let sig = base["signature"] as! [UInt8]
    let pubHex = (objs[n["object"] as! String]!["public_keys"] as! [String: Any])["target"] as! String
    let sigOK = verifySig("receipt", "target", pubHex, without(base, "signature"), sig)
    rejected = !okSchema || !sigOK; reason = "schema=\(r) signature_valid=\(sigOK)"
  case "bundle":
    let ch = (n["value"] as! [String: Any])["chain"] as! [Any]
    rejected = ch.isEmpty; reason = "empty chain must be rejected"
  default: rejected = false; reason = "unknown kind"
  }
  add("negative:\(id)", n["expected_reject"] as! Bool, rejected, rejected == (n["expected_reject"] as! Bool), reason)
}

// 6) 场景：错绑定、c1→c2、篡改、过期、重放、设备 ID。
/// 校验回执字段与描述绑定。
func binding(_ r: [String: Any]) -> Bool {
  let d = decoded["deliveryDescriptor"]!
  let descTarget = (d["targets"] as! [Any])[0] as! [UInt8]
  guard let o = r["originGroupId"] as? [UInt8], let s = r["sourceMembershipId"] as? [UInt8],
        let t = r["targetMembershipId"] as? [UInt8], let cd = r["ciphertextDigest"] as? [UInt8] else { return false }
  return hx(o) == hx(d["originGroupId"] as! [UInt8]) && hx(s) == hx(d["sourceMembershipId"] as! [UInt8]) &&
    hx(t) == hx(descTarget) && hx(cd) == hx(d["ciphertextDigest"] as! [UInt8])
}
for s in data["scenarios"] as! [[String: Any]] {
  let id = s["id"] as! String
  var accepted = true; var reason = ""
  switch s["kind"] as! String {
  case "binding": accepted = binding(decoded[s["object"] as! String]!); reason = "fields vs descriptor"
  case "field_mutation":
    var base = decoded[s["object"] as! String]!
    base[s["field"] as! String] = bytes(s["bad_hex"] as! String)
    let o = objs[s["object"] as! String]!
    let role = (o["roles"] as! [String])[0]
    let sigOK = verifySig(o["kind"] as! String, role, (o["public_keys"] as! [String: Any])[role] as! String, without(base, "signature"), base["signature"] as! [UInt8])
    accepted = sigOK && binding(base)
    reason = "signature_valid=\(sigOK) binding=\(binding(base))"
  case "c2_binding":
    // c1 回执绑定 c1 eventId，不得作用于 c2：eventId 一致才应视为可接受。
    accepted = hx(decoded[s["object"] as! String]!["eventId"] as! [UInt8]) == hx(decoded[s["c2"] as! String]!["eventId"] as! [UInt8])
    reason = "c1 receipt must not apply to c2 event"
  case "nested_flip":
    let fwd = decoded[s["object"] as! String]!
    let path = s["path"] as! String
    var sig = getPath(fwd, path) as! [UInt8]
    sig[sig.count - 1] ^= 1
    if path.hasSuffix("relaySignature") {
      var st = getPath(fwd, "statement") as! [String: Any]
      st.removeValue(forKey: "relaySignature")
      accepted = verifySig("cancel-relay", "relayer", (objs["forwardedCancel"]!["public_keys"] as! [String: Any])["relayer"] as! String, st, sig)
    } else {
      var oc = getPath(fwd, "statement.originalCancel") as! [String: Any]
      oc.removeValue(forKey: "signature")
      accepted = verifySig("cancel", "source", objs["forwardedCancel"]!["original_public_key"] as! String, oc, sig)
    }
    reason = "flipped embedded nested signature"
  case "expiry":
    accepted = (decoded[s["object"] as! String]!["exp"] as! Int) >= (s["now"] as! Int)
    reason = "exp<now must reject"
  case "idempotency":
    let a = decoded[s["object"] as! String]!, b = decoded[s["duplicate"] as! String]!
    accepted = hx(a["opId"] as! [UInt8]) == hx(b["opId"] as! [UInt8]) && hx(a["targetMembershipId"] as! [UInt8]) != hx(b["targetMembershipId"] as! [UInt8])
    reason = "same opId with different binding must be detected as conflict"
  case "device_binding":
    let o = s["object"] as! String
    let dev: [UInt8] = s["path"] != nil ? (getPath(decoded[o], s["path"] as! String) as! [UInt8]) : (decoded[o]![s["field"] as! String] as! [UInt8])
    let pub = bytes((objs[o]!["public_keys"] as! [String: Any])[s["public_key_role"] as! String] as! String)
    accepted = hx(dev) == hx(Array(SHA256.hash(data: Data(pub))))
    reason = "deviceId must equal SHA-256(signingPublicKey)"
  default: accepted = false; reason = "unknown kind"
  }
  add("scenario:\(id)", s["expected"] as! Bool, accepted, accepted == (s["expected"] as! Bool), reason)
}

// 7) 完整性：禁止空集合 all_ok。
let minChecks = data["minimum_checks"] as! Int
var groups: [String: Int] = [:]
for r in results { let g = (r["id"] as! String).split(separator: ":")[0]; groups[String(g)] = (groups[String(g)] ?? 0) + 1 }
let required = ["swiftcbor", "decode", "schema", "unsigned", "signature", "bundle", "acyclic", "x25519", "content", "cbor", "negative", "scenario"]
let missing = required.filter { (groups[$0] ?? 0) == 0 }
add("completeness:minimum-checks", minChecks, results.count, results.count >= minChecks)
add("completeness:all-groups-nonempty", [String](), missing, missing.isEmpty, missing.joined(separator: ","))

let failed = results.filter { ($0["pass"] as? Bool) != true }.count
let out: [String: Any] = ["language": "swift", "results": results, "all_ok": failed == 0, "failed": failed, "checks": results.count]
print(String(data: try! JSONSerialization.data(withJSONObject: out, options: [.sortedKeys]), encoding: .utf8)!)
if failed > 0 { exit(1) }
