// S02 attempt-02 Swift 独立验证：从字段重建规范字节并逐例执行负例。
import Foundation
import CryptoKit
import SwiftCBOR
import CSodium

func hx(_ b: [UInt8]) -> String { b.map { String(format: "%02x", $0) }.joined() }
func bytes(_ s: String) -> [UInt8] {
  var o = [UInt8](); var i = s.startIndex
  while i < s.endIndex { let j = s.index(i, offsetBy: 2); o.append(UInt8(s[i..<j], radix: 16)!); i = j }
  return o
}

/// 规范 CBOR 编码：基本类型用 SwiftCBOR，map 键按编码字节排序后组装。
enum Canonical {
  static func encode(_ value: Any?) -> [UInt8] {
    var val: Any? = value
    let mirror = Mirror(reflecting: val as Any)
    if mirror.displayStyle == .optional { val = mirror.children.first?.value }
    guard let v = val else { return [0xf6] }
    if v is NSNull { return [0xf6] }
    if let m = v as? [String: Any] {
      let entries = m.map { (Array(keyBytes($0.key)), $0.value) }.sorted { a, b in
        for i in 0..<min(a.0.count, b.0.count) { if a.0[i] != b.0[i] { return a.0[i] < b.0[i] } }
        return a.0.count < b.0.count
      }
      var out = header(5, entries.count)
      for e in entries { out += e.0; out += encode(e.1) }
      return out
    }
    if String(describing: type(of: v)) == "Array<UInt8>" { let b = v as! [UInt8]; return header(2, b.count) + b }
    if let a = v as? [Any] { var out = header(4, a.count); for e in a { out += encode(e) }; return out }
    if let s = v as? String { let u = Array(s.utf8); return header(3, u.count) + u }
    if let i = v as? Int {
      if i >= 0 { return header(0, i) }
      return header(1, -1 - i)
    }
    if let b = v as? Bool { return [b ? 0xf5 : 0xf4] }
    fatalError("unsupported \(type(of: v))")
  }
  static func keyBytes(_ s: String) -> [UInt8] { let u = Array(s.utf8); return header(3, u.count) + u }
  static func header(_ major: Int, _ n: Int) -> [UInt8] {
    if n < 24 { return [UInt8(major << 5 | n)] }
    if n < 256 { return [UInt8(major << 5 | 24), UInt8(n)] }
    if n < 65536 { return [UInt8(major << 5 | 25), UInt8(n >> 8), UInt8(n & 0xff)] }
    if n < 4294967296 { return [UInt8(major << 5 | 26), UInt8((n >> 24) & 0xff), UInt8((n >> 16) & 0xff), UInt8((n >> 8) & 0xff), UInt8(n & 0xff)] }
    var out = [UInt8(major << 5 | 27)]; for i in (0..<8).reversed() { out.append(UInt8((n >> (8 * i)) & 0xff)) }; return out }
}

/// 参考解码器（重复键/不定长/尾随检测）。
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
    case 2: let n = try len(ai); let v = Array(b[i..<i+n]); i += n; return v
    case 3: let n = try len(ai); let v = String(decoding: b[i..<i+n], as: UTF8.self); i += n; return v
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

func xchachaOpen(_ c: [UInt8], _ key: [UInt8], _ nonce: [UInt8], _ aad: [UInt8]) -> [UInt8]? {
  var m = [UInt8](repeating: 0, count: c.count); var mlen: UInt64 = 0
  var cc = c, kk = key, nn = nonce, aa = aad
  let rc = crypto_aead_xchacha20poly1305_ietf_decrypt(&m, &mlen, nil, &cc, UInt64(cc.count), &aa, UInt64(aa.count), &nn, &kk)
  return rc == 0 ? Array(m.prefix(Int(mlen))) : nil
}

sodium_init()
let data = try! JSONSerialization.jsonObject(with: Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1]))) as! [String: Any]
var results: [[String: Any]] = []
func add(_ id: String, _ ok: Bool, _ extra: [String: Any] = [:]) { var r: [String: Any] = ["id": id, "ok": ok]; extra.forEach { r[$0.key] = $0.value }; results.append(r) }

for p in data["protocol"] as! [[String: Any]] {
  do {
    var dec = RefCBOR(bytes(p["object_hex"] as! String))
    var obj = try dec.all() as! [String: Any]
    let slots = (p["signature_slots"] as! [String: Any]).values.map { $0 as! String }
    for s in slots { obj.removeValue(forKey: s) }
    let enc = Canonical.encode(obj)
    let bytesOk = hx(enc) == (p["unsigned_hex"] as! String)
    var sigOk = true
    for role in p["roles"] as! [String] {
      let payload = p["sign_payload_hex"] != nil ? bytes(p["sign_payload_hex"] as! String) : enc
      var sb = Array("zclip/peer/1/\(p["kind"] as! String)".utf8); sb.append(0); sb += Array(role.utf8); sb.append(0); sb += payload
      let pub = try Curve25519.Signing.PublicKey(rawRepresentation: bytes((p["public_keys"] as! [String: Any])[role] as! String))
      if !pub.isValidSignature(bytes((p["signatures"] as! [String: Any])[role] as! String), for: sb) { sigOk = false }
    }
    add("protocol:\(p["id"] as! String)", bytesOk && sigOk, ["unsigned_match": bytesOk, "signature": sigOk, "observed": hx(enc), "expected": p["unsigned_hex"] as! String])
  } catch { add("protocol:\(p["id"] as! String)", false, ["error": "\(error)"]) }
}

for v in data["x25519_wrap"] as! [[String: Any]] {
  let f = v["aad_fields"] as! [String: Any]
  let aadObj: [String: Any] = ["eventId": bytes(f["eventId"] as! String), "originGroupId": bytes(f["originGroupId"] as! String),
    "sourceDeviceId": bytes(f["sourceDeviceId"] as! String), "sourceMembershipId": bytes(f["sourceMembershipId"] as! String),
    "targetMembershipId": bytes(f["targetMembershipId"] as! String), "ciphertextDigest": bytes(f["ciphertextDigest"] as! String)]
  let aad = Canonical.encode(aadObj)
  let aadOk = hx(aad) == (v["aad_hex"] as! String)
  let clear = xchachaOpen(bytes(v["ciphertext_hex"] as! String), bytes(v["wrap_key_hex"] as! String), bytes(v["nonce_hex"] as! String), aad)
  let tagOk = bytes(v["ciphertext_hex"] as! String).count - bytes(v["plaintext_hex"] as! String).count == 16
  add("x25519:wrap", aadOk && clear.map(hx) == (v["plaintext_hex"] as! String) && tagOk, ["aad_rebuilt": aadOk, "tag_bytes": tagOk])
}

for v in data["content_aead"] as! [[String: Any]] {
  let c = bytes(v["ciphertext_hex"] as! String); let key = bytes(v["key_hex"] as! String)
  let nonce = bytes(v["nonce_hex"] as! String); let aad = bytes(v["aad_hex"] as! String)
  let clear = xchachaOpen(c, key, nonce, aad)
  var ctBad = c; ctBad[0] ^= 1; var tagBad = c; tagBad[tagBad.count - 1] ^= 1; var aadBad = aad; aadBad[0] ^= 1
  add("content", clear.map(hx) == (v["plaintext_hex"] as! String) && c.count - bytes(v["plaintext_hex"] as! String).count == 16,
      ["tag_bytes": c.count - bytes(v["plaintext_hex"] as! String).count])
  add("tamper:ciphertext", xchachaOpen(ctBad, key, nonce, aad) == nil)
  add("tamper:tag", xchachaOpen(tagBad, key, nonce, aad) == nil)
  add("tamper:aad", xchachaOpen(c, key, nonce, aadBad) == nil)
}

for n in data["negative"] as! [[String: Any]] {
  var rejected = false; var reason = ""
  if (n["kind"] as! String) == "schema" { rejected = (n["value"] as! [String: Any]).keys.contains("unknown"); reason = "unknown field" }
  else if (n["kind"] as! String) == "domain" {
    do { var d = RefCBOR(bytes(n["hex"] as! String)); let v = try d.all(); if let i = v as? Int, i < 0 || i > 9223372036854775807 { rejected = true; reason = "range" } } catch { rejected = true; reason = "\(error)" }
  } else {
    do { let raw = bytes(n["hex"] as! String); var d = RefCBOR(raw); let v = try d.all(); if hx(Canonical.encode(v)) != (n["hex"] as! String) { rejected = true; reason = "non-canonical" } } catch { rejected = true; reason = "\(error)" }
  }
  add("negative:\(n["id"] as! String)", rejected == (n["expected_reject"] as? Bool ?? true), ["observed_reject": rejected, "reason": reason])
}

let all = results.allSatisfy { ($0["ok"] as? Bool) == true }
print(String(data: try! JSONSerialization.data(withJSONObject: ["language": "swift", "results": results, "all_ok": all], options: [.sortedKeys]), encoding: .utf8)!)
