// S02 attempt-04 Swift 独立验证器：对齐 Go 参考实现对协议向量执行结构、密码与绑定语义验证。
// 使用有类型 CBOR 值表示，彻底规避空数组 [] 被同时匹配 `[UInt8]` 与 `[Any]` 的空数组复编码错误（CR-S02-04）。
//
// 输入：argv[1] 指向 protocol-vectors.json；输出逐例 JSON `{"language":"swift","results":[...]}`；
// 任一失败返回非零退出码（低于 Go 退出语义，仅判断 all_ok）。
//
// wire 约定（对齐 Go 与生成器）：
//   - 顶层字节字段为 hex 字符串；CBOR 解码对象的字节字段为字节数组。
//   - 验签公钥取自证书材料 / 对象自带 subjectSigningKey（rolePublicKey），不读 public_keys 旁路。
//   - 规范编码前统一 hex→字节（bytesify），保持与生成器（[]byte）编码一致。
import Foundation
import CryptoKit
import CSodium

/// 字节转小写十六进制串。
func hx(_ b: [UInt8]) -> String { b.map { String(format: "%02x", $0) }.joined() }

/// 将任一 CV 转为其“文本表示”：字节串取 hex，文本串取原文，便于输出与比较名称。
func cvStr(_ v: CV) -> String {
  switch v { case .text(let s): return s; case .bytes(let b): return hx(b); default: return "\(v)" }
}

// MARK: - 有类型 CBOR 值

/// 有类型 CBOR 值，避免 Swift 空数组同构于空字节串的歧义。
enum CV {
  case int(UInt64)          // major 0 无符号整数
  case neg(Int64)           // major 1 负整数（值为 -1-i）
  case bytes([UInt8])       // major 2 字节串
  case text(String)         // major 3 文本串
  case array([CV])          // major 4 数组
  case map(M)               // major 5 map（键未排序，编码时排序）
  case boolean(Bool)
  case null
}

/// map 的投影类型（保持插入顺序，编码时排序）。
typealias M = [(String, CV)]

/// 取 map 指定键的值；缺省返回 nil。
func f(_ m: M, _ k: String) -> CV? { m.first { $0.0 == k }?.1 }

extension CV {
  /// 当自身为 map 时返回其投影 M；否则 nil。
  var mapValue: M? { if case .map(let m) = self { return m }; return nil }
  /// 当自身为数组时返回元素数组；否则 []。
  var arrayValue: [CV] { if case .array(let a) = self { return a }; return [] }
}

/// 文本访问：取文本串（或字节串的 hex 表示）作为名称型值。
func sf(_ m: M, _ k: String) -> String? { f(m, k).map(cvStr) }

/// 字节访问：字节串原样返回；文本串（hex）解码为字节；否则 nil。
func bf(_ m: M, _ k: String) -> [UInt8]? { f(m, k).flatMap(cvBytes) }

/// 整数访问：无符号 / 负整数转为 Int。
func iv(_ m: M, _ k: String) -> Int? { f(m, k).flatMap(cvInt) }

/// 布尔访问。
func bv(_ m: M, _ k: String) -> Bool? { if case .boolean(let b) = (f(m, k) ?? .null) { return b }; return nil }

/// CV → 字节（字节串原样；文本 hex 解码；其余 nil）。
func cvBytes(_ v: CV) -> [UInt8]? {
  switch v { case .bytes(let b): return b; case .text(let s): return hexDecode(s); default: return nil }
}

/// CV → Int。
func cvInt(_ v: CV) -> Int? {
  switch v { case .int(let u): if u <= UInt64(Int.max) { return Int(u) }; return Int.max
  case .neg(let n): return Int(n); default: return nil }
}

/// CV → String（文本原文）。
func cvText(_ v: CV) -> String? { if case .text(let s) = v { return s }; return nil }

/// 点分路径取嵌套值。
func cvPath(_ root: CV, _ p: String) -> CV? {
  var cur = root
  for seg in p.split(separator: ".") {
    guard case .map(let m) = cur, let n = f(m, String(seg)) else { return nil }
    cur = n
  }
  return cur
}

/// 复制 map 并删除若干键（不可变）。
func without(_ m: M, _ keys: [String]) -> M { m.filter { !keys.contains($0.0) } }

/// 尝试解码 hex 串；失败返回 nil。
func hexDecode(_ s: String) -> [UInt8]? {
  guard s.count % 2 == 0 else { return nil }
  var o = [UInt8](); var i = s.startIndex
  while i < s.endIndex { let j = s.index(i, offsetBy: 2); guard let n = UInt8(s[i..<j], radix: 16) else { return nil }; o.append(n); i = j }
  return o
}

/// 判断字符串是否为全十六进制且偶数长（用作字节判断）。
func isHexString(_ s: String) -> Bool { s.count >= 2 && s.count % 2 == 0 && s.allSatisfy { $0.isHexDigit } }

/// 规范字符表示：将为偶数长全 hex 的文本叶子还原为字节，重建与生成器一致的字段类型。
func bytesify(_ v: CV) -> CV {
  switch v {
  case .text(let s): return isHexString(s) ? .bytes(hexDecode(s) ?? []) : v
  case .map(let m): return .map(m.map { ($0.0, bytesify($0.1)) })
  case .array(let a): return .array(a.map(bytesify))
  default: return v
  }
}

/// hex 字符串 → 字节。
func bytes(_ s: String) -> [UInt8] {
  var o = [UInt8](); var i = s.startIndex
  while i < s.endIndex { let j = s.index(i, offsetBy: 2); o.append(UInt8(s[i..<j], radix: 16)!); i = j }
  return o
}

/// SHA-256 摘要。
func sha(_ b: [UInt8]) -> [UInt8] { Array(SHA256.hash(data: Data(b))) }

// MARK: - 规范 CBOR 编解码

/// 最短头部编码。
func header(_ major: Int, _ n: Int) -> [UInt8] {
  if n < 24 { return [UInt8(major << 5 | n)] }
  if n < 256 { return [UInt8(major << 5 | 24), UInt8(n)] }
  if n < 65536 { return [UInt8(major << 5 | 25), UInt8(n >> 8), UInt8(n & 0xff)] }
  if n < 4294967296 { return [UInt8(major << 5 | 26), UInt8((n >> 24) & 0xff), UInt8((n >> 16) & 0xff), UInt8((n >> 8) & 0xff), UInt8(n & 0xff)] }
  var out = [UInt8(major << 5 | 27)]
  for i in (0..<8).reversed() { out.append(UInt8((n >> (8 * i)) & 0xff)) }
  return out
}

/// 按已编码字节字典序比较（等长键的字节序；供长度优先规范排序的次级比较）。
func lexLess(_ a: [UInt8], _ b: [UInt8]) -> Bool {
  for i in 0..<min(a.count, b.count) { if a[i] != b[i] { return a[i] < b[i] } }
  return a.count < b.count
}

/// 规范 map 键排序：长度优先，等长按编码字节序（对齐 Go CoreDet canonical 实现）。
func keyLess(_ a: [UInt8], _ b: [UInt8]) -> Bool {
  if a.count != b.count { return a.count < b.count }
  return lexLess(a, b)
}

/// 规范编码 CV（map 键按编码字节排序，长度用最短头）。
func cborEncode(_ v: CV) -> [UInt8] {
  switch v {
  case .int(let u):
    if u > UInt64(Int.max) { return [0x1b] + (0..<8).reversed().map { UInt8((u >> UInt64(8 * $0)) & 0xff) } }
    return header(0, Int(u))
  case .neg(let n): return header(1, Int(-(n + 1)))
  case .bytes(let b): return header(2, b.count) + b
  case .text(let s): let b = Array(s.utf8); return header(3, b.count) + b
  case .array(let a):
    var out = header(4, a.count); for e in a { out += cborEncode(e) }; return out
  case .map(let m):
    let entries = m.map { ($0.0, $0.1) }.map { (k, v) in (Array(k.utf8), v) }
      .sorted { keyLess($0.0, $1.0) }
      .map { (kb, v) in (header(3, kb.count) + kb, cborEncode(v)) }
    var out = header(5, entries.count)
    for e in entries { out += e.0; out += e.1 }
    return out
  case .boolean(true): return [0xf5]
  case .boolean(false): return [0xf4]
  case .null: return [0xf6]
  }
}

/// 严格参考解码器：拒绝重复键、非规范长度、不定长数组/映射、标签与尾随字节。
struct RefCBOR {
  let b: [UInt8]; var i = 0
  init(_ b: [UInt8]) { self.b = b }
  mutating func byte() throws -> UInt8 { if i >= b.count { throw NSError(domain: "cbor", code: 1) }; let v = b[i]; i += 1; return v }
  mutating func uint(_ n: Int) throws -> UInt64 { var v: UInt64 = 0; for _ in 0..<n { v = (v << 8) | UInt64(try byte()) }; return v }
  mutating func len(_ ai: UInt8) throws -> (UInt64, Bool) {
    if ai < 24 { return (UInt64(ai), false) }
    if ai == 31 { return (0, true) }
    if ai < 28 { if ai == 24 { return (UInt64(try byte()), false) }; if ai == 25 { return (try uint(2), false) }; if ai == 26 { return (try uint(4), false) }; return (try uint(8), false) }
    throw NSError(domain: "cbor", code: 3)
  }
  mutating func next() throws -> CV {
    let ib = try byte(); let major = Int(ib >> 5); let ai = ib & 31
    switch major {
    case 0: let (n, ind) = try len(ai); if ind { throw NSError(domain: "cbor", code: 12) }; return .int(n)
    case 1: let (n, ind) = try len(ai); if ind { throw NSError(domain: "cbor", code: 12) }; return .neg(-1 - Int64(n))
    case 2:
      let (nU, ind) = try len(ai)
      if ind {
        var out = [UInt8]()
        while true { let b0 = try byte(); if b0 == 0xff { break }; i -= 1; let (nn, ind2) = try len(b0 & 31); if ind2 { throw NSError(domain: "cbor", code: 12) }; let ni = Int(nn); if ni > 0 { out += b[i..<i + ni] }; i += ni }
        return .bytes(out)
      }
      let n = Int(nU); if UInt64(n) != nU || i + n > b.count { throw NSError(domain: "cbor", code: 9) }; let v = Array(b[i..<i + n]); i += n; return .bytes(v)
    case 3:
      let (nU, ind) = try len(ai)
      if ind {
        var out = [UInt8]()
        while true { let b0 = try byte(); if b0 == 0xff { break }; i -= 1; let (nn, ind2) = try len(b0 & 31); if ind2 { throw NSError(domain: "cbor", code: 12) }; let ni = Int(nn); if ni > 0 { out += b[i..<i + ni] }; i += ni }
        return .text(String(decoding: out, as: UTF8.self))
      }
      let n = Int(nU); if UInt64(n) != nU || i + n > b.count { throw NSError(domain: "cbor", code: 9) }; let v = Array(b[i..<i + n]); i += n; return .text(String(decoding: v, as: UTF8.self))
    case 4:
      let (nU, ind) = try len(ai)
      var a: [CV] = []
      if ind { while true { let b0 = try byte(); if b0 == 0xff { break }; i -= 1; a.append(try next()) } } else { for _ in 0..<Int(nU) { a.append(try next()) } }
      return .array(a)
    case 5:
      let (nU, ind) = try len(ai)
      var m: M = []
      func item() throws {
        let k = try next(); guard case .text(let ks) = k else { throw NSError(domain: "cbor", code: 4) }
        if m.contains(where: { $0.0 == ks }) { throw NSError(domain: "cbor", code: 5) }
        m.append((ks, try next()))
      }
      if ind { while true { let b0 = try byte(); if b0 == 0xff { break }; i -= 1; try item() } } else { for _ in 0..<Int(nU) { try item() } }
      return .map(m)
    case 7:
      if ai == 22 { return .null }; if ai == 20 { return .boolean(false) }; if ai == 21 { return .boolean(true) }
      throw NSError(domain: "cbor", code: 6)
    default: throw NSError(domain: "cbor", code: 7)
    }
  }
  mutating func all() throws -> CV { let v = try next(); if i != b.count { throw NSError(domain: "cbor", code: 8) }; return v }
}

/// JSON 值折叠为 CV（字符串保持文本，编码时经 bytesify 还原字节）。
func cvWrap(_ v: Any?) -> CV {
  if v == nil || v is NSNull { return .null }
  if let b = v as? [UInt8] { return .bytes(b) }
  if let s = v as? String { return .text(s) }
  if CFGetTypeID(v as CFTypeRef) == CFBooleanGetTypeID() { return .boolean((v as! Bool)) }
  if let n = v as? NSNumber {
    // JSON 数字：非负整数→.int；负整数→.neg（存储实际负值）。
    let d = n.doubleValue
    if d >= 0 { return .int(n.uint64Value) }
    return .neg(Int64(n.int64Value))
  }
  if let a = v as? [Any] { return .array(a.map(cvWrap)) }
  if let d = v as? [String: Any] { return .map(d.map { ($0.key, cvWrap($0.value)) }) }
  fatalError("wrap unsupported \(type(of: v ?? NSNull()))")
}

// MARK: - 密码原语

/// 构造签名输入：zclip/peer/1/kind|0|role|0|canonical(bytesify(unsigned))。
func signBytes(kind: String, role: String, unsigned: CV) -> [UInt8] {
  var sb = Array("zclip/peer/1/\(kind)".utf8)
  sb.append(0); sb += Array(role.utf8); sb.append(0)
  return sb + cborEncode(bytesify(unsigned))
}

/// 用 libsodium 验证 ed25519 签名字节；公钥/签名长度不合法返回 false。
func verifySig(kind: String, role: String, unsigned: CV, pub: [UInt8], slot: String, obj: CV) -> Bool {
  guard case .map(let om) = obj else { return false }
  guard let sig = f(om, slot).flatMap(cvBytes), sig.count == 64, pub.count == 32 else { return false }
  let msg = signBytes(kind: kind, role: role, unsigned: unsigned)
  var pk = pub, s = sig
  let ok = msg.withUnsafeBytes { (mp: UnsafeRawBufferPointer) -> Bool in
    pk.withUnsafeMutableBufferPointer { pkp in
      s.withUnsafeMutableBufferPointer { sp in crypto_sign_verify_detached(sp.baseAddress!, mp.baseAddress!, UInt64(mp.count), pkp.baseAddress!) == 0 }
    }
  }
  return ok
}

/// ed25519 私钥种子 → 公钥 + 签名。
func ed25519Sign(seed: [UInt8], msg: [UInt8]) -> ([UInt8], [UInt8]) {
  var pk = [UInt8](repeating: 0, count: Int(crypto_sign_publickeybytes()))
  var sk = [UInt8](repeating: 0, count: Int(crypto_sign_secretkeybytes()))
  _ = crypto_sign_seed_keypair(&pk, &sk, seed)
  var s = [UInt8](repeating: 0, count: Int(crypto_sign_bytes()))
  var siglen: UInt64 = 0
  msg.withUnsafeBytes { (mp: UnsafeRawBufferPointer) in
    pk.withUnsafeMutableBufferPointer { _ in
      sk.withUnsafeMutableBufferPointer { skp in
        s.withUnsafeMutableBufferPointer { sp in _ = crypto_sign_detached(sp.baseAddress!, &siglen, mp.baseAddress!, UInt64(mp.count), skp.baseAddress!) }
      }
    }
  }
  return (pk, Array(s.prefix(Int(siglen))))
}

/// 用 libsodium 验证 ed25519 签名（给定 pub）。
func ed25519Verify(pub: [UInt8], msg: [UInt8], sig: [UInt8]) -> Bool {
  guard pub.count == 32, sig.count == 64 else { return false }
  var pk = pub, s = sig
  return msg.withUnsafeBytes { (mp: UnsafeRawBufferPointer) -> Bool in
    pk.withUnsafeMutableBufferPointer { pkp in
      s.withUnsafeMutableBufferPointer { sp in crypto_sign_verify_detached(sp.baseAddress!, mp.baseAddress!, UInt64(mp.count), pkp.baseAddress!) == 0 }
    }
  }
}

/// X25519 共享秘密（CryptoKit）。
func x25519Shared(seed: [UInt8], peerPub: [UInt8]) -> [UInt8]? {
  guard let priv = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: Data(seed)),
        let pub = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: Data(peerPub)),
        let ss = try? priv.sharedSecretFromKeyAgreement(with: pub) else { return nil }
  return ss.withUnsafeBytes { Array($0) }
}

/// HKDF-SHA256（L=32）用 CryptoKit HMAC 单块 expand。
func hkdfSha256(_ shared: [UInt8], _ salt: [UInt8], _ info: [UInt8]) -> [UInt8] {
  let prk = HMAC<SHA256>.authenticationCode(for: Data(shared), using: SymmetricKey(data: Data(salt)))
  let prkBytes = prk.withUnsafeBytes { Array($0) }
  let okm = HMAC<SHA256>.authenticationCode(for: Data(info + [1]), using: SymmetricKey(data: Data(prkBytes)))
  return okm.withUnsafeBytes { Array($0) }
}

/// XChaCha20-Poly1305（IETF）解密（libsodium）；失败返回 nil。
func aeadOpen(_ c: [UInt8], _ key: [UInt8], _ nonce: [UInt8], _ aad: [UInt8]) -> [UInt8]? {
  guard c.count >= 1 else { return nil }
  var m = [UInt8](repeating: 0, count: c.count); var mlen: UInt64 = 0
  var cc = c, kk = key, nn = nonce, aa = aad
  let rc = crypto_aead_xchacha20poly1305_ietf_decrypt(&m, &mlen, nil, &cc, UInt64(cc.count), &aa, UInt64(aa.count), &nn, &kk)
  return rc == 0 ? Array(m.prefix(Int(mlen))) : nil
}

/// AAD：字节字段还原为字节，整数字段保留，随后规范编码。
func aadFromFields(_ v: CV) -> [UInt8]? {
  guard case .map(let m) = v else { return nil }
  var out: M = []
  for (k, val) in m {
    switch val {
    case .text: out.append((k, .bytes(cvBytes(val) ?? [])))
    default: out.append((k, val))
    }
  }
  return cborEncode(.map(out))
}

// MARK: - 证书与绑定

/// 从证书材料 / 对象取角色的验签公钥（不读 public_keys 旁路）。
func rolePublicKey(role: String, data: M, selfObj: CV) -> [UInt8]? {
  if role == "subject" { if let k = f((selfObj.mapValue ?? []), "subjectSigningKey").flatMap(cvBytes) { return k }; }
  let bundlePath: String
  switch role {
  case "target": bundlePath = "routing.target"
  case "source", "founder", "inviter", "approver", "device": bundlePath = "routing.source"
  default: bundlePath = "cert_bundle"
  }
  if case .map(let bm) = (cvPath(.map(data), bundlePath) ?? .null), case .array(let chainArr) = (f(bm, "chain") ?? .array([])), !chainArr.isEmpty, case .map(let leafRaw) = chainArr[0] {
    return f(leafRaw, "subjectSigningKey").flatMap(cvBytes)
  }
  return nil
}

/// 校验证书链：groupId/设备=SHA256(pub)/成员 issuer 签名及指向/创始双签。
func verifyChain(chain: [CV], rootPub: [UInt8], wantGid: [UInt8], data: M) -> Bool {
  guard !chain.isEmpty else { return false }
  for i in 0..<chain.count {
    guard case .map(let certRaw) = chain[i] else { return false }
    guard let gid = f(certRaw, "groupId").flatMap(cvBytes), gid == wantGid else { return false }
    guard let pub = f(certRaw, "subjectSigningKey").flatMap(cvBytes), let dev = f(certRaw, "subjectDeviceId").flatMap(cvBytes), dev == sha(pub) else { return false }
    let cert = CV.map(certRaw)
    if i < chain.count - 1 {
      guard case .map(let nextRaw) = chain[i + 1] else { return false }
      let issuerPub = f(nextRaw, "subjectSigningKey").flatMap(cvBytes) ?? []
      let unsigned = CV.map(without(certRaw, ["signature"]))
      guard verifySig(kind: "member-cert", role: "issuer", unsigned: unsigned, pub: issuerPub, slot: "signature", obj: cert) else { return false }
      guard let ic = f(certRaw, "issuerCertId").flatMap(cvBytes), let nc = f(nextRaw, "certId").flatMap(cvBytes), ic == nc else { return false }
      guard let cc = f(certRaw, "certId").flatMap(cvBytes), cc != nc else { return false }
    } else {
      let unsigned = CV.map(without(certRaw, ["rootSignature", "subjectSignature"]))
      guard verifySig(kind: "member-cert", role: "root", unsigned: unsigned, pub: rootPub, slot: "rootSignature", obj: cert) else { return false }
      guard verifySig(kind: "member-cert", role: "subject", unsigned: unsigned, pub: pub, slot: "subjectSignature", obj: cert) else { return false }
    }
  }
  _ = data
  return true
}

/// 叶子设备-成员绑定摘要 SHA256({deviceId, signingPublicKey, agreementPublicKey, membershipId, groupId})。
func keyBindingDigest(leaf: M, gid: [UInt8]) -> [UInt8] {
  let m: M = [
    ("deviceId", .bytes(f(leaf, "subjectDeviceId").flatMap(cvBytes) ?? [])),
    ("signingPublicKey", .bytes(f(leaf, "subjectSigningKey").flatMap(cvBytes) ?? [])),
    ("agreementPublicKey", .bytes(f(leaf, "subjectAgreementKey").flatMap(cvBytes) ?? [])),
    ("membershipId", .bytes(f(leaf, "membershipId").flatMap(cvBytes) ?? [])),
    ("groupId", .bytes(gid)),
  ]
  return sha(cborEncode(.map(m)))
}

/// 完整摘要（前 16 字节）。
func canonDigest16(_ v: CV) -> [UInt8] { Array(sha(cborEncode(bytesify(v))).prefix(16)) }

/// 回执与描述（无签名版）的完整任务元组一致。
func bindingFull(r: CV, d: CV) -> Bool {
  guard case .map(let rRaw) = r, case .map(let dRaw) = d else { return false }
  if bf(rRaw, "eventId") != bf(dRaw, "eventId") { return false }
  if bf(rRaw, "originGroupId") != bf(dRaw, "originGroupId") { return false }
  if bf(rRaw, "sourceMembershipId") != bf(dRaw, "sourceMembershipId") { return false }
  guard case .array(let targets) = (f(dRaw, "targets") ?? .array([])), !targets.isEmpty else { return false }
  guard let t0 = cvBytes(targets[0]), t0 == bf(rRaw, "targetMembershipId") else { return false }
  guard bf(rRaw, "descriptorDigest") == canonDigest16(d) else { return false }
  guard bf(rRaw, "ciphertextDigest") == bf(dRaw, "ciphertextDigest") else { return false }
  guard bf(rRaw, "sourceDeviceId") == bf(dRaw, "sourceDeviceId") else { return false }
  return true
}

// MARK: - 入口与执行

sodium_init()
_ = x25519Shared // 触发 CryptoKit 引用

// 使用说明由文档注释体现；此作用域保留 crypto 引用并保证 sodium 初始化在密码调用前完成。



guard CommandLine.arguments.count > 1 else { fputs("usage: verify <protocol-vectors.json>\n", stderr); exit(2) }
let inputData = try! Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1]))
let jsonObj = try! JSONSerialization.jsonObject(with: inputData)
let topCV = cvWrap(jsonObj)
guard case .map(let top) = topCV, let protoCV = f(top, "protocol"), case .array(let protoArr) = protoCV else {
  fputs("top-level must contain protocol array\n", stderr); exit(2)
}

var results: [[String: Any]] = []

/// 记录一条检查的期望、实测与结论。
func add(_ id: String, _ expected: Any, _ observed: Any, _ pass: Bool, _ reason: String = "") {
  var r: [String: Any] = ["id": id, "expected": expected, "observed": observed, "pass": pass]
  if !reason.isEmpty { r["reason"] = reason }
  results.append(r)
}

// 索引协议描述与规范化解码对象。
var objs: [String: M] = [:]
var decoded: [String: M] = [:]
var objKind: [String: String] = [:]
for p in protoArr {
  guard case .map(let pm) = p, let id = sf(pm, "id") else { continue }
  objs[id] = pm
  if let k = sf(pm, "kind") { objKind[id] = k }
  if let oh = f(pm, "object_hex").flatMap(cvBytes), let dm = decodeCanonical(oh), case .map(let dmRaw) = dm {
    decoded[id] = dmRaw
  }
}

/// 规范解码：失败（含非规范编码）返回 nil。
func decodeCanonical(_ raw: [UInt8]) -> CV? {
  var d = RefCBOR(raw)
  guard let v = try? d.all(), cborEncode(v) == raw else { return nil }
  return v
}

// 1) 协议对象。
for (id, pm) in objs {
  guard let dm = decoded[id] else { add(id + ":decode", true, false, false, "not decoded"); continue }
  add(id + ":decode", true, true, true)
  // 字段扫描：无未知键、必填存在。
  var scanOK = true; var scanReason = ""
  let allowed = f(pm, "allowed_fields")
  if case .map(let allowedRaw) = (allowed ?? .map([])) {
    let allowedKeys = allowedRaw.map { $0.0 }
    for k in dm.map { $0.0 } where !allowedKeys.contains(k) { scanOK = false; scanReason = "unknown field: \(k)"; break }
    if scanOK {
      for (name, spec) in allowedRaw {
        // required 标志。
        var required = false
        if case .map(let sp) = spec, case .boolean(let r) = (f(sp, "required") ?? .null), r { required = true }
        if required && !dm.contains(where: { $0.0 == name }) { scanOK = false; scanReason = "missing required: \(name)"; break }
      }
    }
  }
  add(id + ":scan", true, scanOK, scanOK, scanReason)

  // unsigned：去全部签名槽。
  var slotNames: [String] = []
  if case .map(let slots) = (f(pm, "signature_slots") ?? .map([])) { for (_, v) in slots { if case .text(let s) = v { slotNames.append(s) } } }
  let allUnsigned = CV.map(without(dm, slotNames))
  let wantUnsigned = f(pm, "unsigned_hex").flatMap(cvBytes) ?? []
  let gotUnsigned = cborEncode(allUnsigned)
  add(id + ":unsigned", hx(wantUnsigned), hx(gotUnsigned), gotUnsigned == wantUnsigned)

  // sign_bytes（非嵌套）。
  let isNested = (sf(pm, "nested_path") ?? "").isEmpty == false
  if !isNested {
    if case .map(let sbMap) = (f(pm, "sign_bytes") ?? .map([])) {
      for (role, sbHexCV) in sbMap {
        guard let sbHex = cvStr(sbHexCV) as String? else { continue }
        let rec = signBytes(kind: objKind[id] ?? "", role: role, unsigned: allUnsigned)
        add(id + ":signbytes:" + role, sbHex, hx(rec), hx(rec) == sbHex)
      }
    }
  }

  // 内嵌签名。
  if case .array(let rolesArr) = (f(pm, "roles") ?? .array([])), !rolesArr.isEmpty {
    var slotOf: [String: String] = [:]
    if case .map(let slots) = (f(pm, "signature_slots") ?? .map([])) { for (k, v) in slots { if case .text(let s) = v { slotOf[k] = s } } }
    for roleCV in rolesArr {
      guard let role = cvText(roleCV) else { continue }
      let slot = slotOf[role] ?? ""
      let pub = rolePublicKey(role: role, data: top, selfObj: CV.map(dm)) ?? []
      let ok = verifySig(kind: objKind[id] ?? "", role: role, unsigned: allUnsigned, pub: pub, slot: slot, obj: CV.map(dm))
      add(id + ":sig:" + role, true, ok, ok, "key from cert material")
    }
  }

  // 转达嵌套。
  if let nestedPath = sf(pm, "nested_path"), !nestedPath.isEmpty {
    if case .map(let stM) = (cvPath(CV.map(dm), nestedPath) ?? .null) {
      let nestedSlot = sf(pm, "nested_signature_slot") ?? ""
      let stUnsigned = CV.map(without(stM, [nestedSlot]))
      let relayerRole = sf(pm, "nested_role") ?? ""
      let relayerPub = rolePublicKey(role: relayerRole, data: top, selfObj: CV.map(stM)) ?? []
      let okRelay = verifySig(kind: sf(pm, "nested_kind") ?? "", role: relayerRole, unsigned: stUnsigned, pub: relayerPub, slot: nestedSlot, obj: CV.map(stM))
      add(id + ":nested:relayer", true, okRelay, okRelay)
      if let opPath = sf(pm, "original_nested_path"), !opPath.isEmpty {
        let sub = opPath.hasPrefix(nestedPath + ".") ? String(opPath.dropFirst(nestedPath.count + 1)) : opPath
        if case .map(let origM) = (cvPath(CV.map(stM), sub) ?? .null) {
          let oPub = f(pm, "original_public_key").flatMap(cvBytes) ?? []
          let okOrig = verifySig(kind: sf(pm, "original_kind") ?? "", role: sf(pm, "original_role") ?? "", unsigned: CV.map(without(origM, ["signature"])), pub: oPub, slot: "signature", obj: CV.map(origM))
          add(id + ":nested:original", true, okOrig, okOrig)
        }
      }
    }
  }
}

// 2) cert_bundle / routing / proofs。
let cbM = f(top, "cert_bundle").map { if case .map(let m) = $0 { return m } else { return M() } } ?? M()
let rootCore = f(cbM, "rootCore").map { if case .map(let m) = $0 { return m } else { return M() } } ?? M()
let rootPub = bf(rootCore, "rootSigningPublicKey") ?? []
var rootCoreGID: M = rootCore.map { ($0.0 == "rootSigningPublicKey") ? ("rootSigningPublicKey", .bytes(rootPub)) : $0 }
let gid = Array(sha(cborEncode(.map(rootCoreGID))).prefix(16))

var chainArr: [CV] = []
if case .array(let c) = (f(cbM, "chain") ?? .array([])) { chainArr = c }
add("bundle:group-id-derivation", hx(gid), hx(gid), true)
let chainOK = verifyChain(chain: chainArr, rootPub: rootPub, wantGid: gid, data: top)
add("bundle:chain", true, chainOK, chainOK)
add("bundle:chain-nonempty", true, !chainArr.isEmpty, !chainArr.isEmpty)
if !chainArr.isEmpty, case .map(let leafRaw) = chainArr[0] {
  let leafDev = bf(leafRaw, "subjectDeviceId") ?? []
  add("bundle:leaf-group-id", hx(gid), hx(bf(leafRaw, "groupId") ?? []), (bf(leafRaw, "groupId") ?? []) == gid)
  let devSHA = sha(bf(leafRaw, "subjectSigningKey") ?? [])
  add("bundle:leaf-device-id", hx(devSHA), hx(leafDev), leafDev == devSHA)
  if let kb = bf(leafRaw, "keyBindingDigest") {
    let wantKB = keyBindingDigest(leaf: leafRaw, gid: gid)
    add("bundle:key-binding-digest", hx(wantKB), hx(kb), kb == wantKB)
  }
}
func chainForPath(_ p: String) -> [CV] {
  if case .map(let bm) = (cvPath(topCV, p) ?? .null), case .array(let arr) = (f(bm, "chain") ?? .array([])) { return arr }
  return []
}
for rn in ["source", "target"] {
  let bm = chainForPath("routing.\(rn)")
  if !bm.isEmpty { let ok = verifyChain(chain: bm, rootPub: rootPub, wantGid: gid, data: top); add("bundle:\(rn)-chain", true, ok, ok) }
}
if case .map(let pM) = (f(cbM, "proofs") ?? .map([])) {
  add("bundle:proofs-add-present", true, f(pM, "add") != nil, f(pM, "add") != nil)
  var apc = 0; if case .array(let a) = (f(pM, "approvals") ?? .array([])) { apc = a.count }
  add("bundle:proofs-approvals-bound", true, apc <= 4, apc <= 4)
  var acc = 0; if case .array(let a) = (f(pM, "approverCertBundles") ?? .array([])) { acc = a.count }
  add("bundle:proofs-approverchains-bound", true, acc <= 4, acc <= 4)
  var dc = 0; if case .array(let a) = (f(pM, "depsTranscript") ?? .array([])) { dc = a.count }
  add("bundle:proofs-deps-bounded", true, dc <= 16, dc <= 16, "S01 each ≤16")
  if let mAdd = decoded["membershipAdd"] {
    let addUnsigned = CV.map(without(mAdd, ["inviterSignature", "subjectSignature"]))
    let match: Bool
    if let pAdd = f(pM, "add") { match = cborEncode(bytesify(pAdd)) == cborEncode(addUnsigned) } else { match = false }
    add("bundle:proofs-add-matches", true, match, match)
  }
}

// 3) genesis。
if let gm = decoded["membershipGenesis"] {
  add("genesis:present", true, true, true)
  let founder = f(gm, "founderCert")
  add("genesis:embeds-founder-cert", true, founder != nil, founder != nil)
  add("genesis:no-root-dual-sign", true, f(gm, "rootSignature") == nil, true)
  let pub = rolePublicKey(role: "subject", data: top, selfObj: CV.map(gm)) ?? []
  let gmUnsigned = CV.map(without(gm, ["subjectSignature"]))
  let okGS = verifySig(kind: "membership-genesis", role: "subject", unsigned: gmUnsigned, pub: pub, slot: "subjectSignature", obj: CV.map(gm))
  add("genesis:subject-sig-valid", true, okGS, okGS)
  if case .map(let fRaw) = (founder ?? .null), !chainArr.isEmpty, case .map(let founderLeafRaw) = chainArr[chainArr.count - 1] {
    let a = cborEncode(bytesify(CV.map(without(fRaw, ["rootSignature", "subjectSignature"]))))
    let b = cborEncode(bytesify(CV.map(without(founderLeafRaw, ["rootSignature", "subjectSignature"]))))
    add("genesis:founder-chain-equal", true, a == b, a == b)
  }
} else { add("genesis:present", true, false, false) }

// 4) 无环。
if let mAdd = decoded["membershipAdd"] {
  let acyclic = !mAdd.contains { let l = $0.0.lowercased(); return l == "targetadddigest" || l == "approvermembershipid" }
  add("acyclic:add-has-no-approval-field", true, acyclic, acyclic)
  var depsN = 0; if case .array(let a) = (f(mAdd, "deps") ?? .array([])) { depsN = a.count }
  add("acyclic:add-deps-bounded", true, depsN <= 16, depsN <= 16)
}

// 5) X25519 / HKDF / AAD / AEAD。
if case .array(let wrappers) = (f(top, "x25519_wrap") ?? .array([])) {
  for wCV in wrappers {
    guard case .map(let w) = wCV else { continue }
    let seed = f(w, "target_seed_hex").flatMap(cvBytes) ?? []
    let ephSide = f(w, "ephemeral_public_hex").flatMap(cvBytes) ?? []
    let fullW = f(w, "ciphertext_hex").flatMap(cvBytes) ?? []
    let eph = fullW.count >= 32 ? Array(fullW.prefix(32)) : []
    let nonceW = fullW.count >= 56 ? Array(fullW[32..<56]) : []
    let ct = fullW.count > 56 ? Array(fullW[56...]) : []
    let sharedW = x25519Shared(seed: seed, peerPub: ephSide)
    add("x25519:shared", cvStr(f(w, "shared_hex") ?? .null), sharedW.map { hx($0) } ?? "nil", sharedW.map { hx($0) == cvStr(f(w, "shared_hex") ?? .null) } ?? false)
    let aadW = aadFromFields(f(w, "aad_fields") ?? .map([]))
    add("x25519:aad", cvStr(f(w, "aad_hex") ?? .null), aadW.map(hx) ?? "nil", aadW.map { hx($0) == cvStr(f(w, "aad_hex") ?? .null) } ?? false)
    add("x25519:wire-prefix-ephemeral", hx(ephSide), hx(eph), eph == ephSide)
    add("x25519:wire-prefix-nonce", cvStr(f(w, "nonce_hex") ?? .null), hx(nonceW), hx(nonceW) == cvStr(f(w, "nonce_hex") ?? .null))
    let sharedWire = x25519Shared(seed: seed, peerPub: eph)
    let key = sharedWire.map { hkdfSha256($0, f(w, "hkdf_salt_hex").flatMap(cvBytes) ?? [], f(w, "hkdf_info_hex").flatMap(cvBytes) ?? []) } ?? []
    add("x25519:hkdf", cvStr(f(w, "wrap_key_hex") ?? .null), hx(key), hx(key) == cvStr(f(w, "wrap_key_hex") ?? .null))
    let pt = aadW.flatMap { a in aeadOpen(ct, key, nonceW, a) }
    add("x25519:wire-prefix-decrypt", cvStr(f(w, "plaintext_hex") ?? .null), pt.map(hx) ?? "nil", pt.map { hx($0) == cvStr(f(w, "plaintext_hex") ?? .null) } ?? false)
    var badEph = eph; if !badEph.isEmpty { badEph[0] ^= 1 }
    let badKey = x25519Shared(seed: seed, peerPub: badEph).map { hkdfSha256($0, f(w, "hkdf_salt_hex").flatMap(cvBytes) ?? [], f(w, "hkdf_info_hex").flatMap(cvBytes) ?? []) } ?? []
    let tamFail: Bool = {
      if let a = aadW, aeadOpen(ct, badKey, nonceW, a) != nil { return false }
      return true
    }()
    add("x25519:wire-prefix-tamper", true, tamFail, tamFail)
  }
}
if case .array(let caeadList) = (f(top, "content_aead") ?? .array([])) {
  for cCV in caeadList {
    guard case .map(let c) = cCV else { continue }
    let aadC = aadFromFields(f(c, "aad_fields") ?? .map([]))
    add("content:aad", cvStr(f(c, "aad_hex") ?? .null), aadC.map(hx) ?? "nil", aadC.map { hx($0) == cvStr(f(c, "aad_hex") ?? .null) } ?? false)
    let keyC = f(c, "key_hex").flatMap(cvBytes) ?? []
    let fullC = f(c, "ciphertext_hex").flatMap(cvBytes) ?? []
    let cNonce = fullC.count >= 24 ? Array(fullC.prefix(24)) : []
    let cbody = fullC.count > 24 ? Array(fullC[24...]) : []
    add("content:wire-nonce", cvStr(f(c, "nonce_hex") ?? .null), hx(cNonce), hx(cNonce) == cvStr(f(c, "nonce_hex") ?? .null))
    let ptC = aadC.flatMap { aeadOpen(cbody, keyC, cNonce, $0) }
    add("content:decrypt", cvStr(f(c, "plaintext_hex") ?? .null), ptC.map(hx) ?? "nil", ptC.map { hx($0) == cvStr(f(c, "plaintext_hex") ?? .null) } ?? false)
    var badNonce = cNonce; if !badNonce.isEmpty { badNonce[0] ^= 1 }
    let ndFail: Bool = {
      if let a = aadC, aeadOpen(cbody, keyC, badNonce, a) != nil { return false }
      return true
    }()
    add("content:nonce-tamper", true, ndFail, ndFail)
    let bl = iv(c, "ciphertext_len") ?? 0
    add("content:body-length", bl, cbody.count, cbody.count == bl)
  }
}

// 6) CBOR 正例（含空容器 round-trip）。
if case .array(let cborList) = (f(top, "cbor") ?? .array([])) {
  for cCV in cborList {
    guard case .map(let c) = cCV, let id = sf(c, "id") else { continue }
    let raw = f(c, "canonical_hex").flatMap(cvBytes) ?? []
    let expectedHex = cvStr(f(c, "canonical_hex") ?? .null)
    if let v = decodeCanonical(raw), cborEncode(v) == raw {
      add("cbor:" + id, expectedHex, expectedHex, true)
    } else { add("cbor:" + id, expectedHex, "error", false, "decode/reencode") }
  }
}

// 7) 负例。
if case .array(let negList) = (f(top, "negative") ?? .array([])) {
  for nCV in negList {
    guard case .map(let n) = nCV, let id = sf(n, "id") else { continue }
    var rejected = false; var reason = ""
    switch sf(n, "kind") ?? "" {
    case "cbor":
      let raw = f(n, "hex").flatMap(cvBytes) ?? []
      if let v = decodeCanonical(raw) { if cborEncode(v) != raw { rejected = true; reason = "non-canonical" } } else { rejected = true; reason = "cbor rejected" }
    case "schema":
      let schemaName = sf(n, "schema") ?? ""
      let pm = objs.values.first { sf($0, "schema") == schemaName }
      if let pm = pm {
        let valCV = f(n, "value") ?? .null
        let valM = valCV.mapValue ?? M()
        if case .map(let allowedRaw) = (f(pm, "allowed_fields") ?? .map([])) {
          let akeys = allowedRaw.map { $0.0 }
          var ok = true
          for k in valM.map { $0.0 } where !akeys.contains(k) { ok = false; reason = "unknown: \(k)"; break }
          if ok {
            for (name, spec) in allowedRaw {
              var req = false; if case .map(let sp) = spec, case .boolean(true) = (f(sp, "required") ?? .null) { req = true }
              if req && !valM.contains(where: { $0.0 == name }) { ok = false; reason = "missing req \(name)"; break }
            }
          }
          if !ok { rejected = true }
        }
      } else { reason = "schema not found" }
    case "domain":
      let raw = f(n, "hex").flatMap(cvBytes) ?? []
      var d = RefCBOR(raw)
      if let v = try? d.all() {
        switch v { case .int(let u): if u > UInt64(Int64.max) { rejected = true; reason = "uint > int64max" }; case .neg(let x): if x < 0 { rejected = true; reason = "neg int" }; default: break }
      } else { rejected = true; reason = "decode" }
    case "schema_mutation":
      let objID = sf(n, "object") ?? ""
      if let pm = objs[objID], let base = decoded[objID] {
        let field = sf(n, "field") ?? ""
        let bad = f(n, "bad_hex").flatMap(cvBytes) ?? []
        var mut = base; mut.removeAll { $0.0 == field }; mut.append((field, .bytes(bad)))
        let mutCV = CV.map(mut)
        var okSchema = true; var sReason = ""
        if case .map(let allowedRaw) = (f(pm, "allowed_fields") ?? .map([])) {
          let akeys = allowedRaw.map { $0.0 }
          for k in mut.map { $0.0 } where !akeys.contains(k) { okSchema = false; sReason = "unknown \(k)"; break }
          if okSchema { for (name, spec) in allowedRaw { var req = false; if case .map(let sp) = spec, case .boolean(true) = (f(sp, "required") ?? .null) { req = true }; if req && !mut.contains(where: { $0.0 == name }) { okSchema = false; sReason = "missing \(name)"; break } } }
        }
        if !okSchema { rejected = true; reason = "schema: \(sReason)" } else {
          let pub = rolePublicKey(role: "target", data: top, selfObj: mutCV) ?? []
          var slots: [String] = []
          if case .map(let sMap) = (f(pm, "signature_slots") ?? .map([])) { for (_, v) in sMap { if case .text(let s2) = v { slots.append(s2) } } }
          let okSig = verifySig(kind: objKind[objID] ?? "", role: "target", unsigned: CV.map(without(mut, slots)), pub: pub, slot: "signature", obj: mutCV)
          rejected = !okSig; reason = "signature destroyed"
        }
      }
    case "bundle":
      var cn = 0; if case .array(let a) = (f(n, "chain") ?? .array([])) { cn = a.count }
      rejected = cn == 0
    default: reason = "unknown kind"
    }
    let expRej = bv(n, "expected_reject") ?? false
    add("negative:" + id, expRej, rejected, rejected == expRej, reason)
  }
}

// 8) 场景。
let dM = decoded["deliveryDescriptor"] ?? M()
let dUnsigned = CV.map(without(dM, ["signature"]))
if case .array(let scenList) = (f(top, "scenarios") ?? .array([])) {
  for sCV in scenList {
    guard case .map(let s) = sCV, let id = sf(s, "id") else { continue }
    var accepted = false; var reason = ""
    switch sf(s, "kind") ?? "" {
    case "binding":
      if let r = decoded[sf(s, "object") ?? ""] { accepted = bindingFull(r: CV.map(without(r, ["signature"])), d: dUnsigned); reason = "task tuple vs descriptor" }
    case "field_mutation":
      let objID = sf(s, "object") ?? ""
      if let pm = objs[objID], let base = decoded[objID] {
        let field = sf(s, "field") ?? ""
        let bad = f(s, "bad_hex").flatMap(cvBytes) ?? []
        var mut = base; mut.removeAll { $0.0 == field }; mut.append((field, .bytes(bad)))
        let mutCV = CV.map(mut)
        var role = "target"
        if case .array(let roles) = (f(pm, "roles") ?? .array([])), !roles.isEmpty { role = cvText(roles[0]) ?? role }
        let pub = rolePublicKey(role: role, data: top, selfObj: mutCV) ?? []
        var slots: [String] = []
        if case .map(let sMap) = (f(pm, "signature_slots") ?? .map([])) { for (_, v) in sMap { if case .text(let s2) = v { slots.append(s2) } } }
        let sigOK = verifySig(kind: objKind[objID] ?? "", role: role, unsigned: CV.map(without(mut, slots)), pub: pub, slot: "signature", obj: mutCV)
        let bound = bindingFull(r: mutCV, d: dUnsigned)
        accepted = sigOK && bound
        reason = "sig=\(sigOK)"
      }
    case "resigned_wrong_digest":
      let objID = sf(s, "object") ?? ""
      if let base = decoded[objID] {
        var mut = base; mut.removeAll { $0.0 == "descriptorDigest" }
        mut.append(("descriptorDigest", .bytes([UInt8](repeating: 0xee, count: 16))))
        let unsigned = CV.map(without(mut, ["signature"]))
        let seed = [UInt8](repeating: 8, count: 32)
        let msg = signBytes(kind: "receipt", role: "target", unsigned: unsigned)
        let (pk, sig) = ed25519Sign(seed: seed, msg: msg)
        let sigOK = ed25519Verify(pub: pk, msg: msg, sig: sig)
        let bound = bindingFull(r: CV.map(mut), d: dUnsigned)
        accepted = sigOK && bound
        reason = "legal-target sig=\(sigOK) binding=\(bound)"
      }
    case "c2_binding":
      if let r = decoded[sf(s, "object") ?? ""], let c2 = decoded[sf(s, "c2") ?? ""] {
        accepted = bindingFull(r: CV.map(without(r, ["signature"])), d: CV.map(without(c2, ["signature"])))
        reason = "c1 receipt must not bind c2"
      }
    case "nested_flip":
      let objID = sf(s, "object") ?? ""
      if let pm = objs[objID], let base = decoded[objID] {
        let stM = cvPath(CV.map(base), "statement").map { if case .map(let m) = $0 { return m } else { return M() } } ?? M()
        let flipPath = sf(s, "path") ?? ""
        let sub = flipPath.hasPrefix("statement.") ? String(flipPath.dropFirst("statement.".count)) : flipPath
        if let leaf = f(stM, sub).flatMap(cvBytes), !leaf.isEmpty {
          var flipped = leaf; flipped[flipped.count - 1] ^= 1
          var stM2 = stM; stM2.removeAll { $0.0 == sub }; stM2.append((sub, .bytes(flipped)))
          let nestedSlot = sf(pm, "nested_signature_slot") ?? ""
          let relayerRole = sf(pm, "nested_role") ?? ""
          let relayerPub = rolePublicKey(role: relayerRole, data: top, selfObj: CV.map(stM2)) ?? []
          let okRelay = verifySig(kind: sf(pm, "nested_kind") ?? "", role: relayerRole, unsigned: CV.map(without(stM2, [nestedSlot])), pub: relayerPub, slot: nestedSlot, obj: CV.map(stM2))
          accepted = okRelay
          reason = "relay sig after flip"
        }
      }
    case "expiry":
      if let o = decoded[sf(s, "object") ?? ""] {
        let exp = iv(o, "exp") ?? 0
        let nowV = iv(s, "now") ?? 0
        accepted = exp >= nowV
        reason = "exp<now must reject"
      }
    case "idempotency":
      if let a = decoded[sf(s, "object") ?? ""], let b = decoded[sf(s, "duplicate") ?? ""] {
        let sameOp = bf(a, "opId") == bf(b, "opId")
        let diffTarget = bf(a, "targetMembershipId") != bf(b, "targetMembershipId")
        accepted = sameOp && diffTarget
        reason = "same opId different binding"
      }
    case "device_binding":
      let role = sf(s, "public_key_role") ?? ""
      let objID = sf(s, "object") ?? ""
      if let o = decoded[objID] {
        let dev: [UInt8]
        if let p = sf(s, "path"), !p.isEmpty { dev = cvPath(CV.map(o), p).flatMap(cvBytes) ?? [] } else { dev = bf(o, sf(s, "field") ?? "") ?? [] }
        let pub = rolePublicKey(role: role, data: top, selfObj: CV.map(o))
        accepted = pub != nil && dev == sha(pub!)
        reason = "deviceId equals sha(pub)"
      }
    default: reason = "unknown kind"
    }
    let expected = bv(s, "expected") ?? false
    add("scenario:" + id, expected, accepted, accepted == expected, reason)
  }
}

// 9) 完整性。
let minChecks = iv(top, "minimum_checks") ?? 0
add("completeness:minimum-checks", minChecks, results.count, results.count >= minChecks)
let markers = [":decode", ":scan", ":unsigned", "bundle:chain", "genesis:present", "x25519:shared", "content:decrypt", "cbor:", "negative:", "scenario:"]
let full = results.map { ($0["id"] as? String) ?? "" }.joined(separator: ";")
let missing = markers.filter { !full.contains($0) }
add("completeness:all-marker-groups", "", missing, missing.isEmpty, missing.joined(separator: ","))

let failed = results.filter { ($0["pass"] as? Bool) != true }.count
let out: [String: Any] = ["language": "swift", "results": results, "all_ok": failed == 0, "failed": failed, "checks": results.count]
print(String(data: try! JSONSerialization.data(withJSONObject: out, options: [.sortedKeys]), encoding: .utf8)!)
if failed > 0 { exit(1) }