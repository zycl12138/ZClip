// Swift CBOR 真实库编码探针：编码数组/Unicode/null/整数边界及空容器，并与 Go 规范字节比较。
// 覆盖 CR-S02-04：空数组([])、空字节串(0x40)、空映射(0xA0)、嵌套空数组须正确编码为各自类型，
// 不能把空数组误编码为空字节串。SwiftCBOR 的类型化 CBOR 枚举天然区分这些大小写。
import Foundation
import SwiftCBOR

func hx(_ b: [UInt8]) -> String { b.map { String(format: "%02x", $0) }.joined() }
func bytes(_ s: String) -> [UInt8] {
  var out = [UInt8](); var i = s.startIndex
  while i < s.endIndex { let j = s.index(i, offsetBy: 2); out.append(UInt8(s[i..<j], radix: 16)!); i = j }
  return out
}

let data = try! JSONSerialization.jsonObject(with: Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1]))) as! [String: Any]
let cbor = data["cbor"] as! [[String: Any]]
var results: [[String: Any]] = []

/// 用 SwiftCBOR 类型化枚举编码并核对规范字节。
func expect(_ id: String, _ value: CBOR) {
  guard let v = cbor.first(where: { ($0["id"] as! String) == id }) else { return }
  let expected = v["canonical_hex"] as! String
  let actual = hx(value.encode())
  results.append(["id": "cbor:\(id)", "ok": actual == expected, "actual": actual, "expected": expected])
}

/// 用严格参考解码器解码向量 canonical_hex，再以类型化 CBOR 复编码，核对精确往返。
func expectRoundTrip(_ id: String) {
  guard let v = cbor.first(where: { ($0["id"] as! String) == id }),
        let rawHex = v["canonical_hex"] as? String else { return }
  let raw = bytes(rawHex)
  let okRoundTrip: Bool
  if let decoded = try? CBOR.decode(raw), hx(decoded.encode()) == rawHex {
    okRoundTrip = true
  } else { okRoundTrip = false }
  results.append(["id": "cbor-roundtrip:\(id)", "ok": okRoundTrip, "actual": rawHex, "expected": rawHex])
}

// 空容器（CR-S02-04 关键覆盖）：SwiftCBOR 必须把 .array([])、.byteString([])、映射空、嵌套空数组
// 编码为各自类型（0x80/0x40/0xA0/0x80…），不得相互混淆。
expect("array-empty", .array([]))
expect("map-empty", .map([:]))
expect("bytes-empty", .map(["z": .byteString([])]))  // {z: ''} → a1 7a 40
expect("array-nested-empty", .array([.array([]), .array([.unsignedInt(1)])]))  // [[], [1]] → 82 80 81 01

// 既有基础类型正例。
expect("array-unicode", .array([.utf8String("ZClip 剪贴板")]))
expect("array-null", .array([.null]))
expect("array-ints", .array([.unsignedInt(0), .unsignedInt(23), .unsignedInt(24), .unsignedInt(255),
  .unsignedInt(256), .unsignedInt(65535), .unsignedInt(9223372036854775807), .negativeInt(0), .negativeInt(23), .negativeInt(24)]))

// 空容器往返（解码规范 hex → 复编码 == 原 hex）。
for cid in ["array-empty", "map-empty", "bytes-empty", "array-nested-empty"] { expectRoundTrip(cid) }

let all = results.allSatisfy { ($0["ok"] as? Bool) == true }
print(String(data: try! JSONSerialization.data(withJSONObject: ["language": "swift-cbor", "results": results, "all_ok": all], options: [.sortedKeys]), encoding: .utf8)!)
