// Swift CBOR 真实库编码探针：编码数组/Unicode/null/整数边界并与 Go 规范字节比较。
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

func expect(_ id: String, _ value: CBOR) {
  guard let v = cbor.first(where: { ($0["id"] as! String) == id }) else { return }
  let expected = v["canonical_hex"] as! String
  let actual = hx(value.encode())
  results.append(["id": "cbor:\(id)", "ok": actual == expected, "actual": actual, "expected": expected])
}

expect("array-unicode", .array([.utf8String("ZClip 剪贴板")]))
expect("array-null", .array([.null]))
expect("array-ints", .array([.unsignedInt(0), .unsignedInt(23), .unsignedInt(24), .unsignedInt(255),
  .unsignedInt(256), .unsignedInt(65535), .unsignedInt(9223372036854775807), .negativeInt(0), .negativeInt(23), .negativeInt(24)]))

let all = results.allSatisfy { ($0["ok"] as? Bool) == true }
print(String(data: try! JSONSerialization.data(withJSONObject: ["language": "swift-cbor", "results": results, "all_ok": all], options: [.sortedKeys]), encoding: .utf8)!)
