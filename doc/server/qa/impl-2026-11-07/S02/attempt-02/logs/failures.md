# 本轮真实失败与修正记录

1. Go 生成器首版：`withSig` 返回类型与 `EncMode.Unmarshal` API 不匹配，编译失败；改为返回 map 并用 `cbor.Unmarshal`。
2. forwardedCancel 的 `unsigned_hex` 最初误含 `relaySignature`，Dart 比对失败；修正为移除槽后的字节。
3. Swift 首版链接失败：system library 未加 `-L/opt/homebrew/lib -lsodium`；补 linkerSettings 后通过。
4. Swift 编码 `Optional<Any>` 与空数组分派错误（`[Any]` 被当作 `[UInt8]` 编为 0x40）；改为 Mirror 解包与类型名分派后与 Go 字节一致。
5. Dart 早期 AEAD 尝试（库不支持 AAD、空 MAC 接口）已废弃；最终使用 libsodium 真 AEAD。
