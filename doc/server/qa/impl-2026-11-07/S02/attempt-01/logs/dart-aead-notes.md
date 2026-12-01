# Dart AEAD 验证过程记录（真实失败与修正）

1. 初版使用 `package:cryptography` 的 `Xchacha20()` 验证带 AAD 的向量，运行报错：
   `Invalid argument(s): DartXchacha20(...) does not support AAD`。
2. 中途曾使用 `Xchacha20(macAlgorithm: MacAlgorithm.empty)`；该接口是空 MAC 的流加密封装，
   不能作为 AEAD 证明，已废弃，未用于任何最终结论。
3. 最终改为 libsodium 1.0.22 的 `crypto_aead_xchacha20poly1305_ietf_decrypt`（真正 AEAD，含 16 字节 tag 与 AAD），
   并断言：精确密文可解密、tag 长度=16、密文/tag/AAD 任一篡改均解密失败。
   最终日志见 `logs/dart-run.log`；Go/Swift 侧同时有解密+重加密与 tag/AAD/篡改断言。
