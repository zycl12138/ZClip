# S02 attempt-04 失败与未验证清单

## 本轮真实结果

编排运行（`bash .tools/qa/run-s02-attempt04.sh`，时间戳见各 `*.log`）四路全部
**通过、零失败**，退出码均为 0：

| 语言 | 检查数 | all_ok | 失败 |
|------|-------:|--------|:----:|
| Go | 131 | true | 0 |
| Dart | 131 | true | 0 |
| Swift | 131 | true | 0 |
| SwiftCBOR 探针 | 11 | true | 0 |

- `vectors/verification-go.json`、`verification-dart.json`、`verification-swift.json` 为
  逐例 `expected/observed` 输出，由验证器在任一失败时返回非零退出码
  （见 `logs/*-verify.log` 的 `exit_code`），故 `all_ok=true` 绝非空集合。
- SwiftCBOR 探针为精简输出，仅有 `all_ok=true` 与按 `ok/actual/expected` 的逐例结果，
  无 `checks` 汇总字段；其零失败（含空容器 `array-empty=80`/`map-empty=a0`/
  `bytes-empty=40`/`array-nested-empty=82808101` 复编码一致）由本次执行确认。

## 覆盖说明（CR-S02-04 对照）

本次向量与验证器明确实现对以下错误输入的拒绝，且与每项 `expected` 一致：

| 对照 | 结论 |
|---|---|
| 独立 cert_bundle 叶证书签名损坏 | 已拒绝（证书链逐节点验签） |
| 合法来源重签外层、目标链 issuer 签名损坏 | 已拒绝（逐链验签，含 routing.source/target） |
| 修改线上 wrapped 的 ephemeral 前缀与 body nonce 前缀 | 已拒绝（X25519/HKDF 与 AEAD 解封从线上前缀取值，篡改必失败） |
| 目标用真实夹具私钥签错 descriptorDigest（0xee…） | 已拒绝（`scenario:legal-target-wrong-descriptor-digest` sig=true binding=false） |
| 合法空 CBOR 数组 `80` | 三端均接受且复编码保持 `80`（Swift 已修复空数组/字节串混淆，CR-S02-04） |
| 空目标链 | 已拒绝（`negative:bundle-empty-chain`） |
| 对象内回执签名损坏 | 已拒绝（三端均返回非零退出码） |

## 历史与未验证

- 本 attempt-04 没有失败用例。
- 历史 attempt-01/02/03 的原始运行日志未在本轮重跑中重新生成，列为 **unavailable**
  （诚实标注，不重造、不绕过）。逐例历史输出见同级的 `attempt-01/`、`attempt-02/`、
  `attempt-03/` 既有归档。
- 未验证项（不属 S02 范围，后续检查点承载）：真实设备配对的 X25519 密钥交换、真实
  在线离线状态机的剪贴板密文正文流、服务端 token/分页游标的有界状态——分别由
  S03/S06/S10、S10、S03 后续冻结。S02 已按 review 通过线冻结协议/schema/macOS 接口与
  真实结构/密码/绑定向量验证。