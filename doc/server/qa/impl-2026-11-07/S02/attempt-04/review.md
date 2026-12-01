# S02 attempt-04 独立复审

结论：**fail**。S02 未通过，不放行 S03/S04。作者 result 保持 submitted；其中 `next_allowed:["S03"]` 应清空，提交者不能自行解锁后继。

本轮进展认可：根仅签 founderCert、genesis 改为主体签名并内嵌 founderCert；链改为对象；生成器/编排及锁文件开始归档；result 公共字段和 R12/R13 已补。独立重跑 Go/Dart/Swift 均实际返回 131 项、all_ok=true；损坏独立证书签名及线上封装/正文前缀对照三端均 exit1，原有假阳性的这些分项已修复。Swift 原始包中的空容器正例也通过。已有通过部分不重做。

但 131 项检查仍认可不符合规范的原始样例，规范和接口也没有完成上一轮返修。

## CR-S02-01 · P1 · 证明材料与 S01 语义仍未闭合

`depsTranscript` 的 schema 已改为原始记录类型，方向正确。但：

- MembershipProofBundle 字段仍 max=16；verification_algorithm 第7步仍要求“闭包总条数≤16”；同一 schema 的 note 又说“每条 deps≤16、记录≤4096，不因整体闭包≤16收紧”。这三处互相冲突，protocol.md §7/数据字典也仍是旧限制。需要一个保持 S01 的可执行预算：每记录依赖数、总记录数/总字节/总深度分别列清，不能把总闭包当单记录限制。
- 生成器把 `proofs.add`、`proofs.approvals[]`、`depsTranscript` 放成**未带签名的对象**。独立检查：add 无 inviterSignature/subjectSignature，approval 无 signature，genesis 无 subjectSignature。它们不能被冷启动验证者验签。应携带已签原始对象，不把 unsigned 当证据。
- 历史存续仍需明确 S01“有效签发链 **或** 独立有效 approval”的分支，以及祖先过期/吊销不级联撤销存续叶成员的条件。原十步算法未按上一轮报告改写；不能只写历史不变的声明。

通过条件：规范、schema、示例给出同一有界取证/解析规则；材料包含原签名；E1–E7/历史存续保持 S01。可用 S01 参考模型作 oracle，不要求此阶段写生产状态机。

## CR-S02-02 · P1 · 完整正例仍有主体与证据错绑

独立解码 `forwardedCancel.object_hex`，用呈现的 originalSignerCertBundle 叶公钥验证 originalCancel：**false**。

```json
{"cancel_source_membership":"10101010101010101010101010101010","presented_signer_membership":"11111111111111111111111111111111","signature_valid_using_presented_leaf":false}
```

取消来源是 founder，原签名人证书包却放普通成员。Go 运行器还直接使用 `pm.original_public_key` 旁路验原取消签名，所以未发现问题。路由目标证书包仍缺普通成员必需 proofs；独立 bundle 的 proofs 又是上述 unsigned 对象。

通过条件：每个例子中的原签名人/转达人/来源/目标 membership、公钥、证书、原始成员材料相互匹配；验证对象所呈现的材料，而不是另一个全局 fixture 或旁路公钥。保留已修的来源/目标 ID、根证书与线上 chain 类型。

## CR-S02-03 · P2 · 操作与 macOS 接口返修未执行，不能推迟冻结

文件逐字节对比证实：

- remote-interface.md 与 attempt-03 **完全相同**。
- protocol.md 只改了创世签名表和一段文字；数据字典只改了对应创世行。
- schema 的 operations、dto、verification_algorithm 全部未变；仅 signing/objects 有局部修改。

因此上一轮 review.md 的以下具体缺口仍存在：

1. signal.send 幂等键有 seq、输入无 seq；双方证明的载体和角色不明确。
2. bootstrap.join 的 identitySignature 与 PairConfirm 必填 addDigest/membership/时间字段无法形成唯一初始转录，缺完整未同组双方交互实例。
3. UploadToken 会话绑定、头编码/实例验签键、游标签名载荷/算法/期限/有界状态仍未冻结。
4. S10 所需**剪贴板密文正文**在线入口/分帧/长度/背压/确认仍缺，不能以 signal.send 的协商转递代替；WS 签名消息也需具体合同。
5. Dart signal 返回 void 与 poll.messages 冲突；upload 的 Uint8List 与方法表 durable/stagingExpiresAt 冲突；BootstrapResult 的非空 secret/peerDeviceId 与 create/join 各自响应不相容。
6. dto 的可选与可空仍混用 `?`；22 个操作的成功/失败可解析请求响应未逐项交付。

本轮 result.unverified/S02.1.unverified 把 token/游标、在线正文流等写成后续 S03/S10“冻结”。这与 implementation-plan §4.2–§4.4/S02 冲突：**实现**可以留后续，**执行路径所需合同**必须先冻结。S03 也不是服务端 token/游标的设计关口。

通过条件：逐项修规范/schema/macOS映射，给出完整例子和确定字段；不要只把未完成项换成 unverified 然后允许 S03。

## CR-S02-04 · P1 · 摘要被错误截断、字段与时间域检查缺失

独立按规范而非运行器 helper 核验真实 object_hex，发现：

| 对象/字段 | schema/协议要求 | 实际 |
|---|---|---|
| membershipApproval.targetAddDigest | bstr32，完整 SHA-256(unsigned add) | 16字节 `5647…acb7f`，正确完整值为 `5647b312e2d34282453483cbae6acb7f3fd5ad1b6a8581c0967b0b4136bed94a` |
| signedReceipt.descriptorDigest | bstr32，完整 SHA-256(unsigned descriptor) | 16字节 `22c9…62422`，正确完整值为 `22c9346fdc2baab549f46fe0c3b62422ae1d453c3d41220f82644e209631ffd7` |
| expiredReceipt/replayReceipt/signedCancel.descriptorDigest | bstr32 | 同样16字节 |
| 正例 signedReceipt 的 exp-iat | ≤300秒 | 604500秒 |
| 正例 signedCancel 的 exp-iat | ≤300秒 | 604400秒 |

生成器和验证器的通用 `canonDigest` 截取 `[:16]`，把组ID的特殊截断规则错误扩散到记录/描述摘要。deps 引用也随之变成16字节。**不要通过把 schema 改成16来迁就错误实现**；仅明确规定的 groupId 等派生ID可截断，Digest 保持冻结的完整 SHA-256。

三端把同一错误逻辑移植成一致结果，仍不是与规范一致：独立重跑原始包全部 all_ok，证明它们没有执行该 schema 的精确长度与正例时间域约束。需要按规范类型检查 ref/array/map/union/必填/空值/长度/范围，并从已签材料核对完整任务；不能以“每个语言131项相同”代替独立 oracle。对 proof 的结构/签名、转达原签名人也做真实校验。

通过条件：上述字段实际32字节且与独立标准库完整摘要相等；所有正例满足各自时间域；构造与运行器都从一个明确合同派生；正确长度/错误长度、合法/过期/超长有效期分别有 observed/expected。已通过的前缀篡改、证书损坏、空容器、内嵌签名、真实派生用例保持。

## CR-S02-05 · P2 · 归档还不能照文档从零复现

新增生成器、编排、Go/Dart/两个 Swift 锁文件及 result 公共字段的修复认可。当前引用摘要均匹配，但：

- runner/dart-verify 下只有 verify.dart，RESTORE 让执行 bin/verify.dart。
- runner/swift 与 swift-cbor 只有平铺 main.swift，Package.swift 却引用 Sources/verify；归档也缺 CSodium 的 module.modulemap 与目标目录。需实际还原结构或给出精确 mkdir/cp/命令，不能让下一 AI 推导。
- result 仅绑定20个 artifact，目录实际58个文件；未列出的源码/锁文件/原始日志需通过有明确路径基准的清单完整绑定。保持无自引用。
- 作者 next_allowed 应为空，直到 reviewer 对 S02 全部子检查签 pass。

通过条件：新临时工作区仅凭归档与锁文件照步骤生成和验证成功；精确结构/原始日志/引用完整；无自解锁。自维护方法仍须按 AGENTS 补齐中文文档，不改第三方标记。

## 验证范围与下一轮节奏

- 20个 result 附件、14个子检查产物、12个输入、10个 contract输入、14个 runner来源摘要匹配；451个源码条目一致；53591字节原有 patch 未变。
- Go 直接执行归档源码；Dart 执行字节相同的 live 源；Swift 使用记录摘要的既有构建产物。三端原始输出及证书/前缀对照、独立规范审计源和输出已归档。
- 本轮对代码做了定向密码/结构/绑定审查与真实复现；合同仍失败，未声称完整生产代码审查或系统验收完成。

**下一轮先做合同预审，减少返工：**

1. 创建 S02 attempt-05，先只修 S02.1/S02.2 的规范、schema、macOS接口和完整例子，逐点回应本报告。把 S02.3 明确标为 unverified；不跑三语言实现、不复制旧向量假装匹配新合同。
2. 交 `contract-preflight.json`：status=submitted，scope=[S02.1,S02.2]，输入/输出路径与摘要、逐条缺口实际修复、剩余项、next_allowed=[]。引用本轮 review.json 摘要。
3. 回 `CONTRACT_READY S02 attempt-05` 后停止，由 Codex 先复审合同。通过仅授权 S02.3，仍不授权 S03/S04。
4. 合同预审通过后，Claude 再按同一合同摘要更新生成器/验证器和正负向量；若需改合同先提变更，不边写边改未复核的安全字段。最后提交完整 S02 attempt-05，独立通过全部三项才解锁后继。

这个节奏没有提前实施生产功能，也不改变原方案验收要求。
