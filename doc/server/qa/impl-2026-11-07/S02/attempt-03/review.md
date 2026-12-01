# S02 attempt-03 独立复审

结论：**fail**，不放行 S03/S04。作者 result 保持 submitted，历史包与历史结论不改。

本轮确有改进：三端原始向量可实际跑通，内嵌签名篡改已返回非零；X25519/HKDF/AAD 派生、任意名称未知顶层键、SwiftCBOR 调用、逐例结果与非零退出机制均已增加。48 个 result 附件、12 个子检查产物、27 个输入、12 个 contract 输入、11 个 runner 来源摘要全部匹配；451 个源码条目一致，原有 53591 字节 patch 未变。此前已修部分不要求重做。

**阶段边界**：S02 不要求提前完成 S03/S06/S15 的产品状态机或原生密码适配。这里要求规范可唯一构造/解析、样例确实符合该规范、声明验证过的结构/密码/绑定确实执行；成员 DAG 语义可引用已经通过的 S01 参考模型作为 oracle，产品实现仍留后续。不能以此为由把未验证项计入 all_ok。

## CR-S02-01 · P1 · 授权材料仍未闭合，并改变 S01 的依赖上限

位置：schemas.json 的 MembershipProofBundle、verification_algorithm；protocol.md §7/§8。

- `depsTranscript` 的 items 仍是 **bstr32 摘要**。验证算法另需“链上记录集合”，但没有规定这些原始记录的载体/有界取证路径。仅列十条验证步骤仍不能让冷启动验证者取得 add/approval/remove 的因果切面。需要实际材料及明确字段/引用解析，不只是“仅摘要不足”的说明。
- S01 是每条记录 deps≤16、成员记录≤4096；本轮改为 **deps 闭包总条数≤16**，不等价。17 条正常历史依赖即可能被拒绝，属于未登记的合同收紧。恢复 S01 范围，或者先回到决策登记评审，不能写成“未改变 S01”。同时说明总字节/记录/解析深度预算，递归 approverCertBundles 不得重置预算无限展开。
- S01 的证书存续是“签发链有效 **或** 独立有效 approval”。当前十步为全部通过且撤销对应证书失效，没有明确已删除/过期祖先与存续叶成员的分支。给出 C 在邀请者 B 退出/证书过期后凭独立认可继续接入与续期的可构造材料和判定；不能让历史删除/认可失效或级联取消 C。
- 规范说根私钥只签首份 founderCert，但仍要求独立 MembershipGenesis.rootSignature。独立验签确认同一根对 `member-cert/root` 和 `membership-genesis/root` 两个不同对象都签了名。需要唯一创世表示/引用关系，避免同时宣称“不要求两个独立对象由根签名”。

通过条件：冷启动材料包含原始可验记录或明确的有界取证协议；无仅摘要证明；S01 E1–E7/历史存续不变；依赖上限不悄然改变；创世与根签名用途唯一且向量一致。

## CR-S02-02 · P1 · “完整协议正例”不满足自己的证书/成员合同

位置：vectors/protocol-vectors.json 的 cert_bundle、routeQueryRequest、signedReceipt；schemas.json CertBundle。

独立解码实际 object_hex（不是看说明）得到：

| 核对项 | 实测 |
|---|---|
| source/target chain 项的线上类型 | bstr；schema 却定义 FounderCert/MemberCert 对象 |
| 普通叶证书的 proofs | source/target/独立 cert_bundle 均缺失 |
| descriptor.sourceMembershipId 与 source 叶证书 membershipId | 不一致 |
| receipt.targetMembershipId 与 target 叶证书 membershipId | 不一致 |
| receipt.targetDeviceId 与 target 叶证书 subjectDeviceId | 不一致 |

`targetDeviceId=SHA256(某公钥)` 已修，但还必须是**本任务、本证书、本 membership 的那把公钥**。当前运行器继续从向量 `public_keys` 取验签键，而未由证书/记录解析并核对，违背本轮 schema 的 verify_key_source 声明。

这些对象可以保留为原语演示并诚实标注；要另给一组一致的完整正例。链可选择“对象数组”或“规范 CBOR 证书字节数组”，但必须在 schema、Dart DTO、线格式、解析器中统一，不强制采用某一种。

通过条件：从同一组真实合成身份/创世/加入记录生成 source 与 target 独立证书包，角色、两把公钥、membership、原组、描述与实际 body/wrappedKey 相互一致；普通成员带必需 proofs；验签键从这些材料取得。不要仅把非空 chain 当成有效授权。

## CR-S02-03 · P2 · 几处关键操作与 macOS DTO 仍不能按合同执行

位置：schemas.json operations/dto；protocol.md §9；remote-interface.md §2/§3/§5。

1. `signal.send` 的幂等键是 `(attemptId, seq)`，请求却没有 seq；“双方证书链”与单一 certBundle 的角色/来源也未明确。补齐字段、主体和测试实例。
2. `bootstrap.join.identitySignature` 被定义为 pair-confirm，但只描述 sessionId+deviceId；PairConfirm 类型却必需 addDigest、subjectMembershipId、iat/exp 等字段。加入前尚未取得 add 的交互如何生成这个签名，仍没有唯一转录。给出首次未同组双方的逐消息完整示例、签名对象/角色/字段，覆盖 join→hello/proof→双确认；必要时使用独立的 join 身份证明类型，不要让实现者猜测 PairConfirm 子集。
3. UploadToken 声称绑定 sessionId，但其签名对象没有该字段，也未明确服务端有界状态如何关联；HTTP 头如何编码 CBOR 令牌、实例签名公钥从何取得未冻结。分页游标也仅有“服务端签名”说明，缺具体载荷/签名或 MAC 格式、验证键、期限及状态预算。需要可生成、可解析、可验证的精确定义。
4. 本轮把 signal.send 的信令内存转递称为“非持久在线中转”，仍未定义 S10 **剪贴板密文正文**的在线转发帧/流：WS delivery 没有正文/chunk，blob 流又依赖暂存路径。信令与正文不能混为一个载体。冻结实际在线正文入口、绑定/长度/分帧/背压/接收路径与确认事实，保持 E2EE；WS session.bind 等签名消息亦需明确签名字节与会话绑定。
5. macOS 返回类型仍有冲突：Dart `signal(op)` 返回 void，而 poll 返回 messages；`upload` 返回 Uint8List，Swift/方法表却返回 durable/stagingExpiresAt；BootstrapResult 的 secret、peerDeviceId 均非空，但 create 响应没有 peerDeviceId、join 响应没有 secret。按操作拆分/使用明确联合类型并逐层映射。保留已修复的 fileURL、proofs、单一事件通道与有界队列。
6. dto 仍用 `?` 同时表示可选/可空，未逐项区分；filter 等任意 map、cursor/token、部分 WS/流字段无完整范围。示例只覆盖 11 个记录/描述对象，尚无 22 操作逐项可解析成功/失败请求响应。可在机器文件集中定义并由文档引用，避免重复长文，但引用必须真实存在。

通过条件：每项操作有唯一输入/返回/错误/鉴权资源/签名/幂等/期限/取消定义，Dart/Swift/方法通道逐字段一致；引导、正文中转与令牌/游标可按示例真实构造。此处只冻结合同，不要求提前实现生产业务。

## CR-S02-04 · P1 · 真实对照仍暴露密码/授权假阳性及 Swift 空数组错误

位置：三语言 runner 的 bundle、schema、binding、封装/正文解析段；Swift encodeAny。

本轮独立运行原始包及七个对照，完整输出与命令见 review-evidence。表中 true 指运行器仍给 all_ok=true，**不是协议验收通过**。

| 对照 | Go | Dart | Swift | 应有结论 |
|---|---|---|---|---|
| 原始提交包 | true | true | true | 仅代表现有检查认可 |
| 独立 cert_bundle 叶证书签名损坏 | true | true | true | 证书验证失败 |
| 合法来源重新签外层，目标证书的 issuer 签名损坏 | true | true | true | 拒绝无效目标链 |
| 修改线上 wrapped 的 ephemeral 前缀及 body 的 nonce 前缀，保留旁路字段 | true | true | true | 检测线上字节不一致/解密失败 |
| 目标用真实夹具私钥签署错误 descriptorDigest（0xee…），其他绑定不变 | true | true | true | 拒绝错任务摘要 |
| 合法空 CBOR 数组 `80` | true | true | false，重编码为 `40` | 三端均接受且仍为数组 |
| 对象内回执签名损坏 | false / exit1 | false / exit1 | false / exit1 | **此旧问题已修复** |

另有空目标链对照：Go/Dart 仍通过，Swift 因空数组类型错误在复编码处失败，不能把这种失败算作授权验证覆盖。

根因与修复边界：

- bundle 只验证非空、叶 ID/keyBindingDigest 等；`group-id-derivation` 只检查截断摘要长度为16，未比较实际证书 groupId；证书链签名/proofs/主体范围未真正执行。schema 仅验顶层 bstr/uint/tstr，未递归处理 ref/array/map/union/nullable；而正式 schema 要求的嵌套材料恰在这些类型里。用实际 schema 和材料完成本阶段所声明的结构/密码/绑定验证；不把旁路 `public_keys/allowed_fields` 当作权威协议定义。
- 解封装跳过前56字节、正文跳过前24字节，却使用向量外另给的 ephemeral_public_hex/nonce_hex。必须从**实际线上前缀**取值，另给字段只能作期望值比较；并核对整个 body 的 digest/length 与 descriptor、wrappedKey 与目标项。
- binding 函数未比较 descriptorDigest、eventId、sourceDeviceId 等完整任务元组；现有 field_mutation 不重签，主要证明签名篡改失败，不能证明“合法主体签署了错任务信息也会被拒绝”。用合法合成主体重新签错绑定负例，逐项核对原任务。
- `c1-c2-no-inherit` 当前只是两个不同 eventId，目标 membership 列表相同；并没有验证“同一设备退出后 c1→c2 不继承同一旧事件”。按原含义补例。
- Swift `encodeAny` 把空 `[Any]` 动态转成 `[UInt8]`，造成数组/字节串混淆。固定类型表示，并把空数组、空字节串、空 map 与嵌套空 deps 加入三语言正例。每条篡改从原始深副本独立开始，避免 shallow copy 污染其他负例。

通过条件：上述错误输入必须被对应校验明确拒绝；合法空值/容器三端同字节；正确内嵌签名、真实派生和已修未知顶层字段继续通过；必测 case ID 逐项给 observed/expected，不能仅以检查总数或每组非空声称完整。

## CR-S02-05 · P2 · 原始日志已改善，还原与提交公共字段仍有缺项

原始 stdout/stderr、cwd/argv/起止时间/输入及输出摘要本轮已具备；这是通过的修复。运行器副本与 live 源逐字节一致。仍需：

- 归档真实**生成器**与执行编排脚本；当前 runner/main.go 实际仅是独立验证器，RESTORE 却称“生成器+验证器”。不能从归档重新生成 schema 对应的向量。Go 复现命令的 cwd 写成 s02-go/verify 后又 go run ./verify，形成重复路径；与实际 go-verify.log 的 cwd=s02-go 不一致。
- 归档 Swift Package.resolved，以及 SwiftCBOR 探针实际 Package.swift/锁文件或明确复用同一工程的命令。仅给主 Package.swift 的 from 范围与另一缓存目录不足以复原锁定依赖。
- 按 implementation-plan §3.3 保留 result 模板全部字段。当前缺 commands/tests/metrics/deviations/open_questions/unverified/review/next_allowed 等公共字段；S02 的需求列表还应覆盖计划规定的 R12/R13。已有逐项日志可直接引用，不必重新运行无变化检查。
- 自维护 Go 方法及部分 Dart 编解码成员仍缺中文方法文档，按 AGENTS 补齐；不修改第三方版权/锁文件标记。

通过条件：在新临时工作区仅凭归档与依赖清单可按文档生成并验证向量；单向摘要绑定和本轮真实日志保持；公共提交字段与依赖/需求映射完整。

## 独立复核记录

三端源码均与归档一致。Go 直接运行归档 main.go；Dart 初次直接运行归档路径因缺 package 配置返回254，原 stderr 保留，随后运行已证明逐字节一致的 live 路径；Swift 使用记录摘要的既有构建产物，未声称本轮重编。8组×3语言实际输出、精确 argv/cwd/env/起止时间/退出码均归档。审查只创建 reviewer 报告与证据，未修改产品或作者提交文件。

下一步：S02 attempt-04。保留已通过部分，仅修本报告剩余问题；先形成一致合同及完整正例，再跑适用验证。通过一次后即提交，避免重复“最终自查”循环。自动审核器连续超时应报告真实阻塞，避免反复探测消耗。作者只 submitted，等独立复审后再进入 S03/S04。
