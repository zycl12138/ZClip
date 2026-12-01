# S02 attempt-02 独立复审

结论：**fail**。不放行 S03/S04。作者 result 保持 submitted，旧包和历史结论不改。

已确认修复：AAD 使用 ciphertextDigest，真实 AEAD 篡改调用存在；add 本体不再引用 approval，引用方向无环；回执新增原组/来源/目标/描述与密文摘要；增加 requestId、队列上限、retryable、ID 值相等；契约清单去掉自身/result 循环，源码和附件摘要本轮全部匹配。这些进展保留，不要求重复返修。

仍有五项未达到原检查点通过条件。下列问题针对候选规范与隔离验证代码，不代表已上线产品漏洞。

## CR-S02-01 · P1 · 唯一签名字节与自包含授权证明仍未闭合

位置：protocol.md §2、§7、§8、§9.5；data-dictionary.md §3。

1. §2 要求 ForwardedCancel 只删除 relaySignature，因而签名覆盖 originalSignerCertBundle 和 relayerCertBundle；§9.5 却只签 originalCancel/relayerDeviceId/relayIat/relayExp。独立用 Go 成熟库按 §2 重建并验证，forwardedCancel 验签失败；夹具另设 sign_payload_hex 绕过了这处差异。必须选择唯一规则，在签名表、schema、三语言运行器一致实现，不能由向量额外字段决定规范。
2. CertBundle.proofs 已移到外层，但 memberCert 仍保留旧 approvals 字段；protocol 要求 approvalRef 同时携带 approvals，字典却写 proofs.add/proofs.approvals。root→leaf 顺序下，字典 issuerCertId 又说“下一证书”，与从叶指向签发者的方向冲突。必须给出完整、唯一的证书及证明 schema。
3. MembershipProofBundle 只有一个 add 和最多四条 approval，没有明确其 deps 闭包、批准人密钥/证书、撤销和合并材料的载体或有界解析方式。现在无法仅凭呈现材料验证“批准人在自己的切面有效”。不能把 digest 的存在当作内容和有效性的证明。
4. 普通 memberCert 只有 issuer 签名，proofs 可选；尚无可执行约束要求 subjectAgreementKey 等于已由本人签名的 add/identity/续期证据。写“替换需要本人签名”还不足以阻止实现者只验证 issuer 证书而接受替换。明确必需证据、比较字段、续期主体和缺失时拒绝规则。
5. originContext 只有 mergeCredentialDigest，没有自包含合并凭证/双方有效发起成员证明或明确的有界取证路径；冷启动接收方不能验证旧锚点到当前组的关系。还需固定创世记录与 founderCert 的关系，遵守 S01 根私钥只签首份创始证书的约束，避免两个独立签名对象都要求根私钥。
6. descriptorSignature、uploadToken.serverSignature、identitySignature、pairConfirm 和 certRevocation 等字段仍缺与 §2 同等精确的对象/签名域/角色/剔除字段/验签键来源。例：运行器自行使用 kind=delivery、role=source，规范签名表没有这一项。

通过条件：对象签名字节可由规范字段唯一生成；无隐藏 sign_payload_hex 例外；首次冷启动凭完整合成链与有界证明可验证；缺材料、错绑定、未获本人确认的密钥替换、无效合并均明确拒绝；历史存续/正常续期保持 S01 语义。可将解析实现留后续，但本阶段载体与校验算法必须闭合。

## CR-S02-02 · P1 · 回执与取消的字段改进尚未形成可验证完整实例

位置：protocol.md §9.5；vectors/runner/main.go:108、132–156。

回执和取消的精确任务字段已补齐，此部分认可。剩余阻断是转达签名规则冲突以及原签名人证明无法验证：forwardedCancel 夹具的两条证书链均为空，relayerDeviceId 放的是原始公钥而非 SHA-256 公钥；signedReceipt 的 targetDeviceId 同样直接放了目标公钥。独立摘要比较为 false。这些不是可由当前协议接受的正例。

通过条件：给出真正完整的 SignedReceipt/SignedCancel/ForwardedCancel 正例，设备 ID、membership、证书、描述和实际密文摘要相互一致；从对象中取原始签名并验证原签名人及转达人；逐例执行错原组/来源/目标/摘要、c1→c2、篡改 originalCancel、扩大取消范围、过期/重复的拒绝或幂等断言。不能只列“均拒绝”的文案。

## CR-S02-03 · P2 · 操作合同及 macOS 映射仍需其他 AI 推导

位置：data-dictionary.md §7–§12；remote-interface.md；interface-map.csv。

现有操作索引是名字列表，并没有补齐上一轮要求的逐操作完整 schema。请按 implementation-plan §4.2–§4.4 建立逐项表或机器可读 schema，逐操作引用也可，避免全文重复。

- 每个操作需明确输入/成功/错误结构、各字段类型/字节长度/范围/必填/可空/所有权、鉴权资源、签名/AAD、幂等键和冲突、超时/取消/重试、完整成功及失败实例。当前 token/cursor/route/status/endpointHint 等类型、部分成功字段、错误包结构仍不完整；P26 还保留 invalid_encoding/access_denied 二选一。
- 挑战转录已有改进，但 auth.begin 是原始请求还是 SignedRequest、auth.finish 首次验签键来源和绑定流程仍需明确。引导 hello/proof/confirm 未精确定义 identitySignature/pairConfirm 的签名转录、双方确认、串会话与第三方注入的校验规则。
- 分页游标被称为最后一项的“摘要”，同时又要求服务端据此恢复 serverSeq；需说明载荷/认证或有界状态及其组/目标/过滤范围绑定。明确并发增删不永久漏项、游标错范围、清理与恢复行为。单对象 64KiB 与页 16MiB 的例外必须在解析器适用范围中明确，不能同时要求整页 ≤64KiB。
- 明确非持久在线中转的正文流/分帧和接收路径，以及上传令牌与设备/会话绑定、重试、完整性、下载精确目标授权。仅 digest+certBundle 不能让实现者猜测用哪一任务的权限。
- remote-interface 的 RemoteSession、DeliveryResult 仍无完整类型；CertBundle 漏 proofs；SecurityEvent 必填 recordSignature 与 WS 可选冲突；CancelEvent 不能承载 ForwardedCancel。Dart send 和 DeliveryEnvelope 没有 fileURL/密文引用，虽正文写 fileURL 但签名无法传入。Swift/通道缺 migrate、download、bootstrap、route、signal 等操作的明确调用映射。现存 zclip/events 已由 NativeBridge/MacServices 管理，须明确复用分发及单一注册所有权，避免覆盖已有流。
- interface-map.csv 与 attempt-01 完全相同，仍有 remote.authenticate 参数、remote.sign 缺 role、cancel 错误等旧映射。需要与新签名逐行一致。
- 示例仍含空 rootCore/空 descriptor/<founder-cert>；字典 add 示例仍有 schema 不允许的 record 和已移除的 approvals 字段。替换占位 ID 为零字节不等于完整有效实例。请引用实际可解析、符合 schema 的合成夹具。
- 分对象规定时间域：请求新鲜度、证书 90 天、成员历史记录、事件 7 天、回执/取消、引导 600s。不要让通用 iat/exp≤300 的文案与其他对象冲突；明确 body 的 nonce24 是否计入 ciphertextLength（整 body=明文+40，AEAD 输出=明文+16），wrappedKey 固定为 104 字节及所有联合预算。

通过条件：22 个操作和所有引用 DTO/方法均有完整定义及双端落点，另一 AI 不需推导业务或安全字段；示例能通过同一 schema；方法/通道/DTO/存储映射一致；队列上限已补，继续保留。

## CR-S02-04 · P1 · 三语言通过结论仍包含假阳性，且没有覆盖所声称的范围

位置：vectors/runner/main.go:269–270；verify.dart:105–121、125–156；verify-swift.swift:95–146；verification-go.json。

独立对照结果见 review-evidence/controls-summary.json：

| 对照 | Dart | Swift | 应有行为 |
|---|---|---|---|
| 原始提交向量 | all_ok=true | all_ok=true | 只表明现有运行器认可 |
| 仅篡改 object_hex 内回执 signature 一位，保留旁路预期签名 | all_ok=true | all_ok=true | 必须拒绝对象内错误签名 |
| 未知键由 unknown 改名为 notAProtocolField | observed_reject=false | observed_reject=false | 仍应按该对象 schema 拒绝 |
| 将 ephemeral_public_hex 改为全零，其余不变 | all_ok=true | all_ok=true | 完整 X25519/HKDF 封装验证应识别不一致 |

原因：Dart/Swift 删除对象签名槽后，验签用 p.signatures 的旁路签名，完全不检查对象携带的签名；ForwardedCancel 直接使用 sign_payload_hex。Go 的 schema 分支仍 return true；独立用完整创世正例调用该原函数，也被恒拒绝。Dart/Swift 的未知字段检查只识别字面键 unknown，不是类型 schema 校验。

此外：Go 只是固定生成器，没有消费并逐项验证归档完整对象；verification-go 只有 CBOR 负例及 AEAD 篡改，不含七组对象验证。Dart/Swift 当前仅用预给 wrap_key_hex 做 AEAD，已没有实际 X25519 与 HKDF 派生核验；content AAD 仍直接读 aad_hex。两端不遍历 cbor 正例数组，故最新协议向量的 Unicode/null/整数边界也没有由这两个运行器逐例执行。Swift 文件 import SwiftCBOR 后编码/解码均为手写，未调用 SwiftCBOR 基本类型接口，与提交声明不符。

“完整”向量还有无效上下文：routeQuery 的三条证书链为空，inviterMembershipId 没有对应有效成员证明，receipt/relayer 的设备 ID 错绑，描述内 wrappedKey 80 字节而规范需 104 字节；内容摘要/长度为任意常量，不与真实 body 对应。可以保留原语演示，但不能标成完整协议正例。

通过条件：三语言从规范的完整类型对象生成/验证实际嵌入签名，独立派生 X25519/HKDF/AAD；正例及每类负例真实执行且有 expected/observed。未知键名称不影响 schema 判定，合法正例不被恒拒绝，篡改内嵌签名必须失败。每个必测项必须出现，不得空集合 all_ok；失败汇总应给非零退出码。把本报告对照加入验证，补错绑定/缺根/缺依赖/合并等安全负例；不必重跑无变化客户端基线。

## CR-S02-05 · P2 · 摘要已修好，执行来源和原始日志仍不充分

位置：logs/go-run.log、dart-run.log、swift-run.log；vectors/runner。

本轮 result 33 个附件、子检查 14 个产物引用、17 个输入引用、contract 13 个 bound_inputs 与 12 个 runner_sources 全部匹配；450 个源码条目与工作树一致，原有 53591 字节 patch 未变，清单无自引用。此部分通过。

但日志只有版本、手写命令标题和 {all_ok:true} 摘要；真实运行器输出的是带逐例 results 的长 JSON，日志并非所声称的原始 stdout/stderr。Dart/Swift 日志 argv 的 protocol-vectors.json 在所记 cwd 下也不是实际输入路径。failures.md 只有事后文字，没有原始失败输出。归档将 Package.swift、Swift 源码、modulemap 全部平铺，Package.swift 却引用 Sources/verify 和 Sources/CSodium；缺还原目录的可执行说明，不能在归档目录直接复现。

通过条件：下一轮明确 workspace 还原映射或归档原结构，记录精确 cwd/argv/非秘密 env、输入摘要、真正 stdout/stderr、起止时间与退出码；不要重造历史失败日志，缺失的历史日志诚实标 unavailable。self-check 的关键词包含判断只可作为目录完整性提示，不能签 operations/mac/security 通过；维护运行器补齐中文方法文档及适用格式化。契约继续单向绑定最终稳定输入。

## 独立验证和范围

- Go 生成器重跑与归档向量逐字节相同；Go 独立按文档规则验签，唯一转达对象失败，目标设备摘要绑定失败。
- Dart 和现有 Swift 构建产物各跑原始/签名篡改/未知键改名/密钥声明篡改四组；完整原始输出和 argv 已归档。Swift 缓存源与归档源逐字节一致，使用既有构建产物，不声称本轮重新完整编译。
- Go schema 正向对照直接调用原始归档 validate，退出 1 成功暴露恒拒绝；该失败不能改写为协议通过。
- 未改产品代码、作者提交文件或历史证据。只写本轮 reviewer 报告与独立复核证据。非本检查点的已有改动不在本次代码评审范围。

后续：创建 S02 attempt-03，先闭合规范/接口/schema，再生成向量；按每个 finding 列出实际修复与可执行通过条件，仍只 submitted。完成后等独立评审，不进入 S03/S04。
