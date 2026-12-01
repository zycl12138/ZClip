# S02 attempt-01 独立复审

日期：2026-11-08。结论：**fail，不能冻结协议，不能进入S03/S04。** 五项返修：CR-S02-01/02/04为P1，CR-S02-03/05为P2。均是设计/隔离验证发现，不宣称已上线产品存在漏洞。

源码清单SHA-256：`22a7c234874323bc72cef4b56b3073ae87ead7dc5983fe579c6ed658ec6ea280`。450项源码与现文件匹配；相较S01仅增加三份规范文档，既有产品代码及原始tracked差异未变，S01历史证据完整。附件/契约摘要另有本报告第5项的真实失败。

已有进展保留：签名/协商公钥已区分，WS改为GET Upgrade，封装材料开始纳入descriptor，时间/账本沿用S01；真实库的部分密码原语验证有效，空MAC路径已废弃。以下缺口仍阻止其他AI直接按合同实现。

## CR-S02-01 · P1 · 签名对象、创世基例和访问证明尚不可唯一验证

位置：protocol §2、§7、§8；data-dictionary §2、§3。

1. `SIGN-BYTES`写“去掉全部signature字段”，没有确定仅当前对象、递归剔除、还是按类型剔除哪些具名槽。add实际是`inviterSignature/subjectSignature`，merge是`signatures[]`；“inviter视角/subject视角”也不是可执行字节规则。实现者无法确定两次签名的顺序、是否含对方签名、是否保留嵌套证明签名。
2. S01创世add允许无邀请者，但当前membershipAdd的`inviterMembershipId:bstr16`与两个签名均必填；无创世变体。这个schema不能编码已冻结的基例。
3. 请求只携带leaf→founder的memberCert数组，memberCert没有rootCore；founder的根签名公钥在哪里取得、如何按groupId校验未规定。独立认可只有`approvalRef`摘要，没有呈现其内容、批准人证明及因果切面的完整schema/载体/验证入口。
4. 证书、DeviceIdentity、自签的双公钥绑定、membershipAdd双方确认之间必须有明确关系；不能只验证任一成员签发的证书，就允许替别人的membershipId更换agreementKey。合并后的旧锚点/原组证书如何证明新路由上下文，也没有线格式闭合。

需交付：按对象列唯一unsigned形态、域、摘要算法与签名角色；明确嵌套签名覆盖；定义创世对象；定义自包含锚点/证书/认可证明的有界传递和验证。可用规范schema引用避免重复，不以“见S01状态机”代替实际证明字节。

最少正负例：创世成功；修改嵌套证明使外层签名失效；双签add/merge可在三端重建相同字节；无rootCore拒绝；approvalRef只有摘要但缺证明拒绝；合法成员替换他人的协商公钥且无本人确认拒绝；祖先移除后的历史合法成员仍能证明接入/续期；普通发起成员合并后可验证新路由且不扩展旧事件目标。历史记录时间与当前证书有效期须分别定义，不能让过期时间擦除历史删除或认可效力。

## CR-S02-02 · P1 · 回执与转达取消未完整绑定原任务

位置：protocol §9.5，data-dictionary §5。

`receipt={eventId,targetMembershipId,phase,iat,signature}`缺少架构要求的原组、来源入组身份和密文/描述摘要。相同eventId被不同来源或不同内容使用时，单凭上述合法签名不能区别原任务。不能依赖服务器或正常客户端随机ID永不碰撞来代替客户端的绑定验证。

取消的schema也缺少明确操作ID/到期/原组上下文；protocol中cancel本身未列signature，字典却列signature。转达只给一个`originalSignature`，没有固定的原始签名对象和原发起者证明；若把reason改成relayed，究竟验哪一份字节没有答案。

需交付：完整SignedReceipt、SignedCancel、ForwardedCancel对象，覆盖必要的原组/来源/目标/事件/密文身份、阶段或取消范围、重放与有效期。转达必须保留不可变的原签名对象及其验证材料，不改写原发起者签名的字段。分别定义saved、written，以及来源取消、目标拒收、原签名转达的权限和错误。

通过条件：替换原组、来源入组身份、密文摘要或目标身份时旧回执不推进状态；新入组c2不继承c1回执；转达不扩大范围、不改变原签名语义；无原对象/原发起者证明的转达拒绝。提交实际完整对象的成功/错绑/重放向量。

## CR-S02-03 · P2 · 操作和macOS接口仍需推导，且有资源边界缺口

位置：protocol §4/§5/§9/§10，data-dictionary §6～§8，remote-interface §2～§5，interface/permission矩阵。

- 多数操作只有名字加字段列表，缺少明确HTTP方法/路径、逐字段类型/长度/必填/空值、认证前置、完整成功/错误响应与可执行例子。样例仍用`<16B>`、空descriptor等占位，不能作为有效请求使用。
- auth.finish只签challengeId，没有明确如何把服务端nonce32、instanceId/epoch、双方随机数和公钥绑定进证明；引导中的会话/身份确认、二维码/链接定位材料、允许payload的子类型、第三方拒绝和已认证实例会话前置仍不完整。不得将这些再交实现者选择。
- 非正文对象≤64KiB与单页≤16MiB仍未定义例外/分帧关系；需要唯一可测的分页字节策略及游标推进，不能无说明地让一页同时适用两种对象规则。上传/下载的令牌、签名与事件/目标范围也须逐字段确定。
- Mac的WrappedKey、TargetReceipt、CancelRequest、MergeRequest、MergeResult、RemoteEvent等引用类型未完整定义。wrap/open签名没有提供按protocol §6构造AAD所需的原组、来源、密文摘要等上下文；send的密文文件/流来源也未定义。
- `requestId→Task`取消机制与只有部分方法携带requestId的签名不一致；“超限排队”没有队列容量/背压/满额动作；TargetPhase缺S01的retryable；`Map<Uint8List,...>`默认按对象身份比较键，须明确跨反序列化的ID值相等策略。
- 错误的“视情况”或`invalid_encoding/access_denied`二选一仍不能写唯一断言；permission矩阵也应明确资源范围，避免把“c2不能读c1旧任务”误写为所有c2补收均拒绝。

需交付：建议集中维护规范对象schema和操作索引，再让文档、示例、端到端interface-map引用同一对象ID。每个操作有请求/成功/错误schema、权限资源范围、幂等/取消/时限/生产落点/用例ID；每个DTO引用可解析，Swift/方法通道逐字段对齐。这里不要求接入生产路径。

通过条件：从某个全新设备的引导开始，到创建、发送、补收、保存回执、取消及迁移，读者能逐步找到全部必需输入和输出；所有无界队列与未定义DTO归零；每个方法都有明确取消与释放路径。保留旧客户端编译兼容。

## CR-S02-04 · P1 · 固定向量不等于当前冻结稿，且缺少真实负例执行

位置：vectors/protocol-vectors.json、三语言verification文件及原运行器。

**已独立复现的字节不一致：** 最终protocol §6的wrap AAD使用`ciphertextDigest`，向量仍编码`contentDigest`。用成熟Go CBOR与XChaCha库复核，原向量AAD可解密；按文档字段重建的规范AAD不能解密。见 [aad-audit.json](review-evidence/aad-audit.json)及 [aad-audit.go.txt](review-evidence/aad-audit.go.txt)。不是只看字段关键词的判断。

同一次CBOR解码还证实：
- route-query的签名载荷只有`{a:1}`，不是SignedRequest/route.query。
- cancel载荷只有eventId。
- receipt载荷仅eventId/phase/targetMembershipId，连最终schema必需的iat都没有。

这些可保留为原语演示，但不能充当实际操作的正向合同向量。应从完整类型化对象构造SIGN-BYTES/AAD，而不是所有语言直接吞同一个预制message_hex/aad_hex就称字段对齐。

另外，当前Go生成器把`tamper_rejected`直接赋值true，未执行对应AEAD篡改调用；Dart/Swift主运行器没有遍历`negative`数组；Swift主报告允许unverified项使all_ok=true，独立SwiftCBOR仅覆盖数组，所有生产消息需要的map键序仍未验证。负例“存在文件”不等于已执行拒绝。

需交付：原语向量与实际协议向量分开；对最终对象生成完整可解析夹具、unsigned/签名字节、预期签名/AAD/密文/确认/取消结果。三端真实编码/校验map、Unicode、null/缺失、业务整数边界；逐条执行重复键、非最短、不定长、尾随、未知字段、错绑与篡改负例。不得把未验证或恒真值汇总成pass。对Dart仅解密路径的覆盖如实标注，不能称重加密已验证。

通过条件：当前文档生成的AAD和签名字节与向量一致；每个必测负例有实际observed/expected；Swift map字节由真实代码验证；修改一项正向期望值能让验证器失败。生产密码实现仍留后续节点，隔离探针可用。

## CR-S02-05 · P2 · 契约清单自引用和附件摘要错误，运行器不可稳定复现

当前核验发现：
- contract-manifest的artifacts包含它自身，记录摘要`16e367…`与实际`30b35c…`不同。
- contract同时列result，而result又引用contract，形成循环；result摘要也已不匹配。
- S02.3中versions.json摘要与现文件不一致。
- 验证源代码只在被排除的.tools缓存，当前包没有精确源代码/锁文件/命令绑定，后续不能仅凭“all_ok”日志复现。源码观察快照见本审查附件，但不能代替作者确认本次运行所用的精确来源。

需交付：contract-manifest只绑定规范文档/schema/interface/向量及必要的确定输入，不包含自身、result、review或运行日志，杜绝循环。result单向引用最终contract摘要；所有子检查在最后内容稳定后统一核验。运行器源代码、依赖锁/版本、完整argv/cwd和真实日志应归档；过程失败日志保留，不改成通过。

通过条件：所有登记摘要逐项匹配，清单不自引用且无环；用归档的运行器和夹具能重现所声称的范围；全部自维护方法有中文说明；不需要重编无变化基线/整个第三方库。

## 下一轮

请创建S02/attempt-02，按上述五项一起修订，保留本次文件和审查证据。作者result保持submitted；三个子检查均未通过，next_allowed=[]。本次未修改产品代码或作者产物。后续仍由当前Claude pane执行，Codex独立复审，无需用户手工传递。
