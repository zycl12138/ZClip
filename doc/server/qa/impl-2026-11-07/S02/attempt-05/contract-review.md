# S02 attempt-05 合同预审复核

结论：**fail**。范围只含 S02.1/S02.2；S02.3 仍 unverified；不放行任何产品实现或三语言返修。下一轮仍先交合同预审。

已改进：原始证明必须携带签名、历史存续增加 OR 分支、signal 输入补 seq、upload 返回 UploadOutcome、signal 返回响应 map、BootstrapResult 的 secret/peerDeviceId 可空。完整 SHA-256/300秒时间域继续保留。输入摘要与实际文件一致；未要求本轮跑密码向量是正确的阶段处理。

仍有以下六个具体问题。它们是合同问题，不需要提前写生产代码。

## CP-S02-01 · P1 · 首次 join 的签名存在因果循环，字段也不完整

现在 bootstrap.join 只有 sessionId/secret/deviceIdentity/identitySignature/requestId，却要求 identitySignature 对完整 PairConfirm 签名，其中 addDigest/subjectMembershipId/iat/exp 没有随请求传入。验证者无法重建签名字节；第一次 join 之前双方也尚未交换加入记录，加入方如何取得已确认 add 的摘要没有定义。

把“最终确认转录”直接叫作“唯一初始转录”不能解决这个顺序问题。

修正方向（候选技术方案，需落实为唯一合同）：

1. auth 得到实例接入会话；bootstrap.create 生成有限邀请定位材料；此时不授予组内容权限。
2. join 使用**独立的加入会话身份证明**，只绑定此时已知的数据，例如 bootstrapSessionId、邀请方ID、加入方两把公钥/设备ID、一次性nonce、iat/exp；把完整签名对象随请求携带，固定域/角色/验签键，不依赖尚未形成的 addDigest。
3. join 后双方在有限 relay 中交换资料，形成 MembershipAdd 及其双方签名/证据；这时才能计算 addDigest。
4. 双方最后分别签 PairConfirm，complete 核对同一会话、同一 addDigest、双方身份与明确的签名者角色。邀请方与加入方的验签键来源分别写清。

外层实例认证 session 与 body 中的 bootstrap session 还须明确区分；消息例子标明两者各自来源和绑定，不得将两个同名 sessionId 当成同一会话。

也可提出其他无循环的消息顺序，但必须列出**每步每个签名字段何时/从哪里取得**。首次未同组引导不能要求正式成员证书；通用 SignedRequest 的 certBundle 规则须列明 bootstrap 例外。

通过条件：按从零未知对端的实际顺序可构造每个请求；验证者可仅凭请求+已声明会话状态重建每条签名字节；双方确认前内容/路由/历史权限仍关闭。交一条完整成功消息序列及过期/串会话/第三方注入的结构负例，密码执行留 S02.3。

## CP-S02-02 · P1 · 原签名人必须按取消 reason 分支，不能统一匹配来源

本轮把 originalSignerCertBundle 的叶成员**一律**要求等于 SignedCancel.sourceMembershipId。这只适用于上轮例子的 source_cancel。

既有合同还允许 recipient_reject（role=target），收件人拒收由 targetMembershipId 对应成员签名。当前全局来源规则会拒绝合法的拒收转达。

固定分支：

| reason | 原始签名角色 | originalSignerCertBundle 叶成员必须匹配 |
|---|---|---|
| source_cancel | source | sourceMembershipId，且其来源设备/任务关系有效 |
| recipient_reject | target | targetMembershipId，且只能拒收自己的目标任务 |

原签名对象和任务范围始终不变；relayer 用自身叶公钥验证 relaySignature；转达人不因此取得取消其他任务的权限。schema/协议/字典/macOS说明全部同步。

通过条件：两种 reason 各有直接提交、合法转达和错误原签名人拒绝例；不是把证书非空或某公钥哈希正确当作匹配。

## CP-S02-03 · P1 · 因果深度/材料路径仍收紧 S01，且缺 exit

- 已把单记录 deps 和闭包计数区分，但又新增“**因果闭包展开深度≤8**”。CBOR 嵌套深度8不等于因果图深度8。反例：创世G→A1→…→A9，10条合法记录、每条1依赖、10台/10层证书均在S01限制内，消息可平铺在小包里；现在仍被因果深度8拒绝。
- depsTranscript 单包16条可以是**传输分页限制**，但当有效证明超过16条时需要明确后续材料的有界携带/取证/缓存流程；不能只换名称后仍把缺材料永久拒绝。每组记录4096、单包字节64KiB与解析深度8分别计量，整个解析/组装累计预算不因分页/递归重置。
- depsTranscript 联合类型只有 Add/Approval/Remove/Genesis，缺少 MembershipExit，无法表示 S01 E5 等退出因果材料。覆盖所有允许出现在 deps 中的记录类型。

通过条件：上述10层正常关系不会因新图深限制失效；超过单包的合法材料有明确继续/超时/资源释放行为；exit材料可表达。可以用结构/引用计划论证，本轮不要求实现DAG求值器。

## CP-S02-04 · P2 · token/游标仍无可编码合同

本轮声称已冻结，但 UploadToken 字段仍无 sessionId；只有 note 写“会话绑定”。HTTP头编码、实例公钥可信取得方式未定义；游标仍只有“服务端签名不透明令牌”的描述，无具体对象/算法/字节格式/期限/累计状态预算。

请选定并完整定义一种方案：

- 若客户端只回传不透明令牌，可以明确服务端认证令牌/MAC格式、密钥epoch、作用域和验证/轮换规则；
- 若客户端需验证服务端签名，则固定算法/域/载荷、公钥从何取得及如何绑定实例。

这是实现选择，不要求使用其中某一种。无论选哪种，明确：tokenId、实例/epoch、来源设备/会话、事件/密文/长度、精确目标快照、iat/exp；sessionId可以作为被认证字段或明确有界状态的一部分，但必须能说明跨会话重放如何被拒绝。targetsDigest 的**元素结构**要固定为明确字段，不能只说“目标列表排序”。

游标同样要有唯一可生成/解析格式，绑定组/目标入组ID/过滤条件/位置/有效期，定义错范围、并发增删、清理、无状态或有界状态、重试行为。给出实际结构例子与头部编码例子，MAC/签名实测留S02.3。

通过条件：另一AI不需决定隐藏字段、算法或密钥来源即可编码双方；所有宣称的绑定都确实进入认证材料或明确的有界服务端状态。

## CP-S02-05 · P2 · “分帧上传最后落 staging”尚未定义 S10 在线路径

PUT application/octet-stream 可以流式上传，但目前合同仍依赖 event.admit/UploadToken、最后落 staging；没有定义密文如何**在线转发到目标**。也没给出所谓“帧/最后一帧/逐帧确认”的编码、序号、长度、返回方向或超时。HTTP流的读取块不是应用层帧。

S10 的在线中转与 S11 的持久暂存承诺不同，需要明确分开。可以增加在线流/WS消息合同，或为同一路径定义唯一的在线与暂存模式，但不得让实现者猜测；不必为了维持“22操作”数字省略真实所需消息。

至少冻结：开启/授权与精确双方/描述摘要，正文传输方式及分帧（或明确无应用帧）、目标接收入口、完整性、背压硬上限与满额错误、断连/取消/释放、服务接收/转发/持久暂存/目标保存分别证明什么。安全失败不得转普通网络回退。

通过条件：用一条A→B在线流的结构轨迹和一条B离线后转暂存的轨迹，能够指出每个字节通过哪个入口、每个确认来自谁；不实现网络、不跑系统联调。

## CP-S02-06 · P2 · 信令去重/双方证明及结构例子仍不唯一

- signal 去重键新增 payloadDigest，会让“同一seq不同payload”变成两把不同键，而不是冲突。身份键使用固定尝试/精确双方/seq；摘要作为不可变值比较，并给出相同内容重复与不同内容冲突的稳定行为。
- 单个 body.certBundle 被称为“双方证明载体”，又说它是发起方本人，尚无目标证明来源。可从外层来源证书与已登记目标材料取，或请求呈现两方材料，但要选定并绑定对应 group/membership/session，不能让实现者猜。
- examples-structure.md 是 `opId:bstr16` 等语法示意，不是22操作的完整可解析样本。请交带确定值/字节表示、字段来源、成功响应和稳定错误包的结构样本；签名/MAC密码核验明确待S02.3即可，不要再用“dto逐项列出”代替样本。
- 同步陈旧定义：protocol §8 genesis代码块仍有rootSignature，与已选subject-only矛盾；新BootstrapResult.expiresAt被改可空，而create/join成功响应都必需expiresAt。逐项明确可选/可空与方法返回映射；可选字段的语义归一不能改写验签前的原始字段存在性。
- 预审输出不要放自身的伪sha256字符串；去掉自引用条目，真实输入/输出均绑定64位十六进制摘要。下一包请附四份规范快照，避免canonical文件变化后历史预审失去原文。本次Codex已在review-evidence/snapshots保存原文。

通过条件：可直接按字段/样本实现，不存在未指定的消息、去重冲突或双方授权来源；引用与快照完整。

## 下一轮提交

创建 **S02 attempt-06 合同预审**，保留attempt-05和本审查。交修订的四份规范快照、结构例子、contract-preflight.json（submitted，scope仅S02.1/S02.2，S02.3=unverified，next_allowed=[]），逐项回应CP-S02-01..06。

不更新/不跑三语言生成器或验证器；不以旧131项证明新合同。回 `CONTRACT_READY S02 attempt-06` 后停止。预审通过仅授权S02.3，S03/S04仍必须等完整S02通过。
