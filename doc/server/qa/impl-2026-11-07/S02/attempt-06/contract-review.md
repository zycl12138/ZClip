# S02 attempt-06 合同预审：退回

审查范围为 CP-S02-01..06 的静态合同闭合，未执行密码或生产实现测试。S02.1/S02.2 尚不能冻结，S02.3 保持 unverified，S03/S04 不得开始。

已确认的修正：取消原签名人按 reason 区分来源与目标（CP-S02-02 的主体规则通过本轮复核）；signal 幂等身份键排除了 payloadDigest；加入阶段引入独立 JoinProof，方向正确。11个输入/输出引用摘要全部相符；原有受跟踪差异仍为53591字节，SHA-256 9107bf7c93bd623c1af6afa2db4054b001d910ba61b33a90aed54909c0ff1474；受跟踪文档差异为空。本结论不等于整个工作区源码再次验收通过。

仍需完成下列五项。不要用新增“已闭合”散文替代实际字段修正；先改 schema，再逐处同步正文、macOS DTO 和可解析实例。

## CP-S02-01 · P1 · 引导仍有无法构造的字段及两套会话名称

- protocol.md:179 二维码不含 inviterMembershipId，但 :185 的 JoinProof 在首次 relay 前必填该值。
- schemas.json dto.BootstrapRelayRequest 仍要求 sessionId；objects.PairConfirm 仍要求 sessionId；protocol.md:186/190 与样例却要求 bootstrapSessionId。operations.bootstrap.relay 仍写 payload.sessionId=外层 sessionId，bootstrap.complete 仍按认证 sessionId 幂等。

要求：将邀请方入组 ID 的可信取得时机写入 QR/create 返回或明确的 join 前步骤；统一实际 wire 中所有引导定位键为 bootstrapSessionId，认证 sessionId 只保留在外层。同步 PairConfirm、relay DTO、幂等键、payload 和示例。未入组主体的外层验签键来源继续按认证会话绑定，不要求先有正式组证书。

通过条件：从 QR 与 auth 响应出发能逐字段构造 join；relay/complete 的请求实例仅凭 schema 可解析，并且两个不同 bootstrapSessionId 在同一认证会话下不冲突；串认证/串引导均有明确拒绝点。

## CP-S02-03 · P1 · 因果预算旧限制仍在，分页缺实际交换合同

- protocol.md:113 仍明文依赖闭包展开深度≤8，与 schema.verification_algorithm step7 的不新增因果图深度上限矛盾。
- MembershipProofBundle 仅在 note 宣称多包分页；没有请求/响应或续传字段表达缺哪些摘要、请求哪一页、如何合并、何时终止。≤64KiB 被同时当单对象与累计依赖集合限制，后者未说明与 S01 4096 历史预算关系。

要求：删除正文中的旧因果深度限制。冻结可编码的依赖材料交换/续传合同（可复用已有受限消息，不要求新增生产代码），定义 scope、所需摘要、分页位置/终止、重复/冲突、pending 计费与超时释放。区分单对象 64KiB 与累计历史预算；若需要新增累计限制，明确其兼容依据，不能暗中削减 S01 合法历史。

通过条件：G→A1..A9 的正常链与超过16条的合法证明均有有限、可构造的取齐路径；缺依赖超时释放、重复页不增长、冲突页拒绝；所有规范对因果深度的规则一致。

## CP-S02-04 · P1 · HMAC 字段长度、密钥类型与载荷编码互相矛盾

- objects.UploadToken.fields.serverSignature.bytes=64，note 却指定 HMAC-SHA256；dictionary:224 的游标 signature 同样 bstr64。HMAC-SHA256 输出为32字节。
- UploadToken.note 同时写 HMAC 根密钥和实例令牌公钥，仍出现在通用签名对象表；protocol:214/215、dictionary:104 的具体 token 字段表仍缺 sessionId。
- BackfillCursor 未进入 schema.objects；头 X-ZClip-Upload-Token 未定义 base64url/CBOR 包装；上传令牌声称 epoch 在 head 携带但无该字段；游标仅在散文定义1字节 epoch，与认证的 instanceEpoch:uint 未建立编码关系；派生只写按(epoch,id)，未给算法与输入编码。

要求：只保留一套 MAC 合同：显式32字节 MAC 槽，与 Ed25519 签名体系分开；定义 token/cursor 完整 schema（含版本/epoch 载体）、MAC 输入/domain、密钥派生算法及精确编码、HTTP 头或 bstr 的编码。客户端把 server-only opaque MAC 令牌原样带回，不要求提供不存在的公钥验 MAC。同步四份规范的字段集。

通过条件：一个确定字段实例能唯一还原上传头和 cursor 字节；MAC、epoch、sessionId 的位置/长度无歧义；各处字段集与签名/MAC 分类一致。密码计算留 S02.3。

## CP-S02-05 · P2 · 在线轨道不可由现有返回 DTO 表达

- protocol:226 用 status=staging→durable 或 deterministic O-path 表示在线轨，但 dto.EventAdmitResponse.status 只允许 staging|durable。
- protocol:227 允许来源 WS control.body，dictionary:189 却只定义 S→C；control.ack 在不同段落分别只有 frameIndex 或 groupId/eventId/frameIndex。
- 同一事件有在线/离线目标时的逐目标选择及 event.complete.durable 语义未闭合；轨 O 断连错误写 event_staging_expired，断连何时转暂存/重试及释放时间仍需实现者推导。

要求：选择唯一、可编码的在线入口/帧消息及逐目标轨道返回结构，覆盖一个事件 B在线/C离线。定义帧绑定（会话/原组/事件/来源与目标入组ID/描述摘要或其已认证上下文）、方向、完整帧大小含封装、ack匹配及幂等、最终长度+摘要、背压总预算、超时释放、断连/取消/安全失败。durable/target_saved/clipboard_written 不得混同。可以增加合同对象/消息，不必保持22这个计数。

通过条件：在线成功、混合目标、慢目标背压、断连重试/转暂存、取消、安全失败各有具体可解析轨迹；所有状态值均能通过 schema，来源/目标无法确认其他任务。

## CP-S02-06 · P2 · 所谓可解析实例仍是类型模板，且 CBOR 表错误

- examples-contract.md:93–114 只有成功字段名和错误码，无22项完整请求/成功响应/错误对象的确定值；:29/36/47 使用 bstr16、iat、<实例认证会话> 等类型占位，不能 JSON/CBOR 解析；:122 声称存在六例却未提供六个对象。
- examples-contract.md:13 bstr16 头0x50后实际应16字节载荷/17字节总长；:17 数组应0x80+n 而非0xax；:18 map应0xa0+n 而非0xbx。

要求：提供机器可读取的 examples-contract.json（也可等价 JSONL）：所有操作逐项含完整 request/success/error 确定值，用明确的 hex→bstr 投影和固定字节，不用省略号、类型名或悬空引用。允许签名/MAC使用固定长度结构占位并明确不作密码证据；嵌套公共对象可命名引用，但必须给出可机械展开的确定对象库。补六种取消实例与在线/混合轨迹。修正 CBOR 表或删除该错误新增表并引用唯一规范。

通过条件：静态解析器可加载且展开全部实例；逐项对照 schema 字段/长度/必填/枚举，列出实际计数和不匹配列表（须为0）；构造负向对照证明检查会失败。校验脚本仅用于文档结构，不更新/运行三语言密码实现。

## 下次提交

提交 attempt-07 合同预审，保留所有既往证据。只修上述文档/schema/实例及必要静态文档检查，不改运行器、不跑三语言密码向量、不启动 S03/S04。

交付 contract-preflight.json、四份精确规范快照、examples-contract.json、静态结构自查日志（含负向对照），逐条列真实变更位置与实际检查结果。若脚本无法验证某项，标明 unverified，不能声称全部修复。合同预审通过后才进入 S02.3；全 S02 的 pass 仍由独立审查签署。

本轮只审查上述涉及的规范段落与字段，不宣称四份文件所有未改历史内容均通过最终审查。未运行完整源码或性能检查。没有修改产品代码。
