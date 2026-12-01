# ZClip 对等协议 zclip/peer/1（S02 attempt-03 候选冻结）

日期：2026-11-08。状态：候选，等待独立复审。继承 S01 attempt-06（PASS）。旧协议 `legacy/1` 与含 `adminKey` 的旧协议显式拒绝，不静默升级。机器可读合同见 `doc/server/schemas.json`（schema_version 2），本文与数据字典、macOS 接口均从该 schema 派生，冲突时以 schema 为准。作者状态仅 `submitted`，不自签 pass。

## 1. 密钥模型

| 密钥 | 算法 | 用途 | 绑定 |
|---|---|---|---|
| signingKey | Ed25519 | 请求/记录/回执/取消签名、绑定 agreementKey | `deviceId = SHA-256(signingPublicKey)`，固定 bstr32 |
| agreementKey | X25519 | 内容密钥封装 | 由同一 membership 的 signingKey 在 DeviceIdentity/MembershipAdd 中签署绑定 |
| groupRootKey | Ed25519 | 仅签首份创始证书 | `groupId = SHA-256(canonical(rootCore))[0:16]` |

`rootCore = {version:tstr="zclip/peer/1", rootSigningPublicKey:bstr32, groupEpoch:uint, createdAt:uint}`（不含 groupId）。
`deviceIdentity = {deviceId, signingPublicKey, agreementPublicKey, iat, exp, signature}`；`deviceId = SHA-256(signingPublicKey)`。
协议不提供 X25519 私钥持有证明；安全边界是：更换 agreementKey 必须同时持有该 membership 的 signingKey 并重新签署（keyBindingDigest 必需），否则拒绝。

## 2. 签名对象、unsigned 形态与角色字节（唯一规则）

```text
DOMAIN(kind) = ASCII("zclip/peer/1") || "/" || ASCII(kind)
SIGN-BYTES(kind, role, object) =
    DOMAIN(kind) || 0x00 || ASCII(role) || 0x00 || canonical(unsigned(object))
```

规则：
- `unsigned(object)` 只删除**本对象**在 schema `signing.objects[Name].slots` 中具名的签名槽；删除后字段整体缺失，不得为 null。
- 嵌套签名对象（如 `originalCancel`、`approvals`）原样保留其签名字节；禁止按字段名全局剥离。
- 角色字节固定 ASCII；多签对象按 `roles` 顺序分别签**同一** unsigned 字节；角色名不进 unsigned。
- 验签公钥来源：由对象绑定字段、同包证书链或证明载体给出；**禁止从向量旁路字段取得**。向量中不设 `sign_payload_hex`、`signatures` 一类旁路签名字节；签名字节只能由 `object_hex` 与 schema 重建。
- 验签前：对 unsigned 复编码并与收到的规范字节逐字节比对，不一致拒绝。

| 对象 | kind | role | 删除的具名槽 |
|---|---|---|---|
| SignedRequest | op | `device` | `signature` |
| deviceIdentity | device-identity | `device` | `signature` |
| founderCert | member-cert | `root`、`subject` | `rootSignature`、`subjectSignature` |
| memberCert | member-cert | `issuer` | `signature` |
| membershipGenesis | membership-genesis | `subject` | `subjectSignature` |
| membershipAdd | membership-add | `inviter`、`subject` | `inviterSignature`、`subjectSignature` |
| membershipApproval | membership-approval | `approver` | `signature` |
| membershipRemove | membership-remove | `actor` | `signature` |
| membershipExit | membership-exit | `member` | `signature` |
| groupMerge | group-merge | `initiator-a`、`initiator-b` | `signatures`（整个数组槽）；a/b 按 initiatorMemberships 字节升序对应 |
| DeliveryDescriptor | delivery | `source` | `signature` |
| UploadToken | upload-token | `server` | `serverSignature` |
| SignedReceipt | receipt | `target` | `signature` |
| SignedCancel | cancel | `source` 或 `target` | `signature` |
| RelayStatement | cancel-relay | `relayer` | `relaySignature`；`originalCancel` 原样保留 |
| ForwardedCancel | cancel-relay-envelope | 无 | **外层对象不签名**；唯一转达签名由嵌套 `statement` 按 RelayStatement 规则生成 |
| PairConfirm | pair-confirm | `subject` | `signature` |
| CertRevocation | cert-revocation | `issuer` | `signature` |

**唯一转达规则（闭合 CR-S02-01.1）**：`ForwardedCancel = {statement:RelayStatement, originalSignerCertBundle, relayerCertBundle}` 不产生第二套签名字节；relayer 只对 `RelayStatement` 签名（unsigned 仅删 `relaySignature`），`originalCancel` 的原始签名逐字节保留并单独验证。不存在「§2 签整个外层」与「§9.5 只签几个字段」两套规则，`sign_payload_hex` 例外已删除。

摘要算法：`SHA-256(canonical(unsigned))` 用于 `*Digest`/`deps`。摘要域分层：`addDigest = SHA-256(canonical(unsigned add))`，add 本体不含任何 approval 数据；`approvalDigest = SHA-256(canonical(unsigned approval))`，其中 `targetAddDigest` 单向指向 `addDigest`；proof bundle 与 cert 只引用 add/approval，不被它们引用。引用图为 DAG，构造顺序 add 先于 approval（向量 `acyclic` 组实证）。

## 3. 确定性 CBOR

RFC 8949 §4.2.1 core；禁止 §4.2.3 length-first、不定长、标签、浮点；重复键、非法 UTF-8、非最短编码、未知字段拒绝；验签前复编码比对。通用 CBOR 允许 int64/uint64；**所有业务 uint 字段取值 0..2^63-1**，负值或越界 `invalid_encoding`（区分通用编码能力与业务取值域，不改变 S01 已冻结的编码 profile）。

## 4. 信封

```text
SignedRequest = {protocol:"zclip/peer/1", op:tstr, requestId:bstr16, iat:uint, exp:uint, nonce:bstr16,
                 sessionId?:bstr16, certBundle?:CertBundle, body:map, signature:bstr64}
```

签名按 §2（kind=op，role=device）。例外：`auth.begin`/`auth.finish` 是**裸 CBOR**（首次无会话密钥，finish 时尚未产生 sessionId），其字段与验签绑定见 §9.1；其余操作统一用 SignedRequest。

## 5. 传输、分帧与分页

| 项 | 规则 |
|---|---|
| HTTPS | POST body 单个规范 CBOR；`application/cbor`；错误包 `ErrorEnvelope` 亦为 CBOR |
| 正文 | `PUT /v1/blobs/{digest}` 原始密文二进制流（`application/octet-stream`）；`X-ZClip-Length` 与流一致 |
| WS | **标准 `GET /v1/ws` + `Upgrade: websocket`**（不是 POST）；binary frame；每帧一个 CBOR 消息 ≤64KiB |
| 单对象 | 非正文 CBOR ≤64KiB；深度 ≤8；容器 ≤1024 |
| 分页 | 单个 item ≤64KiB；整页序列化 ≤16MiB；pageSize ≤200；服务端在加入下一 item 前检查两个上限，超限即停止并返回 nextCursor；item 不跨页拆分；单 item 超 64KiB 在接纳时即拒绝。**64KiB 作用于单个 item，16MiB 作用于整页，二者联合而非整页 ≤64KiB** |
| 超时 | 请求 30s、上传空闲 60s、WS ping 30s / pong 10s；逐操作 timeout 见 schemas.json `operations[*].timeout_s` |
| 重试 | `ErrorEnvelope.retryable` 逐码固定；重试必须复用同一 requestId/幂等键；安全失败不换通道、不降级明文 |

**分页游标（闭合 CR-S02-03.3）**：`nextCursor` 是**服务端签名、不透明**的令牌，载荷绑定 `{groupId, targetMembershipId, filter, serverSeq, eventId}` 与签发时刻；服务端可由它恢复 serverSeq，不依赖客户端内存状态。错范围/错组/错目标/被篡改 → `access_denied`；并发增删时以 serverSeq 单调键与快照保证不永久漏项；清理后游标失效返回 `access_denied` 并要求从头拉取，不静默跳过。游标有界状态由服务端保存，不进入身份账本。

## 6. 内容与封装

- 内容：`body = nonce24 || XChaCha20-Poly1305(contentKey, nonce, plaintext, aadC)`。
- `aadC = canonical({eventId, originGroupId, sourceDeviceId, sourceMembershipId, sourceSeq, createdAt})`。
- `ciphertextLength = len(body) = 明文长度 + 40`（nonce24 计入；AEAD 输出 = 明文 + 16 tag）；`ciphertextDigest = SHA-256(body)`。
- 封装：`shared = X25519(ephPriv, targetAgreementPublicKey)`；`wrapKey = HKDF-SHA256(shared, salt=eventId, info="zclip/peer/1/wrap"||targetMembershipId, L=32)`；`wrapped = ephPub32 || nonce24 || AEAD(wrapKey, nonce, contentKey32, aadW)`；**`wrappedKey` 固定 104 字节**（32+24+48，48=32 明文+16 tag）。
- `aadW = canonical({eventId, originGroupId, sourceDeviceId, sourceMembershipId, targetMembershipId, ciphertextDigest})`（字段名固定为 ciphertextDigest）。
- 接收方校验：密文长度 = 明文+16、Poly1305 tag 16 字节、AAD 重建一致；密文/tag/AAD 任一篡改必须拒绝。全零 ephemeral 公钥不能产生同一 shared。
- 每目标一份 wrappedKey，数量等于 `targets`，逐项 `targetMembershipId` 值相等。

## 7. 锚点、证书与证明（自包含冷启动）

```text
rootCore = {version, rootSigningPublicKey, groupEpoch, createdAt}
CertBundle = {rootCore, chain:[leaf, ..., founderCert], proofs?:MembershipProofBundle}
MembershipProofBundle = {add:MembershipAdd, approvals:[≤4], approverCertBundles:[≤4], depsTranscript?:[≤16]}
founderCert = {certId, groupId, membershipId, subjectDeviceId,
  subjectSigningKey, subjectAgreementKey, iat, exp, rootSignature, subjectSignature}
memberCert = {certId, groupId, membershipId, subjectDeviceId,
  subjectSigningKey, subjectAgreementKey, issuerCertId,
  keyBindingDigest:bstr32, iat, exp, signature}
```

- chain 为 **leaf→founder**；`issuerCertId` 指向链中**下一证书**（更靠近 founder）；重复 certId 拒绝；chain 非空且 ≤16。
- `groupId = SHA-256(canonical(rootCore))[0:16]`；founderCert.groupId 必须等于派生值。
- 根私钥**只签首份创始证书**（`rootSignature`）；`subjectSignature` 由创始设备 signingKey 生成；不要求两个独立对象都由根私钥签。
- 普通成员证书**必须带 proofs**：`proofs.add` 含 inviter/subject 双签；`approvals` 为原始记录（≤4，不是摘要）；`approverCertBundles` 与 approvals 同序，提供批准人的公钥/有效性证明。**仅摘要存在不构成内容与有效性证明**。
- **proofs 内的记录必须携带签名**：`proofs.add` 的 `inviterSignature`/`subjectSignature`、`proofs.approvals[]` 的 `signature`、`genesis` 内嵌 `founderCert` 均按 §2 验签；作为证据的记录不得是 unsigned 对象。冷启动验证者按 `schemas.json` signed/roles/slots 验签，不旁路使用全局 fixture 或 `original_public_key`。
- `keyBindingDigest = SHA-256(canonical({deviceId, signingPublicKey, agreementPublicKey, membershipId, groupId}))`，字段取自本人已签名的 `proofs.add`（续期时取自新的本人签名 MembershipAdd/DeviceIdentity）；签发与受理时必须与证书两把公钥一致；**缺失/不一致拒绝**。这阻止「只验 issuer 证书就接受替换他人 agreementKey」。
- deps 以 S01 有界预算求值：**单记录 deps ≤16**（每条 add/approval/remove 各自直接依赖条数上限）；每组成员历史记录 ≤4096；证书链深 ≤16、整链 ≤16KiB；隔离记录 ≤256；CBOR 递归深度 ≤8、容器元素 ≤1024、对象编码 ≤64KiB；依赖闭包展开深度 ≤8、依赖记录集合总字节 ≤64KiB。**不把单记录 deps 上限误作整个闭包总条数**；缺依赖、环、未知摘要、重复删除扩大权限均拒绝；无效/重复删除不扩权。proof bundle 内的 `depsTranscript` 单 bundle ≤16 条为该路径承载上限，不重复收紧正常历史。
- **批准人有效性**：approval 必须由 `approverCertBundles` 同序项的叶证书公钥验签；批准人在其 deps 切面有效且早于该批准人的所有有效删除；无效合并/缺材料拒绝。
- **历史效力（S01 分支）**：一条存续叶成员在**任一下列途径**之一下视为有效，祖先过期/吊销**不**整体级联撤销其有效期内的历史认可：① 有效签发链：沿链到 founder 的 issuer 证书均有效，且 `proofs.add`/`approval` 在该切面成立；② 独立有效 approval：即使某中间签发证书过期或撤销，只要存在一个由有效批准人（在该切面内）签发的 `approval` 指向该 add，可独立支撑其加入结论。祖先过期只阻止新操作，不擦除历史认可、删除标记或已生效成员关系。删除标记与去权始终视为最新有效者所属切面。
- 完整冷启动验证算法（10 步）见 `schemas.json verification_algorithm`：根派生→链方向→根与主体双验→叶证书 issuer 验→proofs 签名齐全且公钥一致→keyBindingDigest→approval 单向绑定与批准人有效→deps 拓扑→撤销→合并自包含材料→最后才验请求内嵌签名。任一步失败一律拒绝。

## 8. 成员记录

```text
membershipGenesis = {opId, groupId, membershipId, subjectDeviceId,
  subjectSigningKey, subjectAgreementKey, rootCore, founderCert, iat, exp,
  subjectSignature}
membershipAdd = {opId, groupId, membershipId, subjectDeviceId,
  subjectSigningKey, subjectAgreementKey, inviterMembershipId,
  deps:[bstr32], iat, exp, inviterSignature, subjectSignature}
membershipApproval = {opId, groupId, targetAddDigest:bstr32,
  approverMembershipId, deps:[bstr32], iat, exp, signature}
membershipRemove = {opId, groupId, targetMembershipId, actorMembershipId,
  deps:[bstr32], iat, exp, signature}
membershipExit = {opId, groupId, membershipId, deps:[bstr32], iat, exp, signature}
groupMerge = {opId, sourceRootCore, targetRootCore, sourceGroupId, targetGroupId,
  memberSnapshotDigest:bstr32, deletionDigest:bstr32,
  initiatorMemberships:[bstr16,bstr16], deps:[bstr32], iat, exp,
  signatures:[bstr64,bstr64]}
```

- 创世：genesis 无 inviter，仅 `subjectSignature`（由创始设备 signingKey 生成），无 `rootSignature`；genesis 内嵌首份 `founderCert`，根私钥只签该 founderCert（member-cert/root），根不再单独签 genesis，避免根对两个独立对象双签（CR-S02-01）。
- add：inviter 与 subject 各签同一 unsigned；**add 本体不含 approvals/approvalRefs/任何证明引用**。证明 bundle 在外层 `{add, approvals, approverCertBundles}`，其中 add/approvals 为携带各自签名的原始记录；approval 的 `targetAddDigest` 单向指向 add 摘要；引用图 `addDigest ← approvalDigest` 无环（向量 `acyclic` 组实证）。
- 预算以 S01 为准：单记录 deps ≤16、组历史记录 ≤4096、链深 ≤16/整链 ≤16KiB、隔离记录 ≤256、CBOR 深度 ≤8/元素 ≤1024/对象 ≤64KiB、闭包深度 ≤8/依赖记录 ≤64KiB；`depsTranscript` 单 bundle ≤16 为路径承载上限。
- merge：双方发起成员签名（普通成员即可），不要求组根签名。合并后旧事件通过 `originContext` 证明旧锚点访问权。

**originContext（自包含，闭合 CR-S02-01.5）**：
```text
originContext = {originGroupId, originRootCore, mergeCredential:groupMerge,
                 initiatorCertBundles:[CertBundle,CertBundle]}
```
冷启动接收方用 `originRootCore` 派生 `originGroupId`，用 `mergeCredential` 双签 + 两条 `initiatorCertBundles` 验证双方在其切面为有效发起成员，从而把原组链接到当前组；**仅 `mergeCredentialDigest` 摘要不允许**，缺任一材料拒绝。

## 9. 逐操作合同

22 个操作的 `method/path/auth/request/response/idempotency/timeout_s/retryable/cancel/signature/errors` 与全部 DTO 字段类型在 `doc/server/schemas.json operations` 与 `dto` 中逐项给出；`doc/server/data-dictionary.md §7` 为同源表格。以下固定关键语义。

### 9.1 认证（首次验签键来源明确）

`auth.begin`（POST /v1/auth/begin，**裸 CBOR，非 SignedRequest**，无会话）：
```text
{deviceId:bstr32, signingPublicKey:bstr32, agreementPublicKey:bstr32,
 clientNonce:bstr16, instancePassword:tstr, requestId:bstr16}
```
→ `{challengeId:bstr16, nonce:bstr32, instanceId:bstr16, instanceEpoch:uint, issuedAt, expiresAt}`。
服务端绑定 `(challengeId, instanceId, instanceEpoch, deviceId, signingPublicKey, agreementPublicKey, clientNonce)`；`deviceId = SHA-256(signingPublicKey)`。密码仅 TLS body，不进日志。

```text
challengeTranscript = canonical({protocol, instanceId, instanceEpoch,
  challengeId, nonce, deviceId, signingPublicKey, agreementPublicKey,
  clientNonce, issuedAt, expiresAt})
transcriptDigest = SHA-256(challengeTranscript)
```
`auth.finish` 裸 CBOR：`{challengeId, transcriptDigest:bstr32, deviceId, signature:bstr64, requestId}`。签名 kind=op/role=device，unsigned 只删 `signature`；**首次验签公钥 = auth.begin 已绑定并绑定在 challengeId 上的 signingPublicKey**（不是从新请求任意取）；服务端重算 transcriptDigest 并比对，签发 sessionId。错误：`challenge_expired`/`auth_failed`/`invalid_encoding`。

### 9.2 引导（无因果循环，认证会话与引导会话分开 —— 闭合 CP-S02-01）

两层会话**必须区分**，不得将同一 `sessionId` 当同一会话：

- **实例认证会话（外层 `sessionId`，来自 auth.finish）**：授予访问实例的接入权限，不授予组内容/路由/历史。
- **引导会话（`bootstrapSessionId`）**：由 bootstrap.create 生成的有限邀请定位材料，仅用于本次配对交换资料，不构成成员授权。

二维码/链接载荷：`{bootstrapSessionId:bstr16, secret:bstr32, inviterDeviceId:bstr32, inviterSigningKey:bstr32, expiresAt}`，仅定位本次会话。

**无环消息顺序（从零对端到双方确认）：**

1. `auth.finish` 得到外层**实例认证会话** `sessionId`。
2. `bootstrap.create {expiresAt≤iat+600, certBundle?}`（实例认证会话）→ `{bootstrapSessionId, secret, expiresAt}`；生成有限邀请材料，不授予组内容权限。
3. `bootstrap.join {bootstrapSessionId, secret, joinProof}`：验 `joinProof.signature`（kind=join-proof/role=subject，公钥=`joinProof.subjectSigningKey`，对象只含此步已知项 `{bootstrapSessionId, inviterDeviceId, inviterMembershipId, subjectDeviceId, subjectSigningKey, subjectAgreementKey, nonce:bstr16, iat, exp}`）；`joined` 表登记加入方身份；**不**登记正式成员、不校验 add 或 addDigest（此时尚无 add）。外层 SignedRequest 用实例认证会话签名。
4. `bootstrap.relay`（有限交换）：`payloadType ∈ pair.hello|pair.proof|pair.confirm`，每类 ≤16KiB；`payload.bootstrapSessionId` 必须等于外层引导会话（串会话拒绝）；`(sessionId, senderDeviceId, seq)` 幂等。双方在此交换设备身份与**加入记录材料**：
   - `pair.hello {deviceIdentity, joinProof, nonce, bootstrapSessionId}`
   - `pair.proof {recordKind, recordBytes, signature, bootstrapSessionId}`（`recordKind=membershipAdd` 时携带形成中的 MembershipAdd 材料，含双方待签片段）
   - `pair.confirm {addDigest, subjectSignature, bootstrapSessionId}`（addDigest 为双方**此时已能算出**的 MembershipAdd 摘要）
5. 双方对同一 add 各自签 `PairConfirm`（kind=pair-confirm/role=subject；inviter 用其成员签发，subject 用加入方设备签发）。`bootstrap.complete {bootstrapSessionId, inviterConfirm, subjectConfirm}`：两条 PairConfirm 各自验签且 **addDigest 相同、subjectMembershipId 一致**；缺任一方拒绝；签名对象含 bootstrapSessionId/addDigest/subjectDeviceId/subjectMembershipId，防跨会话复用。确认前不签发证书/路由/枚举；确认后该会话的加入成员才获得操作权限。
6. `bootstrap.cancel {bootstrapSessionId}`：仅发起方。

每个签名字段的取得：joinProof 的签名在步骤 3 由加入方本人生成（仅需自身身份/会话/nonce/时间）；add 的双签在步骤 4 交换形成；PairConfirm 在步骤 5 由双方就同一 add 分别生成。验证者可仅凭请求 + 已声明引导会话状态重建每条签名字节。首次未同组引导**不需要**正式成员证书，此为通用 SignedRequest.certBundle 规则的 bootstrap 例外（步骤 3/5 的 joinProof/PairConfirm 替代之）。

结构负例：过期（iat/exp 超限）、串会话（payload.bootstrapSessionId ≠ 外层）、第三方注入（joinProof 或 PairConfirm 签名者非声明身份），均拒绝。

### 9.3 路由/信令/TURN（非持久在线中转）

- `route.register {routeId, groupId, membershipId, certBundle, expiresAt}` → `{registered, expiresAt}`；仅登记自身路由。
- `route.query {groupId, targetMembershipId, descriptor, descriptorSignature, sourceCertBundle, targetCertBundle}` → `{route{targetDeviceId,targetMembershipId,endpointHint?}, expiresAt}`；必须验 `descriptor.signature`（kind=delivery/role=source）。**`targetCertBundle` 若为普通成员证书必须带 saved proofs**（照 §7），来源证书链与目标证书链均应含普通成员必需 proofs，路由目标证书包不得以缺 proofs 的裸证书充当。
- `signal.send {attemptId, peerDeviceId, peerMembershipId, seq, payload≤16KiB, expiresAt≤iat+60, certBundle}` → `{accepted}`；幂等键 `(attemptId, sourceDeviceId:bstr32, peerDeviceId:bstr32, seq)`——**请求输入须含 seq**（发起方递增序号，与 poll `messages[{seq}]` 连通的转录）；**payloadDigest 不在身份键内**：同 seq 同源/同目标（固定键）重复提交视为幂等重试，同 seq 同源/同目标但 payload 不同 → 摘要冲突 `signal_conflict` 拒绝（矛盾内容不得变新键绕过）。`payloadDigest`/`contentDigest` 作为不可变值用于内容一致性比对，不做身份键。双方证明来源：**来源证书**取自外层 `SignedRequest.certBundle` 且须与 `sourceDeviceId` 记载成员一致；**目标证明**取自服务端已登记的 `peerMembershipId` 成员/路由材料（不依赖请求方自报）；payload ≤16KiB、非持久在线中转，服务端不落盘、不进入补收，离线则 `signal.poll` 无该消息。
- `signal.poll {attemptId, cursor?}` → `{messages[{seq,payload}], nextCursor?}`；分帧：每帧一个 CBOR 消息，`attemptId` 绑定会话与双方成员。
- `signal.cancel {attemptId}`；`turn.credentials {certBundle, requestedTtl≤600}` → `{username, credential, ttl, urls}`；TURN 三层策略见 S01 attempt-06。

### 9.4 事件、上传、下载与补收

```text
deliveryDescriptor = {eventId, originGroupId, sourceDeviceId, sourceMembershipId,
  sourceSeq, targets:[bstr16]≤15, signedEventExp, createdAt,
  ciphertextDigest, ciphertextLength, wrappedKeys:[WrappedKey],
  originContext?:OriginContext, signature:bstr64}
```

- `event.admit {descriptor, descriptorSignature, sourceCertBundle, targetCertBundles, sessionId}` → `{uploadToken, stagingExpiresAt, status}`；幂等键 `(groupId, sourceMembershipId, sourceSeq)`：同 seq 不同 eventId → `sequence_conflict`；同 seq 同 eventId 同描述 → 幂等不延长。签发 `UploadToken = {tokenId, eventId, digest, length, targetsDigest, expiresAt, serverSignature}`，其中 `targetsDigest = SHA-256(canonical(按 targetMembershipId 字典序排序的部署目标列表))`，由 admit 就 `targetCertBundles` 捕获快照，并绑定 `sessionId`；一次性 σ≤600s。
- `PUT /v1/blobs/{digest}`：头 `X-ZClip-Upload-Token`、`X-ZClip-Length`、`Content-Type:application/octet-stream`；`uploadToken = {tokenId, eventId, digest, length, targetsDigest, expiresAt, serverSignature}`（kind=upload-token/role=server），一次性、绑定 eventId/digest/length/targetsDigest/sessionId；重试须复用同一 token；完整性按 `SHA-256(body)==digest && len(body)==length` 校验；完成后关闭文件句柄。**在线密文正文入口（闭合 §CR-03.4/S10）**：`blob.upload` 即剪贴板密文正文的在线入口——发送方按流分帧、可选背压、按流长度推进，服务端逐块接收并计算流式摘要，完整指纹在最后一帧确认后才能落 staging；不得以 `signal.send` 的协商转递代替正文流。
- `event.complete {eventId, digest, length, uploadToken}` → `{durable, stagingExpiresAt}`。
- `backfill.list {cursor?, pageSize?≤200, certBundle, targetMembershipId, filter?}` → `{items:[BackfillItem{descriptor, descriptorSignature, sourceCertBundle, wrappedKey:bstr104, stagingExpiresAt}], nextCursor?}`；仅自身目标范围；c2 新入组不可见 c1 旧事件。
- `blob.download {digest, eventId, certBundle}` → 原始密文流；**下载授权必须核对本任务 descriptor.targets 含本 membershipId 且 wrappedKeys 有本目标项**；仅 digest+certBundle 不足以确定用哪一任务的权限。

### 9.4a 在线转发与暂存的明确分轨（闭合 CP-S02-05）

S10 在线中转与 S11 持久暂存是两个相反承诺，必须分开定义。同一批密文走哪条轨由 admit 返回的 `status` 决定；本方案不把流式上传误当在线转发，也不让实现者猜测字节走哪个入口。

**轨道 O（S10 在线中转，non-persistent）**：发起源与目标都在线时，`blob.upload` 之后服务端立即把密文向在线的目标成员转发，不经持久暂存。逐条契约：

- 开启/授权：`event.admit` 已在 O 轨授权（`status="staging→durable"` 或 `deterministic O-path`），签发 `UploadToken` 绑定 `{eventId, digest, length, targetsDigest, sessionId}`；目标成员必须已注册路由且 `descriptor.targets` 含其 membershipId。
- 正文传输与分帧：密文经在线 Body 流（HTTP 上传块或 WS `control.body` 消息）逐块到达；应用层帧 = `{frameIndex:uint, bytes:bstr, last:bool, digestSoFar:bstr32}`，`last=true` 帧携带累积 `SHA-256` 终值。帧长度 ≤64KiB。
- 目标接收入口：服务端在 `target` 为在线时，用 `WS signal.relay / control.body` 把同一帧序列向目标推送；目标逐帧回 `control.ack{frameIndex}`。
- 完整性：服务端以 `digestSoFar` 最后一帧 `== digest` 为交付闭环成立条件；目标本地重算完整 SHA-256，与 `descriptor.ciphertextDigest` 比对。
- 背压硬上限：每目标未确认帧 ≤256，来源待发送帧 ≤64；满额返回 `backpressure`（retryable=true），不无限排队。断连/取消：来源或目标断连即中止该目标在线轨，已确认帧作废、不落盘，回 `event_staging_expired` 或由 `event.cancel` 终止；资源在超时后释放。
- 各自证明什么：服务端收到来源的完整性（`digest` 闭包）与目标逐帧回执证明在途安全；**不**把服务端缓存当持久暂存承诺。

**轨道 I（S11 持久暂存）**：目标离线时进入暂存。流程：来源 `event.admit`（`status=staging`）→ `blob.upload` 落暂存（仅在接受方以 `SHA-256(body)==digest && len==length` 校验通过后）→ 目标上线后 `backfill.list` 取回 → `blob.download` 按目标任务拉取 → 目标 `receipt.submit`。暂存命中 `stagingExpiresAt = min(signedEventExp, firstAdmittedAt+stagingRetention)`，不可延长；清理按 `ledger_cleanup`（signedEventExp+300s）。

安全失败（E2E 加密完整性失败、目标未被授权）阻断，不转普通网络回退、不降级明文。

### 9.5 回执与取消（完整实例）

```text
SignedReceipt = {opId, originGroupId, sourceDeviceId, sourceMembershipId,
  targetDeviceId, targetMembershipId, eventId, descriptorDigest,
  ciphertextDigest, phase:"saved"|"written", iat, exp, signature}
SignedCancel = {opId, originGroupId, eventId, descriptorDigest,
  sourceMembershipId, targetMembershipId,
  reason:"source_cancel"|"recipient_reject", iat, exp, signature}
RelayStatement = {originalCancel:SignedCancel, relayerDeviceId, relayIat, relayExp, relaySignature}
ForwardedCancel = {statement:RelayStatement, originalSignerCertBundle:CertBundle, relayerCertBundle:CertBundle}
```

- 回执 role=target；取消 role=source（source_cancel）或 target（recipient_reject）。转达时验证对象用 leaf = 与发送者 role 匹配的成员，且**按 reason 分支选择**（CP-S02-02）：

| `SignedCancel.reason` | 原始签名角色 | `originalSignerCertBundle` 叶成员必须匹配 |
|---|---|---|
| `source_cancel` | source | `sourceMembershipId`，且其来源设备/任务关系有效 |
| `recipient_reject` | target | `targetMembershipId`，且只能拒收自己的目标任务 |

- 转达：relayer 只签 `RelayStatement`；`ForwardedCancel` 携带两条**非空**证书链；原 SignedCancel 逐字节保留并单独验签；转达范围不得扩大。`forwardedCancel` 的 `originalSignerCertBundle` 叶公钥必须与 `signedCancel` 中与 reason 对应成员（source_cancel→sourceMembership、recipient_reject→targetMembership，见上表）匹配，呈现证书签名人不符即错绑拒绝（CR-S02-02）；relayer 用 `relayerCertBundle` 叶公钥验 `relaySignature`；转达人不因此取得取消其他任务的权限。不得旁路全局 fixture 或 `original_public_key`。
- `targetDeviceId` / `relayerDeviceId` 必须是 `SHA-256(signingPublicKey)`（bstr32），**不是原始公钥**；向量 `scenario:receipt-target-device-id` 与 `scenario:relayer-device-id` 实证。
- 回执必须绑定 originGroupId/sourceMembershipId/targetMembershipId/eventId/descriptorDigest/ciphertextDigest；错绑不推进状态；**c2 不继承 c1 回执**。
- 时间域：`iat/exp ≤300s`；`exp` 后拒绝；同 `opId` 幂等；已终结事件的重复取消返回终态，不改变范围；`relayExp-relayIat ≤300s` 且 ≤ originalCancel.exp。向量逐例执行错原组/来源/目标/摘要、c1→c2、篡改 originalCancel/relaySignature、扩大范围、过期、重放冲突（`scenarios` 组）。

### 9.6 合并

`merge.migrate {mergeCredential:groupMerge, initiatorMemberships, initiatorCertBundles}` → `{migrated, migrationId}` 或 `migration_capacity_exceeded`；双签缺一 → `invalid_encoding`（**唯一错误，非二选一**）；只迁移远程路由/配额，不改本地信任。

## 10. WebSocket

标准 `GET /v1/ws` + `Upgrade: websocket`。消息：session.bind、delivery、receipt.forward、signal.relay、control.security、control.body、control.ack、cancel.forward；字段引用 data-dictionary §8；每帧 ≤64KiB。`cancel.forward` 负载可为 `SignedCancel` 或完整的 `ForwardedCancel`。
- `control.body {groupId, eventId, frameIndex:uint, bytes:bstr, last:bool, digestSoFar:bstr32}`：在线轨（§9.4a 轨道 O）的密文正文帧，服务端把来源帧序列向在线的目标成员推送，目标逐帧回 `control.ack {frameIndex}`。`control.ack` 为在途确认，不因客户端缺少它改变暂存承诺。每帧 ≤64KiB；未确认帧硬上限见 §9.4a。

## 11. 错误

统一 `ErrorEnvelope = {code:tstr, retryable:bool, terminal:bool, requestId:bstr16, message?:tstr}`；`details` 不含正文/凭据。逐码 HTTP/retryable/终态见 data-dictionary §9 与 schemas.json `operations[*].errors`。P26 仅一方签名固定 `invalid_encoding`；安全失败不换通道、不降级明文。

## 12. 时间域（分对象，互不冲突）

| 对象 | 规则 |
|---|---|
| SignedRequest 请求新鲜度 | `exp-iat ≤300s`；iat/nonce 仅新鲜度，不作身份账本键 |
| deviceIdentity / memberCert | ≤90 天；过期只阻止新操作，不擦除历史 |
| 成员历史记录 | 按签名与因果切面判定，无统一 exp 上限 |
| signedEventExp | 不可变，≤ createdAt+7 天 |
| stagingExpiresAt | `min(signedEventExp, firstAdmittedAt + stagingRetention)`，不可延长 |
| 回执/取消 | iat/exp ≤300s；同 opId 幂等 |
| RelayStatement | relayIat/Exp ≤300s 且 ≤ originalCancel.exp |
| 引导会话 | expiresAt ≤ create.iat+600s；三类 payload 均绑定 sessionId |
| uploadToken / turn.credentials | ≤600s / ttl ≤600s |
| signal payload | expiresAt ≤ iat+60s |
| 身份账本清理 | `signedEventExp+300s` 后清理；仅拒绝新接纳，不驱逐有效任务或安全状态 |

## 13. 示例（引用真实合成夹具）

本轮示例**不使用空 rootCore / 空 descriptor / `<founder-cert>` 占位**。结构/唯一转录示例覆盖八个对象：`membershipGenesis`、`membershipAdd`、`membershipApproval`、`deliveryDescriptor`、`signedReceipt`、`signedCancel`、`forwardedCancel`、`routeQueryRequest`，每个对象含确定字段与逐字段类型/范围（见 data-dictionary §12）。示例中的摘要字段（`targetAddDigest`/`descriptorDigest`/`keyBindingDigest` 等）一律为 **bstr32 完整 SHA-256**；具体签名/MAC 向量在 S02.3 按本冻结合同重新生成并经独立标准库验证，**不复用 attempt-03 的 16 字节摘要旧向量**冒充与当前合同一致。

## 14. 与 S01 冻结的关系

本轮**不改变** S01 已冻结的编码 profile、状态机、账本容量（128B 逻辑条目、100000/group、1000000/instance）、TURN 策略与 E1–E7 语义；仅补齐 S02 的 schema/签名/接口/向量。通用 CBOR int64/uint64 与业务字段 0..2^63-1 的区分是对 S01 的**明确化**，不是 profile 变更。
