# zclip/peer/1 数据字典（S02 attempt-03 候选冻结）

日期：2026-11-08。状态：候选，等待独立复审。字段签名覆盖见 `protocol.md §2` 与 `schemas.json signing`；`uint` = 0..2^63-1；时间 = Unix 秒；`bstrN` = N 字节；`?` = 可空/可选。机器可读合同 `doc/server/schemas.json`（schema_version 2）为唯一源，本文表格同源。所有示例引用 `attempt-03/vectors/protocol-vectors.json` 的真实合成夹具，不使用占位 ID。

## 1. 通用与编码

| 字段 | 类型 | 范围 | 必填 | 可空 | 所有权 |
|---|---|---|---|---|---|
| protocol | tstr | 固定 "zclip/peer/1" | 是 | 否 | 客户端生成，服务端校验 |
| op | tstr | 1..64，见 §7 与 schemas.operations | 是 | 否 | 客户端 |
| requestId | bstr16 | 16 | 是 | 否 | 客户端，幂等键之一 |
| iat / exp | uint | `exp-iat ≤300`（请求新鲜度） | 是 | 否 | 客户端 |
| nonce | bstr16 | 16 | 是 | 否 | 客户端，仅新鲜度 |
| sessionId | bstr16 | 16 | 除 auth.* 外必填 | auth.* 可空 | auth.finish 签发 |
| certBundle | CertBundle | 见 §3 | 业务必填 | auth.*/bootstrap.create 可空 | 客户端呈现，服务端验证 |
| signature | bstr64 | 64 | 是 | 否 | 客户端 signingKey |

编码：RFC 8949 §4.2.1 core deterministic；禁止 §4.2.3、不定长、标签、浮点；重复键、非法 UTF-8、非最短编码、未知字段拒绝；验签前复编码逐字节比对。通用 CBOR 允许 int64/uint64；业务 uint 0..2^63-1，越界/负值 `invalid_encoding`。限制：单 CBOR ≤64KiB、页 ≤16MiB、pageSize ≤200、深度 ≤8、容器 ≤1024、body ≤32MiB。

## 2. 密钥与身份

| 字段 | 类型 | 说明 |
|---|---|---|
| deviceIdentity.deviceId | bstr32 | `SHA-256(signingPublicKey)`，值相等比较 |
| deviceIdentity.signingPublicKey | bstr32 | Ed25519 |
| deviceIdentity.agreementPublicKey | bstr32 | X25519；由同一 signingKey 签署绑定 |
| deviceIdentity.iat / exp | uint | ≤90 天 |
| deviceIdentity.signature | bstr64 | kind=device-identity，role=device，删除槽 `signature` |
| rootCore.version | tstr | 固定 "zclip/peer/1" |
| rootCore.rootSigningPublicKey | bstr32 | Ed25519，根私钥只签首份创始证书 |
| rootCore.groupEpoch | uint | 创建 0 |
| rootCore.createdAt | uint | 组创建时间 |

`groupId = SHA-256(canonical(rootCore))[0:16]`。

## 3. 证书与锚点（唯一载体）

```text
CertBundle = {rootCore, chain:[leaf, ..., founderCert], proofs?:MembershipProofBundle}
MembershipProofBundle = {add, approvals:[≤4], approverCertBundles:[≤4], depsTranscript?:[≤16]}
```

- chain **leaf→founder**；`issuerCertId` 指向链中下一证书（更靠近 founder）；非空、≤16、certId 不重复。
- `proofs` 是 **CertBundle 的外层字段**（不是 memberCert 的字段）；普通成员证书必须带 proofs，创世证书可不带。
- `approvals` 是原始 `MembershipApproval` 记录（≤4），不是摘要；`approverCertBundles` 与 approvals 同序，提供批准人公钥与有效性证明。**仅摘要不构成内容与有效性证明**。
- **proofs 内记录必须携带签名**：`proofs.add` 的 `inviterSignature`/`subjectSignature`、`proofs.approvals[]` 的 `signature`、genesis 内嵌 `founderCert` 均须存在并按 §2 验签；作为证据的记录不得是 unsigned 对象。冷启动验证者按 `schemas.json` signing 验签，不旁路全局 fixture 或 `original_public_key`。
- `depsTranscript` 为 `deps` 求值的可验路径承载：单记录 deps ≤16（每条 add/approval/remove/exit 各自直接依赖条数上限，非合计），单 bundle承载 ≤16 条、单对象 ≤64KiB、递归解析深度 ≤8 各自计量，**不新增因果图深度上限**；超过单包的合法材料经多包分页携带，验证者于累计预算（组历史 ≤4096、依赖记录集合 ≤64KiB）内继续 pending、超时释放；不把单记录 deps 上限误作整个闭包总条数。

| founderCert 字段 | 类型 | 约束 |
|---|---|---|
| certId / groupId / membershipId | bstr16 | groupId = SHA-256(canonical(rootCore))[0:16] |
| subjectDeviceId | bstr32 | SHA-256(subjectSigningKey) |
| subjectSigningKey / subjectAgreementKey | bstr32 | 双公钥 |
| iat / exp | uint | exp ≤ iat+90 天 |
| rootSignature | bstr64 | rootSigningKey，kind=member-cert，role=root |
| subjectSignature | bstr64 | 创始设备 signingKey，kind=member-cert，role=subject |

| memberCert 字段 | 类型 | 约束 |
|---|---|---|
| certId / groupId / membershipId | bstr16 | groupId 与 rootCore 派生值一致 |
| subjectDeviceId / subjectSigningKey / subjectAgreementKey | bstr32 | deviceId = SHA-256(subjectSigningKey) |
| issuerCertId | bstr16 | 指向链中下一证书（更靠近 founder） |
| keyBindingDigest | bstr32 | **必填**；= SHA-256(canonical({deviceId, signingPublicKey, agreementPublicKey, membershipId, groupId}))，字段取自本人签名的 proofs.add；缺失/不一致拒绝 |
| iat / exp | uint | exp ≤ iat+90 天 |
| signature | bstr64 | issuer signingKey，kind=member-cert，role=issuer |

密钥替换规则：更换 agreementKey 必须有本人签名的 MembershipAdd/DeviceIdentity 且 keyBindingDigest 重算一致；只验 issuer 证书不接受替换。历史效力（S01 分支）：一条存续叶成员在任一下列途径之一下被视为有效，祖先过期/吊销不整体级联撤销其历史认可：① 有效签发链到 founder 成立；② 存在由在该 deps 切面有效且早于该批准人所有有效删除的批准人签发的独立有效 approval 支撑其加入。删除标记与去权按最新有效者所辖切面。冷启动验证 10 步见 `schemas.json verification_algorithm`。

## 4. 成员记录

| 对象 | 字段（类型，必填） |
|---|---|
| membershipGenesis | opId bstr16；groupId bstr16；membershipId bstr16；subjectDeviceId bstr32；subjectSigningKey bstr32；subjectAgreementKey bstr32；rootCore map；founderCert ref（内嵌，根经 member-cert/root 签）；iat/exp uint；subjectSignature bstr64（无 rootSignature） |
| membershipAdd | opId；groupId；membershipId；subjectDeviceId；subjectSigningKey；subjectAgreementKey；inviterMembershipId bstr16；deps array<bstr32> ≤16（**本体不含任何 approval/approvalRefs/证明引用**）；iat/exp；inviterSignature；subjectSignature |
| membershipApproval | opId；groupId；targetAddDigest bstr32（单向指向 addDigest）；approverMembershipId bstr16；deps ≤16；iat/exp；signature |
| membershipRemove | opId；groupId；targetMembershipId；actorMembershipId；deps ≤16；iat/exp；signature |
| membershipExit | opId；groupId；membershipId；deps ≤16；iat/exp；signature |
| groupMerge | opId；sourceRootCore；targetRootCore；sourceGroupId；targetGroupId；memberSnapshotDigest bstr32；deletionDigest bstr32；initiatorMemberships [bstr16,bstr16]；deps ≤16；iat/exp；signatures [bstr64,bstr64] |

引用图：`addDigest ← approvalDigest` 为 DAG，构造顺序 add 先于 approval；proof bundle/cert 只引用 add/approval，不被它们引用。向量 `acyclic` 组实证 add 无 approval 字段、approval.targetAddDigest 等于 add 摘要、references-dag。

## 5. 投递

| descriptor 字段 | 类型 | 约束 |
|---|---|---|
| eventId | bstr16 | 来源随机，永不复用 |
| originGroupId | bstr16 | 原组上下文 |
| sourceDeviceId | bstr32 | SHA-256(来源 signingPublicKey) |
| sourceMembershipId | bstr16 | |
| sourceSeq | uint | 每来源单调；缺口合法 |
| targets | array<bstr16> | 1..15，创建时冻结 |
| signedEventExp | uint | ≤ createdAt+7 天，不可变 |
| createdAt | uint | 不可变 |
| ciphertextDigest | bstr32 | SHA-256(body) |
| ciphertextLength | uint | = len(body) = 明文+40（nonce24 计入），≤32MiB hard |
| wrappedKeys | array<{targetMembershipId:bstr16, wrappedKey:bstr104}> | 每目标一份，数量 = targets，逐项值相等 |
| originContext | OriginContext? | 见 §5.1，合并后旧事件使用 |
| signature | bstr64 | kind=delivery，role=source |

**WrappedKey**：`wrappedKey` 固定 104 字节 = `ephPub32 || nonce24 || AEAD(wrapKey, nonce, contentKey32, aadW)`（AEAD 输出 48 = 32 明文 + 16 tag）。`aadW` 字段见 protocol §6。

**§5.1 OriginContext（自包含）**：`{originGroupId:bstr16, originRootCore:RootCore, mergeCredential:GroupMerge, initiatorCertBundles:[CertBundle,CertBundle]}`；接收方由 originRootCore 派生 originGroupId，用 mergeCredential 双签 + 两条 initiatorCertBundles 验证双方有效发起成员；缺任一材料拒绝；仅 mergeCredentialDigest 摘要不允许。

**UploadToken**：`{version:uint=1, tokenId:bstr16, eventId:bstr16, digest:bstr32, length:uint, targetsDigest:bstr32, sessionId:bstr16, instanceEpoch:uint, expiresAt:uint, serverSignature:bstr32}`；`serverSignature` 为 **32 字节 HMAC-SHA256 MAC**（见 schemas.objects.UploadToken，客户端只原样带回、不验 MAC）；一次性（≤600s）；绑定含 sessionId 的 MAC 载荷；`targetsDigest = SHA-256(canonical([targetMembershipId 字典序] 的 bstr16 列表))` 由 event.admit 就 targetCertBundles 捕获快照。`blob.upload` 头 `X-ZClip-Upload-Token` 为 base64url 完整 token。

## 6. 回执与取消

| SignedReceipt 字段 | 类型 | 说明 |
|---|---|---|
| opId | bstr16 | 幂等键 |
| originGroupId | bstr16 | 原组 |
| sourceDeviceId / sourceMembershipId | bstr32 / bstr16 | 来源 |
| targetDeviceId / targetMembershipId | bstr32 / bstr16 | 目标；**targetDeviceId = SHA-256(signingPublicKey)，不是原始公钥** |
| eventId | bstr16 | |
| descriptorDigest / ciphertextDigest | bstr32 | 绑定原任务 |
| phase | tstr | saved / written |
| iat / exp | uint | ≤300s |
| signature | bstr64 | kind=receipt，role=target |

| SignedCancel 字段 | 类型 | 说明 |
|---|---|---|
| opId | bstr16 | |
| originGroupId | bstr16 | |
| eventId | bstr16 | |
| descriptorDigest | bstr32 | |
| sourceMembershipId / targetMembershipId | bstr16 | 精确范围 |
| reason | tstr | source_cancel / recipient_reject |
| iat / exp | uint | ≤300s |
| signature | bstr64 | role=source 或 target |

| RelayStatement 字段 | 类型 | 说明 |
|---|---|---|
| originalCancel | SignedCancel | 嵌套对象，**原样保留其 signature** |
| relayerDeviceId | bstr32 | SHA-256(relayer signingPublicKey) |
| relayIat / relayExp | uint | ≤300s 且 ≤ originalCancel.exp |
| relaySignature | bstr64 | kind=cancel-relay，role=relayer，unsigned 仅删 relaySignature |

| ForwardedCancel 字段 | 类型 | 说明 |
|---|---|---|
| statement | RelayStatement | 唯一转达签名载体 |
| originalSignerCertBundle | CertBundle | 原发起者证明（非空证书链）；叶证书必须与 reason 对应成员匹配（source_cancel→sourceMembershipId，recipient_reject→targetMembershipId），用该叶公钥验 originalCancel 签名 |
| relayerCertBundle | CertBundle | 转达者证明（非空证书链）；验 relaySignature |

**ForwardedCancel 外层不签名**；不设第二套签名字节或 `sign_payload_hex`。原签名人必须**按 reason 分支**（CP-S02-02）：`source_cancel` 匹配 sourceMembershipId（且其来源设备/任务关系有效），`recipient_reject` 匹配 targetMembershipId（且只能拒收自己的目标任务）；呈现证书签名人与 reason 对应成员不符即为错绑（CR-S02-02），不得旁路全局 fixture 公钥或 original_public_key 验原签名。向量逐例验证：错原组/来源/目标/摘要、c1→c2 不继承、篡改 originalCancel/relaySignature、扩大取消范围、过期、重放冲突、设备 ID 绑定、两种 reason 的正/负转达。

## 7. 逐操作合同（22 项）

每行的完整 `method/path/auth/request/response/idempotency/timeout_s/retryable/cancel/signature/errors` 见 `schemas.json operations`；全部请求/响应/错误 DTO 的逐字段类型见 `schemas.json dto`。下表为同源摘要，`错误（唯一）` 不再保留二选一。

| 操作 | 方法/路径 | 认证前置 | 请求体（关键字段） | 成功响应 | 幂等键 | 错误（唯一） |
|---|---|---|---|---|---|---|
| auth.begin | POST /v1/auth/begin | 无（裸 CBOR） | deviceId, signingPublicKey, agreementPublicKey, clientNonce, instancePassword, requestId | challengeId, nonce, instanceId, instanceEpoch, issuedAt, expiresAt | requestId+clientNonce | auth_failed / rate_limited / instance_not_ready / invalid_encoding |
| auth.finish | POST /v1/auth/finish | 绑定在 challengeId 的首次验签公钥（裸 CBOR） | challengeId, transcriptDigest, deviceId, signature, requestId | sessionId, expiresAt, instanceId | challengeId | challenge_expired / auth_failed / invalid_encoding |
| bootstrap.create | POST /v1/bootstrap/create | 已认证实例会话 | expiresAt, certBundle?, requestId | bootstrapSessionId, secret, inviterMembershipId, inviterDeviceId, expiresAt | requestId | access_denied / rate_limited / invalid_encoding |
| bootstrap.join | POST /v1/bootstrap/join | 已认证实例会话 + joinProof（kind=join-proof/role=subject，无 addDigest） | bootstrapSessionId, secret, joinProof, requestId | joined, expiresAt, peerDeviceId? | requestId | session_expired / invalid_encoding / access_denied |
| bootstrap.relay | POST /v1/bootstrap/relay | 引导会话成员 + payload 签名 + bootstrapSessionId 一致 | bootstrapSessionId, payloadType, payload, senderDeviceId, seq, requestId | delivered, seq | (bootstrapSessionId, senderDeviceId, seq) | access_denied / invalid_encoding / session_expired |
| bootstrap.complete | POST /v1/bootstrap/complete | 双方 PairConfirm | bootstrapSessionId, inviterConfirm, subjectConfirm, requestId | completed, membershipId | bootstrapSessionId | session_expired / access_denied / invalid_encoding |
| bootstrap.cancel | POST /v1/bootstrap/cancel | 发起方认证会话 | bootstrapSessionId, requestId | canceled | bootstrapSessionId | session_expired / access_denied |
| route.register | POST /v1/route/register | 自身证书链 | routeId, groupId, membershipId, certBundle, expiresAt, requestId | registered, expiresAt | routeId | access_denied / cert_expired / invalid_encoding |
| route.query | POST /v1/route/query | 来源链+目标链+descriptor.signature | groupId, targetMembershipId, descriptor, descriptorSignature, sourceCertBundle, targetCertBundle, requestId | route{targetDeviceId,targetMembershipId,endpointHint?}, expiresAt | requestId | access_denied / route_not_registered / invalid_encoding |
| route.remove | POST /v1/route/remove | 自身证书链 + routeId 所有权 | routeId, certBundle, requestId | removed | routeId | access_denied |
| signal.send | POST /v1/signal/send | 双方证书链 + attemptId | attemptId, peerDeviceId, peerMembershipId, seq, payload≤16KiB, expiresAt, certBundle, requestId | accepted | (attemptId, sourceDeviceId, peerDeviceId, seq, payloadDigest) | access_denied / invalid_encoding / session_expired |
| signal.poll | POST /v1/signal/poll | 会话 + attemptId 成员 | attemptId, cursor?, requestId | messages[{seq,payload}], nextCursor? | (attemptId, cursor) | access_denied |
| signal.cancel | POST /v1/signal/cancel | 会话 + attemptId 成员 | attemptId, requestId | canceled | attemptId | access_denied |
| turn.credentials | POST /v1/turn/credentials | 自身证书链 | certBundle, requestedTtl, requestId | username, credential, ttl, urls | requestId | rate_limited / access_denied |
| event.admit | POST /v1/events/admit | 来源链+逐目标链+descriptor.signature | descriptor, descriptorSignature, sourceCertBundle, targetCertBundles, sessionId, requestId | uploadToken, stagingExpiresAt, status | (groupId, sourceMembershipId, sourceSeq) | sequence_conflict / quota_full / content_too_large / access_denied / invalid_encoding |
| blob.upload | PUT /v1/blobs/{digest} | uploadToken + serverSignature（原始流） | X-ZClip-Upload-Token, X-ZClip-Length, body | received, digest, length | tokenId | invalid_token / content_too_large / event_staging_expired |
| event.complete | POST /v1/events/{eventId}/complete | 来源链 + uploadToken | eventId, digest, length, uploadToken, requestId | durable, stagingExpiresAt | eventId | storage_unavailable / invalid_token / event_staging_expired |
| backfill.list | POST /v1/backfill/list | 目标链 + 精确 targetMembershipId | cursor?, pageSize?, certBundle, targetMembershipId, filter?, requestId | items[BackfillItem], nextCursor? | cursor | access_denied / invalid_encoding |
| blob.download | POST /v1/blobs/{digest}/download | 目标链 + 本任务 wrappedKey 项 + descriptor.targets 含本成员 | digest, eventId, certBundle, requestId | 原始密文流, length, digest | requestId | access_denied / event_expired / invalid_encoding |
| receipt.submit | POST /v1/receipts | 目标链 + 事件绑定 + receipt.signature | receipt:SignedReceipt, certBundle, requestId | accepted, phase | receipt.opId | access_denied / invalid_encoding / event_terminated |
| event.cancel | POST /v1/cancel | 来源/目标链；转达需两条链 | cancel:SignedCancel 或 ForwardedCancel, certBundle, requestId | canceled, scope | opId | access_denied / event_terminated / invalid_encoding |
| merge.migrate | POST /v1/merge/migrate | 双方发起成员有效链 + mergeCredential 双签 | mergeCredential, initiatorMemberships, initiatorCertBundles, requestId | migrated, migrationId | mergeCredential.opId | migration_capacity_exceeded / access_denied / invalid_encoding |

错误包：`ErrorEnvelope = {code:tstr, retryable:bool, terminal:bool, requestId:bstr16, message?:tstr}`；details 不含正文/凭据。

## 8. WebSocket

标准 `GET /v1/ws` + `Upgrade: websocket`（不是 POST）；binary frame，每帧一个 CBOR ≤64KiB。

| type | 方向 | 字段 |
|---|---|---|
| session.bind | C→S | sessionId:bstr16, signature:bstr64 |
| delivery | S→C | descriptor:DeliveryDescriptor, descriptorSignature:bstr64, sourceCertBundle:CertBundle, wrappedKey:bstr104, stagingExpiresAt:uint |
| receipt.forward | S→C | receipt:SignedReceipt |
| signal.relay | 双向 | attemptId:bstr16, fromDeviceId:bstr32, seq:uint, payload:bstr |
| control.security | S→C | recordKind:tstr, recordBytes:bstr, recordSignature?:bstr64（可选；必填性与 WS 可选一致，缺失时按 control 记录类型判定） |
| cancel.forward | S→C | cancel:SignedCancel 或完整的 ForwardedCancel |
| control.body | S→C | sessionId:bstr16, originGroupId:bstr16, eventId:bstr16, sourceMembershipId:bstr16, fromDeviceId:bstr32, targetMembershipId:bstr16, descriptorDigest:bstr32, frameIndex:uint, bytes:bstr, last:bool, digestSoFar:bstr32（在线轨 §9.4a；服务端把来源密文帧序列向在线目标推送） |
| control.ack | C→S | sessionId, eventId, targetMembershipId:bstr16, fromDeviceId:bstr32, frameIndex:uint（目标对 control.body 逐帧在途确认；ack 幂等 (eventId,targetMembershipId,frameIndex)） |

## 9. 错误与可重试（逐码唯一）

| 码 | HTTP | retryable | 终态 |
|---|---|---|---|
| version_incompatible | 426 | false | false |
| invalid_encoding | 400 | false | false |
| auth_failed / invalid_token | 401 | false | false |
| challenge_expired / session_expired | 401 | true（重新认证） | false |
| rate_limited | 429 | true | false |
| access_denied / cert_expired / cert_revoked | 403 | false | false |
| route_not_registered | 404 | true | false |
| content_too_large | 413 | false | false |
| sequence_conflict / migration_capacity_exceeded | 409 | false / true | false |
| signal_conflict | 409 | false | false |
| event_expired / event_staging_expired / event_terminated | 410 | false | true |
| quota_full / identity_ledger_full | 507 | true（清理后） | false |
| storage_unavailable | 503 | true | false |
| internal | 500 | true | false |

P26（仅一方签名 merge.migrate）固定 `invalid_encoding`，不再保留 `invalid_encoding/access_denied` 二选一。

## 10. 整数与 ID 相等

- 通用 CBOR 允许 int64/uint64；业务数值字段限定 0..2^63-1；负值/越界 → `invalid_encoding`。
- Dart/MethodChannel 使用 64 位整数，禁止 double；`Uint8List` 作 Map 键时按字节内容比较（实现内部转十六进制字符串），不得按对象身份比较。
- 正例边界：9223372036854775807 接受；负例：`1bffffffffffffffff`、`20` 拒绝（向量 `negative:uint64-max-encoded` 与 `negative:negative-int` 实证）。

## 11. 引导、分页与中转细节

- 二维码/链接：`{bootstrapSessionId, secret, inviterDeviceId, inviterSigningKey, expiresAt}`，仅定位本次配对会话；外层实例认证 sessionId 与引导 bootstrapSessionId 必须区分（CP-S02-01）。
- 引导无环顺序（CP-S02-01）：`bootstrap.create`（实例认证会话）→ `bootstrap.join {bootstrapSessionId, secret, joinProof}`（joinProof 只绑此步已知身份/会话/nonce/时间，kind=join-proof/role=subject，无 addDigest）→ `bootstrap.relay`（pair.hello/pair.proof 交换加入材料、pair.confirm 交换 add 摘要）→ 双方签 PairConfirm → `bootstrap.complete`（两条 PairConfirm 同 addDigest 一致后确认）。joinProof 有效期 ≤300s。
- `payloadType`：`pair.hello {deviceIdentity, joinProof, nonce, bootstrapSessionId}`；`pair.proof {recordKind, recordBytes, signature, bootstrapSessionId}`；`pair.confirm {addDigest, subjectSignature, bootstrapSessionId}`；每类 ≤16KiB。串会话：payload.bootstrapSessionId ≠ 外层 bootstrapSessionId → 拒绝；第三方注入签名者非声明身份 → 拒绝。
- 分页：item ≤64KiB、page ≤16MiB、pageSize ≤200。**游标（CP-S02-04）** 为服务端签名的具体对象：`BackfillCursor = {version:uint=1, groupId:bstr16, targetMembershipId:bstr16, filterDigest:bstr32, serverSeq:uint, pageIndex:uint, instanceEpoch:uint, exp:uint, signature:bstr32}`；`signature` 为 **32 字节 HMAC-SHA256 MAC**（见 schemas.objects.BackfillCursor），密钥派生=HKDF-SHA256(实例分页根密钥, salt=canonical({instanceEpoch}), info='zclip/backfill-cursor/v1'||groupId, L=32)；`filterDigest=SHA-256(canonical(filter))`。cursor 在响应 `nextCursor` 中 base64url 编码（含 instanceEpoch 载体，无省略）。错范围/被篡改/过期 → `access_denied`；并发增删以 serverSeq 单调键保证不永久漏项；清理后从头拉取（pageIndex 复位）。64KiB 与 16MiB 联合适用，不是整页 ≤64KiB。
- 上传：令牌一次性，绑定 `sessionId`/设备/事件；重试复用同一 token；完整性按 SHA-256(body)==digest 与 X-ZClip-Length 校验；完成后关闭文件句柄。UploadToken.serverSignature（HMAC-SHA256，实例上传令牌根密钥按 (instanceEpoch, tokenId) 派生）覆盖 `{tokenId, eventId, digest, length, targetsDigest, sessionId, expiresAt}`。
- 下载：必须核对本任务 descriptor.targets 含本 membershipId 且 wrappedKeys 有本目标项；仅 digest+certBundle 不足以授权。
- 非持久在线中转：signal.send 仅在在线双方内存帧转递，不落盘、不进补收；分帧每帧一个 CBOR，attemptId 绑定双方；幂等键 `(attemptId, sourceDeviceId, peerDeviceId, seq)`（不含 payloadDigest）；同 seq 同源/同目标、payload 不同 → `signal_conflict` 拒绝。

## 12. 时间域（分对象）

| 对象 | 规则 |
|---|---|
| 请求新鲜度 | iat/exp ≤300s；nonce 仅新鲜度，不作身份账本键 |
| deviceIdentity / memberCert | ≤90 天 |
| 成员历史记录 | 按签名与因果切面判定 |
| signedEventExp | ≤ createdAt+7 天，不可变 |
| stagingExpiresAt | min(signedEventExp, firstAdmittedAt+stagingRetention)，不可延长 |
| 回执/取消/RelayStatement | ≤300s |
| 引导会话 | ≤600s |
| uploadToken / TURN TTL | ≤600s |
| signal payload | ≤60s |
| 账本清理 | signedEventExp+300s 后清理，仅拒绝新接纳 |

`body = nonce24 || AEAD 输出`：`ciphertextLength = 明文+40`（nonce24 计入）；`wrappedKey` 固定 104 字节；AEAD 输出 = 明文+16 tag。联合预算：单 CBOR ≤64KiB、页 ≤16MiB、body ≤32MiB、signal payload ≤16KiB。

## 13. 示例（真实合成夹具，无占位）

不使用 `<founder-cert>`、空 rootCore、空 descriptor 或全零占位 ID。全部示例来自 `attempt-03/vectors/protocol-vectors.json`：

| 对象 | 位置 | 关键实证 |
|---|---|---|
| membershipGenesis | `protocol[0]` | rootCore 非空；内嵌 founderCert；仅 subjectSignature（无 rootSignature，根只签 founderCert）且可验 |
| membershipAdd | `protocol[1]` | 本体无 approval 字段；inviter/subject 双签 |
| membershipApproval | `protocol[2]` | targetAddDigest 单向等于 addDigest；references 无环 |
| deliveryDescriptor / c2Descriptor | `protocol[3..4]` | wrappedKey 104B、ciphertextLength 与真实 body 一致；c2 eventId 不同 |
| signedReceipt | `protocol[5]` | targetDeviceId = SHA-256(目标公钥)；绑定描述字段 |
| expiredReceipt / replayReceipt | `protocol[6..7]` | 过期与同 opId 不同绑定负例 |
| signedCancel | `protocol[8]` | 精确范围 |
| forwardedCancel | `protocol[9]` | 非空两条证书链；唯一 RelayStatement 签名 + 原取消签名 |
| routeQueryRequest | `protocol[10]` | 非空证书链、SignedRequest schema |

每个对象带 `object_hex`（内嵌签名）、`unsigned_hex`、`public_keys`、`allowed_fields`；`cert_bundle` 为 hex 化的完整链；`x25519_wrap`/`content_aead` 为真实派生；`cbor` 为正例；`negative`/`scenarios` 为逐例执行负例。三语言运行器实际消费这些字段，不读旁路签名。

负例（真实执行，见三语言 `verification-*.json`）：缺 rootCore / 空 chain / approval 无原始记录 / 替换他人 agreementKey 无本人签名 / 回执错绑原组或 digest / 转达缺原对象 / uint64 越界 / 未知键改名 / 篡改内嵌签名 / 全零 ephemeral / c1→c2 继承 / 过期 / 重放冲突，均拒绝。
