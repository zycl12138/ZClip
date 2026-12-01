# ZClip 对等协议 zclip/peer/1（S02 attempt-02 候选冻结）

日期：2026-11-08。状态：候选，等待复审。继承 S01 attempt-06。旧协议 `legacy/1` 拒绝。

## 1. 密钥模型

| 密钥 | 算法 | 用途 | 绑定 |
|---|---|---|---|
| signingKey | Ed25519 | 请求/记录/回执/取消签名、绑定 agreementKey | `deviceId = SHA-256(signingPublicKey)` |
| agreementKey | X25519 | 内容密钥封装 | 由同一 membership 的 signingKey 在 DeviceIdentity/cert/add 中签署绑定 |
| groupRootKey | Ed25519 | 仅签创世证书 | `groupId = SHA-256(canonical(rootCore))[0:16]` |

`rootCore = {version, rootSigningPublicKey:bstr32, groupEpoch:uint, createdAt:uint}`（不含 groupId）。
`deviceIdentity = {deviceId, signingPublicKey, agreementPublicKey, iat, exp, signature}`。
协议不提供 X25519 私钥持有证明；安全边界是：更换 agreementKey 必须同时持有该 membership 的 signingKey 并重新签署，否则拒绝。

## 2. 签名对象、unsigned 形态与角色字节

`DOMAIN(kind) = ASCII("zclip/peer/1") || "/" || ASCII(kind)`。

```text
SIGN-BYTES(kind, role, object) =
    DOMAIN(kind) || 0x00 || ASCII(role) || 0x00 || canonical(unsigned(object))
```

规则：
- `unsigned(object)` 只删除**本对象**具名签名槽；嵌套对象（如 approvals、originalCancel）原样保留其签名。
- 具名槽删除后字段整体缺失，不得为 null。
- 角色字节固定为 ASCII；多签对象按角色分别签同一 unsigned 字节。
- 不以“去掉全部 signature 字段”作规则。

| 对象 | kind | role | 删除的具名槽 |
|---|---|---|---|
| SignedRequest | op | `device` | `signature` |
| deviceIdentity | device-identity | `device` | `signature` |
| founderCert | member-cert | `root`、`subject` | `rootSignature`、`subjectSignature` |
| memberCert | member-cert | `issuer` | `signature` |
| membershipAdd | membership-add | `inviter`、`subject` | `inviterSignature`、`subjectSignature` |
| membershipGenesis | membership-genesis | `root`、`subject` | `rootSignature`、`subjectSignature` |
| membershipApproval | membership-approval | `approver` | `signature` |
| membershipRemove | membership-remove | `actor` | `signature` |
| membershipExit | membership-exit | `member` | `signature` |
| groupMerge | group-merge | `initiator-a`、`initiator-b` | `signatures`；a/b 按 initiatorMembershipId 字节升序 |
| SignedReceipt | receipt | `target` | `signature` |
| SignedCancel | cancel | `source` 或 `target` | `signature` |
| ForwardedCancel | cancel-relay | `relayer` | `relaySignature`；`originalCancel` 原样保留 |
| certRevocation | cert-revocation | `issuer` | `signature` |

摘要算法：`SHA-256(canonical(unsigned))` 用于 `*Digest`/`approvalRefs`/`deps`。摘要域分层：addDigest = SHA-256(canonical(unsigned add))，其字段不含任何 approval 数据；approvalDigest = SHA-256(canonical(unsigned approval))，其中 targetAddDigest 指向 addDigest；proof bundle 与 cert 只向引用 add/approval，不被它们引用。引用图为 DAG。

## 3. 确定性 CBOR

RFC 8949 §4.2.1 core；禁止 §4.2.3、不定长、标签、浮点；重复键、非法 UTF-8、非最短编码、未知字段拒绝；验签前复编码比对。通用 CBOR 允许 int64/uint64；业务字段 0..2^63-1，越界 `invalid_encoding`。

## 4. 信封

```text
SignedRequest = {protocol, op, requestId:bstr16, iat, exp, nonce:bstr16,
                 sessionId?:bstr16, certBundle?:CertBundle, body:map, signature:bstr64}
```

签名按 §2（role=device）。

## 5. 传输、分帧与分页

| 项 | 规则 |
|---|---|
| HTTPS | POST/PUT body 单个规范 CBOR；`application/cbor` |
| 正文 | `PUT /v1/blobs/{digest}` 原始密文流；`X-ZClip-Length` 与流一致 |
| WS | `GET /v1/ws` + `Upgrade: websocket`；binary frame；每帧一个 CBOR 消息 |
| 单对象 | 非正文 CBOR ≤64KiB；深度 ≤8；容器 ≤1024 |
| 分页 | 单个 item ≤64KiB；整页序列化 ≤16MiB；pageSize ≤200；服务端在加入下一 item 前检查两个上限，超限即停止并返回 nextCursor；item 不跨页拆分；单 item 超 64KiB 在接纳时即拒绝 |
| 超时 | 请求 30s、上传空闲 60s、WS ping 30s/pong 10s |

## 6. 内容与封装

- 内容：`body = nonce24 || XChaCha20-Poly1305(contentKey, nonce, plaintext, aadC)`。
- `aadC = canonical({eventId, originGroupId, sourceDeviceId, sourceMembershipId, sourceSeq, createdAt})`。
- 封装：`shared = X25519(ephPriv, targetAgreementPublicKey)`；`wrapKey = HKDF-SHA256(shared, salt=eventId, info="zclip/peer/1/wrap"||targetMembershipId, L=32)`；`wrapped = ephPub32||nonce24||AEAD(wrapKey, nonce, contentKey, aadW)`。
- `aadW = canonical({eventId, originGroupId, sourceDeviceId, sourceMembershipId, targetMembershipId, ciphertextDigest})`（字段名固定为 ciphertextDigest）。
- 接收方校验密文长度=明文+16、tag、AAD。

## 7. 锚点、证书与证明

```text
CertBundle = {rootCore, chain:[founderCert, ...leaf], proofs?:MembershipProofBundle}       # 顺序 founder → leaf
founderCert = {certId, groupId, membershipId, subjectDeviceId,
  subjectSigningKey, subjectAgreementKey, iat, exp,
  rootSignature, subjectSignature}
memberCert = {certId, groupId, membershipId, subjectDeviceId,
  subjectSigningKey, subjectAgreementKey, issuerCertId,
  approvalRef?:bstr32, approvals?:[membershipApproval], iat, exp, signature}
```

验证：rootCore 派生 groupId；founderCert 的 groupId 必须等于派生值；链逐级 issuerCertId；链深 ≤16、≤16KiB。`approvalRef` 单独存在不足以证明——必须同时携带 `approvals` 原始记录（≤4），验证其签名与因果切面；只给摘要 → 拒绝。

历史效力：记录的有效性按其签名与因果切面判定；**证书当前过期只阻止新的操作，不擦除历史认可、删除标记或已生效成员关系**。

## 8. 成员记录

```text
membershipGenesis = {opId, groupId, membershipId, subjectDeviceId,
  subjectSigningKey, subjectAgreementKey, rootCore, iat, exp,
  rootSignature, subjectSignature}
membershipAdd = {opId, groupId, membershipId, subjectDeviceId,
  subjectSigningKey, subjectAgreementKey, inviterMembershipId,
  deps:[bstr32], iat, exp, inviterSignature, subjectSignature}

MembershipProofBundle = {add:membershipAdd, approvals:[membershipApproval]}   # approvals ≤4
membershipApproval = {opId, groupId, targetAddDigest:bstr32,
  approverMembershipId, deps:[bstr32], iat, exp, signature}
membershipRemove = {opId, groupId, targetMembershipId, actorMembershipId,
  deps:[bstr32], iat, exp, signature}
membershipExit = {opId, groupId, membershipId, deps:[bstr32], iat, signature}
groupMerge = {opId, sourceRootCore, targetRootCore,
  sourceGroupId, targetGroupId, memberSnapshotDigest:bstr32,
  deletionDigest:bstr32, initiatorMemberships:[bstr16,bstr16],
  deps:[bstr32], iat, exp, signatures:[bstr64,bstr64]}
```

- 创世：genesis 无 inviter；rootSignature 由 rootCore.rootSigningPublicKey 生成，subjectSignature 由创始设备 signingKey 生成。
- add：inviter 与 subject 各签同一 unsigned；add 本体不含 approvals/approvalRefs。证明 bundle 在外层携带 `{add, approvals}`，approval 的 `targetAddDigest` 单向指向 add 摘要；引用图 addDigest ← approvalDigest 无环。
- merge：双方发起成员签名；不要求组根签名。合并后旧事件通过 `originContext = {originGroupId, originRootCore, mergeCredentialDigest}` 证明旧锚点访问权，接收端验证 merge 凭证把原组链接到当前组。

## 9. 端点

### 9.1 认证

`auth.begin`（POST /v1/auth/begin，无会话）请求：
```text
{deviceId, signingPublicKey, agreementPublicKey, clientNonce:bstr16, instancePassword:tstr}
```
响应：`{challengeId, nonce:bstr32, instanceId, instanceEpoch, issuedAt, expiresAt}`。

挑战转录：
```text
challengeTranscript = canonical({protocol, instanceId, instanceEpoch,
  challengeId, nonce, deviceId, signingPublicKey, agreementPublicKey,
  clientNonce, issuedAt, expiresAt})
```
`auth.finish` 请求 `{challengeId, transcriptDigest:bstr32}`，签名 role=device；服务端重算并比对。密码仅 TLS body；deviceId=SHA-256(signingPublicKey)。

### 9.2 引导

二维码/链接载荷：`{sessionId, secret:bstr32, inviterDeviceId, inviterSigningKey, expiresAt}`，仅用于定位本次会话。

- `bootstrap.create`：`{expiresAt≤600s, certBundle?}` → `{sessionId, secret, expiresAt}`
- `bootstrap.join`：`{sessionId, secret, deviceIdentity, identitySignature}` → `{joined, expiresAt}`
- `bootstrap.relay`：`{sessionId, payloadType, payload, senderDeviceId, seq}`；`payloadType ∈ pair.hello | pair.proof | pair.confirm`；每类 payload 的 schema 见 data-dictionary §7；第三方（未加入本会话的设备）签名不符 → `access_denied`。
- `bootstrap.complete`：`{sessionId, pairConfirm}`；`cancel`：`{sessionId}`。

确认前不签发证书/路由/枚举；已认证实例会话是引导的前置（auth.begin 先完成）。

### 9.3 路由/信令/TURN

- `route.register {routeId, groupId, membershipId, certBundle, expiresAt}` → `{registered, expiresAt}`
- `route.query {groupId, targetMembershipId, descriptor, descriptorSignature, sourceCertBundle, targetCertBundle}` → `{route{targetDeviceId,targetMembershipId,endpointHint?}, expiresAt}`
- `signal.send {attemptId, peerDeviceId, peerMembershipId, payload≤16KiB, expiresAt≤60s, certBundle}` → `{accepted}`
- `signal.poll {attemptId, cursor?}` → `{messages[{seq,payload}], nextCursor?}`
- `signal.cancel {attemptId}`
- `turn.credentials {certBundle, requestedTtl≤600}` → `{username, credential, ttl, urls}`

### 9.4 事件与补收

```text
deliveryDescriptor = {eventId, originGroupId, sourceDeviceId, sourceMembershipId,
  sourceSeq, targets:[bstr16], signedEventExp, createdAt,
  ciphertextDigest, ciphertextLength,
  wrappedKeys:[{targetMembershipId, wrappedKey}],
  originContext?:{originGroupId, originRootCore, mergeCredentialDigest}}
```

- `event.admit {descriptor, descriptorSignature, sourceCertBundle, targetCertBundles}` → `{uploadToken, stagingExpiresAt, status}`
- `PUT /v1/blobs/{digest}`（`X-ZClip-Upload-Token`）→ `{received, digest, length}`
- `event.complete {digest, length, uploadToken}` → `{durable, stagingExpiresAt}`
- `backfill.list {cursor?, pageSize?, certBundle, targetMembershipId}` → `{items:[{descriptor, descriptorSignature, sourceCertBundle, wrappedKey, stagingExpiresAt}], nextCursor?}`
- `blob.download {digest, certBundle}` → 密文流
- 上传令牌：`uploadToken = {tokenId, eventId, digest, length, targetsDigest, expiresAt, serverSignature}`，一次性、绑定字段。

### 9.5 回执与取消

```text
SignedReceipt = {opId, originGroupId, sourceDeviceId, sourceMembershipId,
  targetDeviceId, targetMembershipId, eventId, descriptorDigest,
  ciphertextDigest, phase:"saved"|"written", iat, exp, signature}
SignedCancel = {opId, originGroupId, eventId, descriptorDigest,
  sourceMembershipId, targetMembershipId, reason:"source_cancel"|"recipient_reject",
  iat, exp, signature}
ForwardedCancel = {originalCancel:SignedCancel, originalSignerCertBundle,
  relayerDeviceId, relayerCertBundle, relayIat, relayExp, relaySignature}
```

- 回执 role=target；取消 role=source（source_cancel）或 target（recipient_reject）。
- 转达：relayer 签 `cancel-relay` 覆盖 `canonical({originalCancel, relayerDeviceId, relayIat, relayExp})`；原签名对象逐字节保留，不修改任何原字段。
- 重放：同一 opId 幂等；`exp` 后拒绝；已终结事件的重复取消返回终态，不改变范围。
- 回执必须绑定 originGroupId/sourceMembershipId/targetMembershipId/eventId/descriptorDigest/ciphertextDigest；错绑不推进状态；c2 不继承 c1 回执。

### 9.6 合并

`merge.migrate {mergeCredential:groupMerge, initiatorMemberships, initiatorCertBundles}` → `{migrated, migrationId}` 或 `migration_capacity_exceeded`；只迁移远程路由/配额。

## 10. WebSocket

GET /v1/ws + Upgrade。消息：session.bind、delivery、receipt.forward、signal.relay、control.security、cancel.forward；字段引用 data-dictionary §8；每帧 ≤64KiB。

## 11. 错误

`retryable` 与 HTTP 状态见 data-dictionary §9；安全失败不换通道。

## 12. 示例（JSON 表示；线上规范 CBOR）

```json
{"protocol":"zclip/peer/1","op":"route.query","requestId":"000102030405060708090a0b0c0d0e0f","iat":1800000000,
 "exp":1800000060,"nonce":"000102030405060708090a0b0c0d0e0f","sessionId":"000102030405060708090a0b0c0d0e0f",
 "certBundle":{"rootCore":{},"chain":["<founder-cert>"]},
 "body":{"groupId":"000102030405060708090a0b0c0d0e0f","targetMembershipId":"000102030405060708090a0b0c0d0e0f","descriptor":{},"descriptorSignature":"00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
         "sourceCertBundle":{},"targetCertBundle":{}},
 "signature":"00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"}
```
