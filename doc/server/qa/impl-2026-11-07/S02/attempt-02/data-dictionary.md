# zclip/peer/1 数据字典（S02 attempt-02 候选冻结）

日期：2026-11-08。字段签名覆盖见 protocol §2；`uint`=0..2^63-1；时间=Unix 秒；`bstrN`=N 字节。

## 1. 通用

| 字段 | 类型 | 范围 | 必填 | 可空 |
|---|---|---|---|---|
| protocol | tstr | 固定 | 是 | 否 |
| op | tstr | 1..64 | 是 | 否 |
| requestId | bstr16 | 16 | 是 | 否 |
| iat / exp | uint | exp-iat ≤300 | 是 | 否 |
| nonce | bstr16 | 16 | 是 | 否 |
| sessionId | bstr16 | 16 | 业务必填 | auth.* 可空 |
| certBundle | CertBundle | 见 §3 | 业务必填 | auth.*/bootstrap.create 可空 |
| signature | bstr64 | 64 | 是 | 否 |

## 2. 密钥与身份

| 字段 | 类型 | 说明 |
|---|---|---|
| deviceIdentity.deviceId | bstr32 | SHA-256(signingPublicKey) |
| deviceIdentity.signingPublicKey | bstr32 | Ed25519 |
| deviceIdentity.agreementPublicKey | bstr32 | X25519；由 signingKey 签署绑定 |
| deviceIdentity.iat / exp | uint | 绑定有效期 |
| deviceIdentity.signature | bstr64 | role=device，kind=device-identity |
| rootCore.version | tstr | 固定 |
| rootCore.rootSigningPublicKey | bstr32 | Ed25519 |
| rootCore.groupEpoch | uint | 创建 0 |
| rootCore.createdAt | uint | |

## 3. 证书与锚点

CertBundle = `{rootCore, chain:[founderCert, ...leaf], proofs?:MembershipProofBundle}`；MembershipProofBundle = `{add:membershipAdd, approvals:[membershipApproval]}`（approvals ≤4）。

| founderCert 字段 | 类型 | 约束 |
|---|---|---|
| certId / groupId / membershipId | bstr16 | groupId = SHA-256(canonical(rootCore))[0:16] |
| subjectDeviceId | bstr32 | SHA-256(subjectSigningKey) |
| subjectSigningKey / subjectAgreementKey | bstr32 | 双公钥 |
| iat / exp | uint | exp ≤ iat+90 天 |
| rootSignature | bstr64 | rootSigningKey，role=root |
| subjectSignature | bstr64 | 创始设备 signingKey，role=subject |

| memberCert 字段 | 类型 | 约束 |
|---|---|---|
| certId / groupId / membershipId | bstr16 | |
| subjectDeviceId / subjectSigningKey / subjectAgreementKey | bstr32 | |
| issuerCertId | bstr16 | 指向链中下一证书 |
| approvalRef | bstr32 | 可空；仅摘要不足以证明 |
| proofs.add / proofs.approvals | MembershipProofBundle | add 本体与 approvals 分离；approval 单向引用 addDigest |
| iat / exp | uint | |
| signature | bstr64 | issuer signingKey，role=issuer |

历史效力：证书当前过期只阻止新操作；历史 approval/remove/成员关系按签名与因果切面保留。

## 4. 成员记录

| 对象 | 字段（类型，必填） |
|---|---|
| membershipGenesis | opId bstr16；groupId bstr16；membershipId bstr16；subjectDeviceId bstr32；subjectSigningKey bstr32；subjectAgreementKey bstr32；rootCore map；iat/exp uint；rootSignature bstr64；subjectSignature bstr64 |
| membershipAdd | opId；groupId；membershipId；subjectDeviceId；subjectSigningKey；subjectAgreementKey；inviterMembershipId bstr16；deps array<bstr32> ≤16（add 本体不含任何 approval 引用）；iat/exp；inviterSignature；subjectSignature |
| membershipApproval | opId；groupId；targetAddDigest bstr32；approverMembershipId bstr16；deps ≤16；iat/exp；signature |
| membershipRemove | opId；groupId；targetMembershipId；actorMembershipId；deps ≤16；iat/exp；signature |
| membershipExit | opId；groupId；membershipId；deps ≤16；iat；signature |
| groupMerge | opId；sourceRootCore；targetRootCore；sourceGroupId；targetGroupId；memberSnapshotDigest bstr32；deletionDigest bstr32；initiatorMemberships [bstr16,bstr16]；deps ≤16；iat/exp；signatures [bstr64,bstr64] |

签名角色与 unsigned 形态见 protocol §2/§8；addDigest 不含任何 approval 数据，approvalDigest 单向指向 addDigest，引用图为 DAG（向量含 bundle 构造）。

## 5. 投递

| descriptor 字段 | 类型 | 约束 |
|---|---|---|
| eventId | bstr16 | 来源随机，永不复用 |
| originGroupId | bstr16 | 原组上下文 |
| sourceDeviceId | bstr32 | |
| sourceMembershipId | bstr16 | |
| sourceSeq | uint | 每来源单调；缺口合法 |
| targets | array<bstr16> | 1..15，创建时冻结 |
| signedEventExp | uint | ≤ createdAt+7 天 |
| createdAt | uint | 不可变 |
| ciphertextDigest | bstr32 | SHA-256(body) |
| ciphertextLength | uint | ≤32MiB hard |
| wrappedKeys | array<{targetMembershipId:bstr16, wrappedKey:bstr}> | 每目标一份，数量=targets |
| originContext | {originGroupId, originRootCore, mergeCredentialDigest} 可空 | 合并后旧事件使用 |

## 6. 回执与取消

| SignedReceipt 字段 | 类型 | 说明 |
|---|---|---|
| opId | bstr16 | 幂等 |
| originGroupId | bstr16 | 原组 |
| sourceDeviceId / sourceMembershipId | bstr32 / bstr16 | 来源 |
| targetDeviceId / targetMembershipId | bstr32 / bstr16 | 目标 |
| eventId | bstr16 | |
| descriptorDigest / ciphertextDigest | bstr32 | 绑定原任务 |
| phase | tstr | saved / written |
| iat / exp | uint | |
| signature | bstr64 | role=target |

| SignedCancel 字段 | 类型 | 说明 |
|---|---|---|
| opId | bstr16 | |
| originGroupId | bstr16 | |
| eventId | bstr16 | |
| descriptorDigest | bstr32 | |
| sourceMembershipId / targetMembershipId | bstr16 | 精确范围 |
| reason | tstr | source_cancel / recipient_reject |
| iat / exp | uint | |
| signature | bstr64 | role=source 或 target |

| ForwardedCancel 字段 | 类型 | 说明 |
|---|---|---|
| originalCancel | SignedCancel | 逐字节保留原签名对象 |
| originalSignerCertBundle | CertBundle | 原发起者证明 |
| relayerDeviceId | bstr32 | |
| relayerCertBundle | CertBundle | |
| relayIat / relayExp | uint | |
| relaySignature | bstr64 | role=relayer，kind=cancel-relay |

## 7. 操作索引

| 操作 | 方法/路径 | 认证前置 | 请求体 | 成功响应 | 错误（唯一） |
|---|---|---|---|---|---|
| auth.begin | POST /v1/auth/begin | 无 | deviceId, signingPublicKey, agreementPublicKey, clientNonce, instancePassword | challengeId, nonce, instanceId, instanceEpoch, issuedAt, expiresAt | auth_failed / rate_limited / instance_not_ready |
| auth.finish | POST /v1/auth/finish | 设备签名 | challengeId, transcriptDigest | sessionId, expiresAt | challenge_expired / auth_failed |
| bootstrap.create | POST /v1/bootstrap/create | 已认证会话 | expiresAt, certBundle? | sessionId, secret, expiresAt | access_denied / rate_limited |
| bootstrap.join | POST /v1/bootstrap/join | secret + 签名 | sessionId, secret, deviceIdentity, identitySignature | joined, expiresAt | session_expired / auth_failed |
| bootstrap.relay | POST /v1/bootstrap/relay | 会话成员 | sessionId, payloadType, payload, senderDeviceId, seq | delivered | access_denied / invalid_encoding |
| bootstrap.complete | POST /v1/bootstrap/complete | 双方签名 | sessionId, pairConfirm | completed | session_expired |
| bootstrap.cancel | POST /v1/bootstrap/cancel | 发起方 | sessionId | canceled | session_expired |
| route.register | POST /v1/route/register | 证书链 | routeId, groupId, membershipId, certBundle, expiresAt | registered, expiresAt | access_denied / cert_expired |
| route.query | POST /v1/route/query | 双方证书链 | groupId, targetMembershipId, descriptor, descriptorSignature, sourceCertBundle, targetCertBundle | route, expiresAt | access_denied / route_not_registered |
| route.remove | POST /v1/route/remove | 证书链 | routeId, certBundle | removed | access_denied |
| signal.send | POST /v1/signal/send | 双方链 | attemptId, peerDeviceId, peerMembershipId, payload, expiresAt, certBundle | accepted | access_denied / invalid_encoding |
| signal.poll | POST /v1/signal/poll | 会话 | attemptId, cursor? | messages, nextCursor? | access_denied |
| signal.cancel | POST /v1/signal/cancel | 会话 | attemptId | canceled | access_denied |
| turn.credentials | POST /v1/turn/credentials | 证书链 | certBundle, requestedTtl | username, credential, ttl, urls | rate_limited / access_denied |
| event.admit | POST /v1/events/admit | 证书链 | descriptor, descriptorSignature, sourceCertBundle, targetCertBundles | uploadToken, stagingExpiresAt, status | sequence_conflict / quota_full / content_too_large / access_denied |
| blob.upload | PUT /v1/blobs/{digest} | uploadToken | 原始密文流 | received, digest, length | invalid_token / content_too_large |
| event.complete | POST /v1/events/{eventId}/complete | 证书链 | digest, length, uploadToken | durable, stagingExpiresAt | storage_unavailable / invalid_token |
| backfill.list | POST /v1/backfill/list | 证书链 | cursor?, pageSize?, certBundle, targetMembershipId | items, nextCursor? | access_denied |
| blob.download | POST /v1/blobs/{digest}/download | 证书链 | digest, certBundle | 密文流 | access_denied / event_expired |
| receipt.submit | POST /v1/receipts | 目标链 | receipt:SignedReceipt, certBundle | accepted | access_denied / invalid_encoding |
| event.cancel | POST /v1/cancel | 来源/目标链 | cancel:SignedCancel 或 ForwardedCancel, certBundle | canceled, scope | access_denied / event_terminated |
| merge.migrate | POST /v1/merge/migrate | 双方发起成员 | mergeCredential:groupMerge, initiatorMemberships, initiatorCertBundles | migrated, migrationId | migration_capacity_exceeded / access_denied |

## 8. WebSocket

| type | 方向 | 字段 |
|---|---|---|
| session.bind | C→S | sessionId, signature |
| delivery | S→C | descriptor, descriptorSignature, sourceCertBundle, wrappedKey, stagingExpiresAt |
| receipt.forward | S→C | receipt:SignedReceipt |
| signal.relay | 双向 | attemptId, fromDeviceId, seq, payload |
| control.security | S→C | recordKind, recordBytes, recordSignature? |
| cancel.forward | S→C | cancel:SignedCancel 或 ForwardedCancel |

## 9. 错误与可重试

| 码 | HTTP | retryable | 终态 |
|---|---|---|---|
| version_incompatible | 426 | false | false |
| invalid_encoding | 400 | false | false |
| auth_failed | 401 | false | false |
| challenge_expired / session_expired | 401 | true（重新认证） | false |
| rate_limited | 429 | true | false |
| access_denied / cert_expired / cert_revoked | 403 | false | false |
| route_not_registered | 404 | true | false |
| content_too_large | 413 | false | false |
| sequence_conflict | 409 | false | false |
| event_expired / event_staging_expired / event_terminated | 410 | false | true |
| quota_full / identity_ledger_full | 507 | true（清理后） | false |
| invalid_token | 401 | false | false |
| migration_capacity_exceeded | 409 | true | false |
| storage_unavailable | 503 | true | false |
| internal | 500 | true | false |

## 10. 整数与 ID 相等

- 通用 CBOR 允许 int64/uint64；业务数值字段限定 0..2^63-1；负值/越界 → invalid_encoding。
- Dart/MethodChannel 使用 64 位整数，禁止 double；`Uint8List` 作 Map 键时按字节内容比较（实现内部转十六进制字符串），不得按对象身份比较。
- 正例边界：9223372036854775807 接受；负例：`1bffffffffffffffff`、`20` 拒绝。

## 11. 引导与分页细节

- 二维码/链接：`{sessionId, secret, inviterDeviceId, inviterSigningKey, expiresAt}`。
- `payloadType`：`pair.hello {deviceIdentity, identitySignature, nonce}`；`pair.proof {recordKind, recordBytes, signature}`；`pair.confirm {addDigest, subjectSignature}`；每类 ≤16KiB。
- 分页：item ≤64KiB、page ≤16MiB、pageSize ≤200；nextCursor 为最后一项 `(serverSeq, eventId)` 的规范摘要，不透明；服务端不拆分 item。

## 12. 示例

```json
{"record":"membershipAdd","opId":"000102030405060708090a0b0c0d0e0f","groupId":"000102030405060708090a0b0c0d0e0f","membershipId":"000102030405060708090a0b0c0d0e0f",
 "subjectDeviceId":"0000000000000000000000000000000000000000000000000000000000000000","subjectSigningKey":"0000000000000000000000000000000000000000000000000000000000000000","subjectAgreementKey":"0000000000000000000000000000000000000000000000000000000000000000",
 "inviterMembershipId":"000102030405060708090a0b0c0d0e0f","approvals":[],"deps":[],"iat":1800000000,"exp":1800604800,
 "inviterSignature":"00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000","subjectSignature":"00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"}
```

负例：缺 rootCore / approvalRef 无 approvals / 替换他人 agreementKey 无本人签名 / 回执错绑 originGroup 或 digest / 转达缺原对象 / uint64 越界，均拒绝。
