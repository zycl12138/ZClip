# zclip/peer/1 数据字典（S02 冻结稿候选）

日期：2026-11-08。字段类型均为规范 CBOR；`bstrN`=N 字节，`uint`=0..2^63-1，时间为 Unix 秒。签名字段不参与自身覆盖。

## 1. 通用

| 字段 | 类型 | 范围/长度 | 必填 | 可空 | 覆盖/说明 |
|---|---|---|---|---|---|
| protocol | tstr | 固定 | 是 | 否 | 不等于 → version_incompatible |
| op | tstr | 1..64 | 是 | 否 | 冻结操作集 |
| requestId | bstr16 | 16 | 是 | 否 | 请求幂等键 |
| iat / exp | uint | exp-iat ≤300 | 是 | 否 | 请求新鲜度，不用于事件有效期 |
| nonce | bstr16 | 16 | 是 | 否 | 会话内不复用 |
| sessionId | bstr16 | 16 | 视操作 | auth.* 可空 | 绑定 instanceEpoch |
| certChain | array<bstr> | ≤16 元素、≤16KiB | 业务必填 | auth.* 可空 | leaf→founder |
| signature | bstr64 | 64 | 是 | 否 | SIGN-BYTES 见 protocol §2 |

## 2. 身份、组与证书

| 对象.字段 | 类型 | 必填 | 可空 | 覆盖/约束 |
|---|---|---|---|---|
| deviceIdentity.deviceId | bstr32 | 是 | 否 | SHA-256(signingPublicKey) |
| deviceIdentity.signingPublicKey | bstr32 | 是 | 否 | Ed25519 |
| deviceIdentity.agreementPublicKey | bstr32 | 是 | 否 | X25519，仅用于封装 |
| deviceIdentity.signature | bstr64 | 是 | 否 | signingKey 覆盖 `device-identity` |
| rootCore.version | tstr | 是 | 否 | 固定 |
| rootCore.rootSigningPublicKey | bstr32 | 是 | 否 | Ed25519 |
| rootCore.groupEpoch | uint | 是 | 否 | 创建 0 |
| rootCore.createdAt | uint | 是 | 否 | |
| memberCert.certId / groupId / membershipId | bstr16 | 是 | 否 | |
| memberCert.subjectDeviceId | bstr32 | 是 | 否 | SHA-256(subjectSigningKey) |
| memberCert.subjectSigningKey | bstr32 | 是 | 否 | Ed25519 |
| memberCert.subjectAgreementKey | bstr32 | 是 | 否 | X25519 |
| memberCert.issuerCertId | bstr16 | founder 可空 | 是 | 指向链中下一证书 |
| memberCert.approvalRef | bstr32 | 否 | 是 | 独立认可摘要 |
| memberCert.iat / exp | uint | 是 | 否 | exp ≤ iat+90 天 |
| memberCert.signature | bstr64 | 是 | 否 | issuer signingKey 覆盖 `member-cert` |
| certRevocation.certId / membershipId | bstr16 | 二选一 | 是 | 至少一个 |
| certRevocation.iat / exp | uint | 是 | 否 | |
| certRevocation.signature | bstr64 | 是 | 否 | `cert-revocation` |

## 3. 成员记录

### 3.1 membershipAdd

| 字段 | 类型 | 范围 | 必填 | 签名覆盖 |
|---|---|---|---|---|
| opId | bstr16 | — | 是 | 是 |
| groupId | bstr16 | — | 是 | 是 |
| membershipId | bstr16 | 新随机 | 是 | 是 |
| subjectDeviceId | bstr32 | — | 是 | 是 |
| subjectSigningKey / subjectAgreementKey | bstr32 | — | 是 | 是 |
| inviterMembershipId | bstr16 | — | 是 | 是 |
| approvalRefs | array<bstr32> | ≤8 | 是（可空数组） | 是 |
| deps | array<bstr32> | ≤16 | 是 | 是 |
| iat / exp | uint | ≤90 天 | 是 | 是 |
| inviterSignature | bstr64 | — | 是 | `membership-add`，inviter 视角 |
| subjectSignature | bstr64 | — | 是 | `membership-add`，subject 视角 |

### 3.2 membershipApproval

| 字段 | 类型 | 约束 |
|---|---|---|
| opId | bstr16 | |
| groupId | bstr16 | |
| targetAddDigest | bstr32 | 被认可 add 的规范摘要 |
| approverMembershipId | bstr16 | 在其切面有效 |
| deps | array<bstr32> | ≤16 |
| iat / exp | uint | |
| signature | bstr64 | `membership-approval` |

### 3.3 membershipRemove / membershipExit

| 字段 | remove | exit |
|---|---|---|
| opId | bstr16 | bstr16 |
| groupId | bstr16 | bstr16 |
| targetMembershipId | bstr16 | — |
| actorMembershipId | bstr16 | — |
| membershipId | — | bstr16 |
| deps | array<bstr32> ≤16 | 同 |
| iat | uint | uint |
| exp | uint | — |
| signature | bstr64 | bstr64 |

### 3.4 groupMerge

| 字段 | 类型 | 约束 |
|---|---|---|
| opId | bstr16 | |
| sourceGroupId / targetGroupId | bstr16 | 不同 |
| memberSnapshotDigest / deletionDigest | bstr32 | 双方确认快照 |
| initiatorMemberships | [bstr16,bstr16] | 双方各一 |
| deps | array<bstr32> | ≤16 |
| iat / exp | uint | |
| signatures | [bstr64,bstr64] | 与 initiator 对应 |

## 4. 投递描述与封装

| 字段 | 类型 | 约束 |
|---|---|---|
| descriptor.eventId | bstr16 | 来源随机，永不复用 |
| descriptor.groupId / sourceMembershipId | bstr16 | |
| descriptor.sourceDeviceId | bstr32 | |
| descriptor.sourceSeq | uint | 每来源单调；缺口合法 |
| descriptor.targets | array<bstr16> | 1..15，创建时冻结 |
| descriptor.signedEventExp | uint | ≤ createdAt+7 天 |
| descriptor.createdAt | uint | 不可变 |
| descriptor.ciphertextDigest | bstr32 | SHA-256(body) |
| descriptor.ciphertextLength | uint | ≤32MiB hard |
| descriptor.wrappedKeys | array<{targetMembershipId:bstr16, wrappedKey:bstr}> | 每目标一项，数量等于 targets |
| descriptorSignature | bstr64 | `delivery`，来源 signingKey |
| backfill item.wrappedKey | bstr | 仅请求者自身那一份 |
| backfill item.sourceCertChain | array<bstr> | 接收端验证来源 |
| stagingExpiresAt | uint | min(signedEventExp, firstAdmittedAt+暂存期限) |

## 5. 回执与取消

| 对象 | 字段 | 类型 | 约束 |
|---|---|---|---|
| receipt | eventId / targetMembershipId | bstr16 | |
| | phase | tstr | saved / written |
| | iat | uint | |
| | signature | bstr64 | `receipt` |
| cancel | eventId | bstr16 | |
| | sourceMembershipId / targetMembershipId | bstr16 | 精确范围 |
| | reason | tstr | source_cancel / recipient_reject / relayed |
| | iat | uint | |
| | originalSignature | bstr64 | relayed 必填，来源签名 |
| | signature | bstr64 | `cancel` |

## 6. 端点字段

| 端点 | 请求字段 | 响应字段 |
|---|---|---|
| auth.begin | deviceId, signingPublicKey, agreementPublicKey, clientNonce, instancePassword | challengeId, nonce, instanceId, instanceEpoch, issuedAt, expiresAt |
| auth.finish | challengeId | sessionId, expiresAt |
| bootstrap.create | expiresAt, createGroup?, rootCore?, certChain? | sessionId, secret, expiresAt |
| bootstrap.join | sessionId, secret, deviceIdentity, identitySignature | joined, expiresAt |
| bootstrap.relay | sessionId, payload, senderDeviceId, seq | delivered |
| bootstrap.complete/cancel | sessionId, evidence? | completed/canceled |
| route.register | routeId, groupId, membershipId, certChain, expiresAt | registered, expiresAt |
| route.query | groupId, targetMembershipId, descriptor, descriptorSignature, sourceCertChain, targetCertChain | route{targetDeviceId,targetMembershipId,endpointHint?}, expiresAt |
| signal.send | attemptId, peerDeviceId, peerMembershipId, payload, expiresAt, certChain | accepted |
| signal.poll | attemptId, cursor? | messages[{seq,payload}], nextCursor? |
| signal.cancel | attemptId | canceled |
| turn.credentials | certChain, requestedTtl | username, credential, ttl, urls |
| event.admit | descriptor, descriptorSignature, sourceCertChain, targetCertChains | uploadToken, stagingExpiresAt, status |
| event.complete | digest, length, uploadToken | durable, stagingExpiresAt |
| backfill.list | cursor?, pageSize?, certChain | items[{descriptor, descriptorSignature, sourceCertChain, wrappedKey, stagingExpiresAt}], nextCursor? |
| blob.download | digest, certChain | 密文流 |
| receipt.submit | receipt, certChain | accepted |
| event.cancel | cancel, certChain | canceled, scope |
| merge.migrate | mergeCredential, initiatorMemberships, certChains | migrated, migrationId |

## 7. WebSocket 消息

| type | 方向 | 字段 |
|---|---|---|
| session.bind | C→S | sessionId, signature |
| delivery | S→C | descriptor, descriptorSignature, sourceCertChain, wrappedKey, stagingExpiresAt |
| receipt.forward | S→C | receipt |
| signal.relay | 双向 | attemptId, fromDeviceId, seq, payload |
| control.security | S→C | recordKind, recordBytes, recordSignature? |
| cancel.forward | S→C | cancel, originalSignature? |

## 8. 错误码

| 码 | HTTP | 可重试 | 终态 |
|---|---|---|---|
| version_incompatible | 426 | 否 | 否 |
| invalid_encoding | 400 | 否 | 否 |
| auth_failed / challenge_expired / session_expired | 401 | 视情况 | 否 |
| rate_limited | 429 | 是 | 否 |
| access_denied / cert_expired / cert_revoked | 403 | 否 | 否 |
| content_too_large | 413 | 否 | 否 |
| sequence_conflict | 409 | 否 | 否 |
| event_expired / event_staging_expired / event_terminated | 410 | 否 | 是 |
| quota_full / identity_ledger_full | 507 | 清理后 | 否 |
| migration_capacity_exceeded | 409 | 是 | 否 |
| storage_unavailable / internal | 503/500 | 是 | 否 |

## 9. 整数域

| 类别 | 允许 |
|---|---|
| 通用 CBOR | int64/uint64（含负值与 >2^63-1 的编码形式） |
| 业务字段（本协议全部数值字段） | **0..2^63-1**；负值或更大 → invalid_encoding |
| 超界负例 | `1bffffffffffffffff`（uint64 max）、`20`（-1）必须拒绝；`positive-int-boundary` 接受 9223372036854775807 |

## 10. 可解析示例与负例

```json
{"record":"membershipAdd","opId":"<16B>","groupId":"<16B>","membershipId":"<16B>",
 "subjectDeviceId":"<32B>","subjectSigningKey":"<32B>","subjectAgreementKey":"<32B>",
 "inviterMembershipId":"<16B>","approvalRefs":[],"deps":["<32B>"],"iat":1800000000,"exp":1800604800,
 "inviterSignature":"<64B>","subjectSignature":"<64B>"}
```

负例：
1. `signature` 存在但为 null → invalid_encoding。
2. 同 opId 不同字节、同一主体 → 两变体都隔离；不同主体 → 仅保留验签通过者。
3. 同 `(groupId,sourceMembershipId,sourceSeq)` 不同 eventId → sequence_conflict（pending/terminal 一致）。
4. 跨 membership 回执 → 验签失败。
5. 业务整数为负或超 2^63-1 → invalid_encoding。
