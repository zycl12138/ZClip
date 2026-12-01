# ZClip 对等协议 zclip/peer/1（S02 冻结稿候选）

日期：2026-11-08。状态：候选，等待 S02 独立评审。继承 S01 attempt-06 已通过的业务语义。旧协议 `legacy/1` 明确拒绝。

## 1. 密钥模型

设备拥有两把用途分离的密钥，均随成员证书受签：

| 名称 | 算法 | 用途 | 派生/绑定 |
|---|---|---|---|
| signingKey | Ed25519 | 请求、记录、回执、取消签名 | `deviceId = SHA-256(signingPublicKey)` |
| agreementKey | X25519 | 内容密钥封装 | 绑定在成员证书中，AAD 绑定 targetMembershipId |
| groupRootKey | Ed25519 | 仅签首份创始成员证书 | `groupId = SHA-256(canonical(rootCore))[0:16]` |

`rootCore = {version:"zclip/peer/1", rootSigningPublicKey:bstr32, groupEpoch:uint, createdAt:uint}`，不含 groupId（避免自引用）。

`deviceIdentity = {deviceId, signingPublicKey, agreementPublicKey}`，由 signingKey 以 `DOMAIN("device-identity")` 签名；证书与成员记录都携带两把公钥，接收方据此验证签名并封装内容。

## 2. 域分离与签名输入

唯一的域字符串：`DOMAIN(kind) = ASCII("zclip/peer/1") || "/" || ASCII(kind)`。

签名输入统一为：

```text
SIGN-BYTES(kind, object) = DOMAIN(kind) || 0x00 || canonical-cbor(object 去掉全部 signature 字段)
```

- 请求：kind = op 名（如 `route.query`）。
- 记录：`membership-add`、`membership-approval`、`membership-remove`、`membership-exit`、`group-merge`、`member-cert`、`device-identity`、`delivery`、`receipt`、`cancel`、`cert-revocation`。
- `signature` 字段必须整个缺失，不得为 null。
- 不存在第二种前缀或第二套字节算法；groupId 也不进入 `DOMAIN`。

## 3. 确定性 CBOR

RFC 8949 §4.2.1 core：最短整数/长度、映射键按编码字节字典序、禁止 §4.2.3 length-first、禁止不定长/标签/浮点（仅 false/true/null）。重复键、非法 UTF-8、非最短编码、未知字段拒绝。验证前复编码比对。

通用 CBOR 允许 int64/uint64；**业务整数字段一律限定 0..2^63-1**（与 Dart VM/MethodChannel 一致），负值或更大值 → `invalid_encoding`。字段域见 data-dictionary §9。

## 4. 信封

```text
SignedRequest = {
  protocol:"zclip/peer/1", op:tstr, requestId:bstr16,
  iat:uint, exp:uint, nonce:bstr16,
  sessionId?:bstr16, certChain?:[bstr],
  body:map, signature:bstr64
}
```

签名覆盖除 `signature` 外的全部字段（见 §2）。

## 5. 传输、分帧与分页

| 项 | 规则 |
|---|---|
| HTTPS | POST/PUT body 为单个规范 CBOR；`Content-Type: application/cbor` |
| 正文流 | `PUT /v1/blobs/{digest}` 为原始密文流，长度由 `X-ZClip-Length` 与流校验 |
| WS | **GET /v1/ws** + 标准 `Upgrade: websocket`；仅 binary frame；每帧一个 CBOR 消息 |
| 对象上限 | 非正文对象 ≤64KiB；深度 ≤8；容器 ≤1024 |
| 分页联合上限 | 每个 item ≤64KiB；每页序列化 ≤16MiB；pageSize ≤200；服务端在任一上限处截断并返回 nextCursor |
| 超时 | 读头 5s、请求 30s、上传空闲 60s；WS ping 30s / pong 10s |

## 6. 内容加密与封装

- 内容：`body = nonce24 || XChaCha20-Poly1305(contentKey, nonce, plaintext, aadC)`；`aadC = canonical({eventId, groupId, sourceMembershipId, sourceDeviceId, sourceSeq, createdAt})`。
- 封装：对每个目标生成一次性 X25519 密钥对；`shared = X25519(ephPriv, targetAgreementPublicKey)`；`wrapKey = HKDF-SHA256(shared, salt=eventId, info="zclip/peer/1/wrap"||targetMembershipId, L=32)`；`wrapped = ephPub32 || nonce24 || XChaCha20-Poly1305(wrapKey, nonce, contentKey, aadW)`；`aadW = canonical({eventId, groupId, sourceMembershipId, sourceDeviceId, targetMembershipId, ciphertextDigest})`。
- 接收方必须校验 ciphertext 长度 = 明文长度 + 16、AEAD tag、AAD；任一篡改拒绝。

## 7. 证书、身份与授权

```text
memberCert = {certId, groupId, membershipId, subjectDeviceId,
              subjectSigningKey:bstr32, subjectAgreementKey:bstr32,
              issuerCertId?, approvalRef?:bstr32, iat, exp, signature}
```

链 leaf→founder，深度 ≤16、整链 ≤16KiB；founder 证书由 groupRootKey 签名。服务端只验证呈现的链或独立 approval，不保存权威名单。`certRevocation = {certId?, membershipId?, iat, exp, issuerCertId, signature}`，同组有效持证者签名；收到即清缓存。

## 8. 成员记录（客户端持久化、服务端原样转递）

所有记录均为不可变；`opId` 仅幂等/定位，冲突规则见 data-dictionary §5。

```text
membershipAdd = {opId, groupId, membershipId, subjectDeviceId,
  subjectSigningKey, subjectAgreementKey, inviterMembershipId,
  approvalRefs:[bstr32], deps:[bstr32], iat, exp,
  inviterSignature:bstr64, subjectSignature:bstr64}
membershipApproval = {opId, groupId, targetAddDigest:bstr32,
  approverMembershipId, deps:[bstr32], iat, exp, signature}
membershipRemove = {opId, groupId, targetMembershipId,
  actorMembershipId, deps:[bstr32], iat, exp, signature}
membershipExit = {opId, groupId, membershipId, deps:[bstr32], iat, signature}
groupMerge = {opId, sourceGroupId, targetGroupId,
  memberSnapshotDigest:bstr32, deletionDigest:bstr32,
  initiatorMemberships:[bstr16,bstr16], deps:[bstr32], iat, exp,
  signatures:[bstr64,bstr64]}
```

签名覆盖各自记录去掉 signature(s) 后的规范字节；add 的 inviterSignature 覆盖 inviter 视角，subjectSignature 覆盖被邀请方接受。服务端不合并名单。

## 9. 端点

### 9.1 认证

| 操作 | 方法/路径 | 认证 | 请求 | 成功 | 错误 |
|---|---|---|---|---|---|
| auth.begin | POST /v1/auth/begin | 无（限流） | `{deviceId, signingPublicKey, agreementPublicKey, clientNonce, instancePassword}` | `{challengeId, nonce32, instanceId, instanceEpoch, issuedAt, expiresAt}` | auth_failed, rate_limited |
| auth.finish | POST /v1/auth/finish | 设备签名 | `{challengeId}` | `{sessionId, expiresAt}` | challenge_expired, auth_failed |

deviceId 必须等于 SHA-256(signingPublicKey)；密码仅 TLS body，不落日志/URL。

### 9.2 引导

`bootstrap.create` → `{sessionId, secret32, expiresAt}`；`join` `{sessionId, secret, deviceIdentity, identitySignature}`；`relay` `{sessionId, payload≤16KiB, senderDeviceId, seq}`；`complete` `{sessionId, evidence}`；`cancel` `{sessionId}`。确认前不签发证书、不返回路由、不枚举设备。

### 9.3 路由与信令

- `route.register {routeId, groupId, membershipId, certChain, expiresAt}` → `{registered, expiresAt}`
- `route.query {groupId, targetMembershipId, descriptor, descriptorSignature, sourceCertChain, targetCertChain}` → `{route:{targetDeviceId, targetMembershipId, endpointHint?}, expiresAt}`
- `signal.send {attemptId, peerDeviceId, peerMembershipId, payload≤16KiB, expiresAt≤60s, certChain}` → `{accepted}`
- `signal.poll {attemptId, cursor?}` → `{messages:[{seq,payload}], nextCursor?}`
- `signal.cancel {attemptId}` → `{canceled}`

### 9.4 TURN

`turn.credentials {certChain, requestedTtl≤600}` → `{username, credential, ttl, urls}`；coturn `use-auth-secret`，secret 只存服务端。

### 9.5 事件、上传、补收

```text
deliveryDescriptor = {eventId, groupId, sourceDeviceId, sourceMembershipId,
  sourceSeq, targets:[bstr16], signedEventExp, createdAt,
  ciphertextDigest:bstr32, ciphertextLength:uint,
  wrappedKeys:[{targetMembershipId:bstr16, wrappedKey:bstr}]}
```

- `event.admit {descriptor, descriptorSignature, sourceCertChain, targetCertChains:[chain]}` → `{uploadToken, stagingExpiresAt, status:"reserved"}`
- `PUT /v1/blobs/{digest}`（X-ZClip-Upload-Token）→ `{received, digest, length}`
- `event.complete {digest, length, uploadToken}` → `{durable, stagingExpiresAt}`
- `backfill.list {cursor?, pageSize?, certChain}` → `{items:[{descriptor, descriptorSignature, sourceCertChain, wrappedKey:bstr, stagingExpiresAt}], nextCursor?}`；接收端用自身 agreementKey 解 `wrappedKey`，再下载 blob 解密。
- `blob.download {digest, certChain}` → 原始密文流
- `receipt.submit {receipt, certChain}`，`receipt = {eventId, targetMembershipId, phase:"saved"|"written", iat, signature}`
- `event.cancel {cancel, certChain}`，`cancel = {eventId, sourceMembershipId, targetMembershipId, reason, iat, originalSignature?}`；转达时 `originalSignature` 必须存在且为来源签名。

`event.admit` 的幂等身份 `(groupId, sourceMembershipId, sourceSeq)`；同身份不同 eventId/描述 → `sequence_conflict`。

### 9.6 合并

`merge.migrate {mergeCredential, initiatorMemberships, certChains}` → `{migrated, migrationId}` 或 `migration_capacity_exceeded`；服务器只迁移远程路由/配额。

## 10. WebSocket 消息

握手：`GET /v1/ws` + `Upgrade: websocket`。认证后发送 `session.bind {sessionId, signature}`。

| type | 方向 | 字段 |
|---|---|---|
| delivery | S→C | `{descriptor, descriptorSignature, sourceCertChain, wrappedKey, stagingExpiresAt}` |
| receipt.forward | S→C | `{receipt}` |
| signal.relay | 双向 | `{attemptId, fromDeviceId, seq, payload}` |
| control.security | S→C | `{recordKind, recordBytes, recordSignature?}` |
| cancel.forward | S→C | `{cancel, originalSignature?}` |
| session.bind | C→S | `{sessionId, signature}` |

每帧 ≤64KiB；超限关闭 4400。

## 11. 错误

见 data-dictionary §8；安全失败不换通道。旧协议/未知版本 → `version_incompatible`，不建立会话。

## 12. 示例（JSON 表示；线上为规范 CBOR）

```json
{"protocol":"zclip/peer/1","op":"route.query","requestId":"<16B>","iat":1800000000,
 "exp":1800000060,"nonce":"<16B>","sessionId":"<16B>","certChain":["<cert-cbor-hex>"],
 "body":{"groupId":"<16B>","targetMembershipId":"<16B>","descriptor":{},
         "descriptorSignature":"<64B>","targetCertChain":["<cert-cbor-hex>"]},
 "signature":"<64B>"}
```

负例：缺少 certChain / 跨组 / 同 seq 不同 eventId / 篡改密文 → 对应错误码，均不改变任务状态。
