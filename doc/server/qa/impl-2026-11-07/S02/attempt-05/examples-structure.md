# S02 attempt-05 合同预审示例（结构 / 唯一转录）

范围：仅 S02.1/S02.2 合同预审。本节示例覆盖**结构完整性与唯一转录**，
不包含真实签名/MAC 密码向量——签名类向量在合同预审通过后的 S02.3 再生成
并经独立标准库验证。**不复用** attempt-03 的 16 字节摘要旧向量。

摘要字段（`targetAddDigest`、`descriptorDigest`、`ciphertextDigest`、
`keyBindingDigest`、`digest`、`payloadDigest`、`addDigest` 等）一律为
**bstr32 完整 SHA-256**，不因旧实现而截断为 16（对照 CR-S02-04）。

## 1. 结构示例（确定性字段）

### 1.1 membershipGenesis（subject-only，内嵌 founderCert）

```
membershipGenesis = {
  opId: bstr16, groupId: bstr16, membershipId: bstr16,
  subjectDeviceId: bstr32, subjectSigningKey: bstr32, subjectAgreementKey: bstr32,
  rootCore: RootCore, founderCert: FounderCert,   // 内嵌首份 founderCert
  iat: uint, exp: uint, subjectSignature: bstr64   // 由创始设备 signingKey 生成
}
// 无 rootSignature（根私钥只签内嵌 founderCert；CR-S02-01 已闭合）
// subjectDeviceId = SHA-256(subjectSigningKey)
```

### 1.2 membershipAdd（本体无 approvals/approvalRefs/证明引用）

```
membershipAdd = {
  opId: bstr16, groupId: bstr16, membershipId: bstr16,
  subjectDeviceId: bstr32, subjectSigningKey: bstr32, subjectAgreementKey: bstr32,
  inviterMembershipId: bstr16, deps: [bstr32]≤16,
  iat: uint, exp: uint, inviterSignature: bstr64, subjectSignature: bstr64
}
// 引用图 addDigest ← approvalDigest 无环；deps 为单记录上限 ≤16
```

### 1.3 membershipApproval（targetAddDigest 为完整 bstr32）

```
membershipApproval = {
  opId: bstr16, groupId: bstr16, targetAddDigest: bstr32,   // 完整 SHA-256(unsigned add)
  approverMembershipId: bstr16, deps: [bstr32]≤16,
  iat: uint, exp: uint, signature: bstr64
}
```

### 1.4 certBundle + proofs（普通成员必须带；记录携带签名）

```
CertBundle = { rootCore, chain:[leaf..founderCert]≤16, proofs?:MembershipProofBundle }
MembershipProofBundle = {
  add: MembershipAdd,                // 携 inviterSignature/subjectSignature
  approvals: [MembershipApproval]≤4, // 每条携 signature
  approverCertBundles: [CertBundle]≤4, // 与 approvals 同序
  depsTranscript?: [已签名记录]≤16     // 供冷启动获取因果材料，路径上限
}
chain[0]=叶证书，末项=founderCert；普通成员证书必须带 proofs；创世证书可不带。
```

### 1.5 signedReceipt / signedCancel / forwardedCancel / routeQueryRequest

摘要字段均为 bstr32 完整 SHA-256；回执/取消时间域 `exp-iat ≤300s`。
`ForwardedCancel = {statement:RelayStatement, originalSignerCertBundle:CertBundle,
 relayerCertBundle:CertBundle}`；原签名人叶证书必须与原 cancel 的
 sourceMembershipId 对应，呈现证书签名人不符即错绑拒绝（CR-S02-02）。

```
originalCancel → 由 originalSignerCertBundle 中叶证书公钥验（不旁路 original_public_key）
relaySignature → 由 relayerCertBundle 中叶证书公钥验
```

## 2. 唯一初始转录示例

### 2.1 bootstrap.join → bootstrap.complete（同一 PairConfirm 转录）

`bootstrap.join.identitySignature` 覆盖 PairConfirm 全字段：

```
PairConfirm = { sessionId: bstr16, addDigest: bstr32, subjectDeviceId: bstr32,
                subjectMembershipId: bstr16, iat: uint, exp: uint,
                signature: bstr64 }        // kind=pair-confirm, role=subject
```

`identitySignature` 与 `bootstrap.complete.subjectConfirm` 逐字段一致，
同一会话内 inviter 就同一 addDigest 对 `inviterConfirm` 签名。两端会话锁定同
一个 PairConfirm 对象 → 唯一初始转录，防跨会话复用与第三方注入。

### 2.2 signal.send 幂等转录

`signal.send` 请求输入含 `seq`，幂等键为
`(attemptId, sourceDeviceId:bstr32, peerDeviceId:bstr32, seq, payloadDigest:bstr32)`。
`poll.messages[{seq,payload}]` 的 seq 与 send 输入的 seq 连通成同一转发转录；
离线不补收（非持久在线中转）。

## 3. 预算（S01 有界，单记录与闭包上限区分）

| 项 | 上限 |
|---|---|
| 单记录 deps | ≤16（每条 add/approval/remove 各自直接依赖） |
| 每组成员历史记录 | ≤4096 |
| 证书链深 / 整链 | ≤16 / ≤16KiB |
| 隔离记录 | ≤256 |
| CBOR 递归深度 / 容器元素 / 对象编码 | ≤8 / ≤1024 / ≤64KiB |
| depsTranscript 单 bundle | ≤16 条（路径承载上限，非单记录 deps 上限） |
| 依赖闭包展开深度 / 依赖记录集合总字节 | ≤8 / ≤64KiB |

不把单记录 deps 上限误作整个闭包总条数（CR-S02-01）。

## 4. 未包含（诚实标注）

- 真实 ed25519 签名 / X25519+HKDF+XChaCha20 密码向量：留 S02.3，按本冻结合同
  生成并经独立标准库验证。
- 三语言运行器：本轮未运行/未更新（按 attempt-04 review CR-S02-03 说明），
  不复制旧向量。
- 生产状态机 / 网络 / 存储：仍留后续检查点。