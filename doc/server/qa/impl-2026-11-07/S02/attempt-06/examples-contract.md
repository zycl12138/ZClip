# S02 attempt-06 合同示例（结构样本：确定值 / 字节表示 / 字段来源）

范围：S02.1/S02.2。本节提供**可解析的结构样本**（真实字段值、CBOR 字节长度、
字段来源、逐操作成功响应与稳定错误包）。签名/MAC 密码核验明确待 S02.3，本节不
承载实际密码向量。摘要一律 bstr32 完整 SHA-256（不迁就旧 16 字节实现）。

## 0. CBOR 定长编码引用（确定性）

| 类型 | 字节头（major+ai） | 载荷长度 |
|---|---|---|
| uint(1) | 0x01 | 1 |
| uint(300) | 0x19 0x012C | 3 |
| bstr16（16B 值） | 0x50 | 2 |
| bstr32（32B 值） | 0x58 0x20 | 34 |
| bstr64（64B 值） | 0x58 0x40 | 66 |
| tstr | 0x6x | 1+len |
| array≤23 | 0xax | 1 |
| map≤23 | 0xbx | 1 |
| true/false | 0xf5/0xf4 | 1 |

签名 key 序：按键的 CBOR 字节序排列（RFC8949 确定性键序），业务字段 0..2^63-1。

## 1. 首次加入（无因果循环可构造序列 —— CP-S02-01）

按从零未知对端的实际顺序逐条给出，含每个签名字段的取得时机、来源与验签键。

### 1.1 auth.finish → 实例认证会话
```
实例认证会话 sessionId = bstr16 (0x50 后 16B) —— 来自 auth.finish 响应。
作用域：本实例接入访问，不含组内容/路由/历史。
```

### 1.2 bootstrap.create（实例认证会话）
```
请求（SignedRequest）：
  op="bootstrap.create", requestId=bstr16, iat, exp, nonce=bstr16,
  sessionId=<实例认证会话>, body={expiresAt:uint(≤iat+600), certBundle?},
  signature (实例会话成员)
→ 响应 {bootstrapSessionId:bstr16, secret:bstr32, expiresAt:uint}
字段来源：bootstrapSessionId/secret 由服务端生成，secret 为一次性邀请定位材料。
```

### 1.3 bootstrap.join（加入方，JoinProof）
```
请求（SignedRequest，实例认证会话为前置）：
  body = {
    bootstrapSessionId: bstr16,
    secret: bstr32,
    joinProof: JoinProof{
      bootstrapSessionId:bstr16, inviterDeviceId:bstr32, inviterMembershipId:bstr16,
      subjectDeviceId:bstr32, subjectSigningKey:bstr32, subjectAgreementKey:bstr32,
      nonce:bstr16, iat:uint, exp:uint, signature:bstr64
    }
  }
签名来源：joinProof.signature 由加入方本人生成（kind=join-proof/role=subject，
验签公钥=joinProof.subjectSigningKey），只含此步已知的身份/会话/nonce/时间，
**无 addDigest**（此时尚无 add）。外层 SignedRequest.signature 用实例认证会话。
响应：{joined:bool, expiresAt:uint, peerDeviceId?bstr32}
负例：exp/iat 超限（joinProof iat/exp ≤300s）→ reject；payload.bootstrapSessionId≠
外层 bootstrapSessionId → access_denied；joinProof 签名者非声明 subjectDeviceId →
第三方注入 access_denied。
```

### 1.4 bootstrap.relay（交换加入材料）
```
payloadType=pair.hello {deviceIdentity, joinProof, nonce:bstr16, bootstrapSessionId}
payloadType=pair.proof {recordKind:"membershipAdd", recordBytes:<add 材料>, signature, bootstrapSessionId}
payloadType=pair.confirm {addDigest:bstr32, subjectSignature:bstr64, bootstrapSessionId}
字段来源：add 由双方经 relay 交换形成，此时双方都能计算 addDigest。
幂等：(bootstrapSessionId, senderDeviceId, seq)。
```

### 1.5 bootstrap.complete（双 PairConfirm）
```
body = {
  bootstrapSessionId:bstr16,
  inviterConfirm: PairConfirm{bootstrapSessionId, addDigest:bstr32,
                              subjectDeviceId:bstr32, subjectMembershipId:bstr16,
                              iat, exp, signature},      // inviter 成员签（kind=pair-confirm/role=subject）
  subjectConfirm: PairConfirm{同上 addDigest, subjectMembershipId, ...} // subject 加入方签
}
验：两条 addDigest 必须相等；subjectMembershipId 相同；缺任一方拒绝。
确认前不签发证书/路由/枚举；确认后该会话加入成员获得操作权限。
```

## 2. 逐操作结构样本（成功响应 + 稳定错误包）

统一错误包 `ErrorEnvelope = {code:tstr, retryable:bool, terminal:bool,
requestId:bstr16, message?tstr}`。以下给出每操作 success 字段与错误码。

| 操作 | 成功响应（字段） | 稳定错误码（全部列于 schemas operations[*].errors） |
|---|---|---|
| auth.begin | challengeId,bstr16;nonce,bstr32;instanceId,bstr16;instanceEpoch,uint;issuedAt;expiresAt | auth_failed,rate_limited,instance_not_ready,invalid_encoding |
| auth.finish | sessionId,bstr16;expiresAt;instanceId | challenge_expired,auth_failed,invalid_encoding |
| bootstrap.create | bootstrapSessionId,bstr16;secret,bstr32;expiresAt | access_denied,rate_limited,invalid_encoding |
| bootstrap.join | joined,bool;expiresAt,uint;peerDeviceId?bstr32 | session_expired,invalid_encoding,access_denied |
| bootstrap.relay | delivered,bool;seq,uint | access_denied,invalid_encoding,session_expired |
| bootstrap.complete | completed,bool;membershipId,bstr16 | session_expired,access_denied,invalid_encoding |
| bootstrap.cancel | canceled,bool | session_expired,access_denied |
| route.register | registered,bool;expiresAt | access_denied,cert_expired,invalid_encoding |
| route.query | route{targetDeviceId:bstr32,targetMembershipId:bstr16,endpointHint?tstr};expiresAt | access_denied,route_not_registered,invalid_encoding |
| route.remove | removed,bool | access_denied |
| signal.send | accepted,bool | access_denied,invalid_encoding,session_expired,signal_conflict |
| signal.poll | messages:[{seq:uint,payload:bstr}];nextCursor?bstr | access_denied |
| signal.cancel | canceled,bool | access_denied |
| turn.credentials | username:tstr;credential:tstr;ttl,uint;urls:[tstr] | rate_limited |
| event.admit | uploadToken:UploadToken;stagingExpiresAt,uint;status:enum(staging/durable) | sequence_conflict,quota_full,content_too_large,access_denied,invalid_encoding |
| blob.upload | received,bool;digest,bstr32;length,uint | invalid_token,content_too_large,event_staging_expired |
| event.complete | durable,bool;stagingExpiresAt | storage_unavailable,invalid_token,event_staging_expired |
| backfill.list | items:[BackfillItem];nextCursor?bstr | access_denied,invalid_encoding |
| blob.download | 密文流;length;digest | access_denied,event_expired |
| receipt.submit | accepted,bool;phase:enum(saved/written) | access_denied,event_terminated |
| event.cancel | canceled,bool;scope{sourceMembershipId,targetMembershipId} | access_denied,event_terminated,invalid_encoding |
| merge.migrate | migrated,bool;migrationId?bstr16 | migration_capacity_exceeded,access_denied,invalid_encoding |

## 3. 取消原签名人按 reason 分支（CP-S02-02 结构样本）

```
SignedCancel.reason = "source_cancel"   → originalSignerCertBundle 叶公钥 = sourceMembershipId 对应成员
SignedCancel.reason = "recipient_reject" → originalSignerCertBundle 叶公钥 = targetMembershipId 对应成员（只能拒收自己的目标任务）
```
两个 reason 各有：直接提交、合法转达、错误原签名人拒绝 三个结构样本（签名密码留 S02.3）。

## 4. 在线/暂存分轨（CP-S02-05 结构样本）

**轨道 O（在线）**：A→B 密文在线流。字节入口：来源经 `PUT /v1/blobs/{digest}`
（application/octet-stream，分块）把密文正文上传；服务端经 WS `control.body`
{groupId,eventId,frameIndex,bytes,last,digestSoFar} 把帧序列推给在线目标；目标
逐帧回 `control.ack{frameIndex}`。帧 ≤64KiB，未确认硬上限见 §9.4a。

**轨道 I（离线→暂存）**：B 离线时 `event.admit`(status=staging) → `blob.upload` 落
暂存（SHA-256(body)==digest 校验通过后）→ B 上线 `backfill.list` 取回 → `blob.download`
按目标任务拉取 → `receipt.submit`。暂存 `stagingExpiresAt = min(signedEventExp,
firstAdmittedAt+stagingRetention)`，清理 `signedEventExp+300s`。

## 5. 未包含

真实密码向量、三语言运行器更新、生产网络/存储实现——留 S02.3 及后续检查点，
不冒充与当前合同一致的通过证据。