# macOS 远程接口（zclip/peer/1）— S02 attempt-03 候选冻结

日期：2026-11-08。状态：候选，等待独立复审。只定义接口，不实施产品路径。合同源：`doc/server/schemas.json`；协议：`doc/server/protocol.md`；字段：`doc/server/data-dictionary.md`；逐行映射：`attempt-03/interface-map.csv`。现存入口：`macos_services.dart`、`NativeBridge.swift`、`DesktopService.swift`、`zclip_core`。拟新增以 `提案:` 标注。作者状态仅 submitted。

## 1. 分层与线程

| 层 | 职责 | 线程 |
|---|---|---|
| Dart 纯核心 | 成员状态机、事件绑定、路由、CBOR、回执验证 | 单 isolate |
| Swift 原生 | 私钥、签名、X25519、XChaCha20-Poly1305、WebRTC、v2 存储 | `remote.queue` 串行 IO；`crypto.queue` 并发≤4 |
| MacServices | 通道适配、错误映射 | 主线程调用 |
| MacController | 设置、状态、暂停、代理 | 主线程 |

**事件通道单一注册所有权（闭合 CR-S02-03.4）**：`EventChannel("zclip/events")` 已由 `NativeBridge`/`MacServices` 管理；本接口**复用现有单一注册与分发**，不新建第二个 handler、不覆盖已有流。`MacServices` 持有唯一 `StreamSubscription`，按 `type` 分发到 `RemoteEvent` 子类；`close()` 取消该订阅并释放计时器/Task；重复注册返回已有流而不重建。Swift 侧只把二进制帧推入既有 event sink，不自行注册。

## 2. DTO（Dart，提案）

```dart
class DeviceIdentity {
  final Uint8List deviceId, signingPublicKey, agreementPublicKey, signature;
  final int iat, exp;
}
class CertBundle {
  final Map<String, dynamic> rootCore;
  final List<Uint8List> chain;             // leaf→founder，非空
  final MembershipProofBundle? proofs;     // 普通成员证书必填
}
class MembershipProofBundle {
  final MembershipAdd add;
  final List<MembershipApproval> approvals;       // ≤4，原始记录
  final List<CertBundle> approverCertBundles;     // ≤4，与 approvals 同序
  final List<Uint8List>? depsTranscript;          // ≤16
}
class WrappedKey { final Uint8List targetMembershipId, wrappedKey; } // wrappedKey 固定 104B
class OriginContext {
  final Uint8List originGroupId; final Map<String, dynamic> originRootCore;
  final Map<String, dynamic> mergeCredential;
  final List<CertBundle> initiatorCertBundles;    // 长度 2
}
class DeliveryDescriptor {
  final Uint8List eventId, originGroupId, sourceDeviceId, sourceMembershipId,
      ciphertextDigest, signature;
  final int sourceSeq, signedEventExp, createdAt, ciphertextLength;
  final List<Uint8List> targets;                  // 1..15
  final List<WrappedKey> wrappedKeys;             // 数量 = targets
  final OriginContext? originContext;
}
class DeliveryEnvelope {
  final DeliveryDescriptor descriptor;
  final Uint8List descriptorSignature;
  final CertBundle sourceCertBundle;
  final List<CertBundle> targetCertBundles;
  final String? fileURL;                          // 已落盘密文文件路径，send 可传入
  final Uint8List? ciphertextReference;           // 或不落盘时的密文引用
}
class DeliveryResult {
  final Map<String, TargetPhase> perTarget;      // 键为十六进制 membershipId，按字节值相等
  final Uint8List uploadToken;
  final int stagingExpiresAt;
  final bool durable;
  final String? error;
}
class UploadOutcome { final bool received; final Uint8List digest; final int length; }
class BackfillItem {
  final DeliveryDescriptor descriptor; final Uint8List descriptorSignature;
  final CertBundle sourceCertBundle; final Uint8List wrappedKey; final int stagingExpiresAt;
}
class BackfillPage { final List<BackfillItem> items; final Uint8List? nextCursor; }
class RemoteSession {
  final Uint8List sessionId, instanceId; final int expiresAt, instanceEpoch;
  final Uint8List deviceId;
}
class TargetReceipt {
  final Uint8List opId, originGroupId, sourceDeviceId, sourceMembershipId,
      targetDeviceId, targetMembershipId, eventId, descriptorDigest,
      ciphertextDigest, signature;
  final String phase; final int iat, exp;
}
class CancelRequest {
  final Uint8List opId, originGroupId, eventId, descriptorDigest,
      sourceMembershipId, targetMembershipId, signature;
  final String reason; final int iat, exp;
}
class RelayStatement {
  final CancelRequest originalCancel; final Uint8List relayerDeviceId, relaySignature;
  final int relayIat, relayExp;
}
class ForwardedCancel {
  final RelayStatement statement;                 // 外层不签名
  final CertBundle originalSignerCertBundle;
  final CertBundle relayerCertBundle;
}
class MergeRequest {
  final Map<String, dynamic> mergeCredential;
  final List<Uint8List> initiatorMemberships;
  final List<CertBundle> initiatorCertBundles;
}
class MergeResult { final bool migrated; final Uint8List? migrationId; final String? error; }
class BootstrapResult {
  final Uint8List sessionId;                // create 与 join 均有（create=引导 bootstrapSessionId，join 同）
  final Uint8List? secret;                  // 仅 create 返回（属创建方）；join 无
  final Uint8List? peerDeviceId;            // 仅 join/relay 后可返回对端；未提供时缺省
  final int expiresAt;                      // create/join 成功响应均必填（CP-S02-06）：create/join 都返回 expiresAt
}
class JoinProof {
  final Uint8List bootstrapSessionId, inviterDeviceId, inviterMembershipId,
      subjectDeviceId, subjectSigningKey, subjectAgreementKey, nonce, signature;
  final int iat, exp;
}
class SignalMessage { final int seq; final Uint8List payload; }
// 注意：SignalSendRequest 也承载 seq（发起方递增序号），与 poll 返回的 messages[{seq}] 连通成同一转录；
// 请求输入必须含 seq，否则无法形成唯一幂等转录（CR-S02-03.1）。
sealed class RemoteEvent {}
class DeliveryEvent extends RemoteEvent { final BackfillItem item; }
class ReceiptEvent extends RemoteEvent { final TargetReceipt receipt; }
class SignalEvent extends RemoteEvent { final Uint8List attemptId, fromDeviceId; final int seq; final Uint8List payload; }
class SecurityEvent extends RemoteEvent {
  final String recordKind; final Uint8List recordBytes;
  final Uint8List? recordSignature;              // 可选，与 WS control.security 一致
}
class CancelEvent extends RemoteEvent { final CancelRequest? cancel; final ForwardedCancel? forwarded; }
```

**ID 相等**：`Uint8List` 作为键时按字节内容比较（内部转十六进制）；禁止对象身份比较。整数 0..2^63-1，禁止 double。`CertBundle` 现含 `proofs`；`ForwardedCancel` 承载完整 `RelayStatement` 与两条证书链；`DeliveryEnvelope` 现含 `fileURL`/密文引用，签名可传入。

## 3. Dart 接口

```dart
abstract interface class RemoteTransport {
  Future<RemoteSession> authenticate({
    required Uri address, required String password, required DeviceIdentity identity,
    required Uint8List requestId,
  });
  Future<DeliveryResult> send(DeliveryEnvelope envelope, {required Uint8List requestId});
  Future<UploadOutcome> upload({
    required Uint8List eventId, required Uint8List digest, required int length,
    required String fileURL, required Uint8List token, required Uint8List requestId,
  });
  Future<BackfillPage> backfill({
    required Uint8List targetMembershipId, Uint8List? cursor, int pageSize = 50,
    required Uint8List requestId,
  });
  Future<Uint8List> download({
    required Uint8List digest, required Uint8List eventId, required CertBundle certBundle,
    required Uint8List requestId,
  });
  Future<BootstrapResult> bootstrapCreate({required int expiresAt, CertBundle? certBundle, required Uint8List requestId});
  Future<BootstrapResult> bootstrapJoin({
    required Uint8List bootstrapSessionId, required Uint8List secret,
    required JoinProof joinProof, required Uint8List requestId,
  });
  Future<void> bootstrapRelay({
    required Uint8List bootstrapSessionId, required String payloadType,
    required Map<String, dynamic> payload, required Uint8List senderDeviceId,
    required int seq, required Uint8List requestId,
  });
  Future<void> bootstrapComplete({
    required Uint8List bootstrapSessionId, required Map<String, dynamic> inviterConfirm,
    required Map<String, dynamic> subjectConfirm, required Uint8List requestId,
  });
  Future<void> bootstrapCancel({required Uint8List bootstrapSessionId, required Uint8List requestId});
  Future<Map<String, dynamic>> route({
    required String op, required Map<String, dynamic> body, required Uint8List requestId,
  });
  Future<Map<String, dynamic>> signal({
    required String op, required Map<String, dynamic> body, required Uint8List requestId,
  });
  Future<void> submitReceipt(TargetReceipt receipt, {required Uint8List requestId});
  Future<void> cancel({CancelRequest? cancel, ForwardedCancel? forwarded, required Uint8List requestId});
  Future<MergeResult> migrate(MergeRequest request, {required Uint8List requestId});
  Future<Map<String, dynamic>> turn({required int ttl, required Uint8List requestId});
  Future<void> cancelRequest(Uint8List requestId);
  Future<void> close();
  Stream<RemoteEvent> get events;
}
```

成功语义：authenticate=已认证会话；send=已发送/已暂存且返回逐目标状态；upload=完整性校验通过；backfill=仅历史；download=授权核对后返回密文；bootstrapComplete=双方确认完成；submitReceipt=服务已接受；cancel=范围终止（不追回已交付）；migrate=远程迁移完成或明确拒绝；turn=短期凭据。

## 4. Swift 签名与通道

通道 `MethodChannel("zclip/remote")`、既有 `EventChannel("zclip/events")`；参数 `[String: Any]`，字节 `FlutterStandardTypedData`，整数 `NSNumber`（64 位），枚举 `String`；错误 `FlutterError(code:message:details:)`，details 不含正文/凭据。

```swift
func identity() throws -> [String: Any]
func sign(domain: String, role: String, payload: Data) throws -> Data   // role 必填
func verify(domain: String, role: String, payload: Data, publicKey: Data, signature: Data) -> Bool
func wrap(eventId: Data, originGroupId: Data, sourceDeviceId: Data, sourceMembershipId: Data,
          ciphertextDigest: Data, targets: [(membershipId: Data, agreementKey: Data)], contentKey: Data) throws -> [Data]
func open(eventId: Data, originGroupId: Data, sourceDeviceId: Data, sourceMembershipId: Data,
          targetMembershipId: Data, ciphertextDigest: Data, wrapped: Data) throws -> Data
func begin(address: String, password: String, identity: [String: Any], requestId: Data) async throws -> [String: Any]
func send(_ envelope: [String: Any], fileURL: String?, ciphertextReference: Data?, requestId: Data) async throws -> [String: Any]
func upload(eventId: Data, digest: Data, length: Int, fileURL: String, token: Data, requestId: Data) async throws -> [String: Any]
func backfill(targetMembershipId: Data, cursor: Data?, pageSize: Int, requestId: Data) async throws -> [String: Any]
func download(digest: Data, eventId: Data, certBundle: [String: Any], requestId: Data) async throws -> [String: Any]
func bootstrap(_ op: String, _ body: [String: Any], requestId: Data) async throws -> [String: Any]
func route(_ op: String, _ body: [String: Any], requestId: Data) async throws -> [String: Any]
func signal(_ op: String, _ body: [String: Any], requestId: Data) async throws -> [String: Any]
func receipt(_ receipt: [String: Any], requestId: Data) async throws
func cancel(_ request: [String: Any], requestId: Data) async throws
func migrate(_ request: [String: Any], requestId: Data) async throws -> [String: Any]
func turn(ttl: Int, requestId: Data) async throws -> [String: Any]
func cancelRequest(_ requestId: Data)
func close()
```

规则：
- 每个异步方法必须带 `requestId`；`cancelRequest` 以 requestId 取消并释放 Task；`close` 取消全部 Task、计时器与**单一事件订阅**。
- 队列：待处理调用 ≤64，上传 ≤4，下载 ≤2，backfill 串行；满额返回 `backpressure`（retryable=true），不排队无限增长。
- `wrap/open` 必须接收构造 AAD 的全部上下文（originGroupId、sourceDeviceId、sourceMembershipId、targetMembershipId、ciphertextDigest），缺一即 `invalid_encoding`。
- `send` 的密文来源：`fileURL` 指向已落盘的密文文件；`upload` 流式读取，完成后关闭文件句柄；`ciphertextReference` 用于不落盘引用。
- `sign` 的 `role` 为必填，与 protocol §2 的角色字节一致；不再有缺 role 的旧映射。

## 5. 方法表（逐行与 interface-map.csv 一致）

| 方法 | 参数 | 返回 | 错误 |
|---|---|---|---|
| remote.identity | — | identity | identity_unavailable |
| remote.sign | domain,role,payload | signature | crypto_failed |
| remote.verify | domain,role,payload,publicKey,signature | valid | crypto_failed |
| remote.wrap | event/group/source/targets/digest/contentKey | wrapped[] | crypto_failed |
| remote.open | 同上 + wrapped | contentKey | crypto_failed |
| remote.begin | address,password,identity,requestId | RemoteSession | auth_failed,version_incompatible,network |
| remote.send | envelope(fileURL/ciphertextReference),requestId | DeliveryResult(perTarget,uploadToken,stagingExpiresAt) | invalid_encoding,quota_full,backpressure |
| remote.upload | eventId,digest,length,fileURL,token,requestId | UploadOutcome(received,digest,length) | content_too_large,quota_full,invalid_token |
| remote.backfill | targetMembershipId,cursor,pageSize,requestId | BackfillPage(items,nextCursor) | access_denied,backpressure |
| remote.download | digest,eventId,certBundle,requestId | 密文流,length,digest | access_denied,event_expired |
| remote.bootstrap | op,body,requestId | BootstrapResult | session_expired,access_denied,invalid_encoding |
| remote.route | op,body,requestId | route 或 registered 或 removed | access_denied,route_not_registered,cert_expired |
| remote.signal | op,body,requestId | accepted 或 messages 或 canceled | access_denied,backpressure |
| remote.receipt | receipt,requestId | accepted,phase | access_denied,event_terminated |
| remote.cancel | request(SignedCancel 或 ForwardedCancel),requestId | canceled,scope | access_denied,event_terminated,invalid_encoding |
| remote.migrate | request,requestId | MergeResult | migration_capacity_exceeded,access_denied,invalid_encoding |
| remote.turn | ttl,requestId | username,credential,ttl,urls | rate_limited |
| remote.cancelRequest | requestId | — | — |
| remote.close | — | — | — |

## 5.5 与 schemas.json 冻结字段的逐项对应（CR-S02-03/04 闭合）

本小节把 remote-interface 与 `doc/server/schemas.json` 的 operations/dto/signing 逐项对齐，消除上一轮遗留的可选/可空混用、签名缺失与错绑：

- **signal.send 幂等与转录**：请求输入含 `seq`；幂等键 `(attemptId, sourceDeviceId, peerDeviceId, seq)`，**不含 payloadDigest**——同 seq 同源/同目标重复提交=幂等重试，payload 不同 → `signal_conflict` 拒绝（CP-06）。`signal` Dart/Swift 方法返回 `accepted`|`messages`|`canceled` 响应体 map；source 证明来自外层 SignedRequest.certBundle 且与记载来源成员一致，target 证明来自服务端登记的 peerMembershipId 成员/路由材料。
- **首次 join 无环（CP-01）**：`bootstrap.join` 用 `JoinProof`（只绑 `bootstrapSessionId/inviterDeviceId/inviterMembershipId/subjectDeviceId/subjectSigningKey/subjectAgreementKey/nonce/iat/exp`，kind=join-proof/role=subject，**无 addDigest**）。实例认证 `sessionId`（来自 auth.finish）与引导 `bootstrapSessionId`（来自 create）严格区分。顺序：auth → create → join(JoinProof) → relay 交换 add 材料 → 双方签 PairConfirm → complete(双 PairConfirm 同 addDigest 一致)。`BootstrapResult.expiresAt` 必填。
- **取消原签名人按 reason 分支（CP-02）**：`source_cancel` 匹配 `sourceMembershipId`，`recipient_reject` 匹配 `targetMembershipId`（只能拒收自己的目标任务）；`ForwardedCancel.originalSignerCertBundle` 叶公钥须与 reason 对应成员匹配，不符即错绑拒绝；relayer 仍用 relayerCertBundle 验 relaySignature。
- **UploadToken/cursor 可编码（CP-04/CP-06）**：`UploadToken{version,tokenId,eventId,digest,length,targetsDigest,sessionId,instanceEpoch,expiresAt,serverSignature}`，`serverSignature` 为 **32 字节 HMAC-SHA256 MAC**（客户端只原样带回、不验 MAC）；cursor=`BackfillCursor{version,groupId,targetMembershipId,filterDigest,serverSeq,pageIndex,instanceEpoch,exp,signature(32B HMAC)}`（见 data-dictionary §11）。
- **依赖材料分页（CP-03）**：`depsTranscript` 单包 ≤16 条为传输分页，超过时经 `DepsReq`/`DepsPage`（schemas.objects）按页取齐，`depsSeq` 单调去重、冲突页拒绝、缺页超时释放，截入累计历史预算。
- **在线/暂存分轨（CP-05）**：`event.admit` 返回 `targets:[TargetTrack]`（每目标 track∈online/staged，可混合 B在线/C离线）；轨道 O 经 WS `control.body`/`control.ack` 逐帧转递，轨道 I 经暂存→backfill→download→receipt；durable/target_saved/clipboard_written 不混同。S10 不把流式上传当在线转发。
- **可选/可空统一**：DTO 字段 `?` 表示“该键允许缺省”，读取时缺键与 null 等价处理；仅必须存在且非空才记必填。22 操作（+ 在线/WS 控制消息）的成功/失败请求响应由 schemas.json `operations`/`dto` 逐项给出，本节不再重复定义。

## 6. 状态与存储

`TargetPhase { pending, dispatching, retryable, serverStored, targetSaved, written, writeFailed, blockedSecurity, canceled, expired }`；`DeliveryResult.perTarget` 以十六进制 membershipId 为键（按字节值相等）。

| 记录 | 键 | 事务 |
|---|---|---|
| identity/v2 | 1 | 原子 |
| membership/{opId} | 1 | 单事务 |
| cert/{certId} | 1 | 可重建 |
| target/{eventId}/{membershipId} | 1 | 与回执同事务 |
| cursor/{membershipId} | 1 | 与保存同事务 |
| settings/remote | 1 | 密码存私有句柄 |

旧 v1 只读保留；旧端不读 v2；不支持时返回 `remote_unavailable`。

## 7. 与 22 操作的落点对照

| 操作族 | Dart | Swift | 通道/方法 | 协议落点 |
|---|---|---|---|---|
| auth.begin / auth.finish | authenticate | begin | remote.begin | protocol §9.1 |
| bootstrap.create/join/relay/complete/cancel | bootstrapCreate/Join/Relay/Complete/Cancel | bootstrap(op) | remote.bootstrap | protocol §9.2 |
| route.register/query/remove | route(op) | route(op) | remote.route | protocol §9.3 |
| signal.send/poll/cancel | signal(op) | signal(op) | remote.signal | protocol §9.3 |
| turn.credentials | turn | turn | remote.turn | protocol §9.3 |
| event.admit + blob.upload + event.complete | send + upload | send + upload | remote.send/remote.upload | protocol §9.4 |
| backfill.list | backfill | backfill | remote.backfill | protocol §9.4 |
| blob.download | download | download | remote.download | protocol §9.4 |
| receipt.submit | submitReceipt | receipt | remote.receipt | protocol §9.5 |
| event.cancel | cancel | cancel | remote.cancel | protocol §9.5 |
| merge.migrate | migrate | migrate | remote.migrate | protocol §9.6 |
| WS 事件 | events 流 | 既有 event sink | zclip/events 单一注册 | protocol §10 |

`zclip/events` 的分发类型：delivery→DeliveryEvent、receipt.forward→ReceiptEvent、signal.relay→SignalEvent、control.security→SecurityEvent、cancel.forward→CancelEvent（可承载完整 ForwardedCancel）。`session.bind` 不暴露为 UI 事件。

## 8. 未验证项（诚实标注，不自签 pass）

- 本检查点只冻结接口与隔离向量；真实 SQLite/网络/原生通道/双 macOS 系统联调留 S05/S09/S16 与后续验收环境。
- 当前仅有本机一台 Mac；双系统验收环境尚未准备，不能写成已通过。
- 产品代码本轮未改；以上 Dart/Swift 签名均为提案，不改变现有 `MacServices`/`NativeBridge` 的单一事件注册所有权。
