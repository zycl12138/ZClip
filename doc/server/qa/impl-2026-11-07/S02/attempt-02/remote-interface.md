# macOS 远程接口（zclip/peer/1）— S02 attempt-02 候选冻结

日期：2026-11-08。只定义接口，不实施产品路径。现存入口：`macos_services.dart`、`NativeBridge.swift`、`DesktopService.swift`、`zclip_core`。拟新增以 `提案:` 标注。

## 1. 分层与线程

| 层 | 职责 | 线程 |
|---|---|---|
| Dart 纯核心 | 成员状态机、事件绑定、路由、CBOR、回执验证 | 单 isolate |
| Swift 原生 | 私钥、签名、X25519、XChaCha、WebRTC、v2 存储 | `remote.queue` 串行 IO；`crypto.queue` 并发≤4 |
| MacServices | 通道适配、错误映射 | 主线程调用 |
| MacController | 设置、状态、暂停、代理 | 主线程 |

## 2. DTO（Dart，提案）

```dart
class DeviceIdentity { final Uint8List deviceId, signingPublicKey, agreementPublicKey; final int iat, exp; final Uint8List signature; }
class CertBundle { final Map<String, dynamic> rootCore; final List<Uint8List> chain; }
class WrappedKey { final Uint8List targetMembershipId, wrappedKey; }
class DeliveryDescriptor {
  final Uint8List eventId, originGroupId, sourceDeviceId, sourceMembershipId, ciphertextDigest;
  final int sourceSeq, signedEventExp, createdAt, ciphertextLength;
  final List<Uint8List> targets; final List<WrappedKey> wrappedKeys;
  final Map<String, dynamic>? originContext;
}
class DeliveryEnvelope { final DeliveryDescriptor descriptor; final Uint8List descriptorSignature; final CertBundle sourceCertBundle; final List<CertBundle> targetCertBundles; }
class BackfillItem { final DeliveryDescriptor descriptor; final Uint8List descriptorSignature; final CertBundle sourceCertBundle; final Uint8List wrappedKey; final int stagingExpiresAt; }
class BackfillPage { final List<BackfillItem> items; final Uint8List? nextCursor; }
class TargetReceipt {
  final Uint8List opId, originGroupId, sourceDeviceId, sourceMembershipId, targetDeviceId, targetMembershipId,
      eventId, descriptorDigest, ciphertextDigest, signature; final String phase; final int iat, exp;
}
class CancelRequest {
  final Uint8List opId, originGroupId, eventId, descriptorDigest, sourceMembershipId, targetMembershipId;
  final String reason; final int iat, exp; final Uint8List signature;
}
class ForwardedCancel { final CancelRequest originalCancel; final CertBundle originalSignerCertBundle; final Uint8List relayerDeviceId, relaySignature; final CertBundle relayerCertBundle; final int relayIat, relayExp; }
class MergeRequest { final Map<String, dynamic> mergeCredential; final List<Uint8List> initiatorMemberships; final List<CertBundle> initiatorCertBundles; }
class MergeResult { final bool migrated; final Uint8List? migrationId; final String? error; }
sealed class RemoteEvent {}
class DeliveryEvent extends RemoteEvent { final BackfillItem item; }
class ReceiptEvent extends RemoteEvent { final TargetReceipt receipt; }
class SignalEvent extends RemoteEvent { final Uint8List attemptId, fromDeviceId; final int seq; final Uint8List payload; }
class SecurityEvent extends RemoteEvent { final String recordKind; final Uint8List recordBytes, recordSignature; }
class CancelEvent extends RemoteEvent { final CancelRequest cancel; }
```

ID 相等：`Uint8List` 作为键时按字节内容比较（内部转十六进制）；禁止对象身份比较。整数 0..2^63-1，禁止 double。

## 3. Dart 接口

```dart
abstract interface class RemoteTransport {
  Future<RemoteSession> authenticate({required Uri address, required String password, required DeviceIdentity identity, required Uint8List requestId});
  Future<DeliveryResult> send(DeliveryEnvelope envelope, {required Uint8List requestId});
  Future<BackfillPage> backfill({required Uint8List targetMembershipId, Uint8List? cursor, int pageSize = 50, required Uint8List requestId});
  Future<void> submitReceipt(TargetReceipt receipt, {required Uint8List requestId});
  Future<void> cancel({CancelRequest? cancel, ForwardedCancel? forwarded, required Uint8List requestId});
  Future<MergeResult> migrate(MergeRequest request, {required Uint8List requestId});
  Future<void> cancelRequest(Uint8List requestId);
  Future<void> close();
  Stream<RemoteEvent> get events;
}
```

成功语义：authenticate=已认证会话；send=已发送/已暂存；backfill=仅历史；submitReceipt=服务已接受；cancel=范围终止（不追回已交付）；migrate=远程迁移完成或明确拒绝。

## 4. Swift 签名与通道

通道 `MethodChannel("zclip/remote")`、`EventChannel("zclip/events")`；参数 `[String: Any]`，字节 `FlutterStandardTypedData`，整数 `NSNumber`（64 位），枚举 `String`；错误 `FlutterError(code:message:details:)`，details 不含正文/凭据。

```swift
func identity() throws -> [String: Any]
func sign(domain: String, role: String, payload: Data) throws -> Data
func verify(domain: String, role: String, payload: Data, publicKey: Data, signature: Data) -> Bool
func wrap(eventId: Data, originGroupId: Data, sourceDeviceId: Data, sourceMembershipId: Data,
          ciphertextDigest: Data, targets: [(membershipId: Data, agreementKey: Data)], contentKey: Data) throws -> [Data]
func open(eventId: Data, originGroupId: Data, sourceDeviceId: Data, sourceMembershipId: Data,
          targetMembershipId: Data, ciphertextDigest: Data, wrapped: Data) throws -> Data
func begin(address: String, password: String, identity: [String: Any], requestId: Data) async throws -> [String: Any]
func send(_ envelope: [String: Any], requestId: Data) async throws -> [String: Any]
func upload(eventId: Data, digest: Data, length: Int, fileURL: URL, token: Data, requestId: Data) async throws -> [String: Any]
func backfill(targetMembershipId: Data, cursor: Data?, pageSize: Int, requestId: Data) async throws -> [String: Any]
func receipt(_ receipt: [String: Any], requestId: Data) async throws
func cancel(_ request: [String: Any], requestId: Data) async throws
func turn(ttl: Int, requestId: Data) async throws -> [String: Any]
func cancelRequest(_ requestId: Data)
func close()
```

规则：
- 每个异步方法必须带 `requestId`；`cancelRequest` 以 requestId 取消并释放 Task；`close` 取消全部 Task、计时器、订阅。
- 队列：待处理调用 ≤64，上传 ≤4，下载 ≤2，backfill 串行；满额返回 `backpressure`（retryable=true），不排队无限增长。
- `wrap/open` 必须接收构造 AAD 的全部上下文（originGroupId、sourceDeviceId、sourceMembershipId、targetMembershipId、ciphertextDigest），缺一即 `invalid_encoding`。
- `send` 的密文来源：`fileURL` 指向已落盘的密文文件；`upload` 流式读取，完成后关闭文件句柄。

## 5. 方法表

| 方法 | 参数 | 返回 | 错误 |
|---|---|---|---|
| remote.identity | — | identity | identity_unavailable |
| remote.sign | domain,role,payload | signature | crypto_failed |
| remote.verify | domain,role,payload,publicKey,signature | valid | crypto_failed |
| remote.wrap | event/group/source/targets/digest/contentKey | wrapped[] | crypto_failed |
| remote.open | 同上 + wrapped | contentKey | crypto_failed |
| remote.begin | address,password,identity,requestId | sessionId,expiresAt | auth_failed,network |
| remote.send | envelope,requestId | perTarget | invalid_encoding,quota_full,backpressure |
| remote.upload | eventId,digest,length,fileURL,token,requestId | durable,stagingExpiresAt | content_too_large,quota_full |
| remote.backfill | targetMembershipId,cursor,pageSize,requestId | items,nextCursor | access_denied,backpressure |
| remote.receipt | receipt,requestId | — | access_denied |
| remote.cancel | request,requestId | — | access_denied,event_terminated |
| remote.turn | ttl,requestId | username,credential,urls | rate_limited |
| remote.cancelRequest | requestId | — | — |
| remote.close | — | — | — |

## 6. 状态与存储

`TargetPhase { pending, dispatching, retryable, serverStored, targetSaved, written, writeFailed, blockedSecurity, canceled, expired }`；`DeliveryResult.perTarget` 以十六进制 membershipId 为键。

| 记录 | 键 | 事务 |
|---|---|---|
| identity/v2 | 1 | 原子 |
| membership/{opId} | 1 | 单事务 |
| cert/{certId} | 1 | 可重建 |
| target/{eventId}/{membershipId} | 1 | 与回执同事务 |
| cursor/{membershipId} | 1 | 与保存同事务 |
| settings/remote | 1 | 密码存私有句柄 |

旧 v1 只读保留；旧端不读 v2；不支持时返回 `remote_unavailable`。
