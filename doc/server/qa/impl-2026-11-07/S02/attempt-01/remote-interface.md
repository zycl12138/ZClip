# macOS 远程接口（zclip/peer/1）— S02 冻结稿候选

日期：2026-11-08。状态：候选。继承 S01 attempt-06；只定义接口，不实施产品路径。现存入口：`clients/macos/lib/platform/macos_services.dart`（`MacServices`/`MacController`）、`clients/macos/macos/Runner/NativeBridge.swift`、`clients/macos/macos/Runner/DesktopService.swift`、`packages/zclip_core/lib/src`（`SyncEngine`、`contracts.dart`）。拟新增以 `提案:` 标注。

## 1. 分层与线程

| 层 | 职责 | 线程/队列 | 禁止 |
|---|---|---|---|
| Dart 纯核心 | 成员状态机、事件绑定、路由决策、CBOR、回执验证 | 单 isolate；网络回调切回主 isolate | 依赖 Flutter/Go/Swift；持有私钥 |
| Swift 原生 | 私钥、签名、X25519、XChaCha、WebRTC、v2 存储 | `remote.queue`（串行 IO）与 `crypto.queue`（并发≤4） | 返回私钥；裁决成员 |
| MacServices | MethodChannel 适配、错误映射 | 主线程调用，原生后台执行 | 直接写库 |
| MacController | 设置、状态、暂停、命令代理 | 主线程 | 创建第二个 SyncEngine |

## 2. Dart DTO（`zclip_core`，提案）

```dart
/// 设备身份（不含私钥）。
class DeviceIdentity {
  final Uint8List deviceId;          // 32
  final Uint8List signingPublicKey;  // 32 Ed25519
  final Uint8List agreementPublicKey;// 32 X25519
}

/// 已认证会话。
class RemoteSession {
  final Uint8List sessionId; final DateTime expiresAt; final Uint8List instanceEpoch;
}

/// 投递描述；目标与封装在创建时冻结。
class DeliveryEnvelope {
  final Uint8List eventId, groupId, sourceDeviceId, sourceMembershipId, ciphertextDigest;
  final int sourceSeq, signedEventExp, createdAt, ciphertextLength;
  final List<Uint8List> targets;
  final List<WrappedKey> wrappedKeys; // targetMembershipId + wrappedKey
  final Uint8List descriptorSignature;
  final List<Uint8List> sourceCertChain;
}

/// 补收页；item 含接收方自身 wrappedKey。
class BackfillPage {
  final List<BackfillItem> items; final Uint8List? nextCursor;
}
class BackfillItem {
  final DeliveryEnvelope descriptor; final Uint8List wrappedKey; final int stagingExpiresAt;
}

/// 逐目标状态；不合并阶段。
enum TargetPhase { pending, dispatching, serverStored, targetSaved, written, writeFailed, blockedSecurity, canceled, expired }
class DeliveryResult { final Map<Uint8List, TargetPhase> perTarget; }
```

字段可空性：`nextCursor`、`endpointHint`、`approvalRef`、`issuerCertId` 可空；其余必填。所有整数为 0..2^63-1，禁止 double。

## 3. Dart 接口

```dart
abstract interface class RemoteTransport {
  Future<RemoteSession> authenticate({required Uri address, required String password, required DeviceIdentity identity});
  Future<DeliveryResult> send(DeliveryEnvelope envelope, {required Uint8List requestId});
  Future<BackfillPage> backfill({required Uint8List? cursor, int pageSize = 50});
  Future<void> submitReceipt(TargetReceipt receipt);
  Future<void> cancel(CancelRequest request, {required Uint8List requestId});
  Future<MergeResult> migrate(MergeRequest request);
  Future<void> cancelRequest(Uint8List requestId);   // 取消未完成调用
  Future<void> close();                              // 释放连接/订阅/计时器
  Stream<RemoteEvent> get events;                    // 有界背压
}
```

成功语义：`authenticate`=已认证会话（非成员资格）；`send`=已发送或服务已暂存（非目标已保存）；`backfill`=仅历史；`submitReceipt`=服务已接受回执；`cancel`=对应范围已终止（不追回已交付）。

## 4. Swift 实际签名与通道

通道：`MethodChannel("zclip/remote")`、`EventChannel("zclip/events")`。参数为 `[String: Any]`，字节为 `FlutterStandardTypedData`，整数为 `NSNumber`（64 位），枚举为 `String`。错误统一 `FlutterError(code:message:details:)`，`details` 不含正文/凭据。

```swift
func identity() throws -> [String: Any]                       // deviceId/signingPublicKey/agreementPublicKey
func sign(domain: String, payload: Data) throws -> Data
func verify(domain: String, payload: Data, publicKey: Data, signature: Data) -> Bool
func wrap(eventId: Data, targets: [(Data, Data)], contentKey: Data) throws -> [Data]
func open(eventId: Data, wrapped: Data, membershipId: Data) throws -> Data
func begin(address: String, password: String, identity: [String: Any]) async throws -> [String: Any]
func send(_ envelope: [String: Any], requestId: Data) async throws -> [String: Any]
func upload(eventId: Data, digest: Data, length: Int, fileURL: URL, token: Data) async throws -> [String: Any]
func backfill(cursor: Data?, pageSize: Int) async throws -> [String: Any]
func receipt(_ receipt: [String: Any]) async throws
func cancel(_ request: [String: Any]) async throws
func turn(ttl: Int) async throws -> [String: Any]
func cancelRequest(_ requestId: Data)
func close()
```

线程与取消：所有异步方法在 `remote.queue` 执行；`requestId` 映射到 `Task`，`cancelRequest` 取消并释放；关闭通道时取消全部 Task、计时器与订阅。并发：上传≤4、下载≤2、backfill 串行；超限排队，不丢弃已受理任务。

## 5. 方法表

| 方法 | 参数 | 返回 | 错误 | 成功含义 |
|---|---|---|---|---|
| remote.identity | — | identity | identity_unavailable | 仅公钥 |
| remote.sign | domain,payload | signature | crypto_failed | 签名由设备私钥生成 |
| remote.verify | domain,payload,publicKey,signature | valid | crypto_failed | 仅验证 |
| remote.wrap | eventId,targets,contentKey | wrapped[] | crypto_failed | 每目标一份 |
| remote.open | eventId,wrapped,membershipId | contentKey | crypto_failed | 仅内存 |
| remote.begin | address,password,identity | sessionId,expiresAt | auth_failed,network | 已认证 |
| remote.send | envelope,requestId | perTarget | invalid_encoding,quota_full | 已发送/已暂存 |
| remote.upload | eventId,digest,length,file,token | durable,stagingExpiresAt | content_too_large,quota_full | 服务持久接纳 |
| remote.backfill | cursor,pageSize | items,nextCursor | access_denied | 仅历史 |
| remote.receipt | receipt | — | access_denied | 已接受 |
| remote.cancel | request | — | access_denied | 范围终止 |
| remote.turn | ttl | username,credential,urls | rate_limited | 临时凭据 |
| remote.cancelRequest | requestId | — | — | 释放 |
| remote.close | — | — | — | 全部释放 |

## 6. MacServices / MacController

| 能力 | 入口 | 字段 | 成功含义 |
|---|---|---|---|
| 设置 | `MacController.request('settings', ...)` | address、password（只写不回显）、remoteEnabled | 已保存并重连；失败恢复 |
| 状态 | `MacServices` 事件 | auth、negotiating、path、perTarget | 仅观测阶段 |
| 暂停 | 现有开关 | paused | 内容停；安全消息继续 |
| 退出 | `NativeBridge.shutdown` | — | 释放全部；浮窗不建第二核心 |

## 7. 本地 v2 存储

| 记录 | 键 | 版本 | 事务 |
|---|---|---|---|
| 设备身份 | identity/v2 | 1 | 原子；失败保留旧 |
| 成员记录/认可/删除 | membership/{opId} | 1 | 单事务 |
| 证书链缓存 | cert/{certId} | 1 | 可重建 |
| 逐目标 | target/{eventId}/{membershipId} | 1 | 与回执同事务 |
| 水位 | cursor/{membershipId} | 1 | 与保存同事务 |
| 设置 | settings/remote | 1 | 密码存私有句柄 |

旧 v1 只读保留；旧端不读 v2。

## 8. 兼容与测试

新增能力通过可选接口注入；旧客户端不支持返回 `remote_unavailable`。测试映射见 `interface-map.csv`。
