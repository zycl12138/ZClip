# ZClip Windows 协议与通道契约（W00 冻结）

本文件只记录从现有源码提取的协议、通道和存储契约，作为 Windows 实现依据。协议版本保持 **1**；Windows 不改变信任模型、字段、签名对象或消息类型。

来源：

- `packages/zclip_core/lib/src/models.dart`
- `packages/zclip_core/lib/src/contracts.dart`
- `packages/zclip_core/lib/src/sync_engine.dart`
- `packages/zclip_core/lib/src/trust_engine.dart`
- `packages/zclip_core/lib/src/delivery_engine.dart`
- `clients/macos/lib/platform/macos_services.dart`
- `clients/macos/macos/Runner/NativeBridge.swift`
- `clients/macos/native/Sources/ZClipNative/*.swift`

## 1. 桌面方法通道 `zclip/native`

Windows 主引擎使用同名通道；方法名、参数形状和返回值与 macOS 实现一致，并新增快捷键事务命令。

| 方法 | 参数 | 返回 |
|---|---|---|
| `initialize` | 无 | 空 |
| `store.get` | `collection,id` | 加密对象或空 |
| `store.list` | `collection,offset,limit,query` | 摘要数组；`history` 移除 `content` |
| `store.commit` | `mutations[]` | 空；单事务 |
| `crypto.identity` | 无 | `id,signingKey,exchangeKey,tlsPin` |
| `crypto.admin` | `groupId` | 管理公钥 Base64 |
| `crypto.sign` | `bytes` Base64、可选 `groupId` | 签名 Base64 |
| `crypto.verify` | `bytes,signature,publicKey` | 布尔 |
| `crypto.seal` | `header,headerBytes,plaintext,recipients` | 信封对象 |
| `crypto.open` | `envelope,sourceKey,ownId` | 明文字节 Base64 |
| `network.configure` | 身份、成员、组、配对窗口、启用状态、发现开关、阻断列表 | 空 |
| `network.connect` | `id,pairing` | 空 |
| `network.send` | `id,message` | 空 |
| `network.code` | `id,transcript` | 12 位核对码（四位一组） |
| `network.disconnect` | `id` | 空 |
| `network.stop` | 无 | 空 |
| `clipboard.capture` | `enabled,captureCurrent,capacity` | `{operation:{boot,count}}` |
| `clipboard.clock` | 无 | `{tick,changeCount,lastLocalTick}` |
| `clipboard.write` | `content,expectedChangeCount` | 真实布尔结果 |
| `clipboard.selectImage` | 无 | `{kind:'image',png}` 或空 |
| `desktop.apply` | 设置快照 | 能力快照 |
| `desktop.shortcut` | 快捷键对象 | 空（macOS 兼容路径） |
| `desktop.shortcut.prepare` | 快捷键对象 | `{ticket}` |
| `desktop.shortcut.commit` | `ticket` | 空 |
| `desktop.shortcut.rollback` | `ticket` | 空 |
| `desktop.appearancePreview` | `sessionId`、一个或两个通透度字段 | 空 |
| `desktop.appearancePreviewEnd` | `sessionId` | 空 |
| `desktop.action` | `action` 及动作参数 | 空 |
| `desktop.quit` | 无 | 空 |

错误使用 `PlatformException(code,message)`；Windows 固定错误码：

```text
storage          本机存储无法可靠保存
network          局域网连接暂不可用，内容保留在待发队列
captureIdentity  无法读取系统启动代次
invalid          数据格式、图片尺寸或大小不符合限制
security         安全校验或密钥访问失败
```

快捷键事务顺序固定：`prepare` 注册新组合且保留旧组合 → 保存设置 → `commit` 成功释放旧组合，或 `rollback` 撤销新组合。失败始终继续使用旧组合。

## 2. 事件通道 `zclip/events`

主引擎接收：

| `type` | 字段 | 含义 |
|---|---|---|
| `clipboard` | `tick,operation:{boot,count},reason:'startup'\|'change',content` | 一次已稳定读取的内容 |
| `error` | `message` | 不包含正文的受控提示 |
| `candidate` | `id,deviceId,name,pairing` | 未授权发现候选 |
| `candidateRemoved` | `id` | 候选失效 |
| `connected` | `id,pin` | TLS 已建立，`pin` 为对端证书 SHA-256 |
| `disconnected` | `id` | 连接关闭 |
| `message` | `id,message` | 一条完整协议帧 |
| `desktopCommand` | `name` | 原生入口触发的用户命令 |

事件只包含界面摘要或受控协议消息；不广播完整正文、私钥或解密缓存。启动阶段有界缓冲不超过 64 条，剪贴板和协议消息在无订阅者时不缓冲。

## 3. 窗口通道 `zclip/ui`

主引擎：

- `publish(state)`：发布主引擎已提交快照。
- 处理方法调用 `command({name,arguments})`：主窗口和浮窗的用户命令。

副引擎：

- `snapshot()`：取得当前快照并附加 `floatingVisible`。
- 接收 `state(snapshot)`、`focus()`、`visibility(bool)`。
- `command({name,arguments})` 转发到主引擎，保留真实错误。

副引擎不初始化数据库、私钥、剪贴板、网络或第二个 `SyncEngine`。销毁时解除方法处理闭包并丢弃快照。

## 4. 局域网发现与连接

- DNS-SD 类型：`_zclip._tcp` / `_zclip._tcp.local`。
- 服务名：设备标识。
- TXT：`id`、`name`、`pair`（`1`/`0`）、`version=1`。
- 首次连接超时 5 秒；最大 16 个会话。
- 普通网络失败退避上限序列约 1、2、4、8、16、30 秒并抖动；安全错误阻断且不进入普通重试。
- 只能接受已批准成员的 TLS 证书指纹；未知证书仅在管理员限时配对窗口或用户主动加入的本次连接中允许完成握手，之后仍由核心拒绝未授权业务消息。
- TLS 最低版本 1.3；使用双端证书。证书固定值为 DER 证书 SHA-256 小写十六进制。
- 配对核对码：

```text
exporter label = EXPORTER-ZClip-pairing-v1
exporter length = 32
code = SHA256(exporter || transcript) 前 12 位十六进制（大写，四位一组）
```

`transcript` 为双方 `hello` 按设备标识排序后的稳定 JSON 字节。

## 5. 帧与消息

- 4 字节大端无符号长度；单帧最多 48MiB；接收块最多 64KiB。
- 长度为零、超限或累积缓冲超限即断开；安全错误不重试。
- JSON 对象使用统一规范编码：键按 UTF-8 字节字典序稳定排列、无空白、不转义 `/`、非 ASCII 保留原始 UTF-8、拒绝浮点数。

消息类型：`hello`、`pairConfirm`、`grant`、`membership`、`probe`、`probeReply`、`content`、`receipt`。

`hello` 体：`{version:1,device,nonce,groupId,adminKey,capabilities?}`，由设备签名私钥签名；新端声明 `capabilities:["notAcceptedReceipt","canonicalEnvelope"]`，分别协商可验证永久拒收回执能力与统一规范多目标信封验签能力，对未声明该字段的旧端保持向后兼容。

`hello.device`：`{id,name,signingKey,exchangeKey,tlsPin}`。

`content.delivery`：`{eventId,target,phase:'live'|'backfill',senderNonce,receiverNonce}`，由发送方设备签名。

事件头：`version,id,groupId,source,sequence,created,expires,tick,targets`。

回执体：`{eventId,sequence,groupId,source,target,status,historyOnly,expires}`，由接收方设备签名。`status` 为 `received`、`written`、`writeFailed` 或 `notAccepted`；仅当对端握手声明 `notAcceptedReceipt` 且已认证内容因超出本机单条/历史容量上限被永久拒收时，接收方才签发并持久化 `notAccepted` 回执并推进防重放水位，避免队头阻塞且不误报成功；对旧端不回传 `notAccepted`。

配对签发顺序：双方确认核对码后，管理端按单笔串行方式签发（同时仅允许一笔未决 `grant` 在途），先持久化已签发版本号 `meta|groupRevision`（旧存储无该键时自动兼容回退到 `group.revision`）再发送 `grant`，待加入方核验落盘并回传与该签名快照逐字节一致的 `membership` 后才落盘成员变更、广播给其他有效成员并继续推进下一笔排队配对；发送或回包中断可在基础版本未变更且配对未过期时安全恢复，成员撤销、关闭配对窗口或超期会立即作废并清理失效挂起会话，未完成授权前拒绝业务消息。

任务状态：`pending`、`received`、`written`、`writeFailed`、`expired`、`revoked`、`notAccepted`；`phase` 为 `live|backfill`。

## 6. 应用层加密布局

- 设备签名：Ed25519，原始 32 字节公钥、64 字节签名，Base64 传输。
- 设备交换：X25519，原始 32 字节公私钥。
- 内容密钥：每次事件随机 32 字节。
- 正文：ChaCha20-Poly1305，nonce 12 字节 + 密文 + tag 16 字节；AAD 为事件头稳定 JSON 字节。
- 临时 X25519 身份：每次 `seal` 独立生成。
- 逐目标封装密钥：
  `HKDF-SHA256(sharedSecret, salt=headerBytes, info="zclip.wrap.v1.<targetId>", 32)`。
- 封装内容密钥的 AAD：`headerBytes || targetId UTF-8`。
- 信封：`header,headerBytes,body,ephemeral,keys,signature`；签名为设备私钥对移除 `signature` 后统一规范 JSON（键按 UTF-8 字节字典序）的 Ed25519 签名。
- 历史队列与旧端兼容：两端新建 `seal` 统一按 UTF-8 字节字典序编码签名（macOS 仅在签名路径使用 `canonicalEncode`，普通存储与网络帧维持原生 Foundation 编码开销）；`open` 先按统一规范字节验签，仅当主验签失败且信封严格为已知五字段结构（`body,ephemeral,header,headerBytes,keys`）时，再按旧版 macOS `JSONSerialization.sortedKeys` 的精确字节（macOS 直接复用 Foundation，Windows 按精确兼容比较复现，覆盖超 `UInt64` 长数字串键）执行一次 Ed25519 验签，严禁绕过签名校验或放宽结构限制。
- 旧版接收端多目标兼容边界：多目标投递始终只 `seal` 一次并只持久化一份共享载荷信封（保留完整 `header.targets`、`headerBytes`、`body`、`ephemeral` 与各目标 `keys`，不按人数复制存储、不落盘额外能力缓存）。仅在向已认证会话投递时依据本次已签名 `hello.capabilities` 动态判定：对声明 `canonicalEnvelope` 的新端直接发送存储信封；对未声明该能力的旧端且信封含多个 `keys` 时，先校验六字段结构、来源、事件、序号、目标与 `headerBytes` 绑定，并用本机 `signingKey` 对原完整信封执行设备签名验签（先验统一规范字节，仅当失败且 `keys` 顺序在旧版 Apple 数字排序下确实不同时才分配并复验一次精确旧五字段字节，任一失败即安全阻断，绝不重签、不发送也不降级为普通网络重试），验证通过后再投影仅含该目标自身 `keys` 条目的单键版本并执行设备签名（保留原 `header`/`headerBytes`/`body`/`ephemeral`），消除旧版 macOS `sortedKeys` 多键排序分歧，不降低加密与验签强度。
- 设备标识：`SHA256(Ed25519 public raw)` 的十六进制前 32 字符。
- `tlsPin`：DER 证书 SHA-256 小写十六进制。

Windows OpenSSL 实现必须与上述字节布局完全一致，并通过与 macOS 生成的双向测试向量。

## 7. 本机密钥与存储

数据目录：

```text
%LOCALAPPDATA%\ZClip\Local-v1\
  Secrets\
  zclip.sqlite3
  zclip.sqlite3-wal
  zclip.sqlite3-shm
```

密钥文件名：`SHA256(用途名称 UTF-8)` 十六进制。用途：`device.sign`、`device.exchange`、`tls.key`、`tls.certificate`、`local.database`、`admin.<groupId>`。

密钥文件格式与 macOS 一致：

```json
{"version":1,"name":"local.database","bytes":"<Base64>"}
```

文件必须私有创建、拒绝覆盖、拒绝符号链接/重解析点、单硬链接、常规文件，最大 32KiB。目录和文件保护 DACL 明确授权当前用户与 SYSTEM。已有数据库缺少身份或保护密钥时失败关闭，不生成替代身份。

SQLite 仅业务表：

```sql
CREATE TABLE records (
  collection TEXT NOT NULL,
  id TEXT NOT NULL,
  created INTEGER NOT NULL,
  value BLOB NOT NULL,
  PRIMARY KEY(collection,id)
);
CREATE INDEX records_order ON records(collection,created DESC,id);
```

集合：`history`、`tasks`、`envelopes`、`meta`、`watermarks`、`receipts`。值使用 ChaCha20-Poly1305，AAD `zclip.local.v1|<collection>|<id>`。事务前完成 JSON 序列化和加密，事务内只做参数化写入；事务中不进行网络、图片转换或密码计算。

## 8. 容量

| 项目 | 默认值 | 硬上限 |
|---|---|---|
| 历史 | 30 天 / 5000 条 / 1GiB | - |
| 待发 | 7 天 / 1000 事件 / 512MiB | - |
| 文本 | 1MiB | 4MiB |
| PNG | 20MiB | 24MiB |
| 图片像素 | 边长 32768、总像素一亿 | - |
| 协议单帧 | 48MiB | - |
| 收发块 | 64KiB | - |

## 9. Windows 特有冻结值

- 默认快捷键：`Ctrl+Shift+V`。
- 主窗口默认 1280×720 DIP；最小 800×600 DIP；工作区不足时按实际工作区裁剪。
- 浮窗默认 380×510 DIP；宽 300–560、高 300–760 DIP。
- 导航展开 206 DIP、收起 66 DIP。
- 普通窗口强制 16 DIP 圆角。
- 系统材质仅使用公开 DWM 接口并在 Windows 11 Build 22621 起运行时检测；不支持时回退不透明背景，不伪造材质。
