# S01 设计：服务端模块、信任边界与状态机

日期：2026-11-07。状态：候选设计，等待 S01 独立评审；本文件不冻结线格式，字段与字节以 S02 为准。

## 1. 依据与范围

- 业务与安全基准：`doc/architecture.md` 第 6 章；执行方案：`doc/server/implementation-plan.md` 第 4、6 节。
- 用户已确认：合并超额拒绝合并；不开放成员取消他人任务；实例密码配置+重启轮换。
- 本设计覆盖服务端模块依赖、macOS 原生/纯 Dart 边界、客户端最终验证与服务端逐操作校验的分工，以及故障恢复路径。

## 2. 组件与依赖

```mermaid
flowchart LR
  subgraph Client[macOS 客户端]
    UI[zclip_ui] --> MC[MacController]
    MC --> SE[SyncEngine / 成员状态机]
    MC --> NAT[NativeBridge / Swift]
    NAT --> CS[CryptoService]
    NAT --> NS[NetworkService / WebRTC]
    NAT --> ES[EncryptedStore v2]
  end
  subgraph Server[Go 模块化单体]
    HTTP[httpapi] --> AUTH[auth]
    AUTH --> SESS[session]
    SESS --> ROUTE[routing]
    SESS --> SIG[signaling]
    SESS --> RELAY[relay]
    SESS --> QUEUE[queue]
    QUEUE --> STOR[storage/sqlite + blobs]
    MAINT[maintenance] --> QUEUE
    MAINT --> STOR
  end
  Caddy[Caddy HTTPS/WSS] --> HTTP
  NAT -. 信令/中转 .-> Caddy
  NAT -. P2P 直连 .-> NAT
  TURN[coturn] -. relay 候选 .-> NAT
```

依赖方向：`httpapi → auth → session → {routing,signaling,relay,queue}`；`queue/relay → storage`；`maintenance` 只依赖 `queue/storage`。`membership` 包只承载服务端可验证的路由迁移与成员消息转递，不实现客户端名单裁决。

## 3. 信任边界

| 边界 | 服务端可验证 | 服务端不可据此声称 |
|---|---|---|
| 实例接入 | 设备持有私钥、请求签名、挑战未重放、实例密码正确 | 该设备属于任何组 |
| 路由登记/查询 | 精确 (groupId, deviceId, membershipId) 绑定与来源签名 | 组内最新成员名单 |
| 内容接纳 | 密文摘要、长度、目标集合与原签名一致 | 内容有效性、成员授权真假 |
| 目标回执 | 回执签名与绑定字段完整 | 已写入剪贴板 |
| 取消 | 原签名、精确范围、防重放 | 其他来源未传播任务已停止 |
| 合并 | 迁移凭证签名与范围 | 成员并集正确 |

客户端最终验证：成员证据闭包、对端身份、内容 AAD、回执签名、实时资格。服务端只在“具体操作 + 具体资源”层面校验。

## 4. 状态机

### 4.1 成员记录（客户端，纯内存先行）

```mermaid
stateDiagram-v2
  [*] --> Observed: 收到记录
  Observed --> Quarantined: 缺依赖/邀请人被移除/认可不足
  Observed --> Valid: 签名+因果+前置满足
  Quarantined --> Valid: 补齐依赖或存续成员补充认可
  Valid --> Removed: 精确 membershipId 的删除
  Removed --> [*]
```

规则：删除优先于同 ID 的新增；历史认可独立成立；相同记录集合按 operationId 排序求值，终态唯一。

### 4.2 逐目标投递（客户端视角）

```mermaid
stateDiagram-v2
  [*] --> pending
  pending --> sent: 通道接受
  sent --> server_stored: 服务暂存确认
  sent --> target_saved: 目标签名回执
  server_stored --> target_saved: 补收后回执
  pending --> canceled: 来源取消/收件人拒收
  server_stored --> canceled: 取消在清理前到达
  target_saved --> written: 剪贴板写入成功
  target_saved --> [*]: 仅历史
```

`server_stored` 不等于 `target_saved`；`written` 仅在本机实时资格成立时可达。

### 4.3 服务端队列对象

```mermaid
stateDiagram-v2
  [*] --> reserved: 预留配额
  reserved --> uploading: 开始写临时文件
  uploading --> durable: 校验长度/摘要并提交
  uploading --> failed: 断流/磁盘满/提交失败
  failed --> [*]: 释放预留
  durable --> reclaiming: 到期/取消/引用归零
  reclaiming --> [*]: 删除文件与元数据
```

`durable` 之前不返回持久暂存确认；`reclaiming` 需持有租约，避免与下载竞争。

## 5. 关键时序

### 5.1 首次远程配对（未同组）

```mermaid
sequenceDiagram
  participant A as 邀请方设备
  participant S as 服务端
  participant B as 被邀请设备
  A->>S: bootstrap.create（签名、有效期）
  S-->>A: sessionId + 一次性 secret
  A-->>B: 二维码/链接（含 secret）
  B->>S: bootstrap.join（secret、设备公钥）
  S-->>A: 转递 B 的握手材料
  A->>S: 配对证据（双方签名）
  S-->>B: 转递配对证据
  Note over A,B: 双方确认前仅握手，无内容/枚举
```

过期、取消、第三方注入、端点不匹配均由服务端拒绝；确认后会话作废。

### 5.2 多目标在线投递与暂存降级

```mermaid
sequenceDiagram
  participant Src as 来源
  participant Srv as 服务端
  participant B as 目标 B
  participant C as 目标 C
  Src->>Srv: 上传密文 + 不可变目标集合
  Srv-->>Src: durable 暂存确认（仅服务事实）
  Srv->>B: 转递密文
  B-->>Srv: 目标签名回执
  Srv-->>Src: 转递回执
  Src->>Src: 独立验签后标记 B 已保存
  Note over Src,C: C 离线时保持 server_stored，不掩盖 B 成功
```

### 5.3 补收

目标重连后按 `(targetMembershipId, sequence)` 稳定游标分页拉取；先保存历史，再发回执；补收不触发自动写入。

### 5.4 取消

来源签名取消 → 服务端校验事件与目标范围 → 标记 terminated 并停止后续转递；已交付内容如实标记不可撤回。

### 5.5 合并

双方签名合并凭证 → 服务端校验范围与目标组容量 → 不足则拒绝（用户已确认）→ 足够则原子迁移路由归属与配额，旧事件保留原组上下文与目标。

## 6. 故障与恢复

| 故障点 | 期望行为 | 验证节点 |
|---|---|---|
| 密文落盘后、DB 提交前中止 | 不可见投递；孤儿文件有界回收；预留恢复或释放 | S05/S11 crash-matrix |
| DB 提交后、响应前中止 | 任务可恢复；重复请求返回同一接纳结果 | S11/S12 |
| 上传断流/磁盘满/提交失败 | 不返回 durable；不吞数据；预留不泄漏 | S11 |
| 目标 ACK 丢失 | 重发返回既有有效回执，不重复执行 | S12 |
| 服务重启 | 会话失效需重认证；durable 任务与期限不变 | S07/S12 |
| 网络路径失败 | 网络失败可回退；安全失败阻断 | S16 |
| 取消与下载竞争 | 线性化点后不再新发；租约保护在读对象 | S13 |
| 旧备份恢复 | 隔离校验、重新核对授权；无法核实即终止 | S19 |

## 7. 存储模型概览

- 非权威路由、不可变事件描述、逐目标任务、密文引用、配额账本、回执、取消防重放、迁移版本。
- 不保存客户端完整历史与权威成员名单；不建立与业务无关的表。
- 详细 DDL、索引、查询预算与中断点恢复动作在 S05 交付。

## 8. macOS 边界

| 层 | 职责 | 明确不做 |
|---|---|---|
| Swift 原生 | 设备私钥、签名/验签、内容密钥封装、WebRTC、EncryptedStore v2、生命周期 | 不把私钥返回 Dart；不做成员裁决 |
| Dart 共享核心（纯 Dart） | 成员状态机、事件/目标绑定、逐目标路由决策、协议编解码 | 不引入 Flutter/Go/Swift 实现依赖 |
| MacController | 设置、状态映射、暂停、命令代理 | 不在浮窗创建第二个 SyncEngine |

新增能力接口只在 macOS 装配；旧端保持编译兼容。

## 9. 安全失败分类

| 分类 | 处理 |
|---|---|
| 版本不兼容 | 拒绝，提示升级，保留本机历史 |
| 实例/设备认证失败 | 限流、拒绝，不返回路由 |
| 访问拒绝 | 不泄露对象存在性 |
| 签名/AAD/授权校验失败 | 阻断，不回退到其他通道 |
| 网络超时 | 可按策略回退 |
| 限流/配额满/过期/幂等冲突 | 稳定错误码，任务状态不变 |

## 10. 移交 S02 的事项

1. 逐对象字段、签名域与 AAD 覆盖范围；
2. 端点、消息类型、错误码与幂等键；
3. Dart/Swift/方法通道精确签名与兼容策略；
4. Go/Dart/Swift 固定向量（含 Unicode、空值、边界整数、未知字段、篡改）。
