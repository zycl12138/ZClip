# S01 设计（attempt-02）：模块、信任边界、确定性授权与状态守卫

日期：2026-11-07。状态：候选设计，等待 S01 复审；线格式与字段仍由 S02 冻结。
本文件相对路径以本检查点目录为基准；跨检查点引用显式写 `../S00/...`。

## 1. 依据与范围

- 业务与安全基准：`doc/architecture.md` 第 6 章；执行方案第 4、6 节。
- 本轮用户答复：服务端验收环境 2 vCPU/2GiB；合并只在远程迁移层受限；不开放成员取消他人任务；密码配置+重启轮换。
- 覆盖：组件依赖、信任边界、D02 求值算法、投递/共享对象状态守卫、合并两层时序、回滚状态、资源边界。

## 2. 组件与部署拓扑

```mermaid
flowchart LR
  subgraph Client[macOS 客户端]
    UI[zclip_ui] --> MC[MacController]
    MC --> SE[SyncEngine / 成员状态机]
    MC --> NAT[NativeBridge / Swift]
    NAT --> CS[CryptoService]
    NAT --> NS[NetworkService / libdatachannel]
    NAT --> ES[EncryptedStore v2]
  end
  subgraph Net[内部 Compose 网络]
    Caddy[Caddy :443] --> Go[Go :8080 0.0.0.0 容器内]
    Go --> DB[(SQLite WAL)]
    Go --> Blobs[(密文文件)]
  end
  Internet[客户端] -- HTTPS/WSS 443 --> Caddy
  NAT -. P2P 直连 .-> NAT
  NAT -. TURN 3478 / relay 49160-49360 .-> TURN[coturn]
```

- Go 在容器内部接口监听 `0.0.0.0:8080`，只加入内部网络，不发布宿主端口；Caddy 通过服务名访问。
- 公网入口仅 443/tcp；TURN 端口单独列出，不与“仅 443”混写。
- SQLite 与 blob 不暴露任何端口。

依赖方向：`httpapi → auth → session → {routing,signaling,relay,queue}`；`queue/relay → storage`；`maintenance → queue/storage`。`membership` 只做路由迁移与原始签名转递，不裁决名单。

## 3. 信任边界与访问授权

### 3.1 边界

| 边界 | 服务端可验证 | 不可据此声称 |
|---|---|---|
| 实例接入 | 设备持有私钥、挑战未重放、实例密码正确 | 该设备属于任何组 |
| 关系授权 | 呈现的成员证书链签名、组根、有效期、主体绑定 | 全组最新成员名单 |
| 路由 | 证书链 + 精确目标描述 + 目标链 | 组成员资格真实有效 |
| 内容接纳 | 密文摘要/长度/目标集合与原签名一致 | 内容有效或收件人可解密 |
| 回执 | 目标链 + 事件绑定签名 | 已写入剪贴板 |
| 取消 | 原签名、精确范围、防重放 | 其他来源任务已停止 |
| 迁移 | 双方组根签名 + 容量 | 成员并集正确 |

### 3.2 成员凭证链

```text
groupRoot: 创始设备自签名；groupId = SHA-256(groupRoot bytes)[0:16]
memberCert: 由持证成员签发
  certId, groupId, membershipId, subjectDeviceId, subjectPublicKey,
  issuerCertId, iat, exp(≤90d), signature
验证: 链到 groupRoot、groupId 一致、主体与会话主体一致、有效期、吊销缓存、链深≤16、链字节≤16KiB
```

- 服务端只验证“呈现的证据”，不保存权威成员名单；验证结果按链摘要做有界缓存。
- `certRevocation` 由同组有效持证者签发，服务端记录到证书最长有效期；未收到吊销不表示成员有效。
- 未同组配对使用一次性引导会话（TTL 10 分钟），只允许握手，不签发证书、不提供路由、不枚举设备。
- 反例闭合：X 有合法实例会话、自己的设备密钥、知道 B 的 groupId/membershipId，并自签投递描述——X 无法出示 B 所在组的有效证书链，也自造不出同一 groupId 的组根，因此登记/查询/上传/下载/回执/取消/迁移全部拒绝。

### 3.3 逐操作允许/拒绝

见 `authorization-matrix.csv`。统一规则：缺链、链无效、跨组、过期/吊销、会话主体与证书主体不符 → 拒绝；不因“知道 groupId/membershipId”或“持有实例密码”放行。

## 4. D02 确定性授权求值

### 4.1 求值伪代码

```text
evaluate(records):
  # 1. 结构校验与去重
  for r in records: reject if schema/size/signature-format invalid
  group by opId:
    - identical bytes -> one record
    - different bytes -> all variants quarantined(conflict), never selected by opId
  # 2. 依赖图
  edges r -> deps; missing dep -> r pending; cycle -> all members quarantined(cycle)
  # 3. 拓扑求值（就绪集合按记录摘要升序，不用 opId）
  state = {active: {}, removed: {}, quarantine: {}}
  for r in topo_order:
    cut = state computed from closure(r.deps)   # 因果切面，不是当前累积状态
    validate(r, cut):
      add:      sig_ok and (inviter_active(cut) or exists valid approval(a, cut_a))
      approval: sig_ok and approver_active(cut) and target_add_digest present
      remove:   sig_ok and actor_active(cut)
      merge:    both roots sign and contexts consistent
  # 4. 终态折叠
  active = {add valid and no valid remove(targets same membershipId)}
  # 5. 重新求值触发
  on new record, dep satisfied, or removal: recompute from scratch (bounded)
```

关键点：
- 就绪记录按**摘要**排序，`operationId` 只做幂等与定位。
- 每条记录只在其 `deps` 闭包内求值；并发删除不改变已成立认可的历史效力。
- `approval` 的有效性只要求批准人在其自身切面有效，不要求目标 `add` 已生效，因此不形成环。
- 删除优先仅针对同一 `membershipId`；不迁移到新 ID。
- 缺依赖、成环、opId 冲突、邀请人无效且无有效认可 → 隔离，不授予内容权限。

### 4.2 五组证据集

`evaluation-cases.json` 给出：认可在删除前、删除在邀请前、邀请/删除并发、补充认可、历史邀请人退出；每组包含到达排列与预期终态。

### 4.3 守卫结论

- 并发被移除邀请者不能靠补自己的签名恢复邀请效力（批准人必须在自身切面有效）。
- 合法历史认可不因邀请人事后退出而级联失效。
- 相同有效记录集合终态唯一。

## 5. 状态机

### 5.1 逐目标任务

```mermaid
stateDiagram-v2
  [*] --> pending
  pending --> dispatching: 选择路径
  dispatching --> server_stored: 服务 durable 确认
  dispatching --> target_saved: 直连送达并收到回执
  dispatching --> retryable: 网络失败
  retryable --> dispatching: 退避后重试
  server_stored --> target_saved: 补收后回执
  target_saved --> written: 实时资格成立且写入成功
  target_saved --> [*]: 仅历史
  target_saved --> write_failed: 写入失败
  write_failed --> [*]: 保留已保存事实，不重写历史
  dispatching --> blocked_security: 身份/签名/AAD 失败
  server_stored --> blocked_security: 回执/身份校验失败
  pending --> canceled: 来源取消/收件人拒收
  server_stored --> canceled: 取消在回收前到达
  pending --> expired: 超过 exp
  server_stored --> expired: 超过 exp
  retryable --> expired: 超过 exp
  blocked_security --> [*]: 仅人工处理后重建任务
  canceled --> [*]
  expired --> [*]
```

守卫：
- `retryable` 只用于网络/暂时存储失败；`blocked_security` 不换通道、不自动重试。
- `write_failed` 保留 `target_saved` 事实，不删除历史，也不二次自动写入。
- 进入 `canceled`/`expired` 前必须先释放该任务对共享对象的引用。

### 5.2 共享密文对象

```mermaid
stateDiagram-v2
  [*] --> live: 接纳，refcount=1
  live --> live: 新事件引用 refcount+1
  live --> pending_delete: refcount=0
  pending_delete --> live: 新引用（在物理删除前）
  pending_delete --> reclaiming: 无读租约且无保护状态
  reclaiming --> deleted: 删除文件与元数据
```

- 物理回收条件：`refcount==0` 且 `active_read_leases==0` 且无任何非终态任务引用。
- B 取消而 C 仍待发：只结束 B 的任务并释放引用，`refcount>0`，密文保留。
- 读租约保护下载中的对象，不代替有效任务引用。

## 6. 关键时序

### 6.1 首次远程配对

邀请方登记一次性会话 → 被邀请方凭 secret 加入 → 双方交换设备公钥与签名握手 → 双方确认并签发 `memberCert` → 会话作废。确认前不签发证书、不提供内容与枚举。

### 6.2 多目标在线投递

来源上传密文与不可变目标集合 → 服务端 durable 后返回暂存确认 → 逐目标转递 → 目标签名回执 → 来源独立验签后推进。C 离线时保持 `server_stored`，不掩盖 B 成功。

### 6.3 补收

按 `(targetMembershipId, serverSequence)` 稳定游标分页；`serverSequence` 是服务端为该目标分配的单调队列位置，不是来源序号。先保存历史再发回执，补收不自动写入。

### 6.4 取消

来源取消 → 校验来源链与精确范围 → 结束对应任务并释放引用 → 共享对象按 5.2 回收；已交付内容如实标记不可撤回。

### 6.5 合并的两层

```mermaid
sequenceDiagram
  participant A as A 设备
  participant B as B 设备
  participant S as 服务端
  A->>B: 局域网交换合并凭证并完成成员合并（无服务器参与）
  A->>S: 远程迁移请求（双方组根签名 + 新上下文）
  alt 容量足够
    S-->>A: 迁移提交，路由/配额归属切换
  else 容量不足
    S-->>A: 受控拒绝
    Note over A,S: 保持原路由/原队列/原配额；本地成员合并结果不变；可稍后重试
  end
```

- 客户端成员合并在局域网独立完成，服务器不能签发、撤销或否决；远程迁移失败不扩大旧目标、不重复计费、不逃逸实例总额。

## 7. 故障与恢复

| 故障点 | 期望 | 节点 |
|---|---|---|
| 密文落盘后、DB 提交前中止 | 不可见；孤儿有界回收；预留释放 | S05/S11 |
| DB 提交后、响应前中止 | 可恢复；重复请求返回同一结果 | S11/S12 |
| 断流/磁盘满/提交失败 | 无 durable ACK；不吞数据；预留不泄漏 | S11 |
| ACK 丢失 | 返回既有回执 | S12 |
| 服务重启 | 会话失效；durable 任务与期限不变 | S07/S12 |
| 网络路径失败 | 可回退 | S16 |
| 安全校验失败 | 阻断，不换通道 | S10/S16 |
| 取消与下载竞争 | 租约 + 引用归零后才回收 | S13 |
| 远程迁移失败 | 原归属不变，可重试 | S14 |
| 旧备份恢复 | 隔离校验、重新核对授权 | S19 |

## 8. 迁移与回滚状态

见 `rollback-table.json`。摘要：S1/S2 失败旧版可继续；S3 起旧二进制不可联网，历史通过 v2 读取；不支持“旧二进制恢复旧信任并联网”的回滚；旧信任必须重新配对。

## 9. 资源边界摘要

- 认证：Argon2id m=19MiB/t=2/p=1；并发 2，排队 4；未认证请求实例级 32。
- CBOR：深度 8、容器 1024、对象 64KiB。
- 状态：成员记录 4096/组、deps 16、证书链 16、隔离记录 256、待验证队列 64/设备。
- 预算：2 vCPU/2GiB 环境；Go RSS 峰值 512MiB；Caddy/coturn/系统独立预算；吞吐为实例级出站密文聚合 goodput ≥20MiB/s。
- 体积口径：明文文本、PNG、密文 body、封装开销分别定义，见 `limits.json`。

## 10. macOS 边界

| 层 | 职责 | 不做 |
|---|---|---|
| Swift 原生 | 私钥、签名/验签、密钥封装、WebRTC、v2 存储、生命周期 | 不返回私钥；不裁决成员 |
| Dart 纯核心 | 成员状态机、事件/目标绑定、路由决策、编解码 | 不依赖 Flutter/Go/Swift |
| MacController | 设置、状态、暂停、命令代理 | 浮窗不建第二核心 |

## 11. 安全失败分类

版本不兼容/认证失败/访问拒绝/签名或 AAD 失败 → 阻断且不换通道；网络超时 → 可回退；限流/配额/过期/幂等冲突 → 稳定错误码，任务状态按第 5 节转移。

## 12. 移交 S02

逐对象字段、CBOR profile 细节、签名域与 AAD、端点与错误码、三语言向量与负例；D05 探针结果作为选型前置，S09 再做真实 NAT/TURN。
