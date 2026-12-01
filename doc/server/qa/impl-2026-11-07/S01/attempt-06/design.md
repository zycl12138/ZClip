# S01 设计（attempt-06）：模块、信任边界、确定性授权与状态守卫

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
- TURN peer 分三层：永久保护（环回/链路本地/云元数据/组播/管理与服务网段）不可放行；私网默认拒绝；`ZCLIP_TURN_ALLOWED_PEERS` 只能从私网默认拒绝中扣除。允许集合与保护集合交集非空则拒绝启动，配置生成保证两类规则互斥，不依赖 coturn 的 allowed 优先规则。

依赖方向：`httpapi → auth → session → {routing,signaling,relay,queue}`；`queue/relay → storage`；`maintenance → queue/storage`。`membership` 只做路由迁移与原始签名转递，不裁决名单。

## 3. 信任边界与访问授权

### 3.1 边界

| 边界 | 服务端可验证 | 不可据此声称 |
|---|---|---|
| 实例接入 | 设备持有私钥、挑战未重放、实例密码正确 | 该设备属于任何组 |
| 关系授权 | 呈现的成员证书链或独立认可、组锚点、有效期 | 全组最新成员名单 |
| 路由 | 证书链 + 精确目标描述 + 目标链 | 组成员资格真实有效 |
| 内容接纳 | 密文摘要/长度/目标集合与原签名一致 | 内容有效或收件人可解密 |
| 回执 | 目标链 + 事件绑定签名 | 已写入剪贴板 |
| 取消 | 原签名、精确范围、防重放 | 其他来源任务已停止 |
| 迁移 | 双方发起成员签名 + 容量 | 成员并集正确 |

### 3.2 公开锚点与成员证书

```text
rootCore   = { rootPublicKey, groupEpoch, createdAt }          # 不含派生 ID
groupId    = SHA-256(canonical(rootCore))[0:16]                 # 由 core 派生
genesis    = { rootCore, groupId, founderCert }                 # 唯一的根签名用途
memberCert = { certId, groupId, membershipId, subjectDeviceId, subjectPublicKey,
               issuerCertId, iat, exp(≤90d), approvalRef?, signature }
```

- **根只是历史公开锚点**：根私钥仅签发首份创始成员证书，之后不参与合并、吊销、续期或任何日常操作。groupId 的前像不含 groupId，实现者不需要求哈希固定点。
- **签发不依赖根**：任一持证成员可为新成员签发证书；链深 ≤16、整链 ≤16KiB。
- **证书存续**：证书有效 = 签发者链有效，**或**携带独立 `approval`（批准人在其切面有效且未被并发删除）。祖先证书被吊销或过期不自动使历史成员失效。
- **吊销不级联**：`certRevocation` 精确绑定 certId 或 membershipId；B 被删除不影响 B 历史签发的 C。收到吊销后立即清除包含该证书的缓存条目，下一次相关操作即拒绝，不等 TTL。
- **续期**：任一有效成员可为既有 membershipId 续期，绑定新的 approval 与新的 exp；不需要被删除或离线的祖先签名。
- **合并授权**：双方各一名**有效发起成员**签名合并凭证（各自证书链 + 成员快照/删除摘要 + nonce + exp）。不要求组根或创始设备签名；服务器只验证签名与容量，无组级否决权。
- **未同组配对**：一次性引导会话（TTL 10 分钟）仅允许握手，不签发证书、不提供路由、不枚举设备。

三个最小场景：
1. 两组创始设备均不可用，两边各有一名有效普通成员 → 各自签名即可发起合并，服务器不因创始人缺失拒绝。
2. B 被移除：历史已获存续认可的 C 继续接入并可续期；B 并发邀请、未获存续认可的 D 因签发者被删除且无独立 approval 被拒绝。
3. 服务器已缓存验证结果后收到有效吊销 → 缓存条目立即失效，下一次路由/上传/下载/回执/取消请求即拒绝。

残余风险按操作描述：

| 操作 | 吊销传播窗口内的影响 | 阻断来源 |
|---|---|---|
| route.query | 可能返回旧路由地址 | 传播延迟与证书有效期共同限制 |
| upload/download | 被移除设备可能仍可提交/读取自身暂存 | 内容由客户端成员验证与密钥封装阻断 |
| receipt/cancel | 旧 membershipId 的回执/取消不影响新 ID | 精确绑定 membershipId |

### 3.3 逐操作允许/拒绝

见 `authorization-matrix.csv`。统一规则：缺链、链无效、跨组、过期/吊销、会话主体与证书主体不符 → 拒绝；不因“知道 groupId/membershipId”或“持有实例密码”放行。

## 4. D02 确定性授权求值

### 4.1 求值伪代码

```text
state(S):
  cut(r)       = state(closure(deps(r)))          # 闭包包含直接依赖本身
  removed(S)   = { target | r=remove/exit, actor active in cut(r) }
  approval_valid(a, S):
      approver active in cut(a)
      and ( approver not in removed(S)
            or ( all valid removals r of approver:
                   a.tag in closure(deps(r)) ) )     # 每一条有效删除都晚于该 approval
  has_surviving_approval(A, S):
      exists a: a.type=approval and a.target=A.tag and approval_valid(a, S)
  active_add(A, S):
      A.membership not in removed(S)
      and ( A.inviter is None                       # genesis
            or ( inviter active in cut(A)
                 and ( inviter not in removed(S)
                       or has_surviving_approval(A, S) ) ) )
  quarantined = adds not active and not removed
```

规则说明：
- **删除优先**仅针对同一 membershipId；不会迁移到新 ID。
- **并发邀请待确认**：邀请人在最终集合被删除且 add 无显式 approval → 隔离（E3）。
- **删除前可证明的认可**：只有**有效删除**参与判定；approval 必须早于批准人的每一条有效删除才保留（E1/E5）。并发删除、无效删除、针对已删除身份的重复删除都不增加权限（E6/E7）。
- **补充认可**：存续成员对隔离 add 签发 approval → 重新求值激活（E4）。
- **genesis**：inviter 为空的 add 直接生效，每组仅一条，与 rootCore 绑定。
- **exit**：成员对自身 membershipId 的删除，与 remove 同规则。
- **重新求值**：新增记录、补齐依赖、收到删除、收到 approval 时从头重算；记录数有界。

### 4.2 七组证据与参考模型

`evaluation-cases.json` 给出 E1–E7 的记录、依赖、切面与预期；`evaluation-model.py` 是隔离参考模型，`evaluation-model-output.json` 是实际运行输出（七组全部 match）。

| 用例 | 关键规则命中 | 终态 |
|---|---|---|
| E1 认可在删除前 | approval 在 remove 的因果祖先中 | b1 保留，a1 删除 |
| E2 删除在邀请前 | add 的切面含 remove，邀请人无效 | b1 隔离 |
| E3 邀请/删除并发 | 邀请人最终被删且无 approval | d1 隔离 |
| E4 补充认可 | 存续成员 approval 有效 | d1 激活 |
| E5 历史邀请人退出 | exit 因果上晚于 approval | b1 保留 |
| E6 无效删除 | 删除操作人已失效，不进入有效删除集 | d1 仍隔离 |
| E7 重复有效删除 | 首条有效删除早于 approval，非全部晚于 | d1 仍隔离 |

### 4.3 opId 冲突

- 同 opId 变体按声明 actor 的设备公钥验签；验签失败或无证书链的变体直接拒绝，不隔离已合法的原记录（C1）。
- 同一 actor 对同一 opId 签署不同内容 → 视为 equivocation，两个变体都隔离（C2）。
- opId 只用于幂等与定位，不参与拓扑排序；就绪记录按记录摘要排序。

### 4.4 守卫结论

- 并发被移除邀请者不能靠补自己的签名恢复邀请效力。
- 合法历史认可不因邀请人事后退出而级联失效。
- 无效删除与重复删除不能把新邀请变成有效，也不能追溯认可（E6/E7）。
- 相同有效记录集合终态唯一；参考模型七组全绿（E6/E7 见 §4.2 表）。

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
- 身份账本：每个事件接纳时预留 1 个逻辑计费 128 字节条目（键 40B+值 73B，最小 113B，对齐余量 15B），键为 `(groupId, sourceMembershipId, sourceSeq)`，值为 eventId、描述摘要、状态与时间。保留至 `signed_event_exp + 300s`；重试/重连不改变 `first_admitted_at` 与 `staging_expires_at`。满额只拒绝新事件接纳（`identity_ledger_full`），取消/完成/过期与清理继续，不删除有效任务或安全记录。
- B 取消而 C 仍待发：只结束 B 的任务并释放引用，`refcount>0`，密文保留。
- 读租约保护下载中的对象，不代替有效任务引用。

### 5.3 时间与终态拒绝依据

| 字段 | 含义 | 是否可变 |
|---|---|---|
| `signed_event_exp` | 原始签名事件 exp，来源设置，≤ `event_max_lifetime`（7 天） | 不可变 |
| `first_admitted_at` | 首次 durable 接纳时间 | 不可变；重试不改变 |
| `staging_expires_at` | `min(signed_event_exp, first_admitted_at + staging_retention)` | 首次接纳时确定，不延长 |
| `request_iat`/nonce | 仅证明请求新鲜（300 秒窗口） | 每次请求不同 |
| `ledger_cleanup_at` | `signed_event_exp + 300s` | 由不可变 exp 派生 |

接纳顺序：请求新鲜度 → 原始事件 exp/iat 校验 → 身份账本查找 → 配额与槽位预留。清理后仍由事件自身 exp 独立拒绝，不依赖旧请求的 iat。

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
  participant A as A 方发起成员
  participant B as B 方发起成员
  participant S as 服务端
  A->>B: 局域网交换合并凭证并完成成员合并（无服务器参与）
  A->>S: 远程迁移请求（双方发起成员签名 + 新上下文）
  alt 容量足够
    S-->>A: 迁移提交，路由/配额归属切换
  else 容量不足
    S-->>A: 受控拒绝
    Note over A,S: 保持原路由/原队列/原配额；本地成员合并结果不变；可稍后重试
  end
```

- 签名者是双方各一名有效发起成员，不是组根或创始设备；创始人全部离线不影响合并。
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

- 认证：Argon2id 仅允许组合 (m=19456KiB, t=2, p=1)（OWASP 最低配置候选）；并发校验 2、排队 4；未认证请求实例 32、每 IP 8。
- 挑战/引导状态：每连接 1 个未消耗挑战、实例 ≤32；每设备 1 个引导会话、实例 ≤64（约 32KiB）；消耗/过期/关闭连接即释放。
- CBOR：深度 8、容器 1024、对象 64KiB；超限行为按传输唯一：HTTP 400 invalid_encoding，WS 关闭码 4400。
- 状态：成员记录 4096/组、deps 16、证书链 16、隔离记录 256、待验证队列 64/设备。
- 预算：2 vCPU/2GiB 环境；Go RSS 峰值 512MiB；Caddy/coturn/系统独立预算；吞吐为实例级出站密文聚合 goodput ≥20MiB/s。
- 体积口径：明文文本 1/4MiB、PNG 20/24MiB、密文 body 16/32MiB、每目标封装 ≤64KiB。
- TURN：≤200 并发分配、每设备 10 次/分钟、凭据 600s、每分配 2MiB/s；peer 三层策略见 `turn-peer-cases.json`，允许集合必须与保护集合互斥。
- 身份账本：每项逻辑 128B，每组 ≤100000（12.8MiB，占 64MiB 元数据预算 19.1%），实例 ≤1000000（128MiB），实例 ≤1000000；计入组元数据预算；保留上界 `event_max_lifetime(7d)+300s`。SQLite 行/索引实占由 S05 测量、内存工作集由 S18 测量，不与逻辑配额重复计费。字段核算见 `ledger-accounting.json`。
- 时间预算（从网络恢复起算）：service ready ≤5s；每次 P2P 尝试 10s（含 ICE 收集）；三次尝试加退避 ≤33s，p2p_ready ≤35s；fallback_ready ≤45s。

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
