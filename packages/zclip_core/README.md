# zclip_core

四端共享的纯 Dart 业务核心，不依赖 Flutter、原生 API 或具体传输库。当前已落地局域网端到端加密同步核心（`models.dart`、`contracts.dart`、`sync_engine.dart`、`trust_engine.dart`、`delivery_engine.dart`），并保留以下演进子目录职责：

| 目录 | 后续职责 |
|---|---|
| `lib/src/capture` | 内容采集后的识别与标准化 |
| `lib/src/sync` | 同步编排、逐目标投递、可验证确认、幂等、防重放协同及重试 |
| `lib/src/trust` | 身份与公钥绑定、配对、成员授权、撤销及恢复 |
| `lib/src/crypto` | 认证加密、密钥访问与本地保护 |
| `lib/src/transport` | 统一传输边界及局域网、P2P、密文中转、逐目标择路 |
| `lib/src/storage` | 受保护历史、独立待发任务、处理进度与清理 |

## 核心实现约束与修复说明

- **统一规范编码与旧端互通**：`canonicalBytes` 按 UTF-8 字节字典序排列对象键、无空白、不转义 `/`、拒绝浮点数，与 macOS Swift（`canonicalEncode`）和 Windows C++ 原生签名编码逐字节一致；多目标事件始终仅 `seal` 一次并只落盘一份共享载荷信封，不维护额外能力缓存，仅在向已认证旧端（本次握手未声明 `canonicalEnvelope`）投递多键信封时，严格校验本机已签发存储信封后投影该目标单键版本并重做设备签名，保持原头/载荷认证绑定与旧版 macOS 互通。
- **容量与清理保护**：单条内容超过 `textBytes`、`imageBytes` 或 `historyBytes` 均拒绝接纳；历史修剪在调低上限或加载旧配置时单独剔除超总限额记录，不计入保留配额、不误删旧记录，并保留未完成任务的加密信封引用。
- **成员撤销与独立传播**：撤销或失效会话立即从活跃会话表剔除再断开底层连接，成员状态广播对有效成员逐个独立发送，单点网络错误不阻断其他成员更新。
- **可验证永久拒收与旧端兼容**：握手 `hello` 携带 `capabilities: ["notAcceptedReceipt", "canonicalEnvelope"]`；接收端对已认证但超本机容量限制的内容向支持的新端返回签名并持久化的 `notAccepted` 回执并推进防重放水位，避免队头阻塞，对旧端保持兼容。
- **串行配对签发与中断恢复**：管理端在双端确认后串行签发 `grant`（同时仅一笔未决在途，其余排队等待前序提交后再基于最新名单签发），发送前先持久化 `meta|groupRevision`（兼容旧存储）防止管理员重启后复签同版快照，待对端核验落盘并回传一致 `membership` 后才落盘成员变更；撤销、关窗或超期会立即作废并清理失效挂起会话，未授权前拒绝业务消息。
- **初始化降级与恢复**：`initialize` 仅对网络配置抛出的 `network` 错误降级，不阻断本机采集与历史；真实密钥、授权与存储错误仍严格阻断（macOS `NetworkService` 同样仅将非 TLS 监听网络错误映射为 `NativeFailure.network`，并支持异步 `.failed` 后重建恢复）。网络恢复后可通过周期巡检自动退避重配或调用 `discoverDevices` / `updateSettings` 立即恢复。
- **周期巡检与历史排序**：周期巡检仅在历史、任务、配对或网络状态实际变化时通知界面并清理过期配对，空闲不写库、不重复通知；内存历史始终与存储保持 `created DESC, id ASC` 一致，实时自动写入后精确更新目标记录摘要。

后续对外能力从 `lib/zclip_core.dart` 导出。接口字段、序列化、数据库表、密码算法及容量限制随模块详细设计确定，不从 HTML 示例数据推导。
