# S01 attempt-05 独立复审

日期：2026-11-08。结论：**fail，仅剩 CR-S01-04 的容量合同修订；不新增编号。** 时间/终态拒绝和序号冲突规则已接受。

绑定源码清单：`5fba87c735982727af819a7c86e20b6d93f1743c2742afa44e824dda4eaf2593`。447项源码未变，30次附件引用和20次输入引用摘要通过；实际result登记19个附件。成员模型、探针和历史证据可按摘要复用。

## 已通过部分

C1–C10的有限规则推演均与预期一致：请求新鲜不代替事件/终态检查；账本保留到原始签名事件exp+300s；短暂存期限不提前清掉必要绑定；同序号不同eventId在pending/terminal均冲突。原始事件有效期上界、首次截止不可延长、合法缺口和满额守卫也已明确。此为设计验证，不是产品实现验证。

## 唯一剩余项：账本容量数字必须一致且能容纳声明字段

位置：`limits.json` 的 `identity_ledger_entry_bytes`，以及D07、design、terminal-key-lifecycle的对应容量。

- default/hard/config_range 为96，但pass_rule仍为“固定64字节”。
- measurement称“键40B+值56B”。按已声明的原始表示，值需要eventId16B、SHA-256描述摘要32B、状态至少1B、三个64位时间24B，已为73B；键再加40B，合计至少113B。不能把这些字段直接塞进56B而不给出另一种表示。
- SQLite行、索引、分配器及RSS不由上述裸字段数自动证明；S05/S18仍须实际测量并纳入相应总预算。

请新建attempt-06，只修此数字合同：选定能够覆盖所声明表示的计费/容量单位，列出字段长度核算及其含义，统一全部引用与自查；算出每组/实例满额预算仍满足元数据上限。可保留原条目数上限。若使用压缩/间接引用，须说明表示与有界性，不能只改数字掩盖字段缺失。

非阻断整理：本轮design仍引用`turn-peer-cases.json`，包内未提供该文件。前序文件实际存在于`doc/server/qa/impl-2026-11-07/S01/attempt-04/turn-peer-cases.json`。下一包明确引用该路径并绑定摘要，或复制原附件并登记，避免悬空引用。不得修改前序原件。

## 复核结论

S01.1、S01.2设计修订通过；S01.3尚未通过，`next_allowed=[]`。不要求重复跑已通过且未变的模型、探针或客户端基线。已直接交由现有Claude pane返修，无需用户转述。

独立证据见 [source-integrity.json](review-evidence/source-integrity.json)、[design-checks.json](review-evidence/design-checks.json)；机器结论见 [review.json](review.json)。作者result保持submitted，本次未修改产品代码或历史证据。
