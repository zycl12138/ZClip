# S02 attempt-03 失败与未验证清单

## 本轮真实结果

副本运行（`bash .tools/qa/run-s02-attempt03.sh`，时间戳见各 `*.log`）四路全部
**通过、零失败**，退出码均为 0：

| 语言 | 检查数 | all_ok | 失败 |
|------|-------:|--------|:----:|
| Go | 108 | true | 0 |
| Dart | 107 | true | 0 |
| Swift | 129 | true | 0 |
| SwiftCBOR 探针 | 3 | true | 0 |

`vectors/verification-go.json` 等四份结果为逐例 `expected/observed` 输出，由验证器
在任一失败时返回非零退出码（见 `logs/*-verify.log` 的 `exit_code`）。

## 历史与未验证

- 本 attempt-03 没有失败用例。
- 历史 attempt-01/02 的原始运行日志未在本轮重跑中重新生成，列为 **unavailable**
  （诚实标注，不重造、不绕过）。若需逐例历史失败输出，请查看同级的
  `attempt-01/`、`attempt-02/` 既有归档。
- swift-cbor 探针为精简输出，仅有 `all_ok=true` 与按 `ok` 字段的逐例结果，
  无 `checks` 汇总字段；其零失败由本次执行确认。

## 说明

- 关键词/目录完整性判断仅是提示；通过与否以各验证器 `all_ok=true` 与零失败为准，
  对应非零退出码机制保证 `all_ok` 不是空集合。
- 未伪造任何历史失败日志；缺失项以上表诚实标注。