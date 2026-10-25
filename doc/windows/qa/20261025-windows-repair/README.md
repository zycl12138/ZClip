# Windows 返修与重新验收（20261025-windows-repair）

基准：`b7cca246c3cdd5733d90f11e928c1aec22477b20`。验收证据提交：`159590e1e02fad106cb6b06542f1e938e47dbb3f`。旧目录 `20261025-independent-acceptance` 与 `20261025-133554-windows-build1` 保留不改。

## 检查点状态

| 检查点 | 状态 | 说明 |
|---|---|---|
| RC-00 | pass | 失败事实、HEAD、工具链、依赖锁和 F01–F06 映射已记录 |
| RC-01 | 进行中（fail） | 依赖、生成器、triplet、PE、41 项原生测试与空闲探针在 Windows Server 2022 x64 与 Windows 11 ARM64 均通过；第 8 轮两架构首次 `√ Built ... Release\zclip_windows.exe`（Runner 编译链接已修复），失败点转移到 `build-windows.ps1` 的 `-and` 参数绑定与 Release 链接 LNK4098 调试 CRT 告警；ZIP 未产出前不判 pass |
| RC-02 | unverified | 状态机 8 项已在真实 Windows x64/ARM64 以 MSVC Release 通过；UI 会话测试通过；实机背景合成与 0/50/100 截图待补 |
| RC-03 | unverified | 四边几何/回弹 6 项在 Windows x64/ARM64 MSVC Release 通过；实机窗口区域轮廓、动画取消与点击穿透待补 |
| RC-04 | pass（Dart 范围） | 包内回归与独立探针绿灯；Windows 原生退出顺序待联调 |
| RC-05 | pass（CI 主机范围） | x64 与 ARM64 60 秒空闲均 `periodic_select_timeouts=0`、`stop_wake_ms=0`、停止后状态干净；Windows 10 实机与长稳仍未测 |
| RC-06 | unverified | 清单确定性和源码突变检测通过；Windows ZIP、PE 版本与负面用例待运行 |
| RC-07 | 未开始 | 无 Windows 10/物理 ARM64/第二端环境，不能以 Actions 构建替代系统、跨端和资源验收 |

## 已确认缺陷映射

见 [RC-00/failure-map.csv](RC-00/failure-map.csv)。任何修复结果必须由对应检查点的实际日志或测试输出支撑；不能以源码存在、Dart mock 或单次编译替代实机结论。
