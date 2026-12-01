# ZClip Windows 实现基准

更新日期：2026-10-25。本轮按用户提供的 Windows 实施方案落地，基准顺序为：用户确认的 Windows 决策 → 总体架构 → macOS 最终业务规范 → Windows 原型 → macOS 详细设计。

## 目录

| 文件 | 用途 |
|---|---|
| [final-spec.md](final-spec.md) | Windows 本轮产品范围、默认值和不可回退行为 |
| [design.md](design.md) | 实际模块、线程、通道、窗口、存储和安全边界 |
| [requirements.csv](requirements.csv) | F-01～F-45 的 Windows 处理方式与验证用例 |
| [protocol-contract.md](protocol-contract.md) | 从源码冻结的通道、协议、加密和存储契约 |
| [third-party.md](third-party.md) | 依赖版本、来源与许可证边界 |
| [implementation-checkpoints.md](implementation-checkpoints.md) | W00～W15 状态、证据入口和前置条件 |
| [usage.md](usage.md) | 构建、运行、本机使用与排错 |
| [acceptance.md](acceptance.md) | 当前实际验证范围及未验证项 |
| `qa/<run-id>/` | 实际命令日志与检查点结果，不覆盖历史证据 |

## 当前结论

- Windows Dart/Flutter 壳、共享桌面运行时、Windows 原生服务源码、双引擎 Runner、托盘/快捷键/浮窗状态机、mDNS/TLS 协议实现和构建脚本均已写入仓库。
- 共享 UI 只增加 Windows 参数路径；`clients/macos` 及其原生代码未修改。macOS 现有 6 项原生桥接/队列相关 Dart 测试和 107 项基线测试继续通过。
- 原生代码已在 Windows 主机上编译与测试：GitHub Actions 的 x64（VS2022）与 ARM64（VS2026）宿主上，`clients/windows/native` 的 Debug/Release 各 41 项 GoogleTest 用例、triplet/PE 架构校验与 60 秒网络空闲探针通过；第 8 轮起双架构 Runner 的 Release 编译链接成功。本地 macOS 侧另有 MinGW 交叉语法预检（`bash scripts/check.sh windows`）。
- 仍未通过的是打包与实机层（2026-10-25 历史状态）：候选 ZIP 未产出，Release 链接存在 `LNK4098 defaultlib 'MSVCRTD'` 待证伪；没有真实窗口、ACL、SQLite WAL、双机互通或资源验收证据。详见 [qa/20261025-windows-repair/](qa/20261025-windows-repair/)。

## 后续进展补充（2026-11-06～2026-12-01）

- 2026-11-06 本机 Win11 x64 自动验收通过（详见 [acceptance.md](acceptance.md)）：完成 14 项 P1/P2 修复、127 项 Dart/Flutter 测试、Debug/Release 各 59 项原生 GoogleTest、真实本机网络集成探针、ASan 复测、10 分钟空闲资源观察及正式 x64 Release 启动截图。
- 2026-12-01 代码收口修复：针对审计发现的 Windows 原生网络非阻塞连接空转、TLS 回退/撤销窗口缺口、mDNS 跨端与切网问题、托盘长设备名崩溃、副屏最大化错位、浮窗收起裁剪区与 GDI 泄漏、顶部栏合成与淡入串扰、顶层消息转发及初始化文件锁自锁等缺陷完成源码修复并补充单元测试；尚待 Windows 真机重新编译测试、人工交互体验验收、Windows ↔ macOS 真实双机联调以及 Win10 / ARM64 验证，不可将源码修复直接等同于实机验收通过。

## 非目标

本轮不实现远程服务、P2P、中转、管理身份备份、移动端、文件传输、富文本保留或开机自启。Windows 设置中的远程区域保持“后续支持”禁用态。
