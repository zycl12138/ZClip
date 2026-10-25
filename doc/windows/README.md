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
- 本机为 macOS，未能在 Windows x64 或 ARM64 上编译原生代码。W01 及其依赖的原生系统检查为 `blocked`/`unverified`，不能将源码存在等同于 Windows 功能验收通过。
- 当前没有 Windows ZIP、PE 架构检查、双机互通、真实窗口、ACL、SQLite WAL 或资源验收证据。详见 [acceptance.md](acceptance.md)。

## 非目标

本轮不实现远程服务、P2P、中转、管理身份备份、移动端、文件传输、富文本保留或开机自启。Windows 设置中的远程区域保持“后续支持”禁用态。
