# Windows 实施交接

- 源码身份：`doc/windows/qa/20261025-133554-windows-build1/source-manifest-final.json`，388 个文件，聚合 SHA-256 `ba5233940d7dd3560199a98c63ecd325c7fcb0c84b9bcf3c8dd8c3683b42bb8b`；W00 基线为 `8fecde75508da9722138862f39b80102bc482587cc67cad5151a28cda01efee5`。
- Windows 版本与构建号：未生成。没有 Windows x64 或 ARM64 编译、PE 检查或 ZIP。
- x64 ZIP、SHA256、验证环境：无。
- ARM64 ZIP、SHA256、验证环境：无。UTM Windows ARM64 虚拟机曾被启动并取得地址，但无远程构建入口，未构建。
- macOS 互通包版本与 SHA256：未提供；本轮未修改 `clients/macos`，也没有双端互通验证。
- 完成检查点：W00（基准冻结）、W15（交接汇总）有实际产物；W02 的 Dart 运行时实现和 8 项测试通过，但检查点因 W01 前置环境缺失而 blocked。
- 失败及阻断检查点：
  - W01 blocked：无 Windows 构建环境。
  - W03、W04、W05、W06、W07、W10、W11、W12、W13、W14 blocked：原生编译、候选包或跨端环境缺失。
  - W08 fail：水滴外壳轮廓未实现，Windows 实机未验证。
  - W09 fail：逐窗背景通透度未接入公开系统材质，实机未验证。
- 尚未验证的 OS 与硬件：Windows 10 1809、Windows 10 22H2、Windows 11、物理 Windows x64、物理 ARM64、真实多显示器和休眠。
- 实际执行命令及证据入口：
  - `bash scripts/check.sh clients`：121 项 Dart/Flutter 测试通过；日志 `qa/20261025-133554-windows-build1/W00/baseline-check.log`、`W12/full-check.log`。
  - `flutter test`（`packages/zclip_desktop`）：8 项通过；`W02/dart-tests.log`。
  - `dart test`（`packages/zclip_core`）：33 项通过；`W02/core-tests.log`。
  - `flutter test`（`packages/zclip_ui`）：71 项通过；`W06/ui-tests.log`。
  - `flutter test`（`clients/windows`）：3 项通过；`W12/full-check.log`。
  - 纯 C++ 浮窗/复制反馈状态机 clang 冒烟通过；不构成 Windows 验证。
  - 可移植密码冒烟在 macOS/OpenSSL 3.6 通过 Ed25519 RFC 8032、P-256 证书、seal/open、篡改拒绝；日志 `W03/crypto-smoke.log`，不等同 Windows/OpenSSL 3.5.9。
  - Windows 原生 GoogleTest、PowerShell 构建、ZIP 验证均未执行。
- 已知限制：
  - Windows 原生代码尚未编译，可能存在编译或链接错误；不得把源码视为可运行产品。
  - 水滴外壳、逐窗背景通透度、Snap Layout、材质与 Flutter 合成、完整无障碍未完成/未验证。
  - 无 ACL、SQLite WAL、WMI 启动身份、WIC、mDNS/TLS、真实剪贴板和跨端证据。
- 下一步允许执行的检查点：先恢复 W01（准备 Windows x64 和 ARM64 环境并编译最小窗口），之后按依赖重跑 W02 及后续；W08/W09 必须先完成缺失实现。不得直接从当前状态进入 W13。
- 最终结论：**failed**。

## 复现入口

```text
doc/windows/README.md
doc/windows/final-spec.md
doc/windows/design.md
doc/windows/implementation-checkpoints.md
doc/windows/acceptance.md
doc/windows/qa/20261025-133554-windows-build1/
clients/windows/
packages/zclip_desktop/
scripts/*-windows.ps1
```

## 未提交到证据的内容

没有记录真实剪贴板正文、私钥、完整核对码、配对凭据或解密内容。没有访问或修改用户私人剪贴板、密钥、数据库或真实配对资料。
