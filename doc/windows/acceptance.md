# ZClip Windows 当前验收状态

更新日期：2026-10-25。本文件只记录已经实际执行的结果和明确未验证项，不把源码存在、原型或 Dart 模拟测试当作 Windows 系统验收。逐检查点的日志级证据见 [qa/20261025-windows-repair/README.md](qa/20261025-windows-repair/README.md)。

## 结论

**整体 failed。**

- 双架构 Windows 主机（GitHub Actions：Windows Server 2022 x64 与 Windows 11 ARM64）已完成原生构建：OpenSSL 3.5.9 固定 overlay、`x64|arm64-windows-static-md` triplet、生成器与 PE 架构校验、Debug/Release 各 41 项 GoogleTest 用例、60 秒网络空闲探针全部通过；第 8 轮起 `zclip_windows.exe` 的 Release 编译链接在两架构均成功。
- 仍未通过的是发布流水线与实机层：候选 ZIP 尚未产出（Round 8 败于 `build-windows.ps1` 的 `-and` 参数绑定，且 Release 链接出现 `LNK4098 defaultlib 'MSVCRTD'`）；没有候选包，就没有启动、窗口截图、ACL/WAL、剪贴板、跨端互通和资源长期稳定性证据。
- 因此不能声明 Windows x64/ARM64 产品可运行，也不能声明 Windows↔macOS 已互通。

## 已实际执行

| 项目 | 结果 | 证据 |
|---|---|---|
| `dart format --output=none --set-exit-if-changed clients packages` | 无改动 | W00 baseline、后续全量检查 |
| `flutter analyze --no-pub` | 无问题 | 2026-10-25 全量检查 |
| macOS 客户端 Dart 测试 | 6 项通过 | `qa/20261025-133554-windows-build1/W00/baseline-check.log` |
| `zclip_core` 测试 | 33 项通过 | 同上 |
| `zclip_desktop` 测试 | 8 项通过 | 本次新增：默认值、快捷键事务、128 有界队列、缓存预算、浮窗代理 |
| `zclip_ui` 测试 | 71 项通过 | 含 3 项 Windows 平台适配（206 DIP、Ctrl+Shift+V、材质回退） |
| Windows 客户端通道测试 | 3 项通过 | 方法参数、Base64、错误映射 |
| Windows 主机 Dart/Flutter 检查 | 通过 | `qa/20261025-windows-repair/RC-01/attempt-8-{x64,arm64}/check-*.log` |
| Windows x64 原生构建与测试 | 通过 | VS2022 17.14 + CMake 3.31.6；Debug/Release 41/41，PE `0x8664`；同上 `native-check.json` |
| Windows ARM64 原生构建与测试 | 通过 | VS2026 18.11 + CMake 4.4.4；Debug/Release 41/41，PE `0xAA64` |
| Windows 通透度/外壳/等待状态机（原生级） | 通过 | `RC-01/attempt-7-*/ctest-last.log`：TranslucencyPreview 8 项、LiquidShell 6 项、NetworkWait 5 项，两架构 |
| Windows Release Runner 编译链接 | 通过（未打包） | 第 8 轮 `√ Built build\windows\{x64,arm64}\runner\Release\zclip_windows.exe` |
| 60 秒网络空闲探针 | 通过 | `RC-05/*-network-idle.json`：`periodic_select_timeouts=0`、`stop_wake_ms=0` |
| 非 Windows 宿主本地预检 | 通过 | `RC-01/local-preflight-20261025.md`：32 个编译单元交叉语法检查、PowerShell AST、PE 单元测试 9/9 |
| 纯 C++ 状态机冒烟 | 浮窗/复制反馈通过 | macOS clang 临时程序，不构成 Windows 验证 |
| 可移植密码冒烟 | Ed25519 RFC 8032、身份、P-256 证书、seal/open、篡改拒绝、本地 AEAD 通过 | macOS OpenSSL 3.6 + nlohmann，日志 `W03/crypto-smoke.log`；不等同 Windows OpenSSL 3.5.9 |
| Windows 候选 ZIP | 未生成 | 发布脚本缺陷已修，等待新一轮 Actions |
| 真实双端互通 | 未执行 | 无 Windows 运行实例 |
| 资源/DPI/多显示器/休眠 | 未执行 | 无候选包 |

## 未验证清单

| 编号 | 项目 | 原因 |
|---|---|---|
| U-01 | Windows x64 应用可运行（启动、托盘、窗口消息） | Runner 已编译链接，但没有候选 ZIP，从未在桌面启动 |
| U-02 | Windows ARM64 应用可运行 | 同上；ARM64 结论仅来自 GitHub 托管 ARM64 主机 |
| U-02a | Release 包不混入调试运行库 | 第 8 轮出现 `LNK4098 MSVCRTD`；导入表断言与 `/NODEFAULTLIB:MSVCRTD` 需新一轮验证 |
| U-03 | Windows 10 1809/22H2 与 Windows 11 窗口行为 | 无可用 OS 环境 |
| U-04 | ACL、所有者、重解析点、硬链接、密钥原子创建 | 未在 Windows 运行 |
| U-05 | SQLite WAL、事务回滚、磁盘错误、损坏密文 | 未在 Windows 运行 |
| U-06 | WMI 启动身份、AuthenticationId、DWM 回绕 | 未在 Windows 运行 |
| U-07 | PNG/DIBV5/DIB、WIC、外部应用粘贴 | 未在 Windows 运行 |
| U-08 | mDNS 发现、TLS 1.3、pin、exporter 核对码 | 未在 Windows 运行；无第二端 |
| U-09 | 真实配对、撤销、离线补发、自动写入 | 未在 Windows 运行 |
| U-10 | 托盘、快捷键、单实例、Alt+F4、Snap Layout | 未实机输入 |
| U-11 | 浮窗水滴外壳吸附动画、Esc/IME/外部点击取消 | 几何与回弹已在 Windows 原生测试通过；窗口区域轮廓与交互未实机观察 |
| U-12 | 材质、双窗背景通透度实际合成、高对比度、减少动态效果 | 预览会话状态机已在 Windows 通过；DWM/Flutter 实际 alpha 合成与 0/50/100 截图未采集 |
| U-13 | 资源、句柄、GDI、线程、图像峰值、长期稳定性 | 无候选包 |
| U-14 | macOS 抽取回归 | 用户明确要求不修改 macOS；未执行抽取 |

## 已知实现缺口

1. **发布流水线**：`build-windows.ps1` 的运行库挑选曾以 `-and` 误绑定失败；候选 ZIP、`verify-windows-release.ps1` 与负面用例尚无 Windows 实跑记录（RC-06 保持 unverified）。
2. **调试 CRT 污染**：Release runner 链接期 `LNK4098`；现改为链接期 `/NODEFAULTLIB:MSVCRTD` + 打包前导入表断言，根因（哪个导入库带来 MSVCRTD）待下一轮日志确认。
3. **Windows Snap Layout**：顶部按钮为原生子按钮；虽然父窗口有 `HTMAXBUTTON` 计算，但最大化按钮悬停是否触发 Snap Layout 未实机验证。
4. **材质与 Flutter 合成**：Flutter Windows 视图的实际 alpha 合成未验证；能力快照只表示公开 DWM 接口可用，不能据此宣称视觉材质通过。
5. **原生辅助功能**：顶部按钮是标准 owner-draw 子按钮，键盘语义存在；完整 UI Automation/无障碍朗读未验证。

## 源码身份

本次实现的源码清单记录在 [source-manifest-final.json](qa/20261025-133554-windows-build1/source-manifest-final.json)：388 个文件，聚合 SHA-256 `ba5233940d7dd3560199a98c63ecd325c7fcb0c84b9bcf3c8dd8c3683b42bb8b`。W00 基线清单固定为 `8fecde75508da9722138862f39b80102bc482587cc67cad5151a28cda01efee5`（324 个文件）。没有候选 ZIP，因此不存在“候选包摘要与源码摘要一致”的声明。

## 环境记录

- 宿主：macOS 25.6.0 arm64（本地预检：MinGW-w64 交叉语法检查、Homebrew nlohmann-json/openssl@3/sqlite/googletest、`pwsh` 7）。
- Flutter/Dart：3.47.7（仓库 `.tools/flutter`）。
- Windows CI 主机：`windows-2022`（Windows Server 2022 10.0.20348.5761，VS2022 17.14.37806.7，CMake 3.31.6）与 `windows-11-arm`（Windows 11 25H2 10.0.26200.9711，VS Enterprise 2026 18.11.12315.225，CMake 4.4.4，自建 `windows_arm64` ABI 引擎）。
- 现有客户端基线：107 项通过。
- 本轮新增 Dart/Flutter 测试后：121 项通过。
- Windows ARM64 UTM 虚拟机：启动后获得地址，检测到 3389 开放、22 关闭；无可用凭据/远程构建入口，已停止，未执行任何构建。ARM64 结论全部来自 GitHub 托管 ARM64 主机。
- 没有访问或修改用户私人剪贴板、密钥、数据库或真实配对资料。

## 声明边界

| 声明 | 是否成立 |
|---|---|
| Windows 源码已写入 | 成立 |
| Dart/Flutter 共享层测试通过 | 成立 |
| Windows x64 原生库与单测构建通过 | 成立（CI 主机，非 Windows 10 实机） |
| Windows ARM64 原生库与单测构建通过 | 成立（CI 托管 ARM64 主机） |
| Windows x64/ARM64 Runner Release 能编译链接 | 成立（第 8 轮 `√ Built`），但产物未打包、未运行 |
| Release 包不混入调试运行库 | 未证明（第 8 轮 `LNK4098 MSVCRTD`） |
| Windows 候选 ZIP 生成并通过校验 | 未证明 |
| Windows 本机可用 | 未证明 |
| Windows↔macOS 局域网互通 | 未证明 |
| 安全失败阻断/ACL/WAL 正确 | 未证明 |
| 资源无泄漏 | 未证明 |
| 完成 W00–W15 | 否 |
