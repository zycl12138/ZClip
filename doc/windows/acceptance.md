# ZClip Windows 当前验收状态

更新日期：2026-10-25。本文件只记录已经实际执行的结果和明确未验证项，不把源码存在、原型或 Dart 模拟测试当作 Windows 系统验收。

## 结论

**整体 failed。**

- 本轮完成了 Windows 的源码实现、共享桌面运行时和 Dart/Flutter 测试，但存在未完成功能：浮窗水滴外壳轮廓、每窗口背景通透度的实际原生效果。
- Windows 原生代码尚未在 Windows 上编译、链接或运行；没有 PE 架构检查、窗口截图、ACL 报告、SQLite WAL 验证、真实剪贴板测试或跨端互通证据。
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
| 纯 C++ 状态机冒烟 | 浮窗/复制反馈通过 | macOS clang 临时程序，不构成 Windows 验证 |
| 可移植密码冒烟 | Ed25519 RFC 8032、身份、P-256 证书、seal/open、篡改拒绝、本地 AEAD 通过 | macOS OpenSSL 3.6 + nlohmann，日志 `W03/crypto-smoke.log`；不等同 Windows OpenSSL 3.5.9 |
| Windows 原生编译/测试 | 未执行 | 本机无 Windows x64；ARM64 虚拟机无远程构建入口 |
| Windows 候选 ZIP | 未生成 | 无 Windows 构建 |
| 真实双端互通 | 未执行 | 无 Windows 运行实例 |
| 资源/DPI/多显示器/休眠 | 未执行 | 无候选包 |

## 未验证清单

| 编号 | 项目 | 原因 |
|---|---|---|
| U-01 | Windows x64 原生构建与 PE 架构 | 本机无 Windows x64 环境 |
| U-02 | Windows ARM64 原生构建与 PE 架构 | UTM Windows ARM64 虚拟机处于停止状态，检测到 RDP 3389 但无可用远程构建入口 |
| U-03 | Windows 10 1809/22H2 与 Windows 11 窗口行为 | 无可用 OS 环境 |
| U-04 | ACL、所有者、重解析点、硬链接、密钥原子创建 | 未在 Windows 运行 |
| U-05 | SQLite WAL、事务回滚、磁盘错误、损坏密文 | 未在 Windows 运行 |
| U-06 | WMI 启动身份、AuthenticationId、DWM 回绕 | 未在 Windows 运行 |
| U-07 | PNG/DIBV5/DIB、WIC、外部应用粘贴 | 未在 Windows 运行 |
| U-08 | mDNS 发现、TLS 1.3、pin、exporter 核对码 | 未在 Windows 运行；无第二端 |
| U-09 | 真实配对、撤销、离线补发、自动写入 | 未在 Windows 运行 |
| U-10 | 托盘、快捷键、单实例、Alt+F4、Snap Layout | 未编译或实机输入 |
| U-11 | 浮窗水滴外壳、吸附动画、Esc/IME/外部点击 | 部分源码未实现或未运行 |
| U-12 | 材质、双窗背景通透度、高对比度、减少动态效果 | 公开 DWM 透明度能力未实现/未验证 |
| U-13 | 资源、句柄、GDI、线程、图像峰值、长期稳定性 | 无候选包 |
| U-14 | macOS 抽取回归 | 用户明确要求不修改 macOS；未执行抽取 |

## 已知实现缺口

1. **W08 水滴外壳**：当前是位置动画、收起把手、24/36 DIP 状态机和可取消计时，没有实现方案要求的颈/肩/回弹外壳轮廓。
2. **W09 逐窗背景通透度**：两条滑杆和可靠保存存在，原生 `appearancePreview` 只确认命令，没有把数值转换为公开系统材质的背景透明度；公开 DWM 接口本身不提供该参数。
3. **Windows Snap Layout**：顶部按钮为原生子按钮；虽然父窗口有 `HTMAXBUTTON` 计算，但最大化按钮悬停是否触发 Snap Layout 未实机验证。
4. **材质与 Flutter 合成**：Flutter Windows 视图的实际 alpha 合成未验证；能力快照只表示公开 DWM 接口可用，不能据此宣称视觉材质通过。
5. **原生辅助功能**：顶部按钮是标准 owner-draw 子按钮，键盘语义存在；完整 UI Automation/无障碍朗读未验证。

## 源码身份

本次实现的源码清单记录在 [source-manifest-final.json](qa/20261025-133554-windows-build1/source-manifest-final.json)：388 个文件，聚合 SHA-256 `ba5233940d7dd3560199a98c63ecd325c7fcb0c84b9bcf3c8dd8c3683b42bb8b`。W00 基线清单固定为 `8fecde75508da9722138862f39b80102bc482587cc67cad5151a28cda01efee5`（324 个文件）。没有候选 ZIP，因此不存在“候选包摘要与源码摘要一致”的声明。

## 环境记录

- 宿主：macOS 25.6.0 arm64。
- Flutter/Dart：3.47.7（仓库 `.tools/flutter`）。
- 现有客户端基线：107 项通过。
- 本轮新增 Dart/Flutter 测试后：121 项通过。
- Windows ARM64 UTM 虚拟机：启动后获得地址，检测到 3389 开放、22 关闭；无可用凭据/远程构建入口，已停止，未执行任何构建。
- 没有访问或修改用户私人剪贴板、密钥、数据库或真实配对资料。

## 声明边界

| 声明 | 是否成立 |
|---|---|
| Windows 源码已写入 | 成立 |
| Dart/Flutter 共享层测试通过 | 成立 |
| Windows x64 能构建 | 未证明 |
| Windows ARM64 虚拟机原生能构建 | 未证明 |
| Windows 本机可用 | 未证明 |
| Windows↔macOS 局域网互通 | 未证明 |
| 安全失败阻断/ACL/WAL 正确 | 未证明 |
| 资源无泄漏 | 未证明 |
| 完成 W00–W15 | 否 |
