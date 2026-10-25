# Windows 实施检查点

运行目录：`qa/20261025-133554-windows-build1`。状态只描述本轮实际证据；不能用“源码已写入”代替 Windows 原生验证。

下表是首轮交付的封存记录，其中“无 Windows 构建环境”等结论已随返修失效：当前的 Windows x64/ARM64 编译、原生测试与 Runner 链接状态见 [qa/20261025-windows-repair/README.md](qa/20261025-windows-repair/README.md) 的 RC-00～RC-07。

| 检查点 | 内容 | 依赖 | 状态 | 证据/说明 |
|---|---|---|---|---|
| W00 | 冻结需求、源码与协议 | 无 | pass | `requirements.csv` 45 项，`protocol-contract.md`、W00 `result.json`、107 项基线 |
| W01 | 工具链与原生可行性 | W00 | blocked | 本机为 macOS；仅检测到已停止的 Windows ARM64 UTM 虚拟机，无远程构建入口；无 Windows x64 环境。未生成 PE 或窗口截图 |
| W02 | 共享桌面运行时 | W01 | blocked | 新增 `zclip_desktop` 并通过 8 项单元测试；macOS 源码未改，现有 6 项 macOS 桌面测试与 107 项基线通过。W01 前置环境未满足且未执行原方案的 macOS 抽取，不能标记 pass |
| W03 | 私有密钥与密码 | W01 | blocked | C++ 源码和 RFC 8032/封装测试已写入；未在 Windows 编译或运行，无 ACL 报告 |
| W04 | 加密记录存储 | W02、W03 | blocked | SQLite 单表、WAL、短事务源码已写入；未运行 Windows SQLite/ACL 验证 |
| W05 | 剪贴板采集与写入 | W02、W04 | blocked | 变化监听、WMI 启动身份、WIC、回绕与检查点源码已写入；未进行 Windows 模拟/真实剪贴板测试 |
| W06 | 历史、搜索、复制与详情 | W05 | blocked | 71 项共享 UI Widget 测试通过，Windows 入口已接真实控制器；未做 Windows 原生输入和截图 |
| W07 | 主窗口、托盘、快捷键和生命周期 | W02、W04 | blocked | 双窗口、托盘、快捷键事务、单实例源码已写入；未编译或实际操作 |
| W08 | 副引擎、浮窗和吸附 | W06、W07 | fail | 双引擎、状态机、Esc、复制反馈、收起源码存在；水滴外壳轮廓动画未实现，Windows 实机未验证 |
| W09 | 主题、材质和通透度 | W08 | fail | 主题/材质能力快照和两字段可靠保存存在；公开 DWM 无逐窗背景透明度，原生预览未改变实际材质透明度，实机未验证 |
| W10 | 发现、TLS 与握手 | W02、W03、W04 | blocked | mdns 固定来源、TXT、TLS 1.3、pin、exporter 源码已写入；未双端运行 |
| W11 | 信任、投递与退出恢复 | W05、W10 | blocked | 复用核心状态机；无 Windows 原生集成运行和真实回执 |
| W12 | 文档、原型和候选 ZIP | W06、W09、W11 | blocked | Windows 文档、原型沿用既有单文件、PowerShell 脚本已补齐；未在 Windows 构建 ZIP，未更新单文件原型为最终交互 |
| W13 | 候选包真实功能与跨端验收 | W12 | blocked | 无候选 ZIP、无 Windows 主机、无第二端实测 |
| W14 | 资源、DPI 与长期稳定性 | W12、W13 | blocked | 无候选包，未采样 |
| W15 | 封存与交接 | W13、W14 | blocked | 只能交付源码与未验证边界，不能封存候选包 |

## 依赖判定

- W01 未通过，因此 W03、W04、W05、W07、W10 的原生验证均不能标记 pass。
- W02 的共享运行时 Dart 测试通过；这是本轮唯一能实际执行的业务运行时证据。
- W06/W09 的 UI Widget 测试通过，但计划要求真实 Windows 输入、原生截图、材质与滑杆实机行为，因此不能以 Widget 测试代替。
- W08/W09 的已知功能缺口不是环境问题，而是未完成实现；分别标记 fail。
- 整体结论为 **failed**：存在未完成功能（水滴外壳、逐窗背景通透度）和未验证的 Windows 安全/窗口/跨端路径。

## 证据目录

```text
qa/20261025-133554-windows-build1/
  W00/result.json
  W00/baseline-check.log
  W02/result.json
  W02/dart-tests.log
  W03/result.json
  ...
  W15/result.json
  source-manifest-final.json
```

`source-manifest-final.json` 在文档完成后生成，排除 QA、构建缓存、`dist` 和清单自身。W00 的基线清单保持冻结，不随实现更新。
