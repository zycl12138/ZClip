# Windows 验收返修指令

## 基准与执行纪律

- 验收基准提交：`b7cca246c3cdd5733d90f11e928c1aec22477b20`。修复前记录实际 HEAD；后续提交可以不同，但必须说明变更关系。
- 仓库：`zycl12138/ZClip`；原需求以本次对话已确认决策、总体架构、macOS 最终规范和 Windows 原型为准。
- 本轮结论为 `failed`，不是仅缺硬件：原生构建被阻断、背景通透度为空实现、水滴轮廓未实现，另有退出与空闲资源问题。
- 不扩展远程/P2P/中转、DPAPI、凭据管理器或安装器。不修改既有信任模型和协议 v1，不以删除测试或关闭检查解决失败。
- 存在 `.codegraph/` 时先使用 CodeGraph；中文注释和方法文档；单元测试全部 mock，不使用任何数据库，包括 SQLite 内存库。真实系统测试使用隔离测试目录与合成夹具。
- 不把代码存在、Dart 模拟测试、编译通过、云主机运行或物理设备验证混为同一结论。
- 执行顺序：RC-00 → RC-01；RC-02/03/05 的原生验证依赖对应架构 RC-01；RC-04 的 Dart 回归可独立执行；RC-01～05 完成后 RC-06 → RC-07。
- 按架构、OS 和验证层级判定依赖；缺少物理 ARM64 不阻断 x64 独立验证，但最终不得宣称全部硬件通过。
- 新证据保存到 `doc/windows/qa/<新run-id>/`，不得覆盖本目录及历史结果。

## 所有检查点的输出契约

每步输出 `<检查点>/result.json`，日志、截图、测试源文件放同目录。下面各步示例是 `details` 的扩展字段，不替代统一格式；示例不是已执行结果。

```json
{
  "checkpoint": "RC-01",
  "status": "unverified",
  "commit": "实际提交SHA",
  "depends_on": [{"checkpoint":"RC-00","target":"windows-x64","result_sha256":"实际摘要"}],
  "target": {"os_build":"实际值","architecture":"x64","environment":"github-hosted"},
  "cases": [{"id":"case-id","level":"unit-mock","expected":"可观察预期","actual":null,"status":"unverified","evidence":[]}],
  "commands": [{"command":"实际命令","exit_code":null,"log":"实际存在的相对路径"}],
  "details": {},
  "unverified": []
}
```

通过规则：当前目标必需用例全部通过、前置满足、证据存在且对应同一源码/产物才可 `pass`；实际不符合写 `fail`，环境阻断写 `blocked`，未执行写 `unverified`。汇总只有在全部必需项通过时为 `complete`；仅剩明确硬件/OS待测为 `partial`；仍有实现或构建失败则为 `failed`。

## RC-00：冻结失败事实与修复范围

**依赖：** 无。

**指令：** 阅读本目录 `result.json`、`quit-probe.txt`、两份 Actions 日志及原 W08/W09；记录 HEAD、工具链、依赖锁和待修复用例。保留本次失败证据，建立 F01～F06 与修复提交的映射。

**预期输出：** `result.json`、`failure-map.csv`。CSV 列为 `发现编号,现象,定位,修复检查点,回归用例,证据`。

```json
{"baseline":"b7cca246c3cdd5733d90f11e928c1aec22477b20","known_failures":["dependency-resolution","literal-triplet","arm64-generator","translucency-noop","liquid-shell-missing","quit-accepts-copy","idle-polling","release-provenance"]}
```

**通过条件：** 每项失败有定位和回归用例；未验证硬件与已确认缺陷分开；不根据旧版截图声明 Windows 功能通过。

## RC-01：修复依赖、失败传播和双架构构建

**依赖：** RC-00。

**已证实现象：** 两种架构均出现 `no version database entry for openssl at 3.5.9`，随后仍输出“Windows 工具链已准备”。CMake 收到字面量 `$triplet`。ARM64 Runner 当前为 VS2026，脚本硬编码 VS2022 生成器，出现找不到 Visual Studio。

**指令：**

1. 保留方案指定 OpenSSL 3.5.9 LTS；用固定来源、摘要和补丁的 overlay port 使其可解析，更新依赖锁。不要静默改成不同系列。
2. 给 git、vcpkg、Flutter、Python 等原生命令补齐退出码检查；任一依赖准备失败必须非零退出，不能写入成功环境文件或继续报告成功。
3. 用明确的字符串参数数组传递 CMake `-D` 参数；检查生成的 CMakeCache，triplet 必须是 `x64-windows-static-md` 或 `arm64-windows-static-md`，不能含字面变量。
4. 根据实际安装且与固定 Flutter 兼容的 VS 选择生成器，或准备明确兼容的构建环境，不以 x64 仿真替代 ARM64 产物。
5. 保留当前 ARM64 官方 Flutter 3.47.7 源码自举和 `Abi.windowsArm64` 检查；在两种 Runner 上实际编译 C++、运行测试、构建 Release。

**预期输出：** 双架构 Actions 链接、配置/编译/CTest 日志、实际依赖版本、CMakeCache关键项、PE架构结果。

```json
{"dependencies":{"openssl":"3.5.9","resolution":"pinned-overlay","source_sha256":"实际摘要"},"triplet":"arm64-windows-static-md","generator":"实际兼容生成器","dart_abi":"windows_arm64","native_tests_exit":null,"pe_machine":null}
```

**通过条件：** 依赖错误注入会立即停止；成功路径两架构配置、编译、链接、CTest均退出0；PE分别为 `0x8664`、`0xAA64`；不再存在“准备失败但成功报告”。之后才允许把 Windows 原生构建标为通过。

## RC-02：实现真实双窗背景通透度

**依赖：** 对应架构 RC-01。

**定位：** `clients/windows/windows/runner/native_bridge.cpp` 的 `desktop.appearancePreview/End` 当前仅返回成功；`desktop_service.cpp` 只保存通透度数值。

**指令：** 使用经过验证的公开背景合成层及主题遮罩实现两个独立字段；0%背景不透明、100%系统材质最大通透，不能降低文字/图片/按钮或整窗透明度。实现 sessionId、preview → 可靠 settings → end、旧回调失效、失败回滚。只有真实不支持的系统组合才允许不透明回退，不能将“未实现”描述为“不支持”。

**预期输出：** mock调用轨迹、保存次数JSON、同一候选包的两窗0/50/100%对照截图及系统能力矩阵。

```json
{"scenario":"main=20,floating=80","expected":{"independent":true,"foreground_opacity":1,"drag_save_count":1,"late_preview_after_end":0},"observed":null}
```

**通过条件：** 两窗实际背景可独立变化；仅主按钮拖动有效，松开保存一次；键盘200ms合并且跨字段不丢值；取消/保存失败恢复可靠值；系统不支持时滑杆禁用但保留设置；不能只断言桥接返回成功。

## RC-03：补齐水滴外壳轮廓和取消路径

**依赖：** 对应架构 RC-01；合并验收须同时覆盖 RC-02。

**指令：** 补齐实际贴齐时外壳颈部、肩部收拢与回弹；保持正文和原生按钮布局；统一背景/内容/边框的16DIP裁剪。保持24/36DIP阈值、140/260ms过渡、80/220ms展开收起、8DIP把手和16DIP感应。新拖动、关闭、重显、DPI/显示器及辅助外观变化必须取消旧动画。

**预期输出：** 四边 `edge-matrix.csv`、纯状态机测试和原生录屏；CSV列 `edge,preview,attach,shell,collapse,reveal,click_through,cancel,evidence`。

```json
{"edge":"left","expected":{"shell_deforms":true,"content_transform":"identity","decorative_hit_test":false,"cancelled_callbacks":0},"observed":null}
```

**通过条件：** 四边均能观察到外壳轮廓变化；不能只移动位置或绘制被窗口盖住的连接图；正文不变形，装饰不挡其他应用；减少动态效果降为短淡入；取消后没有迟到位置回调或残留遮罩。

## RC-04：关闭退出期间的新命令入口

**依赖：** RC-00；Dart单元测试可先执行，原生联调依赖 RC-01。

**已证实：** 本目录 `quit_probe_test.dart` 使用内存替身复现：开始 `quit` 后的新复制仍被接纳，预期拒绝的断言失败。

**指令：** 在主控制器接纳退出时同步进入 quitting 状态，关闭新增复制/发送等会产生工作的入口；合并重复退出请求。保留已接纳请求的顺序与结果，等待其落定后关闭核心和原生资源；保留真实超时提示，不强制释放仍被使用的对象。不能用轮询等空闲。

**预期输出：** 将独立探针整理为正式包内回归用例；记录退出、复制、持久化和原生清理顺序，保留本次红灯及修复绿灯。

```json
{"scenario":"copy-A → quit → copy-B","expected":{"accepted_before_quit":1,"accepted_after_quit":0,"writes":1,"native_quit_after_idle":true},"observed":null}
```

**通过条件：** 新复制/发送收到受控错误且不进入队列；先前请求完成；重复退出不重复清理；超时保留进程和待发资料；失败不伪报成功；探针由失败变为通过，原有121项测试保持通过。

## RC-05：移除无任务时的20ms网络轮询

**依赖：** RC-00；原生构建及验证依赖对应架构 RC-01。

**定位：** `NetworkService` 初始化即建立线程，`Loop()` 每20ms执行 `Tick()`；`Stop()` 清理连接但不结束或阻塞该循环。本次未测实际CPU百分比，结论是固定空闲唤醒不符合事件驱动约束。

**指令：** 改为命令、套接字事件、停止信号及最近真实截止时间驱动的可取消等待。没有发现、连接、重试或到期任务时阻塞；新任务和退出能够唤醒。保留TLS背压、帧上限、16会话和收发各64MiB限制，不因优化丢失命令或降低安全。

**预期输出：** 可注入时钟/等待器的mock测试、唤醒计数、停止/重连测试及原生空闲观察。

```json
{"scenario":"无组且双窗隐藏60s","expected_periodic_network_poll_wakeups":0,"actual_periodic_network_poll_wakeups":null,"shutdown_wakes_waiter":null}
```

**通过条件：** 无任务路径没有固定50Hz唤醒；暂停和Stop后无多余轮询；到期重试及时、新任务可唤醒、退出可结束；不把单次CPU低读数替代机制和长期验证。

## RC-06：让候选包与源码、模式和版本真正绑定

**依赖：** 对应架构 RC-01～05通过。

**已确认问题：** `-BuildNumber` 只用于ZIP/JSON名称，未传给Flutter；产物递归按修改时间选择；验证器只转抄 `source_manifest_sha256`，不重算源码身份；缺运行库时只警告。

**指令：** 按目标架构和Mode取确定构建目录；传入实际build-number并核对PE版本。将稳定源码清单随包交付，验证清单文件摘要和内容聚合，绑定commit、版本、模式、架构与ZIP。要求AOT资源、Flutter DLL、匹配架构的必要MSVC运行库及许可证齐全；缺失时失败，不生成合格Release结论。清单时间字段不能造成同源码聚合身份漂移。

**预期输出：** 双架构ZIP、release JSON、源码清单、PE版本检查和篡改/缺文件负面用例。

```json
{"expected":{"wrong_source_rejected":true,"missing_aot_rejected":true,"missing_crt_rejected":true,"zip_version_equals_pe_version":true,"debug_bundle_rejected_as_release":true},"observed":null}
```

**通过条件：** 改源码、替换清单、删AOT或CRT、混入其他架构/Debug、错误版本均被拒绝；干净机器解压运行成功；同一包重复验证身份稳定；双架构都不是仅压缩成功。

## RC-07：用同一候选包补齐系统验收并收口

**依赖：** 对应目标 RC-06；按目标依赖，缺ARM物理设备不阻断x64。

**指令：** 使用RC-06固定ZIP和SHA，执行真实剪贴板、外部文本/图片粘贴、ACL/WAL、窗口按钮、Esc/IME、快捷键冲突、DPI/多显示器及休眠。断互联网保持LAN，完成Windows↔macOS发现、双方核对、授权、双向三类内容、补发、重启和安全负面场景。每可用环境空闲至少2小时；预热后三轮，每轮100次双窗开关、1000条文本、100张受控图片并穿插断网重连。缺第三节点的管理离线/多目标场景如实列为未验证。

**预期输出：** `system-matrix.csv`、`interop-matrix.csv`、`resource-samples.csv`、录屏、`acceptance-summary.json`和交接Markdown。每行包含包SHA、OS、架构、环境和证据。

```json
{"software":"实际结果","x64_system":"实际结果","arm64_cloud_or_vm":"实际结果","physical_arm64":"unverified","interop":"实际结果","resources":"实际结果","overall":"按规则计算"}
```

**通过条件：** 启动/补发永远仅历史，重复不新增不重写，篡改/错误身份/伪造确认阻断，较新本机操作不被旧内容覆盖；窗口和输入符合原规范；资源有界且无随轮次持续增长的自维护对象/句柄。Actions通过不能替代Windows10、真实双机、桌面视觉和长期资源证据。任何重建使受影响下游证据失效。仍有实现失败写failed；只剩明确硬件边界写partial；全部完成才写complete。
