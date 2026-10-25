# RC-01 第八轮 Actions 证据（Runner 首次编译链接成功，失败点转移到发布脚本）

- 运行：[40186427880](https://github.com/zycl12138/ZClip/actions/runs/40186427880)，提交 `a8816501c9f58b2467c4a86598115315bcffa677`，job 状态 `failure`。
- 前置检查全部通过：`check-x64.log`（Dart/Flutter 格式、分析、四包测试）、`native-x64.log`（VS2022 17.14 + CMake 3.31.6，`x64-windows-static-md`，Debug/Release 原生测试 `pe_machine 0x8664` 均 pass，见 `native-check.json`）、`network-idle-x64.log` 与 `network-idle.json`（60 秒空闲无周期轮询）。
- 关键进展：`build-x64.log` 首次出现 `√ Built build\windows\x64\runner\Release\zclip_windows.exe`，即 `8cdb13c` 修复的 4 类源码错误已消除，第七轮的 24 条 MSVC 错误全部消失；剩余仅有 `mdns.h` 的 3 条 `warning C4244`（第三方头文件，runner 未启用 `/WX`）。
- 新暴露的阻塞（同一日志尾部）：
  - `LINK : warning LNK4098: defaultlib 'MSVCRTD' conflicts with use of other libs` — Release 链接混入调试 CRT defaultlib，链接器只告警，产物可能导入 `ucrtbased.dll`/`vcruntime140d.dll`。
  - `Where-Object: build-windows.ps1:172 A parameter cannot be found that matches parameter name 'and'.` — `Test-Path x -and Test-Path y` 未加括号被绑定成参数，导致运行库挑选中断，候选 ZIP 未产出。
- 同一轮 ARM64 结果一致，见 `../attempt-8-arm64/build-arm64.log`。
- 本轮结论：原生编译链接层面的 RC-01 阻塞已清除；发布流水线（PowerShell 绑定 + 调试 CRT 检查）仍未通过，RC-01 保持 fail。
