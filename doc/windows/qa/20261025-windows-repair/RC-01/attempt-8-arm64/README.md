# RC-01 第八轮 Actions 证据（ARM64 Runner 同步编译链接成功）

- 运行：[40186427880](https://github.com/zycl12138/ZClip/actions/runs/40186427880)，提交 `a8816501c9f58b2467c4a86598115315bcffa677`，job 状态 `failure`。
- 环境：`environment-arm64.txt` 与 `native-check.json` 记录 Visual Studio Enterprise 2026 18.11.12315.225、CMake 4.4.4、生成器 `Visual Studio 18 2026` / 平台 `ARM64`、triplet `arm64-windows-static-md`（`cmake-cache-keys.txt`）。
- 前置检查全部通过：`check-arm64.log`（Dart/Flutter）、`native-arm64.log`（Debug 与 Release 原生测试均 `pe_machine 0xAA64`、`tests pass`）、`network-idle-arm64.log` + `network-idle.json`（60 秒空闲）。
- 关键进展：`build-arm64.log` 出现 `√ Built build\windows\arm64\runner\Release\zclip_windows.exe`，物理 ARM64 宿主首次完成 Flutter Release 编译链接；第七轮 24 条源码错误清零。
- 与 x64 完全一致的两处新问题：
  - `LINK : warning LNK4098: defaultlib 'MSVCRTD' conflicts with use of other libs`（`zclip_windows.vcxproj`，Release），说明调试 CRT 注入与架构无关。
  - `Where-Object: build-windows.ps1:172 A parameter cannot be found that matches parameter name 'and'.`，发布脚本运行库挑选失败，候选 ZIP 未产出。
- 附带信息：CMake 4.4.4 对 `SQLite::SQLite3` 报弃用告警（建议 `SQLite3::SQLite3`），已在后续提交按目标存在性兼容两种命名。
- 本轮结论：ARM64 原生与编译链接绿灯；发布流水线仍未通过，RC-01 保持 fail。
