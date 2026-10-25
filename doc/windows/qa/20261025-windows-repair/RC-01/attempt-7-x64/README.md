# RC-01 第七轮 Actions 证据（首次捕获 Flutter Runner 编译错误）

- 运行：[40184113710](https://github.com/zycl12138/ZClip/actions/runs/40184113710)，提交 `9dd9ad103aa1ebdf93b0813c527912b65a31d46c`。
- 前置检查全部通过：OpenSSL 3.5.9 overlay、`x64-windows-static-md`、VS2022 生成器、41/41 原生测试（PE `0x8664`）、60 秒空闲探针。
- `build-x64.log` 首次完整捕获 Release 构建失败：24 条错误全部来自 `clients/windows/windows/runner/desktop_service.cpp`，根因 4 个：
  - `error C3646/C4430` + 17 条 `C2065`：`TranslucencyPreview` 成员类型缺少 `using zclip::native::TranslucencyPreview;`，级联导致 `translucency` 未声明。
  - `error C2672/C2660`：`std::max(0, client.right - border * 2)`、`std::min(Dip(...), work.right - work.left)` 混用 `int` 与 `LONG`，推导失败后 `SetWindowPos` 参数数量报错。
  - `error C2352`：`DesktopService::ApplyShortcutIfNeeded` 在 `Impl` 成员函数内无限定调用。
  - `warning C4244`：`SetLayeredWindowAttributes` 的 `int`→`BYTE`。
- ARM64 同轮错误集合完全一致（见 `../attempt-7-arm64/build-arm64.log`），说明是源码问题而非架构问题。
- 上述四点已在 `8cdb13c` 修复；发布 ZIP 仍未产出，RC-01 保持 fail。
