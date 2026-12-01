# RC-01 第七轮 Actions 证据（ARM64，Runner 编译错误与 x64 一致）

- 运行：[40184113710](https://github.com/zycl12138/ZClip/actions/runs/40184113710)，提交 `9dd9ad103aa1ebdf93b0813c527912b65a31d46c`。
- 前置检查通过：OpenSSL 3.5.9 overlay、`arm64-windows-static-md`、VS2026 生成器、41/41 原生测试（PE `0xAA64`）、60 秒空闲探针。
- `build-arm64.log` 记录 24 条错误，错误码分布与 x64 完全相同（`C3646`/`C4430`/17×`C2065`/`C2352`/`C2672`×3/`C2660`），均来自 `desktop_service.cpp`，因此 ARM64 阻塞点不是工具链而是同一处源码。
- ARM64 Flutter 使用自建 `windows_arm64` ABI 引擎，本轮失败发生在 C++ Runner 编译阶段，尚未进入 AOT/打包校验。
