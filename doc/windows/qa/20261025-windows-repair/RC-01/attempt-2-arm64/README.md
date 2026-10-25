# RC-01 第二轮 Actions 证据（失败）

- 运行：[40179161953](https://github.com/zycl12138/ZClip/actions/runs/40179161953)，提交 `2cc1d5c4b575b65c244871dcbe3fbb76c56775e0`。
- ARM64 使用 Visual Studio Enterprise 2026 18.11.1、`Visual Studio 18 2026`/`ARM64` 生成器、`arm64-windows-static-md` 和 OpenSSL 3.5.9。
- 同一 `clipboard_service.cpp` 的 `PendingRead` 声明顺序错误导致原生编译失败；修复提交 `db1ce73`。保留失败日志作为修复前事实。
