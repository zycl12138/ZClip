# RC-01 第五轮 Actions 证据（原生测试通过，发布构建失败）

- 运行：[40182544739](https://github.com/zycl12138/ZClip/actions/runs/40182544739)，提交 `19084b198cbc0dc8d5fec3aef89389bad4181f7d`。
- ARM64：Visual Studio 18 2026 18.11、CMake 4.4.4、`Visual Studio 18 2026`/`ARM64`、`arm64-windows-static-md`；Debug/Release 共 41 项测试全部通过，PE `0xAA64`；60 秒空闲探针通过。
- Release ZIP 构建阶段失败；日志捕获缺口由下一轮 `9dd9ad1` 修复。
