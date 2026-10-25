# RC-01 第五轮 Actions 证据（原生测试通过，发布构建失败）

- 运行：[40182544739](https://github.com/zycl12138/ZClip/actions/runs/40182544739)，提交 `19084b198cbc0dc8d5fec3aef89389bad4181f7d`。
- x64：Visual Studio 17 2022、CMake 3.31.6、`x64-windows-static-md`、OpenSSL 3.5.9；Debug/Release 共 41 项测试全部通过，PE `0x8664`；60 秒空闲探针通过。
- 作业在 Release ZIP 构建阶段失败，但该轮构建步骤使用管道，脚本在产生输出前失败时未留下日志；下一轮工作流先预创建日志并用 `*>>` 捕获异常。
