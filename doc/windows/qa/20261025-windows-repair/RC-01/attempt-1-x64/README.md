# RC-01 第一轮 Actions 证据（失败）

- 运行：[40177381531](https://github.com/zycl12138/ZClip/actions/runs/40177381531)，提交 `014f7b515b5e73aa3868da3e8795b5973797a1b4`。
- 双架构均完成 vcpkg 依赖安装、OpenSSL 3.5.9 解析和 CMake 配置，随后在原生测试阶段失败。
- `cmake-cache-keys.txt` 证明 triplet/overlay/generator 正确；`vcpkg-list.txt` 证明 OpenSSL 3.5.9 已安装。
- `status.json` 为作业最终状态；日志因仓库 `.gitignore` 的 `*.log` 规则未被证据分支收录。下一轮工作流改为 `git add -f` 并记录完整构建/CTest 日志，不能用本轮缺失日志推断测试通过。
