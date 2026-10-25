# RC-01 第六轮 Actions 证据（发布构建失败，日志捕获缺口）

- 运行：[40182976994](https://github.com/zycl12138/ZClip/actions/runs/40182976994)，提交 `e6a3e1a52a763cc7eeef1a36b74c8e464699d539`。
- 两架构 bootstrap、Dart/Go 检查、41 项原生测试与 60 秒空闲探针全部通过（`check-*.log`、`native-check.json`、`network-idle.json`）。
- 发布构建仍失败，但本轮 `build-windows.ps1` 调用点在脚本产生任何输出前抛出异常，工作流没有留下 `build-*.log`；这一缺口由 `9dd9ad1` 修复（预创建日志 + `*>>` 重定向 + try/catch）。
- 结论：本轮只能证明依赖与原生测试成立，不能推断 Flutter Runner 编译状态。
