# 独立验收结果

日期：2026-10-25。源码及CI基准：`b7cca246c3cdd5733d90f11e928c1aec22477b20`。

**结论：failed。当前实现不能认定为Windows可运行交付。** 本次按要求将当前源码推送到GitHub main，未修改业务实现；新增工作流、独立回归探针与验收证据。

## 实际结果

| 项目 | 结果 |
|---|---|
| 本地Dart格式、Flutter分析 | 通过 |
| 本地既有Dart/Flutter测试 | 121项通过 |
| 本地macOS原生测试 | 48项通过，见macos-native.txt |
| 独立退出探针 | 1项失败，见quit_probe_test.dart、quit-probe.txt |
| 常规Actions客户端和服务端 | 两项通过，见下列Checks运行 |
| Windows x64原生检查 | CMake配置失败，未进入有效原生测试/Release构建 |
| Windows ARM64原生检查 | 原生Dart ABI通过；CMake配置失败，未生成Release |
| 真实窗口、跨端及资源 | 未验证；Actions不能替代 |

## GitHub证据

- [当前常规Checks](https://github.com/zycl12138/ZClip/actions/runs/40174010965)
- [当前双架构Windows验收](https://github.com/zycl12138/ZClip/actions/runs/40174010966)
- [首轮Windows验收](https://github.com/zycl12138/ZClip/actions/runs/40173787375)：ARM安装器无法解析预编译SDK，后续工作流改为官方固定tag源码自举，保留历史失败。

当前x64日志见actions-windows-x64.txt，ARM64见actions-windows-arm64.txt。两端均明确报OpenSSL3.5.9不存在于锁定版本数据库、后续triplet为字面变量；ARM64另报VS生成器不匹配。引导脚本未传播依赖安装失败。

## 交接

- [结构化返修指令](repair-instructions.md)：每步有依赖、输出格式、示例和通过条件。
- [机器可读结果](result.json)。
- [逐文件审阅覆盖](review-coverage.json)：重点路径验收，不是全仓逐行审计。初次导入共250个OCR可审阅文件，15个完整审阅，9个另做关键路径核查，其余明确标注未完整审阅。自动化测试范围独立于逐行审阅范围。

历史文档中的结果未改写为本轮成功。新增证据本身使用后续docs提交保存，生产代码与上述基准一致，不重新触发未变更源码的CI。
