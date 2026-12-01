# 仓库贡献指南

## 项目结构与模块组织

ZClip 已建立完整多端工程结构，`doc/architecture.md` 是设计基准，`doc/project-structure.md` 记录模块映射。四个独立 Flutter 应用位于 `clients/windows`、`clients/macos`、`clients/android`、`clients/ios`；共享核心、平台边界、桌面运行时和 UI 位于 `packages`，Go 模块化服务位于 `server`。当前 macOS 与 Windows 已实现本机剪贴板历史、桌面集成与局域网端到端加密同步（仍待真实双机联调与多环境验收），Android/iOS 仍为页面外壳，Go 服务端仍为健康检查骨架。测试和资源归属对应模块。

## 构建、测试与开发命令

工具版本见 `.flutter-version` 和 `.go-version`。在根目录执行 `bash scripts/bootstrap.sh` 安装 workspace 依赖，执行 `bash scripts/check.sh` 运行现有检查；可追加 `clients`、`server` 或 `windows` 只检查一侧。`windows` 是在非 Windows 宿主上的本地预检组合（PowerShell AST 检查、PE 解析单元测试、MinGW 交叉语法检查），通过后才推送 Actions，避免用几十分钟的 CI 轮次发现低级错误。也可使用模块命令：

- Flutter：根目录 `flutter pub get` 安装依赖、`flutter analyze --no-pub` 执行静态检查；`packages/zclip_ui` 中运行 `flutter test --no-pub`；`bash scripts/run-client.sh macos` 启动 macOS 应用，其他平台替换参数，手机可附加 `-d <设备ID>`。
- 纯 Dart：`zclip_core` 与 `zclip_platform` 保持纯 Dart；有测试及对应测试依赖时在包目录运行 `dart test`。根目录检查脚本按包类型选择测试命令，不为只有目录说明的模块创建空测试。
- Go：在 `server` 中运行 `go build ./...`、`go test ./...`、`go vet ./...`；根目录可用 `bash scripts/run-server.sh` 启动。

引入其他平台的开发命令时，同步补充文档。

## 代码风格与命名规范

使用 `dart format .` 格式化 Dart 代码，采用两个空格缩进、`snake_case.dart` 文件名、`UpperCamelCase` 类型名和 `lowerCamelCase` 成员名。Go 使用 `gofmt` 格式化，缩进由工具统一为制表符，包名使用小写。平台专属代码应封装在适配层中。保持 Markdown 表格与 Mermaid 图语法有效。


## 编码规范
- 尽量保持性能，减少查询数据库的次数，尽量不要在循环中操作数据库
- 生成的代码方法上需要加上文档注释，重要的业务逻辑需要加上单行注释
- 如果方法只用一次尽量不要抽成单独的方法，如果方法后续可能都需要可以抽离成单独的工具类
- 代码要尽量简约，易维护，易扩展
- 边写边重构，重复代码或逻辑尽量抽离出来，方便后续维护
- 重构的时候需要考虑是否可以上设计模式，切记不要过度设计
- 对于后面可能要扩展的点最好使用一些设计模式，但是千万不要过度设计，我的想法是在没有明确或者短期内不会进行扩展的功能则不需要考虑设计模式
- 要考虑事务，但是尽量不要出现可能的长事务情况
- 如果遇到类似的业务可以考虑寻找目前代码相似的实现逻辑进行实现或复用

## 强制规范
- 所有注释，接口文档说明等都使用中文
- 必须要有单元测试
- 遇到不明确得一定要询问我，不要自己进行推导
- 单元测试数据自己进行mock，不要操作任何数据库
- 如果正常执行单元测试有问题可以尝试本地反射执行单元测试用例
- 如果是制作原型的html交互页面，则尽量生成单个html页面
- 和业务无关的表不要进行新建，除非我明确要求
- 在保证业务功能正常的情况下，要尽量保证CPU占用以及内存占用尽量极致的小，并且一定不能出现内训泄漏的情况，在设计之初就需要考虑这一点

### 注释适用范围

中文注释与方法文档覆盖全部自维护代码，包括 Dart、Go、脚本、可维护的原生启动模板和 HTML 原型。具名函数、构造函数、访问器及重写方法同样需要中文文档注释；标准标识符、协议字段、命令、代码示例和版权声明保留原样。

不手工翻译 Flutter 管理或重新生成的文件（如 `GeneratedPluginRegistrant.*`、`generated_plugin_registrant.*`、`generated_plugins.cmake`、`Flutter`/`flutter` 工具目录及 `ephemeral`）、Xcode 生成的工程结构注记、锁文件、构建缓存和第三方 Gradle 包装脚本。不要修改版权声明或工具识别标记。Dart 公共成员文档由 `public_member_api_docs` 检查，其他自维护方法文档仍需随代码审查核对。

## 测试规范

当前未设置测试覆盖率门槛。使用 Flutter 的 `flutter_test`、纯 Dart 的 `test`（存在测试时再添加依赖）和 Go 的 `testing`，测试文件分别命名为 `*_test.dart` 和 `*_test.go`。现有测试覆盖页面外壳、三种主题、公共页面布局、配置、健康路由及服务生命周期。生命周期单元测试使用手写假服务，不绑定端口、不访问数据库。Apple 原生测试目标暂未添加用例，不以空测试报告通过。业务实现后重点覆盖重复投递、剪贴板同步回环、过期更新、离线恢复、设备授权、逐目标择路、安全失败阻断及可验证确认。说明实际执行的检查和尚未测试的平台。

## 提交与 Pull Request 规范

当前目录没有可供参考的 Git 历史。提交信息采用 Conventional Commits 格式，主题使用祈使语气，例如 `docs: clarify offline delivery`。PR 应说明行为变化、关联相关问题、列出验证结果；涉及界面变更时附截图。模块职责变化时，同步更新架构文档。

## 安全与架构约束

禁止将剪贴板明文、私钥或配对凭据提交到仓库或写入日志。所有局域网、P2P、中转、补收和重试内容路径必须保持应用层端到端加密；安全校验失败须阻断，不能绕过校验或降级明文。保持局域网同步独立于服务器运行的能力。API 字段、数据结构、算法和容量限制在模块落地时通过详细设计确定。

## 文档保护与持续维护（强制）

- 修改代码时不得擅自删除或删减文档，包括 `doc/`、根目录及各模块的 `README.md`、`AGENTS.md`，以及文档引用的原型、截图、协议、清单和验收证据。它们属于长期项目资产，不得以“非业务文件”“瘦身”“清理缓存”或重构为由移除、清空或用简略版本覆盖。
- 代码行为或模块职责变化时，保留既有设计、约束和背景，增补变更说明或精确修正相关段落；不得顺带合并、压缩或删除其他章节。过期内容应标注历史适用范围，必要时保留原文归档及索引，不得直接抹去。
- 只有用户明确要求删除、合并、迁移或缩减相应文档时才可执行，并在变更说明中列明路径和影响。未经明确要求，不运行会清除上述资料的清理命令，也不得将其加入 `.gitignore` 逃避版本管理。
- 恢复文档优先采用 Git 历史原文，保留现存较新文件。历史验收记录只代表记录时的验证，不得改成当前通过，也不得用新的结果覆盖旧证据。
- 每次代码变更交付前，检查 `git diff --name-status -- doc/ AGENTS.md README.md ':(glob)**/*.md'` 及相关附件差异；发现未经授权的文档删除、内容缩减或引用缺失，先修复后交付。新文档和附件应能被 Git 正常识别，不通过忽略规则隐藏。
- 文档导航见 `doc/README.md`；本次恢复来源与逐文件校验信息见 `doc/recovery/2026-11-07.json`。文档清单是恢复时点记录，后续合法更新应保留来源说明，而非伪装为恢复原文。

<!-- CODEGRAPH_START -->

## CodeGraph 使用规则

如果存在 `.codegraph/` 目录，在使用 grep、搜索文件或阅读代码前，先使用 `codegraph_explore` 或 `codegraph explore "<symbol or question>"`。查询具体文件或符号可获取当前带行号的源码与调用路径。如果 MCP 工具采用延迟加载，先加载对应工具。如果目录不存在，跳过 CodeGraph；用户未要求时，不要初始化索引。

In repositories indexed by CodeGraph (a `.codegraph/` directory exists at the repo root), reach for it BEFORE grep/find or reading files when you need to understand or locate code:

- **MCP tool** (when available): `codegraph_explore` answers most code questions in one call — the relevant symbols' verbatim source plus the call paths between them, including dynamic-dispatch hops grep can't follow. Name a file or symbol in the query to read its current line-numbered source. If it's listed but deferred, load it by name via tool search.
- **Shell** (always works): `codegraph explore "<symbol names or question>"` prints the same output，每次我询问你问题之前需要进行一次同步，命令`codegraph sync`。

If there is no `.codegraph/` directory, skip CodeGraph entirely — indexing is the user's decision.
<!-- CODEGRAPH_END -->
