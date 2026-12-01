# 实现与验收检查点

本文件可交给其他 AI 执行。先阅读 [最终规范](final-spec.md) 和 [详细设计](design.md)。现有代码可复用，不要求机械重写已经通过的部分；任何改动都应保持已确认行为。所有预期和示例均为**输出模板，不是已执行结果**。

## 执行约定

1. 先查看仓库 `AGENTS.md`，存在 `.codegraph/` 时先用 CodeGraph 理解代码。注释和接口说明用中文；单元测试用模拟依赖，不访问业务数据库。
2. 后续每项检查都保存为 `doc/mocos/qa/<实际版本或任务>/CP-XX.json`，日志、截图放同目录；不要覆盖历史证据。
3. 统一状态为 `pass`、`fail`、`blocked`、`unverified`。不得因缺少硬件把未执行项目写成通过；有未验证项时总体结论写 `partial`。已有旧格式检查文件保留原样。
4. 上游失败阻止依赖步骤宣称完成；独立任务可以继续。`depends_on` 引用检查点编号，`requirements` 引用最终规范编号。
5. 测试失败先复现再修复，保留红灯、绿灯及实际命令。不要只断言伪造状态或直接调用回调来替代真实键盘/指针事件。
6. 不读取私人剪贴板内容来制作证据；系统验收使用受控夹具。截图、日志不包含正文、密钥和完整配对资料。

## 统一输出格式

```json
{
  "checkpoint": "CP-00",
  "status": "unverified",
  "depends_on": [],
  "requirements": ["F-01"],
  "version": "实际版本与构建号",
  "cases": [
    {"id": "case-id", "expected": "可观察结果", "actual": "实际结果", "status": "unverified", "evidence": []}
  ],
  "commands": [{"command": "实际命令", "exit_code": null, "log": "相对证据路径"}],
  "unverified": ["尚未执行的具体项目及原因"],
  "next_allowed": ["下一个满足依赖的检查点"]
}
```

`actual` 必须是本轮观察；预期不能复制为实际。`evidence` 只引用存在的文件。每个检查点可扩展本节规定的附加字段，但不得省略结果、依赖和证据。

## CP-00：冻结范围与实现映射

**依赖：** 无。**对应：** F-01–F-45。

步骤：确认最终规范、工具链、当前代码与包版本；逐项标记“复用/修改/待实现/待实测”，识别旧方案与最终方案的差异。先核对不访问钥匙串、无需建组、局域网范围和触觉非必达，才可进入实现。

**预期输出：** 统一 JSON 加 `baseline`、`mapping`、`conflicts`；映射必须覆盖 F-01–F-45。

```json
{"baseline":{"spec":"final-spec.md","reference_build":"0.1.2+9"},"mapping":[{"requirement":"F-14","action":"复用并回归","files":["packages/zclip_ui/lib/src/business/desktop_app.dart"],"tests":["真实单击与操作按钮不冒泡"]}],"conflicts":[]}
```

**通过条件：** 每项需求有落点、缺口或待实测说明；没有把原型数据或未来跨网设计当作已实现能力；真正不明确的需求已向用户确认并记录。**后继：** CP-01。

## CP-01：单机核心、私有密钥与可靠存储

**依赖：** CP-00。**对应：** F-02、F-03、F-05 及存储章节。

步骤：无组初始化本机身份与历史；使用应用私有目录、0600 文件和 0700 目录，验证用途、所有者及链接；既有数据库缺密钥时阻断，不能生成替代密钥。复用既有加密记录集合，保持任务引用、水位与历史独立。

**预期输出：** 统一 JSON 加 `storage_boundary`；内存文件替身和仓储测试日志、无钥匙串静态检查记录。不得输出秘密、实际文件内容或密钥字节。

```json
{"storage_boundary":{"keychain_calls":0,"secret_file_mode":"0600","directory_mode":"0700","missing_key":"blocked","new_business_tables":0},"cases":[{"id":"solo-start","expected":"无需建组可使用本机历史","actual":"填写本轮结果","status":"unverified","evidence":[]}]}
```

**通过条件：** 单机初始化不启动强制配对；密钥用途错绑、链接、缺失等均拒绝；事务失败不伪报保存；历史删除不破坏有效任务及接收水位。**后继：** CP-02、CP-04、CP-07。

## CP-02：采集、启动代次和暂停恢复

**依赖：** CP-01。**对应：** F-06–F-11、F-43。

步骤：复用正常内容标准化；初始化后一次启动快照；操作 `{boot,count}` 与事件/任务原子提交；串行处理读快照、PNG 转换与暂停代次；自身来源抑制、暂停恢复只建基线。

**预期输出：** 统一 JSON 加 `capture_matrix`，每行给出新增历史数、任务数、任务 phase、目标自动写入次数。

```json
{"capture_matrix":[{"scenario":"同一操作重启两次","history_delta":1,"new_event_count":1,"phase":"backfill","target_write_count":0},{"scenario":"同正文重新复制","history_delta":1,"new_event_count":1,"phase":"按普通变化资格判断"}]}
```

**通过条件：** 覆盖无检查点升级、同操作重启、同文再次复制、暂停启动、恢复基线、自身写入、图片读取竞争、存储失败；启动事件在在线、断线重连、重试后目标写入次数始终 0；失败不推进检查点。**后继：** CP-03、CP-07。

## CP-03：历史取用、卡片信息带、预览和帮助

**依赖：** CP-02。**对应：** F-12–F-17、F-21–F-23。

步骤：卡片分区并改为真实单击复制；按钮独立命中；串行请求队列；复制反馈绑定请求/展示代次；预览唯一滚动；每窗口一个事件驱动提示宿主；同步原生帮助标签外观和坐标。

**预期输出：** 统一 JSON 加 `interaction_cases`；包含浅深/窄窗截图、真实输入 Widget 测试日志，截图声明是组件渲染还是原生应用。

```json
{"interaction_cases":[{"id":"A-copy-B-preview","expected":"A迟到完成不能关闭B预览","observed_route":"填写实际路由","status":"unverified"},{"id":"long-preview","expected_scrollbars":1,"observed_scrollbars":null,"status":"unverified"}]}
```

**通过条件：** 单击只写一次；预览/删除不写；滚动不写；成功才显示已复制；失败和反馈结束后入口恢复；A→B→A 顺序正确；慢回调不能关闭新窗口或其他路由；预览正文可选且只一条滚动条；提示跟随、翻转、8px 避让、按钮键盘激活均正确。**后继：** CP-05、CP-08。

## CP-04：原生窗口、主题与导航

**依赖：** CP-01。**对应：** F-18–F-20、F-24–F-27。

步骤：系统工具栏同排承载窗口控件及快捷列表；统一容器托管 Flutter 子控制器；两窗裁剪16px圆角；共享毛玻璃开关与主题；导航保存后折叠，状态不丢失。

**预期输出：** 统一 JSON 加 `window_matrix`；记录浅/深/系统、毛玻璃开/关、导航展开/收起和最窄窗口的观察及证据路径。

```json
{"window_matrix":[{"theme":"dark","frosted":true,"sidebar":"collapsed","rounded_corner":"待观察","native_controls":"待观察","state_preserved":null,"status":"unverified"}]}
```

**通过条件：** 无重复顶部栏/软件收起按钮；红黄绿与快捷列表同排，点击可用；关闭只隐藏、最小化后可唤回、全屏可恢复；圆角无方形露底；减少透明度不改偏好；导航保存失败不切换。**后继：** CP-05、CP-06。

## CP-05：浮窗操作、吸附水滴与可取消状态机

**依赖：** CP-03、CP-04。**对应：** F-29–F-37。

步骤：唯一浮窗/副引擎；原生三个按钮及空白拖动；Esc 优先级；四边吸附自动固定、水滴外壳、收起展开；取消旧动画和反馈，隐藏时停止无用采样。

**预期输出：** 统一 JSON 加 `edge_matrix`、`cancellation_cases`、`haptics`；四边分别记录贴齐、收起、把手展开及按钮/Esc。

```json
{"edge_matrix":[{"edge":"left","dock":"unverified","collapse":"unverified","reveal":"unverified","buttons_after_reveal":"unverified"}],"haptics":{"required_physical_sensation":false,"note":"保留可选请求，不继续调试体感"}}
```

**通过条件：** 四边阈值24/36px，动画后才收起；80/220ms时序、输入1秒保护、8px把手及16px感应正确；正文不拉伸；焦点不永久阻止收起；按钮/尺寸/材质切换后仍能操作；两种固定状态Esc均可关闭；装饰不截获点击；只存在必要的唯一计时任务。触觉不以主观体感作为阻断条件。**后继：** CP-08。

## CP-06：通透度、设置迁移和输入可靠性

**依赖：** CP-04。**对应：** F-25–F-28。

步骤：新字段优先迁移；两条滑杆背景独立预览，主指针身份与键盘调节分开；预览→可靠 settings→end；串行保存，失败回滚；同一防抖窗口提交全部待保存字段。

**预期输出：** 统一 JSON 加 `save_observations`，列出输入期间和停止后的保存次数、最终显示/保存值、是否保留正确焦点。

```json
{"save_observations":[{"scenario":"右键后连续Left四次","during":0,"after_debounce":1,"displayed":96,"saved":96},{"scenario":"异步保存完成后继续Left","first":99,"second":98,"refocus_required":false}]}
```

**通过条件：** 真正鼠标按住0次、松开1次；键盘200ms合并；右/中键不改变节奏；取消不保存拖动值；同帧结束后无迟到preview；保存中修改按序处理；失败恢复；离开/释放无回调；先调主再调浮和反向都不丢值，原型重载也正确；原生窗口/搜索不重建。**后继：** CP-08。

## CP-07：信任、加密投递和新旧保护

**依赖：** CP-01、CP-02。**对应：** F-03、F-04、F-38–F-45。

步骤：手动发现及限时核对；管理签名与授权版本；正式TLS对端绑定；逐事件加密、逐目标任务与签名回执；来源补发、撤销、重复确认及并发本机操作保护。

**预期输出：** 统一 JSON 加 `security_matrix`、`delivery_matrix`；真实密码测试向量和模拟网络结果分别标注，不能把模拟双节点写成真实双机。

```json
{"delivery_matrix":[{"target":"mock-A","saved":true,"clipboard_written":false,"phase":"backfill","evidence_kind":"memory-test"}],"security_matrix":[{"scenario":"伪造目标回执","expected":"拒绝且不推进状态","actual":"填写本轮结果","status":"unverified"}]}
```

**通过条件：** 拒绝越权、核对过期/拒绝、旧授权/同版冲突、公钥替换、错误目标、篡改、伪造确认；重复与重启不新增/重写；离线与启动任务不升级；迟到图片不覆盖较新本机操作；队列满/多目标部分失败真实显示；管理离线已有成员可用的代码路径通过模拟。真实系统结果留待 CP-09。**后继：** CP-08。

## CP-08：原型、文档、全量检查及交付包

**依赖：** CP-03、CP-05、CP-06、CP-07。

步骤：更新单文件原型和本目录最终文档；运行客户端、原生、无钥匙串检查及Release构建；验证签名、版本、架构、ZIP与SHA；对齐源码、包和证据版本。

```sh
bash scripts/check.sh clients
bash scripts/check-macos-native.sh
bash scripts/check-no-keychain.sh
bash scripts/build-macos.sh release
codesign --verify --deep --strict dist/ZClip.app
unzip -tq dist/ZClip-macos.zip
shasum -a 256 -c dist/SHA256SUMS
```

**预期输出：** 统一 JSON 加 `release`、`test_totals`、`doc_links`；每个命令有退出码和独立日志。

```json
{"release":{"version":"填写实际值","build":"填写实际值","sha256":"填写实际64位摘要","signature":"ad-hoc","archs":["填写实际架构"]},"test_totals":{"passed":0,"failed":0,"skipped":0},"doc_links":{"broken":0}}
```

**通过条件：** 必要命令退出0，测试无未解释失败，既有用例未被删除以凑通过；正确标明跳过及无法执行项；包内版本/源码/验收一致；无虚构截图和明文资料；原型模拟启动，不擅自读取浏览器剪贴板。测试数量随版本变化，不能硬编码155项作为未来通过标准。**后继：** CP-09。

## CP-09：真实系统验证与最后结论

**依赖：** CP-08。

步骤：从交付路径冷启动同一版本，用受控夹具验证单机全流程；有硬件时执行双机断互联网配对/同步、安全负面场景、休眠/断网/重启及多显示器；测量实际延迟、CPU/RSS/图片峰值并做泄漏归因。

**预期输出：** 统一 JSON 加 `hardware`、`native_cases`、`two_mac`、`resources`、`overall`。每项写明实际包哈希；以时间、版本和设备绑定证据。示例为没有第二台Mac的合法边界写法：

```json
{"overall":"partial","two_mac":{"status":"unverified","reason":"没有第二台Mac","cases":[]},"resources":{"status":"unverified","note":"未完成长时压力与进程级泄漏归因"}}
```

**通过条件：** 已执行项目有可复核事实；所有未执行项明确列出；不把旧版通过或模拟测试迁移成当前包实测。只有本地功能、原生交互、真实双机同步、安全负面及Release都通过，才能给出完整交付通过；目前硬件范围下应给出“本机参考版本/部分验收”，不阻碍诚实交付。

## 最终交接输出

提交一份简短 Markdown：实际改动、包路径与摘要、完成检查点、失败/待验证、证据入口。只有发现明确需要返修的问题时，再输出可一键复制的修复 Markdown，逐项包含现象、文件/调用路径、前置检查点、预期输出示例和通过条件；没有明显不符合项则不制造返修任务。
