# ZClip Windows 详细设计

更新日期：2026-10-25。本文描述仓库中实际写入的 Windows 实现和已知边界。产品行为见 [final-spec.md](final-spec.md)，协议字段见 [protocol-contract.md](protocol-contract.md)。

## 1. 模块与依赖方向

```text
clients/windows (Flutter 双入口)
  ├─ packages/zclip_ui          共享页面、卡片、设置和浮窗正文
  ├─ packages/zclip_desktop     Windows 使用的桌面主控制器、浮窗代理、复制队列、默认配置
  ├─ packages/zclip_core        纯 Dart 模型、契约、SyncEngine、信任与投递
  └─ windows/runner             双 Flutter 引擎、方法/事件通道、窗口、托盘、快捷键、生命周期
       └─ windows/native        独立 C++17 静态库：私钥、密码、SQLite、剪贴板、mdns/TLS
```

- `zclip_core`、`zclip_platform` 仍为纯 Dart；`zclip_desktop` 只依赖 Flutter 与共享包，不依赖任何客户端源码。
- `clients/macos` 及其原生代码未修改。原方案的 macOS 抽取改为新增 Windows 专用运行时；因此没有 macOS 抽取前后回归，只回归了现有 6 项桌面桥接测试与 107 项基线测试。
- `zclip_ui` 增加可选平台参数：Windows 使用 206/66 DIP 导航宽度、`Ctrl+Shift+V` 文案、Segoe UI 提示字体、托盘文案和 Windows 设备图标；macOS 传入 `ClientPlatform.macos` 时保持原有行为。
- Windows 客户端不导入 macOS 源码，不复制 `SyncEngine` 或业务页面。

## 2. Windows Dart 入口

| 文件 | 责任 |
|---|---|
| `clients/windows/lib/main.dart` | 主入口 `main` 与副入口 `floatingMain`；配置 24MiB/64 项图片缓存 |
| `lib/platform/windows_services.dart` | 通过 `zclip/native` 实现 `LocalStore`、`CryptoProvider`、`Transport`、`PlatformAdapter`，并作为桌面桥接 |
| `packages/zclip_desktop/lib/src/desktop_controller.dart` | 唯一 `SyncEngine`、主副窗口状态、命令分发、快捷键事务、复制队列 |
| `packages/zclip_desktop/lib/src/copy_queue.dart` | 有界 128 的 FIFO；完成通知等待；A→B→A 不合并 |
| `packages/zclip_desktop/lib/src/defaults.dart` | 首次启动写入 `我的 Windows 电脑` 与 `Ctrl+Shift+V`；已有名称和快捷键优先 |

初始化顺序：

```text
原生 initialize（密钥、存储、网络服务）
→ 补齐默认设置（仅缺失字段）
→ SyncEngine.initialize（恢复历史、任务、水位和采集检查点）
→ desktop.apply（窗口偏好、快捷键、能力快照）
→ 发布快照
```

主控制器退出顺序：等待已接纳复制 → `engine.close()` 停止事件源和网络 → `desktop.quit`。原生收到后才结束消息循环。

## 3. 原生服务库

### 3.1 私钥与 Windows ACL

- 目录：`%LOCALAPPDATA%\ZClip\Local-v1\Secrets`；数据库在 `Local-v1`。
- `platform_util.cpp` 使用 `SHGetKnownFolderPath`、当前进程用户 SID 和 SYSTEM SID 构建保护 DACL；目录 ACE 带容器/对象继承，文件 ACE 为显式无继承。
- 读取和创建前检查所有者、保护 DACL、重解析点和常规文件类型；文件要求单硬链接。
- `SecretVault` 使用 `SHA256(用途名称)` 作为文件名，内容为 `{version,name,bytes}`；读取时校验版本、用途和 Base64。
- `WindowsSecretFiles::Create` 在私有目录创建 `CREATE_NEW` 临时文件，设置 ACL、写入、`FlushFileBuffers`，再用不带 `REPLACE_EXISTING` 的 `MoveFileExW` 提交，绝不覆盖既有身份。
- 既有数据库存在时，`initialize` 先用 `create=false` 读取 `device.sign`、`device.exchange`、`tls.key`；缺失即失败关闭。没有 DPAPI、凭据管理器或证书库调用。

### 3.2 密码

`CryptoService` 使用 OpenSSL 3.5：

- Ed25519：设备签名与管理身份；公钥原始 32 字节 Base64；签名原始 64 字节 Base64。
- X25519：设备交换密钥与每事件临时身份。
- HKDF-SHA256：`salt=headerBytes`、`info=zclip.wrap.v1.<targetId>`、输出 32 字节。
- ChaCha20-Poly1305：nonce 12 + 密文 + tag 16；正文 AAD 为事件头稳定 JSON；封装密钥 AAD 为 `headerBytes || targetId`。
- 设备标识：`SHA256(签名公钥原始字节)` 十六进制前 32 字符。
- 信封字段、签名对象和目标绑定与协议契约一致；`Open` 先验证完整信封签名、头字节、目标、密钥和认证标签。
- TLS 身份为自签名 P-256/SHA-256 证书，DER 存入 `tls.certificate`，PKCS#8 私钥存入 `tls.key`；`tlsPin` 为证书 DER SHA-256 小写十六进制。

### 3.3 加密记录存储

- SQLite 使用 `WAL`、`synchronous=FULL`、`secure_delete=ON`、`busy_timeout=3000`、`SQLITE_OPEN_NOFOLLOW`。
- 唯一业务表：`records(collection,id,created,value)` 和排序索引 `records_order`。
- 单值使用 ChaCha20-Poly1305，AAD `zclip.local.v1|<collection>|<id>`。
- `Commit` 在事务外完成 JSON 稳定编码和加密，事务内只做参数化 UPSERT/DELETE；失败整体回滚。
- `List` 单游标扫描；`envelopes` 只返回标识；`history` 移除 `content`；搜索在内存逐条解密并匹配标题、来源和正文。
- 搜索大小写使用 `FindStringOrdinal(..., TRUE)`，不建立明文索引。
- `local.database` 保护密钥同样由 `SecretVault` 管理；数据库存在而密钥缺失时不创建替代密钥。

### 3.4 剪贴板

- 主窗口注册 `AddClipboardFormatListener`，收到 `WM_CLIPBOARDUPDATE` 后读取 `GetClipboardSequenceNumber`。
- 启动身份由 WMI `Win32_OperatingSystem.LastBootUpTime`（UTC 归一化）、令牌 `AuthenticationId`、Session、Window Station 和 Desktop 组成，SHA-256 后作为不透明 `boot`；不可用时阻断采集并返回 `captureIdentity`。
- 变化序号扩展为 64 位：低 32 位来自系统序号，高 32 位为回绕代次；从加密 `captureCheckpoint` 恢复代次，跨重启可继续去重。
- 来源标记是注册格式 `ZClip.Origin`；文件、`ExcludeClipboardContentFromMonitorProcessing`、`CanIncludeInClipboardHistory=0`、`CanUploadToCloudClipboard=0` 和来源标记跳过。
- 图片优先读取 `PNG`，其次 `CF_DIBV5`/`CF_DIB`，关闭剪贴板后交给唯一图片线程用 WIC 校验尺寸并转为 PNG；只保留一个执行中任务和一个最新等待任务，旧结果按代次和序号丢弃。
- 文本读取 `CF_UNICODETEXT`，检查 UTF-8 后容量，空内容跳过；完整链接识别为 `link`，否则 `text`。
- 写入在同一 `OpenClipboard` 占有期间核对 `expectedChangeCount`，设置来源标记，再写文本或 PNG+DIBV5；真实结果只在成功后返回。剪贴板被占用时以 20ms 计时器在 500ms 内有限重试，不主线程忙等。
- 图片工作线程有界，不保存历史正文；任务完成通过主线程消息提交，不在工作线程直接调用 Flutter。

### 3.5 局域网

- 网络服务使用独立串行线程（20ms 轮询，不是忙等），所有公开方法通过任务队列和 promise 返回真实结果。
- mDNS 使用嵌入的 `mjansson/mdns`（固定提交）；发布 `_zclip._tcp.local.`，TXT 为 `id`、`name`、`pair`、`version=1`，多个 TXT 记录由库合并。IPv4 按活动网卡分别绑定 5353，IPv6 使用默认接口套接字；浏览 PTR/SRV/TXT 并缓存候选。
- TLS 使用 OpenSSL 1.3 最小版本和双端自签名证书；验证回调只接受获批 pin，未知证书仅在管理员限时配对窗口或本次配对连接中完成握手，业务授权仍由核心判断。
- 连接超时 5 秒；最多 16 个会话；发送与接收在途缓冲各不超过 64MiB；帧由 4 字节大端长度和 48MiB 上限约束，块大小 64KiB。
- 核对码使用 `SSL_export_keying_material` 的 32 字节秘密和握手 transcript；格式为 12 位大写十六进制、四位一组。
- 普通网络失败按指数退避加抖动重连；证书/协议安全错误阻断候选，不进入普通重试。
- 发现只在设备页手动搜索或已有组恢复时启动；未配置同步不启动网络。

### 3.6 线程与生命周期

| 线程 | 工作 |
|---|---|
| 主线程 | 窗口消息、托盘、快捷键、浮窗状态机、剪贴板打开/关闭、Flutter 平台通道 |
| 持久化线程 | `store.*`、`crypto.*`、`network.*` 串行调用；结果回到主线程 |
| 剪贴板图片线程 | WIC 解码/编码与 PNG→DIBV5；任务数量有界 |
| 网络线程 | mDNS、TCP/TLS、分帧、有界重试 |
| Flutter 引擎 | 主引擎唯一业务核心；副引擎只渲染浮窗 |

关闭主窗口只隐藏；托盘退出先让 Dart 停止核心并等待持久化，再结束消息循环。退出未在 15 秒内完成时只显示真实等待提示，不强杀资源。

## 4. 窗口实现

- 主窗与浮窗都是无标准标题栏的 `WS_POPUP|WS_THICKFRAME` 窗口，通过 `SetWindowRgn` 强制 16 DIP 圆角；最大化时清除区域并遵守系统边界。
- 原生顶部栏是独立子窗口（`ChromeBar`），使用 Segoe UI、主题色和 owner-draw 原生按钮；主栏提供“快捷列表”、最小化、最大化/恢复和关闭，浮窗栏提供固定、设置和关闭。
- 空白和品牌区通过 `WM_NCLBUTTONDOWN HTCAPTION` 进入系统移动；边框 6 DIP 用于 `WM_NCHITTEST` 缩放。`WM_GETMINMAXINFO` 设置 800×600 和浮窗 300–760 限制。
- DWM：`DWMWA_WINDOW_CORNER_PREFERENCE=DONOTROUND` 由窗口区域提供 16 DIP 圆角；仅在 Windows 11 22621+ 尝试 `DWMWA_SYSTEMBACKDROP_TYPE`，失败会关闭 `materialSupported` 并回退不透明。
- 托盘使用 `Shell_NotifyIcon`，菜单包含主窗、快捷列表、设置、暂停/恢复和退出；Explorer 重启通过 `TaskbarCreated` 重新添加图标。
- 快捷键事务：`prepare` 注册新组合并保留旧组合，设置保存成功后 `commit` 释放旧组合，保存失败 `rollback` 撤销新组合；相同组合直接返回无操作 ticket。
- 浮窗使用 `FloatingState` 和 `FloatingGeometry` 纯逻辑：24 DIP 进入、36 DIP 释放、220ms 收起、80ms 展开、8 DIP 把手、16 DIP 感应区；只在可见、固定、贴边的稳定状态启动 40ms 指针计时器。
- 临时浮窗通过低层鼠标钩子检测外部点击；固定浮窗不因外部点击关闭。副引擎 Flutter 视图子类拦截 Esc，先检查 IME 组词和原生 modal 状态。
- 复制反馈使用 `CopyFeedbackState`：请求标识与展示代次绑定；临时浮窗成功后 600ms 延迟关闭，固定浮窗保护 1.2 秒，旧请求不能影响新窗口。

### 已知窗口差距

1. 水滴/外壳轮廓动画已在源码中实现：`liquid_shell` 生成四边颈部/肩部轮廓，runner 以 260ms 关键帧和 140ms 位置动画应用窗口区域；尚未在 Windows 实机观察四边轮廓与取消路径。
2. 顶部按钮是原生子按钮，最大化悬停触发 Win11 Snap Layout 尚未实机验证；不得以 `WM_NCHITTEST` 代码存在代替验证。
3. `desktop.appearancePreview` 已接入每窗独立的分层主题遮罩与会话状态机；Flutter Windows 透明视图与 DWM 材质的真实合成仍需在支持的 Windows 实机验证，不能只凭桥接返回成功判定通过。
4. Flutter Windows 视图的背景透明度与 DWM 材质的实际合成未在真实机器验证；`materialSupported` 只表示公开接口可用。

## 5. 共享 UI 平台参数

- `ZClipApp` 将 `ClientPlatform` 传给 `BusinessDesktop`；导航宽度、默认设备名、设备图标、快捷键符号和文案由平台决定。
- Windows 设置页隐藏“吸附触感”（Windows 不承诺触觉），保留容量、主题、材质开关和两条通透度滑杆。
- 快捷键对话框在 Windows 使用 Ctrl/Alt/Win 文本，默认 `Ctrl+Shift+V`；macOS 的 `⌘⇧V` 路径不变。
- 帮助提示字体 Windows 为 Segoe UI，macOS 保持 `.AppleSystemUIFont`；平台参数为可选注入，既有测试调用方式不变。

## 6. 验证与缺口

已执行：

- `dart format` 无改动；
- `flutter analyze --no-pub` 无问题；
- Dart/Flutter 测试 121 项通过（macOS 6、Windows 3、core 33、desktop 8、UI 71）。
- 纯 C++ 的浮窗/复制反馈状态机在 macOS 上用临时 clang 冒烟程序通过。

未执行：

- Windows 原生编译、GoogleTest、ACL/WAL/剪贴板/窗口/TLS 实机；
- Windows x64 与 ARM64 ZIP、PE 架构检查；
- 真实跨端配对、内容同步、截图和托盘/快捷键输入；
- 资源、DPI、多显示器、休眠和长期稳定性。

详细状态见 [implementation-checkpoints.md](implementation-checkpoints.md) 与 [acceptance.md](acceptance.md)。
