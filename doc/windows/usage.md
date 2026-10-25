# ZClip Windows 使用与构建

## 环境

- Windows 10 1809 或更高版本；x64 与 ARM64 分别构建。
- Flutter 3.47.7（根目录 `.flutter-version`）。
- Visual Studio 2022，Desktop development with C++、Windows 10/11 SDK、CMake。
- Windows 目标需要 OpenSSL 3.5.9、SQLite、nlohmann_json、GoogleTest；由 vcpkg manifest 安装，不要求用户安装 Bonjour。
- 首次引导会下载 vcpkg 基线并安装 `windows-static-md` 依赖，仓库内 `.tools` 为缓存目录。

## 引导与检查

在 PowerShell 中：

```powershell
cd <repo>
.\scripts\bootstrap-windows.ps1
. .\.tools\windows-env.ps1
.\scripts\check-windows.ps1
.\scripts\check-windows-native.ps1
```

`check-windows-native.ps1` 只构建 `clients/windows/native` 的 GoogleTest 目标，不启动窗口、不访问真实剪贴板或业务数据库。

## 非 Windows 宿主的本地预检

Actions 单轮耗时较长，macOS/Linux 可先执行 `bash scripts/check.sh windows`，它依次运行：

```bash
pwsh -NoProfile -File scripts/check-powershell.ps1   # AST 解析与已知参数绑定陷阱
pwsh -NoProfile -File scripts/test-windows-pe.ps1    # PE 头与导入表断言的单元测试
bash scripts/check-windows-compile.sh x64 all        # MinGW-w64 交叉语法检查 32 个编译单元
```

交叉预检需要 `brew install mingw-w64 nlohmann-json openssl@3 sqlite googletest` 与一次 `flutter precache --windows`；它只能抓类型、作用域与头文件缺失一类错误，不替代 MSVC/vcpkg 真实构建，也不验证链接与打包。

## 运行

```powershell
.\scripts\run-windows.ps1
# 或指定设备
.\scripts\run-windows.ps1 -DeviceId windows
```

应用首次启动直接进入本机历史。主窗口关闭只隐藏到托盘；托盘菜单提供打开主窗、快捷列表、设置、暂停/恢复和退出。默认快捷键 `Ctrl+Shift+V`，可在设置中修改。

## 构建候选 ZIP

```powershell
.\scripts\build-windows.ps1 -Architecture x64 -Mode release
.\scripts\verify-windows-release.ps1 -Architecture x64
```

ARM64 必须在 Windows ARM64 环境中执行：

```powershell
.\scripts\build-windows.ps1 -Architecture arm64 -Mode release
.\scripts\verify-windows-release.ps1 -Architecture arm64
```

脚本会校验宿主架构与目标一致、PE machine、源码清单、ZIP 摘要，并拒绝把 x64 仿真产物标记为 ARM64。Release/Profile 还会读取每个 PE 的导入表，拒绝 `ucrtbased.dll`、`vcruntime140d.dll` 一类调试运行库；`runner/CMakeLists.txt` 同步对 Release/Profile 传入 `/NODEFAULTLIB:MSVCRTD`，把这类污染变成链接期硬失败。产物写入 `dist/windows/`，不覆盖 macOS 产物。

## 桌面冒烟

```powershell
.\scripts\smoke-windows-release.ps1 -Architecture x64
```

脚本解包候选 ZIP，在宿主桌面启动 `zclip_windows.exe`，等待主窗口句柄出现后用 `PrintWindow` 只抓取应用自己的窗口（不使用全屏截图，避免把桌面上其它窗口写入证据），按 7 像素步进统计“与左上角不同的像素比例”和颜色数，写入 `dist/windows/smoke-<arch>.png` 与 `smoke-<arch>.json`，随后强制结束进程。采样比例低于 1% 判定为空白窗口并失败；进程提前退出、句柄缺失或窗口不可见同样失败。JSON 在 `finally` 中写出，失败也留证。

冒烟只证明“该架构的包能在该 Windows 宿主上起窗口并渲染出内容”，不读取剪贴板、不写业务数据，也不替代真实用户机器、多显示器、睡眠恢复与长时间运行的验收。

## 本机使用

- **历史**：单击卡片主体复制到本机；预览和删除按钮独立处理，不触发复制；上下方向键只选择，列表获得焦点后回车复制。
- **搜索与筛选**：覆盖标题、正文和来源；主窗口与浮窗各自保留查询和选中状态。
- **发送**：历史页“发送内容”只对受信成员创建新的同步事件；历史取用不会创建同步事件。
- **设备**：首次使用不要求建组；在设备页创建同步组或搜索并加入。管理设备开启 5 分钟配对窗口后，双方核对 12 位代码。
- **暂停**：停止采集和内容收发；恢复只建立基线，不补采暂停期间内容。
- **浮窗**：托盘、主栏“快捷列表”或快捷键打开；临时浮窗外部点击关闭，固定浮窗保留；固定后靠近四边松手自动吸附，收起为 8 DIP 把手。
- **退出**：托盘“退出 ZClip”等待复制队列和核心持久化完成；15 秒未完成会显示等待提示，不强制释放仍在使用的资源。

## 数据与安全

```text
%LOCALAPPDATA%\ZClip\Local-v1\
  Secrets\
  zclip.sqlite3
  zclip.sqlite3-wal
  zclip.sqlite3-shm
```

密钥每机随机生成并自动解锁，不使用 DPAPI、凭据管理器或系统证书库。目录使用当前账户 + SYSTEM 的保护 DACL；取得完整目录及本机权限的人仍可能取得密钥，不能承诺主密码保护或安全导出迁移。日志不得写正文、私钥、完整核对码或配对凭据。

## 排错

| 现象 | 处理 |
|---|---|
| 无法安全启动，密钥或目录错误 | 检查 `%LOCALAPPDATA%\ZClip\Local-v1` 所有者、DACL 和磁盘；缺少既有密钥时禁止删除数据库来“修复” |
| 剪贴板未产生历史 | 检查是否暂停、是否为文件/隐藏内容/自身写入、文本或图片是否超过容量；WMI 启动身份不可用时应用会显示错误 |
| 剪贴板写入失败 | 剪贴板可能被其他程序占用；应用会有限重试并报告真实失败，历史仍可取用 |
| 局域网发现不到设备 | 确认同一局域网、设备页手动搜索、管理设备已允许配对、Windows 防火墙未阻断；应用不会自动扩大防火墙范围 |
| 快捷键注册失败 | 组合可能被其他程序占用；托盘和主栏入口仍可用 |
| 构建脚本报架构不一致 | 在对应 Windows 环境构建；不能用 x64 产物冒充 ARM64 |

## 已知未完成

水滴外壳与逐窗背景通透度已在源码中实现并有本地状态机/UI 测试，但 Windows 实机构建、桌面合成、Snap Layout、跨端同步和资源验收仍未完成或未验证。详见 [acceptance.md](acceptance.md)。
