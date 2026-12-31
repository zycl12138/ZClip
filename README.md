<div align="center">
  <img src="./v2/apps/desktop/src-tauri/icons/128x128@2x.png" width="96" height="96" alt="ZClip Logo" />
  <h1>ZClip</h1>
  <p><strong>极致轻量、全链路端到端加密（E2EE）的跨平台剪贴板与文件同步工具</strong></p>
  <p>
    <a href="https://github.com/zycl12138/ZClip/releases/latest">
      <img src="https://img.shields.io/github/v/release/zycl12138/ZClip?style=flat-square&color=1d1d1f&label=Release" alt="Latest Release" />
    </a>
    <img src="https://img.shields.io/badge/Platform-macOS%2011%2B%20%7C%20Windows%2010%2F11%20%7C%20CLI%20%7C%20Docker-4c566a?style=flat-square" alt="Platform" />
    <img src="https://img.shields.io/badge/Stack-Rust%20%C2%B7%20Tauri%20v2%20%C2%B7%20QUIC%20P2P%20%C2%B7%20E2EE-248a3d?style=flat-square" alt="Tech Stack" />
    <a href="./LICENSE">
      <img src="https://img.shields.io/github/license/zycl12138/ZClip?style=flat-square&color=6e6e73" alt="MIT License" />
    </a>
  </p>
  <p>
    <a href="https://github.com/zycl12138/ZClip/releases/latest">下载最新版</a>
    ·
    <a href="./CHANGELOG.md">更新日志</a>
    ·
    <a href="#整体架构">整体架构</a>
    ·
    <a href="./v2/server/README.md">自建中转部署</a>
    ·
    <a href="https://github.com/zycl12138/ZClip/issues">问题反馈</a>
  </p>
</div>

---

## 核心理念

ZClip 为个人多设备日常工作而设计，围绕四个核心原则构建：

1. **离线可用、直连优先**：首次打开即用本机加密历史，无需注册账号；同局域网自动直连，跨公网优先 QUIC P2P 打洞直连，对称 NAT 环境自动平滑回退自建零明文中转。
2. **全链路端到端加密（E2EE）**：文本、图片、文件分块与本地数据库全部加密；即使自建中转服务器被攻破，也无法获取任何剪贴板明文、文件名明文或设备私钥。
3. **极致轻量与低资源占用**：核心与网络栈全量使用纯 Rust，桌面端采用 Tauri v2 + 零框架原生 TypeScript 前端（构建产物 gzip 仅约 62 KB）；关闭主窗口即销毁 WebView 释放内存，快捷浮窗支持闲置休眠释放。
4. **双端一致的极简美学**：macOS 与 Windows 共用同一套黑白灰毛玻璃界面、统一顶栏与桌面边缘水滴吸附交互。

---

## 核心特性

### 🔐 全链路端到端加密与隐私守卫
- **现代密码学原语**：基于 **Ed25519**（身份签名）、**X25519**（逐目标密钥协商）、**XChaCha20-Poly1305**（AEAD 密文封装）与 **HKDF-SHA256**（按表/按用途派生子密钥），敏感密钥内存离域自动 `Zeroize`。
- **平等设备组与 6 位 SAS 核对**：通过局域网或跨网限时邀请码（附离线二维码）配对入组，强制 6 位安全码（SAS）人工双端确认，防中间人攻击；无中心主节点单点依赖，成员随时可审批隔离节点、移除设备或安全退组。
- **本地加密零明文落盘**：SQLite 历史库、加密文件分块仓与 `settings.cbor` 全部使用设备主密钥派生子密钥 + 行级 AAD 绑定加密，磁盘扫描零明文泄露。
- **主动隐私防护**：
  - **高危凭据特征守卫**：自动识别私钥、API Token 等高危特征，默认仅存本机加密库不跨机同步，也可直接忽略不落库；
  - **验证码阅后即焚**：识别短信/邮箱一次性验证码（OTP）后按设定时长自动焚毁；
  - **应用黑名单与定时隐身**：默认避让密码管理器等敏感应用，并支持侧栏/托盘一键暂停 5 分钟或 15 分钟。

### 🌐 三级智能路由与跨网 P2P 打洞
- **Tier 1 · 局域网直连**：mDNS 自动发现 + 双向 Ed25519 认证 TLS 1.3 直连，零延迟传输文本、图片与大文件分块。
- **Tier 2 · 跨网 QUIC P2P 打洞**：单端口复用 UDP Socket，结合内置 RFC 5389 STUN / `ZCP1` 反射探测与信令交换执行同时打洞（Simultaneous Hole Punching），通道级绑定 Ed25519 身份互认。
- **Tier 3 · 零明文自建中转兜底**：对称 NAT 或离线设备自动回退自建 `zclip-server`（WebSocket 实时转发 + SHA-256 去重加密暂存 + 离线补收），所有安全校验失败均严格阻断，绝不降级明文。
- **休眠唤醒与切网秒级恢复**：跨平台 `NetworkMonitor` 实时监听网卡切换与系统唤醒，自动刷新 mDNS 广播、NAT 缓存、P2P 冷却与中转重连。

### 📋 文本、图片、文件与高频剪贴板生产力
- **全类型跨设备同步**：支持纯文本、网页链接、多格式图片（自动标准化 PNG）与大文件流式加密分片（256 KiB 分块，支持拖拽分享、按需下载与一键定位保存目录）。
- **快捷浮窗与桌面边缘水滴吸附**：按全局快捷键（默认 `⌘⇧V` / `Ctrl+Shift+V`）呼出，或将浮窗拖至屏幕左右外边缘自动磁吸为 `6px / 10px` 水滴触发条，支持跨屏拖动与自由悬浮切换。
- **高频效率工具箱**：
  - **一键直贴 & 纯文本粘贴**：选中条目自动贴回原前台应用，支持 `Shift+Enter` 或默认开关清洗零宽字符与冗余格式；
  - **智能去重折叠置顶**：24 小时内重复复制自动折叠置顶既有记录；
  - **空格快览 & 色值识别**：快捷浮窗按 `Space` 即时预览大图/长文，自动识别 HEX/RGB 颜色值渲染色点与快捷复制条；
  - **顺序粘贴队列（Paste Stack）**：开启后连续复制按 FIFO 自动入队，依次弹出粘贴；
  - **零体积系统原生离线 OCR & 二维码**：按需调用 macOS Vision / Windows.Media.Ocr 提取图片文字与二维码，离线运行、不携带任何模型文件；
  - **加密短备注**：为任意条目添加最多 120 字本地加密别名并支持按备注检索。

### 🚀 官方签名自动更新与多端生态
- **安全自动更新**：内置 Tauri v2 官方更新器与 Ed25519 公钥验签，支持国内多节点加速镜像、GitHub 直连与自定义 HTTPS 镜像自动容灾，具备防 SSRF 重定向拦截、256 MiB 下载硬上限、编辑/传输态安全暂缓与升级后「更新亮点」弹窗。
- **轻量命令行客户端（`zclip`）**：零重型 CLI 框架依赖，复用同一加密本地库与桌面配置，支持终端收发文本/文件、查询历史、配对管理与后台监听同步。
- **移动端 FFI 桥接（`zclip-ffi`）**：提供 Panic-safe C11 ABI 静态库/动态库核心及 iOS（Share Extension + AppIntents 快捷指令）与 Android（JNI/CMake + QuickTile）桥接模板，严格遵守不静默覆写系统剪贴板原则。

---

## 整体架构

### 分层架构图

```mermaid
flowchart TD
    subgraph ClientLayer["终端接入层 (v2/apps)"]
        Desktop["zclip-desktop\nTauri 2 外壳 + 零框架 TypeScript UI\n主窗口(按需销毁) / 边缘水滴浮窗(智能休眠)"]
        Cli["zclip-cli\n轻量命令行客户端\n共享加密库与跨进程文件锁"]
        Mobile["zclip-ffi + mobile/\nPanic-safe C11 ABI\niOS ShareExt & AppIntents / Android JNI & QuickTile"]
    end

    subgraph EngineLayer["共享业务与系统适配层 (v2/crates)"]
        Core["zclip-core\nSyncEngine 同步引擎 · 有界 SerialCopyQueue\nPasteStack · SecretGuard · 混合逻辑时钟"]
        Clip["zclip-clipboard\n自适应退避监听 · 防自写回环 · 应用黑名单\n一键直贴 · 系统原生离线 OCR/QR"]
        Net["zclip-net\nHybridTransport 三级路由\nLAN(mDNS+TLS1.3) · QUIC P2P(STUN/打洞) · Relay\nNetworkMonitor 切网/唤醒秒级恢复"]
    end

    subgraph FoundationLayer["密码学、协议与加密存储基座 (v2/crates)"]
        Crypto["zclip-crypto\nEd25519 · X25519 · XChaCha20-Poly1305\nHKDF-SHA256 · 规范 CBOR · Zeroize"]
        Proto["zclip-protocol\n设备组平等成员链 · 投递信封与签名回执\n大文件 256KiB 分块清单 · 中转协议"]
        Storage["zclip-storage\n加密 SQLite(逐表子密钥 + 行级 AAD)\nEncryptedFileVault 分块密文仓 + GC"]
    end

    subgraph ServerLayer["自建零明文中转服务 (v2/server)"]
        Server["zclip-server (Axum + SQLite)\nWebSocket 密文转发 · 离线去重暂存\n内置 UDP STUN(RFC5389) / ZCP1 · Docker + Caddy"]
    end

    Desktop --> Core
    Desktop --> Clip
    Desktop --> Net
    Cli --> Core
    Cli --> Net
    Mobile --> Core
    Mobile --> Net

    Core --> Proto
    Core --> Crypto
    Core --> Storage
    Net --> Proto
    Net --> Crypto
    Clip --> Proto
    Storage --> Crypto

    Net <-->|"Tier 1: LAN TLS 1.3 直连\nTier 2: 跨网 QUIC P2P 打洞"| Net
    Net <-->|"Tier 3: HTTPS / WSS 密文 + UDP STUN"| Server
```

### 数据与安全边界一览

| 维度 | 实现方案 | 安全保障 |
| --- | --- | --- |
| **设备身份与成员共识** | 每台设备独立生成 Ed25519 + X25519 密钥对，配对经 6 位 SAS 核对与双签入组记录同步 | 服务端与外部节点无法伪造或静默拉入未授权成员 |
| **内容端到端加密** | 每条剪贴板/文件事件独立随机内容密钥，XChaCha20-Poly1305 加密正文与文件分块，X25519 逐目标封装 | 仅当前同步组内授权设备可解密，中转与传输层全程零明文 |
| **本地持久化存储** | `SqliteStore` 逐表 HKDF 派生子密钥 + 绑定表/行 ID 的 AAD；`EncryptedFileVault` 按分块密文落盘 | 防止跨行替换篡改与磁盘明文泄露；Unix 强制 `0700 / 0600` 权限 |
| **文件分片传输** | 256 KiB 流式加密分块 + BLAKE/SHA-256 摘要校验，单次跨网中转上限 50 MiB | 峰值内存极低，大文件传输不阻塞实时文本剪贴板同步 |
| **窗口与内存生命周期** | 主窗口关闭即 `destroy()` 释放 WebView；快捷浮窗支持闲置休眠销毁；后台纯 Rust 托盘常驻 | 日常后台驻留保持极低内存与近似 0% 空闲 CPU |
| **自动更新安全** | Tauri v2 内置 Minisign Ed25519 公钥验签 + HTTPS-only + SSRF 重定向拦截 + 256 MiB 上限 | 即使通过第三方加速镜像下载，安装包篡改也会在安装前被直接拒收 |

---

## 下载与安装

前往 **[GitHub Releases](https://github.com/zycl12138/ZClip/releases/latest)** 下载对应平台安装包：

| 平台 | 推荐安装包 | 说明 |
| --- | --- | --- |
| **macOS (Apple Silicon)** | `ZClip-*-macos-arm64.dmg` | M 系列芯片拖拽安装包（配套 `.app.tar.gz` 用于自动更新） |
| **macOS (Intel)** | `ZClip-*-macos-x64.dmg` | Intel 芯片拖拽安装包 |
| **Windows (x64)** | `ZClip-*-windows-x64-setup.exe` | NSIS 安装向导（支持应用内自动更新；另提供 `.msi` 与绿色便携 `.zip`） |
| **CLI 与服务端** | `zclip-cli-server-*-macos-*.tar.gz` | 独立 `zclip` 命令行工具与 `zclip-server` 中转服务端二进制 |

> **首次运行提示**
> - **macOS**：当前开源版采用 ad-hoc 签名，未经过 Apple 付费公证。拖入「应用程序」后若提示“无法验证开发者”或“已损坏”，在终端执行一次即可：
>   ```bash
>   xattr -dr com.apple.quarantine /Applications/ZClip.app
>   ```
> - **Windows**：当前未配置商业代码签名证书，SmartScreen 弹窗请选择「更多信息 → 仍要运行」；依赖系统内置 Edge WebView2 运行时（Windows 11 默认自带）。

---

## 自建零明文中转服务端（可选）

仅在局域网使用时**完全不需要**部署服务端。如需跨公网同步（支持跨网配对、P2P 打洞信令与离线补收），可用 Docker 一键部署官方多架构镜像（`linux/amd64` & `linux/arm64`）：

### 方式一：本地 / 内网快速启动

```bash
cd v2/server
ZCLIP_SERVER_INSTANCE_PASSWORD='请替换为高强度随机密码' \
  docker compose -f compose.yaml up -d
```

### 方式二：公网域名一键自动 HTTPS / WSS + STUN 打洞（推荐）

将域名解析至服务器公网 IP 并放行 `80/tcp`、`443/tcp`、`8787/udp` 后执行：

```bash
cd v2/server
ZCLIP_DOMAIN='relay.example.com' \
ZCLIP_SERVER_INSTANCE_PASSWORD='请替换为高强度随机密码' \
  docker compose -f compose.caddy.yaml up -d
```

详细环境变量、配额与反代安全配置见 [服务端部署文档](./v2/server/README.md)。

---

## 常用快捷键与交互

| 操作 | 默认快捷键 / 方式 | 说明 |
| --- | --- | --- |
| 呼出 / 收起快捷浮窗 | `⌘⇧V`（macOS）/ `Ctrl+Shift+V`（Win） | 可在「设置 → 快捷剪贴板浮窗」自定义 |
| 桌面边缘水滴吸附 | 拖动浮窗至屏幕左右外边缘 | 自动磁吸贴边，鼠标移入展开、离开自动收起 |
| 快捷复制 / 一键直贴 | `Enter` 或点击条目 | 开启一键直贴后自动粘贴回原前台窗口 |
| 纯文本清洗粘贴 | `Shift+Enter` | 去除富文本格式与零宽字符后复制/直贴 |
| 空格快览（Quick Look） | 快捷浮窗内按 `Space` | 即时预览大图与长文内容，再次按 `Space` 或 `Esc` 关闭 |
| 快速选择前 9 条 | `Alt/Ctrl/Cmd + 1~9` | 不干扰搜索框直接输入数字 |

---

## 项目结构

```text
ZClip/
├── .github/workflows/
│   ├── release.yml               # macOS (arm64/x64) + Windows (x64) 签名打包与 latest.json 原子发布
│   └── docker-server.yml         # zclip-server linux/amd64 & linux/arm64 多架构 GHCR 镜像发布
├── CHANGELOG.md                  # 面向用户的中文版本更新日志（自动注入 Release、latest.json 与更新亮点弹窗）
├── v2/                           # Rust + Tauri v2 统一工程工作区
│   ├── Cargo.toml                # Workspace 配置（统一依赖与 thin-LTO / opt-level="s" 瘦身）
│   ├── crates/
│   │   ├── zclip-crypto/         # Ed25519 / X25519 / XChaCha20-Poly1305 / HKDF / 规范 CBOR
│   │   ├── zclip-protocol/       # 同步组、消息信封、回执、文件分片与中转协议定义
│   │   ├── zclip-storage/        # 加密 SQLite 存储（行级 AAD）与 256 KiB 分块密文仓
│   │   ├── zclip-core/           # SyncEngine、SerialCopyQueue、PasteStack、SecretGuard
│   │   ├── zclip-clipboard/      # macOS/Windows 原生剪贴板监听、直贴与零体积离线 OCR/QR
│   │   ├── zclip-net/            # LAN(mDNS+TLS1.3)、QUIC P2P 打洞、STUN、中转客户端与网络监控
│   │   └── zclip-ffi/            # 移动端 Panic-safe C11 ABI 与低内存 Share Extension 桥接
│   ├── apps/
│   │   ├── desktop/              # Tauri 2 跨平台桌面端（Rust 壳 + 零框架 Vite/TS 前端）
│   │   ├── cli/                  # 轻量命令行客户端（zclip）
│   │   └── mobile/               # C11 头文件、iOS (Swift) 与 Android (Kotlin/JNI) 接入模板
│   ├── server/                   # 自建零明文中转与内置 STUN 服务端（zclip-server + Docker/Caddy）
│   └── scripts/                  # 全量校验脚本（check.sh）与自动更新清单/日志脚本
├── doc/                          # 历史总体架构、视觉原型、截图基准与设计资产
└── AGENTS.md                     # 仓库工程与贡献规范
```

---

## 本地开发与校验

### 环境要求
- **Rust** `1.80+`（stable 工具链）
- **Node.js** `22+` 与 **pnpm** `10+`
- [Tauri v2 系统构建依赖](https://v2.tauri.app/start/prerequisites/)（macOS Xcode Command Line Tools；Windows MSVC Build Tools + WebView2）

### 常用开发命令

```bash
# 1. 运行全工作区一站式检查（rustfmt + clippy -D warnings + 全部单测/集成测试 + C11 + 前端构建 + 更新脚本回归）
bash v2/scripts/check.sh

# 2. 启动桌面端开发模式（需先全局安装 @tauri-apps/cli@2 或在 apps/desktop 内运行）
cd v2/apps/desktop && pnpm install && tauri dev

# 3. 本地启动自建密文中转服务端
ZCLIP_SERVER_INSTANCE_PASSWORD='dev-password' \
ZCLIP_SERVER_DATA_DIR='./data' \
  cargo run --manifest-path v2/Cargo.toml -p zclip-server

# 4. 本地运行命令行客户端
cargo run --manifest-path v2/Cargo.toml -p zclip-cli -- --help
```

---

## 历史设计文档与演进索引

ZClip 早期版本曾基于 Flutter + Go 验证桌面交互原型、视觉规范与安全模型，后为追求极致低内存占用、单二进制分发与原生跨网 P2P 打洞能力，全面重构为当前的 **Rust + Tauri v2（`v2/`）架构**。早期积累的架构原则、安全边界与视觉设计基准仍完整归档保留：

- [总体架构与安全原则](doc/architecture.md)
- [早期工程结构说明（v1 归档参考）](doc/project-structure.md)
- [macOS 视觉原型与交互规范](doc/mocos/README.md) · [使用手册](doc/mocos/usage.md) · [历史验收记录](doc/mocos/acceptance.md)
- [Windows 实现基准](doc/windows/README.md) · [历史验收记录](doc/windows/acceptance.md)
- [移动端 FFI 与原生桥接说明](v2/apps/mobile/README.md)
- [仓库贡献指南](AGENTS.md)

---

## 开源协议

本项目基于 **[MIT License](./LICENSE)** 开源，欢迎自由使用、提交 Issue 与贡献代码。
