# ZClip v2 移动端接入与构建指南

本目录提供 ZClip v2 移动端共享内核（`v2/crates/zclip-ffi`）的跨语言 C11 头文件、Android CMake/JNI 胶水层与 Kotlin 桥接模板、以及 iOS Share Extension 低内存薄壳模板，用于以极低内存与零重复逻辑接入 Android 与 iOS 客户端。

## 目录结构

```text
v2/apps/mobile/
├── c-include/
│   └── zclip_ffi.h                         # 与 zclip-ffi/src/c_api.rs 100% 一致的 C11 ABI 头文件
├── android/
│   ├── ZClipShareBridge.kt                 # Android 主应用 JNI 声明与 ACTION_SEND 分享桥接模板
│   └── jni/
│       ├── CMakeLists.txt                  # Android NDK JNI 胶水库（libzclip_ffi_jni.so）CMake 构建配置
│       └── zclip_ffi_jni.c                 # 零泄漏 C11 JNI 胶水源码（全量桥接 zclip_ffi.h）
├── ios/
│   └── ShareExtension/
│       └── ZClipShareExtension.swift       # iOS Share Extension 低内存入队薄壳（支持 URL+文本、防重入、后台队列）
└── README.md                               # 本接入与交叉编译构建指南
```

## 核心架构与安全红线

1. **统一 Rust 内核零分叉**：Android 与 iOS 均直接复用 `v2/crates/zclip-ffi`（底层复用 `zclip-core` + `zclip-storage::SqliteStore` + `EncryptedFileVault` + `zclip-net` + `zclip-crypto`），与桌面端、CLI 共享完全一致的 `zclip/v2` 端到端加密、成员状态机、流式分块文件仓与本地加密存储格式。
2. **移动端严禁自动覆写系统剪贴板**：`MobilePlatform::Android` 与 `MobilePlatform::Ios` 均映射为 `supports_auto_write() == false`，`MobileCore::receive_inbound_envelope` 与 `sync_now` 离线补收路径再次强制断言 `should_auto_write == false`。移动端仅保存加密历史，由用户主动点击某条记录时按需解密（`zclip_mobile_get_detail_json`）或按需下载还原文件（`zclip_mobile_materialize_file_json`）。
3. **无闲置重线程与低内存分享扩展**：
   - 主应用所有跨设备配对、文件分块中转上传/下载与按需同步（`zclip_mobile_sync_now_json`）均使用按需轻量化 Tokio 运行时，单次执行完毕即释放，零常驻后台线程池；
   - iOS 侧通过 **App Group 共享容器**（例如 `group.dev.zclip.shared/zclip_data`），Android 侧通过**应用私有共享目录**（`context.filesDir/zclip_data`），让主应用与分享入口访问同一份 `identity.key` 与加密 `store.sqlite`；
   - 分享扩展不启动网络或轮询，仅调用 `zclip_share_enqueue_text_json` / `zclip_share_enqueue_link_json` 在后台队列短事务落盘后立刻释放句柄与内存密钥。

## 完整 C11 ABI 接口一览（`c-include/zclip_ffi.h`）

| 分类 | C ABI 函数 | 说明 |
| --- | --- | --- |
| 生命周期与内存 | `zclip_mobile_open`、`zclip_mobile_free`、`zclip_string_free` | 创建/释放不透明内核句柄与释放全部 `*_json` 堆分配返回值 |
| 设备总览 | `zclip_mobile_device_summary_json` | 脱敏设备/组短码、活跃/隔离成员数、文件仓占用、中转配置态、暂停态与待发数 |
| 主动发送与还原 | `zclip_mobile_send_text_json`、`zclip_mobile_send_link_json`、`zclip_mobile_send_image_png_json`、`zclip_mobile_send_files_json`、`zclip_mobile_materialize_file_json` | 文本、链接、PNG、流式分块文件（≤ 50 MiB 自动预上传中转）与本地缺失时按需从中转下载还原 |
| 历史检索与管理 | `zclip_mobile_query_history_json`（支持 `pinned_only`，返回 `pinned`/`file_count`/`total_file_bytes`/`primary_file_name`/`files_ready_locally`）、`zclip_mobile_get_detail_json`、`zclip_mobile_set_history_pinned_json`、`zclip_mobile_delete_history_json`、`zclip_mobile_clear_history_json`、`zclip_mobile_prune_history_json` | 分页轻量摘要、按需解密详情、收藏/删除/清空/裁剪（含 `gc_storage` 与密文仓孤立分块回收） |
| 同步组与成员治理 | `zclip_mobile_set_paused_json`、`zclip_mobile_list_members_json`、`zclip_mobile_approve_member_json`、`zclip_mobile_remove_member_json`、`zclip_mobile_exit_group_json` | 暂停/恢复、列出活跃与隔离成员、审批、移除与退组重置 |
| 跨设备配对与同步 | `zclip_mobile_configure_relay_json`、`zclip_mobile_configure_relay_pinned_json`、`zclip_mobile_join_pairing_code_json`（支持 `zclip-lan://` 与免密 `zclip-relay://`）、`zclip_mobile_create_relay_pairing_invite_json`、`zclip_mobile_complete_relay_pairing_invite_json`、`zclip_mobile_sync_now_json` | 加密持久化中转配置与服务端公钥钉扎、白名单免密接入、局域网/跨网双签配对与单次按需出站刷新+分页离线补收 |
| 低内存分享扩展 | `zclip_share_enqueue_text_json`、`zclip_share_enqueue_link_json` | 短生命周期单次加密入队，立即释放数据库连接与私钥内存 |

## Android 交叉编译与 JNI/CMake 接入

> 需在已安装 **Android SDK / NDK（建议 NDK r26+）** 与 `cargo-ndk` 的环境中执行。

```sh
# 1. 安装 Android Rust 编译目标与 cargo-ndk
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
cargo install cargo-ndk

# 2. 交叉编译 libzclip_ffi.so 到 Android 工程的 jniLibs 目录
cd v2
cargo ndk \
  -t arm64-v8a \
  -t armeabi-v7a \
  -t x86_64 \
  -o ./apps/mobile/android/jniLibs \
  build --release -p zclip-ffi
```

Gradle `externalNativeBuild` 接入要点：
- 在 Android 模块 `build.gradle.kts` 中指向 `v2/apps/mobile/android/jni/CMakeLists.txt`：
  ```kotlin
  externalNativeBuild {
      cmake {
          path = file("../../v2/apps/mobile/android/jni/CMakeLists.txt")
          version = "3.22.1"
      }
  }
  ```
- `CMakeLists.txt` 自动以 C11 标准编译 `zclip_ffi_jni.c` 并链接对应 ABI 的 `libzclip_ffi.so`，生成 `libzclip_ffi_jni.so`；
- `ZClipNativeFfi`（位于 `v2/apps/mobile/android/ZClipShareBridge.kt`）已通过 `@JvmStatic external fun` 与 `zclip_ffi_jni.c` 全量符号对齐；所有 `*_json` 字符串在 JNI 层转换后立即调用 `zclip_string_free()` 释放，无局部引用或原生内存泄漏。

## iOS 交叉编译（`.xcframework`）与 Share Extension 接入

> 需在已安装 **完整 Xcode（含 iOS SDK 与真机签名配置）** 的 macOS 环境中执行。

```sh
# 1. 安装 iOS 真机与 Apple Silicon 模拟器目标
rustup target add aarch64-apple-ios aarch64-apple-ios-sim

# 2. 编译静态库 libzclip_ffi.a
cd v2
cargo build --release --target aarch64-apple-ios -p zclip-ffi
cargo build --release --target aarch64-apple-ios-sim -p zclip-ffi

# 3. 打包为统一 ZClipFFI.xcframework（附带 c-include/zclip_ffi.h）
xcodebuild -create-xcframework \
  -library target/aarch64-apple-ios/release/libzclip_ffi.a \
  -headers apps/mobile/c-include \
  -library target/aarch64-apple-ios-sim/release/libzclip_ffi.a \
  -headers apps/mobile/c-include \
  -output apps/mobile/ios/ZClipFFI.xcframework
```

接入要点：
- 在 Xcode 工程中同时为主 App Target 与 Share Extension Target 勾选相同的 **App Groups** 能力（如 `group.dev.zclip.shared`）；
- 将 `ZClipFFI.xcframework` 同时链接到主 App 与 Share Extension，并在 Bridging Header 中引入 `#import "zclip_ffi.h"`；
- `v2/apps/mobile/ios/ShareExtension/ZClipShareExtension.swift` 已内置 `UTType.url` 与 `UTType.plainText` 双支持（兼容 `URL` / `NSURL` / `Data` / `String`）、`hasProcessedShare` 防重入保护，并将 SQLite/加密 I/O 调度到 `DispatchQueue.global(qos: .userInitiated)` 后台队列执行，完成后切回主线程调用 `completeRequest`，防止主线程阻塞或 Watchdog 强杀。

## 当前验证状态说明

- **已在本机完成自动化验证**：
  - `v2/crates/zclip-ffi` 全部核心能力（文本/链接/PNG/流式分块文件加密与按需下载还原、收藏/删除/清理/裁剪与 GC、成员查询/审批/移除/退组、跨网/局域网双签配对、`sync_now` 离线补收与永久禁止自动覆写剪贴板不变量，以及全部 `extern "C"` C ABI 空指针防护与往返测试）均已通过 `cargo test -p zclip-ffi`、`cargo clippy --all-targets -- -D warnings` 与 `cargo fmt --check`；
  - `v2/apps/mobile/c-include/zclip_ffi.h` 与 `v2/apps/mobile/android/jni/zclip_ffi_jni.c` 已通过 `cc -std=c11 -Wall -Wextra -fsyntax-only` 零警告语法与类型校验。
- **需真机工具链环境验证**：Android `.so` / `.apk` 与 iOS `.xcframework` / `.ipa` 真机打包及系统分享面板联调，需在已配置 Android SDK/NDK 或完整 Xcode iOS SDK 的目标开发机上执行上述交叉编译与打包步骤。

## iOS 快捷指令（背面轻点 / Action Button）与 Android 下拉快捷磁贴接入

为在不牺牲移动端安全不变量的前提下提供“一键发送 / 一键拉取”体验，`zclip-ffi` 新增了面向单次显式用户动作的极低内存接口（执行后即释放句柄与临时异步运行时）：

- `zclip_mobile_quick_push_text_json(handle, text_utf8)`：自动识别链接或纯文本并端到端加密入库，存在对端设备时立即执行一次有界快速出站同步；
- `zclip_mobile_quick_pull_latest_json(handle, sync_first)`：可选先执行一次轻量远程补收（`sync_first != 0`），再按用户显式请求解密返回最新一条非文件记录（响应携带 `explicit_user_action: true`）。

> **安全红线不变**：Rust 共享内核与后台同步仍**永久禁止**自动覆写移动端系统剪贴板；仅当用户主动触发快捷指令或点击下拉快捷磁贴按钮时，宿主才可在当前显式动作中读取或写入系统剪贴板，且所有系统通知与 Toast 提示严禁显示剪贴板正文。

### iOS 快捷指令（iOS 16+ App Intents）

1. 将 `v2/apps/mobile/ios/Shortcuts/ZClipAppIntents.swift` 加入 iOS 主应用 Target（确保 Target 已开启与 Share Extension 相同的 App Group，如 `group.dev.zclip.shared`，并在 Bridging Header 中引入 `#import "zclip_ffi.h"`）；
2. 编译安装后，`ZClipShortcutsProvider` 会自动向系统「快捷指令」App 注册两条开箱即用动作：
   - **发送当前剪贴板到 ZClip**（`SendClipboardToZClipIntent`）：显式读取 `UIPasteboard.general.string`，调用 `zclip_mobile_quick_push_text_json` 端到端加密发送并立即同步；
   - **从 ZClip 拉取最新剪贴板**（`PullLatestFromZClipIntent`）：调用 `zclip_mobile_quick_pull_latest_json(handle, 1)` 端到端补收解密最新一条非文件记录，并仅在用户本次显式触发下写入 `UIPasteboard.general`，弹窗仅返回脱敏状态提示；
3. **一键硬件绑定**：
   - **背面轻点**：打开 iPhone「设置 → 辅助功能 → 触控 → 轻点背面」，将「轻点两下」绑定为「发送当前剪贴板到 ZClip」，将「轻点三下」绑定为「从 ZClip 拉取最新剪贴板」；
   - **操作按钮（Action Button，iPhone 15 Pro 及以上）**：打开「设置 → 操作按钮 → 快捷指令」，选择对应 ZClip 快捷指令即可单手盲操。

### Android 下拉快捷磁贴（Quick Settings Tile）

1. 将 `v2/apps/mobile/android/ZClipQuickTileService.kt` 与更新后的 `ZClipShareBridge.kt` 纳入 Android 工程，并重新编译链接更新后的 `jni/zclip_ffi_jni.c`（包含 `quickPushText` 与 `quickPullLatest` 绑定）；
2. 在 `AndroidManifest.xml` 中注册下拉快捷磁贴服务与极简透明前台中转 Activity（规避 Android 10+ 后台剪贴板读取限制，全程无后台轮询）：

```xml
<service
    android:name="dev.zclip.mobile.tile.ZClipQuickTileService"
    android:exported="true"
    android:label="ZClip 同步"
    android:permission="android.permission.BIND_QUICK_SETTINGS_TILE">
    <intent-filter>
        <action android:name="android.service.quicksettings.action.QS_TILE" />
    </intent-filter>
</service>

<activity
    android:name="dev.zclip.mobile.tile.ZClipQuickActionActivity"
    android:excludeFromRecents="true"
    android:exported="false"
    android:noHistory="true"
    android:theme="@android:style/Theme.Translucent.NoTitleBar" />
```

3. 安装后下拉系统通知栏 → 编辑快捷开关 → 将「**ZClip 同步**」磁贴拖入常用面板。点击磁贴后可按需选择「发送本机剪贴板到 ZClip」或「拉取最新同步内容到剪贴板」，所有 Toast 反馈严格脱敏不显示正文。

## 公网零信任白名单、一次性注册码与服务端公钥钉扎接入

为适应自建公网中转与跳板机反代环境，移动端共享内核完整适配了零信任中转认证协议（临时 X25519 + 双向 Ed25519 + 零明文证明 + 请求 PoP MAC + 成员归属证明）：

1. **首次设备入白名单（一次性注册码 + TOFU 公钥锁定）**：
   - 管理员在服务端签发一次性注册码（`zc_enroll_...`），移动端调用 `zclip_mobile_configure_relay_json(handle, url, enroll_token)` 或 `zclip_mobile_configure_relay_pinned_json(handle, url, enroll_token, server_pubkey_hex)`；
   - 首次握手验签通过后，内核自动通过 TOFU 回调将服务端长期 Ed25519 公钥以 64 位十六进制加密持久化在 `mobile_relay.cbor` 中，并在 `zclip_mobile_device_summary_json` 返回 `relay_server_fingerprint`（`XXXX-XXXX-XXXX-XXXX`）供界面展示核对；
   - 入白名单后可调用 `zclip_mobile_configure_relay_json(handle, url, NULL)` 清空注册码（保持相同 `url` 时自动保留已锁定的服务端公钥），后续全部连接与同步完全依赖设备长期 Ed25519 私钥免密认证。
2. **老设备跨网邀请新移动端（无密码 `PairingGrant` + 公钥自动继承）**：
   - 老设备生成的 `zclip-relay://...` 邀请码内嵌服务端长期 Ed25519 公钥与临时 `PairingGrant`；
   - 新移动端直接调用 `zclip_mobile_join_pairing_code_json(handle, invite_code, NULL)` 即可在 `allowlist` 模式下无密码自动准入，并将服务端公钥钉扎持久化，无需手工抄写注册码或中转密码。
3. **假冒中转与吊销硬阻断**：
   - 若已钉扎服务端公钥与实际握手服务端不匹配，或设备被服务端吊销，`sync_now` / `quick_push` / `quick_pull` / `materialize_file` 等所有网络入口将立即触发安全阻断返回错误 JSON（绝不降级明文或静默忽略）；
   - 如确需更换服务端身份，可调用 `zclip_mobile_configure_relay_pinned_json(handle, url, token_or_null, new_pubkey_hex)` 更新钉扎，或传入 `""` 显式清除旧钉扎。
