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
| 跨设备配对与同步 | `zclip_mobile_configure_relay_json`、`zclip_mobile_join_pairing_code_json`（支持 `zclip-lan://` 与 `zclip-relay://`）、`zclip_mobile_create_relay_pairing_invite_json`、`zclip_mobile_complete_relay_pairing_invite_json`、`zclip_mobile_sync_now_json` | 加密持久化中转配置、局域网/跨网双签配对与单次按需出站刷新+分页离线补收 |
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
