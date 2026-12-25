# ZClip v2 移动端接入与构建指南

本目录提供 ZClip v2 移动端共享内核（`v2/crates/zclip-ffi`）的跨语言 C 头文件、iOS Share Extension 薄壳模板与 Android Share Intent 桥接模板，用于以极低内存与零重复逻辑接入 Android 与 iOS 客户端。

## 目录结构

```text
v2/apps/mobile/
├── c-include/
│   └── zclip_ffi.h                         # 与 zclip-ffi/src/c_api.rs 100% 一致的 C ABI 头文件
├── ios/
│   └── ShareExtension/
│       └── ZClipShareExtension.swift       # iOS Share Extension 低内存入队薄壳示例
├── android/
│   └── ZClipShareBridge.kt                 # Android ACTION_SEND Share Intent 桥接模板
└── README.md                               # 本接入与交叉编译构建指南
```

## 核心架构与安全红线

1. **统一 Rust 内核零分叉**：Android 与 iOS 均直接复用 `v2/crates/zclip-ffi`（底层复用 `zclip-core` + `zclip-storage::SqliteStore` + `zclip-crypto`），与桌面端共享完全一致的 `zclip/v2` 端到端加密、成员状态机与本地加密 SQLite 格式。
2. **移动端严禁自动覆写系统剪贴板**：`MobilePlatform::Android` 与 `MobilePlatform::Ios` 均映射为 `supports_auto_write() == false`，且 `MobileCore::receive_inbound_envelope` 在门面层再次强制断言 `should_auto_write == false`。移动端仅保存加密历史，由用户主动点击某条记录时按需解密（`get_history_detail` / `zclip_mobile_get_detail_json`）再写入系统剪贴板。
3. **分享扩展与主应用共享容器协同**：
   - iOS 侧通过 **App Group 共享容器**（例如 `group.dev.zclip.shared/zclip_data`），Android 侧通过**应用私有共享目录**（`context.filesDir/zclip_data`），让主应用与分享入口访问同一份 `identity.key` 与加密 `store.sqlite`。
   - 分享扩展不启动网络、轮询或 UI 运行时，仅调用 `zclip_share_enqueue_text_json`（或 Rust 侧 `ShareExtensionBridge::enqueue_shared_*`）在单次短事务内端到端加密写入 `history + event_blobs + outbox`，随后立刻释放句柄与内存密钥。
   - 主应用下次打开或被唤醒时，调用 `pending_outbox_count()` / `zclip_mobile_device_summary_json()` 即可感知分享扩展遗留的待发任务，并接续经局域网或中转完成端到端投递。
4. **前端界面复用方式**：
   - 移动端主应用可与 `v2/apps/desktop` 复用同一套轻量前端页面（通过 Tauri Mobile WebView 或原生壳注入桥接层），将桌面端的命令调用映射为 `zclip_ffi.h` 提供的 JSON 契约（`zclip_mobile_device_summary_json`、`zclip_mobile_send_text_json`、`zclip_mobile_query_history_json`、`zclip_mobile_get_detail_json`），列表页仅消费轻量摘要，点开详情或点击复制时再按需请求解密正文或 Base64 图片。

## Android 交叉编译（`.so`）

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

接入要点：
- 在 Android NDK C/C++ JNI 胶水中 `#include "zclip_ffi.h"` 并链接 `libzclip_ffi.so`；
- 每次调用 `*_json` 导出函数并构造 `jstring` 后，务必在 C/C++ 侧立即调用 `zclip_string_free(ptr)` 释放 Rust 分配的内存；
- 将 `v2/apps/mobile/android/ZClipShareBridge.kt` 接入声明了 `android.intent.action.SEND` 的透明分享接收 Activity。

## iOS 交叉编译（`.xcframework`）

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
- 参考 `v2/apps/mobile/ios/ShareExtension/ZClipShareExtension.swift`，确保在 `defer` 中释放 `zclip_string_free` 并迅速结束扩展生命周期。

## 当前验证状态说明

- **已在本机完成自动化验证**：`v2/crates/zclip-ffi` 全部核心逻辑、单机与多设备加密落盘、移动端禁止自动覆写剪贴板不变量、Share Extension ↔ 主应用共享容器协同接续投递，以及真实 `extern "C"` C ABI 空指针防护与全链路往返测试均已通过本机 `cargo test -p zclip-ffi`、`cargo clippy` 与 `cargo fmt --check`。
- **需真机工具链环境验证**：Android `.so` / `.apk` 与 iOS `.xcframework` / `.ipa` 真机打包及系统分享面板联调，需在已配置 Android SDK/NDK 或完整 Xcode iOS SDK 的目标开发机上执行上述交叉编译与打包步骤。
