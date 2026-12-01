# S02 attempt-04 归档复现说明（CR-S02-05）

本目录是 **可复现归档**：仅凭本目录与 `versions.json` 列出的依赖清单，
即可在新隔离工作区重新生成协议向量并重新执行三语言验证。所有字节字段在向量中统一为
hex 字符串；验签公钥一律从证书材料推导（`verify_key_source`），不读旁路 `public_keys`。

## 目录内容

| 路径 | 内容 |
|---|---|
| `generator.go` | 真实向量生成器（Go，`s02-go` 模块入口），从 `doc/server/schemas.json` 生成 `protocol-vectors.json` |
| `run-orchestrate.sh` | 真实执行编排脚本副本（记录 cwd/argv/输入摘要/起止时间/退出码/stdout+stderr 摘要） |
| `go-verify/main.go`（+`go.mod`/`go.sum`） | Go 独立验证器 |
| `dart-verify/verify.dart`（+`pubspec.yaml`/`pubspec.lock`） | Dart 独立验证器 |
| `swift/main.swift`（+`Package.swift`/`Package.resolved`） | Swift 独立验证器（proto 包） |
| `swift-cbor/main.swift`（+`Package.swift`/`Package.resolved`） | SwiftCBOR 独立基本类型探针（含空容器案例，CR-S02-04 修复） |
| `versions.json` | 各语言依赖清单固化（go.mod/pubspec.yaml/Package.swift 原文） |

## 从零复现步骤

1. **准备环境**（版本见 `versions.json`）：
   - Go ≥1.27，`github.com/fxamacker/cbor/v2`、`golang.org/x/crypto`（见 `go.sum`/`go.mod`）。
   - Dart ≥3.0，`cryptography`、`cbor`、`ffi`（见 `dart-verify/pubspec.yaml`/`pubspec.lock`）；
     另需本机 libsodium（`/opt/homebrew/lib/libsodium.dylib`）。
   - Swift 5.9，`valpackett/SwiftCBOR`（见 `swift/Package.resolved`）；libsodium for AEAD。

2. **生成向量**（schema 是唯一规范输入）：
   ```bash
   go run ./generator.go <doc/server/schemas.json> > protocol-vectors.json
   ```
   注：`run-orchestrate.sh` 中的 `run()` 会记录生成器实际命令行，需把其中的
   `$R/.tools/...` 路径替换为当前工作区根。

3. **三语言验证**（各自独立、相互不依赖）：
   ```bash
   # Go
   cd go-verify && go run . ../protocol-vectors.json
   # Dart
   cd dart-verify && dart run bin/verify.dart ../protocol-vectors.json
   # Swift
   cd swift && swift build -c release && .build/release/verify ../protocol-vectors.json
   # SwiftCBOR 探针
   cd swift-cbor && swift build -c release && .build/release/verify ../protocol-vectors.json
   ```
   三端 Go/Dart/Swift 各 131 项检查、SwiftCBOR 探针空容器专项均须 `all_ok=true`、零失败、
   退出码 0。

## 一致性保证

- 生成器对相同 schema 输入产生字节级确定输出（已用第二次运行 SHA 校验）。
- 验证器优先从证书材料取验签公钥，并校验：证书链签名/组身份/设备=SHA256(pub)、
  genesis（内嵌 founderCert、仅 subject 签、根只签 founderCert）、member proofs 边界
  （approval≤4、approverCertBundles≤4、depsTranscript≤16）、X25519/HKDF/AAD/AEAD
  从线上前缀取值与篡改必失败、完整任务元组绑定、合法主体重签错误摘要必拒绝、
  空容器（数组/字节/映射/嵌套）三端同字节。
- 本目录与 live 源逐字节一致（由编排脚本归档动作保证），`versions.json` 固化依赖以复现锁定状态。