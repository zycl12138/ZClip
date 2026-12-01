# S02 attempt-03 运行器还原映射

本目录归档 S02 attempt-03 三语言独立验证路由器的真实源码与依赖清单，
可从 `protocol-vectors.json` 逐例复现全部检查。列出的每个文件都取自仓库
`.tools/qa/s02-*` 下实际执行的同一份源码（生成时逐字节复制）。

## 工作区还原

```text
vectors/runner/
├── main.go            →  Go 生成器 + 独立验证器入口
│                        cwd: .tools/qa/s02-go/verify，go run ./verify <vectors>
├── go.mod / go.sum    →  Go 依赖清单（fxamacker/cbor/v2、x/crypto）
├── Package.swift      →  Swift 工程（依赖 SwiftCBOR、systemLibrary CSodium）
├── Sources/verify/main.swift     →  Swift 独立验证器（.executableTarget verify）
├── Sources/CSodium/module.modulemap → libsodium 系统库桥接
│                        cwd: 本目录，swift build -c release
├── verify.dart        →  Dart 独立验证器
│                        cwd: .tools/qa/s02-dart，dart run bin/verify.dart <vectors>
├── pubspec.yaml / pubspec.lock   →  Dart 依赖（cryptography、ffi）
└── verify-swift-cbor.swift →  SwiftCBOR 基本类型编码对照探针
                             （独立小包 .tools/qa/s02-swift-cbor）
```

## 输入与输出

- 唯一向量输入：`../protocol-vectors.json`（由 Generate 步骤写出）。
- 三语言 + 探针输出：`../verification-{go,dart,swift,swift-cbor}.json`。
- 原始运行元数据（cwd/argv/env/输入摘要/起止时间/退出码/stdout+stderr 哈希）：
  `../logs/*.log`。

## 复现命令

```bash
REPO=/Users/zhaoyu/develop/zyProject/ZClip
V=$REPO/doc/server/qa/impl-2026-11-07/S02/attempt-03/vectors/protocol-vectors.json
# Go
(cd $REPO/.tools/qa/s02-go/verify && GOCACHE=$REPO/.tools/qa/s02-go/.gocache go run ./verify $V)
# Dart
(cd $REPO/.tools/qa/s02-dart && PUB_CACHE=$REPO/.tools/pub-cache $REPO/.tools/flutter/bin/dart run bin/verify.dart $V)
# Swift
(cd .tools/qa/s02-swift-proto && swift build -c release && .build/release/verify $V)
# SwiftCBOR 探针
(cd .tools/qa/s02-swift-cbor && swift build -c release && .build/release/verify $V)
```

历史 attempt-01/02 的归档结构与日志保持原样；缺失的历史日志在
`../logs/failures.md` 中诚实标注 `unavailable`，未伪造。