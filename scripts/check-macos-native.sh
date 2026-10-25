#!/usr/bin/env bash
# 执行原生纯内存单元测试，不创建数据库、不使用系统剪贴板。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/toolchain.sh
bash scripts/check-no-keychain.sh
export CLANG_MODULE_CACHE_PATH="$PWD/.tools/clang-cache"
swift test --package-path clients/macos/native \
  --cache-path "$PWD/.tools/swift-cache" --scratch-path "$PWD/.tools/native-build"
