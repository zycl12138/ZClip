#!/usr/bin/env bash
# 从官方标签恢复仓库锁定版本，SDK 和缓存均不提交到仓库。
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p .tools/pub-cache .tools/config
version="$(tr -d '\r\n' < .flutter-version)"
if [[ ! -d .tools/flutter/.git ]]; then
  git clone --depth 1 --branch "$version" https://github.com/flutter/flutter.git .tools/flutter
fi
actual="$(git -C .tools/flutter describe --tags --exact-match)"
[[ "$actual" == "$version" ]] || { echo '隔离 SDK 版本与 .flutter-version 不一致，请核对工具目录。' >&2; exit 1; }
source scripts/toolchain.sh
flutter --version
if [[ "$(uname -s)" == Darwin ]]; then
  flutter precache --macos
fi
flutter pub get
