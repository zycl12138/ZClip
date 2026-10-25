#!/usr/bin/env bash
# 安装客户端 workspace 的统一依赖。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/toolchain.sh

command -v flutter >/dev/null || { echo '请先安装 Flutter，并将 flutter 加入 PATH。' >&2; exit 1; }
flutter pub get
