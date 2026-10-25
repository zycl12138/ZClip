#!/usr/bin/env bash
# 启动指定平台客户端并透传运行参数。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/toolchain.sh

platform="${1:-}"
case "$platform" in
  windows|macos|android|ios) ;;
  *) echo '用法: bash scripts/run-client.sh <windows|macos|android|ios> [Flutter run 参数]' >&2; exit 2 ;;
esac
shift
command -v flutter >/dev/null || { echo '缺少 Flutter SDK。' >&2; exit 1; }
cd "clients/$platform"
if [[ "$platform" == windows || "$platform" == macos ]]; then
  exec flutter run -d "$platform" "$@"
fi
exec flutter run "$@"
