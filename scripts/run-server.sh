#!/usr/bin/env bash
# 在服务端模块目录启动开发进程。
set -euo pipefail
cd "$(dirname "$0")/../server"

command -v go >/dev/null || { echo '缺少 Go SDK。' >&2; exit 1; }
exec go run ./cmd/zclip-server
