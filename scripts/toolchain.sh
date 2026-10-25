#!/usr/bin/env bash
# 为仓库命令装配隔离工具链，不修改全局 shell 配置。
set -euo pipefail
ZCLIP_WORKSPACE_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ -x "$ZCLIP_WORKSPACE_ROOT/.tools/flutter/bin/flutter" ]]; then
  export PATH="$ZCLIP_WORKSPACE_ROOT/.tools/flutter/bin:$PATH"
  export PUB_CACHE="${PUB_CACHE:-$ZCLIP_WORKSPACE_ROOT/.tools/pub-cache}"
fi
export FLUTTER_SUPPRESS_ANALYTICS=true
export XDG_CONFIG_HOME="${XDG_CONFIG_HOME:-$ZCLIP_WORKSPACE_ROOT/.tools/config}"
if [[ "$(uname -s)" == Darwin && -d /Applications/Xcode.app/Contents/Developer ]]; then
  export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"
fi
