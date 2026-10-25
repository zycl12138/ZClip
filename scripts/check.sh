#!/usr/bin/env bash
# 执行客户端或服务端的非改写式检查。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/toolchain.sh

target="${1:-all}"
case "$target" in
  all|clients|server|windows) ;;
  *) echo '用法: bash scripts/check.sh [all|clients|server|windows]' >&2; exit 2 ;;
esac

if [[ "$target" == all || "$target" == clients ]]; then
  command -v flutter >/dev/null || { echo '缺少 Flutter SDK。' >&2; exit 1; }
  command -v dart >/dev/null || { echo '缺少 Flutter 随附的 Dart SDK。' >&2; exit 1; }
  dart --suppress-analytics format --output=none --set-exit-if-changed clients packages
  flutter analyze --no-pub
  for package in clients/* packages/*; do
    if [[ -d "$package/test" ]]; then
      # 核心和平台标识保持纯 Dart，其余应用及界面包使用 Flutter 测试引擎。
      case "$package" in
        packages/zclip_core|packages/zclip_platform)
          (cd "$package" && dart --suppress-analytics test)
          ;;
        *)
          (cd "$package" && flutter test --no-pub)
          ;;
      esac
    fi
  done
fi

if [[ "$target" == all || "$target" == server ]]; then
  command -v go >/dev/null || { echo '缺少 Go SDK。' >&2; exit 1; }
  (cd server
    unformatted="$(gofmt -l cmd internal)"
    if [[ -n "$unformatted" ]]; then
      echo "$unformatted" >&2
      echo 'Go 文件需要 gofmt。' >&2
      exit 1
    fi
    go vet ./...
    go test ./...
    go build ./...
  )
fi

if [[ "$target" == windows ]]; then
  # 在推送 Actions 前于本地拦截 PowerShell、PE 解析和 Windows C++ 编译错误。
  command -v pwsh >/dev/null || { echo '缺少 pwsh，无法执行 Windows 脚本检查。' >&2; exit 1; }
  pwsh -NoProfile -File scripts/check-powershell.ps1
  pwsh -NoProfile -File scripts/test-windows-pe.ps1
  bash scripts/check-windows-compile.sh x64 all
  echo 'Windows 本地预检通过。'
fi
