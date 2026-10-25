#!/usr/bin/env bash
# 构建本地运行的 macOS 应用包，默认使用 Release。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/toolchain.sh
mode="${1:-release}"
case "$mode" in
  debug|release) ;;
  *) echo '用法: bash scripts/build-macos.sh [debug|release]' >&2; exit 2 ;;
esac
command -v flutter >/dev/null || { echo '请先执行 bash scripts/install-flutter.sh。' >&2; exit 1; }
xcodebuild -checkFirstLaunchStatus
flutter pub get --enforce-lockfile
cd clients/macos
flutter build macos "--$mode" --no-pub
if [[ "$mode" == release ]]; then
  cd ../..
  bash scripts/check-no-keychain.sh
  # Flutter 增量更新 App.framework 后重新封装主签名，避免沿用旧的嵌套代码摘要。
  codesign --force --sign - --timestamp=none \
    --entitlements clients/macos/macos/Runner/Release.entitlements \
    clients/macos/build/macos/Build/Products/Release/ZClip.app
  codesign --verify --deep --strict clients/macos/build/macos/Build/Products/Release/ZClip.app
  mkdir -p dist
  ditto clients/macos/build/macos/Build/Products/Release/ZClip.app dist/ZClip.app
  codesign --verify --deep --strict dist/ZClip.app
  ditto -c -k --keepParent dist/ZClip.app dist/ZClip-macos.zip
  shasum -a 256 dist/ZClip-macos.zip > dist/SHA256SUMS
  echo "Release 交付路径：$PWD/dist/ZClip.app"
fi
