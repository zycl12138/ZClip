#!/usr/bin/env bash
# 本地预检：用 MinGW-w64 交叉头文件编译 Windows Runner 的每个编译单元，
# 在提交 GitHub Actions 之前抓出类型、作用域和头文件缺失一类的确定性错误。
# 这不替代 MSVC/vcpkg 真实构建：MSVC 与 MinGW 的头文件差异仍可能带来新错误。
set -uo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
arch=${1:-x64}
scope=${2:-all}
case "$arch" in
  x64) cxx=${MINGW_CXX:-x86_64-w64-mingw32-g++}; cc=${MINGW_CC:-x86_64-w64-mingw32-gcc} ;;
  arm64) cxx=${MINGW_CXX:-aarch64-w64-mingw32-g++}; cc=${MINGW_CC:-aarch64-w64-mingw32-gcc} ;;
  *) echo "用法: $0 [x64|arm64] [runner|native|all]" >&2; exit 2 ;;
esac
case "$scope" in
  runner|native|all) ;;
  *) echo "用法: $0 [x64|arm64] [runner|native|all]" >&2; exit 2 ;;
esac

if ! command -v "$cxx" >/dev/null 2>&1; then
  for prefix in /opt/homebrew/opt/mingw-w64/bin /usr/local/opt/mingw-w64/bin; do
    if [ -x "$prefix/$cxx" ]; then
      PATH="$prefix:$PATH"
      break
    fi
  done
fi
if ! command -v "$cxx" >/dev/null 2>&1; then
  # 中文标点必须与变量名用花括号隔开：macOS 自带 bash 3.2 在 UTF-8 locale 下
  # 会把标点的首字节并入变量名，set -u 随即以 unbound variable 退出。
  echo "未找到 ${cxx}；macOS 可执行 brew install mingw-w64 后重试。" >&2
  exit 127
fi

engine_root="$root/.tools/flutter/bin/cache/artifacts/engine"
engine=""
for candidate in windows-x64 windows-arm64 windows-x64-release; do
  if [ -f "$engine_root/$candidate/flutter_windows.h" ]; then
    engine="$engine_root/$candidate"
    break
  fi
done
if [ -z "$engine" ]; then
  echo "缺少 Windows 引擎头文件；请先执行 .tools/flutter/bin/flutter precache --windows。" >&2
  exit 127
fi

json_include=${NLOHMANN_INCLUDE_DIR:-/opt/homebrew/include}
if [ ! -f "$json_include/nlohmann/json.hpp" ]; then
  echo "缺少 nlohmann/json.hpp；可执行 brew install nlohmann-json 或设置 NLOHMANN_INCLUDE_DIR。" >&2
  exit 127
fi

shim=$(mktemp -d)
trap 'rm -rf "$shim"' EXIT
# MinGW 头文件可能晚于 Windows 11 SDK 才补齐部分常量，这里只为本地预检补声明。
cat >"$shim/zclip_preflight_shim.h" <<'SHIM'
#pragma once
#include <dwmapi.h>
#ifndef DWMWA_SYSTEMBACKDROP_TYPE
#define DWMWA_SYSTEMBACKDROP_TYPE 38
enum _dwmsystembackdroptype_preflight {
  DWMSBT_MAINWINDOW_PREFLIGHT = 2,
  DWMSBT_TRANSIENTWINDOW_PREFLIGHT = 3,
};
#define DWMSBT_MAINWINDOW DWMSBT_MAINWINDOW_PREFLIGHT
#define DWMSBT_TRANSIENTWINDOW DWMSBT_TRANSIENTWINDOW_PREFLIGHT
#endif
#ifndef DWMWA_WINDOW_CORNER_PREFERENCE
#define DWMWA_WINDOW_CORNER_PREFERENCE 33
#endif
// Flutter 的 cpp_client_wrapper 在 event_channel.h 里直接
// `std::cerr << std::unique_ptr<...>`；MSVC 接受，libstdc++ 拒绝。
// 预检只为本地跑通注入一个打印重载，不进入真实构建。
#include <memory>
#include <ostream>
template <class T, class D>
std::ostream &operator<<(std::ostream &stream,
                         const std::unique_ptr<T, D> &value) {
  return stream << (value ? "1" : "0");
}
SHIM
# mdns.c 使用 MSVC 的 in4addr_any；MinGW-w64 头文件只提供 in6addr_any。
cat >"$shim/zclip_preflight_c_shim.h" <<'SHIM_C'
#pragma once
#include <winsock2.h>
#include <ws2ipdef.h>
#ifndef in4addr_any
#define in4addr_any ((struct in_addr){0})
#endif
SHIM_C

runner_dir="$root/clients/windows/windows"
native_dir="$root/clients/windows/native"
base_flags=(
  -std=c++17
  -fsyntax-only
  -Wall
  -Wno-unused-parameter
  -DUNICODE
  -D_UNICODE
  -D_WIN32_WINNT=0x0A00
  -DNOMINMAX
  -D_CRT_SECURE_NO_WARNINGS
  "-I$shim"
  "-I$root/clients/windows/native/include"
  "-I$json_include"
  -include zclip_preflight_shim.h
)
runner_flags=(
  "${base_flags[@]}"
  -DFLUTTER_VERSION='"0.1.0+1"'
  -DFLUTTER_VERSION_MAJOR=0
  -DFLUTTER_VERSION_MINOR=1
  -DFLUTTER_VERSION_PATCH=0
  -DFLUTTER_VERSION_BUILD=1
  "-I$runner_dir"
  "-I$runner_dir/runner"
  "-I$engine"
  "-I$engine/cpp_client_wrapper/include"
)

native_flags=("${base_flags[@]}" "-I$native_dir/src" "-I$native_dir/third_party/mdns")
native_available=1
# 在若干候选前缀里定位头文件；brew 的 sqlite/googletest 是 keg-only，需要带 opt 路径。
find_include() {
  local header=$1; shift
  for dir in "$@"; do
    if [ -f "$dir/$header" ]; then echo "$dir"; return 0; fi
  done
  return 1
}

openssl_include=${ZCLIP_OPENSSL_INCLUDE:-$(find_include openssl/ssl.h \
  /opt/homebrew/opt/openssl@3/include /usr/local/opt/openssl@3/include /opt/homebrew/include /usr/include)}
sqlite_include=${ZCLIP_SQLITE_INCLUDE:-$(find_include sqlite3.h \
  /opt/homebrew/opt/sqlite/include /opt/homebrew/include /usr/local/opt/sqlite/include /usr/include)}
gtest_include=${ZCLIP_GTEST_INCLUDE:-$(find_include gtest/gtest.h \
  /opt/homebrew/opt/googletest/include /opt/homebrew/include /usr/local/opt/googletest/include /usr/include)}
if [ ! -f "$openssl_include/openssl/ssl.h" ]; then
  native_available=0
  echo "跳过原生库预检：缺少 OpenSSL 头文件（可设置 ZCLIP_OPENSSL_INCLUDE）。"
else
  native_flags+=("-I$openssl_include")
fi
if [ ! -f "$sqlite_include/sqlite3.h" ]; then
  native_available=0
  echo "跳过原生库预检：缺少 sqlite3.h（可设置 ZCLIP_SQLITE_INCLUDE）。"
else
  native_flags+=("-I$sqlite_include")
fi

failures=0
checked=0

# 逐项检查一个编译单元：$1=编译器 $2=显示名 $3=源文件，其余为编译参数。
check_unit() {
  local compiler=$1 label=$2 source=$3
  shift 3
  checked=$((checked + 1))
  local output
  if output=$("$compiler" "$@" "$source" 2>&1); then
    echo "ok    $label"
  else
    failures=$((failures + 1))
    echo "FAIL  $label"
    printf '%s\n' "$output" | sed -n '1,80p'
  fi
}

if [ "$scope" = runner ] || [ "$scope" = all ]; then
  for source in "$runner_dir/runner"/*.cpp "$runner_dir/flutter/generated_plugin_registrant.cc"; do
    [ -f "$source" ] || continue
    check_unit "$cxx" "${source##*/}" "$source" "${runner_flags[@]}"
  done
fi

if [ "$scope" = native ] || [ "$scope" = all ]; then
  if [ "$native_available" -eq 1 ]; then
    for source in "$native_dir/src"/*.cpp; do
      [ -f "$source" ] || continue
      check_unit "$cxx" "native/${source##*/}" "$source" "${native_flags[@]}"
    done
    if [ -f "$gtest_include/gtest/gtest.h" ]; then
      for source in "$native_dir/tests"/*.cpp; do
        [ -f "$source" ] || continue
        check_unit "$cxx" "native/${source##*/}" "$source" "${native_flags[@]}" "-I$gtest_include"
      done
    else
      echo "跳过原生测试预检：缺少 gtest 头文件（可设置 ZCLIP_GTEST_INCLUDE）。"
    fi
    mdns_cflags=(
      -fsyntax-only -Wall -DWIN32_LEAN_AND_MEAN -DNOMINMAX
      -D_CRT_SECURE_NO_WARNINGS -Dmain=zclip_mdns_demo_main
      "-I$native_dir/third_party/mdns"
      "-I$shim"
      -include zclip_preflight_c_shim.h
    )
    if [ -f "$native_dir/third_party/mdns/mdns.c" ]; then
      checked=$((checked + 1))
      if output=$("$cc" "${mdns_cflags[@]}" "$native_dir/third_party/mdns/mdns.c" 2>&1); then
        echo "ok    native/mdns.c"
      else
        failures=$((failures + 1))
        echo "FAIL  native/mdns.c"
        printf '%s\n' "$output" | sed -n '1,60p'
      fi
    fi
  elif [ "$scope" = native ]; then
    exit 127
  fi
fi

echo "预检完成：${checked} 个编译单元，失败 ${failures} 个（架构 ${arch}，范围 ${scope}）。"
[ "${failures}" -eq 0 ] || exit 1
