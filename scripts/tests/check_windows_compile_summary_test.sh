#!/usr/bin/env bash
# mock 单元测试：用桩编译器和最小宿主树验证 check-windows-compile.sh 的
# 汇总行渲染、检查单元枚举、失败累计与非零退出语义。
# 不需要真实 MinGW-w64、Windows 引擎或 Windows 宿主。
set -uo pipefail

script_root=$(cd "$(dirname "$0")" && pwd)
target_script="$script_root/../check-windows-compile.sh"

if [ ! -f "$target_script" ]; then
  echo "FAIL  缺少被测脚本：${target_script}" >&2
  exit 1
fi

# 变量名吞并中文标点只在 UTF-8 locale 下复现，C locale 会掩盖缺陷，
# 因此每个用例都在两种 locale 下各跑一次。
available_locales=$(locale -a 2>/dev/null | tr '\n' ' ')

pick_utf8_locale() {
  local candidate
  # 不用 grep -q 探测：pipefail 下 grep 提前退出会让 locale 收到 SIGPIPE，
  # 使命中也被判成失败。
  for candidate in en_US.UTF-8 C.UTF-8 $available_locales; do
    case "$candidate" in
      *[Uu][Tt][Ff]-8 | *[Uu][Tt][Ff]8) ;;
      *) continue ;;
    esac
    case " ${available_locales} " in
      *" ${candidate} "*)
        echo "$candidate"
        return 0
        ;;
    esac
  done
  return 1
}

utf8_locale=$(pick_utf8_locale)
if [ -z "$utf8_locale" ]; then
  echo "FAIL  未找到可用的 UTF-8 locale，无法覆盖变量边界缺陷。" >&2
  exit 1
fi

workspace=$(mktemp -d)
trap 'rm -rf "$workspace"' EXIT

total=0
failed=0

# 构造一棵只含被测脚本所需输入的最小宿主树。
# $1=编译单元数量
prepare_tree() {
  local units=$1
  local tree="$workspace/tree"
  rm -rf "$tree" "$workspace/bin"
  mkdir -p "$tree/scripts" \
    "$tree/.tools/flutter/bin/cache/artifacts/engine/windows-x64" \
    "$tree/clients/windows/windows/runner" \
    "$tree/include/nlohmann" \
    "$workspace/bin"
  cp "$target_script" "$tree/scripts/check-windows-compile.sh"
  # 引擎与 JSON 头文件只做存在性检查，空文件即可满足。
  : >"$tree/.tools/flutter/bin/cache/artifacts/engine/windows-x64/flutter_windows.h"
  : >"$tree/include/nlohmann/json.hpp"
  local index=1
  while [ "$index" -le "$units" ]; do
    echo "// 桩编译单元 ${index}" >"$tree/clients/windows/windows/runner/unit_${index}.cpp"
    index=$((index + 1))
  done
  cat >"$workspace/bin/zclip-stub-cxx" <<'STUB'
#!/usr/bin/env bash
# 桩编译器：按 ZCLIP_STUB_STATUS 决定成败，不做任何真实语法检查。
status=${ZCLIP_STUB_STATUS:-0}
if [ "$status" -ne 0 ]; then
  echo "stub: 模拟编译错误" >&2
fi
exit "$status"
STUB
  cp "$workspace/bin/zclip-stub-cxx" "$workspace/bin/zclip-stub-cc"
  chmod +x "$workspace/bin/zclip-stub-cxx" "$workspace/bin/zclip-stub-cc"
}

# 断言子串存在；$1=输出 $2=期望子串
assert_contains() {
  local output=$1 needle=$2
  if printf '%s' "$output" | grep -F -- "$needle" >/dev/null 2>&1; then
    return 0
  fi
  echo "      期望包含：${needle}" >&2
  echo "      实际输出：${output}" >&2
  return 1
}

# 断言子串不存在；$1=输出 $2=禁止子串
assert_not_contains() {
  local output=$1 needle=$2
  if printf '%s' "$output" | grep -F -- "$needle" >/dev/null 2>&1; then
    echo "      不应包含：${needle}" >&2
    echo "      实际输出：${output}" >&2
    return 1
  fi
  return 0
}

# 执行一个用例：$1=用例名 $2=架构 $3=单元数 $4=桩退出码 $5=期望失败数 $6=期望进程退出码
run_case() {
  local name=$1 arch=$2 units=$3 stub_status=$4 expected_failures=$5 expected_exit=$6
  local locale_name
  for locale_name in C "$utf8_locale"; do
    total=$((total + 1))
    local label="${name}[locale=${locale_name}]"
    prepare_tree "$units"
    local tree="$workspace/tree"
    local output actual_exit
    output=$(cd "$tree" && env \
      LC_ALL="$locale_name" LANG="$locale_name" \
      MINGW_CXX="$workspace/bin/zclip-stub-cxx" \
      MINGW_CC="$workspace/bin/zclip-stub-cc" \
      NLOHMANN_INCLUDE_DIR="$tree/include" \
      ZCLIP_STUB_STATUS="$stub_status" \
      bash scripts/check-windows-compile.sh "$arch" runner 2>&1)
    actual_exit=$?
    # 汇总行逐字符固定，中文标点与变量之间必须有花括号边界。
    local expected_summary="预检完成：${units} 个编译单元，失败 ${expected_failures} 个（架构 ${arch}，范围 runner）。"
    local marker_lines
    marker_lines=$(printf '%s\n' "$output" | grep -cE '^(ok|FAIL)  ' | tr -d ' ')
    if [ "$actual_exit" -ne "$expected_exit" ]; then
      failed=$((failed + 1))
      echo "FAIL  ${label} 退出码 ${actual_exit}，期望 ${expected_exit}"
      printf '%s\n' "$output" | sed -n '1,20p'
      continue
    fi
    local case_failed=0
    assert_contains "$output" "$expected_summary" || case_failed=1
    assert_not_contains "$output" "unbound variable" || case_failed=1
    if [ "$marker_lines" -ne "$units" ]; then
      echo "      逐项结果行数 ${marker_lines}，期望 ${units}" >&2
      case_failed=1
    fi
    if [ "$case_failed" -ne 0 ]; then
      failed=$((failed + 1))
      echo "FAIL  ${label}"
      printf '%s\n' "$output" | sed -n '1,20p'
    else
      echo "ok    ${label}"
    fi
  done
}

# 正常分支：全部编译单元通过，失败计数为 0，退出码 0。
run_case "全部通过" x64 3 0 0 0
# 失败分支：全部编译单元失败，失败计数等于单元数，退出码 1。
run_case "全部失败" x64 3 1 3 1
# 架构字符串参与汇总行渲染，换 arm64 覆盖不同的变量取值。
run_case "arm64通过" arm64 2 0 0 0
# 单元数为 0 时仍应打印汇总并以 0 退出，验证计数变量未被吞并。
run_case "零单元" x64 0 0 0 0

echo "汇总完成：${total} 个用例，失败 ${failed} 个。"
[ "${failed}" -eq 0 ] || exit 1
