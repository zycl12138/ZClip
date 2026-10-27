#!/usr/bin/env bash
# mock 单元测试：用 CMake fixture 工程验证导入库守卫的判定规则。
# 每个用例只做一次 configure，不编译、不链接、不打开 SQLite 数据库，也不需要 Windows 宿主。
set -uo pipefail

script_root=$(cd "$(dirname "$0")" && pwd)
repo_root=$(cd "${script_root}/../.." && pwd)
fixture_dir="${repo_root}/clients/windows/native/tests/cmake"

if ! command -v cmake >/dev/null 2>&1; then
  echo "缺少 cmake，无法执行导入库守卫 fixture。" >&2
  exit 127
fi
if [ ! -f "${fixture_dir}/CMakeLists.txt" ]; then
  echo "FAIL  缺少 fixture 工程：${fixture_dir}/CMakeLists.txt" >&2
  exit 1
fi

workspace=$(mktemp -d)
trap 'rm -rf "${workspace}"' EXIT

total=0
failed=0
pass_marker="ZCLIP_FIXTURE_RESULT=pass"
configure_output=""
configure_status=0

# 断言子串存在；$1=输出 $2=期望子串
contains() {
  printf '%s' "$1" | grep -F -- "$2" >/dev/null 2>&1
}

# 用指定用例做一次 configure，输出与退出码写入 configure_output/configure_status。
# 固定 Release 配置上下文，生成期表达式取到的才是确定的 Release 链接输入。
# $1=用例名 $2=构建目录
run_configure() {
  configure_output=$(cmake -S "${fixture_dir}" -B "$2" \
    -DCMAKE_BUILD_TYPE=Release \
    -DZCLIP_FIXTURE_CASE="$1" \
    -DZCLIP_FIXTURE_TRIPLET="x64-windows-static-md" 2>&1)
  configure_status=$?
}

# 判断一次 configure 结果是否符合期望；符合返回 0，否则返回 1。
# 失败用例必须同时满足：非零退出、机器错误标识匹配、没有成功标记。
# $1=期望(pass|fail) $2=失败时必须出现的机器错误标识 $3=退出码 $4=输出
check_expectation() {
  local expected=$1 needle=$2 status=$3 output=$4
  if [ "$expected" = pass ]; then
    [ "$status" -eq 0 ] || return 1
    contains "$output" "$pass_marker" || return 1
    return 0
  fi
  [ "$status" -ne 0 ] || return 1
  contains "$output" "$needle" || return 1
  if contains "$output" "$pass_marker"; then
    return 1
  fi
  return 0
}

# 核对 CMake 自身在生成期选出的 Release 链接输入与守卫结论一致。
# fixture 按目标类型用导入库或主文件与守卫结果比较，写明 MATCH/MISMATCH 供断言。
# $1=构建目录
check_cmake_selection() {
  local selection_file="$1/cmake-selected-linker-check-Release.txt"
  [ -f "${selection_file}" ] || return 1
  grep -qx "MATCH" "${selection_file}" >/dev/null 2>&1
}

# 运行一个 fixture 用例：$1=用例名 $2=期望结果(pass|fail) $3=失败时必须出现的机器错误标识
run_case() {
  local name=$1 expected=$2 needle=$3
  local build_dir="${workspace}/${name}"
  total=$((total + 1))
  run_configure "$name" "${build_dir}"
  if ! check_expectation "$expected" "$needle" "$configure_status" "$configure_output"; then
    failed=$((failed + 1))
    echo "FAIL  ${name} 期望 ${expected}，实际 configure 退出码 ${configure_status}"
    printf '%s\n' "$configure_output" | sed -n '1,25p'
    return
  fi
  # 正向用例还必须与 CMake 生成期选择的链接输入一致，不能只用手写期望自证。
  if [ "$expected" = pass ] && ! check_cmake_selection "${build_dir}"; then
    failed=$((failed + 1))
    echo "FAIL  ${name} CMake 生成期选择的链接输入与守卫结论不一致"
    printf '%s\n' "$configure_output" | sed -n '1,25p'
    return
  fi
  echo "ok    ${name}"
}

# 驱动自检：确认判定逻辑不会把不匹配的结果当成预期拒绝。
# $1=说明 $2=用例名 $3=期望 $4=标识
run_self_test() {
  local label=$1 name=$2 expected=$3 needle=$4
  total=$((total + 1))
  run_configure "$name" "${workspace}/selftest-${name}-${expected}"
  if check_expectation "$expected" "$needle" "$configure_status" "$configure_output"; then
    failed=$((failed + 1))
    echo "FAIL  驱动自检：${label}"
  else
    echo "ok    驱动自检：${label}"
  fi
}

# 允许的配置分支：必须零退出并打印成功标记。
run_case "release-ok" pass ""
# FindOpenSSL 的 UNKNOWN IMPORTED 目标只有 LOCATION，合法 Release 必须允许。
run_case "openssl-unknown-location" pass ""
run_case "implib-release-ok" pass ""
run_case "release-ok-config-independent" pass ""
run_case "mapped-config-release" pass ""
run_case "mapped-multi-skip-missing" pass ""
# 映射空元素：尾部为空（mapped-config-independent）、整体为空、首部为空、中间为空。
run_case "mapped-config-independent" pass ""
run_case "mapped-empty-overall" pass ""
run_case "mapped-empty-leading" pass ""
run_case "mapped-empty-middle" pass ""
# 顺序用例：前面的 RELEASE 已可用时，不得抢先选择后面的配置无关属性。
run_case "mapped-release-before-empty" pass ""

# 拒绝分支：按机器错误标识区分类别，不依赖中文行宽与折行位置。
run_case "release-missing" fail "[ZCLIP_IMPORT_RELEASE_MISSING]"
run_case "mapped-config-missing" fail "[ZCLIP_IMPORT_MAPPING_UNRESOLVED]"
run_case "mapped-release-to-debug" fail "[ZCLIP_IMPORT_RELEASE_DEBUG]"
run_case "mapped-multi-first-available" fail "[ZCLIP_IMPORT_RELEASE_DEBUG]"
run_case "implib-release-points-to-debug" fail "[ZCLIP_IMPORT_RELEASE_DEBUG]"
run_case "deep-long-path-debug" fail "[ZCLIP_IMPORT_RELEASE_DEBUG]"
run_case "triplet-mismatch" fail "[ZCLIP_IMPORT_TRIPLET_MISMATCH]"
run_case "release-triplet-off-target" fail "[ZCLIP_IMPORT_TRIPLET_OFF_TARGET]"
run_case "missing-target" fail "[ZCLIP_IMPORT_TARGET_MISSING]"

# 自检：非零退出但错误标识不匹配，不能被当成预期拒绝。
run_self_test "错误标识不匹配判为未通过" unknown-case fail "[ZCLIP_IMPORT_RELEASE_DEBUG]"
# 自检：零退出但期望拒绝，同样不能被当成预期拒绝。
run_self_test "零退出不当成预期拒绝" release-ok fail "[ZCLIP_IMPORT_RELEASE_DEBUG]"

echo "汇总完成：${total} 个用例，失败 ${failed} 个。"
[ "${failed}" -eq 0 ] || exit 1
