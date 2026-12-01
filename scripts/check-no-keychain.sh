#!/usr/bin/env bash
# 检查自维护原生代码没有系统钥匙串读写或身份搜索调用。
set -euo pipefail
cd "$(dirname "$0")/.."

pattern='SecItem[A-Za-z]+|SecKeychain[A-Za-z]+|SecIdentityCreateWithCertificate'
targets=(clients/macos/native/Sources clients/macos/macos/Runner clients/macos/lib)

# 优先使用 rg，缺失时回退到 grep -rnE，并显式区分“未命中”与“命令异常”，防止假通过。
status=0
if command -v rg >/dev/null 2>&1; then
  rg -n "$pattern" "${targets[@]}" || status=$?
elif command -v grep >/dev/null 2>&1; then
  grep -rnE "$pattern" "${targets[@]}" || status=$?
else
  echo '缺少 rg 或 grep，无法执行系统钥匙串调用检查。' >&2
  exit 2
fi

if [[ "$status" -eq 0 ]]; then
  echo '发现不允许的系统钥匙串调用。' >&2
  exit 1
fi
if [[ "$status" -ne 1 ]]; then
  echo "系统钥匙串调用检查执行异常（退出码 ${status}）。" >&2
  exit "$status"
fi
echo '自维护源码未发现系统钥匙串访问调用。'
