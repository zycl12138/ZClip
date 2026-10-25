#!/usr/bin/env bash
# 检查自维护原生代码没有系统钥匙串读写或身份搜索调用。
set -euo pipefail
cd "$(dirname "$0")/.."
if rg -n 'SecItem[A-Za-z]+|SecKeychain[A-Za-z]+|SecIdentityCreateWithCertificate' \
  clients/macos/native/Sources clients/macos/macos/Runner clients/macos/lib; then
  echo '发现不允许的系统钥匙串调用。' >&2
  exit 1
fi
echo '自维护源码未发现系统钥匙串访问调用。'
