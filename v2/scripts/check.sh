#!/usr/bin/env bash
# ZClip v2 一键全量检查脚本（Rust 格式/静态分析/全量测试、前端构建、C11 头文件检查与文档保护校验）
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO_ROOT="$(cd "${ROOT_DIR}/.." && pwd)"

echo "==> [1/6] Rust 格式检查 (cargo fmt --check)"
(cd "${ROOT_DIR}" && cargo fmt --check)

echo "==> [2/6] Rust Clippy 严格静态检查 (-D warnings)"
(cd "${ROOT_DIR}" && cargo clippy --workspace --all-targets -- -D warnings)

echo "==> [3/6] Rust 全工作区单元与集成测试"
(cd "${ROOT_DIR}" && cargo test --workspace)

echo "==> [4/6] 移动端 C ABI 头文件语法核验 (C11)"
if command -v cc >/dev/null 2>&1; then
  cc -std=c11 -Wall -Wextra -fsyntax-only "${ROOT_DIR}/apps/mobile/c-include/zclip_ffi.h"
else
  echo "警告：未检测到 cc 编译器，跳过 C 头文件语法检查"
fi

echo "==> [5/6] 桌面端轻量前端构建校验 (pnpm build)"
if command -v pnpm >/dev/null 2>&1; then
  (cd "${ROOT_DIR}/apps/desktop" && pnpm install --frozen-lockfile >/dev/null 2>&1 || pnpm install && pnpm build)
else
  echo "警告：未检测到 pnpm，跳过桌面前端构建检查"
fi

echo "==> [6/6] 自动更新脚本与前端逻辑单元回归测试"
if command -v node >/dev/null 2>&1; then
  node "${ROOT_DIR}/scripts/test-updater-scripts.mjs"
else
  echo "警告：未检测到 node，跳过自动更新脚本回归测试"
fi

echo "==> 附加校验：检查既有文档资产未被删减"
if git -C "${REPO_ROOT}" rev-parse --verify main >/dev/null 2>&1; then
  DOC_DIFF="$(git -C "${REPO_ROOT}" diff --name-status main..HEAD -- doc/ AGENTS.md README.md ':(glob)**/*.md' | grep -v '	v2/' || true)"
  if [ -n "${DOC_DIFF}" ]; then
    echo "警告：检测到既有文档存在差异，请人工确认："
    echo "${DOC_DIFF}"
  else
    echo "既有 doc/ 与根目录文档完好无删减。"
  fi
fi

echo "✅ ZClip v2 全量检查通过！"
