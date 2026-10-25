#!/usr/bin/env python3
"""生成排除构建缓存、QA 证据和运行数据的源码 SHA256 清单。"""

from __future__ import annotations

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

# 不进入源码身份的文件或目录；QA 证据和清单自身避免摘要循环或污染源码身份。
EXCLUDED_DIRS = {
    ".git",
    ".codegraph",
    ".dart_tool",
    ".idea",
    ".tools",
    ".vscode",
    "build",
    "ephemeral",
    "node_modules",
    "Pods",
    "coverage",
    "dist",
}
EXCLUDED_SUFFIXES = {".pyc"}
EXCLUDED_NAMES = {".DS_Store", "source-manifest.json"}
# 最终交接与验收摘要引用清单摘要，排除以避免摘要循环依赖。
EXCLUDED_RELATIVE = {
    "doc/windows/handoff.md",
    "doc/windows/acceptance.md",
}


def sha256_file(path: Path) -> str:
    """按块计算文件摘要，避免把大文件整体读入内存。"""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def should_skip(path: Path, root: Path) -> bool:
    """判断路径是否属于构建产物、运行数据或证据目录。"""
    relative = path.relative_to(root)
    parts = set(relative.parts)
    if parts & EXCLUDED_DIRS:
        return True
    if relative.name in EXCLUDED_NAMES:
        return True
    if relative.as_posix() in EXCLUDED_RELATIVE:
        return True
    if path.suffix in EXCLUDED_SUFFIXES:
        return True
    # QA 目录保存实际证据与结果，不参与源码身份摘要。
    return len(relative.parts) >= 3 and relative.parts[0] == "doc" and relative.parts[1] in {
        "windows",
        "mocos",
    } and "qa" in relative.parts


def build_manifest(root: Path) -> dict:
    """收集全部自维护源码并生成稳定聚合摘要。"""
    files: list[dict[str, str]] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or should_skip(path, root):
            continue
        relative = path.relative_to(root).as_posix()
        files.append({"path": relative, "sha256": sha256_file(path)})
    aggregate = hashlib.sha256()
    for entry in files:
        aggregate.update(f"{entry['sha256']}  {entry['path']}\n".encode("utf-8"))
    return {
        "schema_version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "algorithm": "sha256",
        "file_count": len(files),
        "aggregate_sha256": aggregate.hexdigest(),
        "files": files,
    }


def main() -> None:
    """解析输出路径并写出源码清单。"""
    parser = argparse.ArgumentParser(description="生成 ZClip 源码摘要清单")
    parser.add_argument(
        "--output",
        default="doc/windows/qa/source-manifest.json",
        help="相对仓库根目录的输出路径",
    )
    arguments = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    output = (root / arguments.output).resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    manifest = build_manifest(root)
    output.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    print(f"files={manifest['file_count']} sha256={manifest['aggregate_sha256']}")


if __name__ == "__main__":
    main()
