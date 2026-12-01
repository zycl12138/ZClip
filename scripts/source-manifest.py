#!/usr/bin/env python3
"""按 Git 受跟踪文件生成排除构建产物的源码 SHA256 清单。"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path, PurePosixPath


class ManifestError(Exception):
    """源码清单无法可靠生成时抛出，由 main 转成非零退出码。"""


# 即使被 Git 跟踪也不进入源码身份的目录或文件：构建产物、本机缓存，
# 以及引用清单摘要的证据文件（避免摘要循环依赖）。
# 输入集合已收敛到受跟踪文件，这里作为纵深防御保留。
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


def should_skip(relative: str) -> bool:
    """判断受跟踪文件的相对 POSIX 路径是否属于构建产物、运行数据或证据文件。"""
    pure = PurePosixPath(relative)
    parts = pure.parts
    if not parts:
        return True
    if set(parts) & EXCLUDED_DIRS:
        return True
    if parts[-1] in EXCLUDED_NAMES:
        return True
    if relative in EXCLUDED_RELATIVE:
        return True
    if pure.suffix in EXCLUDED_SUFFIXES:
        return True
    # QA 目录保存实际证据与结果，不参与源码身份摘要。
    return len(parts) >= 3 and parts[0] == "doc" and parts[1] in {
        "windows",
        "mocos",
        "server",
    } and "qa" in parts


def list_tracked_files(root: Path) -> list[str]:
    """读取 Git 受跟踪文件集合，作为源码清单唯一的输入来源。

    只认受跟踪文件，被忽略的本机说明、生成文件和未跟踪输出一律不进入清单，
    这样同一提交在任何工作区都会得到同一份摘要。
    """
    command = ["git", "-C", str(root), "ls-files", "-z"]
    try:
        completed = subprocess.run(
            command,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    except FileNotFoundError as exc:
        raise ManifestError("未找到 git，无法确定受跟踪源码集合。") from exc
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or b"").decode("utf-8", "replace").strip()
        raise ManifestError(
            f"git ls-files 失败（退出码 {exc.returncode}）：{detail}"
        ) from exc
    # -z 让 git 输出 NUL 分隔且不转义的路径，中文和空格无需再解析引号。
    tracked = [
        entry for entry in completed.stdout.decode("utf-8").split("\0") if entry
    ]
    if not tracked:
        # 空集合意味着不在 Git 仓库或索引异常，此时遍历工作区只会得到错误的身份。
        raise ManifestError(
            f"git ls-files 在 {root} 未返回任何受跟踪文件；不回退到工作区遍历。"
        )
    return tracked


def build_manifest(root: Path, commit: str, version: str, architecture: str,
                   mode: str) -> dict:
    """按受跟踪文件的工作区实际内容生成稳定聚合摘要，不写入时间字段。"""
    files: list[dict[str, str]] = []
    # 排序使用码点顺序，与校验器的 CompareOrdinal 稳定顺序一致。
    for relative in sorted(set(list_tracked_files(root))):
        if should_skip(relative):
            continue
        path = root / relative
        if not path.is_file():
            raise ManifestError(
                f"受跟踪文件在工作区缺失或不是常规文件：{relative}"
            )
        files.append({"path": relative, "sha256": sha256_file(path)})
    aggregate = hashlib.sha256()
    for entry in files:
        aggregate.update(f"{entry['sha256']}  {entry['path']}\n".encode("utf-8"))
    return {
        "schema_version": 2,
        "commit": commit,
        "version": version,
        "architecture": architecture,
        "mode": mode,
        "algorithm": "sha256",
        "file_count": len(files),
        "aggregate_sha256": aggregate.hexdigest(),
        "files": files,
    }


def main() -> int:
    """解析构建身份与输出路径，写出可重复的源码清单。"""
    parser = argparse.ArgumentParser(description="生成 ZClip 源码摘要清单")
    parser.add_argument(
        "--output",
        default="dist/windows/source-manifest.json",
        help="相对仓库根目录的输出路径；传入绝对路径时直接采用",
    )
    parser.add_argument("--commit", default="", help="候选包对应的 Git 提交")
    parser.add_argument("--version", default="", help="候选包版本，包含构建号")
    parser.add_argument("--architecture", default="", help="目标架构")
    parser.add_argument("--mode", default="", help="构建模式")
    arguments = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    # 校验器重算时传入 TEMP 下的绝对路径，Path 拼接对绝对路径直接采用右侧。
    output = (root / arguments.output).resolve()
    try:
        manifest = build_manifest(root, arguments.commit, arguments.version,
                                  arguments.architecture, arguments.mode)
    except ManifestError as exc:
        print(f"源码清单生成失败：{exc}", file=sys.stderr)
        return 1
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    print(f"files={manifest['file_count']} sha256={manifest['aggregate_sha256']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
