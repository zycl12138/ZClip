#!/usr/bin/env python3
"""生成检查点源码清单，覆盖已跟踪与未被忽略的未跟踪文件。

服务端实现方案要求每个检查点把待审源码身份固定下来：仅记录 HEAD 不足以
描述未提交工作区，因此这里同时输出文件级 SHA-256、Git 差异摘要和排除规则。
本轮 QA 产物、构建缓存与工具链目录不进入清单，避免证据自引用。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path, PurePosixPath
from typing import Iterable, Sequence

SCHEMA_VERSION = 1

# 不进入源码身份的目录：版本库与工具元数据、构建缓存、依赖安装目录。
EXCLUDED_DIRS = {
    ".git",
    ".codegraph",
    ".gradle",
    ".idea",
    ".tools",
    ".vscode",
    ".dart_tool",
    "DerivedData",
    "Pods",
    "build",
    "coverage",
    "dist",
    "ephemeral",
    "node_modules",
    "vcpkg_installed",
}
# 系统或工具生成、且与源码身份无关的散落文件。
EXCLUDED_NAMES = {".DS_Store", "source-manifest.json"}
EXCLUDED_SUFFIXES = {".pyc"}


class ManifestError(Exception):
    """清单无法可靠生成时抛出，由 main 转换为非零退出码。"""


def sha256_bytes(payload: bytes) -> str:
    """计算字节串摘要，用于符号链接目标和差异文本。"""
    return hashlib.sha256(payload).hexdigest()


def sha256_file(path: Path) -> str:
    """按块计算文件摘要，避免把大文件整体读入内存。"""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def exclusion_reason(relative: str) -> str | None:
    """返回排除原因；返回 None 表示该相对路径需要进入清单。"""
    parts = PurePosixPath(relative).parts
    if not parts:
        return "empty-path"
    if set(parts) & EXCLUDED_DIRS:
        return "build-or-tool-directory"
    if parts[-1] in EXCLUDED_NAMES or PurePosixPath(relative).suffix in EXCLUDED_SUFFIXES:
        return "generated-file"
    # 各平台的 QA 目录保存历史与本轮证据，清单本身由独立附件哈希描述。
    if "qa" in parts:
        return "qa-evidence"
    return None


def run_git(root: Path, argv: Sequence[str]) -> bytes:
    """执行 Git 命令并返回标准输出；失败时抛出 ManifestError。"""
    process = subprocess.run(
        ["git", "-C", str(root), *argv],
        capture_output=True,
        check=False,
    )
    if process.returncode != 0:
        message = process.stderr.decode("utf-8", "replace").strip()
        raise ManifestError(f"git {' '.join(argv)} 失败：{message}")
    return process.stdout


def parse_porcelain(output: bytes) -> list[str]:
    """把 NUL 分隔的 Git 路径输出拆成字符串列表。"""
    return [item for item in output.decode("utf-8", "surrogateescape").split("\0") if item]


def parse_index_modes(output: bytes) -> dict[str, str]:
    """解析 `git ls-files --stage -z`，得到已跟踪路径的索引模式。

    该命令用 NUL 分隔完整记录而不是行，记录内部的路径可以包含空格或换行，
    因此必须先按 NUL 拆分，再按首个制表符分离元数据与路径。
    """
    modes: dict[str, str] = {}
    for record in output.split(b"\0"):
        if not record:
            continue
        # 每条记录形如 `100644 <对象ID> 0\t<路径>`。
        meta, separator, raw_path = record.partition(b"\t")
        if not separator:
            raise ManifestError("git ls-files --stage 输出缺少制表符分隔")
        fields = meta.split()
        if len(fields) < 3:
            raise ManifestError("git ls-files --stage 记录字段不足")
        path = raw_path.decode("utf-8", "surrogateescape")
        if not path:
            raise ManifestError("git ls-files --stage 记录路径为空")
        modes[path] = fields[0].decode("ascii", "replace")
    return modes


def write_patch(path: Path, payload: bytes) -> dict:
    """把原始差异或状态写入附件，返回可登记的相对路径与摘要。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(payload)
    return {"path": path.name, "sha256": sha256_bytes(payload), "bytes": len(payload)}


def describe_path(root: Path, relative: str, mode: str | None, tracked: bool) -> dict:
    """生成单个文件的清单记录，符号链接只记录目标摘要。"""
    absolute = root / relative
    if absolute.is_symlink():
        target = absolute.readlink()
        return {
            "path": relative,
            "type": "symlink",
            "mode": mode or "120000",
            "mode_source": "git-index" if mode else "filesystem",
            "sha256": sha256_bytes(str(target).encode("utf-8", "surrogateescape")),
            "symlink_target": str(target),
            "tracked": tracked,
        }
    if not absolute.is_file():
        raise ManifestError(f"清单路径既不是普通文件也不是符号链接：{relative}")
    if mode is None:
        mode = "100755" if absolute.stat().st_mode & 0o111 else "100644"
    return {
        "path": relative,
        "type": "file",
        "mode": mode,
        "mode_source": "git-index" if tracked else "filesystem",
        "sha256": sha256_file(absolute),
        "symlink_target": None,
        "tracked": tracked,
    }


def build_manifest(
    root: Path,
    *,
    run_id: str,
    head: str,
    branch: str,
    worktree_diff: bytes,
    staged_diff: bytes,
    tracked: Iterable[str],
    untracked: Iterable[str],
    index_modes: dict[str, str],
    status_output: bytes = b"",
    patches: dict | None = None,
) -> dict:
    """按已收集的 Git 状态生成清单，纯函数便于单元测试。"""
    tracked_set = set(tracked)
    untracked_set = set(untracked) - tracked_set
    entries: list[dict] = []
    excluded: list[dict] = []
    for relative in sorted(tracked_set | untracked_set):
        tracked_flag = relative in tracked_set
        reason = exclusion_reason(relative)
        if reason is not None:
            excluded.append({"path": relative, "reason": reason, "tracked": tracked_flag})
            continue
        mode = index_modes.get(relative) if tracked_flag else None
        entries.append(describe_path(root, relative, mode, tracked_flag))
    if not entries:
        raise ManifestError("清单为空，拒绝生成无内容的源码身份")
    # 逐行摘要串保证清单顺序或内容变化都会改变整体摘要。
    file_digest = hashlib.sha256()
    for entry in entries:
        file_digest.update(
            f"{entry['path']}\0{entry['type']}\0{entry['mode']}\0{entry['sha256']}\n".encode(
                "utf-8", "surrogateescape"
            )
        )
    return {
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id,
        # 只记录仓库相对路径，避免清单泄漏本机绝对路径或用户名。
        "head": head,
        "branch": branch,
        "dirty": bool(worktree_diff or staged_diff or untracked_set),
        "diff": {
            "worktree_sha256": sha256_bytes(worktree_diff),
            "staged_sha256": sha256_bytes(staged_diff),
            "status_sha256": sha256_bytes(status_output),
            "worktree_bytes": len(worktree_diff),
            "staged_bytes": len(staged_diff),
            "status_bytes": len(status_output),
            "patches": patches or {},
        },
        "counts": {
            "tracked": len(tracked_set),
            "untracked": len(untracked_set),
            "included": len(entries),
            "excluded": len(excluded),
        },
        "exclusion_rules": [
            {"rule": "build-or-tool-directory", "detail": "构建缓存、依赖目录与工具链元数据"},
            {"rule": "generated-file", "detail": "系统生成文件、字节码与清单自身"},
            {"rule": "qa-evidence", "detail": "QA 证据目录由独立附件哈希描述，避免清单自引用"},
        ],
        "files": entries,
        "excluded": excluded,
        "manifest_sha256": file_digest.hexdigest(),
    }


def collect(root: Path, run_id: str, patches_dir: Path | None = None) -> dict:
    """读取当前工作区的 Git 状态并生成清单。

    传入 `patches_dir` 时同时保存原始 binary patch 与完整状态记录，
    满足证据要求里“同时保存差异和内容清单”的约束。
    """
    tracked = parse_porcelain(run_git(root, ["ls-files", "-z"]))
    untracked = parse_porcelain(run_git(root, ["ls-files", "--others", "--exclude-standard", "-z"]))
    index_modes = parse_index_modes(run_git(root, ["ls-files", "--stage", "-z"]))
    head = run_git(root, ["rev-parse", "HEAD"]).decode().strip()
    branch = run_git(root, ["rev-parse", "--abbrev-ref", "HEAD"]).decode().strip()
    worktree_diff = run_git(root, ["diff", "--binary", "HEAD"])
    staged_diff = run_git(root, ["diff", "--binary", "--cached", "HEAD"])
    status_output = run_git(root, ["status", "--porcelain=v2", "-z", "--untracked-files=all"])
    patch_payloads: dict[str, bytes] = {}
    patches: dict = {}
    if patches_dir is not None:
        patch_payloads = {
            "worktree": worktree_diff,
            "staged": staged_diff,
            "status": status_output,
        }
        # 先登记摘要，等清单生成成功后再落盘，避免失败时留下半成品证据。
        patches = {
            name: {"path": f"{name}.patch" if name != "status" else "status.txt",
                   "sha256": sha256_bytes(payload), "bytes": len(payload)}
            for name, payload in patch_payloads.items()
        }
    manifest = build_manifest(
        root,
        run_id=run_id,
        head=head,
        branch=branch,
        worktree_diff=worktree_diff,
        staged_diff=staged_diff,
        tracked=tracked,
        untracked=untracked,
        index_modes=index_modes,
        status_output=status_output,
        patches=patches,
    )
    if patches_dir is not None:
        for name, payload in patch_payloads.items():
            write_patch(patches_dir / patches[name]["path"], payload)
    return manifest


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    """解析命令行参数。"""
    parser = argparse.ArgumentParser(
        description="生成 ZClip 检查点源码清单（已跟踪与未跟踪文件）",
    )
    parser.add_argument("--root", default=".", help="仓库根目录，默认当前目录")
    parser.add_argument("--run-id", required=True, help="本轮证据目录标识，例如 impl-2026-11-07")
    parser.add_argument("--out", required=True, help="清单输出路径")
    parser.add_argument(
        "--patches-dir",
        default=None,
        help="可选：保存原始 worktree/staged patch 与完整状态文件的目录",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    """命令行入口：生成清单并写出 JSON；失败返回非零退出码。"""
    args = parse_args(argv if argv is not None else sys.argv[1:])
    root = Path(args.root).resolve()
    try:
        patches_dir = Path(args.patches_dir) if args.patches_dir else None
        manifest = collect(root, args.run_id, patches_dir)
    except (ManifestError, OSError) as error:
        print(f"源码清单生成失败：{error}", file=sys.stderr)
        return 1
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"已写入 {out}：{manifest['counts']['included']} 个文件，排除 {manifest['counts']['excluded']} 个")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
