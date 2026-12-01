#!/usr/bin/env python3
"""scripts/qa-source-manifest.py 的 mock 单元测试。

全部用例在临时目录内构造输入，Git 状态由显式参数传入，不访问真实仓库、
数据库、剪贴板或用户配置。
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO_ROOT / "scripts" / "qa-source-manifest.py"


def load_manifest_module(name: str = "zclip_qa_source_manifest"):
    """按路径加载被测脚本，避免依赖包安装或污染 sys.path。"""
    spec = importlib.util.spec_from_file_location(name, SCRIPT_PATH)
    if spec is None or spec.loader is None:
        raise unittest.SkipTest(f"无法加载被测脚本：{SCRIPT_PATH}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


manifest_module = load_manifest_module()
ManifestError = manifest_module.ManifestError


def write_file(root: Path, relative: str, content: str) -> Path:
    """在临时根目录下写入文件，返回其绝对路径。"""
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    # 显式指定换行，兼容 Python 3.9 与 3.10+ 的 write_text 参数差异。
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(content)
    return path


def sha256_text(content: str) -> str:
    """计算 UTF-8 文本摘要，供用例独立核对。"""
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def build(root: Path, tracked, untracked=(), worktree_diff: bytes = b"", staged_diff: bytes = b""):
    """以显式输入生成清单，不触碰真实 Git。"""
    return manifest_module.build_manifest(
        root,
        run_id="test-run",
        head="0" * 40,
        branch="main",
        worktree_diff=worktree_diff,
        staged_diff=staged_diff,
        tracked=tracked,
        untracked=untracked,
        index_modes={path: "100644" for path in tracked},
    )


class ExclusionRuleTests(unittest.TestCase):
    """排除规则必须只覆盖构建缓存与证据目录，不误伤源码。"""

    def setUp(self):
        """为排除规则用例准备临时仓库根目录。"""
        self._temporary = tempfile.TemporaryDirectory()
        self.root = Path(self._temporary.name).resolve()
        self.addCleanup(self._temporary.cleanup)

    def test_build_and_tool_directories_excluded(self):
        """构建缓存、依赖目录和工具链目录不进入清单。"""
        for relative in (
            "build/output.o",
            "server/internal/.dart_tool/x",
            ".tools/flutter/bin/flutter",
            "node_modules/pkg/index.js",
            ".codegraph/index.db",
        ):
            self.assertIsNotNone(manifest_module.exclusion_reason(relative))

    def test_qa_evidence_excluded(self):
        """QA 证据目录由独立附件哈希描述，不进入源码身份。"""
        self.assertEqual(
            manifest_module.exclusion_reason("doc/server/qa/run-1/S00/attempt-01/result.json"),
            "qa-evidence",
        )

    def test_generated_files_excluded(self):
        """系统生成文件与字节码不进入清单。"""
        for relative in (".DS_Store", "scripts/cache.pyc", "dist/source-manifest.json"):
            self.assertIsNotNone(manifest_module.exclusion_reason(relative))

    def test_source_files_kept(self):
        """源码、配置、锁文件与脚本必须保留。"""
        for relative in (
            "server/go.mod",
            "server/internal/app/app.go",
            "packages/zclip_core/lib/zclip_core.dart",
            "scripts/check.sh",
            "doc/architecture.md",
            "AGENTS.md",
        ):
            self.assertIsNone(manifest_module.exclusion_reason(relative), relative)


class ManifestContentTests(unittest.TestCase):
    """清单内容必须覆盖受跟踪与未跟踪文件并保持确定性。"""

    def setUp(self):
        """为清单内容用例准备临时仓库根目录。"""
        self._temporary = tempfile.TemporaryDirectory()
        self.root = Path(self._temporary.name).resolve()
        self.addCleanup(self._temporary.cleanup)

    def test_untracked_files_are_included(self):
        """未跟踪源文件必须进入清单，并使用文件系统推导的模式。"""
        write_file(self.root, "server/internal/app/app.go", "package app\n")
        write_file(self.root, "scripts/new-tool.sh", "#!/bin/sh\n")
        (self.root / "scripts/new-tool.sh").chmod(0o755)
        manifest = build(self.root, tracked=["server/internal/app/app.go"], untracked=["scripts/new-tool.sh"])
        entries = {entry["path"]: entry for entry in manifest["files"]}
        self.assertEqual(entries["scripts/new-tool.sh"]["mode"], "100755")
        self.assertFalse(entries["scripts/new-tool.sh"]["tracked"])
        self.assertTrue(entries["server/internal/app/app.go"]["tracked"])
        self.assertEqual(manifest["counts"]["untracked"], 1)

    def test_duplicate_tracked_and_untracked_entry_counted_once(self):
        """同一路径同时出现在两个集合时只记录一次，且以受跟踪为准。"""
        write_file(self.root, "pubspec.yaml", "name: zclip\n")
        manifest = build(self.root, tracked=["pubspec.yaml"], untracked=["pubspec.yaml"])
        self.assertEqual(len(manifest["files"]), 1)
        self.assertTrue(manifest["files"][0]["tracked"])

    def test_symlink_records_target_without_following(self):
        """符号链接记录目标文本摘要，不读取链接指向的内容。"""
        (self.root / "link").symlink_to("server/internal/app")
        manifest = build(self.root, tracked=[], untracked=["link"])
        entry = manifest["files"][0]
        self.assertEqual(entry["type"], "symlink")
        self.assertEqual(entry["mode"], "120000")
        self.assertEqual(entry["symlink_target"], "server/internal/app")
        self.assertEqual(entry["sha256"], sha256_text("server/internal/app"))

    def test_dirty_flag_and_diff_summary(self):
        """存在未提交差异时标记 dirty 并记录差异摘要。"""
        write_file(self.root, "pubspec.yaml", "name: zclip\n")
        clean = build(self.root, tracked=["pubspec.yaml"])
        self.assertFalse(clean["dirty"])
        dirty = build(self.root, tracked=["pubspec.yaml"], worktree_diff=b"diff --git a/x b/x\n")
        self.assertTrue(dirty["dirty"])
        self.assertEqual(dirty["diff"]["worktree_bytes"], len(b"diff --git a/x b/x\n"))

    def test_repeated_generation_is_identical(self):
        """同一输入重复生成必须得到完全一致的 JSON。"""
        write_file(self.root, "pubspec.yaml", "name: zclip\n")
        first = build(self.root, tracked=["pubspec.yaml"])
        second = build(self.root, tracked=["pubspec.yaml"])
        self.assertEqual(json.dumps(first, ensure_ascii=False), json.dumps(second, ensure_ascii=False))

    def test_paths_are_sorted_relative_posix(self):
        """路径为相对 POSIX 形式并按码点递增。"""
        for relative in ("b/file.txt", "a/文件 说明.md", "C.txt"):
            write_file(self.root, relative, relative)
        manifest = build(self.root, tracked=["b/file.txt", "a/文件 说明.md", "C.txt"])
        paths = [entry["path"] for entry in manifest["files"]]
        self.assertEqual(paths, sorted(paths))
        for path in paths:
            self.assertFalse(path.startswith("/"))

    def test_no_absolute_path_or_timestamp_leaks(self):
        """清单不得写入本机绝对路径或时间字段。"""
        write_file(self.root, "pubspec.yaml", "name: zclip\n")
        serialized = json.dumps(build(self.root, tracked=["pubspec.yaml"]), ensure_ascii=False)
        self.assertNotIn(str(self.root), serialized)
        self.assertNotIn(os.path.expanduser("~"), serialized)
        for forbidden in ("generated_at", "timestamp", "mtime", "username", "root"):
            self.assertNotIn(f'"{forbidden}"', serialized)

    def test_content_change_changes_manifest_digest(self):
        """文件内容变化必须改变整体清单摘要。"""
        target = write_file(self.root, "pubspec.yaml", "name: zclip\n")
        before = build(self.root, tracked=["pubspec.yaml"])
        with target.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write("name: changed\n")
        after = build(self.root, tracked=["pubspec.yaml"])
        self.assertNotEqual(before["manifest_sha256"], after["manifest_sha256"])


class ManifestFailureTests(unittest.TestCase):
    """缺失输入与 Git 失败必须显式报错，不产生半成品证据。"""

    def setUp(self):
        """为失败路径用例准备临时仓库根目录。"""
        self._temporary = tempfile.TemporaryDirectory()
        self.root = Path(self._temporary.name).resolve()
        self.addCleanup(self._temporary.cleanup)

    def test_empty_input_raises(self):
        """空清单拒绝生成。"""
        with self.assertRaises(ManifestError):
            build(self.root, tracked=[])

    def test_missing_path_raises(self):
        """列出的路径在磁盘上不存在时明确失败。"""
        with self.assertRaises(ManifestError):
            build(self.root, tracked=["missing.go"])

    def test_git_failure_raises(self):
        """Git 非零退出时抛出 ManifestError 并保留原因。"""
        def _run(command, *args, **kwargs):
            """模拟 git 以 128 退出并返回 fatal 信息。"""
            return subprocess.CompletedProcess(args=command, returncode=128, stdout=b"", stderr=b"fatal: not a git repository\n")

        with mock.patch.object(subprocess, "run", side_effect=_run):
            with self.assertRaises(ManifestError) as caught:
                manifest_module.collect(self.root, "test-run")
        self.assertIn("not a git repository", str(caught.exception))

    def test_main_returns_nonzero_and_writes_nothing(self):
        """main 失败时返回非零且不留下半成品清单。"""
        output = self.root / "evidence" / "source-manifest.json"

        def _run(command, *args, **kwargs):
            """模拟 git 以 128 退出，供 main 的失败路径用例使用。"""
            return subprocess.CompletedProcess(args=command, returncode=128, stdout=b"", stderr=b"fatal: bad object\n")

        argv = ["qa-source-manifest.py", "--root", str(self.root), "--run-id", "test-run", "--out", str(output)]
        with mock.patch.object(sys, "argv", argv), \
                mock.patch.object(subprocess, "run", side_effect=_run), \
                mock.patch.object(sys, "stderr", new=io.StringIO()):
            self.assertEqual(manifest_module.main(), 1)
        self.assertFalse(output.exists())


class IndexModeParsingTests(unittest.TestCase):
    """`git ls-files --stage -z` 必须按 NUL 记录解析，而不是按行。"""

    def test_records_split_on_nul(self):
        """普通、可执行与符号链接三种索引模式都能正确归位。"""
        object_id = b"a" * 40
        output = (
            b"100644 " + object_id + b" 0\tserver/app.go\0"
            b"100755 " + b"b" * 40 + b" 0\tscripts/run me.sh\0"
            b"120000 " + b"c" * 40 + b" 0\tlink\0"
        )
        self.assertEqual(
            manifest_module.parse_index_modes(output),
            {"server/app.go": "100644", "scripts/run me.sh": "100755", "link": "120000"},
        )

    def test_newline_inside_path_is_preserved(self):
        """路径内的换行属于文件名，不能被拆成两条记录。"""
        output = ("100644 " + "d" * 40 + " 0\tdocs/换\n行.md\0").encode("utf-8")
        self.assertEqual(list(manifest_module.parse_index_modes(output)), ["docs/换\n行.md"])

    def test_record_without_tab_raises(self):
        """记录缺少制表符说明 Git 输出不可信，必须显式失败。"""
        with self.assertRaises(ManifestError):
            manifest_module.parse_index_modes(b"100644 abcdef 0 no-tab\0")


class DirtyStateTests(unittest.TestCase):
    """工作区脏状态必须同时考虑未跟踪源码。"""

    def setUp(self):
        """为脏状态用例准备临时仓库根目录。"""
        self._temporary = tempfile.TemporaryDirectory()
        self.root = Path(self._temporary.name).resolve()
        self.addCleanup(self._temporary.cleanup)

    def test_untracked_only_marks_dirty(self):
        """只有未跟踪源码、没有 tracked/staged 差异时仍为 dirty。"""
        write_file(self.root, "server/internal/new.go", "package internal\n")
        manifest = build(self.root, tracked=[], untracked=["server/internal/new.go"])
        self.assertTrue(manifest["dirty"])
        self.assertEqual(manifest["counts"]["untracked"], 1)
        self.assertEqual(manifest["diff"]["worktree_bytes"], 0)


class CollectContractTests(unittest.TestCase):
    """用模拟 Git 输出覆盖 collect 的完整调用路径。"""

    def setUp(self):
        """为 collect 用例准备临时仓库与模拟 Git 应答。"""
        self._temporary = tempfile.TemporaryDirectory()
        self.root = Path(self._temporary.name).resolve()
        self.addCleanup(self._temporary.cleanup)
        write_file(self.root, "server/app.go", "package app\n")
        write_file(self.root, "scripts/run me.sh", "#!/bin/sh\n")
        write_file(self.root, "new.go", "package main\n")
        (self.root / "link").symlink_to("server/app.go")
        self.responses = {
            ("ls-files", "-z"): b"server/app.go\0scripts/run me.sh\0link\0",
            ("ls-files", "--others", "--exclude-standard", "-z"): b"new.go\0",
            ("ls-files", "--stage", "-z"): (
                b"100644 " + b"a" * 40 + b" 0\tserver/app.go\0"
                b"100755 " + b"b" * 40 + b" 0\tscripts/run me.sh\0"
                b"120000 " + b"c" * 40 + b" 0\tlink\0"
            ),
            ("rev-parse", "HEAD"): b"f" * 40 + b"\n",
            ("rev-parse", "--abbrev-ref", "HEAD"): b"main\n",
            ("diff", "--binary", "HEAD"): b"diff --git a/x b/x\n",
            ("diff", "--binary", "--cached", "HEAD"): b"",
            ("status", "--porcelain=v2", "-z", "--untracked-files=all"): b"1 .M N... 100644 100644 100644 a b c\0",
        }

    def stub(self, command, *args, **kwargs):
        """按命令尾部参数返回预设的 Git 输出。"""
        key = tuple(command[3:])
        if key not in self.responses:
            raise AssertionError(f"未预期的命令：{command}")
        return subprocess.CompletedProcess(args=command, returncode=0, stdout=self.responses[key], stderr=b"")

    def test_collect_uses_index_modes_and_writes_patches(self):
        """collect 使用索引模式，并把原始差异与状态写成附件。"""
        patches_dir = self.root / "evidence" / "patches"
        with mock.patch.object(subprocess, "run", side_effect=self.stub):
            manifest = manifest_module.collect(self.root, "test-run", patches_dir)
        entries = {entry["path"]: entry for entry in manifest["files"]}
        self.assertEqual(entries["server/app.go"]["mode"], "100644")
        self.assertEqual(entries["server/app.go"]["mode_source"], "git-index")
        self.assertEqual(entries["scripts/run me.sh"]["mode"], "100755")
        self.assertEqual(entries["link"]["type"], "symlink")
        self.assertTrue(manifest["dirty"])
        self.assertEqual(manifest["diff"]["patches"]["worktree"]["path"], "worktree.patch")
        for name, record in manifest["diff"]["patches"].items():
            written = patches_dir / record["path"]
            self.assertEqual(hashlib.sha256(written.read_bytes()).hexdigest(), record["sha256"], name)
        self.assertEqual((patches_dir / "worktree.patch").read_bytes(), b"diff --git a/x b/x\n")
        self.assertEqual((patches_dir / "status.txt").read_bytes(), self.responses[("status", "--porcelain=v2", "-z", "--untracked-files=all")])


if __name__ == "__main__":
    unittest.main(verbosity=2)
