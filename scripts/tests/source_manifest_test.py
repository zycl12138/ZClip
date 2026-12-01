#!/usr/bin/env python3
"""scripts/source-manifest.py 的 mock 单元测试。

全部用例在临时目录内构造输入，git 列表由桩返回，不访问真实仓库、
数据库、剪贴板或用户配置，也不需要 Windows 宿主。
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO_ROOT / "scripts" / "source-manifest.py"


def load_manifest_module(script_path: Path = SCRIPT_PATH, name: str = "zclip_source_manifest"):
    """按路径加载被测脚本，避免依赖包安装或污染 sys.path。"""
    spec = importlib.util.spec_from_file_location(name, script_path)
    if spec is None or spec.loader is None:
        raise unittest.SkipTest(f"无法加载被测脚本：{script_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


manifest_module = load_manifest_module()
ManifestError = manifest_module.ManifestError

IDENTITY = {
    "commit": "0" * 40,
    "version": "0.1.0+7",
    "architecture": "x64",
    "mode": "release",
}


def write_file(root: Path, relative: str, content: str) -> Path:
    """在临时根目录下写入一个受跟踪文件，返回其绝对路径。"""
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    # 使用 open(..., newline="\n") 兼顾 Python 3.9 兼容性与跨平台固定 LF 换行。
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(content)
    return path


def sha256_text(content: str) -> str:
    """计算 UTF-8 文本的摘要，供用例独立核对。"""
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def stub_ls_files(paths):
    """把 subprocess.run 桩成返回固定 git ls-files -z 输出的成功调用。"""

    def _run(command, *args, **kwargs):
        assert command[:2] == ["git", "-C"], f"未预期的命令：{command}"
        assert command[-2:] == ["ls-files", "-z"], f"未预期的命令：{command}"
        payload = "".join(f"{item}\0" for item in paths).encode("utf-8")
        return subprocess.CompletedProcess(
            args=command, returncode=0, stdout=payload, stderr=b""
        )

    return _run


def relocated_module(root: Path):
    """把被测脚本复制到 <root>/scripts/ 再加载。

    main() 用脚本自身位置推导仓库根，复制一份即可让它自然指向临时根目录，
    不需要 mock pathlib。
    """
    target = root / "scripts" / "source-manifest.py"
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(SCRIPT_PATH, target)
    return load_manifest_module(target, "zclip_source_manifest_relocated")


def build(root: Path, tracked):
    """在桩 git 列表下生成清单。"""
    with mock.patch.object(subprocess, "run", side_effect=stub_ls_files(tracked)):
        return manifest_module.build_manifest(root, **IDENTITY)


def powershell_style_aggregate(entries) -> str:
    """按 verify-windows-release.ps1 的重算方式独立计算聚合摘要。

    校验器逐条追加 "<sha256>  <path>`n"（两个空格、LF），再做一次 UTF-8 SHA256。
    """
    payload = "".join(
        f"{entry['sha256']}  {entry['path']}\n" for entry in entries
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class ManifestInputSetTests(unittest.TestCase):
    """输入集合必须来自 Git 受跟踪文件，而不是工作区遍历。"""

    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory()
        self.root = Path(self._temporary.name).resolve()
        self.addCleanup(self._temporary.cleanup)

    def test_repeated_generation_is_stable(self):
        """同一输入重复生成，摘要与字节序列都必须一致。"""
        write_file(self.root, "pubspec.yaml", "name: zclip\n")
        write_file(self.root, "scripts/check.sh", "echo ok\n")
        tracked = ["pubspec.yaml", "scripts/check.sh"]
        first = build(self.root, tracked)
        second = build(self.root, tracked)
        self.assertEqual(first, second)
        self.assertEqual(
            json.dumps(first, ensure_ascii=False, indent=2),
            json.dumps(second, ensure_ascii=False, indent=2),
        )

    def test_ignored_and_untracked_files_have_no_effect(self):
        """被忽略的本机说明与未跟踪输出不得改变清单。"""
        write_file(self.root, "pubspec.yaml", "name: zclip\n")
        baseline = build(self.root, ["pubspec.yaml"])
        # 这些文件真实存在于工作区，但不在受跟踪集合里。
        write_file(self.root, "AGENTS.md", "本机贡献指南\n")
        write_file(self.root, "local.properties", "sdk.dir=/Users/someone/sdk\n")
        write_file(self.root, "clients/windows/windows/flutter/"
                              "generated_plugin_registrant.cc", "// 生成文件\n")
        write_file(self.root, "dist/windows/ZClip.zip", "二进制产物\n")
        after = build(self.root, ["pubspec.yaml"])
        self.assertEqual(baseline, after)
        self.assertEqual(after["file_count"], 1)

    def test_tracked_content_change_changes_digest(self):
        """受跟踪文件内容变化必须改变摘要，文件集合保持不变。"""
        target = write_file(self.root, "pubspec.yaml", "name: zclip\n")
        tracked = ["pubspec.yaml"]
        before = build(self.root, tracked)
        write_file(self.root, "pubspec.yaml", "name: zclip-changed\n")
        after = build(self.root, tracked)
        self.assertNotEqual(before["aggregate_sha256"], after["aggregate_sha256"])
        self.assertEqual(
            [entry["path"] for entry in before["files"]],
            [entry["path"] for entry in after["files"]],
        )
        self.assertEqual(
            after["files"][0]["sha256"], sha256_text("name: zclip-changed\n")
        )

    def test_missing_tracked_input_fails(self):
        """受跟踪文件在工作区缺失时明确报错，不静默省略。"""
        write_file(self.root, "pubspec.yaml", "name: zclip\n")
        with self.assertRaises(ManifestError) as caught:
            build(self.root, ["pubspec.yaml", "scripts/absent.sh"])
        self.assertIn("scripts/absent.sh", str(caught.exception))

    def test_unicode_and_space_paths_are_preserved(self):
        """中文与空格路径按原样进入清单，不被转义或按空格拆分。"""
        tracked = [
            "docs/设计 说明.md",
            "docs/架构.md",
            "scripts/run client.sh",
        ]
        for relative in tracked:
            write_file(self.root, relative, f"内容：{relative}\n")
        manifest = build(self.root, tracked)
        self.assertEqual(
            [entry["path"] for entry in manifest["files"]], sorted(tracked)
        )
        self.assertEqual(manifest["file_count"], 3)
        for entry in manifest["files"]:
            self.assertEqual(
                entry["sha256"], sha256_text(f"内容：{entry['path']}\n")
            )

    def test_build_artifacts_still_excluded(self):
        """即使被跟踪，构建产物、缓存与证据文件也不进入源码身份。"""
        tracked = [
            "pubspec.yaml",
            "build/output.o",
            "clients/windows/ephemeral/generated.h",
            "dist/windows/source-manifest.json",
            ".DS_Store",
            "scripts/cache.pyc",
            "doc/windows/qa/evidence.md",
            "doc/mocos/qa/evidence.md",
            "doc/server/qa/impl-2026-11-07/result.json",
            "doc/windows/handoff.md",
        ]
        for relative in tracked:
            write_file(self.root, relative, f"{relative}\n")
        manifest = build(self.root, tracked)
        self.assertEqual(
            [entry["path"] for entry in manifest["files"]], ["pubspec.yaml"]
        )

    def test_tracked_build_inputs_are_included(self):
        """受跟踪的构建脚本、测试、依赖锁和许可证必须纳入。"""
        tracked = [
            "LICENSE",
            "clients/windows/vcpkg.json",
            "pubspec.lock",
            "packages/zclip_core/test/models_test.dart",
            "scripts/build-windows.ps1",
            "server/go.sum",
        ]
        for relative in tracked:
            write_file(self.root, relative, f"{relative}\n")
        manifest = build(self.root, tracked)
        self.assertEqual(
            [entry["path"] for entry in manifest["files"]], sorted(tracked)
        )


class ManifestContractTests(unittest.TestCase):
    """字段与调用契约必须与 build-windows.ps1 / verify-windows-release.ps1 兼容。"""

    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory()
        self.root = Path(self._temporary.name).resolve()
        self.addCleanup(self._temporary.cleanup)
        write_file(self.root, "pubspec.yaml", "name: zclip\n")
        write_file(self.root, "scripts/check.sh", "echo ok\n")
        self.tracked = ["pubspec.yaml", "scripts/check.sh"]

    def test_schema_and_identity_fields_preserved(self):
        """schema_version、身份字段与算法名保持不变。"""
        manifest = build(self.root, self.tracked)
        self.assertEqual(manifest["schema_version"], 2)
        self.assertEqual(manifest["algorithm"], "sha256")
        for key, value in IDENTITY.items():
            self.assertEqual(manifest[key], value)
        self.assertEqual(manifest["file_count"], len(manifest["files"]))

    def test_aggregate_matches_verifier_recomputation(self):
        """聚合摘要必须能被校验器用同样规则重算出来。"""
        manifest = build(self.root, self.tracked)
        self.assertEqual(
            manifest["aggregate_sha256"],
            powershell_style_aggregate(manifest["files"]),
        )

    def test_paths_use_posix_and_ordinal_order(self):
        """路径为相对 POSIX 形式，并按码点严格递增排列。"""
        tracked = [
            "clients/windows/native/CMakeLists.txt",
            "AGENTS.local.md",
            "scripts/check.sh",
            "docs/设计 说明.md",
            "Pubspec.yaml",
        ]
        for relative in tracked:
            write_file(self.root, relative, f"{relative}\n")
        manifest = build(self.root, tracked)
        paths = [entry["path"] for entry in manifest["files"]]
        self.assertEqual(paths, sorted(paths))
        for index in range(1, len(paths)):
            self.assertLess(paths[index - 1], paths[index])
        for path in paths:
            self.assertFalse(path.startswith("/"))
            self.assertNotIn("\\", path)

    def test_output_has_no_local_absolute_path_or_timestamp(self):
        """清单不得写入本机绝对路径、用户名或时间字段。"""
        manifest = build(self.root, self.tracked)
        serialized = json.dumps(manifest, ensure_ascii=False, indent=2)
        self.assertNotIn(str(self.root), serialized)
        self.assertNotIn(os.path.expanduser("~"), serialized)
        for forbidden in ("generated_at", "timestamp", "mtime", "username"):
            self.assertNotIn(forbidden, serialized)

    def test_absolute_output_path_is_honored(self):
        """校验器重算时传入 TEMP 下的绝对路径，必须原样写出。"""
        module = relocated_module(self.root)
        output = Path(tempfile.gettempdir()) / f"zclip-manifest-{os.getpid()}.json"
        self.addCleanup(lambda: output.unlink(missing_ok=True))
        argv = [
            "source-manifest.py",
            "--output", str(output),
            "--commit", IDENTITY["commit"],
            "--version", IDENTITY["version"],
            "--architecture", IDENTITY["architecture"],
            "--mode", IDENTITY["mode"],
        ]
        with mock.patch.object(sys, "argv", argv), \
                mock.patch.object(sys, "stdout", new=io.StringIO()), \
                mock.patch.object(subprocess, "run",
                                  side_effect=stub_ls_files(self.tracked)):
            exit_code = module.main()
        self.assertEqual(exit_code, 0)
        self.assertTrue(output.is_file())
        written = json.loads(output.read_text(encoding="utf-8"))
        self.assertEqual(written["commit"], IDENTITY["commit"])
        self.assertEqual(
            written["aggregate_sha256"],
            powershell_style_aggregate(written["files"]),
        )


class ManifestFailureTests(unittest.TestCase):
    """Git 查询失败必须显式报错，不回退到工作区遍历。"""

    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory()
        self.root = Path(self._temporary.name).resolve()
        self.addCleanup(self._temporary.cleanup)
        write_file(self.root, "pubspec.yaml", "name: zclip\n")

    def test_git_nonzero_exit_raises(self):
        """git 以非零码退出时抛出 ManifestError。"""
        def _run(command, *args, **kwargs):
            raise subprocess.CalledProcessError(
                128, command, output=b"", stderr=b"fatal: not a git repository\n"
            )

        with mock.patch.object(subprocess, "run", side_effect=_run):
            with self.assertRaises(ManifestError) as caught:
                manifest_module.build_manifest(self.root, **IDENTITY)
        self.assertIn("not a git repository", str(caught.exception))

    def test_git_missing_raises(self):
        """找不到 git 可执行文件时抛出 ManifestError。"""
        def _run(command, *args, **kwargs):
            raise FileNotFoundError(2, "No such file or directory: 'git'")

        with mock.patch.object(subprocess, "run", side_effect=_run):
            with self.assertRaises(ManifestError) as caught:
                manifest_module.build_manifest(self.root, **IDENTITY)
        self.assertIn("git", str(caught.exception))

    def test_empty_tracked_set_raises_without_rglob_fallback(self):
        """受跟踪集合为空时直接失败，而不是改用 rglob 遍历工作区。"""
        with mock.patch.object(subprocess, "run", side_effect=stub_ls_files([])):
            with self.assertRaises(ManifestError) as caught:
                manifest_module.build_manifest(self.root, **IDENTITY)
        self.assertIn("不回退到工作区遍历", str(caught.exception))

    def test_main_returns_nonzero_on_git_failure(self):
        """main 把失败转成非零退出码，供 PowerShell 的 LASTEXITCODE 判定。"""
        module = relocated_module(self.root)

        def _run(command, *args, **kwargs):
            raise subprocess.CalledProcessError(
                128, command, output=b"", stderr=b"fatal: bad object\n"
            )

        argv = ["source-manifest.py",
                "--output", "dist/windows/source-manifest.json"]
        with mock.patch.object(sys, "argv", argv), \
                mock.patch.object(subprocess, "run", side_effect=_run):
            exit_code = module.main()
        self.assertEqual(exit_code, 1)
        # 失败时不得留下半成品清单。
        self.assertFalse(
            (self.root / "dist" / "windows" / "source-manifest.json").exists()
        )


@unittest.skipUnless(shutil.which("git"), "本机未安装 git")
class RealGitListingContractTests(unittest.TestCase):
    """用真实 git 验证 ls-files -z 对中文与空格路径的输出契约。"""

    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory()
        self.root = Path(self._temporary.name).resolve()
        self.addCleanup(self._temporary.cleanup)

    def run_git(self, *args):
        """在临时仓库内执行 git 命令，失败即让用例报错。"""
        completed = subprocess.run(
            ["git", "-C", str(self.root), *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.assertEqual(
            completed.returncode, 0,
            msg=completed.stderr.decode("utf-8", "replace"),
        )
        return completed.stdout

    def test_tracked_set_excludes_ignored_files_and_keeps_unicode_paths(self):
        """忽略文件不进入受跟踪集合，中文与空格路径按原始 UTF-8 输出。"""
        write_file(self.root, ".gitignore", "local.properties\nAGENTS.md\n")
        write_file(self.root, "docs/设计 说明.md", "内容\n")
        write_file(self.root, "scripts/run client.sh", "echo ok\n")
        write_file(self.root, "AGENTS.md", "本机说明\n")
        write_file(self.root, "local.properties", "sdk.dir=/tmp/sdk\n")
        self.run_git("init", "-q")
        self.run_git("add", "--", "docs/设计 说明.md", "scripts/run client.sh",
                     ".gitignore")
        # 被忽略的文件连 git add 都会拒绝，这里显式确认其忽略状态。
        ignored = subprocess.run(
            ["git", "-C", str(self.root), "check-ignore",
             "AGENTS.md", "local.properties"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        self.assertEqual(ignored.returncode, 0)

        tracked = manifest_module.list_tracked_files(self.root)
        self.assertIn("docs/设计 说明.md", tracked)
        self.assertIn("scripts/run client.sh", tracked)
        self.assertIn(".gitignore", tracked)
        # 被 .gitignore 忽略的文件不得混入。
        self.assertNotIn("AGENTS.md", tracked)
        self.assertNotIn("local.properties", tracked)
        # -z 不应产生带引号的八进制转义路径。
        for path in tracked:
            self.assertFalse(path.startswith('"'), f"路径被转义：{path}")

        manifest = manifest_module.build_manifest(self.root, **IDENTITY)
        paths = [entry["path"] for entry in manifest["files"]]
        self.assertEqual(paths, sorted(paths))
        self.assertEqual(
            manifest["aggregate_sha256"],
            powershell_style_aggregate(manifest["files"]),
        )

    def test_missing_git_repository_raises(self):
        """非 Git 目录下 git 查询失败，必须报错而不是回退遍历。"""
        outside = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: shutil.rmtree(outside, ignore_errors=True))
        with self.assertRaises(ManifestError):
            manifest_module.list_tracked_files(outside)


if __name__ == "__main__":
    unittest.main(verbosity=2)
