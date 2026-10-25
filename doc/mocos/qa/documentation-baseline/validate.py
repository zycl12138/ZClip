#!/usr/bin/env python3
"""只验证文档归档、引用和需求追踪，不接触业务数据库或运行中的应用。"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from urllib.parse import unquote, urlparse


def sha256(path: Path) -> str:
    """计算指定归档文件的摘要，不把文件内容写入输出。"""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def validate() -> dict:
    """检查当前文档包及历史证据完整性，返回机器可读结果。"""
    base = Path(__file__).resolve().parents[2]
    root = base.parents[1]
    checks = []

    def record(name: str, condition: bool, detail: object) -> None:
        """记录一项检查，保留失败事实而不提前伪报通过。"""
        checks.append({"check": name, "status": "pass" if condition else "fail", "detail": detail})

    record("canonical-directory", base.name == "mocos", str(base.relative_to(root)))
    record("legacy-directory-alias", (root / "doc/macos").is_symlink() and (root / "doc/macos").resolve() == base, "doc/macos -> mocos")
    record("legacy-prototype-alias", (root / "doc/prototype/macos.html").is_symlink() and (root / "doc/prototype/macos.html").resolve() == base / "prototype.html", "doc/prototype/macos.html -> ../mocos/prototype.html")

    migration = json.loads((base / "archive/migration-source-sha256.json").read_text())
    unchanged = [name for name in migration["files"] if name.startswith(("qa/", "screenshots/"))]
    damaged = [name for name in unchanged if sha256(base / name) != migration["files"][name]]
    record("historical-evidence-byte-preservation", not damaged, {"files": len(unchanged), "damaged": damaged})
    source_docs = {
        "design.md": "archive/2026-10-25-design.md",
        "usage.md": "archive/2026-10-25-usage.md",
        "acceptance.md": "acceptance-history.md",
    }
    record("source-document-preservation", all(sha256(base / target) == migration["files"][name] for name, target in source_docs.items()), source_docs)

    documents = list(base.glob("*.md")) + [base / "screenshots/README.md", base / "archive/README.md"]
    documents += list((base / "qa").rglob("*.md"))
    documents += [root / "README.md", root / "doc/architecture.md", root / "doc/project-structure.md", root / "doc/prototype/README.md"]
    broken = []
    count = 0
    for path in documents:
        # 代码围栏中的输出模板不作为实际链接解析。
        source = re.sub(r"```.*?```", "", path.read_text(), flags=re.S)
        for target in re.findall(r"!?\[[^\]]*\]\(([^\s)]+)(?:\s+\"[^\"]*\")?\)", source):
            target = target.strip("<>")
            parsed = urlparse(target)
            if parsed.scheme or not parsed.path:
                continue
            count += 1
            destination = path.parent / unquote(parsed.path)
            if not destination.exists():
                broken.append({"file": str(path.relative_to(root)), "target": target})
    record("active-markdown-local-links", not broken, {"documents": len(documents), "links": count, "broken": broken})

    spec = (base / "final-spec.md").read_text()
    requirements = re.findall(r"^\| (F-\d{2}) \|", spec, flags=re.M)
    expected = [f"F-{index:02}" for index in range(1, 46)]
    record("final-requirement-identifiers", requirements == expected, {"count": len(requirements), "duplicates": len(requirements) - len(set(requirements))})
    instructions = (base / "implementation-checkpoints.md").read_text()
    sections = re.split(r"^## (CP-\d{2})：", instructions, flags=re.M)
    ids = sections[1::2]
    graph = {}
    malformed = []
    for name, body in zip(ids, sections[2::2]):
        dependency = re.search(r"\*\*依赖：\*\*([^\n]*)", body)
        graph[name] = re.findall(r"CP-\d{2}", dependency.group(1) if dependency else "")
        if not all(marker in body for marker in ["**依赖：**", "**预期输出：**", "**通过条件：**", "```json"]):
            malformed.append(name)
    invalid_edges = [(name, dependency) for name, dependencies in graph.items() for dependency in dependencies if dependency not in graph or dependency >= name]
    record("checkpoint-structure-and-dependencies", ids == [f"CP-{index:02}" for index in range(10)] and not malformed and not invalid_edges, {"checkpoints": ids, "malformed": malformed, "invalid_edges": invalid_edges})

    prototype = (base / "prototype.html").read_text()
    external_assets = re.findall(r"<(?:script|link)\b[^>]*(?:src|href)=[\"']([^\"']+)", prototype, flags=re.I)
    record("prototype-inline-script-and-style", not external_assets and "<style" in prototype and "<script" in prototype, {"external_script_or_style": external_assets})

    expected_zip = "a1ad26666d19f7686ab67e8b342be4d14c17e1f38a168dea9db8d1a2db85f879"
    package = root / "dist/ZClip-macos.zip"
    if package.exists():
        actual = sha256(package)
        record("reference-release-identity", actual == expected_zip, {"reference": "0.1.2+9", "zip_sha256": actual, "scope": "仅核对现有包身份，未重新构建或验收"})
    else:
        checks.append({"check": "reference-release-identity", "status": "unverified", "detail": "当前副本不含dist参考包"})
    return {"date": "2026-10-25", "scope": "documentation-only", "status": "fail" if any(item["status"] == "fail" for item in checks) else "pass", "checks": checks}


if __name__ == "__main__":
    result = validate()
    output = Path(__file__).with_name("validation.json")
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    raise SystemExit(1 if result["status"] == "fail" else 0)
