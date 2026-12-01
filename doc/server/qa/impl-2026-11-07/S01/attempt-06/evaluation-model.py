#!/usr/bin/env python3
"""S01 成员证据集的隔离参考模型（仅设计验证，不接入产品）。

实现 design.md §4.1 的规则：按依赖闭包（因果切面）求值；
删除优先针对同一 membershipId；显式 approval 若在删除的因果祖先中
（删除记录依赖它）可跨删除保留，并发删除则不能。
"""
from __future__ import annotations

import json
import sys
from functools import lru_cache


class Model:
    """按记录集合求值 active/quarantined/removed 的纯内存模型。"""

    def __init__(self, records):
        """保存记录并建立标签索引。"""
        self.records = {r["tag"]: r for r in records}
        self.order = [r["tag"] for r in records]

    def closure(self, tags):
        """返回给定标签及其传递依赖构成的闭包。

        记录求值时传入的是该记录的 deps，因此闭包必须包含这些直接依赖本身，
        否则直接依赖上的 approval 会被漏掉。
        """
        seen = set(tags)
        stack = list(tags)
        while stack:
            tag = stack.pop()
            for dep in self.records[tag]["deps"]:
                if dep not in seen and dep in self.records:
                    seen.add(dep)
                    stack.append(dep)
        return frozenset(seen)

    def cut(self, tag):
        """返回记录依赖闭包上的求值状态。"""
        return self.state(self.closure(self.records[tag]["deps"]))

    @lru_cache(maxsize=None)
    def state(self, subset):
        """对记录子集求值，返回 (active, quarantined, removed) 的 frozenset 三元组。"""
        records = [self.records[t] for t in subset]

        def active_in(subset_state):
            """从子集状态中取 active 集合。"""
            return set(subset_state[0])

        # 先判删除：只有操作人在其切面有效的 remove/exit 才算有效删除。
        valid_removals = []
        for r in records:
            if r["type"] == "remove" and r["actor"] in active_in(self.cut(r["tag"])):
                valid_removals.append(r)
            elif r["type"] == "exit" and r["membership"] in active_in(self.cut(r["tag"])):
                valid_removals.append(r)
        removed = {r.get("target", r.get("membership")) for r in valid_removals}

        def approval_survives(a):
            """approval 仅在早于批准人的每一条有效删除时保留历史效力。"""
            approver = a["approver"]
            if approver not in removed:
                return True
            removals = [r for r in valid_removals
                        if r.get("target", r.get("membership")) == approver]
            return bool(removals) and all(a["tag"] in self.closure(r["deps"]) for r in removals)

        def has_surviving_approval(add):
            """判断 add 是否存在可跨删除保留的显式认可。"""
            for a in records:
                if a["type"] != "approval" or a["target"] != add["tag"]:
                    continue
                if a["approver"] in active_in(self.cut(a["tag"])) and approval_survives(a):
                    return True
            return False

        active, quarantined = set(), set()
        for r in records:
            if r["type"] != "add":
                continue
            membership = r["membership"]
            if membership in removed:
                continue
            inviter = r.get("inviter")
            if inviter is None:
                active.add(membership)
                continue
            inviter_active = inviter in active_in(self.cut(r["tag"]))
            if not inviter_active:
                quarantined.add(membership)
                continue
            if inviter in removed and not has_surviving_approval(r):
                quarantined.add(membership)
                continue
            active.add(membership)
        return (frozenset(active), frozenset(quarantined), frozenset(removed))

    def evaluate(self):
        """对全部记录求值。"""
        active, quarantined, removed = self.state(frozenset(self.records))
        return {"active": sorted(active), "quarantined": sorted(quarantined), "removed": sorted(removed)}


def main(path):
    """读取案例文件并对每组证据集求值，打印 JSON 结果。"""
    data = json.load(open(path, encoding="utf-8"))
    results = []
    for case in data["cases"]:
        model = Model(case["records"])
        actual = model.evaluate()
        results.append({"id": case["id"], "expected": case["expected"], "actual": actual,
                        "match": actual == case["expected"]})
    print(json.dumps(results, ensure_ascii=False, indent=2))
    return 0 if all(r["match"] for r in results) else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1]))
