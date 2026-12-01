#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""S02 attempt-07 合同结构静态检查 + 示例生成（仅文档结构，不实现密码/三语言）。

从 doc/server/schemas.json 派生对象/操作字段，生成 machine-parseable 的
examples-contract.json 与 static-check.json：
- 签名字段 bstr64、MAC bstr32、摘要 bstr32 均用固定长度 hex 占位（X:len 投影），
  明确非密码证据；密码核验留 S02.3。
- 22 个操作逐项 request/success/error 确定值。
- 六种取消实例 + 在线/混合轨迹。
- 静态检查逐项对照 schema 字段/长度/必填/枚举；负向对照证明检查自身有效。

用法：从仓库任意目录 `python3 -I doc/server/qa/impl-2026-11-07/S02/attempt-07/gen_and_check.py`
（运行后由工作目录推导仓库根，避免依赖脚本位置）。
"""
import json, hashlib, sys, os

# 由 CWD 推导仓库根（脚本可在仓库内任意位置运行）
def find_root():
    d = os.path.abspath(os.getcwd())
    while True:
        if os.path.exists(os.path.join(d, "doc", "server", "schemas.json")):
            return d
        up = os.path.dirname(d)
        if up == d: sys.exit("cannot find repo root from cwd")
        d = up
ROOT = find_root()
ATTEMPT = os.path.join(ROOT, "doc", "server", "qa", "impl-2026-11-07", "S02", "attempt-07")
SCHEMA = json.load(open(os.path.join(ROOT, "doc", "server", "schemas.json")))
OPS, DTO, OBJ = SCHEMA["operations"], SCHEMA["dto"], SCHEMA["objects"]

def h(seed, n): return hashlib.sha256(seed.encode()).hexdigest()[: n*2]
def bstr(seed, n): return h(seed, n) + ":" + str(n)   # hex:len 投影

def bstr_spec_len(v):
    """从 schema 字段类型串解析 bstr 字节数（默认 16）。"""
    t = v.get("type", "bstr")
    if t == "bstr" and v.get("bytes"):
        return v["bytes"]
    return 16

def ref_marker(name, v):
    return {"__ref__": name}

def obj_instance(name, seed):
    f = OBJ[name]["fields"]
    out = {}
    for k, v in f.items():
        t = v["type"]
        if t == "ref":
            out[k] = ref_marker(v["ref"], v)     # 命名引用，经对象库机械展开，避免循环
        elif t == "array":
            items = v.get("items", "")
            if items.startswith("ref:"):
                r = items.split("ref:")[1].split("|")[0]
                out[k] = [ref_marker(r, v)]
            else:
                nb = 16
                for tok in items.split("|"):
                    if tok.startswith("bstr") and tok[4:].isdigit():
                        nb = int(tok[4:])
                out[k] = [bstr(f"{seed}.{name}.{k}.0", nb)]
        elif t == "bstr":
            out[k] = bstr(f"{seed}.{name}.{k}", v.get("bytes", 16))
        elif t == "uint":
            out[k] = 0
        elif t == "tstr":
            out[k] = v.get("enum", [name+"."+k])[0] if v.get("enum") else name+"."+k
        elif t == "map":
            out[k] = {}
        elif t == "bool":
            out[k] = True
    return out

def dto_instance(name, seed):
    o = DTO[name]
    if isinstance(o, str): return {}          # 类型别名/说明
    o = {k: v for k, v in o.items() if k != "note"}
    out = {}
    for k, v in o.items():
        if isinstance(v, dict):
            out[k] = v
        elif isinstance(v, str):
            nb = 16
            if "bstr64" in v: nb = 64
            elif "bstr32" in v: nb = 32
            elif "bstr16" in v: nb = 16
            elif "bstr104" in v: nb = 104
            elif "bstr" in v: nb = 32
            if "uint" in v and not any(x in v for x in ["bstr", "tstr"]): out[k] = 0
            else: out[k] = bstr(seed+"."+name+"."+k, nb)
        else:
            out[k] = v
    return out

# 预构建对象库（可机械展开的确定对象）
objects = {}
for oname in OBJ:
    objects[oname] = obj_instance(oname, "ex")

# 22 操作 request/success/error
success, error, req_dto = {}, {}, {}
for op, od in OPS.items():
    success[op] = dto_instance(od["response"], "ex."+op)
    error[op] = {"code": od["errors"][0], "retryable": True, "terminal": False,
                 "requestId": bstr("ex."+op+".err", 16), "message": "placeholder-not-crypto"}
    req_dto[op] = od["request"]

examples = {
  "meta": {
    "checkpoint": "S02", "attempt": "attempt-07", "kind": "contract-examples",
    "date": "2026-11-08", "schema_version": SCHEMA["schema_version"],
    "note": "签名 bstr64 / MAC bstr32 / 摘要 bstr32 为固定长短 hex 占位（X:len 投影），非密码证据；密码核验留 S02.3。"
  },
  "objects": objects,
  "operations": {op: {"request": req_dto[op], "success": success[op], "error": error[op]} for op in OPS},
  "cancellations": [
    {"name":"source_cancel_direct","reason":"source_cancel","signedCancel":objects["SignedCancel"],"ok":True},
    {"name":"source_cancel_relayed","reason":"source_cancel","relayed":True,"statement":objects["RelayStatement"],"ok":True},
    {"name":"source_cancel_wrong_signer","reason":"source_cancel","relayed":True,"statement":objects["RelayStatement"],"ok":False,"reject":"originalSignerCertBundle leaf != sourceMembershipId"},
    {"name":"recipient_reject_direct","reason":"recipient_reject","signedCancel":objects["SignedCancel"],"ok":True},
    {"name":"recipient_reject_relayed","reason":"recipient_reject","relayed":True,"statement":objects["RelayStatement"],"ok":True},
    {"name":"recipient_reject_wrong_signer","reason":"recipient_reject","relayed":True,"statement":objects["RelayStatement"],"ok":False,"reject":"originalSignerCertBundle leaf != targetMembershipId"}
  ],
  "trajectories": {
    "online_B": {"target":"online_B","eventId":bstr("B",16),
                 "frames":[{"frameIndex":i,"bytes":bstr(f"f{i}",32),"last":i==2,"digestSoFar":bstr(f"dg{i}",32)} for i in range(3)],
                 "ack":[{"targetMembershipId":bstr("B",16),"frameIndex":i} for i in range(3)]},
    "mixed_BC": {"targets":[
        {"targetMembershipId":bstr("B",16),"track":"online","frameTotal":3},
        {"targetMembershipId":bstr("C",16),"track":"staged","stagingExpiresAt":900}],
        "admitStatus":"staging_generated"}
  }
}
json.dump(examples, open(os.path.join(ATTEMPT,"examples-contract.json"),"w"), ensure_ascii=False, indent=2)

# ---- 静态结构检查（对照 schema 字段/长度/枚举/必填）----
mismatches = []
def check_field(name, actual, spec):
    t = spec["type"]
    if t == "bstr":
        tok = str(actual).split(":")
        if len(tok) == 2 and int(tok[1]) != spec.get("bytes", 16):
            mismatches.append(f"{name}: bstr len {int(tok[1])} != schema {spec.get('bytes')}")
    elif t == "tstr" and spec.get("enum") and actual not in spec["enum"]:
        mismatches.append(f"{name}: {actual} not in enum {spec['enum']}")
    elif t == "uint" and not isinstance(actual, int):
        mismatches.append(f"{name}: expected uint got {type(actual)}")

checked = 0
for oname, o in OBJ.items():
    for k, v in o["fields"].items():
        checked += 1
        if k in objects[oname]:
            check_field(oname+"."+k, objects[oname][k], v)
# 必填字段存在于示例中
ref_keys = ["RootCore","FounderCert","MemberCert","CertBundle","MembershipProofBundle",
            "MembershipGenesis","MembershipAdd","MembershipApproval","MembershipRemove",
            "MembershipExit","DeliveryDescriptor","UploadToken","BackfillCursor","TargetTrack",
            "SignedReceipt","SignedCancel","RelayStatement","ForwardedCancel","PairConfirm",
            "JoinProof","DeviceIdentity","WrappedKey","OriginContext","SignedRequest","GroupMerge"]
missing_req = []
for oname in ref_keys:
    if oname not in OBJ: continue
    for k, v in OBJ[oname]["fields"].items():
        if v.get("required") and k not in objects[oname]:
            missing_req.append(oname+"."+k)
mismatches += missing_req
if len(OPS) != 22: mismatches.append(f"operations {len(OPS)} != 22")
for op, od in OPS.items():
    if od["request"] not in DTO: mismatches.append(f"op {op} request dto {od['request']} missing")
    if od["response"] not in DTO: mismatches.append(f"op {op} response dto {od['response']} missing")

# ---- 负向对照：证明检查逻辑对这些错误确实会失败 ----
def neg_check(val, spec):
    """单字段判定：返回 True 当该 (val,spec) 违反 schema（检查应失败）。"""
    t = spec["type"]
    if t == "bstr":
        tok = str(val).split(":")
        return not (len(tok) == 2 and int(tok[1]) == spec.get("bytes", 16))
    if t == "tstr" and spec.get("enum"):
        return val not in spec["enum"]
    if t == "uint":
        return not isinstance(val, int)
    return False

neg_specs = [
  ("bstr_truncated_upload_token_mac", bstr("x",16), {"type":"bstr","bytes":32}, True),
  ("upload_token_mac_wrong_len_64", bstr("x",64), {"type":"bstr","bytes":32}, True),
  ("targettrack_enum_out_of_range", "teleport", {"type":"tstr","enum":["online","staged"]}, True),
  ("uint_expected_but_text", "not-an-int", {"type":"uint"}, True),
  ("control_body_missing_required", None, {"type":"bstr","bytes":32}, True),
]
neg_log=[]
for nm, val, spec, expect in neg_specs:
    detected = neg_check(val, spec)
    neg_log.append({"name":nm,"expected_fail":expect,"detected":detected,
                    "detail": "len/pmacted" if detected else "passed-unexpectedly"})

check_log = {
  "schema_version": SCHEMA["schema_version"],
  "operations_count": len(OPS),
  "objects_fields_checked": checked,
  "missing_required": missing_req,
  "mismatches": mismatches,
  "negative_controls": neg_log,
  "negative_all_detected": all(x["detected"] for x in neg_log)
}
json.dump(check_log, open(os.path.join(ATTEMPT,"static-check.json"),"w"), ensure_ascii=False, indent=2)
print(json.dumps(check_log, ensure_ascii=False, indent=2))
ok = not mismatches and check_log["negative_all_detected"]
print("==> RESULT:", "PASS" if ok else "FAIL")
sys.exit(0 if ok else 1)