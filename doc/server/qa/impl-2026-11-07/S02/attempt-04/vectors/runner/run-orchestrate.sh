#!/bin/bash
# S02 attempt-04 三语言探针编排：所有输入、stdout、stderr 与运行元数据均落在仓库内。
# 用法：bash .tools/qa/run-s02-attempt04.sh
set -u
R=/Users/zhaoyu/develop/zyProject/ZClip
A="$R/doc/server/qa/impl-2026-11-07/S02/attempt-04"
V="$A/vectors"
L="$A/logs"
GO="$R/.tools/qa/s02-go"
DART="$R/.tools/qa/s02-dart"
SWIFT="$R/.tools/qa/s02-swift-proto"
CBOR="$R/.tools/qa/s02-swift-cbor"
mkdir -p "$V/runner" "$L" "$GO/logs" "$DART/logs" "$SWIFT/logs" "$CBOR/logs"

# 记录一次运行的完整元数据：精确 cwd/argv/非秘密 env/输入摘要/起止时间/退出码/stdout+stderr 路径。
run() {
  local tag="$1" cwd="$2" outfile="$3" errfile="$4" metafile="$5" input="$6"
  shift 6
  printf 'tag=%s\ncwd=%s\nargv=' "$tag" "$cwd" > "$metafile"
  printf '%q ' "$@" >> "$metafile"; printf '\n' >> "$metafile"
  printf 'env=PATH=%s\n' "$PATH" >> "$metafile"
  printf 'input_path=%s\ninput_sha256=%s\nstarted_at=%s\n' "$input" "$(shasum -a 256 "$input" 2>/dev/null | cut -d' ' -f1)" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$metafile"
  ( cd "$cwd" && "$@" ) > "$outfile" 2> "$errfile"
  local e=$?
  printf 'exit_code=%s\nfinished_at=%s\nstdout_path=%s\nstdout_sha256=%s\nstdout_bytes=%s\nstderr_path=%s\nstderr_sha256=%s\nstderr_bytes=%s\n' \
    "$e" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$outfile" "$(shasum -a 256 "$outfile" | cut -d' ' -f1)" "$(wc -c < "$outfile" | tr -d ' ')" \
    "$errfile" "$(shasum -a 256 "$errfile" | cut -d' ' -f1)" "$(wc -c < "$errfile" | tr -d ' ')" >> "$metafile"
  echo "$tag exit=$e out=$(wc -c < "$outfile" | tr -d ' ')B err=$(wc -c < "$errfile" | tr -d ' ')B"
  return $e
}

# 0) 生成向量（schema 为唯一规范输入）。
SCHEMA="$R/doc/server/schemas.json"
run generate "$GO" "$GO/logs/generate.stdout.json" "$GO/logs/generate.stderr" "$L/generate.log" "$SCHEMA" \
  env GOCACHE="$GO/.gocache" GOTELEMETRY=off go run . "$SCHEMA" || true
cp "$GO/logs/generate.stdout.json" "$V/protocol-vectors.json"
cp "$GO/logs/generate.stderr" "$L/generate.stderr"
cp "$GO/logs/generate.stdout.json" "$L/generate.stdout.json"
printf 'output_path=%s\noutput_sha256=%s\n' "$V/protocol-vectors.json" "$(shasum -a 256 "$V/protocol-vectors.json" | cut -d' ' -f1)" >> "$L/generate.log"

VEC="$V/protocol-vectors.json"
# 1) Go 验证器。
run go-verify "$GO" "$V/verification-go.json" "$L/go-verify.stderr" "$L/go-verify.log" "$VEC" \
  env GOCACHE="$GO/.gocache" GOTELEMETRY=off go run ./verify "$VEC" || true
cp "$L/go-verify.stderr" "$GO/logs/go-verify.stderr" 2>/dev/null || true

# 2) Dart 验证器（仓库内 Flutter/Dart 与 pub-cache）。
DARTBIN="$R/.tools/flutter/bin/dart"
run dart-verify "$DART" "$V/verification-dart.json" "$L/dart-verify.stderr" "$L/dart-verify.log" "$VEC" \
  env PUB_CACHE="$R/.tools/pub-cache" "$DARTBIN" run bin/verify.dart "$VEC" || true
cp "$L/dart-verify.stderr" "$DART/logs/dart-verify.stderr" 2>/dev/null || true

# 3) Swift 构建（同 cwd 的 Package.swift 引用 Sources/verify 与 Sources/CSodium）。
run swift-build "$SWIFT" "$L/swift-build.stdout" "$L/swift-build.stderr" "$L/swift-build.log" "$SWIFT/Sources/verify/main.swift" \
  env swift build -c release || true
cp "$L/swift-build.stdout" "$SWIFT/logs/swift-build.stdout" 2>/dev/null || true
cp "$L/swift-build.stderr" "$SWIFT/logs/swift-build.stderr" 2>/dev/null || true
SWIFTBIN="$SWIFT/.build/release/verify"
if [ -x "$SWIFTBIN" ]; then
  run swift-verify "$SWIFT" "$V/verification-swift.json" "$L/swift-verify.stderr" "$L/swift-verify.log" "$VEC" \
    "$SWIFTBIN" "$VEC" || true
  cp "$L/swift-verify.stderr" "$SWIFT/logs/swift-verify.stderr" 2>/dev/null || true
else
  printf 'swift-verify unavailable: executable missing after build\n' > "$L/swift-verify.unavailable"
fi

# 4) SwiftCBOR 独立基本类型探针（成熟库真实 encode 对照）。
run swift-cbor-build "$CBOR" "$L/swift-cbor-build.stdout" "$L/swift-cbor-build.stderr" "$L/swift-cbor-build.log" "$CBOR/Sources/verify/main.swift" \
  env swift build -c release || true
cbp_cbor="$CBOR/.build/release/verify"
if [ -x "$cbp_cbor" ]; then
  run swift-cbor "$CBOR" "$V/verification-swift-cbor.json" "$L/swift-cbor.stderr" "$L/swift-cbor.log" "$VEC" \
    "$cbp_cbor" "$VEC" || true
  cp "$L/swift-cbor.stderr" "$CBOR/logs/swift-cbor.stderr" 2>/dev/null || true
else
  printf 'swift-cbor unavailable: executable missing after build\n' > "$L/swift-cbor.unavailable"
fi

# 5) 归档真实可复现输入（CR-S02-05）：生成器、本编排脚本、三语言验证器、锁文件与依赖清单。
#    仅凭此目录与依赖清单可在隔离环境重建向量与验证；不从旁路 public_keys 取验签键。
ARC="$V/runner"
mkdir -p "$ARC/go-verify" "$ARC/dart-verify" "$ARC/swift" "$ARC/swift-cbor"
cp "$GO/main.go" "$ARC/generator.go"
cp "$0" "$ARC/run-orchestrate.sh"
cp "$GO/go.mod" "$GO/go.sum" "$ARC/"
cp "$GO/verify/main.go" "$ARC/go-verify/main.go"
cp "$GO/go.mod" "$GO/go.sum" "$ARC/go-verify/"
cp "$DART/bin/verify.dart" "$ARC/dart-verify/verify.dart"
cp "$DART/pubspec.yaml" "$DART/pubspec.lock" "$ARC/dart-verify/"
cp "$SWIFT/Sources/verify/main.swift" "$ARC/swift/main.swift"
cp "$SWIFT/Package.swift" "$SWIFT/Package.resolved" "$ARC/swift/"
cp "$CBOR/Sources/verify/main.swift" "$ARC/swift-cbor/main.swift"
cp "$CBOR/Package.swift" "$CBOR/Package.resolved" "$ARC/swift-cbor/"
# 归档一份独立校验脚本，重复编排对外行为（记录 cwd/argv/输入/时间/退出码），并固化版本清单。
python3 - "$ARC" <<'PY' || true
import json, sys
from pathlib import Path
arc = Path(sys.argv[1])
versions = {
  'go': open(arc/'go.mod').read().strip(),
  'dart': open(arc/'dart-verify'/'pubspec.yaml').read().strip(),
  'swift': open(arc/'swift'/'Package.swift').read().strip(),
  'swift-cbor': open(arc/'swift-cbor'/'Package.swift').read().strip(),
}
(arc/'versions.json').write_text(json.dumps(versions, ensure_ascii=False, indent=2) + '\n')
PY

# 6) 汇总（不作为 pass 判定，仅列出各语言结果的实测值）。
python3 - "$V" "$L" <<'PY' || true
import json, sys
from pathlib import Path
v, l = Path(sys.argv[1]), Path(sys.argv[2])
summary = {}
for name in ['go','dart','swift','swift-cbor']:
    p = v / f'verification-{name}.json'
    if p.exists() and p.stat().st_size:
        try:
            d = json.loads(p.read_text())
            summary[name] = {'all_ok': d.get('all_ok'), 'failed': d.get('failed'), 'checks': d.get('checks'),
                             'failures': [r['id'] for r in d.get('results', []) if not (r.get('pass') or r.get('ok'))][:20]}
        except Exception as e:
            summary[name] = {'parse_error': str(e)}
    else:
        summary[name] = {'status': 'unavailable'}
(l/'summary.json').write_text(json.dumps(summary, ensure_ascii=False, indent=2) + '\n')
print(json.dumps(summary, ensure_ascii=False))
PY
