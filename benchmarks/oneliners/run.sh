#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BIN="$ROOT/target/release/perlrs"
PERL="${PERL:-perl}"
NO_JIT=0
JSON_OUT="/tmp/perlrs-oneliners-report.json"

while [ $# -gt 0 ]; do
    case "$1" in
        --no-jit) NO_JIT=1; shift ;;
        --json) JSON_OUT="$2"; shift 2 ;;
        *) echo "Unknown flag: $1" >&2; exit 2 ;;
    esac
done

if [ ! -x "$BIN" ]; then
    echo "Building release binary..."
    (cd "$ROOT" && cargo build --release)
fi

mkdir -p "$(dirname "$JSON_OUT")"

python3 - "$ROOT" "$BIN" "$PERL" "$NO_JIT" "$JSON_OUT" <<'PY'
import json, math, os, subprocess, sys, time

root, bin_path, perl_path, no_jit_str, json_out = sys.argv[1:6]
no_jit = no_jit_str == "1"
catalog = json.load(open(os.path.join(root, "web", "data", "oneliners.json"), encoding="utf-8"))
oneliners = catalog["oneliners"]

env_rs = dict(os.environ)
if no_jit:
    env_rs["PERLRS_NO_JIT"] = "1"

perl_ver = subprocess.check_output([perl_path, "-e", "print $^V"], text=True).strip()
mode = "NO_JIT" if no_jit else "JIT"
print(f"=== 50 Hardcore & Classic Perl One-Liners: perlrs ({mode}) vs perl {perl_ver} ===\n")
print(f"{'ID':<24} {'CAT':<10} {'PERL_MS':>8} {'RS_MS':>8} {'SPEEDUP':>8} | {'OUT_B':>6} | PARITY")
print("-" * 84)

def run_one(exe, args, stdin_txt, env):
    t0 = time.perf_counter()
    p = subprocess.run([exe] + args, input=stdin_txt or "", text=True, capture_output=True, env=env, timeout=15)
    ms = (time.perf_counter() - t0) * 1000.0
    return p.returncode, p.stdout, p.stderr, ms

fails = 0
rows = []
speedups = []

for item in oneliners:
    rs_args = list(item["flags"]) + [item["code"]]
    pl_args = [f for f in item["flags"] if f != "--gc-stats"] + [item["code"]]
    stdin_txt = item.get("stdin", "")

    p_rc, p_out, p_err, _ = run_one(perl_path, pl_args, stdin_txt, os.environ)
    r_rc, r_out, r_err, _ = run_one(bin_path, rs_args, stdin_txt, env_rs)

    p_norm, r_norm = p_out, r_out
    if item["id"] == "json-query":
        def norm_json(s):
            idx = s.find("{")
            if idx < 0: return s
            obj = json.loads(s[idx:])
            return s[:idx] + json.dumps(obj, sort_keys=True, separators=(",", ":"))
        p_norm, r_norm = norm_json(p_norm), norm_json(r_norm)
    elif item["id"] == "anagrams":
        p_norm = "\n".join(sorted(p_norm.strip().splitlines()))
        r_norm = "\n".join(sorted(r_norm.strip().splitlines()))

    ok = (p_rc == 0 and r_rc == 0 and p_norm == r_norm and len(r_norm.strip()) > 0)
    if item["id"] == "quine" and r_out.strip() != item["code"]:
        ok = False
    if not ok:
        fails += 1

    pt, rt = [], []
    for k in range(3):
        if k % 2 == 0:
            pt.append(run_one(perl_path, pl_args, stdin_txt, os.environ)[3])
            rt.append(run_one(bin_path, rs_args, stdin_txt, env_rs)[3])
        else:
            rt.append(run_one(bin_path, rs_args, stdin_txt, env_rs)[3])
            pt.append(run_one(perl_path, pl_args, stdin_txt, os.environ)[3])
    pt.sort()
    rt.sort()
    p_med, r_med = pt[1], rt[1]
    spd = p_med / r_med if r_med > 0 else 0.0
    if ok:
        speedups.append(spd)

    verdict = "EXACT" if ok else f"FAIL(p={p_rc},r={r_rc})"
    print(f"{item['id']:<24} {item['category']:<10} {p_med:>7.2f}ms {r_med:>7.2f}ms {spd:>7.2f}x | {len(r_out):>6} | {verdict}")
    rows.append({
        "id": item["id"],
        "category": item["category"],
        "perl_ms": round(p_med, 2),
        "perlrs_ms": round(r_med, 2),
        "speedup": round(spd, 3),
        "parity": ok,
    })

geo = math.exp(sum(math.log(s) for s in speedups if s > 0) / len(speedups)) if speedups else 0.0
print("-" * 84)
print(f"Summary: {len(oneliners) - fails}/{len(oneliners)} EXACT | Geomean speedup: {geo:.3f}x ({mode})")
with open(json_out, "w", encoding="utf-8") as f:
    json.dump({"mode": mode, "perl_version": perl_ver, "geomean_speedup": round(geo, 3), "fails": fails, "rows": rows}, f, indent=2)
sys.exit(1 if fails > 0 else 0)
PY
