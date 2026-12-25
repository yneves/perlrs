#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BIN="$ROOT/target/release/perlrs"
PERL="${PERL:-perl}"
NO_JIT=0
RUNS=3
JSON_OUT="/tmp/perlrs-hardcore-report.json"
FILTER=""

while [ $# -gt 0 ]; do
    case "$1" in
        --no-jit) NO_JIT=1; shift ;;
        --runs) RUNS="$2"; shift 2 ;;
        --json) JSON_OUT="$2"; shift 2 ;;
        *) FILTER="$1"; shift ;;
    esac
done

if [ ! -x "$BIN" ]; then
    echo "Building release binary..."
    (cd "$ROOT" && cargo build --release)
fi

mkdir -p "$(dirname "$JSON_OUT")"

python3 - "$ROOT" "$BIN" "$PERL" "$NO_JIT" "$RUNS" "$JSON_OUT" "$FILTER" <<'PY'
import difflib
import glob
import json
import math
import os
import statistics
import subprocess
import sys
import time

root, bin_path, perl_path = sys.argv[1], sys.argv[2], sys.argv[3]
no_jit = int(sys.argv[4])
runs = int(sys.argv[5])
json_out = sys.argv[6]
filt = sys.argv[7]

env_perlrs = os.environ.copy()
if no_jit:
    env_perlrs["PERLRS_NO_JIT"] = "1"

perl_ver = subprocess.check_output([perl_path, "-e", "print $^V"], text=True).strip()
scripts = sorted(glob.glob(os.path.join(root, "benchmarks", "hardcore", "*.pl")))
if filt:
    scripts = [s for s in scripts if filt in os.path.basename(s)]

def run_timed(exe, script, env=None):
    t0 = time.perf_counter()
    proc = subprocess.Popen(
        [exe, script],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    out, err = proc.communicate(timeout=30.0)
    dt = time.perf_counter() - t0
    return proc.returncode, dt, out, err

def measure_rss_mb(exe, script, env=None):
    proc = subprocess.Popen(
        [exe, script],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=env,
    )
    _, _, rusage = os.wait4(proc.pid, 0)
    if sys.platform == "darwin":
        return rusage.ru_maxrss / (1024.0 * 1024.0)
    return rusage.ru_maxrss / 1024.0

mode = "NO_JIT" if no_jit else "JIT"
print(f"=== Hardcore Pure-Perl Benchmarks: perlrs ({mode}) vs perl {perl_ver} (median of {runs} interleaved runs) ===\n")
print(f"{'BENCHMARK':<34} {'PERL_T':>8} {'RS_T':>8} {'SPEEDUP':>9} | {'PERL_MB':>8} {'RS_MB':>7} {'MEM':>7} | {'PARITY'}")
print("-" * 108)

rows = []
speedups = []
mem_ratios = []
failures = 0

for sp in scripts:
    name = os.path.basename(sp)
    prc, _, pout, perr = run_timed(perl_path, sp)
    rrc, _, rout, rerr = run_timed(bin_path, sp, env=env_perlrs)

    parity_ok = (prc == 0 and rrc == 0 and pout == rout)
    if not parity_ok:
        failures += 1

    p_times, r_times = [], []
    for k in range(runs):
        if k % 2 == 0:
            _, pt, _, _ = run_timed(perl_path, sp)
            _, rt, _, _ = run_timed(bin_path, sp, env=env_perlrs)
        else:
            _, rt, _, _ = run_timed(bin_path, sp, env=env_perlrs)
            _, pt, _, _ = run_timed(perl_path, sp)
        p_times.append(pt)
        r_times.append(rt)

    p_med = statistics.median(p_times)
    r_med = statistics.median(r_times)
    p_rss = measure_rss_mb(perl_path, sp)
    r_rss = measure_rss_mb(bin_path, sp, env=env_perlrs)

    spd = p_med / r_med if r_med > 0 else 0.0
    mem = p_rss / r_rss if r_rss > 0 else 0.0
    if parity_ok:
        speedups.append(spd)
        mem_ratios.append(mem)

    status = "EXACT" if parity_ok else f"DIFF(p={prc},r={rrc})"
    print(f"{name:<34} {p_med:>7.4f}s {r_med:>7.4f}s {spd:>8.2f}x | {p_rss:>7.2f}M {r_rss:>6.2f}M {mem:>6.2f}x | {status}")
    if not parity_ok:
        if perr:
            print("  perl stderr:", perr.decode("utf-8", "replace")[:200])
        if rerr:
            print("  perlrs stderr:", rerr.decode("utf-8", "replace")[:200])
        diff = list(difflib.unified_diff(
            pout.decode("utf-8", "replace").splitlines(True)[:25],
            rout.decode("utf-8", "replace").splitlines(True)[:25],
            fromfile="perl", tofile="perlrs",
        ))
        for dl in diff[:14]:
            print("  ", dl.rstrip())

    rows.append({
        "name": name,
        "perl_sec": round(p_med, 5),
        "perlrs_sec": round(r_med, 5),
        "speedup": round(spd, 3),
        "perl_rss_mb": round(p_rss, 2),
        "perlrs_rss_mb": round(r_rss, 2),
        "mem_ratio": round(mem, 3),
        "parity": parity_ok,
    })

geomean_spd = math.exp(sum(math.log(max(x, 1e-6)) for x in speedups) / len(speedups)) if speedups else 0.0
geomean_mem = math.exp(sum(math.log(max(x, 1e-6)) for x in mem_ratios) / len(mem_ratios)) if mem_ratios else 0.0
faster_cnt = sum(1 for r in rows if r["parity"] and r["speedup"] >= 1.0)
lighter_cnt = sum(1 for r in rows if r["parity"] and r["mem_ratio"] >= 1.0)

print("-" * 108)
print(
    f"SUMMARY ({mode}): parity={len(rows)-failures}/{len(rows)} EXACT | "
    f"faster={faster_cnt}/{len(rows)} (geomean {geomean_spd:.2f}x) | "
    f"lighter_rss={lighter_cnt}/{len(rows)} (geomean {geomean_mem:.2f}x)"
)

with open(json_out, "w") as fh:
    json.dump({
        "mode": mode,
        "perl_version": perl_ver,
        "runs": runs,
        "parity_passed": len(rows) - failures,
        "total": len(rows),
        "faster_count": faster_cnt,
        "geomean_speedup": round(geomean_spd, 3),
        "geomean_mem_ratio": round(geomean_mem, 3),
        "rows": rows,
    }, fh, indent=2)

if failures > 0:
    sys.exit(1)
PY
