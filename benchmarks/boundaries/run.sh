#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BIN="$ROOT/target/release/perlrs"
PERL="${PERL:-perl}"
TIMEOUT_S="8.0"
MAX_RSS_MB="1024.0"
JSON_OUT="/tmp/perlrs-boundary-report.json"
NO_JIT=0
FILTER=""

while [ $# -gt 0 ]; do
    case "$1" in
        --timeout) TIMEOUT_S="$2"; shift 2 ;;
        --max-rss-mb) MAX_RSS_MB="$2"; shift 2 ;;
        --json) JSON_OUT="$2"; shift 2 ;;
        --no-jit) NO_JIT=1; shift ;;
        *) FILTER="$1"; shift ;;
    esac
done

if [ ! -x "$BIN" ]; then
    echo "Building release binary..."
    (cd "$ROOT" && cargo build --release)
fi

mkdir -p "$(dirname "$JSON_OUT")"

python3 - "$ROOT" "$BIN" "$PERL" "$TIMEOUT_S" "$MAX_RSS_MB" "$JSON_OUT" "$NO_JIT" "$FILTER" <<'PY'
import glob
import json
import math
import os
import re
import signal
import statistics
import subprocess
import sys
import time

root, bin_path, perl_path = sys.argv[1], sys.argv[2], sys.argv[3]
timeout_s = float(sys.argv[4])
max_rss_mb = float(sys.argv[5])
json_out = sys.argv[6]
no_jit = int(sys.argv[7])
filt = sys.argv[8]

env_perlrs = os.environ.copy()
if no_jit:
    env_perlrs["PERLRS_NO_JIT"] = "1"

perl_ver = subprocess.check_output([perl_path, "-e", "print $^V"], text=True).strip()
scripts = sorted(glob.glob(os.path.join(root, "benchmarks", "boundaries", "*.pl")))
if filt:
    scripts = [s for s in scripts if filt in os.path.basename(s)]

def sample_rss_mb(pid):
    try:
        out = subprocess.check_output(
            ["ps", "-o", "rss=", "-p", str(pid)],
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
        if out:
            return int(out) / 1024.0
    except Exception:
        pass
    return 0.0

def run_guarded(exe, script, env=None):
    # Use /usr/bin/time -l only when needed? No — launch exe directly so ps monitors exact child RSS
    # AND collect exact maxrss via wait4(pid, 0) rusage! (On macOS ru_maxrss is in BYTES!)
    t0 = time.perf_counter()
    proc = subprocess.Popen(
        [exe, script],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    peak_sampled_mb = 0.0
    status = "OK"
    ru_maxrss_mb = 0.0
    rc = 0
    stdout_b = b""
    stderr_b = b""

    while True:
        pid_done, wstatus, rusage = os.wait4(proc.pid, os.WNOHANG)
        if pid_done == proc.pid:
            dt = time.perf_counter() - t0
            ru_maxrss_mb = rusage.ru_maxrss / (1024.0 * 1024.0)
            if os.WIFEXITED(wstatus):
                rc = os.WEXITSTATUS(wstatus)
            elif os.WIFSIGNALED(wstatus):
                rc = -os.WTERMSIG(wstatus)
                status = f"SIG({-rc})"
            stdout_b = proc.stdout.read() if proc.stdout else b""
            stderr_b = proc.stderr.read() if proc.stderr else b""
            if rc != 0 and status == "OK":
                status = f"ERR({rc})"
            break

        rss_now = sample_rss_mb(proc.pid)
        if rss_now > peak_sampled_mb:
            peak_sampled_mb = rss_now

        dt = time.perf_counter() - t0
        if rss_now > max_rss_mb:
            status = "OOM_CAP"
            try:
                os.kill(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            _, _, rusage = os.wait4(proc.pid, 0)
            ru_maxrss_mb = max(peak_sampled_mb, rusage.ru_maxrss / (1024.0 * 1024.0))
            rc = -9
            break

        if dt >= timeout_s:
            status = "TIMEOUT"
            try:
                os.kill(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            _, _, rusage = os.wait4(proc.pid, 0)
            ru_maxrss_mb = max(peak_sampled_mb, rusage.ru_maxrss / (1024.0 * 1024.0))
            rc = -9
            break

        time.sleep(0.015)

    if proc.stdout:
        proc.stdout.close()
    if proc.stderr:
        proc.stderr.close()

    peak_mb = max(ru_maxrss_mb, peak_sampled_mb)
    return {
        "status": status,
        "rc": rc,
        "time_s": round(dt, 4),
        "rss_mb": round(peak_mb, 2),
        "stdout": stdout_b.decode("utf-8", "replace").strip(),
        "stderr": stderr_b.decode("utf-8", "replace").strip()[:200],
    }

rows = []
mode = "NO_JIT" if no_jit else "JIT"
print(f"=== Boundary Stress Suite: perlrs ({mode}) vs classic perl {perl_ver} ===")
print(f"Guardrails (identical for both): timeout={timeout_s:.1f}s | live_rss_cap={max_rss_mb:.0f} MB\n")
print(f"{'STAGE':<34} {'PERL_ST':<8} {'PERL_T':>8} {'PERL_MB':>9} | {'RS_ST':<7} {'RS_T':>8} {'RS_MB':>8} | {'SPD':>8} {'MEM':>8} {'VERDICT'}")
print("-" * 124)

for sp in scripts:
    name = os.path.basename(sp)
    p = run_guarded(perl_path, sp)
    r = run_guarded(bin_path, sp, env=env_perlrs)
    warm_trials = 1

    # When both engines finish cleanly well under timeout (warm stages 01-04),
    # run 5 interleaved A/B trials and take medians to eliminate single-shot jitter.
    if (
        p["status"] == "OK"
        and r["status"] == "OK"
        and p["stdout"] == r["stdout"]
        and p["time_s"] < timeout_s * 0.5
        and r["time_s"] < timeout_s * 0.5
    ):
        warm_trials = 5
        p_times, r_times = [], []
        p_rss_list, r_rss_list = [], []
        for k in range(warm_trials):
            if k % 2 == 0:
                pk = run_guarded(perl_path, sp)
                rk = run_guarded(bin_path, sp, env=env_perlrs)
            else:
                rk = run_guarded(bin_path, sp, env=env_perlrs)
                pk = run_guarded(perl_path, sp)
            if pk["status"] != "OK" or rk["status"] != "OK" or pk["stdout"] != rk["stdout"]:
                p, r = pk, rk
                break
            p_times.append(pk["time_s"])
            r_times.append(rk["time_s"])
            p_rss_list.append(pk["rss_mb"])
            r_rss_list.append(rk["rss_mb"])
        else:
            p["time_s"] = round(statistics.median(p_times), 4)
            r["time_s"] = round(statistics.median(r_times), 4)
            p["rss_mb"] = round(statistics.median(p_rss_list), 2)
            r["rss_mb"] = round(statistics.median(r_rss_list), 2)

    if p["status"] == "OK" and r["status"] == "OK":
        verdict = "BOTH OK (EXACT)" if p["stdout"] == r["stdout"] else "STDOUT DIFF"
    elif p["status"] != "OK" and r["status"] == "OK":
        verdict = f"PERL {p['status']} / RS SURVIVED"
    elif p["status"] == "OK" and r["status"] != "OK":
        verdict = f"RS FAILED ({r['status']})"
    else:
        verdict = f"BOTH FAILED ({p['status']}/{r['status']})"

    spd = (p["time_s"] / r["time_s"]) if r["time_s"] > 0 else 0.0
    mem = (p["rss_mb"] / r["rss_mb"]) if r["rss_mb"] > 0 else 0.0
    spd_s = f">{math.floor(spd * 10.0) / 10.0:.1f}x" if p["status"] == "TIMEOUT" else f"{spd:.2f}x"
    mem_s = f">{math.floor(mem * 10.0) / 10.0:.1f}x" if p["status"] == "OOM_CAP" else f"{mem:.2f}x"

    print(
        f"{name:<34} {p['status']:<8} {p['time_s']:>7.3f}s {p['rss_mb']:>8.1f}M | "
        f"{r['status']:<7} {r['time_s']:>7.3f}s {r['rss_mb']:>7.1f}M | "
        f"{spd_s:>8} {mem_s:>8} {verdict}"
    )

    rows.append({
        "stage": name,
        "perl": p,
        "perlrs": r,
        "speedup": round(spd, 2),
        "speedup_lower_bound": p["status"] == "TIMEOUT",
        "rss_ratio": round(mem, 2),
        "rss_lower_bound": p["status"] == "OOM_CAP",
        "verdict": verdict,
    })

print("-" * 124)
perl_survived = sum(1 for x in rows if x["perl"]["status"] == "OK")
rs_survived = sum(1 for x in rows if x["perlrs"]["status"] == "OK")
perl_broke = sum(1 for x in rows if x["perl"]["status"] != "OK" and x["perlrs"]["status"] == "OK")
print(f"SUMMARY: perl survived {perl_survived}/{len(rows)} | perlrs survived {rs_survived}/{len(rows)} | classic perl5 broken while perlrs survived: {perl_broke}/{len(rows)}")

for x in rows:
    if x["verdict"] == "STDOUT DIFF":
        print(f"  [DIFF] {x['stage']}: perl={x['perl']['stdout']!r} vs perlrs={x['perlrs']['stdout']!r}")
    elif x["perlrs"]["status"] == "OK":
        print(f"  [OUT]  {x['stage']}: {x['perlrs']['stdout']}")

with open(json_out, "w") as f:
    json.dump({"mode": mode, "perl_version": perl_ver, "timeout_s": timeout_s, "max_rss_mb": max_rss_mb, "stages": rows}, f, indent=2)
print(f"\nWrote {json_out}")
has_diff = any(x["verdict"] == "STDOUT DIFF" for x in rows)
if rs_survived < len(rows) or has_diff:
    sys.exit(1)
PY
