#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BIN="${PERLRS_BIN:-$ROOT/target/release/perlrs}"
PERL="${PERL:-perl}"
WASM_PATH="$ROOT/web/pkg/perlrs.wasm"
JSON_OUT=""
PERLRS_ONLY=0
FILTER=""
RUN_WASM=1
PARITY_TIMEOUT_S="5.0"
BREAKER_TIMEOUT_S="2.0"
PERLRS_TIMEOUT_S="5.0"
OOM_CAP_KB="524288" # 512 MB live cap
JOBS=1

usage() {
    cat <<'EOF'
Usage: benchmarks/adversarial/run.sh [OPTIONS]
  --json <path>        Write detailed JSON report to <path>
  --perlrs-only        Run only perlrs (skip classic perl comparison)
  --filter <pattern>   Filter tests by prefix, substring, or range (e.g. 346..517, 48, wasm)
  --bin <path>         Path to perlrs binary (default: ./target/release/perlrs)
  --jobs <N>           Parallel worker count (default: 1)
  --no-wasm            Skip Node.js web/pkg/perlrs.wasm verification
  -h, --help           Show this help
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --json) JSON_OUT="$2"; shift 2 ;;
        --perlrs-only) PERLRS_ONLY=1; shift ;;
        --filter) FILTER="$2"; shift 2 ;;
        --bin) BIN="$2"; shift 2 ;;
        --jobs) JOBS="$2"; shift 2 ;;
        --no-wasm) RUN_WASM=0; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

if [ ! -x "$BIN" ]; then
    echo "ERROR: perlrs binary not found or not executable at: $BIN" >&2
    echo "Build it with 'cargo build --release' or pass --bin /path/to/perlrs" >&2
    exit 2
fi

if [ -n "$JSON_OUT" ]; then
    mkdir -p "$(dirname "$JSON_OUT")"
fi

python3 - "$ROOT" "$BIN" "$PERL" "$WASM_PATH" "$JSON_OUT" "$PERLRS_ONLY" "$FILTER" "$RUN_WASM" "$PERLRS_TIMEOUT_S" "$PARITY_TIMEOUT_S" "$BREAKER_TIMEOUT_S" "$OOM_CAP_KB" "$JOBS" <<'PY'
import concurrent.futures
import glob
import json
import math
import os
import re
import shutil
import signal
import statistics
import subprocess
import sys
import time

(
    root,
    bin_path,
    perl_path,
    wasm_path,
    json_out,
    perlrs_only_s,
    filt,
    run_wasm_s,
    perlrs_timeout_s,
    parity_timeout_s,
    breaker_timeout_s,
    oom_cap_kb_s,
    jobs_s,
) = sys.argv[1:14]

perlrs_only = int(perlrs_only_s) == 1
run_wasm = int(run_wasm_s) == 1
perlrs_timeout = float(perlrs_timeout_s)
parity_timeout = float(parity_timeout_s)
breaker_timeout = float(breaker_timeout_s)
oom_cap_kb = int(oom_cap_kb_s)
jobs = max(1, int(jobs_s))
is_darwin = sys.platform == "darwin"

cases_dir = os.path.join(root, "benchmarks", "adversarial", "cases")
all_files = sorted(glob.glob(os.path.join(cases_dir, "*.t")))

if not filt:
    if len(all_files) != 517:
        print(f"ERROR: Expected 517 adversarial test files in {cases_dir}, found {len(all_files)}", file=sys.stderr)
        sys.exit(2)

def matches_filter(path, expr):
    if not expr:
        return True
    base = os.path.basename(path)
    # Support numeric range e.g. 346..517
    m_range = re.fullmatch(r"(\d+)\.\.(\d+)", expr)
    if m_range:
        lo, hi = int(m_range.group(1)), int(m_range.group(2))
        m_num = re.match(r"^(\d+)_", base)
        if m_num:
            num = int(m_num.group(1))
            return lo <= num <= hi
        return False
    # Support comma-separated list of prefixes/substrings/ranges
    if "," in expr:
        return any(matches_filter(path, part.strip()) for part in expr.split(",") if part.strip())
    if expr.startswith("module:"):
        want = expr.split(":", 1)[1]
        meta = parse_meta(path)
        return meta["module"] == want
    if expr.startswith("class:"):
        want = expr.split(":", 1)[1]
        meta = parse_meta(path)
        return meta["class"] == want
    return base.startswith(expr) or (expr in base)

META_RE = re.compile(r"^#\s*META:\s*(.+)$")

def parse_meta(path):
    mod = "unknown"
    cls = "parity"
    title = os.path.basename(path)
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for _ in range(10):
            line = f.readline()
            if not line:
                break
            m = META_RE.match(line.strip())
            if m:
                rest = m.group(1)
                mm = re.search(r"\bmodule=(\S+)", rest)
                mc = re.search(r"\bclass=(\S+)", rest)
                mt = re.search(r"\btitle=(.+)$", rest)
                if mm:
                    mod = mm.group(1)
                if mc:
                    cls = mc.group(1)
                if mt:
                    title = mt.group(1).strip()
                break
    return {"module": mod, "class": cls, "title": title}

selected = [p for p in all_files if matches_filter(p, filt)]
if not selected:
    print(f"ERROR: No test files matched filter '{filt}' in {cases_dir}", file=sys.stderr)
    sys.exit(2)

def parse_tap(stdout_text):
    plan = None
    ok_count = 0
    not_ok_count = 0
    lines = stdout_text.splitlines()
    for ln in lines:
        mp = re.match(r"^1\.\.(\d+)\b", ln)
        if mp and plan is None:
            plan = int(mp.group(1))
        elif re.match(r"^ok\s+\d+", ln) or ln == "ok" or ln.startswith("ok "):
            ok_count += 1
        elif re.match(r"^not ok\s+\d+", ln) or ln == "not ok" or ln.startswith("not ok "):
            not_ok_count += 1
    tap_valid = (
        plan is not None
        and plan >= 1
        and not_ok_count == 0
        and ok_count == plan
    )
    return {
        "plan": plan,
        "ok": ok_count,
        "not_ok": not_ok_count,
        "valid": tap_valid,
    }

def sample_rss_kb(pid):
    try:
        out = subprocess.check_output(
            ["ps", "-o", "rss=", "-p", str(pid)],
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
        if out:
            return int(out)
    except Exception:
        pass
    return 0

def rusage_maxrss_kb(rusage):
    if is_darwin:
        return int(rusage.ru_maxrss // 1024)
    return int(rusage.ru_maxrss)

def run_test(exe, script, timeout_s, cap_kb):
    t0 = time.perf_counter()
    proc = subprocess.Popen(
        [exe, script],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    peak_sampled_kb = 0
    ru_kb = 0
    rc = 0
    status = "PASS"
    stdout_b = b""
    stderr_b = b""
    polls = 0

    while True:
        pid_done, wstatus, rusage = os.wait4(proc.pid, os.WNOHANG)
        if pid_done == proc.pid:
            dt = time.perf_counter() - t0
            ru_kb = rusage_maxrss_kb(rusage)
            stdout_b = proc.stdout.read() if proc.stdout else b""
            stderr_b = proc.stderr.read() if proc.stderr else b""
            if os.WIFSIGNALED(wstatus):
                sig = os.WTERMSIG(wstatus)
                rc = -sig
                status = "CRASH"
            elif os.WIFEXITED(wstatus):
                rc = os.WEXITSTATUS(wstatus)
                if rc != 0:
                    status = "FAIL"
            else:
                rc = -1
                status = "FAIL"
            break

        dt = time.perf_counter() - t0
        # Sample live RSS every ~25ms to catch OOM bombs before exhausting host RAM
        if polls % 5 == 0 and dt >= 0.04:
            rss_now = sample_rss_kb(proc.pid)
            if rss_now > peak_sampled_kb:
                peak_sampled_kb = rss_now
            if rss_now > cap_kb:
                status = "OOM"
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                _, _, rusage = os.wait4(proc.pid, 0)
                ru_kb = max(peak_sampled_kb, rusage_maxrss_kb(rusage))
                rc = -9
                break

        if dt >= timeout_s:
            status = "TIMEOUT"
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            _, _, rusage = os.wait4(proc.pid, 0)
            ru_kb = max(peak_sampled_kb, rusage_maxrss_kb(rusage))
            rc = -9
            break

        polls += 1
        time.sleep(0.003 if dt < 0.05 else 0.012)

    if proc.stdout:
        proc.stdout.close()
    if proc.stderr:
        proc.stderr.close()

    stdout_s = stdout_b.decode("utf-8", "replace")
    stderr_s = stderr_b.decode("utf-8", "replace")
    tap = parse_tap(stdout_s)
    if status == "PASS" and not tap["valid"]:
        status = "FAIL"

    return {
        "status": status,
        "rc": rc,
        "wall_ms": round(dt * 1000.0, 2),
        "rss_kb": max(ru_kb, peak_sampled_kb),
        "tap_plan": tap["plan"],
        "tap_ok": tap["ok"],
        "tap_not_ok": tap["not_ok"],
        "stdout": stdout_s,
        "stderr": stderr_s[:400],
    }

def execute_case(path):
    meta = parse_meta(path)
    base = os.path.basename(path)
    rs = run_test(bin_path, path, perlrs_timeout, oom_cap_kb)
    pl = None
    parity_exact = None
    if not perlrs_only:
        pl_to = breaker_timeout if meta["class"] == "breaker" else parity_timeout
        pl = run_test(perl_path, path, pl_to, oom_cap_kb)
        # Detect RSS_LEAK on breaker tests where classic Perl leaked massive RSS (>120 MB and >4x perlrs)
        if (
            meta["class"] == "breaker"
            and pl["status"] == "PASS"
            and pl["rss_kb"] >= 122_880
            and rs["rss_kb"] > 0
            and (pl["rss_kb"] / rs["rss_kb"]) >= 4.0
        ):
            pl["status"] = "RSS_LEAK"
        if meta["class"] == "parity":
            parity_exact = (
                rs["status"] == "PASS"
                and pl["status"] == "PASS"
                and rs["tap_plan"] == pl["tap_plan"]
                and rs["tap_ok"] == pl["tap_ok"]
                and rs["tap_not_ok"] == 0
                and pl["tap_not_ok"] == 0
            )
    return {
        "file": base,
        "path": path,
        "module": meta["module"],
        "class": meta["class"],
        "title": meta["title"],
        "perlrs": rs,
        "perl": pl,
        "parity_exact": parity_exact,
    }

perl_ver = "skipped"
if not perlrs_only:
    try:
        perl_ver = subprocess.check_output([perl_path, "-e", "print $^V"], text=True).strip()
    except Exception:
        perl_ver = "unknown"

t_suite_start = time.perf_counter()
if jobs > 1:
    with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as ex:
        results = list(ex.map(execute_case, selected))
else:
    results = [execute_case(p) for p in selected]
suite_wall_s = time.perf_counter() - t_suite_start

# Optional WASM execution for module=wasm tests
wasm_results = []
wasm_enabled = False
node_path = shutil.which("node")
wasm_cases = [r for r in results if r["module"] == "wasm"]
if run_wasm and wasm_cases and os.path.isfile(wasm_path) and node_path:
    wasm_enabled = True
    node_script = r'''
const fs = require("fs");
const wasmPath = process.argv[1];
const files = process.argv.slice(2);
const bytes = fs.readFileSync(wasmPath);
WebAssembly.instantiate(bytes, { env: { perlrs_now_ms: () => Date.now() } }).then(({instance}) => {
  const { memory, wasm_alloc, wasm_dealloc, wasm_run, wasm_result_ptr, wasm_result_len } = instance.exports;
  const enc = new TextEncoder(), dec = new TextDecoder();
  const out = [];
  for (const fp of files) {
    const src = fs.readFileSync(fp, "utf8");
    const argBytes = enc.encode(["-e", src].join("\0"));
    const p = wasm_alloc(argBytes.length);
    new Uint8Array(memory.buffer, p, argBytes.length).set(argBytes);
    const t0 = performance.now();
    wasm_run(p, argBytes.length, 0, 0);
    const ms = Math.round((performance.now() - t0) * 100) / 100;
    wasm_dealloc(p, argBytes.length);
    const res = JSON.parse(dec.decode(new Uint8Array(memory.buffer, wasm_result_ptr(), wasm_result_len())));
    out.push({ file: fp.split("/").pop(), exit_code: res.exit_code, stdout: res.stdout, stderr: res.stderr, wall_ms: ms });
  }
  process.stdout.write(JSON.stringify(out));
}).catch(err => { console.error(err); process.exit(1); });
'''
    try:
        proc = subprocess.run(
            [node_path, "-e", node_script, wasm_path] + [c["path"] for c in wasm_cases],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if proc.returncode == 0:
            raw_wasm = json.loads(proc.stdout)
            for item in raw_wasm:
                tap = parse_tap(item["stdout"])
                ok = (item["exit_code"] == 0 and tap["valid"])
                wasm_results.append({
                    "file": item["file"],
                    "status": "PASS" if ok else "FAIL",
                    "exit_code": item["exit_code"],
                    "wall_ms": item["wall_ms"],
                    "tap_ok": tap["ok"],
                    "tap_plan": tap["plan"],
                    "stderr": item["stderr"][:200],
                })
        else:
            wasm_results.append({"file": "<wasm-runner>", "status": "FAIL", "stderr": proc.stderr[:300]})
    except Exception as e:
        wasm_results.append({"file": "<wasm-runner>", "status": "FAIL", "stderr": str(e)})

# Aggregate per-module stats
mod_order = []
by_mod = {}
for r in results:
    m = r["module"]
    if m not in by_mod:
        mod_order.append(m)
        by_mod[m] = []
    by_mod[m].append(r)

print(f"=== Adversarial 517-Test Suite: perlrs vs classic perl ({perl_ver}) ===")
print(f"Tests selected: {len(results)} (total on disk: {len(all_files)}) | Wall: {suite_wall_s:.2f}s | Binary: {bin_path}")
if filt:
    print(f"Filter: {filt}")
print()

hdr = (
    f"{'MODULE':<22} {'N':>4} {'RS_PASS':>8} {'RS_MS':>8} {'RS_RSS':>8} | "
    f"{'PL_PASS':>8} {'PL_CASUALTY':>12} {'PARITY':>8} {'SPD':>7} {'RSS_X':>7}"
)
print(hdr)
print("-" * len(hdr))

total_rs_pass = 0
total_rs_crash = 0
total_rs_timeout = 0
total_parity_n = 0
total_parity_exact = 0
casualties = {"TIMEOUT": [], "OOM": [], "RSS_LEAK": [], "CRASH": [], "FAIL": []}
all_speedups = []
all_rss_ratios = []

for m in mod_order:
    items = by_mod[m]
    n = len(items)
    rs_pass = sum(1 for x in items if x["perlrs"]["status"] == "PASS")
    rs_ms = sum(x["perlrs"]["wall_ms"] for x in items)
    rs_rss_med = statistics.median([x["perlrs"]["rss_kb"] for x in items]) / 1024.0
    total_rs_pass += rs_pass
    total_rs_crash += sum(1 for x in items if x["perlrs"]["status"] == "CRASH")
    total_rs_timeout += sum(1 for x in items if x["perlrs"]["status"] == "TIMEOUT")

    if not perlrs_only:
        pl_pass = sum(1 for x in items if x["perl"]["status"] == "PASS")
        pl_cas = n - pl_pass
        par_items = [x for x in items if x["class"] == "parity"]
        par_ok = sum(1 for x in par_items if x["parity_exact"])
        total_parity_n += len(par_items)
        total_parity_exact += par_ok
        par_str = f"{par_ok}/{len(par_items)}" if par_items else "-"

        spds = []
        rss_xs = []
        for x in items:
            pst = x["perl"]["status"]
            if pst != "PASS" and pst in casualties:
                casualties[pst].append(x)
            if x["perlrs"]["wall_ms"] > 0:
                spds.append(x["perl"]["wall_ms"] / x["perlrs"]["wall_ms"])
            if x["perlrs"]["rss_kb"] > 0:
                rss_xs.append(x["perl"]["rss_kb"] / x["perlrs"]["rss_kb"])
        all_speedups.extend(spds)
        all_rss_ratios.extend(rss_xs)
        spd_s = f"{statistics.median(spds):.2f}x" if spds else "-"
        rss_s = f"{statistics.median(rss_xs):.2f}x" if rss_xs else "-"
        pl_pass_s = f"{pl_pass}/{n}"
        pl_cas_s = f"{pl_cas}"
    else:
        pl_pass_s = "-"
        pl_cas_s = "-"
        par_str = "-"
        spd_s = "-"
        rss_s = "-"

    print(
        f"{m:<22} {n:>4} {rs_pass:>4}/{n:<3} {rs_ms:>7.0f}m {rs_rss_med:>6.1f}MB | "
        f"{pl_pass_s:>8} {pl_cas_s:>12} {par_str:>8} {spd_s:>7} {rss_s:>7}"
    )

print("-" * len(hdr))
print(
    f"TOTAL: perlrs {total_rs_pass}/{len(results)} PASS "
    f"(crashes={total_rs_crash}, timeouts={total_rs_timeout})"
    + (
        f" | parity={total_parity_exact}/{total_parity_n}"
        if not perlrs_only
        else ""
    )
)

if not perlrs_only:
    tot_cas = sum(len(v) for v in casualties.values())
    med_spd = statistics.median(all_speedups) if all_speedups else 0.0
    max_spd = max(all_speedups) if all_speedups else 0.0
    max_rss = max(all_rss_ratios) if all_rss_ratios else 0.0
    print(
        f"\nClassic Perl ({perl_ver}) Casualties: {tot_cas} total | "
        f"TIMEOUT={len(casualties['TIMEOUT'])} OOM={len(casualties['OOM'])} "
        f"RSS_LEAK={len(casualties['RSS_LEAK'])} CRASH={len(casualties['CRASH'])} FAIL={len(casualties['FAIL'])}"
    )
    print(f"Performance Ratios: median speedup={med_spd:.2f}x | max speedup={max_spd:.1f}x | max RSS ratio={max_rss:.1f}x")
    if tot_cas > 0:
        print("\nClassic Perl Casualty Details (where perlrs PASSED):")
        for kind in ("TIMEOUT", "OOM", "RSS_LEAK", "CRASH", "FAIL"):
            for x in casualties[kind]:
                if x["perlrs"]["status"] == "PASS":
                    pl = x["perl"]
                    rs = x["perlrs"]
                    print(
                        f"  [{kind:<8}] {x['file']:<46} "
                        f"perl={pl['wall_ms']:>7.1f}ms/{pl['rss_kb']/1024.0:>6.1f}MB  "
                        f"perlrs={rs['wall_ms']:>6.1f}ms/{rs['rss_kb']/1024.0:>5.1f}MB"
                    )

# Print any perlrs failures or parity mismatches
failures = [x for x in results if x["perlrs"]["status"] != "PASS"]
if failures:
    print("\nPERLRS FAILURES:")
    for x in failures:
        rs = x["perlrs"]
        print(f"  [RS {rs['status']}] {x['file']} rc={rs['rc']} tap={rs['tap_ok']}/{rs['tap_plan']} not_ok={rs['tap_not_ok']} ({rs['wall_ms']}ms)")
        if rs["stderr"].strip():
            print(f"     stderr: {rs['stderr'].strip()[:200]}")

parity_mismatches = [x for x in results if x["class"] == "parity" and x["parity_exact"] is False]
if parity_mismatches:
    print("\nPARITY MISMATCHES:")
    for x in parity_mismatches:
        rs, pl = x["perlrs"], x["perl"]
        print(
            f"  [PARITY] {x['file']}: "
            f"perlrs={rs['status']}({rs['tap_ok']}/{rs['tap_plan']}) vs "
            f"perl={pl['status']}({pl['tap_ok']}/{pl['tap_plan']})"
        )
        if pl["stderr"].strip():
            print(f"     perl stderr: {pl['stderr'].strip()[:200]}")

wasm_pass = sum(1 for w in wasm_results if w["status"] == "PASS")
wasm_ok = True
if wasm_enabled:
    print(f"\nWASM Verification ({wasm_path}): {wasm_pass}/{len(wasm_results)} PASS")
    for w in wasm_results:
        if w["status"] != "PASS":
            wasm_ok = False
            print(f"  [WASM FAIL] {w['file']} {w.get('stderr', '')}")

if json_out:
    report = {
        "perl_version": perl_ver,
        "binary": bin_path,
        "filter": filt,
        "total_on_disk": len(all_files),
        "selected": len(results),
        "perlrs_pass": total_rs_pass,
        "perlrs_crashes": total_rs_crash,
        "perlrs_timeouts": total_rs_timeout,
        "parity_total": total_parity_n,
        "parity_exact": total_parity_exact,
        "casualties": {k: [x["file"] for x in v] for k, v in casualties.items()},
        "wasm": {
            "enabled": wasm_enabled,
            "pass": wasm_pass,
            "total": len(wasm_results),
            "results": wasm_results,
        },
        "cases": [
            {
                "file": x["file"],
                "module": x["module"],
                "class": x["class"],
                "title": x["title"],
                "parity_exact": x["parity_exact"],
                "perlrs": {k: v for k, v in x["perlrs"].items() if k != "stdout"},
                "perl": ({k: v for k, v in x["perl"].items() if k != "stdout"} if x["perl"] else None),
            }
            for x in results
        ],
    }
    with open(json_out, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    print(f"\nWrote JSON report: {json_out}")

all_ok = (
    total_rs_pass == len(results)
    and total_rs_crash == 0
    and total_rs_timeout == 0
    and (perlrs_only or total_parity_exact == total_parity_n)
    and wasm_ok
)
sys.exit(0 if all_ok else 1)
PY
