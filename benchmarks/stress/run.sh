#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BIN="$ROOT/target/release/perlrs"
PERL="${PERL:-perl}"
NO_JIT=0
JSON_OUT="/tmp/perlrs-stress-report.json"
FILTER=""

while [ $# -gt 0 ]; do
    case "$1" in
        --no-jit) NO_JIT=1; shift ;;
        --json) JSON_OUT="$2"; shift 2 ;;
        *) FILTER="$1"; shift ;;
    esac
done

if [ ! -x "$BIN" ]; then
    echo "Building release binary..."
    (cd "$ROOT" && cargo build --release)
fi

mkdir -p "$(dirname "$JSON_OUT")"

python3 - "$ROOT" "$BIN" "$PERL" "$NO_JIT" "$JSON_OUT" "$FILTER" <<'PY'
import difflib
import glob
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

root, bin_path, perl_path, no_jit, json_out, filt = (
    sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), sys.argv[5], sys.argv[6]
)

TIMEOUT_S = 20.0
GC_09_EXPECTED = "done destroyed_gt0=1 waves=4"

env_perlrs = os.environ.copy()
if no_jit:
    env_perlrs["PERLRS_NO_JIT"] = "1"

perl_ver = subprocess.check_output([perl_path, "-e", "print $^V"], text=True).strip()
scripts = sorted(glob.glob(os.path.join(root, "benchmarks", "stress", "*.pl")))
if filt:
    scripts = [s for s in scripts if filt in os.path.basename(s)]


def run_once(exe, args, env=None):
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            [exe] + args,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=TIMEOUT_S,
            env=env,
        )
        dt = time.perf_counter() - t0
        return {
            "rc": proc.returncode,
            "stdout": proc.stdout,
            "stderr": proc.stderr,
            "time_s": dt,
            "timeout": False,
        }
    except subprocess.TimeoutExpired as e:
        return {
            "rc": -9,
            "stdout": e.stdout or b"",
            "stderr": e.stderr or b"",
            "time_s": TIMEOUT_S,
            "timeout": True,
        }


def measure_rss_bytes(exe, args, env=None):
    try:
        tproc = subprocess.run(
            ["/usr/bin/time", "-l", exe] + args,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=TIMEOUT_S,
            env=env,
        )
        m = re.search(rb"(\d+)\s+maximum resident set size", tproc.stderr)
        if m:
            return int(m.group(1))
    except subprocess.TimeoutExpired:
        pass
    return None


def normalize_tmp(data, tmpdir):
    candidates = []
    for p in (os.path.realpath(tmpdir), tmpdir):
        b = p.encode("utf-8")
        if b not in candidates:
            candidates.append(b)
    candidates.sort(key=len, reverse=True)
    for b in candidates:
        data = data.replace(b, b"<TMPDIR>")
    return data


def setup_cli_files(tmpdir):
    csv_path = os.path.join(tmpdir, "in.csv")
    para_path = os.path.join(tmpdir, "para.txt")
    slurp_path = os.path.join(tmpdir, "slurp.txt")
    edit_path = os.path.join(tmpdir, "edit.txt")
    nul_path = os.path.join(tmpdir, "nul.txt")
    oct_path = os.path.join(tmpdir, "oct.txt")
    mod_path = os.path.join(tmpdir, "MyMod.pm")

    with open(csv_path, "w") as f:
        for i in range(1, 2001):
            f.write(f"u{i%50},{i*3},{'ok' if i%2==0 else 'bad'}\n")
    with open(para_path, "w") as f:
        f.write("para1a\npara1b\n\npara2a\n\n\npara3a\npara3b\n")
    with open(slurp_path, "w") as f:
        f.write("alpha\nbeta\ngamma\n")
    with open(edit_path, "w") as f:
        f.write("foo 1\nbar 2\nfoo 3\n")
    bak_path = edit_path + ".bak"
    if os.path.exists(bak_path):
        os.remove(bak_path)
    with open(nul_path, "wb") as f:
        f.write(b"a1\x00b2\x00c3")
    with open(oct_path, "w") as f:
        f.write("x1\ny2\nz3\n")
    with open(mod_path, "w") as f:
        f.write(
            "package MyMod;\n"
            "sub import {\n"
            "    my ($cls, @args) = @_;\n"
            "    print \"MyMod:\", join(',', @args), \"\\n\";\n"
            "}\n"
            "1;\n"
        )


def cli_sub_cmds(tmpdir):
    csv_path = os.path.join(tmpdir, "in.csv")
    para_path = os.path.join(tmpdir, "para.txt")
    slurp_path = os.path.join(tmpdir, "slurp.txt")
    edit_path = os.path.join(tmpdir, "edit.txt")
    nul_path = os.path.join(tmpdir, "nul.txt")
    oct_path = os.path.join(tmpdir, "oct.txt")

    return [
        ("naF",    ["-a", "-F,", "-n", "-e", '$s += $F[1] if $F[2] eq "ok"; END { print "$s:$." }', csv_path], False),
        ("pl",     ["-l", "-p", "-e", '$_ = uc($_) if /^foo/', edit_path], False),
        ("m_e",    ["-e", '$x = 10;', "-e", '$x += 32;', "-e", 'print "$x\\n"'], False),
        ("p00",    ["-00", "-ne", 's/\\n/;/g; print "P$.:$_\\n"', para_path], False),
        ("slp",    ["-0777", "-ne", 'my @w = split; print scalar(@w), ":", join("-", @w), "\\n"', slurp_path], False),
        ("inp",    ["-i.bak", "-pe", 's/foo/FOO/g', edit_path], False),
        ("n0",     ["-0", "-ne", 'chomp; print "[$_]\\n"', nul_path], False),
        ("n012",   ["-012", "-ne", 'chomp; print "($.)[$_]\\n"', oct_path], False),
        ("sw",     ["-s", "-e", 'print "$foo:$bar\\n"', "--", "-foo=42", "-bar"], False),
        ("mod",    [f"-I{tmpdir}", "-MMyMod=hi", "-e", 'print "ok\\n"'], False),
        ("warn",   ["-w", "-e", '$main::w_once = 2; print "W=$^W\\n"'], False),
        ("c_ok",   ["-c", "-e", 'my $x = 1;'], False),
        ("c_bad",  ["-c", "-e", 'my $x ='], True),
        ("E_feat", ["-E", 'state $x = 5; say $x'], False),
    ]


def run_cli_once(exe, env, tmpdir):
    setup_cli_files(tmpdir)
    edit_path = os.path.join(tmpdir, "edit.txt")
    sub_cmds = cli_sub_cmds(tmpdir)

    parts = []
    errs = []
    sub_rcs = {}
    rc_all = 0
    t0 = time.perf_counter()
    for tag, args, expect_nonzero in sub_cmds:
        try:
            proc = subprocess.run(
                [exe] + args,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=TIMEOUT_S,
                env=env,
            )
        except subprocess.TimeoutExpired as e:
            return {
                "rc": -9,
                "sub_rcs": sub_rcs,
                "stdout": b"".join(parts) + (e.stdout or b""),
                "stderr": b"".join(errs) + (e.stderr or b""),
                "time_s": TIMEOUT_S,
                "timeout": True,
            }
        sub_rcs[tag] = proc.returncode
        if expect_nonzero:
            if proc.returncode == 0 and rc_all == 0:
                rc_all = 1
        else:
            if proc.returncode != 0 and rc_all == 0:
                rc_all = proc.returncode

        parts.append(f"[{tag} rc={proc.returncode}]\n".encode() + normalize_tmp(proc.stdout, tmpdir))
        if proc.stderr:
            errs.append(f"[{tag}] ".encode() + normalize_tmp(proc.stderr, tmpdir))

    dt = time.perf_counter() - t0
    with open(edit_path, "rb") as f:
        parts.append(b"[edit_after]\n" + f.read())
    bak_exists = os.path.exists(edit_path + ".bak")
    parts.append(f"[bak={int(bak_exists)}]\n".encode())
    return {
        "rc": rc_all,
        "sub_rcs": sub_rcs,
        "stdout": b"".join(parts),
        "stderr": b"".join(errs),
        "time_s": dt,
        "timeout": False,
    }


def measure_cli_rss_bytes(exe, env, tmpdir):
    setup_cli_files(tmpdir)
    max_rss = None
    for _, args, _ in cli_sub_cmds(tmpdir):
        rss = measure_rss_bytes(exe, args, env=env)
        if rss is not None and (max_rss is None or rss > max_rss):
            max_rss = rss
    return max_rss


def run_ab_pair(run_p_fn, rss_p_fn, run_r_fn, rss_r_fn):
    # 1 warmup + median of 3 interleaved A/B trials; RSS measured separately
    pw = run_p_fn()
    if pw["timeout"] or pw["rc"] != 0:
        pw["rss_bytes"] = None if pw["timeout"] else rss_p_fn()
        rw = {"rc": -1, "stdout": b"", "stderr": b"", "time_s": 0.0, "timeout": False, "rss_bytes": None}
        return pw, rw

    rw = run_r_fn()
    if rw["timeout"]:
        pw["rss_bytes"] = rss_p_fn()
        rw["rss_bytes"] = None
        return pw, rw

    p_times = []
    r_times = []
    p_last = pw
    r_last = rw
    for _ in range(3):
        pt = run_p_fn()
        p_last = pt
        if pt["timeout"] or pt["rc"] != 0:
            break
        p_times.append(pt["time_s"])

        rt = run_r_fn()
        r_last = rt
        if rt["timeout"]:
            break
        r_times.append(rt["time_s"])

    if p_times:
        p_last["time_s"] = sorted(p_times)[len(p_times) // 2]
    if r_times:
        r_last["time_s"] = sorted(r_times)[len(r_times) // 2]

    p_last["rss_bytes"] = None if p_last["timeout"] else rss_p_fn()
    r_last["rss_bytes"] = None if r_last["timeout"] else rss_r_fn()
    return p_last, r_last


results = []


def make_diff(expected_bytes, actual_bytes, from_label="perl", to_label="perlrs"):
    p_lines = expected_bytes.decode("utf-8", "replace").splitlines(keepends=True)
    r_lines = actual_bytes.decode("utf-8", "replace").splitlines(keepends=True)
    dl = list(difflib.unified_diff(p_lines, r_lines, fromfile=from_label, tofile=to_label, n=1))
    return "".join(dl[:20])


def record_case(name, p_res, r_res):
    is_gc_09 = (name == "09_cyclic_gc_torture.pl")

    if p_res["timeout"] or p_res["rc"] != 0:
        status = "PERL_ERR"
    elif r_res["timeout"]:
        status = "TIMEOUT"
    elif is_gc_09:
        if r_res["rc"] != 0:
            status = "ERR"
        elif r_res["stdout"].decode("utf-8", "replace").strip() != GC_09_EXPECTED:
            status = "DIFF"
        elif r_res["stderr"] != p_res["stderr"]:
            status = "STDERR_DIFF"
        else:
            status = "PASS"
    else:
        if r_res["rc"] != p_res["rc"] or r_res.get("sub_rcs") != p_res.get("sub_rcs"):
            status = "ERR"
        elif r_res["stdout"] != p_res["stdout"]:
            status = "DIFF"
        elif r_res["stderr"] != p_res["stderr"]:
            status = "STDERR_DIFF"
        else:
            status = "PASS"

    speedup = (p_res["time_s"] / r_res["time_s"]) if r_res["time_s"] > 0 else 0.0
    p_rss_b = p_res.get("rss_bytes")
    r_rss_b = r_res.get("rss_bytes")
    p_rss_mb = (p_rss_b / 1048576.0) if p_rss_b is not None else None
    r_rss_mb = (r_rss_b / 1048576.0) if r_rss_b is not None else None
    rss_ratio = (p_rss_b / r_rss_b) if (p_rss_b and r_rss_b) else None

    slow = speedup < 1.0
    rss_heavy = (rss_ratio is None) or (rss_ratio < 1.0)

    if status == "PASS":
        if slow and rss_heavy:
            status = "SLOW+RSS_HEAVY"
        elif slow:
            status = "SLOW"
        elif rss_heavy:
            status = "RSS_HEAVY"

    diff_preview = ""
    if status == "DIFF":
        expected = (GC_09_EXPECTED + "\n").encode("utf-8") if is_gc_09 else p_res["stdout"]
        from_lbl = "expected" if is_gc_09 else "perl"
        diff_preview = make_diff(expected, r_res["stdout"], from_label=from_lbl, to_label="perlrs")

    stderr_diff_preview = ""
    if status == "STDERR_DIFF":
        stderr_diff_preview = make_diff(
            p_res["stderr"], r_res["stderr"], from_label="perl_stderr", to_label="perlrs_stderr"
        )

    entry = {
        "case": name,
        "status": status,
        "perl_rc": p_res["rc"],
        "perlrs_rc": r_res["rc"],
        "perl_time_s": round(p_res["time_s"], 4),
        "perlrs_time_s": round(r_res["time_s"], 4),
        "speedup": round(speedup, 2),
        "perl_rss_bytes": p_rss_b,
        "perlrs_rss_bytes": r_rss_b,
        "perl_rss_mb": round(p_rss_mb, 2) if p_rss_mb is not None else None,
        "perlrs_rss_mb": round(r_rss_mb, 2) if r_rss_mb is not None else None,
        "rss_lighter_ratio": round(rss_ratio, 2) if rss_ratio is not None else None,
        "slow": slow,
        "rss_heavy": rss_heavy,
        "perl_stderr": p_res["stderr"].decode("utf-8", "replace")[:400],
        "perlrs_stderr": r_res["stderr"].decode("utf-8", "replace")[:400],
        "diff_preview": diff_preview,
        "stderr_diff_preview": stderr_diff_preview,
    }
    if "sub_rcs" in p_res or "sub_rcs" in r_res:
        entry["perl_sub_rcs"] = p_res.get("sub_rcs", {})
        entry["perlrs_sub_rcs"] = r_res.get("sub_rcs", {})
    results.append(entry)


for sp in scripts:
    name = os.path.basename(sp)
    p_res, r_res = run_ab_pair(
        lambda s=sp: run_once(perl_path, [s]),
        lambda s=sp: measure_rss_bytes(perl_path, [s]),
        lambda s=sp: run_once(bin_path, [s], env=env_perlrs),
        lambda s=sp: measure_rss_bytes(bin_path, [s], env=env_perlrs),
    )
    record_case(name, p_res, r_res)

if not filt or "12_cli" in filt or "cli" in filt:
    tmp_p = tempfile.mkdtemp(prefix="perlrs_stress_p_")
    tmp_r = tempfile.mkdtemp(prefix="perlrs_stress_r_")
    try:
        p_res, r_res = run_ab_pair(
            lambda: run_cli_once(perl_path, os.environ.copy(), tmp_p),
            lambda: measure_cli_rss_bytes(perl_path, os.environ.copy(), tmp_p),
            lambda: run_cli_once(bin_path, env_perlrs, tmp_r),
            lambda: measure_cli_rss_bytes(bin_path, env_perlrs, tmp_r),
        )
        record_case("12_cli_streaming_flags", p_res, r_res)
    finally:
        shutil.rmtree(tmp_p, ignore_errors=True)
        shutil.rmtree(tmp_r, ignore_errors=True)

mode = "NO_JIT" if no_jit else "JIT"
print(f"=== perlrs ({mode}) vs perl {perl_ver} — Differential Stress Suite ===")
print(f"{'CASE':<34} {'STAT':<15} {'RC':<6} {'PERL(s)':>8} {'RS(s)':>8} {'SPD':>7} {'PERL_MB':>8} {'RS_MB':>8} {'MEM':>7}")
print("-" * 111)
for e in results:
    pm = f"{e['perl_rss_mb']:.2f}" if e["perl_rss_mb"] is not None else "-"
    rm = f"{e['perlrs_rss_mb']:.2f}" if e["perlrs_rss_mb"] is not None else "-"
    mr = f"{e['rss_lighter_ratio']:.2f}x" if e["rss_lighter_ratio"] is not None else "-"
    rc_s = f"{e['perl_rc']}/{e['perlrs_rc']}"
    print(f"{e['case']:<34} {e['status']:<15} {rc_s:<6} {e['perl_time_s']:>8.4f} {e['perlrs_time_s']:>8.4f} {e['speedup']:>6.2f}x {pm:>8} {rm:>8} {mr:>7}")

passed = [e for e in results if e["status"] == "PASS"]
perl_errs = [e for e in results if e["status"] == "PERL_ERR"]
fails = [e for e in results if e["status"] not in ("PASS", "PERL_ERR")]

print("-" * 111)
geo = math.exp(sum(math.log(max(e["speedup"], 0.01)) for e in passed) / len(passed)) if passed else 0.0
print(f"SUMMARY: {len(passed)}/{len(results)} PASS | perl_err={len(perl_errs)} | fail_or_diff={len(fails)} | geomean_speedup(PASS)={geo:.2f}x")

for e in perl_errs:
    print(f"\n[PERL_ERR] {e['case']}: rc={e['perl_rc']} stderr={e['perl_stderr'].strip()!r}")

for e in fails:
    print(f"\n[{e['status']}] {e['case']} (rc={e['perl_rc']}/{e['perlrs_rc']}, spd={e['speedup']:.2f}x, mem={e['rss_lighter_ratio']}x):")
    if "perl_sub_rcs" in e and e["perl_sub_rcs"] != e["perlrs_sub_rcs"]:
        print(f"  sub_rcs perl={e['perl_sub_rcs']} perlrs={e['perlrs_sub_rcs']}")
    if e["perlrs_stderr"].strip():
        print("  perlrs stderr:", e["perlrs_stderr"].strip().replace("\n", "\n                 "))
    if e["stderr_diff_preview"]:
        print("  stderr diff:\n" + "\n".join("    " + ln for ln in e["stderr_diff_preview"].splitlines()))
    if e["diff_preview"]:
        print("  stdout diff:\n" + "\n".join("    " + ln for ln in e["diff_preview"].splitlines()))

all_pass = bool(results) and len(passed) == len(results)
with open(json_out, "w") as f:
    json.dump(
        {
            "mode": mode,
            "perl_version": perl_ver,
            "timing_method": "1 warmup + median of 3 interleaved A/B perf_counter trials; RSS via /usr/bin/time -l",
            "all_pass": all_pass,
            "results": results,
        },
        f,
        indent=2,
    )
print(f"\nWrote {json_out}")

if not all_pass:
    sys.exit(1)
PY
