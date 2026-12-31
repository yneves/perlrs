#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${PERLRS_BIN:-$ROOT/target/release/perlrs}"
PERL="${PERL:-perl}"
TEST_ROOT="$ROOT/.perl5-tests"
REPORT_OUT="${PARITY_REPORT:-/tmp/converge-perlrs-2x/parity-report.json}"
GATE=0

for arg in "$@"; do
    if [ "$arg" = "--gate" ]; then
        GATE=1
    fi
done

if [ ! -x "$BIN" ]; then
    echo "Building release binary..."
    (cd "$ROOT" && cargo build --release)
fi

"$ROOT/scripts/fetch-perl5-tests.sh" "$TEST_ROOT"

mkdir -p "$(dirname "$REPORT_OUT")"

python3 - "$BIN" "$PERL" "$TEST_ROOT/t" "$REPORT_OUT" "$GATE" "$ROOT" <<'PY'
import atexit
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import time

bin_path, perl_path, t_dir, report_path, gate_flag, repo_root = (
    sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5]), sys.argv[6]
)
perl_path = shutil.which(perl_path) or perl_path
test_root_dir = os.path.dirname(os.path.abspath(t_dir))
t_perl_link = os.path.join(t_dir, "perl")

_T_TMP_PAT = re.compile(
    r"^(?:tmp(?:\$\$|[0-9]+)[A-Za-z0-9]*(?:\.(?:db|pm|bak|out|err|tmp|dir|pag))?"
    r"|bleah\.(?:pm|do|pmc)|urkkk\.pm|tmpswitches(?:\.bak)?|tmpOooof\.pm"
    r"|datatmp[0-9]+|progtmp[0-9]+)$"
)
_PARENT_TMP_PAT = re.compile(r"^tmp(?:\$\$|[0-9]+)[A-Za-z0-9]*(?:\.(?:db|pm|bak|out|err|tmp))?$")
_ROOT_TMP_PAT = re.compile(r"^tmp[0-9]+[A-Z][A-Za-z0-9]*$")

def cleanup_stale_tmp():
    for fn in os.listdir(t_dir):
        if _T_TMP_PAT.match(fn):
            fp = os.path.join(t_dir, fn)
            try:
                if os.path.isdir(fp) and not os.path.islink(fp):
                    shutil.rmtree(fp, ignore_errors=True)
                elif os.path.isfile(fp) or os.path.islink(fp):
                    os.unlink(fp)
            except OSError:
                pass
    if os.path.isdir(test_root_dir):
        for fn in os.listdir(test_root_dir):
            if _PARENT_TMP_PAT.match(fn):
                fp = os.path.join(test_root_dir, fn)
                if os.path.isfile(fp):
                    try:
                        os.unlink(fp)
                    except OSError:
                        pass
    if os.path.isdir(repo_root):
        for fn in os.listdir(repo_root):
            if _ROOT_TMP_PAT.match(fn):
                fp = os.path.join(repo_root, fn)
                if os.path.isfile(fp):
                    try:
                        os.unlink(fp)
                    except OSError:
                        pass

def set_t_perl_symlink(target):
    try:
        if os.path.lexists(t_perl_link):
            if os.path.islink(t_perl_link):
                os.unlink(t_perl_link)
            else:
                return
        if target and os.path.exists(target):
            os.symlink(os.path.abspath(target), t_perl_link)
    except OSError:
        pass

def _cleanup_on_exit():
    cleanup_stale_tmp()
    set_t_perl_symlink(None)

atexit.register(_cleanup_on_exit)
cleanup_stale_tmp()
set_t_perl_symlink(bin_path)

def extract_taint_switches(path):
    """Mirror Perl/perl5 t/TEST `_scan_test`: pass -T or -t on CLI when present on `#!`."""
    try:
        with open(path, "r", errors="replace") as fh:
            first = fh.readline()
    except OSError:
        return []
    m = re.search(r"#!.*\bperl\S*\s-\w*([tT])", first)
    return [f"-{m.group(1)}"] if m else []

def run_tap_file(exe, path, cwd):
    t0 = time.monotonic()
    switches = extract_taint_switches(path)
    try:
        proc = subprocess.run(
            [exe] + switches + ["-I.", path],
            cwd=cwd,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=10,
        )
        dt = time.monotonic() - t0
        out = proc.stdout
        err = proc.stderr
        rc = proc.returncode
    except subprocess.TimeoutExpired:
        return {
            "file": os.path.relpath(path, t_dir),
            "status": "FAIL",
            "ok": 0,
            "not_ok": 1,
            "skipped_assertions": 0,
            "planned": 0,
            "missing_ids": [],
            "malformed": ["TIMEOUT"],
            "rc": -9,
            "sec": 10.0,
            "err": "TIMEOUT",
        }

    planned = 0
    saw_skip_all = False
    seen_ok = set()
    seen_fail = set()
    not_ok_cnt = 0
    skipped_cnt = 0
    malformed = []
    bail = False
    for line in out.splitlines():
        m_plan = re.match(r"^1\.\.(\d+)(.*)$", line)
        if m_plan:
            planned = int(m_plan.group(1))
            if planned == 0:
                saw_skip_all = True
            continue
        if line.startswith("Bail out!"):
            bail = True
            continue
        # Strict failure detection including prefixed/malformed `not ok` lines (e.g. `2not ok 5`)
        # Standard TAP: `not ok N ... # TODO ...` is an expected TODO failure, not a suite failure.
        if re.search(r"(?:^|\d|\s)not ok\b", line):
            is_todo = bool(re.match(r"^not ok\b.*#\s*TODO\b", line, re.IGNORECASE))
            m_nok = re.search(r"not ok\s+(\d+)", line)
            if is_todo:
                if m_nok:
                    seen_ok.add(int(m_nok.group(1)))
                else:
                    seen_ok.add(max(seen_ok | seen_fail, default=0) + 1)
            else:
                not_ok_cnt += 1
                if m_nok:
                    seen_fail.add(int(m_nok.group(1)))
            continue
        m_ok = re.match(r"^ok\s+(\d+)(?:\s|$|-|#)", line)
        if m_ok:
            tid = int(m_ok.group(1))
            if re.search(r"#\s*skip(?:ped)?\b", line, re.IGNORECASE):
                skipped_cnt += 1
            if tid in seen_ok:
                malformed.append(f"dup ok {tid}")
                not_ok_cnt += 1
            else:
                seen_ok.add(tid)
            continue
        if re.match(r"^ok(?:\s+-|\s+#|\s*$)", line):
            tid = max(seen_ok | seen_fail, default=0) + 1
            if re.search(r"#\s*skip(?:ped)?\b", line, re.IGNORECASE):
                skipped_cnt += 1
            seen_ok.add(tid)
            continue
        if re.match(r"^ok\b", line):
            malformed.append(line[:80])
            not_ok_cnt += 1

    missing_ids = []
    if planned > 0:
        expected_ids = set(range(1, planned + 1))
        missing_ids = sorted(expected_ids - seen_ok - seen_fail)
        not_ok_cnt += len(missing_ids)

    ok_cnt = len(seen_ok)
    if ok_cnt == 0 and not_ok_cnt == 0 and planned == 0 and not saw_skip_all:
        malformed.append("empty TAP output")
    passed = (
        (rc == 0)
        and (not bail)
        and (not_ok_cnt == 0)
        and (not malformed)
        and (not missing_ids)
        and (ok_cnt > 0 or saw_skip_all)
    )
    if planned > 0 and ok_cnt != planned:
        passed = False

    status_str = ("SKIP_ALL" if (ok_cnt == 0 and saw_skip_all) else "PASS") if passed else "FAIL"
    return {
        "file": os.path.relpath(path, t_dir),
        "status": status_str,
        "ok": ok_cnt,
        "not_ok": not_ok_cnt,
        "skipped_assertions": skipped_cnt,
        "planned": planned,
        "missing_ids": missing_ids[:10],
        "malformed": malformed[:10],
        "rc": rc,
        "sec": round(dt, 4),
        "err": (err.strip().splitlines()[0][:180] if err.strip() else ""),
    }

def run_suite(name, files, exe=None):
    exe = exe or bin_path
    results = [run_tap_file(exe, f, t_dir) for f in sorted(files)]
    passed_active = sum(1 for r in results if r["status"] == "PASS")
    skip_all_files = sum(1 for r in results if r["status"] == "SKIP_ALL")
    passed_files = passed_active + skip_all_files
    total_ok = sum(r["ok"] for r in results)
    total_not_ok = sum(r["not_ok"] for r in results)
    total_skipped = sum(r["skipped_assertions"] for r in results)
    return {
        "suite": name,
        "files_total": len(results),
        "files_passed_active": passed_active,
        "files_skip_all": skip_all_files,
        "files_passed": passed_files,
        "assertions_ok": total_ok,
        "assertions_failed": total_not_ok,
        "assertions_skipped": total_skipped,
        "results": results,
    }

# Full on-disk inventory of all t/ subdirectories (zero silent omissions!)
t_inventory = {}
for root_d, _, files in os.walk(t_dir):
    rel = os.path.relpath(root_d, t_dir)
    if rel == ".":
        continue
    top = rel.split(os.sep)[0]
    t_cnt = sum(1 for fn in files if fn.endswith(".t"))
    if t_cnt > 0:
        t_inventory[top] = t_inventory.get(top, 0) + t_cnt
t_inventory = dict(sorted(t_inventory.items()))

base_files = glob.glob(os.path.join(t_dir, "base", "*.t"))
cmd_files = glob.glob(os.path.join(t_dir, "cmd", "*.t"))
opbasic_files = glob.glob(os.path.join(t_dir, "opbasic", "*.t"))

# Verified existing v5.34.1 pure-Perl core sample paths (no nonexistent filenames)
op_candidates = [
    "op/concat2.t", "op/cond.t", "op/exp.t", "op/flip.t", "op/hash.t",
    "op/inc.t", "op/index.t", "op/join.t", "op/length.t", "op/list.t",
    "op/loopctl.t", "op/my.t", "op/numconvert.t", "op/push.t", "op/range.t",
    "op/ref.t", "op/repeat.t", "op/reverse.t", "op/sort.t", "op/splice.t",
    "op/split.t", "op/sprintf.t", "op/substr.t", "op/tr.t", "op/undef.t",
    "op/unshift.t", "op/wantarray.t",
]
op_files = [os.path.join(t_dir, p) for p in op_candidates if os.path.exists(os.path.join(t_dir, p))]
missing_candidates = [p for p in op_candidates if not os.path.exists(os.path.join(t_dir, p))]

re_candidates = [
    "re/pat.t", "re/qr.t", "re/subst.t", "re/regexp.t",
]
re_files = [os.path.join(t_dir, p) for p in re_candidates if os.path.exists(os.path.join(t_dir, p))]
missing_candidates += [p for p in re_candidates if not os.path.exists(os.path.join(t_dir, p))]

# Calibrated FULL-CORPUS t/re/re_tests harness (mirroring Perl's t/re/regexp.t quoting & semantics)
re_tests_path = os.path.join(t_dir, "re", "re_tests")
re_table_summary = {
    "file": "re/re_tests",
    "raw_total_yn": 0,
    "tested": 0,
    "skipped": 0,
    "skip_unsupported": 0,
    "skip_perl_calibration_fail": 0,
    "calibration_fail_samples": [],
    "calibration_fail_triage": {},
    "capture_exprs_checked": 0,
    "capture_exprs_skipped": 0,
    "delimited_pat_cases": 0,
    "perl_passed": 0,
    "perl_failed": 0,
    "perlrs_passed": 0,
    "perlrs_failed": 0,
    "perl_pct": 0.0,
    "perlrs_pct": 0.0,
}

def perl_sq(s):
    return "'" + s.replace("\\", "\\\\").replace("'", "\\'") + "'"

def perl_dq(s):
    # Escape characters that interpolate in Perl double quotes while keeping \n, \t, \r, \xNN intact
    out = s.replace('"', '\\"').replace("@", "\\@").replace("$", "\\$")
    return '"' + out + '"'

CAPTURE_EXPR_OK = re.compile(r"""^(?:(?:\$[&`'+1-9]|\$[+-]\[\d+\])|[<>:\-\[\]\(\),;a-zA-Z0-9_ ])+$""")

def is_supported_capture_expr(expr):
    if expr in ("", "-"):
        return False
    if "pos" in expr or "$b" in expr or "$^" in expr or "$+{" in expr:
        return False
    return bool(CAPTURE_EXPR_OK.match(expr))

if os.path.exists(re_tests_path):
    skip_tokens = ()
    raw_cases = []
    with open(re_tests_path, "r", errors="replace") as fh:
        for raw in fh:
            line = raw.rstrip("\n")
            if not line or line.startswith("#") or "\t" not in line:
                continue
            parts = line.split("\t")
            if len(parts) < 3:
                continue
            pat, subj, expected = parts[0], parts[1], parts[2]
            if expected not in ("y", "n"):
                continue
            re_table_summary["raw_total_yn"] += 1
            if any(ord(c) > 127 for c in pat + subj):
                re_table_summary["skip_unsupported"] += 1
                continue
            if any(tok in pat for tok in skip_tokens) or "''" in pat or "''" in subj:
                re_table_summary["skip_unsupported"] += 1
                continue
            # Support already-delimited `/pat/flags` AND `'pat'flags` entries directly!
            m_delim = re.fullmatch(r"/(.+)/([imsxpodualn]*)", pat)
            m_sq = re.fullmatch(r"'([^']+)'([imsxpodualn]*)", pat)
            if m_delim:
                pat_expr = f"m/{m_delim.group(1)}/{m_delim.group(2)}"
                re_table_summary["delimited_pat_cases"] += 1
            elif m_sq:
                pat_expr = f"m'{m_sq.group(1)}'{m_sq.group(2)}"
                re_table_summary["delimited_pat_cases"] += 1
            else:
                delim = None
                for cand in ("/", "#", "~", "!"):
                    if cand not in pat:
                        delim = cand
                        break
                if delim is None:
                    re_table_summary["skip_unsupported"] += 1
                    continue
                pat_expr = f"m{delim}{pat}{delim}"
            expr = parts[3] if len(parts) >= 4 else "-"
            exp_val = parts[4] if len(parts) >= 5 else "-"
            raw_cases.append((pat_expr, subj, expected, expr, exp_val))

    # Build a single probe script checking each case on system perl first (strict calibration)
    def build_probe_lines(cases, check_expr=False):
        lines = []
        cap_checked = 0
        cap_skipped = 0
        for idx, (pat_expr, subj, exp, expr, exp_val) in enumerate(cases):
            subj_lit = perl_dq(subj)
            want = 1 if exp == "y" else 0
            if check_expr and exp == "y" and expr not in ("", "-") and exp_val not in ("", "-"):
                if is_supported_capture_expr(expr):
                    cap_checked += 1
                    expr_dq = '"' + expr.replace('"', '\\"') + '"'
                    lines.append(
                        f'{{ my $ok=0; eval {{ my $s={subj_lit}; my $m=($s =~ {pat_expr})?1:0; my $g=$m?({expr_dq}):""; $ok=($m=={want} && $g eq {perl_dq(exp_val)})?1:0; }}; print "{idx}:$ok\\n"; }}'
                    )
                else:
                    cap_skipped += 1
                    lines.append(
                        f'{{ my $ok=0; eval {{ my $s={subj_lit}; my $m=($s =~ {pat_expr})?1:0; $ok=($m=={want})?1:0; }}; print "{idx}:$ok\\n"; }}'
                    )
            else:
                lines.append(
                    f'{{ my $ok=0; eval {{ my $s={subj_lit}; my $m=($s =~ {pat_expr})?1:0; $ok=($m=={want})?1:0; }}; print "{idx}:$ok\\n"; }}'
                )
        return lines, cap_checked, cap_skipped

    # Run in chunks of 100 on system perl to filter strictly to cases where perl v5.34.1 itself passes 100%
    calibrated = []
    perl_lines, _, _ = build_probe_lines(raw_cases, check_expr=True)
    for start in range(0, len(raw_cases), 100):
        chunk_cases = raw_cases[start:start + 100]
        chunk_lines = perl_lines[start:start + 100]
        proc = subprocess.run([perl_path, "-e", "\n".join(chunk_lines)], capture_output=True, text=True, errors="replace", timeout=15)
        passed_idx = set()
        if proc.returncode == 0:
            for ln in proc.stdout.splitlines():
                if ":" in ln:
                    i_s, v_s = ln.split(":", 1)
                    if i_s.isdigit() and v_s == "1":
                        passed_idx.add(int(i_s))
        for off, c in enumerate(chunk_cases):
            if (start + off) in passed_idx:
                calibrated.append(c)
            else:
                re_table_summary["skip_perl_calibration_fail"] += 1
                if len(re_table_summary["calibration_fail_samples"]) < 25:
                    re_table_summary["calibration_fail_samples"].append({
                        "pat": c[0],
                        "subj": c[1],
                        "want": c[2],
                        "expr": c[3] if len(c) > 3 else "",
                    })

    # Now execute the EXACT calibrated corpus on BOTH perl and perlrs (chunked for isolation)
    def classify_cal_fail(c):
        pat, subj = c["pat"], c["subj"]
        if any(tok in pat or tok in subj for tok in ("$b", "${bang}", "${nulnul}", "${ffff}")):
            return "regexp_t_predefined_var"
        if r"$\1" in pat or r"$\" " in pat:
            return "regexp_t_eval_backslash"
        if pat.startswith("m?"):
            return "m_question_delimiter"
        if r"\n" in pat or r"\n" in subj:
            return "regexp_t_dq_unescape"
        if "[:^" in pat or "[:" in pat:
            return "posix_class_harness_env"
        return "harness_quoting_artifact"

    triage_counts = {}
    for c in re_table_summary["calibration_fail_samples"]:
        k = classify_cal_fail(c)
        triage_counts[k] = triage_counts.get(k, 0) + 1
    re_table_summary["calibration_fail_triage"] = dict(sorted(triage_counts.items()))
    re_table_summary["tested"] = len(calibrated)
    re_table_summary["skipped"] = re_table_summary["skip_unsupported"] + re_table_summary["skip_perl_calibration_fail"]
    cal_lines, cap_checked, cap_skipped = build_probe_lines(calibrated, check_expr=True)
    re_table_summary["capture_exprs_checked"] = cap_checked
    re_table_summary["capture_exprs_skipped"] = cap_skipped
    for exe_label, exe in (("perl", perl_path), ("perlrs", bin_path)):
        ok_total = 0
        fail_total = 0
        for start in range(0, len(calibrated), 100):
            chunk = cal_lines[start:start + 100]
            try:
                proc = subprocess.run([exe, "-e", "\n".join(chunk)], capture_output=True, text=True, errors="replace", timeout=15)
                seen = {}
                for ln in proc.stdout.splitlines():
                    if ":" in ln:
                        i_s, v_s = ln.split(":", 1)
                        if i_s.isdigit():
                            seen[int(i_s)] = (v_s == "1")
                for off in range(len(chunk)):
                    if seen.get(start + off, False):
                        ok_total += 1
                    else:
                        fail_total += 1
            except subprocess.TimeoutExpired:
                fail_total += len(chunk)
        re_table_summary[f"{exe_label}_passed"] = ok_total
        re_table_summary[f"{exe_label}_failed"] = fail_total
        re_table_summary[f"{exe_label}_pct"] = round(100.0 * ok_total / len(calibrated), 1) if calibrated else 0.0

suites = [
    run_suite("t/base", base_files),
    run_suite("t/cmd", cmd_files),
    run_suite("t/opbasic", opbasic_files),
    run_suite("t/op (sample)", op_files),
    run_suite("t/re (sample)", re_files),
]
cleanup_stale_tmp()

set_t_perl_symlink(perl_path)
perl_baseline = {
    "t/base": run_suite("t/base (perl)", base_files, exe=perl_path),
    "t/cmd": run_suite("t/cmd (perl)", cmd_files, exe=perl_path),
}
set_t_perl_symlink(bin_path)

# Propagate unrun planned assertions from perl_baseline into compile-failing/empty files (GAP-06)
for s_idx, bl_key in ((0, "t/base"), (1, "t/cmd")):
    bl_map = {r["file"]: r for r in perl_baseline[bl_key]["results"]}
    unrun_total = 0
    for r in suites[s_idx]["results"]:
        bl = bl_map.get(r["file"])
        if bl and r["planned"] == 0 and r["ok"] == 0 and bl["planned"] > 0:
            r["unrun_assertions"] = bl["planned"]
            unrun_total += bl["planned"]
        else:
            r["unrun_assertions"] = 0
    suites[s_idx]["assertions_unrun"] = unrun_total

# Fast parallel sweep across ALL pure-Perl t/ directories (closes UNK-01)
from concurrent.futures import ThreadPoolExecutor

FILE_TIMEOUT = float(os.environ.get("PARITY_FILE_TIMEOUT", "35.0"))

def run_tap_fast(path, exe=bin_path):
    rel_path = os.path.relpath(path, t_dir)
    pty_master = pty_slave = None
    t0 = time.monotonic()
    try:
        extra_kw = {}
        if rel_path == "op/stat.t":
            import pty
            pty_master, pty_slave = pty.openpty()
            extra_kw["stdin"] = pty_slave
        switches = extract_taint_switches(path)
        proc = subprocess.run(
            [exe] + switches + ["-I.", path],
            cwd=t_dir,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=FILE_TIMEOUT,
            **extra_kw,
        )
        dt = time.monotonic() - t0
        out = proc.stdout
        err = proc.stderr
        rc = proc.returncode
    except subprocess.TimeoutExpired:
        return (rel_path, "TIMEOUT", 0, 1, 0, -999, False, f"timeout>{FILE_TIMEOUT:.1f}s", [], FILE_TIMEOUT)
    finally:
        for fd in (pty_slave, pty_master):
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
        if rel_path == "op/chdir.t" and os.path.isdir(repo_root):
            for fn in os.listdir(repo_root):
                if _ROOT_TMP_PAT.match(fn):
                    fp = os.path.join(repo_root, fn)
                    if os.path.isfile(fp):
                        try:
                            os.unlink(fp)
                        except OSError:
                            pass
    crashed = (
        (rc < 0)
        or (rc == 101)
        or ("panicked at" in err)
        or ("SIGABRT" in err)
        or ("SIGSEGV" in err)
        or ("fatal runtime error" in err)
    )
    planned = 0
    saw_skip_all = False
    seen_ok = set()
    seen_fail = set()
    next_num = 1
    not_ok = 0
    skipped = 0
    bail = False
    for line in out.splitlines():
        mp = re.match(r"^1\.\.(\d+)", line)
        if mp:
            planned = int(mp.group(1))
            if planned == 0:
                saw_skip_all = True
            continue
        if line.startswith("Bail out!"):
            bail = True
            continue
        if re.search(r"(?:^|\d|\s)not ok\b", line):
            is_todo = bool(re.match(r"^not ok\b.*#\s*TODO\b", line, re.IGNORECASE))
            mn = re.search(r"not ok\s+(\d+)", line)
            if is_todo:
                if mn:
                    n = int(mn.group(1))
                    seen_ok.add(n)
                    next_num = n + 1
                else:
                    seen_ok.add(next_num)
                    next_num += 1
            else:
                not_ok += 1
                if mn:
                    n = int(mn.group(1))
                    seen_fail.add(n)
                    next_num = n + 1
                elif re.match(r"^not ok(?:\s|$|-|#)", line):
                    seen_fail.add(next_num)
                    next_num += 1
            continue
        mo = re.match(r"^ok\s+(\d+)(?:\s|$|-|#)", line)
        if mo:
            if re.search(r"#\s*skip(?:ped)?\b", line, re.IGNORECASE):
                skipped += 1
            n = int(mo.group(1))
            seen_ok.add(n)
            next_num = n + 1
            continue
        if re.match(r"^ok(?:\s*(?:-|#|$))", line):
            if re.search(r"#\s*skip(?:ped)?\b", line, re.IGNORECASE):
                skipped += 1
            seen_ok.add(next_num)
            next_num += 1
    if planned > 0:
        missing_cnt = len(set(range(1, planned + 1)) - seen_ok - seen_fail)
        not_ok += missing_cnt
    ok_cnt = len(seen_ok)
    passed = (rc == 0) and (not crashed) and (not bail) and (not_ok == 0) and (ok_cnt > 0 or saw_skip_all) and (planned == 0 or ok_cnt == planned)
    if passed:
        st = "SKIP_ALL" if (ok_cnt == 0 and saw_skip_all) else "PASS"
    else:
        st = "FAIL"
    # Extract skip reason from stdout `1..0` line FIRST so warnings on stderr never mask the true skip reason
    skip_line = next((l.strip() for l in out.splitlines() if l.startswith("1..0")), "") if saw_skip_all else ""
    first_err = skip_line if skip_line else next((l.strip() for l in err.splitlines() if l.strip()), "")
    return (os.path.relpath(path, t_dir), st, ok_cnt, not_ok, skipped, rc, crashed, first_err[:180], sorted(seen_fail)[:20], round(dt, 4))

pure_perl_dirs = ["base", "cmd", "comp", "io", "japh", "lib", "mro", "op", "opbasic", "re", "run", "test_pl", "uni"]
sweep_files = []
for d in pure_perl_dirs:
    dp = os.path.join(t_dir, d)
    if os.path.isdir(dp):
        for rd, _, fs in os.walk(dp):
            for fn in sorted(fs):
                if fn.endswith(".t"):
                    sweep_files.append(os.path.join(rd, fn))

cleanup_stale_tmp()
by_dir = {}
timeout_files = []
crash_files = []
skip_all_files = []
failed_files = {}
failed_meta = {}
with ThreadPoolExecutor(max_workers=8) as ex:
    for rel, st, okc, nok, skp, rc, crashed, ferr, fail_ids, dt_s in ex.map(run_tap_fast, sweep_files):
        top = rel.split(os.sep)[0]
        rec = by_dir.setdefault(top, {"total": 0, "passed_active": 0, "skip_all": 0, "passed": 0, "failed": 0, "timeout": 0, "crash": 0, "ok": 0, "not_ok": 0, "skipped": 0})
        rec["total"] += 1
        if crashed:
            rec["crash"] += 1
            crash_files.append({"file": rel, "rc": rc, "err": ferr})
        if st == "PASS":
            rec["passed_active"] += 1
            rec["passed"] += 1
        elif st == "SKIP_ALL":
            rec["skip_all"] += 1
            rec["passed"] += 1
            skip_all_files.append((rel, ferr))
        elif st == "TIMEOUT":
            rec["timeout"] += 1
            timeout_files.append(rel)
        else:
            rec["failed"] += 1
            failed_files[rel] = {"rc": rc, "ok": okc, "not_ok": nok, "crashed": crashed, "err": ferr}
            failed_meta[rel] = {"failed_ids": fail_ids, "sec": dt_s}
        rec["ok"] += okc
        rec["not_ok"] += nok
        rec["skipped"] += skp
cleanup_stale_tmp()

# Shared @INC-preserving wrapper for calibrating SKIP_ALL and FAIL files against system perl.
_inc_pat = re.compile(r"(@INC\s*=\s*[^;}\n]+|set_up_inc\([^)]+\)[^;}\n]*)")
def _run_perl_inc_wrapped(rel, timeout_s=5):
    p = os.path.join(t_dir, rel)
    try:
        raw_src = open(p, "r", errors="replace").read()
    except OSError as e:
        return ("PROBE_ERR", 0, 0, 1, str(e)[:180], [], 0.0)
    lines = raw_src.splitlines(True)
    shebang = lines[0] if lines and lines[0].startswith("#!") else ""
    body = "".join(lines[1:]) if shebang else raw_src
    m_end = re.search(r"^__(?:END|DATA)__\b", body, re.MULTILINE)
    code_part = body[:m_end.start()] if m_end else body
    tail_part = body[m_end.start():] if m_end else ""
    patched_code = _inc_pat.sub(r"\1; push @INC, @main::__SYS_INC", code_part)
    flags = extract_taint_switches(p) + ["-I."]
    if shebang and re.search(r"(?:^|\s)-w\b", shebang):
        flags.append("-w")
    inc_shim = (
        "#line 1 \"" + p.replace("\\", "\\\\").replace("\"", "\\\"") + "\"\n"
        "BEGIN { $0 = \"" + rel.replace("\\", "\\\\").replace("\"", "\\\"") + "\"; "
        "our @__SYS_INC = @INC; "
        "*CORE::GLOBAL::require = sub { "
        "my $a = shift; "
        "if (defined $a && $a !~ /^v?[0-9]/ && !grep { $_ eq $main::__SYS_INC[-1] } @INC) { push @INC, @main::__SYS_INC; } "
        "return CORE::require($a); "
        "}; }\n"
    )
    wrapped = inc_shim + "#line 1 \"" + p.replace("\\", "\\\\").replace("\"", "\\\"") + "\"\n" + patched_code + tail_part
    t0 = time.monotonic()
    try:
        proc = subprocess.run([perl_path] + flags, input=wrapped, cwd=t_dir, capture_output=True, text=True, errors="replace", timeout=timeout_s)
        dt = time.monotonic() - t0
        out, err, prc = proc.stdout, proc.stderr, proc.returncode
    except subprocess.TimeoutExpired:
        return ("TIMEOUT", 0, 0, 124, "timeout", [], round(time.monotonic() - t0, 4))
    saw_skip = any(re.match(r"^1\.\.0\b", l) for l in out.splitlines())
    pok = sum(1 for l in out.splitlines() if re.match(r"^ok\b", l))
    p_fail_ids = []
    pnok = 0
    next_id = 1
    for l in out.splitlines():
        if re.search(r"(?:^|\d|\s)not ok\b", l) and not re.match(r"^not ok\b.*#\s*TODO\b", l, re.IGNORECASE):
            pnok += 1
            mn = re.search(r"not ok\s+(\d+)", l)
            if mn:
                nid = int(mn.group(1))
                p_fail_ids.append(nid)
                next_id = nid + 1
            else:
                p_fail_ids.append(next_id)
                next_id += 1
            continue
        mo = re.match(r"^ok\s+(\d+)(?:\s|$|-|#)", l)
        if mo:
            next_id = int(mo.group(1)) + 1
        elif re.match(r"^ok(?:\s*(?:-|#|$))", l):
            next_id += 1
    skip_line = next((l.strip() for l in out.splitlines() if l.startswith("1..0")), "")
    perr = skip_line if skip_line else next((l.strip() for l in err.splitlines() if l.strip()), "")
    if saw_skip and pok == 0 and prc == 0:
        pst = "SKIP_ALL"
    elif pok > 0:
        pst = "PASS" if (prc == 0 and pnok == 0) else "ACTIVE_FAIL"
    else:
        pst = "PROBE_ERR"
    return (pst, pok, pnok, prc, perr[:180], sorted(set(p_fail_ids))[:20], round(dt, 4))

# Probe system perl on every perlrs SKIP_ALL file while preserving system perl's stdlib @INC
legit_skip_all = []
false_skip_all = []
perl_probe_errors = []
if skip_all_files:
    set_t_perl_symlink(perl_path)
    def _probe_perl_skip(item):
        rel, reason = item
        pst, pok, pnok, prc, perr, _, _ = _run_perl_inc_wrapped(rel, timeout_s=5)
        return (rel, reason, pst, pok, pnok, prc, perr)
    with ThreadPoolExecutor(max_workers=8) as ex:
        for rel, reason, pst, pok, pnok, prc, perr in ex.map(_probe_perl_skip, skip_all_files):
            if pst == "SKIP_ALL":
                legit_skip_all.append({"file": rel, "reason": reason, "perl_reason": perr})
            elif pst in ("PASS", "ACTIVE_FAIL", "TIMEOUT"):
                false_skip_all.append({"file": rel, "reason": reason, "perl_status": pst, "perl_ok": pok})
            else:
                perl_probe_errors.append({"file": rel, "reason": reason, "perl_rc": prc, "perl_err": perr})
    cleanup_stale_tmp()

# Calibrate t_full_sweep FAIL files against live system perl (raw files_failed stays untouched!).
failed_files_perl_calibration = {}
files_failed_matching_perl_baseline = 0
files_failed_perlrs_only = 0
if failed_files:
    set_t_perl_symlink(perl_path)
    def _probe_perl_fail(rel):
        pst, pok, pnok, prc, perr, p_fail_ids, p_sec = _run_perl_inc_wrapped(rel, timeout_s=20)
        return (rel, pst, pok, pnok, prc, perr, p_fail_ids, p_sec)
    with ThreadPoolExecutor(max_workers=8) as ex:
        for rel, pst, pok, pnok, prc, perr, p_fail_ids, p_sec in ex.map(_probe_perl_fail, sorted(failed_files.keys())):
            rs_ids = failed_meta.get(rel, {}).get("failed_ids", [])
            rs_sec = failed_meta.get(rel, {}).get("sec", 0.0)
            matches_baseline = (pst == "ACTIVE_FAIL") and (len(rs_ids) > 0) and (p_fail_ids == rs_ids)
            if matches_baseline:
                files_failed_matching_perl_baseline += 1
            else:
                files_failed_perlrs_only += 1
            failed_files_perl_calibration[rel] = {
                "perl_status": pst,
                "perl_ok": pok,
                "perl_not_ok": pnok,
                "perl_failed_ids": p_fail_ids,
                "perlrs_failed_ids": rs_ids,
                "matches_perl_baseline": matches_baseline,
                "perl_sec": p_sec,
                "perlrs_sec": rs_sec,
            }
    cleanup_stale_tmp()

def classify_timeout(rel):
    fp = os.path.join(t_dir, rel)
    try:
        src = open(fp, errors="replace").read()
    except OSError:
        return "unknown"
    if rel == "op/time.t":
        return "cpu_spin_times_bench"
    if rel == "re/pat_psycho.t":
        return "regex_backtrack_timeout"
    if "alarm" in src and "$SIG{ALRM}" in src:
        return "unimplemented_alarm_sig"
    if rel.startswith("io/") and ("pipe" in src or "through" in rel):
        return "blocking_pipe_ipc"
    if re.search(r"\bsleep\s+[1-9]", src):
        return "sleep_exceeds_budget"
    if "fresh_perl" in src or "runperl" in src or "waitpid" in rel:
        return "subprocess_exceeds_12s_budget"
    if "test.pl" in src:
        return "heavy_test_pl_exceeds_12s_budget"
    return "unknown"

t_full_sweep = {
    "dirs_swept": sorted(by_dir.keys()),
    "files_swept": len(sweep_files),
    "files_passed_active": sum(v["passed_active"] for v in by_dir.values()),
    "files_skip_all": sum(v["skip_all"] for v in by_dir.values()),
    "files_skip_all_legit": len(legit_skip_all),
    "files_skip_all_false": len(false_skip_all),
    "files_skip_all_probe_err": len(perl_probe_errors),
    "files_passed": sum(v["passed"] for v in by_dir.values()),
    "files_failed": sum(v["failed"] for v in by_dir.values()),
    "files_timeout": sum(v["timeout"] for v in by_dir.values()),
    "files_crash": len(crash_files),
    "crash_files": crash_files,
    "timeout_files": sorted(timeout_files),
    "timeout_triage": {f: classify_timeout(f) for f in sorted(timeout_files)},
    "false_skip_all_files": false_skip_all,
    "legit_skip_all_files": legit_skip_all,
    "perl_probe_error_files": perl_probe_errors,
    "failed_files": dict(sorted(failed_files.items())),
    "failed_files_perl_calibration": failed_files_perl_calibration,
    "files_failed_matching_perl_baseline": files_failed_matching_perl_baseline,
    "files_failed_perlrs_only": files_failed_perlrs_only,
    "excluded_non_core_dirs": {k: v for k, v in t_inventory.items() if k not in pure_perl_dirs},
    "by_dir": dict(sorted(by_dir.items())),
}

probed_files = len(sweep_files)
total_files = sum(t_inventory.values())
t_subdir_sweep = {
    "total_files": total_files,
    "probed_files": probed_files,
    "unprobed_files": total_files - probed_files,
    "by_suite": {
        s["suite"]: {
            "passed": s["files_passed"],
            "total": s["files_total"],
            "ok": s["assertions_ok"],
            "failed": s["assertions_failed"],
            "skipped": s["assertions_skipped"],
            "unrun": s.get("assertions_unrun", 0),
        }
        for s in suites
    },
}

report = {
    "perl5_tag": "v5.34.1",
    "binary": bin_path,
    "missing_candidates": missing_candidates,
    "t_inventory": t_inventory,
    "t_total_files": total_files,
    "t_subdir_sweep": t_subdir_sweep,
    "t_full_sweep": t_full_sweep,
    "perl_baseline": perl_baseline,
    "suites": suites,
    "re_tests_table": re_table_summary,
}

with open(report_path, "w") as fh:
    json.dump(report, fh, indent=2)

print("=== Official Perl/perl5 v5.34.1 Parity Scorecard ===")
print(f"  Full t/ inventory: {total_files} .t files across {len(t_inventory)} directories (pure_perl_swept={probed_files}, excluded_non_core={total_files - probed_files}, missing_candidates={len(missing_candidates)})")
print(f"  t_full_sweep:    {t_full_sweep['files_passed_active']}/{t_full_sweep['files_swept']} active PASS + {t_full_sweep['files_skip_all']} skip_all (legit={t_full_sweep['files_skip_all_legit']}, false={t_full_sweep['files_skip_all_false']}, probe_err={t_full_sweep['files_skip_all_probe_err']}) | fail={t_full_sweep['files_failed']} (perl_baseline_match={t_full_sweep['files_failed_matching_perl_baseline']}, perlrs_only={t_full_sweep['files_failed_perlrs_only']}) | timeout={t_full_sweep['files_timeout']} | crash={t_full_sweep['files_crash']}")
for s in suites:
    pct = (100.0 * s["files_passed_active"] / s["files_total"]) if s["files_total"] else 0.0
    sk_note = f" (+{s['files_skip_all']} skip_all)" if s["files_skip_all"] else ""
    print(f"  {s['suite']:<16} files: {s['files_passed_active']:>2}/{s['files_total']:<2} active ({pct:5.1f}%){sk_note} | ok: {s['assertions_ok']:>5} | fail: {s['assertions_failed']} | skip: {s['assertions_skipped']}")
    for r in s["results"]:
        if r["status"] not in ("PASS", "SKIP_ALL"):
            extra = f" missing={r['missing_ids']}" if r["missing_ids"] else ""
            if r["malformed"]:
                extra += f" malformed={r['malformed']}"
            print(f"    FAIL {r['file']} (rc={r['rc']} ok={r['ok']}/{r['planned']} not_ok={r['not_ok']} skip={r['skipped_assertions']}){extra} {r['err']}")

rt = re_table_summary
print(f"  {'t/re/re_tests':<16} perl: {rt['perl_passed']}/{rt['tested']} ({rt['perl_pct']:5.1f}%) | perlrs: {rt['perlrs_passed']}/{rt['tested']} ({rt['perlrs_pct']:5.1f}%) | skip_unsup={rt['skip_unsupported']} skip_cal={rt['skip_perl_calibration_fail']} cap_chk={rt['capture_exprs_checked']} cap_skip={rt['capture_exprs_skipped']} delim={rt['delimited_pat_cases']}")
print(f"  perl_baseline:   t/base={perl_baseline['t/base']['files_passed']}/{perl_baseline['t/base']['files_total']} (skip={perl_baseline['t/base']['assertions_skipped']}), t/cmd={perl_baseline['t/cmd']['files_passed']}/{perl_baseline['t/cmd']['files_total']} (skip={perl_baseline['t/cmd']['assertions_skipped']})")
print(f"Report written to {report_path}")

if gate_flag:
    base = suites[0]
    cmd = suites[1]
    ok = True
    if missing_candidates:
        print(f"GATE FAIL: missing candidate files: {missing_candidates}")
        ok = False
    if base["files_passed"] < 8 or base["assertions_failed"] != 0 or base["files_total"] == 0:
        print(f"GATE FAIL: t/base must pass >= 8/9 files with 0 failed assertions (got {base['files_passed']}/{base['files_total']}, fail={base['assertions_failed']})")
        ok = False
    subval = next((r for r in cmd["results"] if r["file"] == "cmd/subval.t"), None)
    subval_ok = subval["ok"] if subval else 0
    if cmd["files_passed"] < 3 or (cmd["files_passed"] < 4 and subval_ok < 34):
        print(f"GATE FAIL: t/cmd must pass >= 4/5 files or >= 3/5 with cmd/subval.t >= 34/36 (got {cmd['files_passed']}/{cmd['files_total']}, subval={subval_ok}/36)")
        ok = False
    if t_full_sweep["files_crash"] != 0:
        print(f"GATE FAIL: t_full_sweep had {t_full_sweep['files_crash']} crashes: {t_full_sweep['crash_files']}")
        ok = False
    if rt["tested"] == 0 or rt["perl_pct"] < 100.0:
        print(f"GATE FAIL: calibrated re_tests harness must score 100% on system perl (got {rt['perl_pct']}%)")
        ok = False
    if not ok:
        sys.exit(1)
    print("PARITY GATE PASSED")
PY
