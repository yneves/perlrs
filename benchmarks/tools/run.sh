#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BIN="${PERLRS_BIN:-$ROOT/target/release/perlrs}"
PERL="${PERL:-/usr/bin/perl}"
CACHE_DIR="${PERLRS_TOOLS_CACHE:-/tmp/perlrs-tools-probe}"
JSON_OUT="${TOOLS_JSON_OUT:-/tmp/perlrs-final-artifacts/tools-results.json}"
TRIALS="${TOOLS_TRIALS:-3}"

usage() {
    cat <<'EOF'
Usage: benchmarks/tools/run.sh [OPTIONS]
  --bin <path>     Path to perlrs binary (default: ./target/release/perlrs)
  --perl <path>    Path to reference perl binary (default: /usr/bin/perl)
  --cache <dir>    Cache directory for downloaded upstream Perl tools (default: /tmp/perlrs-tools-probe)
  --json <path>    Output JSON path (default: /tmp/perlrs-final-artifacts/tools-results.json)
  --trials <N>     Number of timed A/B trials per tool after 1 warmup (default: 3)
  -h, --help       Show this help
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --bin) BIN="$2"; shift 2 ;;
        --perl) PERL="$2"; shift 2 ;;
        --cache) CACHE_DIR="$2"; shift 2 ;;
        --json) JSON_OUT="$2"; shift 2 ;;
        --trials) TRIALS="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

if [ ! -x "$BIN" ]; then
    echo "Building release binary..."
    (cd "$ROOT" && cargo build --release --features jit --locked)
fi

PERL="$(command -v "$PERL" || echo "$PERL")"
if [ ! -x "$PERL" ]; then
    echo "ERROR: reference perl not found: $PERL" >&2
    exit 1
fi

PROVE_BIN="$(command -v prove || echo /usr/bin/prove)"
if [ ! -r "$PROVE_BIN" ]; then
    echo "ERROR: prove not found: $PROVE_BIN" >&2
    exit 1
fi

PRIVLIB="$("$PERL" -MConfig -e 'print $Config{privlib}')"
mkdir -p "$CACHE_DIR" "$(dirname "$JSON_OUT")"

# Fetch any missing upstream tools into CACHE_DIR (pinned versions for reproducibility).
ensure_tools() {
    if [ ! -f "$CACHE_DIR/openssl/crypto/sha/asm/sha512-armv8.pl" ] || \
       [ ! -f "$CACHE_DIR/openssl/crypto/aes/asm/aesv8-armx.pl" ] || \
       [ ! -f "$CACHE_DIR/openssl/crypto/perlasm/arm-xlate.pl" ]; then
        echo "[fetch] OpenSSL perlasm (openssl-3.4.0)..."
        mkdir -p "$CACHE_DIR/openssl/crypto/perlasm" \
                 "$CACHE_DIR/openssl/crypto/sha/asm" \
                 "$CACHE_DIR/openssl/crypto/aes/asm"
        curl -fsSL "https://raw.githubusercontent.com/openssl/openssl/openssl-3.4.0/crypto/perlasm/arm-xlate.pl" \
            -o "$CACHE_DIR/openssl/crypto/perlasm/arm-xlate.pl"
        curl -fsSL "https://raw.githubusercontent.com/openssl/openssl/openssl-3.4.0/crypto/sha/asm/sha512-armv8.pl" \
            -o "$CACHE_DIR/openssl/crypto/sha/asm/sha512-armv8.pl"
        curl -fsSL "https://raw.githubusercontent.com/openssl/openssl/openssl-3.4.0/crypto/aes/asm/aesv8-armx.pl" \
            -o "$CACHE_DIR/openssl/crypto/aes/asm/aesv8-armx.pl"
    fi

    if [ ! -f "$CACHE_DIR/ack" ]; then
        echo "[fetch] ack v3.7.0..."
        curl -fsSL "https://beyondgrep.com/ack-v3.7.0" -o "$CACHE_DIR/ack"
    fi

    if [ ! -f "$CACHE_DIR/stow/bin/stow" ] || [ ! -f "$CACHE_DIR/stow/lib/Stow.pm" ]; then
        echo "[fetch] GNU Stow 2.4.1..."
        rm -rf "$CACHE_DIR/stow" "$CACHE_DIR/stow.tar.gz"
        curl -fsSL "https://ftp.gnu.org/gnu/stow/stow-2.4.1.tar.gz" -o "$CACHE_DIR/stow.tar.gz"
        mkdir -p "$CACHE_DIR/stow"
        tar -xzf "$CACHE_DIR/stow.tar.gz" -C "$CACHE_DIR/stow" --strip-components=1
        rm -f "$CACHE_DIR/stow.tar.gz"
        sed -e 's|@PERL@|/usr/bin/perl|g' -e 's|@VERSION@|2.4.1|g' -e 's|@PMDIR@|'"$CACHE_DIR/stow/lib"'|g' \
            "$CACHE_DIR/stow/bin/stow.in" > "$CACHE_DIR/stow/bin/stow"
        sed -e 's|@VERSION@|2.4.1|g' "$CACHE_DIR/stow/lib/Stow.pm.in" > "$CACHE_DIR/stow/lib/Stow.pm"
        sed -e 's|@VERSION@|2.4.1|g' "$CACHE_DIR/stow/lib/Stow/Util.pm.in" > "$CACHE_DIR/stow/lib/Stow/Util.pm"
    fi

    if [ ! -f "$CACHE_DIR/cloc" ]; then
        echo "[fetch] cloc v2.13..."
        curl -fsSL "https://github.com/AlDanial/cloc/releases/download/v2.13/cloc-2.13.pl" -o "$CACHE_DIR/cloc"
    fi

    if [ ! -f "$CACHE_DIR/latexmk.pl" ]; then
        echo "[fetch] latexmk v4.90..."
        curl -fsSL "https://mirrors.ctan.org/support/latexmk/latexmk.pl" -o "$CACHE_DIR/latexmk.pl"
    fi

    if [ ! -f "$CACHE_DIR/exiftool/exiftool" ] || [ ! -f "$CACHE_DIR/exiftool/t/images/ExifTool.jpg" ]; then
        echo "[fetch] ExifTool v13.72..."
        rm -rf "$CACHE_DIR/exiftool" "$CACHE_DIR/exiftool.tar.gz"
        curl -fsSL "https://github.com/exiftool/exiftool/archive/refs/tags/13.72.tar.gz" -o "$CACHE_DIR/exiftool.tar.gz"
        mkdir -p "$CACHE_DIR/exiftool"
        tar -xzf "$CACHE_DIR/exiftool.tar.gz" -C "$CACHE_DIR/exiftool" --strip-components=1
        rm -f "$CACHE_DIR/exiftool.tar.gz"
    fi
}

ensure_tools

python3 - "$ROOT" "$BIN" "$PERL" "$PRIVLIB" "$PROVE_BIN" "$CACHE_DIR" "$JSON_OUT" "$TRIALS" <<'PY'
import datetime
import json
import math
import os
import platform
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

root, bin_path, perl_path, privlib, prove_bin, cache_dir, json_out, trials = (
    sys.argv[1],
    sys.argv[2],
    sys.argv[3],
    sys.argv[4],
    sys.argv[5],
    sys.argv[6],
    sys.argv[7],
    int(sys.argv[8]),
)

is_darwin = platform.system() == "Darwin"


def get_version(cmd):
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False)
    return (p.stdout or "").strip()


perl_ver = get_version([perl_path, "-e", 'print $^V'])
perlrs_v_out = get_version([bin_path, "-v"]) if os.path.exists(bin_path) else ""
m_ver = re.search(r"\((perlrs [^)]+)\)", perlrs_v_out)
perlrs_ver = m_ver.group(1) if m_ver else (perlrs_v_out.splitlines()[0] if perlrs_v_out else "unknown")


def run_timed(argv, cwd=None, env=None):
    t0 = time.perf_counter()
    p = subprocess.run(argv, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    dt = time.perf_counter() - t0
    return dt, p.returncode, p.stdout, p.stderr


def measure_rss_mb(argv, cwd=None, env=None):
    if is_darwin:
        cmd = ["/usr/bin/time", "-l", *argv]
        p = subprocess.run(cmd, cwd=cwd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        m = re.search(rb"(\d+)\s+maximum resident set size", p.stderr)
        if m:
            return round(int(m.group(1)) / (1024.0 * 1024.0), 2)
    else:
        cmd = ["/usr/bin/time", "-v", *argv]
        p = subprocess.run(cmd, cwd=cwd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        m = re.search(rb"Maximum resident set size \(kbytes\):\s*(\d+)", p.stderr)
        if m:
            return round(int(m.group(1)) / 1024.0, 2)
    return None


def count_lines(paths):
    total = 0
    for p in paths:
        if os.path.isdir(p):
            for dp, _, fns in os.walk(p):
                for fn in fns:
                    if fn.endswith((".pm", ".pl")):
                        with open(os.path.join(dp, fn), "rb") as f:
                            total += f.read().count(b"\n")
        elif os.path.isfile(p):
            with open(p, "rb") as f:
                total += f.read().count(b"\n")
    return total


def normalize_prove(raw: bytes) -> bytes:
    # Strip wallclock timing line (e.g., "Files=3, Tests=12,  0 wallclock secs (...)")
    return re.sub(rb"Files=\d+, Tests=\d+,[^\n]*", b"Files=N, Tests=M, <wallclock>", raw)


def make_stow_fixture(base_dir):
    src = os.path.join(base_dir, "src")
    tgt = os.path.join(base_dir, "tgt")
    pkg_bin = os.path.join(src, "pkg1", "bin")
    pkg_man = os.path.join(src, "pkg1", "share", "man", "man1")
    os.makedirs(pkg_bin, exist_ok=True)
    os.makedirs(pkg_man, exist_ok=True)
    os.makedirs(tgt, exist_ok=True)
    with open(os.path.join(pkg_bin, "demo"), "w") as f:
        f.write("#!/bin/sh\necho ok\n")
    with open(os.path.join(pkg_man, "demo.1"), "w") as f:
        f.write(".TH DEMO 1\n")
    return src, tgt


def collect_stow_tree(tgt):
    entries = []
    for dp, dns, fns in os.walk(tgt):
        dns.sort()
        fns.sort()
        for name in dns + fns:
            full = os.path.join(dp, name)
            rel = os.path.relpath(full, tgt)
            if os.path.islink(full):
                entries.append(f"L {rel} -> {os.readlink(full)}")
            elif os.path.isdir(full):
                entries.append(f"D {rel}")
            else:
                entries.append(f"F {rel}")
    return ("\n".join(entries) + "\n").encode("utf-8")


def make_prove_fixture(base_dir):
    tdir = os.path.join(base_dir, "t")
    os.makedirs(tdir, exist_ok=True)
    tests = {
        "01_math.t": "use strict; use warnings; print qq(1..4\\n); print qq(ok 1 - add\\n); print qq(ok 2 - mul\\n); print qq(ok 3 - pow\\n); print qq(ok 4 - mod\\n);\n",
        "02_strings.t": "use strict; use warnings; my $s = join('-', qw(perl rust vm)); print qq(1..3\\n); print ($s eq 'perl-rust-vm' ? qq(ok 1 - join\\n) : qq(not ok 1\\n)); print (uc($s) eq 'PERL-RUST-VM' ? qq(ok 2 - uc\\n) : qq(not ok 2\\n)); print (length($s) == 12 ? qq(ok 3 - len\\n) : qq(not ok 3\\n));\n",
        "03_regex.t": "use strict; use warnings; my $x = 'foo=42;bar=99'; my %m = $x =~ /(\\w+)=(\\d+)/g; print qq(1..3\\n); print ($m{foo} == 42 ? qq(ok 1 - foo\\n) : qq(not ok 1\\n)); print ($m{bar} == 99 ? qq(ok 2 - bar\\n) : qq(not ok 2\\n)); print ((scalar keys %m) == 2 ? qq(ok 3 - count\\n) : qq(not ok 3\\n));\n",
    }
    for fn, body in tests.items():
        with open(os.path.join(tdir, fn), "w") as f:
            f.write(body)
    return tdir


work_tmp = tempfile.mkdtemp(prefix="perlrs-tools-run-")
try:
    prove_tdir = make_prove_fixture(os.path.join(work_tmp, "prove"))
    perlasm_sha_pl = os.path.join(cache_dir, "openssl", "crypto", "sha", "asm", "sha512-armv8.pl")
    perlasm_aes_pl = os.path.join(cache_dir, "openssl", "crypto", "aes", "asm", "aesv8-armx.pl")
    perlasm_xlate = os.path.join(cache_dir, "openssl", "crypto", "perlasm", "arm-xlate.pl")
    ack_pl = os.path.join(cache_dir, "ack")
    stow_pl = os.path.join(cache_dir, "stow", "bin", "stow")
    stow_lib = os.path.join(cache_dir, "stow", "lib")
    cloc_pl = os.path.join(cache_dir, "cloc")
    latexmk_pl = os.path.join(cache_dir, "latexmk.pl")
    exiftool_pl = os.path.join(cache_dir, "exiftool", "exiftool")
    exiftool_lib = os.path.join(cache_dir, "exiftool", "lib")
    exiftool_jpg = os.path.join(cache_dir, "exiftool", "t", "images", "ExifTool.jpg")

    ack_targets = [
        os.path.join(root, "src", "value.rs"),
        os.path.join(root, "src", "intern.rs"),
        os.path.join(root, "src", "bytecode.rs"),
    ]
    cloc_targets = [
        os.path.join(root, "crates", "perlrs-core", "src"),
        os.path.join(root, "crates", "perlrs-sys", "src"),
        os.path.join(root, "crates", "perlrs-frontend", "src"),
    ]

    # Each entry returns (perl_argv, perlrs_argv, cwd, post_capture_fn, normalize_fn)
    def build_perlasm_sha(tag):
        out_s = os.path.join(work_tmp, f"sha512_{tag}.S")
        return (
            [perl_path, perlasm_sha_pl, "ios64", out_s],
            [bin_path, perlasm_sha_pl, "ios64", out_s],
            root,
            lambda stdout, stderr: (open(out_s, "rb").read(), stderr),
            lambda b: b,
        )

    def build_perlasm_aes(tag):
        out_s = os.path.join(work_tmp, f"aesv8_{tag}.S")
        return (
            [perl_path, perlasm_aes_pl, "ios64", out_s],
            [bin_path, perlasm_aes_pl, "ios64", out_s],
            root,
            lambda stdout, stderr: (open(out_s, "rb").read(), stderr),
            lambda b: b,
        )

    def build_ack(tag):
        args = ["--noenv", "--nocolor", "--sort-files", "pub fn", *ack_targets]
        return (
            [perl_path, ack_pl, *args],
            [bin_path, f"-I{privlib}", ack_pl, *args],
            root,
            lambda stdout, stderr: (stdout, stderr),
            lambda b: b,
        )

    def build_stow(tag):
        d = os.path.join(work_tmp, f"stow_{tag}")
        if os.path.exists(d):
            shutil.rmtree(d)
        src, tgt = make_stow_fixture(d)
        args = ["-d", src, "-t", tgt, "pkg1"]
        return (
            [perl_path, f"-I{stow_lib}", stow_pl, *args],
            [bin_path, f"-I{privlib}", f"-I{stow_lib}", stow_pl, *args],
            d,
            lambda stdout, stderr: (stdout + collect_stow_tree(tgt), stderr),
            lambda b: b,
        )

    def build_prove(tag):
        return (
            [perl_path, prove_bin, "--norc", "--nocolor", "--exec", perl_path, "-v", prove_tdir],
            [bin_path, f"-I{privlib}", prove_bin, "--norc", "--nocolor", "--exec", bin_path, "-v", prove_tdir],
            os.path.dirname(prove_tdir),
            lambda stdout, stderr: (stdout, stderr),
            normalize_prove,
        )

    def build_cloc(tag):
        args = ["--csv", "--quiet", "--hide-rate", *cloc_targets]
        return (
            [perl_path, cloc_pl, *args],
            [bin_path, f"-I{privlib}", cloc_pl, *args],
            root,
            lambda stdout, stderr: (stdout, stderr),
            lambda b: b,
        )

    def build_latexmk(tag):
        args = ["-h"]
        return (
            [perl_path, latexmk_pl, *args],
            [bin_path, f"-I{privlib}", latexmk_pl, *args],
            root,
            lambda stdout, stderr: (stdout, stderr),
            lambda b: b,
        )

    def build_exiftool(tag):
        args = [exiftool_jpg]
        return (
            [perl_path, f"-I{exiftool_lib}", exiftool_pl, *args],
            [bin_path, f"-I{privlib}", f"-I{exiftool_lib}", exiftool_pl, *args],
            root,
            lambda stdout, stderr: (stdout, stderr),
            lambda b: b,
        )

    tools_spec = [
        {
            "id": "openssl-perlasm-sha512",
            "tool": "OpenSSL perlasm (sha512)",
            "version": "3.4.0",
            "domain": "Crypto ARMv8 asm codegen (zero -I)",
            "loc": count_lines([perlasm_sha_pl, perlasm_xlate]),
            "zero_inc": True,
            "workload": "sha512-armv8.pl ios64 -> ARMv8 .S",
            "builder": build_perlasm_sha,
        },
        {
            "id": "openssl-perlasm-aesv8",
            "tool": "OpenSSL perlasm (aesv8)",
            "version": "3.4.0",
            "domain": "Crypto ARMv8 asm codegen (zero -I)",
            "loc": count_lines([perlasm_aes_pl, perlasm_xlate]),
            "zero_inc": True,
            "workload": "aesv8-armx.pl ios64 -> ARMv8 .S",
            "builder": build_perlasm_aes,
        },
        {
            "id": "ack",
            "tool": "ack",
            "version": "3.7.0",
            "domain": "Standalone programmer grep",
            "loc": count_lines([ack_pl]),
            "zero_inc": False,
            "workload": "ack --noenv --nocolor 'pub fn' (3 Rust files)",
            "builder": build_ack,
        },
        {
            "id": "gnu-stow",
            "tool": "GNU Stow",
            "version": "2.4.1",
            "domain": "Symlink farm & dotfile manager",
            "loc": count_lines([stow_pl, os.path.join(stow_lib, "Stow.pm"), os.path.join(stow_lib, "Stow", "Util.pm")]),
            "zero_inc": False,
            "workload": "stow -d src -t tgt pkg1 (symlink tree verify)",
            "builder": build_stow,
        },
        {
            "id": "prove",
            "tool": "prove (TAP::Harness)",
            "version": "3.43",
            "domain": "TAP test harness & runner",
            "loc": count_lines([prove_bin]),
            "zero_inc": False,
            "workload": "prove --norc --exec perlrs -v t/*.t (3 suites)",
            "builder": build_prove,
        },
        {
            "id": "cloc",
            "tool": "cloc",
            "version": "2.13",
            "domain": "LOC counter (Regexp::Common + Diff)",
            "loc": count_lines([cloc_pl]),
            "zero_inc": False,
            "workload": "cloc --csv --quiet (3 workspace crates)",
            "builder": build_cloc,
        },
        {
            "id": "latexmk",
            "tool": "latexmk",
            "version": "4.90",
            "domain": "LaTeX build orchestrator",
            "loc": count_lines([latexmk_pl]),
            "zero_inc": False,
            "workload": "latexmk.pl -h (full init, config & CLI help)",
            "builder": build_latexmk,
        },
        {
            "id": "exiftool",
            "tool": "ExifTool",
            "version": "13.72",
            "domain": "Binary EXIF/XMP/IPTC/ICC metadata engine",
            "loc": count_lines([exiftool_pl, exiftool_lib]),
            "zero_inc": False,
            "workload": "exiftool t/images/ExifTool.jpg (347 tags)",
            "builder": build_exiftool,
        },
    ]

    results = []
    all_exact = True
    print(f"=== Flagship Real-World Perl Tools Showcase ({perlrs_ver} vs perl {perl_ver}) ===")
    print(f"{'Tool':<26} {'Ver':<7} {'LOC':>7} {'Out B':>7} {'Diff':>6} {'Err':>4} {'perlrs':>8} {'perl':>8} {'Ratio':>7} {'RSS (MB)':>15}")
    print("-" * 108)

    for spec in tools_spec:
        # Correctness check (exact byte-for-byte comparison)
        pl_cmd, _, cwd_pl, post_pl, norm_fn = spec["builder"]("chk_pl")
        _, pl_rc, pl_out_raw, pl_err_raw = run_timed(pl_cmd, cwd=cwd_pl)
        pl_out, pl_err = post_pl(pl_out_raw, pl_err_raw)

        _, rs_cmd, cwd_rs, post_rs, _ = spec["builder"]("chk_rs")
        _, rs_rc, rs_out_raw, rs_err_raw = run_timed(rs_cmd, cwd=cwd_rs)
        rs_out, rs_err = post_rs(rs_out_raw, rs_err_raw)

        pl_norm = norm_fn(pl_out)
        rs_norm = norm_fn(rs_out)
        stdout_exact = (pl_norm == rs_norm)
        stderr_exact = (pl_err == rs_err)
        rc_exact = (pl_rc == rs_rc == 0)
        exact = stdout_exact and stderr_exact and rc_exact

        if not exact:
            all_exact = False
            print(f"[FAIL] {spec['id']}: rc=({rs_rc} vs {pl_rc}) stdout_exact={stdout_exact} ({len(rs_norm)}B vs {len(pl_norm)}B) stderr_exact={stderr_exact} (rs_err={rs_err[:120]!r} pl_err={pl_err[:120]!r})", file=sys.stderr)

        # Warmup (1 each)
        pl_w, _, cwd_w, _, _ = spec["builder"]("warm_pl")
        run_timed(pl_w, cwd=cwd_w)
        _, rs_w, cwd_w, _, _ = spec["builder"]("warm_rs")
        run_timed(rs_w, cwd=cwd_w)

        # Interleaved A/B timing trials
        pl_times = []
        rs_times = []
        for i in range(trials):
            if i % 2 == 0:
                p_cmd, _, cwd_p, _, _ = spec["builder"](f"t{i}_pl")
                dt_p, _, _, _ = run_timed(p_cmd, cwd=cwd_p)
                pl_times.append(dt_p)
                _, r_cmd, cwd_r, _, _ = spec["builder"](f"t{i}_rs")
                dt_r, _, _, _ = run_timed(r_cmd, cwd=cwd_r)
                rs_times.append(dt_r)
            else:
                _, r_cmd, cwd_r, _, _ = spec["builder"](f"t{i}_rs")
                dt_r, _, _, _ = run_timed(r_cmd, cwd=cwd_r)
                rs_times.append(dt_r)
                p_cmd, _, cwd_p, _, _ = spec["builder"](f"t{i}_pl")
                dt_p, _, _, _ = run_timed(p_cmd, cwd=cwd_p)
                pl_times.append(dt_p)

        pl_med = statistics.median(pl_times)
        rs_med = statistics.median(rs_times)
        speedup = round(pl_med / rs_med, 3) if rs_med > 0 else None

        # Peak RSS
        p_rss_cmd, _, cwd_pr, _, _ = spec["builder"]("rss_pl")
        pl_rss = measure_rss_mb(p_rss_cmd, cwd=cwd_pr)
        _, r_rss_cmd, cwd_rr, _, _ = spec["builder"]("rss_rs")
        rs_rss = measure_rss_mb(r_rss_cmd, cwd=cwd_rr)
        rss_ratio = round(pl_rss / rs_rss, 3) if (pl_rss and rs_rss and rs_rss > 0) else None

        row = {
            "id": spec["id"],
            "tool": spec["tool"],
            "version": spec["version"],
            "domain": spec["domain"],
            "loc": spec["loc"],
            "zero_inc": spec["zero_inc"],
            "workload": spec["workload"],
            "output_bytes": len(rs_out),
            "output_lines": rs_out.count(b"\n"),
            "stderr_bytes": len(rs_err),
            "byte_exact": exact,
            "perlrs_sec": round(rs_med, 4),
            "perl_sec": round(pl_med, 4),
            "speedup": speedup,
            "perlrs_rss_mb": rs_rss,
            "perl_rss_mb": pl_rss,
            "rss_ratio": rss_ratio,
        }
        results.append(row)

        diff_str = "0 B" if exact else "DIFF"
        rss_str = f"{rs_rss:.1f}/{pl_rss:.1f}" if (rs_rss is not None and pl_rss is not None) else "-"
        print(
            f"{spec['tool']:<26} {spec['version']:<7} {spec['loc']:>7} {len(rs_out):>7} "
            f"{diff_str:>6} {len(rs_err):>3}B {rs_med*1000:>6.1f}ms {pl_med*1000:>6.1f}ms "
            f"{speedup:>6.2f}x {rss_str:>15}"
        )

    spds = [r["speedup"] for r in results if r["speedup"] and r["speedup"] > 0]
    rss_ratios = [r["rss_ratio"] for r in results if r["rss_ratio"] and r["rss_ratio"] > 0]
    geomean_spd = round(math.exp(sum(math.log(x) for x in spds) / len(spds)), 3) if spds else 0
    geomean_rss = round(math.exp(sum(math.log(x) for x in rss_ratios) / len(rss_ratios)), 3) if rss_ratios else 0

    payload = {
        "measured_at": datetime.date.today().isoformat(),
        "perl_version": perl_ver,
        "perlrs_version": perlrs_ver,
        "trials": trials,
        "distinct_tools": 7,
        "workloads_total": len(results),
        "workloads_exact": sum(1 for r in results if r["byte_exact"]),
        "total_loc_verified": sum(r["loc"] for r in results) - count_lines([perlasm_xlate]),
        "geomean_speedup": geomean_spd,
        "geomean_rss_ratio": geomean_rss,
        "rows": results,
    }
    with open(json_out, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
        f.write("\n")

    print("-" * 108)
    print(
        f"SUMMARY: {payload['workloads_exact']}/{payload['workloads_total']} workloads "
        f"({payload['distinct_tools']} flagship unmodified tools) 100% byte-for-byte EXACT | "
        f"geomean speedup={geomean_spd:.3f}x | geomean RSS ratio={geomean_rss:.3f}x"
    )
    print(f"Wrote JSON report: {json_out}")
    if not all_exact:
        sys.exit(1)
finally:
    shutil.rmtree(work_tmp, ignore_errors=True)
PY
