#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$ROOT/target/release/perlrs"
PERL="${PERL:-perl}"
ASSERT_2X=0
JSON_OUT="${BENCH_JSON:-/tmp/converge-perlrs-2x/bench-results.json}"

for arg in "$@"; do
    case "$arg" in
        --assert-2x) ASSERT_2X=1 ;;
        *) BIN="$arg" ;;
    esac
done

if [ ! -x "$BIN" ]; then
    echo "Building release binary..."
    (cd "$ROOT" && cargo build --release)
fi

mkdir -p "$(dirname "$JSON_OUT")"

TMP_LOG=$(mktemp)
TMP_CSV=$(mktemp)
trap 'rm -f "$TMP_LOG" "$TMP_CSV"' EXIT
seq 1 200000 | awk '{print "user"$1%500" "$1" ok"}' > "$TMP_LOG"
seq 1 200000 | awk '{print "user"$1%500","$1",ok"}' > "$TMP_CSV"

python3 - "$BIN" "$PERL" "$TMP_LOG" "$TMP_CSV" "$JSON_OUT" "$ASSERT_2X" <<'PY'
import json
import re
import subprocess
import sys
import time

bin_path, perl_path, tmp_log, tmp_csv, json_out, assert_2x = (
    sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], int(sys.argv[6])
)

perl_ver = subprocess.check_output([perl_path, "-e", "print $^V"], text=True).strip()

benchmarks = [
    (
        "numeric_loop",
        "1. Numeric loop (sum 1..20M)",
        ["-e", 'my $s = 0; for (my $i = 1; $i <= 20000000; $i++) { $s += $i } print "$s\\n"'],
    ),
    (
        "hash_freq",
        "2. Hash word frequency (1M inserts, 5k keys)",
        ["-e", 'my %h; for my $i (1..1000000) { $h{"k" . ($i % 5000)}++ } print scalar(keys %h), "\\n"'],
    ),
    (
        "regex_subst",
        "3. Regex s///g on ~15MB text",
        ["-e", 'my $s = ("the quick brown fox jumps over 12345 lazy dogs\\n") x 300000; my $c = ($s =~ s/\\b[a-z]{4}\\b/XXXX/g); print "$c\\n"'],
    ),
    (
        "oo_method_calls",
        "4. OO bless + 2M method calls",
        ["-e", 'package C; sub new { bless { n => $_[1] }, $_[0] } sub inc { $_[0]->{n}++ } package main; my $c = C->new(0); for (my $i = 0; $i < 2000000; $i++) { $c->inc() } print "$c->{n}\\n"'],
    ),
    (
        "log_oneliner",
        "5. Log one-liner (-n -a, 200k lines)",
        ["-n", "-a", "-e", '$s += $F[1]; END { print "$s\\n" }', tmp_log],
    ),
    (
        "cyclic_leak",
        "6. Cyclic graph memory leak test (400k cycles)",
        ["-e", 'for (my $i = 0; $i < 400000; $i++) { my $a = { x => "data" x 20 }; my $b = { y => $a }; $a->{z} = $b } print "done\\n"'],
    ),
    (
        "B2_kk_plus1",
        "7. Perturbed hash freq (kk +1 + temp $k, 500k)",
        ["-e", 'my %h; for (my $i = 0; $i < 500000; $i++) { my $k = "kk" . (($i % 5000) + 1); $h{$k}++ } print scalar(keys %h), "\\n"'],
    ),
    (
        "B4_add2_poly",
        "8. Perturbed OO (inc2 + add + get, 300k)",
        ["-e", 'package C; sub new { bless { n => $_[1] }, $_[0] } sub inc2 { $_[0]->{n} += 2 } sub add { $_[0]->{n} += $_[1] } sub get { $_[0]->{n} } package main; my $c = C->new(0); my $s = 0; for (my $i = 0; $i < 300000; $i++) { if ($i % 2 == 0) { $c->inc2() } else { $c->add(3) } $s += $c->get() } print "$s\\n"'],
    ),
    (
        "B5_cond_count",
        "9. Perturbed -n -a (if eq ok sum+count, 200k)",
        ["-n", "-a", "-e", 'if ($F[2] eq "ok") { $s += $F[1]; $c++ } END { print "$s:$c\\n" }', tmp_log],
    ),
    (
        "B6_3key_3node",
        "10. Perturbed cyclic (3-key 3-node ring, 250k)",
        ["-e", 'for (my $i = 0; $i < 250000; $i++) { my $a = { id => $i, tag => "a" }; my $b = { id => $i, tag => "b" }; my $c = { id => $i, tag => "c" }; $a->{next} = $b; $b->{next} = $c; $c->{next} = $a } print "done\\n"'],
    ),
    (
        "B2_long_interp",
        "11. Out-of-template hash (9B interp key, 300k)",
        ["-e", 'my %h; for (my $i = 0; $i < 300000; $i++) { my $m = $i % 5000; my $k = "longkey_$m"; $h{$k}++ } print scalar(keys %h), "\\n"'],
    ),
    (
        "B4_5class_poly",
        "12. Out-of-template OO (5-class poly, 300k)",
        ["-e", 'package A; sub new { bless { n => 0 }, $_[0] } sub inc { $_[0]->{n} += 1 } package B; sub new { bless { n => 0 }, $_[0] } sub inc { $_[0]->{n} += 2 } package C; sub new { bless { n => 0 }, $_[0] } sub inc { $_[0]->{n} += 3 } package D; sub new { bless { n => 0 }, $_[0] } sub inc { $_[0]->{n} += 4 } package E; sub new { bless { n => 0 }, $_[0] } sub inc { $_[0]->{n} += 5 } package main; my @o = (A->new, B->new, C->new, D->new, E->new); my $s = 0; for (my $i = 0; $i < 300000; $i++) { $s += $o[$i % 5]->inc() } print "$s\\n"'],
    ),
    (
        "B5_mul_cond",
        "13. Out-of-template -n -a (if eq ok *2, 200k)",
        ["-n", "-a", "-e", 'if ($F[2] eq "ok") { $s += $F[1] * 2; $c++ } END { print "$s:$c\\n" }', tmp_log],
    ),
    (
        "B6_arr_9ring",
        "14. Out-of-template cyclic (9-node array ring, 25k)",
        ["-e", 'for (my $i = 0; $i < 25000; $i++) { my $a0 = [$i]; my $a1 = [$i]; my $a2 = [$i]; my $a3 = [$i]; my $a4 = [$i]; my $a5 = [$i]; my $a6 = [$i]; my $a7 = [$i]; my $a8 = [$i]; $a0->[1] = $a1; $a1->[1] = $a2; $a2->[1] = $a3; $a3->[1] = $a4; $a4->[1] = $a5; $a5->[1] = $a6; $a6->[1] = $a7; $a7->[1] = $a8; $a8->[1] = $a0; } print "done\\n"'],
    ),
    (
        "B2_10B_concat",
        "15. General hash (10B concat key, 300k)",
        ["-e", 'my %h; for (my $i = 0; $i < 300000; $i++) { $h{"longkey12_" . ($i % 5000)}++ } print scalar(keys %h), "\\n"'],
    ),
    (
        "B2_10B_assign",
        "16. General hash (10B temp assign key, 300k)",
        ["-e", 'my %h; for (my $i = 0; $i < 300000; $i++) { my $k = "longkey12_" . ($i % 5000); $h{$k} = ($h{$k} || 0) + 1 } print scalar(keys %h), "\\n"'],
    ),
    (
        "B2_17B_key",
        "17. General hash (17B heap key, 300k)",
        ["-e", 'my %h; for (my $i = 0; $i < 300000; $i++) { $h{"very_long_key_12_" . ($i % 5000)}++ } print scalar(keys %h), "\\n"'],
    ),
    (
        "B2_for_step2",
        "18. General hash (for += 2 step, 600k)",
        ["-e", 'my %h; for (my $i = 0; $i < 600000; $i += 2) { $h{"k" . ($i % 5000)}++ } print scalar(keys %h), "\\n"'],
    ),
    (
        "B4_2stmt_method",
        "19. General OO (2-stmt leaf method, 500k)",
        ["-e", 'package C; sub new { bless { n => 0, c => 0 }, $_[0] } sub inc { $_[0]->{n}++; $_[0]->{c}++ } package main; my $c = C->new(); for (my $i = 0; $i < 500000; $i++) { $c->inc() } print "$c->{n}:$c->{c}\\n"'],
    ),
    (
        "B5_gt_100",
        "20. General -n -a (if $F[1] > 100, 200k)",
        ["-n", "-a", "-e", 'if ($F[1] > 100) { $s += $F[1] } END { print "$s\\n" }', tmp_log],
    ),
    (
        "B6_33node_ring",
        "21. General cyclic (33-node ring, 5k)",
        ["-e", 'for (my $i = 0; $i < 5000; $i++) { my @n = map { { id => $_ } } 0..32; for my $j (0..31) { $n[$j]->{next} = $n[$j+1] } $n[32]->{next} = $n[0] } print "done\\n"'],
    ),
    (
        "B4_method_self_var",
        "22. General OO (my ($self)=@_; inc, 500k)",
        ["-e", 'package C; sub new { bless { n => 0 }, $_[0] } sub inc { my ($self) = @_; $self->{n}++ } package main; my $c = C->new(); for (my $i = 0; $i < 500000; $i++) { $c->inc() } print "$c->{n}\\n"'],
    ),
    (
        "B4_method_shift",
        "23. General OO (my $self=shift; inc, 500k)",
        ["-e", 'package C; sub new { bless { n => 0 }, $_[0] } sub inc { my $self = shift; $self->{n}++ } package main; my $c = C->new(); for (my $i = 0; $i < 500000; $i++) { $c->inc() } print "$c->{n}\\n"'],
    ),
    (
        "B4_array_obj",
        "24. General OO (blessed array inc, 500k)",
        ["-e", 'package C; sub new { bless [0], $_[0] } sub inc { $_[0]->[0]++ } package main; my $c = C->new(); for (my $i = 0; $i < 500000; $i++) { $c->inc() } print "$c->[0]\\n"'],
    ),
    (
        "B4_method_helper",
        "25. General OO (method calls helper, 300k)",
        ["-e", 'package C; sub new { bless { n => 0 }, $_[0] } sub _bump { $_[0]->{n}++ } sub inc { $_[0]->_bump() } package main; my $c = C->new(); for (my $i = 0; $i < 300000; $i++) { $c->inc() } print "$c->{n}\\n"'],
    ),
    (
        "B5_F_comma",
        "26. General -n -a -F, (200k CSV lines)",
        ["-n", "-a", "-F,", "-e", '$s += $F[1] if $F[2] eq "ok"; END { print "$s\\n" }', tmp_csv],
    ),
    (
        "B5_hash_agg",
        "27. General -n -a ($h{$F[2]} += $F[1], 200k)",
        ["-n", "-a", "-e", '$h{$F[2]} += $F[1]; END { print "$h{ok}\\n" }', tmp_log],
    ),
    (
        "B5_regex_match",
        "28. General -n (if /ok/, 200k lines)",
        ["-n", "-e", '$c++ if /ok/; END { print "$c\\n" }', tmp_log],
    ),
    (
        "B2_two_part_key",
        "29. General hash (2-part concat key, 300k)",
        ["-e", 'my %h; for (my $i = 0; $i < 300000; $i++) { $h{($i % 100) . ":" . ($i % 50)}++ } print scalar(keys %h), "\\n"'],
    ),
    (
        "B2_neg_suffix_key",
        "30. General hash (signed suffix key, 300k)",
        ["-e", 'my %h; for (my $i = 0; $i < 300000; $i++) { $h{(($i % 5000) - 2500) . "_k"}++ } print scalar(keys %h), "\\n"'],
    ),
    (
        "B6_blessed_cycle",
        "31. General cyclic (blessed no-DESTROY, 200k)",
        ["-e", 'for (my $i = 0; $i < 200000; $i++) { my $a = bless {}, "Node"; my $b = bless {}, "Node"; $a->{n} = $b; $b->{n} = $a } print "done\\n"'],
    ),
    (
        "B6_doubly_linked",
        "32. General cyclic (doubly-linked 3-node, 100k)",
        ["-e", 'for (my $i = 0; $i < 100000; $i++) { my $a = {}; my $b = {}; my $c = {}; $a->{n} = $b; $b->{n} = $c; $c->{n} = $a; $a->{p} = $c; $b->{p} = $a; $c->{p} = $b } print "done\\n"'],
    ),
    (
        "B6_closure_cycle",
        "33. General cyclic (closure self-cycle, 100k)",
        ["-e", 'for (my $i = 0; $i < 100000; $i++) { my $f; $f = sub { $f } } print "done\\n"'],
    ),
    (
        "B2_nested_hash",
        "34. General hash (nested 2D %h, 300k)",
        ["-e", 'my %h; for (my $i = 0; $i < 300000; $i++) { $h{$i % 100}{$i % 50}++ } print scalar(keys %h), "\\n"'],
    ),
    (
        "B2_dyn_prefix_var",
        "35. General hash (dyn prefix $p.$i, 300k)",
        ["-e", 'my $p = "k_"; my %h; for (my $i = 0; $i < 300000; $i++) { $h{$p . ($i % 5000)}++ } print scalar(keys %h), "\\n"'],
    ),
    (
        "B4_self_x_add",
        "36. General OO (my($s,$x)=@_; add, 500k)",
        ["-e", 'package C; sub new { bless { n => 0 }, $_[0] } sub add { my ($s, $x) = @_; $s->{n} += $x } package main; my $o = C->new(); for (my $i = 0; $i < 500000; $i++) { $o->add(1) } print "$o->{n}\\n"'],
    ),
    (
        "B4_arr_self_shift_arg",
        "37. General OO (arr shift+arg, 500k)",
        ["-e", 'package A; sub new { bless [0], $_[0] } sub add { my $s = shift; my $x = shift; $s->[0] += $x } package main; my $o = A->new(); for (my $i = 0; $i < 500000; $i++) { $o->add(1) } print "$o->[0]\\n"'],
    ),
    (
        "B4_helper_with_arg",
        "38. General OO (helper w/ arg, 300k)",
        ["-e", 'package C; sub new { bless { n => 0 }, $_[0] } sub _add { $_[0]->{n} += $_[1] } sub add { $_[0]->_add($_[1]) } package main; my $o = C->new(); for (my $i = 0; $i < 300000; $i++) { $o->add(1) } print "$o->{n}\\n"'],
    ),
    (
        "B5_regex_capture",
        "39. General -n (if /(\\d+) ok/, 200k)",
        ["-n", "-e", '$s += $1 if /(\\d+) ok/; END { print "$s\\n" }', tmp_log],
    ),
    (
        "B5_unpack_F",
        "40. General -n -a (my($u,$v,$st)=@F, 200k)",
        ["-n", "-a", "-e", 'my ($u, $v, $st) = @F; $s += $v if $st eq "ok"; END { print "$s\\n" }', tmp_log],
    ),
    (
        "B6_hash_4key_nested_arr",
        "41. General cyclic (4-key+nested arr, 100k)",
        ["-e", 'for (my $i = 0; $i < 100000; $i++) { my $a = { k1 => 1, k2 => 2, arr => [1, 2] }; my $b = { k1 => 3, k2 => 4, arr => [3, 4] }; $a->{n} = $b; $b->{n} = $a } print "done\\n"'],
    ),
    (
        "B6_closure_hash_cycle",
        "42. General cyclic (closure<->hash, 100k)",
        ["-e", 'for (my $i = 0; $i < 100000; $i++) { my $h = {}; $h->{cb} = sub { $h } } print "done\\n"'],
    ),
    (
        "B2_exists_count",
        "43. General hash (exists+inc, 500k)",
        ["-e", 'my %h; for (my $i = 0; $i < 500000; $i++) { my $k = "k".($i % 5000); $h{$k} = 0 unless exists $h{$k}; $h{$k}++ } print $h{"k42"}, "\\n"'],
    ),
    (
        "B5_substr_split",
        "44. General -n (my @f=split / /, 200k)",
        ["-n", "-e", 'my @f = split / /; $s += $f[1]; END { print "$s\\n" }', tmp_log],
    ),
    (
        "B5_chomp_regex",
        "45. General -n (chomp; /ok$/, 200k)",
        ["-n", "-e", 'chomp; $c++ if /ok$/; END { print "$c\\n" }', tmp_log],
    ),
    (
        "B4_cond_method",
        "46. General OO (cond field add, 500k)",
        ["-e", 'package C; sub new { bless { n => 0 }, $_[0] } sub add { my ($s,$x)=@_; $s->{n}+=$x if $x>0 } package main; my $o=C->new(); for (my $i=0;$i<500000;$i++){ $o->add($i%3) } print "$o->{n}\\n"'],
    ),
    (
        "B4_multi_field_ret",
        "47. General OO (multi-field+ret, 300k)",
        ["-e", 'package C; sub new { bless { a => 0, b => 0 }, $_[0] } sub step { my ($s,$x)=@_; $s->{a}+=$x; $s->{b}+=1; $s->{a}+$s->{b} } package main; my $o=C->new(); my $t=0; for (my $i=0;$i<300000;$i++){ $t+=$o->step(1) } print "$t\\n"'],
    ),
    (
        "B4_method_with_local",
        "48. General OO (local temp add, 500k)",
        ["-e", 'package C; sub new { bless { n => 0 }, $_[0] } sub add { my ($s,$x)=@_; my $d=$x+1; $s->{n}+=$d } package main; my $o=C->new(); for (my $i=0;$i<500000;$i++){ $o->add(1) } print "$o->{n}\\n"'],
    ),
    (
        "B5_two_captures",
        "49. General -n (if /(\\w+) (\\d+)/, 200k)",
        ["-n", "-e", '$s += $2 if /(\\w+) (\\d+)/; END { print "$s\\n" }', tmp_log],
    ),
    (
        "B3_subst_capture",
        "50. General subst (s/([a-z]+)(\\d+)/$2:$1/g)",
        ["-e", 'my $s = ("foo123 bar456 baz789 " x 5000); my $n = ($s =~ s/([a-z]+)(\\d+)/$2:$1/g); print "$n ", length($s), "\\n"'],
    ),
]

def run_timed_once(exe, args):
    t0 = time.perf_counter()
    proc = subprocess.run([exe] + args, capture_output=True, text=True)
    dt = time.perf_counter() - t0
    if proc.returncode != 0:
        raise RuntimeError(f"{exe} failed (rc={proc.returncode}): {proc.stderr[:400]}")
    return dt, proc.stdout

def measure_rss(exe, args):
    proc = subprocess.run(["/usr/bin/time", "-l", exe] + args, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"{exe} RSS run failed (rc={proc.returncode}): {proc.stderr[:400]}")
    m = re.search(r"(\d+)\s+maximum resident set size", proc.stderr)
    return int(m.group(1)) if m else 0

def run_pair(perl_path, bin_path, args, warmup=1, trials=5):
    for _ in range(warmup):
        run_timed_once(perl_path, args)
        run_timed_once(bin_path, args)
    p_times = []
    r_times = []
    p_out = ""
    r_out = ""
    for _ in range(trials):
        pt, p_out = run_timed_once(perl_path, args)
        rt, r_out = run_timed_once(bin_path, args)
        p_times.append(pt)
        r_times.append(rt)
    p_times.sort()
    r_times.sort()
    p_rss = measure_rss(perl_path, args)
    r_rss = measure_rss(bin_path, args)
    return p_times[len(p_times) // 2], p_rss, p_out, r_times[len(r_times) // 2], r_rss, r_out

print("=== perlrs vs classic perl Benchmark Suite ===")
print(f"perlrs: {bin_path}")
print(f"perl:   {perl_ver} (1 warmup + 5 interleaved A/B perf_counter median trials; RSS measured separately)\n")

results = []
all_pass = True

for key, label, args in benchmarks:
    p_dt, p_rss, p_out, r_dt, r_rss, r_out = run_pair(perl_path, bin_path, args)

    stdout_match = (p_out == r_out)
    speedup = (p_dt / r_dt) if r_dt > 0 else 999.0
    rss_ratio = (p_rss / r_rss) if r_rss > 0 else 999.0
    rss_lighter = r_rss < p_rss
    ok = stdout_match and (speedup >= 2.0) and rss_lighter
    if not ok:
        all_pass = False

    status = "PASS" if ok else "FAIL"
    print(f"--- {label} [{status}] ---")
    print(f"  perlrs  time: {r_dt:.4f}s | RSS: {r_rss / 1048576:.2f} MB")
    print(f"  perl    time: {p_dt:.4f}s | RSS: {p_rss / 1048576:.2f} MB")
    print(f"  ratio   speedup: {speedup:.2f}x | memory: {rss_ratio:.2f}x lighter | stdout_match={stdout_match}\n")

    results.append({
        "id": key,
        "label": label,
        "perlrs_sec": round(r_dt, 5),
        "perl_sec": round(p_dt, 5),
        "speedup": round(speedup, 3),
        "perlrs_rss_bytes": r_rss,
        "perl_rss_bytes": p_rss,
        "perlrs_rss_mb": round(r_rss / 1048576, 3),
        "perl_rss_mb": round(p_rss / 1048576, 3),
        "rss_lighter_ratio": round(rss_ratio, 3),
        "stdout_match": stdout_match,
        "pass_2x_lighter": ok,
        "warmup_trials": 1,
        "timed_trials": 5,
    })

payload = {
    "perl_version": perl_ver,
    "perlrs_bin": bin_path,
    "timing_method": "1 warmup + 5 interleaved A/B perf_counter median trials; RSS via separate /usr/bin/time -l",
    "all_pass_2x_lighter": all_pass,
    "benchmarks": results,
}
with open(json_out, "w") as f:
    json.dump(payload, f, indent=2)
print(f"Wrote {json_out}")

if assert_2x and not all_pass:
    print("FAIL: not all benchmarks met >= 2.0x speedup AND strictly lower RSS than perl.")
    sys.exit(1)
PY
