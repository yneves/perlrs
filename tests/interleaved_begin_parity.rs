//! Interleaved compile-time `BEGIN`/`use`/`no` lexing, splice-relexing, and pragma
//! differential parity suite (`PT-01`, `PT-02`, `SE-03`, `SE-04`, `VM-02`).

#![forbid(unsafe_code)]

use std::process::Command;

use perlrs::{execute_captured_with_config, RunConfig};

const PERLRS_BIN: &str = env!("CARGO_BIN_EXE_perlrs");
const OVR_FEATURE: &str = r#"BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; *feature::unimport = sub {}; }"#;

fn run_bin(bin: &str, args: &[&str]) -> (String, String, i32) {
    let out = Command::new(bin)
        .args(args)
        .output()
        .expect("failed to spawn binary");
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.status.code().unwrap_or(-1),
    )
}

fn assert_diff_matches_perl(label: &str, code: &str) {
    let (got_out, got_err, got_rc) = run_bin(PERLRS_BIN, &["-e", code]);
    let (exp_out, exp_err, exp_rc) = run_bin("perl", &["-e", code]);
    assert_eq!(
        got_rc, exp_rc,
        "[{label}] exit code mismatch: perlrs={got_rc} perl={exp_rc}\ncode:\n{code}\nperlrs stderr: {got_err}\nperl stderr: {exp_err}"
    );
    if exp_rc == 0 {
        assert_eq!(
            got_out, exp_out,
            "[{label}] stdout mismatch:\ncode:\n{code}\nperlrs: {got_out:?}\nperl:   {exp_out:?}"
        );
    } else {
        assert!(
            !got_err.contains('\0'),
            "[{label}] internal NUL sentinel leaked into stderr: {got_err:?}"
        );
    }
}

#[test]
fn diff_g26_to_g29_interleaved_parity() {
    let cases: Vec<(&str, String)> = vec![
        // G26: overridden feature.pm with no-space sigils, derefs, call args, heredocs, and print/say/printf
        (
            "g26_ovr_sigils_derefs_calls",
            format!(
                r#"{OVR_FEATURE}
use feature "fc";
sub fc () {{ undef }}
sub i {{ "I:" . join(",", @_) }}
sub g {{ "G:" . join(",", @_) }}
my $n = 3;
my @a = (10, 20);
my %h = (k => 9);
my $sr = \$n;
my $ar = \@a;
my $hr = \%h;
print join("|",
    fc //i($n),
    fc //i($$sr),
    fc //i(@$ar),
    fc //i(%$hr),
    fc //i(g(4)),
), "\n";"#
            ),
        ),
        (
            "g26_ovr_heredoc_and_print_fc_empty_paren",
            format!(
                r#"{OVR_FEATURE}
use feature "fc";
sub fc () {{ ["X", "Y"] }}
print fc () [0], "\n";
printf "%s\n", fc () [1];
use constant H => <<'END';
line1
END
print H;"#
            ),
        ),
        (
            "g26_active_print_fc_mod_pow_and_core_say",
            r#"use feature "fc", "say";
my $n = 2;
sub fc () { 17 }
print fc % $n ** 3, "\n";
local $_ = "AB";
CORE::say fc //i;"#
                .to_owned(),
        ),
        (
            "g26_say_star_star_and_x2",
            r#"use strict;
package Obj;
sub say { "OBJ:" . join(",", @_) }
package main;
sub x2 { "X2" }
use constant K => say x2;
print K, "\n";
{
    no strict "subs";
    print eval(q{ sub say { "S:@_" } say ** 2 }) // "ERR", "\n";
}"#
                .to_owned(),
        ),
        // G27(1): spaced `fc //i * 1.p1` and `use strict "subs"; use constant fc => "FC"; fc //i *1.p1`
        (
            "g27_spaced_star_digit_and_strict_constant_fc",
            format!(
                r#"{OVR_FEATURE}
use feature "fc";
sub fc () {{ undef }}
sub i {{ "I:@_" }}
my $r1 = eval q{{ fc //i * 1 }};
my $e1 = $@ ? "ERR" : "OK";
my $r2 = eval q{{ fc //i * 010 }};
my $e2 = $@ ? "ERR" : "OK";
print "$e1|$e2\n";"#
            ),
        ),
        (
            "g27_strict_subs_constant_fc_star",
            r#"use strict "subs";
use feature "fc";
use constant fc => "FC";
local $_ = "abc";
my $r = eval q{ fc //i *1.p1 };
print defined($r) ? "OK:$r\n" : "ERR\n";"#
                .to_owned(),
        ),
        // G27(2): nullary uppercase constant sub used as indirect filehandle in print/printf
        (
            "g27_constant_upper_fh_printf",
            r#"use constant FOO => "C";
my $x = 42;
my $ok = eval q{
    open(C, ">", \my $buf) or die $!;
    printf FOO "%d", $x;
    close C;
    $buf;
};
print defined($ok) ? "OK:$ok\n" : "ERR\n";"#
                .to_owned(),
        ),
        // G28: `sub i ()` + `fc //i &f`
        (
            "g28_nullary_sub_i_and_bitand",
            format!(
                r#"{OVR_FEATURE}
use feature "fc";
sub fc () {{ undef }}
sub i () {{ 7 }}
sub f {{ 3 }}
print((fc //i &f), "\n");"#
            ),
        ),
        // G29: `StmtKind::Labeled` + `eval { return ... } if 1` in scalar & list contexts
        (
            "g29_labeled_eval_return_if_modifier",
            r#"sub f_scalar {
    LBL: {
        eval { return "S_VAL" } if 1;
    }
}
sub f_list {
    OUTER: INNER: {
        eval { return (10, 20, 30) } if 1;
    }
}
sub f_arr {
    my @a = (7, 8, 9);
    L3: {
        eval { return @a } if 1;
    }
}
my $s = f_scalar();
my @l = f_list();
my @b = f_arr();
my $bc = scalar(f_arr());
print "$s|", join(",", @l), "|", join(",", @b), "|$bc\n";"#
                .to_owned(),
        ),
    ];

    for (label, code) in &cases {
        assert_diff_matches_perl(label, code);
    }
}

#[test]
fn diff_interleaved_begin_use_splice_contracts() {
    let cases: Vec<(&str, String)> = vec![
        // Lexical scope pop re-lexing: inner `use feature "fc"` must not leak past `}`
        (
            "scope_pop_relex_fc",
            r#"sub fc { "USER:$_[0]" }
my @out;
{
    use feature "fc";
    push @out, fc("ABC");
}
push @out, fc("ABC");
{
    use feature "fc";
    {
        no feature "fc";
        push @out, fc("DEF");
    }
    push @out, fc("DEF");
}
push @out, fc("GHI");
print join("|", @out), "\n";"#
                .to_owned(),
        ),
        // Lexical scope pop re-lexing for `say` and `state`
        (
            "scope_pop_relex_say_state",
            r#"sub say { "USAY:" . join(",", @_) }
sub state { "USTATE:" . join(",", @_) }
my @out;
push @out, say("a"), state("b");
{
    use feature "state";
    for (1..2) {
        state $n = 0;
        $n++;
        push @out, "S:$n";
    }
}
push @out, say("c"), state("d");
print join("|", @out), "\n";"#
                .to_owned(),
        ),
        // BEGIN capturing outer `my` variable
        (
            "begin_captures_outer_my",
            r#"my $x;
BEGIN { $x = 42; }
my $y = 10;
BEGIN { $y = 99; }
print "$x|$y\n";"#
                .to_owned(),
        ),
        // Earlier `sub` definition pre-installed before BEGIN
        (
            "sub_preinstalled_before_begin",
            r#"sub helper { return "H:" . ($_[0] * 3); }
my $res;
BEGIN { $res = helper(7); }
print "$res|", helper(2), "\n";"#
                .to_owned(),
        ),
        // Strict compile-time check on `sub` body under interleaved `use strict`
        (
            "strict_sub_compile_time_error",
            r#"use strict;
sub bad_sub { $undeclared_var = 1; }
print "SHOULD_NOT_RUN\n";"#
                .to_owned(),
        ),
        // Heredoc on a `use` line with trailing statement on the same line
        (
            "heredoc_on_use_line_with_trailing_stmt",
            r#"use constant MSG => <<'EOF'; print "AFTER:", MSG;
hello_heredoc
EOF
print "DONE\n";"#
                .to_owned(),
        ),
        // Re-entrant BEGIN running `eval` and lexical hint isolation
        (
            "reentrant_begin_eval_hint_isolation",
            r#"sub fc { "OUTER:$_[0]" }
my $ev_res;
BEGIN {
    $ev_res = eval q{ use feature "fc"; fc("XYZ") };
}
print "$ev_res|", fc("XYZ"), "\n";"#
                .to_owned(),
        ),
        // Filter::Util::Call source filter installed from BEGIN
        (
            "filter_util_call_from_begin",
            r#"BEGIN {
    require Filter::Util::Call;
    Filter::Util::Call::filter_add(sub {
        my $status = Filter::Util::Call::filter_read();
        if ($status > 0) {
            s/REPLACE_ME/FILTERED_OK/g;
        }
        return $status;
    });
}
print "REPLACE_ME\n";"#
                .to_owned(),
        ),
        // print $h{"k"} must parse as hash element access, never indirect fh $h with hashref arg
        (
            "print_hash_elem_not_indirect_fh",
            r#"my %h = (k2 => 4);
print $h{"k2"}, "\n";
print $h {"k2"}, "\n";
my $r = eval 'my $fh = *STDOUT; print $fh {a => 1}, "\n"; 1';
print "R=$r\n";"#
                .to_owned(),
        ),
        // Qualified indirect method calls (e.g. t/test.pl File::Path::rmtree $_ if -d $_)
        (
            "qualified_indirect_method_call",
            r#"package Q::M;
sub m1 { return "M1:" . join(",", @_) }
package main;
my $o = bless {}, "X";
print Q::M::m1 $o, "\n";
my $x = "hello";
print Q::M::m1 $x, "\n";
print Q::M::m1 ClassName "arg1", "\n";"#
                .to_owned(),
        ),
        // Unreferenced outer `my` must not be promoted to phase_lexicals by subsequent sub/BEGIN
        // so its DESTROY runs in RUN phase before END (opbasic/magic_phase.t contract).
        (
            "unreferenced_my_destroy_runs_before_end",
            r#"use strict;
use warnings;
BEGIN { print "B:${^GLOBAL_PHASE}\n" }
sub Moo::DESTROY { print "MOO:${^GLOBAL_PHASE}\n" }
my $tiger = bless {}, Moo::;
sub Kooh::DESTROY { print "KOOH:${^GLOBAL_PHASE}\n" }
our $affe = bless {}, Kooh::;
END { print "E:${^GLOBAL_PHASE}\n" }"#
                .to_owned(),
        ),
        // Pre-compiled sub using `$&` in `s/$pat/uc($&)/ge` and `no warnings 'experimental::smartmatch'`
        (
            "precompiled_sub_match_vars_and_no_warn_smartmatch",
            r#"use strict;
use warnings;
use feature 'switch';
no warnings 'experimental::smartmatch';
sub run_it {
    my $buf = 'foo bar foo';
    my $sp = 'foo';
    $buf =~ s/$sp/uc($&)/ge;
    my $hit = '';
    given (10) {
        when (10) { $hit = 'TEN'; }
    }
    return "$buf|$hit";
}
print run_it(), "\n";"#
                .to_owned(),
        ),
        // Top-level `my` shared across pre-compiled sub and END block (t/test.pl `$test` pattern)
        (
            "shared_top_my_sub_and_end_phase_lexical",
            r#"use strict;
my $n = 1;
sub bump { print "N=$n\n"; $n = $n + 1; }
END { print "END=$n\n"; }
bump();
bump();"#
                .to_owned(),
        ),
        // `use 5.016;` enables `evalbytes` and legacy `$'ident` resolves to `$main::ident`
        (
            "use_5016_evalbytes_and_legacy_quote_sep",
            r#"use 5.016;
my $r = evalbytes '1 + 2';
{
    no strict 'vars';
    package P;
    $main'v = 77;
    print "$r|$'v\n";
}"#
                .to_owned(),
        ),
        // `package Foo VER { ... }` sets `$Foo::VERSION` at compile time, `sub END` runs in END,
        // and block-local `my` shared with inner `BEGIN` or `sub` works identically to perl 5.
        (
            "package_version_sub_end_and_block_local_begin",
            r#"eval q{
    print "V=$VerPkg::VERSION\n";
    package VerPkg 42 { ; }
};
{
    my $res;
    BEGIN { $^H{99911} = "hi" }
    BEGIN { $res = ($^H{99911} // "") }
    print "H=$res\n";
}
{
    my $ok;
    our $lv = 0;
    sub LvDest::DESTROY { $ok = !ref($lv); }
    { local $lv = \bless({}, "LvDest"); 1; }
    print "LV=", ($ok ? 1 : 0), "\n";
}
sub END { print "SUB_END_OK\n"; }"#
                .to_owned(),
        ),
        // Block-local `my %STATE` captured by `use overload` closures inside `{ package ... }`
        (
            "use_overload_captures_block_local_my",
            r#"use strict;
use warnings;
{
    package OvBox;
    my %STATE;
    my $SEQ = 0;
    use overload
        '""' => sub { my $id = ${$_[0]}; "Box($STATE{$id})" },
        '+'  => sub { my ($a, $b) = @_; OvBox->new($STATE{$$a} + (ref($b) ? $STATE{$$b} : $b)) },
        fallback => 1;
    sub new {
        my ($cls, $v) = @_;
        my $id = ++$SEQ;
        $STATE{$id} = $v;
        bless \$id, $cls;
    }
}
my $a = OvBox->new(10);
my $b = OvBox->new(32);
print "$a|$b|", ($a + $b), "\n";"#
                .to_owned(),
        ),
        // Lexical `use utf8` / `no utf8` must distinguish raw UTF-8 source bytes from \xNN / \x{...} escapes
        (
            "utf8_raw_vs_hex_and_wide_escapes_across_scopes",
            r#"use strict;
use warnings;
my ($u, $raw, $hex, $wide);
{
    use utf8;
    $u = "café";
}
{
    no utf8;
    $raw = "café";
    $hex = "caf\xC3\xA9";
}
$wide = "\x{2603}\x{1F600}";
print join("|",
    length($u), ord(substr($u, 3, 1)),
    length($raw), ord(substr($raw, 3, 1)), ord(substr($raw, 4, 1)),
    length($hex), ord(substr($hex, 3, 1)), ord(substr($hex, 4, 1)),
    length($wide), ord(substr($wide, 0, 1)), ord(substr($wide, 1, 1)),
), "\n";"#
                .to_owned(),
        ),
        // Parse error after an earlier BEGIN runs BEGIN exactly once
        (
            "parse_error_after_begin_runs_once",
            r#"BEGIN { print "BEGIN_RAN_ONCE\n"; }
my $broken = (1 + ;"#
                .to_owned(),
        ),
        // Active feature "fc" shadows `:lvalue sub fc` for assignments, ++, //=, and s///
        (
            "active_fc_lvalue_shadow_rejects",
            r#"my $slot = 5;
sub fc ($) :lvalue { $slot }
use feature "fc";
my @res;
for my $snippet (
    'my $x = 1; fc($x) = 9;',
    'my $x = 1; ++fc($x);',
    'my $x = 1; fc($x) += 2;',
    'my $x = undef; fc $x //= 42;',
    'my $x = "a"; fc($x) =~ s/a/b/;',
) {
    eval $snippet;
    push @res, ($@ ? "ERR" : "OK");
}
print join("|", @res), "|$slot\n";"#
                .to_owned(),
        ),
        // Active state ref-constructor errors and refaliasing gating
        (
            "active_state_ref_and_refaliasing_errors",
            r#"use strict;
use feature "state";
my @res;
for my $snippet (
    'my $r = \state $v =~ s/b/X/;',
    'my $r = \state $v =~ tr/b/X/;',
    'my $r = \state $v += 3;',
    'my $y = 42; \state $x = \$y;',
    'use feature "declared_refs"; my $y = 42; state \$x = \$y;',
) {
    eval $snippet;
    push @res, ($@ ? "ERR" : "OK");
}
print join("|", @res), "\n";"#
                .to_owned(),
        ),
    ];

    for (label, code) in &cases {
        assert_diff_matches_perl(label, code);
    }

    // Parse error after BEGIN: stdout must contain BEGIN_RAN_ONCE exactly once.
    let (got_out, _, got_rc) = run_bin(
        PERLRS_BIN,
        &["-e", "BEGIN { print \"BEGIN_RAN_ONCE\\n\"; }\nmy $broken = (1 + ;"],
    );
    assert_ne!(got_rc, 0);
    assert_eq!(got_out, "BEGIN_RAN_ONCE\n");

    // `-c` syntax check parity with BEGIN execution.
    let check_code = r#"BEGIN { print "CHK_BEGIN\n"; } my $a = 1 + 2; print "RUNTIME\n";"#;
    let (got_out, _, got_rc) = run_bin(PERLRS_BIN, &["-c", "-e", check_code]);
    let (exp_out, _, exp_rc) = run_bin("perl", &["-c", "-e", check_code]);
    assert_eq!(got_rc, exp_rc);
    assert_eq!(got_out, exp_out);
}

#[test]
fn interleaved_begin_vm_isolation_and_linear_eval_budget() {
    // SE-03: Independent Vm instances share zero compile-time feature/stash state.
    let code_ovr = format!(
        r#"{OVR_FEATURE}
use feature "fc";
sub fc {{ "OVR:$_[0]" }}
print fc("A"), "\n";"#
    );
    let code_act = r#"use feature "fc"; print fc("A"), "\n";"#;
    let r1 = execute_captured_with_config(RunConfig::default().with_eval(&code_ovr), b"", Some(4096));
    let r2 = execute_captured_with_config(RunConfig::default().with_eval(code_act), b"", Some(4096));
    assert_eq!(r1.exit_code, 0, "r1 stderr={}", r1.stderr);
    assert_eq!(r2.exit_code, 0, "r2 stderr={}", r2.stderr);
    assert_eq!(r1.stdout.trim(), "OVR:A");
    assert_eq!(r2.stdout.trim(), "a");

    // SE-04 / PT-02: Many pre-existing subs + many failing evals with BEGIN/use must stay
    // O(|source|) without scanning stashes or leaking uncommitted hint_snapshots.
    let linear_eval_code = r#"
for my $i (1..400) {
    eval "sub s_$i { $i }";
}
my $errs = 0;
for my $i (1..400) {
    eval 'use feature "fc"; (';
    $errs++ if $@;
}
print "ERRS=$errs|", s_400(), "\n";
"#;
    let t0 = std::time::Instant::now();
    let r3 = execute_captured_with_config(
        RunConfig::default().with_eval(linear_eval_code),
        b"",
        Some(4096),
    );
    let elapsed = t0.elapsed();
    assert_eq!(r3.exit_code, 0, "r3 stderr={}", r3.stderr);
    assert_eq!(r3.stdout.trim(), "ERRS=400|400");
    assert!(
        elapsed.as_secs_f64() < 5.0,
        "interleaved eval compile time exceeded linear bound: {:.3}s",
        elapsed.as_secs_f64()
    );
}
