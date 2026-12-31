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
        if exp_err.is_empty() {
            assert!(
                !got_err.contains("syntax error")
                    && !got_err.contains("Missing right")
                    && !got_err.contains("compilation aborted")
                    && !got_err.contains('\0'),
                "[{label}] unexpected compile error on stderr when perl stderr is empty:\ncode:\n{code}\nperlrs stderr: {got_err:?}"
            );
        }
    } else {
        assert_eq!(
            got_out, exp_out,
            "[{label}] stdout mismatch on error exit:\ncode:\n{code}\nperlrs: {got_out:?}\nperl:   {exp_out:?}"
        );
        assert!(
            !got_err.contains('\0'),
            "[{label}] internal NUL sentinel leaked into stderr: {got_err:?}"
        );
    }
}

fn assert_diff_matches_perl_strict_stderr(label: &str, code: &str) {
    assert_diff_matches_perl(label, code);
    let (_, got_err, got_rc) = run_bin(PERLRS_BIN, &["-e", code]);
    let (_, exp_err, exp_rc) = run_bin("perl", &["-e", code]);
    if exp_rc == 0 && got_rc == 0 && exp_err.is_empty() {
        // Perl 5.40+ graduated `try/catch` from experimental so host `perl` emits no warning.
        let filtered: String = got_err
            .lines()
            .filter(|l| {
                !(code.contains(r#"use feature "try""#)
                    && l.starts_with("try/catch is experimental"))
            })
            .collect();
        assert!(
            filtered.is_empty(),
            "[{label}] unexpected stderr when perl stderr is empty:\ncode:\n{code}\nperlrs stderr: {got_err:?}"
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
fn diff_round2_g1_to_g7_interleaved_regressions() {
    let cases: Vec<(&str, &str)> = vec![
        // G1: deferred lexer errors (`0x;`, `0b;`) under interleaved `use`
        ("g1_incomplete_hex_lit", r#"use strict; my $x = 0x; print "X=$x\n";"#),
        ("g1_incomplete_bin_lit", r#"use strict; my $x = 0b; print "X=$x\n";"#),
        // G2: per-scope phase_lexicals isolation for shadowed and sibling-block `my`
        (
            "g2_shadowed_outer_inner_my_begin",
            r#"my $x = 1; BEGIN { $x = 10; } { my $x = 2; BEGIN { $x = 20; } print "inner=$x\n"; } print "outer=$x\n";"#,
        ),
        (
            "g2_sibling_block_my_scalar_no_leak",
            r#"{ my $x; BEGIN { $x = 10; } print "b1=", (defined($x) ? $x : "undef"), "\n"; } { my $x; print "b2=", (defined($x) ? $x : "undef"), "\n"; }"#,
        ),
        (
            "g2_sibling_block_my_hash_no_leak",
            r#"{ my %h; BEGIN { $h{a} = 1; } print "h1=", ($h{a} // "undef"), "\n"; } { my %h; print "h2=", ($h{a} // "undef"), "\n"; }"#,
        ),
        (
            "g2_rhs_sees_outer_my_before_inner_bind",
            r#"my $x = 3; BEGIN { $x = 10; } { my $x = $x + 4; BEGIN { $x = 20; } print "in=$x\n"; } print "out=$x\n";"#,
        ),
        // G3: block-scoped named `sub` after `my` invoked from subsequent `BEGIN`
        (
            "g3_block_sub_after_my_called_from_begin",
            r#"{ my $x = 1; sub helper_blk { return 42; } BEGIN { print helper_blk(), "\n"; } }"#,
        ),
        (
            "g3_package_block_stateful_subs_called_from_begin",
            r#"{ package Stateful; my %cfg; sub set_cfg { $cfg{$_[0]} = $_[1]; } sub get_cfg { $cfg{$_[0]} } BEGIN { set_cfg("k", "v"); } } print "CFG=", (Stateful::get_cfg("k") // "undef"), "\n";"#,
        ),
        // G4: typeglob redefinition of sub/constant prototype and `undef &sub`
        (
            "g4_redef_proto0_sub_to_scalar_proto",
            r#"sub p () { 1 } BEGIN { no warnings "redefine", "prototype"; *p = sub ($) { "P:$_[0]" }; } print p 5, 6, "\n";"#,
        ),
        (
            "g4_redef_proto0_sub_in_eval",
            r#"eval q{ sub p () { 1 } BEGIN { no warnings "redefine", "prototype"; *p = sub ($) { "P:$_[0]" }; } print p 5, 6, "\n"; }; print "ERR=$@\n" if $@;"#,
        ),
        (
            "g4_redef_constant_to_scalar_proto",
            r#"use constant K => 10; BEGIN { no warnings "redefine", "prototype"; *K = sub ($) { "S:$_[0]" }; } print K 99, "\n";"#,
        ),
        (
            "g4_redef_proto_to_unprototyped",
            r#"sub q2 ($) { "OLD:$_[0]" } BEGIN { no warnings "redefine", "prototype"; *q2 = sub { "NEW:" . join(",", @_) }; } print q2(1, 2, 3), "\n";"#,
        ),
        // G5: closing brace `}` inside string or regex inside `package Foo { ... }`
        (
            "g5_package_block_brace_in_string",
            r#"use strict "subs"; package MyPkg { my $s = "}"; BEGIN { *MyPkg::myfn = sub { "OK_MYPKG" }; } print myfn, "\n"; }"#,
        ),
        (
            "g5_package_block_brace_in_regex_and_import",
            r#"use strict "subs"; package MyLib; sub import { my $caller = caller; no strict "refs"; *{"${caller}::greet"} = sub ($) { "HI:$_[0]" }; } BEGIN { $INC{"MyLib.pm"} = 1; } package MyApp { my $re = qr/}/; use MyLib; print greet "world", "!", "\n"; }"#,
        ),
        // G6: `BEGIN { exit 0 }` preserves prior `END` blocks in main, eval, and require
        (
            "g6_main_begin_exit_runs_prior_ends_only",
            r#"END { print "E1\n"; } END { print "E2\n"; } BEGIN { print "B1\n"; exit 0; } END { print "E3\n"; }"#,
        ),
        (
            "g6_eval_begin_exit_propagates_and_runs_ends",
            r#"END { print "END_OK\n"; } eval q{ END { print "EV_END\n"; } BEGIN { print "EV_EXIT\n"; exit 0; } print "NEVER\n"; }; print "AFTER_EV\n";"#,
        ),
        // G7: fast-path `* 010` leading-zero rejection and `* 1` parity
        ("g7_fast_path_spaced_star_leading_zero", r#"my $x = * 010; print "OK\n";"#),
        ("g7_fast_path_spaced_star_single_digit", r#"my $x = * 1; print "OK1\n";"#),
        // G2 (eval shadow): inner `my` inside string eval with `BEGIN` must not mutate outer `eval_env` lexical
        (
            "g2_eval_shadow_outer_my_begin",
            r#"my $x = 1; BEGIN { $x = 10 } my $r = eval q{ my $x = 2; BEGIN { $x = 20 } $x }; print "$x:$r\n";"#,
        ),
        (
            "g2_eval_shadow_outer_my_uninit_begin",
            r#"my $x = 1; my $r = eval q{ my $x; BEGIN { $x = 20 } $x }; print "$x:$r\n";"#,
        ),
    ];

    for (label, code) in &cases {
        assert_diff_matches_perl(label, code);
    }

    // G1 stderr checks: zero `\x02ERR:` sentinel leakage and deduplicated hex-float warnings after splice-relex.
    let (_, got_err_hex, _) = run_bin(PERLRS_BIN, &["-w", "-e", r#"eval q{ use strict; my $x = 0x; };"#]);
    assert!(
        !got_err_hex.contains('\x02'),
        "[g1_eval_0x_no_sentinel] raw sentinel leaked into stderr: {got_err_hex:?}"
    );
    let (_, got_err_ovf, got_rc_ovf) = run_bin(
        PERLRS_BIN,
        &[
            "-w",
            "-e",
            r#"eval q{ use feature "fc"; no feature "fc"; use feature "say"; my $x = 0x1p2000; };"#,
        ],
    );
    assert_eq!(got_rc_ovf, 0);
    assert_eq!(
        got_err_ovf.matches("Hexadecimal float: exponent overflow").count(),
        1,
        "[g1_splice_relex_dedup_warning] expected exactly 1 warning, got: {got_err_ovf:?}"
    );

    // G4 stderr check: `undef &qsub` must not trigger a spurious Prototype mismatch warning.
    let (got_out_q, got_err_q, got_rc_q) = run_bin(
        PERLRS_BIN,
        &[
            "-e",
            r#"sub qsub () { 1 } BEGIN { undef &qsub; } print defined(&qsub) ? "DEF" : "UNDEF", "\n";"#,
        ],
    );
    assert_eq!(got_rc_q, 0);
    assert_eq!(got_out_q, "UNDEF\n");
    assert!(
        !got_err_q.contains("Prototype mismatch"),
        "[g4_undef_sub_no_proto_warn] spurious stderr: {got_err_q:?}"
    );

    // G6 require check: `BEGIN { exit 0 }` inside a required module runs its prior `END` block and exits 0.
    let tmp_dir = std::env::temp_dir().join(format!(
        "perlrs_g6_req_{}",
        std::process::id()
    ));
    let _ = std::fs::create_dir_all(&tmp_dir);
    let mod_path = tmp_dir.join("FooExitMod.pm");
    std::fs::write(
        &mod_path,
        "package FooExitMod;\nEND { print \"MOD_END\\n\"; }\nBEGIN { print \"MOD_B\\n\"; exit 0; }\n1;\n",
    )
    .expect("write temp module");
    let inc_flag = format!("-I{}", tmp_dir.display());
    let req_code = r#"END { print "MAIN_END\n"; } require FooExitMod; print "AFTER_REQ\n";"#;
    let (got_out_r, got_err_r, got_rc_r) = run_bin(PERLRS_BIN, &[&inc_flag, "-e", req_code]);
    let (exp_out_r, exp_err_r, exp_rc_r) = run_bin("perl", &[&inc_flag, "-e", req_code]);
    let _ = std::fs::remove_dir_all(&tmp_dir);
    assert_eq!(
        got_rc_r, exp_rc_r,
        "[g6_require_begin_exit] rc mismatch: perlrs={got_rc_r} ({got_err_r}) perl={exp_rc_r} ({exp_err_r})"
    );
    assert_eq!(got_out_r, exp_out_r, "[g6_require_begin_exit] stdout mismatch");
}

#[test]
fn diff_round3_g8_to_g13_interleaved_regressions() {
    // PT-01 / SE-03 / SE-04: Permanent regressions for Round 2 blind-audit findings G8-G13.
    let cases: &[(&str, &str)] = &[
        // G8: UNITCHECK and synthetic compile-time warning BEGINs must run on interleaved path
        (
            "g8_unitcheck_main_with_use_strict",
            r#"use strict; UNITCHECK { print "UC1\n"; } print "MAIN\n";"#,
        ),
        (
            "g8_unitcheck_lifo_order",
            r#"use strict; UNITCHECK { print "U1\n"; } UNITCHECK { print "U2\n"; } BEGIN { print "B1\n"; } print "M\n";"#,
        ),
        (
            "g8_unitcheck_die_main",
            r#"use strict; UNITCHECK { die "boom\n"; } print "AFTER\n";"#,
        ),
        (
            "g8_unitcheck_in_string_eval",
            r#"eval q{ UNITCHECK { print "UC_EV\n"; } print "EV\n"; }; print "ERR=$@\n" if $@;"#,
        ),
        (
            "g8_unitcheck_die_in_string_eval",
            r#"eval q{ UNITCHECK { die "boom\n"; } print "NO\n"; }; print "GOT=", ($@ =~ /boom/ && $@ =~ /UNITCHECK failed/ ? 1 : 0), "\n";"#,
        ),
        // G9: Plain subs/methods must not hijack CORE builtins; use subs & CORE::GLOBAL must persist across scope pops
        (
            "g9_plain_sub_length_no_hijack",
            r#"use strict; sub length { "BAD" } print length("abc"), "\n";"#,
        ),
        (
            "g9_plain_method_shift_no_hijack",
            r#"package MyObj; use strict; sub shift { "BAD" } sub foo { my $x = shift; $x } print MyObj::foo("OK"), "\n";"#,
        ),
        (
            "g9_plain_subs_join_keys_uc_time_abs_no_hijack",
            r#"use strict; sub join { "BAD" } sub keys { "BAD" } sub uc { "BAD" } sub abs { "BAD" } my %h = (a => 1); print join(",", keys(%h), uc("hi"), abs(-7)), "\n";"#,
        ),
        (
            "g9_use_subs_override_persists_into_later_sub",
            r#"use subs "length"; sub length { "OVR" } sub foo { return length("abc"); } print foo(), "\n";"#,
        ),
        (
            "g9_core_global_override_persists_across_sub_and_block",
            r#"BEGIN { *CORE::GLOBAL::length = sub { "CG" }; } sub foo { return length("abc"); } { my $x = 1; } print foo(), ":", length("abc"), "\n";"#,
        ),
        // G10: Deferred lexer errors must abort before subsequent BEGIN/use
        (
            "g10_deferred_err_blocks_begin",
            r#"my $x = 0x; BEGIN { print "SHOULD_NOT_RUN\n"; }"#,
        ),
        (
            "g10_deferred_err_blocks_begin_exit",
            r#"my $x = 0x; BEGIN { print "EXITING\n"; exit 0; }"#,
        ),
        (
            "g10_deferred_err_blocks_use",
            r#"my $x = 0x; BEGIN { $INC{"M10.pm"}=1; *M10::import=sub{ print "IMP_RAN\n" }; } use M10;"#,
        ),
        // G11: BEGIN { exit 0 } inside expression-position blocks preserves prior END blocks without syntax error
        (
            "g11_begin_exit_in_eval_block",
            r#"END { print "E_OUT\n"; } eval { BEGIN { print "B_EV\n"; exit 0; } print "NEVER\n"; }; print "AFTER\n";"#,
        ),
        (
            "g11_begin_exit_in_do_block",
            r#"END { print "E_OUT\n"; } do { BEGIN { print "B_DO\n"; exit 0; } print "NEVER\n"; }; print "AFTER\n";"#,
        ),
        (
            "g11_begin_exit_in_anon_sub",
            r#"END { print "E_OUT\n"; } my $f = sub { BEGIN { print "B_ANON\n"; exit 0; } print "NEVER\n"; }; print "AFTER\n";"#,
        ),
        // G12: Exact lexical scoping for phase-promoted `my` across eval pre-decl, same-scope re-decl, loops, subs, and closures
        (
            "g12_eval_pre_decl_sees_outer_my",
            r#"my $x = 1; my $r = eval q{ my $y = $x; my $x; BEGIN { $x = 20 } "$y:$x" }; print "$x:$r\n";"#,
        ),
        (
            "g12_eval_pre_decl_sub_captures_outer_my",
            r#"my $x = 1; my $r = eval q{ sub f { $x } my $x; BEGIN { $x = 20 } $x . ":" . f() }; print "$x:$r\n";"#,
        ),
        (
            "g12_same_scope_redecl_not_aliased",
            r#"my $x; BEGIN { $x = 10; } my $x; print "x=", (defined($x) ? $x : "undef"), "\n";"#,
        ),
        (
            "g12_same_scope_redecl_distinct_refs",
            r#"my $x = 1; my $r = \$x; BEGIN { $x = 10; } my $x = 2; BEGIN { $x = 20; } print "$$r:$x\n";"#,
        ),
        (
            "g12_loop_iteration_fresh_pad",
            r#"for my $i (1, 2) { my $x; BEGIN { $x = 10; } print "$i:", (defined($x) ? $x : "undef"), "\n"; $x = $i; }"#,
        ),
        (
            "g12_sub_reentry_fresh_pad",
            r#"sub f { my $x; BEGIN { $x = 10; } my $v = defined($x) ? $x : "undef"; $x = $_[0]; return $v; } print f(1), ":", f(2), "\n";"#,
        ),
        (
            "g12_loop_closure_distinct_cells",
            r#"my @subs; for my $i (1, 2) { my $x = $i * 10; BEGIN { $x = 99 } push @subs, sub { $x }; } print $subs[0]->(), ",", $subs[1]->(), "\n";"#,
        ),
        // G13: Unspaced `**` and `*=` in term position on fast path
        ("g13_fast_path_star_star_glob", r#"my $x = **; print "SS=$x\n";"#),
        ("g13_fast_path_star_eq_glob", r#"my $y = *=; print "SE=$y\n";"#),
    ];

    for (label, code) in cases {
        assert_diff_matches_perl(label, code);
    }

    // G8 experimental try/catch warning check
    let (_, got_try_err, got_try_rc) = run_bin(
        PERLRS_BIN,
        &["-e", r#"use feature "try"; try { my $x = 1 } catch ($e) {}"#],
    );
    assert_eq!(got_try_rc, 0);
    assert!(
        got_try_err.contains("try is experimental") || got_try_err.contains("experimental"),
        "[g8_try_catch_experimental_warn] expected experimental warning on stderr, got: {got_try_err:?}"
    );

    // Forward-declared prototyped subs defined later (top-level and inside a block)
    // must not be clobbered by stale SubDecl stub undef BEGINs (PT-01).
    let fwd_cases: &[(&str, &str)] = &[
        (
            "fwd_proto_top_level",
            r#"use strict; sub pf ($); my @a = (1, 2, 3); print pf(@a), "\n"; sub pf ($) { $_[0] }"#,
        ),
        (
            "fwd_proto_in_block",
            r#"use strict; sub pf ($); my @a = (1, 2, 3); print pf(@a), "\n"; { no warnings "prototype"; sub pf ($) { $_[0] } }"#,
        ),
        (
            "fwd_proto_undef_stub_prototype",
            r#"use strict; sub pf ($); print prototype("main::pf"), "|", (exists(&pf) ? 1 : 0), "|", (defined(&pf) ? 1 : 0), "\n";"#,
        ),
        (
            "fwd_proto_after_def_keeps_def",
            r#"use strict; sub pf ($) { $_[0] + 10 } { no warnings "prototype"; sub pf ($$); } print prototype("main::pf"), "|", pf(5), "\n";"#,
        ),
    ];
    for (name, code) in fwd_cases {
        assert_diff_matches_perl(name, code);
    }

    // G11 stderr check: no spurious syntax error on BEGIN { exit 0 } inside eval {}
    let (got_ev_out, got_ev_err, got_ev_rc) = run_bin(
        PERLRS_BIN,
        &[
            "-e",
            r#"END { print "E_OUT\n"; } eval { BEGIN { print "B_EV\n"; exit 0; } print "NEVER\n"; }; print "AFTER\n";"#,
        ],
    );
    assert_eq!(got_ev_rc, 0);
    assert_eq!(got_ev_out, "B_EV\nE_OUT\n");
    assert!(
        got_ev_err.is_empty(),
        "[g11_eval_block_no_stderr] unexpected stderr: {got_ev_err:?}"
    );
}

#[test]
fn diff_round4_g14_to_g19_interleaved_regressions() {
    let cases: &[(&str, &str)] = &[
        // G14: Phase blocks (END, UNITCHECK, CHECK, INIT) and deferred feature/experimental checks inside sub & BEGIN (PT-01).
        (
            "g14_end_in_sub",
            r#"use strict; sub foo { END { print "END_IN_SUB\n"; } 1 } print "MAIN\n";"#,
        ),
        (
            "g14_unitcheck_in_sub",
            r#"use strict; sub foo { UNITCHECK { print "UC_IN_SUB\n"; } 1 } print "MAIN\n";"#,
        ),
        (
            "g14_check_init_in_sub",
            r#"use strict; sub foo { CHECK { print "CHK_IN_SUB\n"; } INIT { print "INIT_IN_SUB\n"; } 1 } print "MAIN\n";"#,
        ),
        (
            "g14_check_init_in_begin",
            r#"BEGIN { CHECK { print "CHK_IN_B\n"; } INIT { print "INIT_IN_B\n"; } } print "M\n";"#,
        ),
        (
            "g14_end_lifo_with_begin",
            r#"END { print "E1\n"; } BEGIN { END { print "E2\n"; } } END { print "E3\n"; } print "M\n";"#,
        ),
        (
            "g14_unitcheck_lifo_with_begin",
            r#"UNITCHECK { print "U1\n"; } BEGIN { UNITCHECK { print "U2\n"; } print "B_AFTER\n"; } UNITCHECK { print "U3\n"; } print "M\n";"#,
        ),
        (
            "g14_end_in_dying_begin",
            r#"BEGIN { END { print "E_DIE\n"; } die "boom\n"; }"#,
        ),
        // G15: utf8_const_strs inside pre-installed sub & BEGIN under `use utf8` / `no utf8` (PT-01).
        (
            "g15_utf8_sub_uc",
            "use utf8; sub f { my $s = \"é\"; return (utf8::is_utf8($s) ? \"U\" : \"B\") . \"|\" . ord(uc($s)); } my $r = f(); print \"$r\\n\";",
        ),
        (
            "g15_utf8_sub_regex_w",
            "use utf8; sub foo { my $s = \"é\"; return ($s =~ /^\\w$/ ? \"W\" : \"NW\"); } print foo(), \"\\n\";",
        ),
        (
            "g15_utf8_begin_uc",
            "use utf8; BEGIN { my $s = \"é\"; print((utf8::is_utf8($s) ? \"U\" : \"B\"), \"|\", ord(uc($s)), \"\\n\"); }",
        ),
        (
            "g15_utf8_inside_sub",
            "sub f { use utf8; my $s = \"é\"; ord(uc($s)) } print f(), \"\\n\";",
        ),
        (
            "g15_no_utf8_inside_utf8_sub",
            "use utf8; sub g { no utf8; my $s = \"é\"; return (utf8::is_utf8($s) ? \"U\" : \"B\") . \"|\" . length($s); } print g(), \"\\n\";",
        ),
        // G16: splice_relex_tail expect_term inside expression-position blocks (do/eval/sub/map/grep/sort) (PT-01).
        (
            "g16_do_block_regex",
            r#"local $_ = "ab"; my $x = do { use feature "fc"; /a/ ? 1 : 0 }; print "$x\n";"#,
        ),
        (
            "g16_eval_block_regex",
            r#"local $_ = "ab"; my $x = eval { use feature "fc"; /a/ ? 1 : 0 }; print "$x\n";"#,
        ),
        (
            "g16_anon_sub_regex",
            r#"local $_ = "ab"; my $fn = sub { use feature "fc"; /a/ ? 1 : 0 }; print $fn->(), "\n";"#,
        ),
        (
            "g16_map_grep_regex",
            r#"my @m = map { use feature "fc"; /a/i ? fc($_) : () } ("Ab", "Cd"); my @g = grep { use feature "fc"; /a/i } ("Ab", "Cd"); print join("|", @m), ":", join("|", @g), "\n";"#,
        ),
        (
            "g16_nested_block_in_do_regex",
            r#"local $_ = "ab"; my $x = do { { use feature "fc"; 1 } /a/ ? 1 : 0 }; print "$x\n";"#,
        ),
        (
            "g16_do_block_heredoc",
            "my $x = do { use feature \"fc\"; <<'EOF' };\nHELLO\nEOF\nprint $x;",
        ),
        (
            "g16_eval_block_starstar",
            r#"my $x = eval { use feature "fc"; ** }; print "$x\n";"#,
        ),
        (
            "g16_do_block_followed_by_div",
            r#"my $x = do { use feature "fc"; 4 } / 2; print "$x\n";"#,
        ),
        (
            "g16_map_block_followed_by_regex_term",
            r#"local $_ = "a"; my @r = map { use feature "fc"; fc($_) } /a/ ? ("X") : ("Y"); print "@r\n";"#,
        ),
        // G17: Block-scoped strict errors abort before BEGIN/use (SE-04 / PT-01).
        (
            "g17_block_strict_before_begin_exit",
            r#"{ use strict; $undecl = 1; BEGIN { print "RAN\n"; exit 0; } }"#,
        ),
        (
            "g17_sub_strict_before_begin_exit",
            r#"sub f { use strict; $undecl = 1; BEGIN { print "RAN\n"; exit 0; } }"#,
        ),
        (
            "g17_block_strict_before_use_mod",
            r#"{ use strict; $undecl = 1; BEGIN { $INC{"M.pm"}=1; *M::import=sub{ print "IMP\n" }; } use M; }"#,
        ),
        (
            "g17_header_lexicals_no_false_positive",
            r#"for my $x (1, 2) { use strict; my $y = $x + 1; BEGIN { our $B_OK = 1; } print "$y,"; } print "OK\n";"#,
        ),
        (
            "g17_signature_lexicals_no_false_positive",
            r#"use feature "signatures"; no warnings "experimental::signatures"; sub f ($x) { use strict; my $y = $x; BEGIN { our $S_OK = 1; } return $y; } print f(42), "\n";"#,
        ),
        // G18: CORE builtin override tracking (GvIMPORTED_CV, delete/undef CORE::GLOBAL, use subs "fc"/"say") (PT-01).
        (
            "g18_same_pkg_glob_assign_no_override",
            r#"BEGIN { *length = sub { "IMP" }; } print length("abc"), "\n";"#,
        ),
        (
            "g18_same_pkg_alias_no_override",
            r#"package F; sub length { "F" } package M; BEGIN { *M::length = \&F::length; } print length("abc"), "\n";"#,
        ),
        (
            "g18_cross_pkg_import_does_override",
            r#"package F; sub import { *M::length = sub { "IMP" }; } package M; BEGIN { F->import; } print length("abc"), "\n";"#,
        ),
        (
            "g18_delete_core_global_restores_builtin",
            "BEGIN { *CORE::GLOBAL::uc = sub { \"CG\" }; }\nBEGIN { delete $CORE::GLOBAL::{\"uc\"}; }\nprint uc(\"abc\"), \"\\n\";",
        ),
        (
            "g18_undef_core_global_restores_builtin",
            "BEGIN { *CORE::GLOBAL::uc = sub { \"CG\" }; }\nBEGIN { undef *CORE::GLOBAL::uc; }\nprint uc(\"abc\"), \"\\n\";",
        ),
        (
            "g18_use_subs_fc_overrides_feature_fc",
            r#"use feature "fc"; use subs "fc"; sub fc { "UFC" } print fc("ABC"), "\n";"#,
        ),
        (
            "g18_use_subs_say_overrides_feature_say",
            r#"use feature "say"; use subs "say"; sub say { print "USAY:@_\n" } say("hi");"#,
        ),
        // G19: Loop/sub phase-promoted lexicals with \$x, eval, and named sub preserve per-iteration cells (PT-01).
        (
            "g19_loop_ref_closure_isolation",
            r#"my @out; for my $i (1, 2, 3) { my $x = $i * 10; BEGIN { my $r = \$x; } push @out, sub { $x }; } print join(",", map { $_->() } @out), "\n";"#,
        ),
        (
            "g19_loop_begin_eval_reset",
            r#"for my $i (1, 2) { my $x; BEGIN { eval q{$x = 10} } print "$i:", ($x//"u"), "\n"; $x = $i; }"#,
        ),
        (
            "g19_loop_begin_and_named_sub",
            r#"for my $i (1, 2) { my $x; BEGIN { $x = 10 } sub f { $x } print "$i:", (defined($x)?$x:"u"), ":", (defined(f())?f():"u"), "\n"; $x = $i; }"#,
        ),
        (
            "g19_loop_begin_saved_ref_shares_iter1",
            r#"our $R; for my $i (1, 2) { my $x; BEGIN { $x = 10; $R = \$x; } print "$i:", ($x//"u"), ":", ($$R//"u"), "\n"; $x = $i; }"#,
        ),
        (
            "g19_sub_called_twice_phase_lexical",
            r#"sub g { my $x; BEGIN { $x = 10 } print(($x//"u"), "\n"); $x = 99; } g(); g();"#,
        ),
    ];
    for (name, code) in cases {
        assert_diff_matches_perl(name, code);
    }

    // G14 (-c): CHECK inside sub runs under -c
    let (p_out, _, p_rc) = run_bin("perl", &["-c", "-e", r#"use strict; sub foo { CHECK { print "CHK_IN_SUB\n"; } 1 }"#]);
    let (r_out, _, r_rc) = run_bin(PERLRS_BIN, &["-c", "-e", r#"use strict; sub foo { CHECK { print "CHK_IN_SUB\n"; } 1 }"#]);
    assert_eq!(r_rc, p_rc, "[g14_check_in_sub_dash_c] rc mismatch");
    assert_eq!(r_out, p_out, "[g14_check_in_sub_dash_c] stdout mismatch");

    // G14 (experimental warnings inside sub and BEGIN match perl5 stderr byte-for-byte;
    // Perl 5.40+ graduated `try/catch` from experimental and reworded smartmatch from
    // "experimental" to "deprecated".)
    for (label, code) in [
        (
            "g14_try_in_sub_warn",
            r#"use feature "try"; sub foo { try { my $x = 1 } catch ($e) {} } print "OK\n";"#,
        ),
        (
            "g14_smartmatch_in_sub_warn",
            r#"use strict; sub foo { my $x = 1; return $x ~~ 1; }"#,
        ),
        (
            "g14_smartmatch_in_begin_warn",
            r#"BEGIN { my $x = 1; my $r = ($x ~~ 1); }"#,
        ),
    ] {
        let (p_out, p_err, p_rc) = run_bin("perl", &["-e", code]);
        let (r_out, r_err, r_rc) = run_bin(PERLRS_BIN, &["-e", code]);
        assert_eq!(r_rc, p_rc, "[{label}] rc mismatch");
        assert_eq!(r_out, p_out, "[{label}] stdout mismatch");
        if label == "g14_try_in_sub_warn" && p_err.is_empty() {
            assert!(
                r_err.contains("try/catch is experimental"),
                "[{label}] expected experimental try warning on stderr, got {r_err:?}"
            );
        } else if label.starts_with("g14_smartmatch_") && p_err.is_empty() {
            assert!(
                r_err.contains("Smartmatch is experimental"),
                "[{label}] expected experimental smartmatch warning on stderr, got {r_err:?}"
            );
        } else {
            let norm_p_err = p_err.replace("Smartmatch is deprecated", "Smartmatch is experimental");
            assert_eq!(r_err, norm_p_err, "[{label}] stderr mismatch");
        }
    }

    // G17 (-c): block-scoped strict before BEGIN { exit 0 } must fail under -c
    let (r_c_out, _, r_c_rc) = run_bin(
        PERLRS_BIN,
        &["-c", "-e", r#"{ use strict; $undecl = 1; BEGIN { print "RAN\n"; exit 0; } }"#],
    );
    assert_ne!(r_c_rc, 0, "[g17_dash_c] expected nonzero rc");
    assert!(r_c_out.is_empty(), "[g17_dash_c] BEGIN must not run; stdout={r_c_out:?}");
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

#[test]
fn diff_round5_g20_to_g26_interleaved_regressions() {
    let cases: &[(&str, &str)] = &[
        // G20: same-line heredocs across splice-relex boundaries (PT-01).
        (
            "g20_two_use_constant_heredocs_same_line",
            "use constant A => <<'E1'; use constant B => <<'E2';\nAAA\nE1\nBBB\nE2\nprint A, B;",
        ),
        (
            "g20_three_use_constant_heredocs_same_line",
            "use constant A => <<'E1'; use constant B => <<'E2'; use constant C => <<'E3';\nAAA\nE1\nBBB\nE2\nCCC\nE3\nprint A, B, C;",
        ),
        (
            "g20_use_constant_feature_fc_heredoc_same_line",
            "use constant K => <<'E1'; use feature \"fc\"; my $b = <<'E2';\nFIRST\nE1\nSECOND\nE2\nprint K, \"|\", $b;",
        ),
        (
            "g20_begin_heredoc_feature_fc_heredoc_same_line",
            "BEGIN { my $h = <<'E1'; print $h; } use feature \"fc\"; my $b = <<'E2';\nONE\nE1\nTWO\nE2\nprint fc($b);",
        ),
        // G21: UTF-8 hint bit (`$^H |= 0x00800000`) on UTF-8 decoded source & raw-byte eval (PT-01).
        (
            "g21_hint_h_utf8_top_level",
            "BEGIN { $^H |= 0x00800000; }\nmy $s = \"é\";\nprint((utf8::is_utf8($s)?\"U\":\"B\"), \"|\", ord(uc($s)), \"\\n\");",
        ),
        (
            "g21_hint_h_utf8_eval_raw_bytes",
            "eval qq{BEGIN { \\$^H |= 0x00800000; }\nmy \\$s = \"\\xc3\\xa9\";\nprint((utf8::is_utf8(\\$s)?\"U\":\"B\"), \"|\", ord(uc(\\$s)), \"\\\\n\");}; print \"ERR:\\$@\" if \\$@;",
        ),
        (
            "g21_hint_h_utf8_eval_single_quoted",
            "eval qq{BEGIN { \\$^H |= 0x00800000; }\nmy \\$s = '\\xc3\\xa9';\nprint((utf8::is_utf8(\\$s)?\"U\":\"B\"), \"|\", ord(uc(\\$s)), \"\\\\n\");}; print \"ERR:\\$@\" if \\$@;",
        ),
        // G22: END blocks parsed before a dying BEGIN still run in LIFO order (PT-01).
        (
            "g22_top_end_before_dying_begin",
            r#"END { print "E0\n"; } BEGIN { die "BOOM\n"; } END { print "E2\n"; }"#,
        ),
        (
            "g22_sub_end_before_dying_begin",
            r#"use strict; sub f { END { print "E0\n"; } } BEGIN { die "BOOM\n"; }"#,
        ),
        (
            "g22_if_end_before_dying_begin",
            r#"if (0) { END { print "E0\n"; } } BEGIN { die "BOOM\n"; }"#,
        ),
        (
            "g22_end_before_and_inside_dying_begin_lifo",
            r#"END { print "E0\n"; } BEGIN { END { print "E1\n"; } die "BOOM\n"; } END { print "E2\n"; }"#,
        ),
        (
            "g22_end_captures_my_mutated_by_dying_begin",
            r#"my $x = 7; END { print "E:$x\n"; } BEGIN { $x = 9; die "BOOM\n"; }"#,
        ),
        // G23: package switch away from and back to main & qualified main::const / 2 (PT-01).
        (
            "g23_package_roundtrip_main_const_div",
            r#"use constant foo => 10; package Q; package main; print foo / 2, "\n";"#,
        ),
        (
            "g23_qualified_main_const_div_from_other_pkg",
            r#"use constant foo => 10; package Q; print main::foo / 2, "\n";"#,
        ),
        (
            "g23_qualified_other_pkg_const_div_from_main",
            r#"package P; use constant K => 12; package main; print P::K / 3, "\n";"#,
        ),
        (
            "g23_block_pkg_qualified_and_unqualified_const_div",
            r#"use constant foo => 10; { package Q; print main::foo / 2, "\n"; } print foo / 2, "\n";"#,
        ),
        // G24: cross-block & exited-block `use strict` aborts before BEGIN/use (SE-04 / PT-01).
        (
            "g24_outer_strict_before_block_begin",
            r#"use strict; $undecl = 1; { BEGIN { print "RAN\n"; exit 0; } }"#,
        ),
        (
            "g24_outer_strict_before_sub_begin",
            r#"use strict; $undecl = 1; sub f { BEGIN { print "RAN\n"; exit 0; } }"#,
        ),
        (
            "g24_exited_strict_block_before_begin",
            r#"{ use strict; $undecl = 1; } BEGIN { print "RAN\n"; exit 0; }"#,
        ),
        (
            "g24_if_then_strict_before_else_begin",
            r#"use strict; if (0) { $undecl = 1; } else { BEGIN { print "RAN\n"; exit 0; } }"#,
        ),
        (
            "g24_if_cond_strict_before_then_begin",
            r#"use strict; if ($undecl) { BEGIN { print "RAN\n"; exit 0; } }"#,
        ),
        (
            "g24_exited_strict_block_before_use_mod",
            r#"{ use strict; $undecl = 1; } BEGIN { $INC{"M.pm"}=1; *M::import=sub{ print "IMP\n" }; } use M;"#,
        ),
        // G25: unparenthesized `fc` & `fc ()` overrides (`use subs "fc"`, `*CORE::GLOBAL::fc`) under `use feature "fc"` (PT-01).
        (
            "g25_use_subs_fc_unparen_list",
            r#"use feature "fc"; use subs "fc"; sub fc { join(",", @_) } print fc "A", "B"; print "\n";"#,
        ),
        (
            "g25_core_global_fc_unparen_list",
            r#"use feature "fc"; BEGIN { *CORE::GLOBAL::fc = sub { join(",", @_) }; } print fc "A", "B"; print "\n";"#,
        ),
        (
            "g25_use_subs_fc_proto0_div",
            r#"use feature "fc"; use subs "fc"; sub fc () { 10 } print fc / 2, "\n";"#,
        ),
        (
            "g25_core_global_fc_proto0_div",
            r#"use feature "fc"; BEGIN { *CORE::GLOBAL::fc = sub () { 10 }; } print fc / 2, "\n";"#,
        ),
        (
            "g25_local_sub_fc_without_use_subs_keeps_builtin",
            r#"use feature "fc"; sub fc { join(",", @_) } print fc "A", "B"; print "\n";"#,
        ),
        // G26: `state` variables shared with `BEGIN` (PT-01).
        (
            "g26_state_scalar_top_begin",
            r#"use feature "state"; state $x; BEGIN { $x = 42 } print(($x//"u"), "\n");"#,
        ),
        (
            "g26_state_scalar_loop_begin",
            r#"use feature "state"; for my $i (1, 2) { state $x; BEGIN { $x = 42 } print "$i:", ($x//"u"), "\n"; $x = $i; }"#,
        ),
        (
            "g26_state_scalar_init_begin",
            r#"use feature "state"; state $x = 99; BEGIN { $x = 42 } print "$x\n";"#,
        ),
        (
            "g26_state_scalar_loop_init_begin",
            r#"use feature "state"; for my $i (1, 2) { state $x = 99; BEGIN { $x = 42 } print "$i:$x\n"; $x = $i; }"#,
        ),
        (
            "g26_state_sub_begin",
            r#"use feature "state"; sub f { state $x; BEGIN { $x = 42 } return ++$x; } print f(), ",", f(), "\n";"#,
        ),
        (
            "g26_state_arr_hash_begin",
            r#"use feature "state"; state @a; state %h; BEGIN { @a = (1, 2); %h = (k => 3); } print join(",", @a), "|", $h{k}, "\n";"#,
        ),
        // Invariant-refutation regressions R1-R7 (PT-01, SE-04):
        (
            "r1_line_directive_file_across_begin",
            "#line 100 \"fake.pl\"\nBEGIN { our $L = __LINE__; our $F = __FILE__; }\nuse feature \"fc\";\nprint \"$L|$F|\", __LINE__, \"|\", __FILE__, \"\\n\";",
        ),
        (
            "r2_utf8_qw_under_hint_h",
            "BEGIN { $^H |= 0x00800000; }\nmy ($s) = qw(é);\nprint((utf8::is_utf8($s)?\"U\":\"B\"), \"|\", ord(uc($s)), \"\\n\");",
        ),
        (
            "r2_utf8_raw_eval_heredoc",
            "eval qq{BEGIN { \\$^H |= 0x00800000; }\nmy \\$s = <<'EOF';\n\\xc3\\xa9\nEOF\nchomp \\$s;\nprint((utf8::is_utf8(\\$s)?\"U\":\"B\"), \"|\", ord(uc(\\$s)), \"\\n\");}; print \"ERR:\\$@\" if \\$@;",
        ),
        (
            "r3_sub_end_keyword_before_dying_begin",
            r#"sub END { print "SUB_END\n"; } BEGIN { die "BOOM\n"; }"#,
        ),
        (
            "r4_undef_constant_clears_proto_and_const",
            r#"use constant K => 10; BEGIN { undef &K; } sub K { "S:@_" } print K "hi", "\n";"#,
        ),
        (
            "r5_for_list_strict_before_begin",
            r#"use strict; for my $i ($undecl) { BEGIN { print "RAN\n"; exit 0; } }"#,
        ),
        (
            "r5_cfor_init_strict_before_begin",
            r#"use strict; for (my $i = $undecl; $i < 1; $i++) { BEGIN { print "RAN\n"; exit 0; } }"#,
        ),
        (
            "r5_cfor_cond_strict_before_begin",
            r#"use strict; for (my $i = 0; $i < $undecl; $i++) { BEGIN { print "RAN\n"; exit 0; } }"#,
        ),
        (
            "r5_given_topic_strict_before_begin",
            r#"use strict; use feature "switch"; no warnings "experimental::smartmatch"; given ($undecl) { BEGIN { print "RAN\n"; exit 0; } }"#,
        ),
        (
            "r5_ternary_cond_strict_before_do_begin",
            r#"use strict; my $x = $undecl ? do { BEGIN { print "RAN\n"; exit 0; } } : 1;"#,
        ),
        (
            "r6_core_global_length_proto0_div",
            r#"BEGIN { *CORE::GLOBAL::length = sub () { 10 }; } print length / 2, "\n";"#,
        ),
        (
            "r6_use_subs_length_proto0_div",
            r#"use subs "length"; sub length () { 10 } print length / 2, "\n";"#,
        ),
        (
            "r6_use_constant_print_and_length_do_not_shadow_core",
            r#"use constant print => 3; use constant length => 10; print join("|", length("abcd"), main::print(), main::length()), "\n";"#,
        ),
        (
            "r6_use_subs_non_overridable_print_stays_core",
            r#"use subs "print"; sub print () { 10 } print "still_core\n";"#,
        ),
        (
            "r6_use_constant_die_does_not_shadow_core_die",
            r#"use constant die => 42; eval { die "boom\n" }; print $@, main::die(), "\n";"#,
        ),
        (
            "r5_strict_subs_bareword_does_not_abort_begin",
            r#"use strict "subs"; my $x = BAREWORD; BEGIN { print "RAN\n"; exit 0; }"#,
        ),
        (
            "r7_if_cond_my_visible_in_body_begin_under_strict",
            r#"use strict; if (my $x = 10) { BEGIN { $x = 99 } print "$x\n"; }"#,
        ),
        (
            "r7_our_inside_begin_does_not_leak_scope",
            r#"use strict; BEGIN { our $OK = 1; } print "$OK\n";"#,
        ),
        (
            "r8_say_print_special_line_file_pkg_tokens",
            "use feature 'say';\nuse feature 'fc';\nsay __LINE__;\nsay __PACKAGE__;\nprint __LINE__;\nprint \"\\n\";",
        ),
        (
            "r9_svreadonly_in_string_eval_after_preinstalled_sub",
            r#"use strict; sub mk_ref { my $x = 1; return \$x; } my $r = mk_ref(); eval q{ Internals::SvREADONLY($$r, 1) }; eval { $$r = 2 }; print(($@ ? "RO" : "RW"), "\n");"#,
        ),
        (
            "r9_comment_evaluations_substring_preserves_preinstalled_sub_parity",
            "# polynomial evaluations comment\nuse strict; use warnings;\nsub run_small { my ($acc,$x,$i)=(0.0,0.0001,0.0); while ($i < 100.0) { $acc += $x; $x += 0.01; $i += 1.0; } return ($acc, $i); }\nmy ($a, $n) = run_small();\nprintf \"%.2f|%.0f|evaluations\\n\", $a, $n;\n",
        ),
    ];

    for (name, code) in cases {
        assert_diff_matches_perl(name, code);
    }
}

#[test]
fn diff_round5_audit_g27_to_g32_regressions() {
    let cases: &[(&str, &str)] = &[
        // G27: sub BEGIN / main::BEGIN / Foo::BEGIN / { sub BEGIN } / sub main::END / UNITCHECK / CHECK / INIT (PT-01).
        (
            "g27_sub_begin_order",
            r#"sub BEGIN { print "B1\n"; } BEGIN { print "B2\n"; } print "R\n";"#,
        ),
        (
            "g27_sub_begin_const_div",
            r#"sub BEGIN { *K = sub () { 10 }; } print K / 2, "\n";"#,
        ),
        (
            "g27_sub_begin_override_feature",
            r#"sub BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "fc"; print fc("A"), "\n";"#,
        ),
        (
            "g27_sub_main_begin",
            r#"sub main::BEGIN { print "B1\n"; } print "R\n";"#,
        ),
        (
            "g27_sub_foo_begin",
            r#"sub Foo::BEGIN { print "B1:", __PACKAGE__, "\n"; } print "R\n";"#,
        ),
        (
            "g27_block_sub_begin",
            r#"use strict; { sub BEGIN { print "BB\n"; } } print "R\n";"#,
        ),
        (
            "g27_sub_main_end",
            r#"sub main::END { print "E1\n"; } print "R\n";"#,
        ),
        (
            "g27_sub_foo_end_before_die",
            r#"sub Foo::END { print "E1\n"; } BEGIN { die "BOOM\n"; }"#,
        ),
        (
            "g27_sub_in_sub_end_before_die",
            r#"sub f { sub END { print "SUB_END\n"; } } BEGIN { die "BOOM\n"; }"#,
        ),
        (
            "g27_sub_main_unitcheck_check_init",
            r#"sub main::UNITCHECK { print "U1\n"; } sub main::CHECK { print "C1\n"; } sub main::INIT { print "I1\n"; } BEGIN { print "B1\n"; } print "R\n";"#,
        ),
        (
            "g27_strict_before_sub_main_begin",
            r#"use strict; $undecl = 1; sub main::BEGIN { print "RAN\n"; exit 0; }"#,
        ),
        // G28 sibling: raw UTF-8 regex body under $^H |= 0x00800000 inside string eval (PT-01).
        (
            "g28_eval_regex_utf8_hint",
            r#"eval qq{ BEGIN { \$^H |= 0x00800000; } my \$s = "\xc3\xa9"; print((\$s =~ /^\xc3\xa9\$/ ? "MATCH" : "NO"), "\n"); }; print "ERR:$@" if $@;"#,
        ),
        // G29: parse-time constant folding across later BEGIN undef/delete/redef (PT-01).
        (
            "g29_undef_const",
            r#"use constant K => 10; print K, "\n"; BEGIN { undef &K; }"#,
        ),
        (
            "g29_undef_const_paren",
            r#"use constant K => 10; print K(), "\n"; BEGIN { undef &K; }"#,
        ),
        (
            "g29_redef_const_glob",
            r#"use constant K => 10; print K, "|"; BEGIN { no warnings "redefine"; *K = sub () { 20 }; } print K, "\n";"#,
        ),
        (
            "g29_redef_const_glob_then_undef",
            r#"use constant K => 10; print K, "|"; BEGIN { no warnings "redefine"; *K = sub () { 20 }; } print K, "|"; BEGIN { undef &K; } print defined(&K) ? "D" : "U", "\n";"#,
        ),
        (
            "g29_delete_const_then_redef",
            r#"use constant K => 10; print K / 2, "|"; BEGIN { delete $main::{K}; } sub K { "S:".join(",",@_) } print K("a","b"), "\n";"#,
        ),
        (
            "g29_sub_proto0_undef_redef",
            r#"sub f () { 10 } print f / 2, "|"; BEGIN { undef &f; *f = sub { join(",", @_) }; } print f("a", "b"), "\n";"#,
        ),
        (
            "g29_const_hash_autoquote",
            r#"use constant K => 10; my %h = (K => 1, 10 => 2); print "$h{K}|$h{+K}|$h{K()}\n"; BEGIN { undef &K; }"#,
        ),
        (
            "g29_arrayref_const_undef",
            r#"use constant A => [1, 2]; print A->[0], "\n"; BEGIN { undef &A; }"#,
        ),
        (
            "g29_list_const_undef",
            r#"use constant L => (1, 2); print join(",", L), "\n"; BEGIN { undef &L; }"#,
        ),
        (
            "g29_cross_utf8_const_undef",
            "use utf8; use constant E => \"é\"; no utf8; print ord(E), \"\\n\"; BEGIN { undef &E; }",
        ),
        // G30: evalbytes overrides via use subs and *CORE::GLOBAL::evalbytes (PT-01).
        (
            "g30_cg_evalbytes_proto0_div",
            r#"use feature "evalbytes"; BEGIN { *CORE::GLOBAL::evalbytes = sub () { 10 }; } print evalbytes / 2, "\n";"#,
        ),
        (
            "g30_use_subs_evalbytes_proto0_div",
            r#"use feature "evalbytes"; use subs "evalbytes"; sub evalbytes () { 10 } print evalbytes / 2, "\n";"#,
        ),
        (
            "g30_use_subs_evalbytes_unparen_and_paren",
            r#"use feature "evalbytes"; use subs "evalbytes"; sub evalbytes { "EB:".join(",", @_) } print evalbytes "A", "B"; print "|", evalbytes("C", "D"), "\n";"#,
        ),
        (
            "g30_cg_evalbytes_unparen_and_paren",
            r#"use feature "evalbytes"; BEGIN { *CORE::GLOBAL::evalbytes = sub { "CG:".join(",", @_) }; } print evalbytes "A", "B"; print "|", evalbytes("C", "D"), "\n";"#,
        ),
        (
            "g30_core_evalbytes_bypass",
            r#"use feature "evalbytes"; use subs "evalbytes"; sub evalbytes { "OV" } print evalbytes("x"), "|", CORE::evalbytes("1+2"), "\n";"#,
        ),
        // G31: strict validation before expression-nested do/eval/sub BEGIN (PT-01, SE-04).
        (
            "g31_assign_do_begin",
            r#"use strict; $undecl = do { BEGIN { print "RAN\n"; exit 0; } 1 };"#,
        ),
        (
            "g31_add_do_begin",
            r#"use strict; my $a = $undecl + do { BEGIN { print "RAN\n"; exit 0; } 1 };"#,
        ),
        (
            "g31_list_do_begin",
            r#"use strict; my @x = ($undecl, do { BEGIN { print "RAN\n"; exit 0; } 1 });"#,
        ),
        (
            "g31_arrayref_do_begin",
            r#"use strict; my $r = [$undecl, do { BEGIN { print "RAN\n"; exit 0; } 1 }];"#,
        ),
        (
            "g31_hashref_do_begin",
            r#"use strict; my $r = { a => $undecl, b => do { BEGIN { print "RAN\n"; exit 0; } 1 } };"#,
        ),
        (
            "g31_call_args_do_begin",
            r#"use strict; sub f {} f($undecl, do { BEGIN { print "RAN\n"; exit 0; } 1 });"#,
        ),
        (
            "g31_eval_block_begin",
            r#"use strict; my $x = $undecl + eval { BEGIN { print "RAN\n"; exit 0; } 1 };"#,
        ),
        (
            "g31_anon_sub_begin",
            r#"use strict; my $x = $undecl + (sub { BEGIN { print "RAN\n"; exit 0; } 1 })->();"#,
        ),
        (
            "g31_grep_expr_do_begin",
            r#"use strict; my @r = grep $undecl, do { BEGIN { print "RAN\n"; exit 0; } 1 };"#,
        ),
        (
            "g31_ternary_then_before_else_begin",
            r#"use strict; my $a = 1; my $x = ($a ? $undecl : do { BEGIN { print "RAN\n"; exit 0; } 2 });"#,
        ),
        (
            "g31_subscript_do_begin",
            r#"use strict; my $x = $undecl[do { BEGIN { print "RAN\n"; exit 0; } 0 }];"#,
        ),
        // G32: lexical_subs my sub / state sub prototypes across splice-relexing & scope exit (PT-01).
        (
            "g32_my_sub_proto0_div",
            r#"use feature "lexical_subs"; my sub f () { 10 } print f / 2, "\n";"#,
        ),
        (
            "g32_my_sub_scope_exit",
            r#"use feature "lexical_subs"; { my sub f () { 10 } print f / 2, "|"; } sub f { join(",", @_) } print f("a", "b"), "\n";"#,
        ),
        (
            "g32_state_sub_proto0_div",
            r#"use feature "lexical_subs", "state"; state sub f () { 10 } print f / 2, "\n";"#,
        ),
        (
            "g32_my_sub_nested_shadow_pop",
            r#"use feature "lexical_subs"; { my sub f () { 10 } { my sub f { "INNER:@_" } print f("a", "b"), "|"; } print f / 2, "\n"; }"#,
        ),
    ];

    for (name, code) in cases {
        assert_diff_matches_perl(name, code);
    }

    // G28: per-file source_is_raw_latin1 isolation across require and do FILE (PT-01, SE-03).
    let td = std::env::temp_dir().join(format!(
        "perlrs_g28_iso_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&td).expect("create G28 temp dir");
    let u_pm = td.join("U.pm");
    let u_pl = td.join("u.pl");
    let l_pm = td.join("L.pm");
    let l_pl = td.join("l.pl");
    let m1 = td.join("m1.pl");
    let m2 = td.join("m2.pl");
    let m3 = td.join("m3.pl");
    let m4 = td.join("m4.pl");
    let l_use_utf8 = td.join("l_use_utf8.pl");
    let m5 = td.join("m5.pl");
    let m6 = td.join("m6.pl");
    let m7 = td.join("m7.pl");
    std::fs::write(
        &u_pm,
        "package U;\nBEGIN { $^H |= 0x00800000; }\nsub val { my $s = \"é\"; my $u = uc($s); (utf8::is_utf8($s)?\"U\":\"B\").\"|\".ord($u) }\n1;\n"
            .as_bytes(),
    )
    .expect("write U.pm");
    std::fs::write(
        &u_pl,
        "BEGIN { $^H |= 0x00800000; }\nmy $s = \"é\";\nmy $u = uc($s);\n(utf8::is_utf8($s)?\"U\":\"B\").\"|\".ord($u);\n"
            .as_bytes(),
    )
    .expect("write u.pl");
    std::fs::write(
        &l_pm,
        b"package L;\nBEGIN { $^H |= 0x00800000; }\nmy $s = \"\xff\";\n1;\n",
    )
    .expect("write L.pm");
    std::fs::write(
        &l_pl,
        b"BEGIN { $^H |= 0x00800000; }\nmy $s = \"\xff\";\n1;\n",
    )
    .expect("write l.pl");
    std::fs::write(&l_use_utf8, b"use utf8;\nmy $s = \"\xff\";\n1;\n")
        .expect("write l_use_utf8.pl");
    std::fs::write(&m1, b"# \xff\nBEGIN { require U; }\nprint U::val(), \"\\n\";\n")
        .expect("write m1.pl");
    let mut m2_bytes = b"# \xff\nmy $r = do \"".to_vec();
    m2_bytes.extend_from_slice(u_pl.to_string_lossy().as_bytes());
    m2_bytes.extend_from_slice(b"\";\ndie $@ if $@;\nprint \"$r\\n\";\n");
    std::fs::write(&m2, &m2_bytes).expect("write raw m2.pl");
    std::fs::write(
        &m3,
        "# é\nBEGIN { require L; }\nprint \"OK\\n\";\n".as_bytes(),
    )
    .expect("write m3.pl");
    std::fs::write(
        &m4,
        format!(
            "# é\nmy $r = do \"{}\";\nprint($@ ? \"ERR\\n\" : \"OK\\n\");\n",
            l_pl.display()
        )
        .as_bytes(),
    )
    .expect("write m4.pl");
    std::fs::write(
        &m5,
        "use utf8;\nmy $x = \"é\";\nBEGIN { require L; }\nprint \"OK\\n\";\n".as_bytes(),
    )
    .expect("write m5.pl");
    std::fs::write(
        &m6,
        "use utf8;\nmy $x = \"é\";\neval { require L; };\nprint(($@ ? \"ERR\" : \"NOERR\"), \"|\", length($x), \"\\n\");\n".as_bytes(),
    )
    .expect("write m6.pl");
    std::fs::write(
        &m7,
        format!(
            "use utf8;\nmy $x = \"é\";\nmy $r = do \"{}\";\nprint((defined($r) ? \"DEF\" : \"UNDEF\"), \"|\", ($@ ? \"ERR\" : \"NOERR\"), \"|\", length($x), \"\\n\");\n",
            l_use_utf8.display()
        )
        .as_bytes(),
    )
    .expect("write m7.pl");

    let inc_arg = td.to_string_lossy().into_owned();
    for (label, script) in [
        ("g28_l1_req_u8", &m1),
        ("g28_l1_do_u8", &m2),
        ("g28_u8_req_l1", &m3),
        ("g28_u8_do_l1", &m4),
        ("g28_use_utf8_main_req_l1", &m5),
        ("g28_use_utf8_main_rt_req_l1", &m6),
        ("g28_use_utf8_main_do_l1_use_utf8", &m7),
    ] {
        let sp = script.to_string_lossy().into_owned();
        let (p_out, p_err, p_rc) = run_bin("perl", &["-I", &inc_arg, &sp]);
        let (r_out, r_err, r_rc) = run_bin(PERLRS_BIN, &["-I", &inc_arg, &sp]);
        assert_eq!(
            r_rc, p_rc,
            "[{label}] rc mismatch: perlrs={r_rc} perl={p_rc}\nperlrs stderr: {r_err}\nperl stderr: {p_err}"
        );
        if p_rc == 0 {
            assert_eq!(r_out, p_out, "[{label}] stdout mismatch");
        }
    }
    let _ = std::fs::remove_dir_all(&td);

    // Additional G27-G32 sibling regressions: lexical_subs builtin overrides,
    // readonly + ref-to-constant + clean %main:: stash, subscript strict checks before BEGIN,
    // and qualified phase/constant forms.
    for (label, code) in [
        (
            "g32_my_sub_override_length",
            r#"use feature "lexical_subs"; my sub length () { 10 } print length / 2, "\n";"#,
        ),
        (
            "g32_my_sub_override_fc",
            r#"use feature "lexical_subs", "fc"; my sub fc () { 10 } print fc / 2, "\n";"#,
        ),
        (
            "g32_my_sub_override_say",
            r#"use feature "lexical_subs", "say"; my sub say () { 10 } print say / 2, "\n";"#,
        ),
        (
            "g32_my_sub_override_evalbytes",
            r#"use feature "lexical_subs", "evalbytes"; my sub evalbytes () { 10 } print evalbytes / 2, "\n";"#,
        ),
        (
            "g32_state_sub_proto_scope",
            r#"use feature "state", "lexical_subs"; sub f { "P:@_" } { state sub f () { 10 } print f / 2, "|"; } print f("a"), "\n";"#,
        ),
        (
            "g29_readonly_ref_and_clean_stash",
            r#"use strict; use Scalar::Util qw(readonly); BEGIN { require constant; constant->import(K => "immutable_str"); } my $rk = \K; eval { $$rk = "X" }; my $ro_die = ($@ =~ /read-only/) ? 1 : 0; my $leak = scalar(grep { /cfold/ } keys %main::); print (readonly(K) ? 1 : 0), ":$ro_die:$leak:", K, "\n";"#,
        ),
        (
            "g29_qual_const_redef",
            r#"package P; use constant K => 10; package main; print P::K / 2, "|"; BEGIN { no warnings "redefine"; *P::K = sub () { 20 }; } print P::K / 2, "\n";"#,
        ),
        (
            "g29_list_const_redef",
            r#"use constant L => (1, 2, 3); my @a = L; BEGIN { no warnings "redefine"; *L = sub () { (4, 5) }; } my @b = L; print join(",", @a), "|", join(",", @b), "\n";"#,
        ),
        (
            "g31_hash_arr_strict_before_begin",
            r#"use strict; my %h = (k => 1); my @a = (2); my $v = $h{k} + $a[0]; BEGIN { 1 } print "$v\n";"#,
        ),
        (
            "g31_undef_hash_arr_before_begin",
            r#"use strict; my $v = $uh{do { BEGIN { print "RAN\n"; exit 0; } "k" }};"#,
        ),
        (
            "g27_leading_colon_begin_end",
            r#"sub ::BEGIN { print "B1\n"; } sub ::END { print "E1\n"; } print "R\n";"#,
        ),
        (
            "g29_folded_const_doreq_non_lvalue_err",
            r#"my $slot = 10; sub state () { "S0" }; BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "state"; $slot=undef; state //= 42; print "$slot\n";"#,
        ),
        (
            "g31_cfor_init_my_in_cond_step_before_begin",
            r#"use strict; my $s = 0; for (my $i = 0; $i < 4; $i++) { $s += $i; } BEGIN { 1 } print "$s\n";"#,
        ),
        (
            "g31_if_cond_my_in_elsif_before_begin",
            r#"use strict; if (my $x = 0) { print "no\n"; } elsif ($x < 1) { print "yes:$x\n"; } BEGIN { 1 }"#,
        ),
        (
            "g29_empty_list_const_not_folded_on_undef",
            r#"use constant E => (); my @a = (1, E, 2); BEGIN { undef &E; } print join(",", @a), "\n";"#,
        ),
        (
            "g30_delete_core_global_evalbytes_restores_builtin",
            r#"use feature "evalbytes"; BEGIN { *CORE::GLOBAL::evalbytes = sub { "CG" }; } BEGIN { delete $CORE::GLOBAL::{evalbytes}; } print evalbytes("2+3"), "\n";"#,
        ),
        (
            "g30_delete_main_subs_evalbytes_restores_builtin",
            r#"use feature "evalbytes"; use subs "evalbytes"; BEGIN { delete $main::{evalbytes}; } print evalbytes("2+3"), "\n";"#,
        ),
        (
            "g32_my_sub_proto0_across_package_stmt_and_block",
            r#"use feature "lexical_subs"; my sub f () { 10 } package Other; print f / 2, "|"; package Third { print f / 2, "|"; } print f / 2, "\n";"#,
        ),
        (
            "g29_g30_core_global_const_sub_cycle",
            r#"use feature "evalbytes", "fc"; BEGIN { *CORE::GLOBAL::evalbytes = sub () { 10 }; *CORE::GLOBAL::fc = sub () { 10 }; } print evalbytes / 2, "|", fc / 2, "|"; BEGIN { delete $CORE::GLOBAL::{evalbytes}; delete $CORE::GLOBAL::{fc}; } print evalbytes("3+4"), "|", fc("AB"), "|"; BEGIN { *CORE::GLOBAL::evalbytes = sub () { 20 }; *CORE::GLOBAL::fc = sub () { 20 }; } print evalbytes / 2, "|", fc / 2, "\n";"#,
        ),
    ] {
        assert_diff_matches_perl(label, code);
    }
}

#[test]
fn diff_round6_audit_g33_to_g36_regressions() {
    let cases: &[(&str, &str)] = &[
        // G33: single-execution BEGIN/END/use across speculative parser backtracks (PT-01).
        (
            "g33_ternary_else_do_begin",
            r#"my $x = 1 ? 2 : do { BEGIN { print "B\n"; } 3 }; print "$x\n";"#,
        ),
        (
            "g33_ternary_else_eval_begin",
            r#"my $x = 1 ? 2 : eval { BEGIN { print "B\n"; } 3 }; print "$x\n";"#,
        ),
        (
            "g33_ternary_else_anon_sub_begin",
            r#"my $x = 1 ? 2 : (sub { BEGIN { print "B\n"; } 3 })->(); print "$x\n";"#,
        ),
        (
            "g33_chained_ternary_else_do_begin",
            r#"my $x = 0 ? 1 : 0 ? 2 : do { BEGIN { print "B\n"; } 3 }; print "$x\n";"#,
        ),
        (
            "g33_ternary_else_do_begin_const_fold",
            r#"our $n; my $x = 0 ? 2 : do { BEGIN { $n++; *K = sub () { 10 }; } K / 2 }; print "$n|$x\n";"#,
        ),
        (
            "g33_ternary_else_nested_paren_ternary_begin",
            r#"my $x = 1 ? 2 : (1 ? do { BEGIN { print "B\n"; } 3 } : 4) + 10; print "$x\n";"#,
        ),
        (
            "g33_ref_paren_do_begin_slice",
            r#"my $r = \(do { BEGIN { print "B\n"; } (10, 20) })[0]; print "$$r\n";"#,
        ),
        (
            "g33_ref_paren_do_begin_arrow",
            r#"my $r = \(do { BEGIN { print "B\n"; } [10, 20] })->[0]; print "$$r\n";"#,
        ),
        (
            "g33_say_indirect_block_begin",
            r#"use feature "say"; say { do { BEGIN { print "B\n"; } "x" } } + 1;"#,
        ),
        (
            "g33_sub_begin_in_ternary_else",
            r#"my $x = 1 ? 2 : do { sub BEGIN { print "B\n"; } 3 }; print "$x\n";"#,
        ),
        // G34: constant-sub folding across fat-arrow parens, sub-expressions, regex/s///e,
        // indirect print fh, inlinable closures, and pure const-foldable bodies (PT-01).
        (
            "g34_const_paren_fat_arrow_undef",
            r#"use constant K => 10; my %h = (K() => "b"); print "$h{10}\n"; BEGIN { undef &K; }"#,
        ),
        (
            "g34_const_interp_ternary_undef",
            r#"use constant K => 10; print "@{[ 1 ? K : 0 ]}\n"; BEGIN { undef &K; }"#,
        ),
        (
            "g34_const_interp_do_block_undef",
            r#"use constant K => 10; print "@{[ do { K } ]}\n"; BEGIN { undef &K; }"#,
        ),
        (
            "g34_const_regex_interp_undef",
            r#"use constant K => 10; my $s = "10"; print +($s =~ /^@{[K]}$/) ? "Y" : "N", "\n"; BEGIN { undef &K; }"#,
        ),
        (
            "g34_const_subst_eval_undef",
            r#"use constant K => 10; my $s = "a"; $s =~ s/a/K/e; print "$s\n"; BEGIN { undef &K; }"#,
        ),
        (
            "g34_const_print_fh_undef",
            r#"use constant FH => *STDOUT; print FH "HI\n"; BEGIN { undef &FH; }"#,
        ),
        (
            "g34_const_inlinable_closure_undef",
            r#"BEGIN { my $x = 42; *K = sub () { $x }; } print K, "\n"; BEGIN { undef &K; }"#,
        ),
        (
            "g34_const_inlinable_closure_distinct_instances",
            r#"BEGIN { for my $p ([A => 10], [B => 20]) { my ($n, $v) = @$p; no strict "refs"; *$n = sub () { $v }; } } print A + B, "\n"; BEGIN { undef &A; undef &B; }"#,
        ),
        (
            "g34_const_pure_arith_body_undef",
            r#"sub f () { 2 + 3 } print f * 2, "\n"; BEGIN { undef &f; }"#,
        ),
        (
            "g34_const_pure_concat_body_undef",
            r#"sub f () { "a" . "b" } print f, "\n"; BEGIN { undef &f; }"#,
        ),
        (
            "g34_const_div_zero_body_not_folded_at_compile_time",
            r#"sub f () { 1 / 0 } print "OK\n";"#,
        ),
        // G35: strict vars check before BEGIN in statement modifiers and indirect print fh (PT-01, SE-04).
        (
            "g35_strict_mod_if_begin",
            r#"use strict; $undecl if do { BEGIN { print "RAN\n"; exit 0; } 1 };"#,
        ),
        (
            "g35_strict_mod_unless_begin",
            r#"use strict; $undecl unless do { BEGIN { print "RAN\n"; exit 0; } 0 };"#,
        ),
        (
            "g35_strict_mod_while_begin",
            r#"use strict; $undecl while do { BEGIN { print "RAN\n"; exit 0; } 0 };"#,
        ),
        (
            "g35_strict_mod_until_begin",
            r#"use strict; $undecl until do { BEGIN { print "RAN\n"; exit 0; } 1 };"#,
        ),
        (
            "g35_strict_mod_for_begin",
            r#"use strict; $undecl for do { BEGIN { print "RAN\n"; exit 0; } 1 };"#,
        ),
        (
            "g35_strict_mod_foreach_begin",
            r#"use strict; $undecl foreach do { BEGIN { print "RAN\n"; exit 0; } 1 };"#,
        ),
        (
            "g35_strict_return_mod_if_begin",
            r#"use strict; sub g { return $undecl if do { BEGIN { print "RAN\n"; exit 0; } 1 }; }"#,
        ),
        (
            "g35_strict_print_var_fh_begin",
            r#"use strict; print $undecl do { BEGIN { print "RAN\n"; exit 0; } 1 };"#,
        ),
        (
            "g35_strict_print_paren_var_fh_begin",
            r#"use strict; print($undecl do { BEGIN { print "RAN\n"; exit 0; } "hi" });"#,
        ),
        (
            "g35_strict_print_block_fh_begin",
            r#"use strict; print { $undecl } do { BEGIN { print "RAN\n"; exit 0; } "hi" };"#,
        ),
        (
            "g35_strict_print_bareword_fh_begin_ok",
            r#"use strict; print STDOUT do { BEGIN { print "B|"; } "OK\n" };"#,
        ),
        // G36: lexical_subs shadowing package constant subs, my sub state, and state sub feature gate (PT-01).
        (
            "g36_lexsub_shadows_pkg_const_arg",
            r#"use feature "lexical_subs"; sub f () { 10 } { my sub f ($) { "M:$_[0]" } print f 1, "|"; } print f / 2, "\n";"#,
        ),
        (
            "g36_lexsub_shadows_pkg_const_regex",
            r#"use feature "lexical_subs"; sub f () { 10 } { my sub f ($) { "M:$_[0]" } $_ = "a"; print f /a/, "|"; } print f / 2, "\n";"#,
        ),
        (
            "g36_lexsub_shadows_use_const_interp",
            r#"use feature "lexical_subs"; use constant K => 10; { my sub K () { 20 } print "@{[K]}|"; } print "@{[K]}\n"; BEGIN { undef &K; }"#,
        ),
        (
            "g36_lexsub_shadows_const_fh",
            r#"use feature "lexical_subs"; use constant FH => *STDOUT; { my sub FH ($) { "M:$_[0]" } print FH "X\n"; }"#,
        ),
        (
            "g36_my_sub_state_override",
            r#"use feature "state", "lexical_subs"; my sub state () { 10 } print state / 2, "\n";"#,
        ),
        (
            "g36_state_sub_state_override",
            r#"use feature "lexical_subs", "state"; state sub state () { 10 } print state / 2, "\n";"#,
        ),
        (
            "g36_state_sub_without_feature_state_error",
            r#"use feature "lexical_subs"; state sub f () { 10 } print f / 2, "\n";"#,
        ),
        // Additional G33/G34 sibling regressions.
        (
            "g33_hashref_do_begin",
            r#"my $h = { do { BEGIN { print "B\n"; } "a" } => 1 }; print "$h->{a}\n";"#,
        ),
        (
            "g33_print_block_fh_do_begin",
            r#"print { do { BEGIN { print "B|"; } *STDOUT } } "X\n";"#,
        ),
        (
            "g34_qr_interp_const_undef",
            r#"use constant K => 10; my $s = "10"; my $qr = qr/^@{[K]}$/; print +($s =~ $qr) ? "Y" : "N", "\n"; BEGIN { undef &K; }"#,
        ),
        (
            "g34_charnames_interp_const_undef",
            r#"use constant K => 10; print qq{@{[K]}\N{SPACE}ok\n}; BEGIN { undef &K; }"#,
        ),
        (
            "g34_closure_const_readonly_ref",
            r#"BEGIN { my $x = 42; *K = sub () { $x }; } my $r = \K; eval { $$r = 9 }; print +($@ ? "RO" : "MUT"), "|", K, "\n"; BEGIN { undef &K; }"#,
        ),
    ];

    for (name, code) in cases {
        assert_diff_matches_perl_strict_stderr(name, code);
    }
}

#[test]
fn diff_v2_round1_g1_to_g6_regressions() {
    let cases: &[(&str, &str)] = &[
        // G1: interleaved compile-time BEGIN/use/END and splice-relexing inside sub-parsers
        // (`s///e`, `qq{@{[...]}}`, `/(?{...})/`, `/@{[...]}/`) without 3x wantarray duplication (PT-01).
        (
            "v2_g1_subst_e_begin_order_once",
            r#"BEGIN { print "B0|" } my $s = "a"; $s =~ s/a/do { BEGIN { print "B1|" } "Z" }/e; BEGIN { print "B2|" } print "$s\n";"#,
        ),
        (
            "v2_g1_subst_e_end_runs_once",
            r#"my $s = "a"; $s =~ s/a/do { END { print "E|" } "Z" }/e; print "$s|";"#,
        ),
        (
            "v2_g1_subst_e_use_feature_fc_scoped",
            r#"sub fc { "U:$_[0]" } my $s = "a"; $s =~ s/a/do { use feature "fc"; fc("AB") }/e; print "$s|", fc("AB"), "\n";"#,
        ),
        (
            "v2_g1_subst_e_top_use_feature_fc_scoped",
            r#"sub fc { "U:$_[0]" } my $s = "a"; $s =~ s/a/use feature "fc"; fc("AB")/e; print "$s|", fc("AB"), "\n";"#,
        ),
        (
            "v2_g1_qq_interp_use_feature_fc_scoped",
            r#"sub fc { "U:$_[0]" } my $r = qq{@{[ do { use feature "fc"; fc("AB") } ]}}; print "$r|", fc("AB"), "\n";"#,
        ),
        (
            "v2_g1_regex_code_block_use_feature_fc_scoped",
            r#"use re "eval"; sub fc { "U:$_[0]" } our $o; my $s = "a"; $s =~ /a(?{ use feature "fc"; $o = fc("AB") })/; print "$o|", fc("AB"), "\n";"#,
        ),
        (
            "v2_g1_regex_code_block_begin_const_splice",
            r#"use re "eval"; my $s = "a"; $s =~ /a(?{ BEGIN { *K = sub () { 10 }; } })/; print K / 2 + K / 5, "\n";"#,
        ),
        (
            "v2_g1_regex_interp_begin_const_splice",
            r#"my $s = "a"; $s =~ /@{[ do { BEGIN { *K = sub () { 10 }; } "a" } ]}/; print K / 2 + K / 5, "\n";"#,
        ),
        (
            "v2_g1_subst_e_begin_const_splice",
            r#"my $s = "a"; $s =~ s/a/do { BEGIN { *K = sub () { 10 }; } "Z" }/e; print "$s|", K / 2 + K / 5, "\n";"#,
        ),
        // G2: feature_evalbytes in lexer splice-relexing, VmCompileTimeHost key, and print fh detection (PT-01).
        (
            "v2_g2_evalbytes_feature_regex_vs_div",
            r#"sub evalbytes () { 10 } print evalbytes / 2, "|"; { use feature "evalbytes"; $_ = "1+2"; print evalbytes /1\+2/, "|"; } print evalbytes / 2, "\n";"#,
        ),
        (
            "v2_g2_evalbytes_v516_regex_vs_div",
            r#"sub evalbytes () { 10 } print evalbytes / 2, "|"; { use v5.16; $_ = "1+2"; print evalbytes /1\+2/, "|"; } print evalbytes / 2, "\n";"#,
        ),
        (
            "v2_g2_evalbytes_const_print_fh_blocked",
            r#"use constant evalbytes => 10; { use feature "evalbytes"; print evalbytes "1+2", "\n"; }"#,
        ),
        (
            "v2_g2_evalbytes_proto0_print_fh_blocked",
            r#"sub evalbytes () { 10 } { use feature "evalbytes"; print evalbytes "1+2", "\n"; }"#,
        ),
        // G3: qualified constant subs before `=>` are NOT autoquoted and must fold (PT-01).
        (
            "v2_g3_qual_pkg_const_fat_arrow_undef",
            r#"package P; use constant K => "val"; package main; my %h = (P::K => 2); print "$h{val}\n"; BEGIN { undef &P::K; }"#,
        ),
        (
            "v2_g3_main_qual_const_fat_arrow_undef",
            r#"use constant K => "val"; my %h = (main::K => 2); print "$h{val}\n"; BEGIN { undef &K; }"#,
        ),
        (
            "v2_g3_leading_colons_const_fat_arrow_undef",
            r#"use constant K => "val"; my %h = (::K => 2); print "$h{val}\n"; BEGIN { undef &K; }"#,
        ),
        // G4: phase blocks in sub-tail do-blocks must not be compiled 3x by wantarray tail splitting (PT-01).
        (
            "v2_g4_sub_tail_unitcheck_once",
            r#"BEGIN {} sub f { do { UNITCHECK { print "UC|" } "Z" } } my $r = f(); print "$r\n";"#,
        ),
        (
            "v2_g4_sub_tail_check_once",
            r#"BEGIN {} sub f { do { CHECK { print "CK|" } "Z" } } my $r = f(); print "$r\n";"#,
        ),
        (
            "v2_g4_sub_tail_init_once",
            r#"BEGIN {} sub f { do { INIT { print "IN|" } "Z" } } my $r = f(); print "$r\n";"#,
        ),
        (
            "v2_g4_sub_tail_end_can_precompile_once",
            r#"sub f { do { END { print "E|" } "Z" } } my $r = f(); print "$r\n";"#,
        ),
        // G5: `my sub` is runtime-initialized and must not be callable during BEGIN (PT-01).
        (
            "v2_g5_my_sub_not_callable_in_begin",
            r#"use feature "lexical_subs"; sub f { "PKG" } { my sub f { "LEX" } my $r; BEGIN { $r = f(); } print "$r|", f(), "\n"; }"#,
        ),
        (
            "v2_g5_state_sub_callable_in_begin_still_works",
            r#"use feature "lexical_subs", "state"; { state sub f () { 10 } my $r; BEGIN { $r = f(); } print "$r|", f / 2, "\n"; }"#,
        ),
        // G6: %^H{feature_*} requires Perl 5.34 $^H custom feature bits (0x3c00_0000) (PT-01, SE-03).
        (
            "v2_g6_bare_hh_feature_fc_ignored",
            r#"sub fc { "U:$_[0]" } BEGIN { $^H{feature_fc} = 1; } print fc("AB"), "\n";"#,
        ),
        (
            "v2_g6_bare_hh_feature_say_ignored",
            r#"sub say { "U:@_" } BEGIN { $^H{feature_say} = 1; } print say("AB"), "\n";"#,
        ),
        (
            "v2_g6_localize_hh_only_feature_fc_ignored",
            r#"sub fc { "U:$_[0]" } BEGIN { $^H |= 0x00020000; $^H{feature_fc} = 1; } print fc("AB"), "\n";"#,
        ),
        (
            "v2_g6_custom_feature_mask_enables_fc",
            r#"sub fc { "U:$_[0]" } BEGIN { $^H |= 0x3c020000; $^H{feature_fc} = 1; } my $r = fc("AB"); print "$r\n";"#,
        ),
    ];

    for (name, code) in cases {
        assert_diff_matches_perl_strict_stderr(name, code);
    }
}

#[test]
fn diff_v2_round2_g7_to_g13_regressions() {
    let cases: &[(&str, &str)] = &[
        // G7: Heredoc + speculative lex error later on the same line (PT-01, PT-02).
        (
            "v2_g7_use_const_heredoc_and_slash_div_same_line",
            "use constant K => <<'EOF'; print K / 2, \"\\n\";\n42\nEOF\n",
        ),
        (
            "v2_g7_begin_heredoc_and_slash_div_same_line",
            "BEGIN { my $h = <<'EOF'; *K = sub () { $h + 0 }; } print K / 2, \"\\n\";\n42\nEOF\n",
        ),
        (
            "v2_g7_scoped_fc_heredoc_and_sub_fc_slash_div_same_line",
            "{ use feature 'fc'; my $x = <<'EOF'; print fc($x); } sub fc () { 42 } print fc / 2, \"\\n\";\nAB\nEOF\n",
        ),
        (
            "v2_g7_indented_heredoc_use_const_slash_div",
            "use constant K => <<~'EOF'; print K / 2, \"\\n\";\n    42\n    EOF\n",
        ),
        // G8: Main unqualified subs/consts must not leak into non-main packages on relex (PT-01, SE-03).
        (
            "v2_g8_main_const_no_leak_into_pkg_stmt",
            r#"BEGIN {} sub K () { 42 } package Foo; sub K ($) { $_[0] ? "Y" : "N" } $_ = "abc"; print K /b/, "\n";"#,
        ),
        (
            "v2_g8_main_const_no_leak_into_pkg_block",
            r#"BEGIN {} sub K () { 42 } { package Foo; sub K ($) { $_[0] ? "Y" : "N" } $_ = "abc"; print K /b/, ":"; } print K / 2, "\n";"#,
        ),
        (
            "v2_g8_main_const_no_leak_into_pkg_begin_proto",
            r#"sub K () { 42 } { package Foo; BEGIN { *K = sub ($) { $_[0] ? "Y" : "N" } } $_ = "abc"; print K /b/, ":"; } print K / 2, "\n";"#,
        ),
        // G9: Sub-parser named sub pre-install before BEGIN and BEGIN { exit } parent abort (PT-01).
        (
            "v2_g9_subst_e_sub_before_begin",
            r#"my $x="a"; $x =~ s/a/sub foo { 42 } BEGIN { print "B=", foo(), "\n" } "ok"/e; print "R=$x\n";"#,
        ),
        (
            "v2_g9_qq_interp_sub_before_begin",
            r#"my $s = qq{@{[ do { sub foo { 42 } BEGIN { print "B=", foo(), "\n" } "ok" } ]}}; print "R=$s\n";"#,
        ),
        (
            "v2_g9_regex_code_sub_before_begin",
            r#"use re "eval"; "a" =~ /a(?{ sub foo { 42 } BEGIN { print "B=", foo(), "\n" } })/; print "done\n";"#,
        ),
        (
            "v2_g9_qq_interp_begin_exit_suppresses_trailing_syntax_err",
            r#"my $s = "@{[ do { BEGIN { print qq{BYE\n}; exit 0 } 1 } ]}" . + ;"#,
        ),
        (
            "v2_g9_subst_e_begin_exit_suppresses_trailing_syntax_err",
            r#"my $x = "a"; $x =~ s/a/BEGIN { print "BYE\n"; exit 0 } 1/e; {{{{ SYNTAX ERROR"#,
        ),
        // G10: format arg lines evaluate BEGIN interleaved once and splice-relex tail (PT-01).
        (
            "v2_g10_format_begin_runs_once",
            "format STDOUT =\n@<<<\ndo { BEGIN { print \"FB\\n\" } \"ok\" }\n.\nwrite;\n",
        ),
        (
            "v2_g10_format_begin_const_relex_tail",
            "BEGIN {}\nformat STDOUT =\n@<<<\ndo { BEGIN { *K = sub () { 42 } } \"ok\" }\n.\nwrite;\nprint K / 2, \"\\n\";\n",
        ),
        // G11: Prototype/const propagation & folding without BEGIN/use/no (PT-01, PT-02).
        (
            "v2_g11_pkg_block_const_no_begin",
            r#"package A { sub K () { 42 } } print A::K / 2, "\n";"#,
        ),
        (
            "v2_g11_subst_e_const_no_begin",
            r#"my $x="a"; $x =~ s/a/sub K () { 42 } 1/e; print K / 2, "\n";"#,
        ),
        (
            "v2_g11_qq_interp_const_no_begin",
            r#"my $s = "@{[ do { sub K () { 42 } 1 } ]}"; print K / 2, "\n";"#,
        ),
        (
            "v2_g11_regex_code_const_no_begin",
            r#"my $x = "a"; $x =~ /(?{ sub K () { 42 } })/; print K / 2, "\n";"#,
        ),
        (
            "v2_g11_const_fold_no_begin",
            r#"sub K () { 42 } my $a = K; *K = sub () { 99 }; print "$a:", K, "\n";"#,
        ),
        // G12: Package-qualified hash subscript and hash slice keys are not auto-quoted (PT-01).
        (
            "v2_g12_qual_const_hash_subscript",
            r#"package P; use constant K => "x"; package main; my %h = (x => 2, "P::K" => 1); print "$h{P::K}\n";"#,
        ),
        (
            "v2_g12_qual_const_hash_slice",
            r#"package P; use constant K => "x"; package main; my %h = (x => 2, "P::K" => 1); print join(",", @h{P::K}), "\n";"#,
        ),
        (
            "v2_g12_qual_hash_key_strict_subs_rejected",
            r#"use strict "subs"; my %h = ("P::K" => 1); print "$h{P::K}\n";"#,
        ),
        (
            "v2_g12_leading_colons_hash_key",
            r#"use constant K => "x"; my %h = (x => 7, "::K" => 1); print "$h{::K}\n";"#,
        ),
        // G13: Compact numbered $^H feature bundles 0x0400_0000..0x1400_0000 (PT-01, SE-03).
        (
            "v2_g13_caret_h_bundle_510_say",
            r#"BEGIN { $^H |= 0x04000000; } say "hi";"#,
        ),
        (
            "v2_g13_caret_h_bundle_516_fc",
            r#"BEGIN { $^H |= 0x0c000000; } print fc("ABC"), "\n";"#,
        ),
        (
            "v2_g13_caret_h_bundle_516_evalbytes",
            r#"BEGIN { $^H |= 0x0c000000; } print evalbytes("3 + 4"), "\n";"#,
        ),
        (
            "v2_g13_caret_h_bundle_516_then_use_feature_preserves_fc",
            r#"BEGIN { $^H |= 0x0c000000; } use feature "signatures"; print fc("XYZ"), "\n";"#,
        ),
        (
            "v2_g13_caret_h_bundle_516_then_no_feature_fc",
            r#"sub fc { "U:$_[0]" } BEGIN { $^H |= 0x0c000000; } no feature "fc"; print fc("ABC"), "\n";"#,
        ),
        (
            "v2_g13_caret_h_bundle_516_eval_inherits_fc",
            r#"BEGIN { $^H |= 0x0c000000; } print eval q{ fc("DEF") }, "\n";"#,
        ),
        (
            "v2_g13_caret_h_bundle_528_bitwise",
            r#"BEGIN { $^H |= 0x14000000; } print unpack("H*", "A" &. "C"), "\n";"#,
        ),
        (
            "v2_g13_caret_h_bundle_528_then_no_feature_clears_all",
            r#"BEGIN { $^H |= 0x14000000; } no feature; sub say () { 10 } sub fc () { 12 } print say / 2, ":", fc / 2, "\n";"#,
        ),
        (
            "v2_g13_caret_h_bundle_510_then_no_feature_clears_say",
            r#"BEGIN { $^H |= 0x04000000; } no feature; sub say () { 10 } print say / 2, "\n";"#,
        ),
    ];

    for (name, code) in cases {
        assert_diff_matches_perl_strict_stderr(name, code);
    }
}

#[test]
fn diff_v2_r3_gaps_g9_g11_g14_g15_g16() {
    let cases: &[(&str, &str)] = &[
        // G9: sub-parser BEGIN { exit 0 } inside bracket/brace constructs produces clean empty stderr (PT-01).
        (
            "v2_r3_g9_qq_arrayref_trailing_syntax_err",
            r#"my $s = "@{[ do { BEGIN { print qq{BYE\n}; exit 0 } 1 } ]}" . + ;"#,
        ),
        (
            "v2_r3_g9_qq_arrayref_trailing_stmt",
            r#"my $s = "@{[ do { BEGIN { print qq{BYE\n}; exit 0 } 1 } ]}"; print "NO\n";"#,
        ),
        (
            "v2_r3_g9_subst_e_arrayref",
            r#"my $x="a"; $x =~ s/a/[ do { BEGIN { print "BYE\n"; exit 0 } 1 } ]/e;"#,
        ),
        (
            "v2_r3_g9_regex_code_arrayref",
            r#"use re "eval"; "a" =~ /(?{ my $r = [ do { BEGIN { print "BYE\n"; exit 0 } 1 } ] })/;"#,
        ),
        (
            "v2_r3_g9_qq_array_subscript",
            r#"my @a; my $s = "$a[do { BEGIN { print qq{BYE\n}; exit 0 } 0 }]";"#,
        ),
        (
            "v2_r3_g9_qq_hash_subscript",
            r#"my %h; my $s = "$h{do { BEGIN { print qq{BYE\n}; exit 0 } 'k' }}";"#,
        ),
        (
            "v2_r3_g9_qq_two_interp_blocks",
            r#"my $s = "@{[ do { BEGIN { print qq{BYE\n}; exit 0 } 1 } ]} @{[ do { BEGIN { print qq{NO\n} } 1 } ]}";"#,
        ),
        // G11: source_needs_compile_time_host recognizes :prototype(), attributes, and # comments before () (PT-01, PT-02).
        (
            "v2_r3_g11_attr_prototype_div",
            r#"sub K :prototype() { 42 } print K / 2, "\n";"#,
        ),
        (
            "v2_r3_g11_attr_lvalue_prototype_div",
            r#"sub K :lvalue :prototype() { 42 } print K / 2, "\n";"#,
        ),
        (
            "v2_r3_g11_attr_prototype_const_fold",
            r#"sub K :prototype() { 42 } my $a = K; *K = sub { 99 }; print "$a:", K, "\n";"#,
        ),
        (
            "v2_r3_g11_comment_before_proto_const_fold",
            "sub K # c\n () { 42 } my $a = K; *K = sub { 99 }; print \"$a:\", K, \"\\n\";",
        ),
        (
            "v2_r3_g11_comment_between_sub_and_name",
            "sub # c\n K () { 42 } print K / 2, \"\\n\";",
        ),
        // G14: pending_bareword_diags defers to TokenKind::LexError under exact_feature_mode (PT-01).
        (
            "v2_r3_g14_sub_say_then_use_feature_say_uc",
            r#"sub say () { 30 } { use feature "say"; say uc("hi"); } print say / 2, "\n";"#,
        ),
        (
            "v2_r3_g14_sub_say_then_use_feature_say_stdout",
            r#"sub say () { 30 } { use feature "say"; say STDOUT "hi"; } print say / 2, "\n";"#,
        ),
        (
            "v2_r3_g14_sub_fc_then_use_feature_fc_uc",
            r#"sub fc () { 20 } { use feature "fc"; print fc uc("AB"), ":"; } print fc / 2, "\n";"#,
        ),
        (
            "v2_r3_g14_sub_evalbytes_then_use_feature_evalbytes",
            r#"sub evalbytes () { 30 } sub f { "6*7" } { use feature "evalbytes"; print evalbytes f(), ":"; } print evalbytes / 2, "\n";"#,
        ),
        (
            "v2_r3_g14_const_redefined_to_unary_in_begin",
            r#"sub K () { 42 } BEGIN { no warnings "redefine", "prototype"; *K = sub ($) { "U:$_[0]" }; } print K uc("hi"), "\n";"#,
        ),
        (
            "v2_r3_g14_begin_exit_before_bareword_after_str",
            r#"BEGIN { print "BYE\n"; exit 0 } "foo"bar;"#,
        ),
        (
            "v2_r3_g14_begin_die_before_bareword_after_str",
            r#"BEGIN { print "RAN\n"; die "BOOM\n" } "foo"bar;"#,
        ),
        (
            "v2_r3_g14_begin_side_effect_before_bareword_after_str",
            r#"BEGIN { print "SIDE_EFFECT\n" } "foo"bar;"#,
        ),
        (
            "v2_r3_g14_filter_rewrites_bareword_after_str",
            "BEGIN { $INC{\"F14.pm\"} = 1; package F14; use Filter::Util::Call; sub import { filter_add(sub { my $s = filter_read(); s/\"foo\"bar/\"foobar\"/g if $s > 0; $s }); } }\nuse F14;\nprint \"foo\"bar, \"\\n\";\n",
        ),
        // G15: unterminated EOF heredoc defers to TokenKind::LexError under exact_feature_mode (PT-01).
        (
            "v2_r3_g15_begin_exit_before_unterminated_eof_heredoc",
            r#"BEGIN { print "BYE\n"; exit 0 } my $x = <<'EOF';"#,
        ),
        (
            "v2_r3_g15_begin_die_before_unterminated_eof_heredoc",
            r#"BEGIN { print "RAN\n"; die "BOOM\n" } my $x = <<'EOF';"#,
        ),
        // G16: format argument lines execute BEGIN at most once on syntax error or exit (PT-01).
        (
            "v2_r3_g16_format_trailing_plus_err_once",
            "format STDOUT =\n@<<<\ndo { BEGIN { print \"ONCE\\n\" } 1 } +\n.\nwrite;\n",
        ),
        (
            "v2_r3_g16_format_trailing_plus_next_line_once",
            "format STDOUT =\n@<<<\ndo { BEGIN { print \"ONCE\\n\" } 10 } +\n20\n.\nwrite;\n",
        ),
        (
            "v2_r3_g16_format_braced_multiline_once",
            "format STDOUT =\n@<<<\n{\n  do { BEGIN { print \"ONCE\\n\" } 10 } +\n  20\n}\n.\nwrite;\n",
        ),
        (
            "v2_r3_g16_format_braced_multi_stmt_nested_do",
            "format STDOUT =\n@<<<\n{\n  my $x = 1;\n  do { BEGIN { print \"ONCE\\n\" } $x + 1 }\n}\n.\nwrite;\n",
        ),
        (
            "v2_r3_g14_print_const_fh_uc_arg",
            r#"use constant K => "STDOUT"; print K uc("hi"), "\n";"#,
        ),
        (
            "v2_r3_g14_nonprint_const_bareword_err",
            r#"use constant K => 42; my $x = K uc("hi");"#,
        ),
        (
            "v2_r3_g16_format_arrayref_begin_exit_once_clean_stderr",
            "format STDOUT =\n@<<<\n[ do { BEGIN { print \"BYE\\n\"; exit 0 } \"ok\" } ]->[0]\n.\nwrite;\n",
        ),
    ];

    for (name, code) in cases {
        assert_diff_matches_perl_strict_stderr(name, code);
    }

    // G15 Filter::Util::Call EOF heredoc cases via raw stdin (no `-e` synthetic trailing newline).
    use std::io::Write;
    use std::process::Stdio;
    let stdin_cases: &[(&str, &str)] = &[
        (
            "v2_r3_g15_filter_eof_no_trailing_nl",
            "BEGIN { $INC{\"F15S.pm\"} = 1; package F15S; use Filter::Util::Call; my $done = 0; sub import { filter_add(sub { my $s = filter_read(); if ($s == 0 && !$done) { $done = 1; $_ = \"\\nhello\\nEND_HD\\n\"; return 1; } $s }); } }\nuse F15S;\nmy $x = <<'END_HD'; print $x;",
        ),
        (
            "v2_r3_g15_filter_appends_missing_terminator_at_eof",
            "BEGIN { $INC{\"F15T.pm\"} = 1; package F15T; use Filter::Util::Call; my $done = 0; sub import { filter_add(sub { my $s = filter_read(); if ($s == 0 && !$done) { $done = 1; $_ = \"END_HD\\n\"; return 1; } $s }); } }\nuse F15T;\nmy $x = <<'END_HD'; print $x;\nhello\n",
        ),
    ];
    let run_stdin = |bin: &str, src: &str| {
        let mut child = Command::new(bin)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn failed");
        child
            .stdin
            .as_mut()
            .expect("stdin")
            .write_all(src.as_bytes())
            .expect("write stdin");
        let out = child.wait_with_output().expect("wait");
        (
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
            out.status.code().unwrap_or(-1),
        )
    };
    for (name, src) in stdin_cases {
        let (got_o, got_e, got_rc) = run_stdin(PERLRS_BIN, src);
        let (exp_o, exp_e, exp_rc) = run_stdin("perl", src);
        assert_eq!(got_rc, exp_rc, "[{name}] rc mismatch: {got_e}");
        assert_eq!(got_o, exp_o, "[{name}] stdout mismatch");
        assert_eq!(got_e, exp_e, "[{name}] stderr mismatch");
    }
}

#[test]
fn diff_v2_r4_gaps_g18_to_g22() {
    let cases: &[(&str, &str)] = &[
        // G18: format argument line delimiter & brace scanning respects # comments, strings, and q/qq/qr (PT-01).
        (
            "v2_r4_g18_format_comment_apostrophe",
            "format STDOUT =\n@<<<\n\"hi\" # don't\n@<<<\n\"bye\"\n.\nwrite;\n",
        ),
        (
            "v2_r4_g18_format_comment_open_paren",
            "format STDOUT =\n@<<<\n\"hi\" # (\n@<<<\n\"bye\"\n.\nwrite;\n",
        ),
        (
            "v2_r4_g18_format_begin_q_apostrophe",
            "format STDOUT =\n@<<<\ndo { BEGIN { print \"OK\\n\" } q(it's) }\n@<<<\n\"bye\"\n.\nwrite;\n",
        ),
        (
            "v2_r4_g18_format_braced_str_rbrace",
            "format STDOUT =\n@<<<\n{ BEGIN { print \"A\\n\" } \"}\" }\n.\nwrite;\n",
        ),
        (
            "v2_r4_g18_format_braced_str_lbrace",
            "format STDOUT =\n@<<<\n{ BEGIN { print \"A\\n\" } \"{\" }\n.\nwrite;\n",
        ),
        (
            "v2_r4_g18_format_braced_comment_rbrace",
            "format STDOUT =\n@<<<\n{\n  # a } brace\n  BEGIN { print \"OK\\n\" }\n  \"hi\"\n}\n.\nwrite;\n",
        ),
        (
            "v2_r4_g18_format_braced_two_fields",
            "my ($a, $b) = (\"hi\", \"lo\");\nformat STDOUT =\n@<<< @<<<\n{ BEGIN { print \"A\\n\" } $a }, $b\n.\nwrite;\n",
        ),
        (
            "v2_r4_g18_format_unbraced_begin_expr",
            "format STDOUT =\n@<<<\nBEGIN { print \"A\\n\" } \"ok\"\n.\nwrite;\n",
        ),
        (
            "v2_r4_g18_format_unbraced_begin_only",
            "format STDOUT =\n@<<<\nBEGIN { print \"A\\n\" }\n.\nwrite;\n",
        ),
        (
            "v2_r4_g18_format_braced_list_and_hash",
            "format STDOUT =\n@<<< @<<<\n{ 1 }, { 2 }\n.\nwrite;\n",
        ),
        // G19: sub-parser splice-relex after FormatDecl uses expect_term = true (PT-01).
        (
            "v2_r4_g19_format_unbraced_begin_then_regex",
            "format STDOUT =\n@<<<\ndo { BEGIN { sub f () { 42 } } \"a\" }\n.\n/hi/;\nprint \"OK\\n\";\n",
        ),
        (
            "v2_r4_g19_format_braced_begin_then_regex",
            "format STDOUT =\n@<<<\n{\n  BEGIN { sub f () { 42 } }\n  \"a\"\n}\n.\n/hi/;\nprint \"OK\\n\";\n",
        ),
        (
            "v2_r4_g19_qq_interp_div_still_operator",
            r#"print "@{[ do { BEGIN { sub f () { 10 } } f() } ]}" / 2, "\n";"#,
        ),
        // G20: regex interpolation, (?{...}), and s///e execute left-to-right and honor BEGIN { exit } (PT-01).
        (
            "v2_r4_g20_subst_pattern_interp_exit_skips_e",
            r#"my $x = "a"; $x =~ s/@{[ do { BEGIN { print "BYE\n"; exit 0 } "a" } ]}/BEGIN { print "NO\n" } "b"/e;"#,
        ),
        (
            "v2_r4_g20_subst_pattern_interp_exit_skips_non_e",
            r#"my $x = "a"; $x =~ s/@{[ do { BEGIN { print "BYE\n"; exit 0 } "a" } ]}/@{[ do { BEGIN { print "NO\n" } "b" } ]}/;"#,
        ),
        (
            "v2_r4_g20_subst_pattern_reeval_exit_skips_e",
            r#"use re "eval"; my $x = "a"; $x =~ s/(?{ BEGIN { print "BYE\n"; exit 0 } })a/BEGIN { print "NO\n" } "b"/e;"#,
        ),
        (
            "v2_r4_g20_regex_interp_before_reeval_order",
            r#"use re "eval"; "a" =~ /@{[ do { BEGIN { print "1\n" } "a" } ]}(?{ BEGIN { print "2\n" } })/;"#,
        ),
        (
            "v2_r4_g20_regex_reeval_before_interp_order",
            r#"use re "eval"; "a" =~ /(?{ BEGIN { print "1\n" } })@{[ do { BEGIN { print "2\n" } "a" } ]}/;"#,
        ),
        (
            "v2_r4_g20_regex_three_way_order",
            r#"use re "eval"; "a" =~ /(?{ BEGIN { print "1\n" } })@{[ do { BEGIN { print "2\n" } "a" } ]}(?{ BEGIN { print "3\n" } })/;"#,
        ),
        (
            "v2_r4_g20_regex_postponed_order",
            r#"use re "eval"; "a" =~ /(??{ BEGIN { print "1\n" } "a" })@{[ do { BEGIN { print "2\n" } "" } ]}/;"#,
        ),
        (
            "v2_r4_g20_regex_interp_exit_skips_reeval",
            r#"use re "eval"; "a" =~ /@{[ do { BEGIN { print "BYE\n"; exit 0 } "a" } ]}(?{ BEGIN { print "NO\n" } })/;"#,
        ),
        (
            "v2_r4_g20_regex_reeval_exit_skips_interp",
            r#"use re "eval"; "a" =~ /(?{ BEGIN { print "BYE\n"; exit 0 } })@{[ do { BEGIN { print "NO\n" } "a" } ]}/;"#,
        ),
        (
            "v2_r4_g20_qr_interp_before_reeval_order",
            r#"use re "eval"; my $r = qr/@{[ do { BEGIN { print "1\n" } "a" } ]}(?{ BEGIN { print "2\n" } })/;"#,
        ),
        (
            "v2_r4_g20_qr_interp_exit_skips_reeval",
            r#"use re "eval"; my $r = qr/@{[ do { BEGIN { print "BYE\n"; exit 0 } "a" } ]}(?{ BEGIN { print "NO\n" } })/;"#,
        ),
        // G21: CORE::print / CORE::printf constant filehandle followed by bareword/builtin arg (PT-01).
        (
            "v2_r4_g21_core_print_const_fh_uc",
            r#"use constant K => "STDOUT"; CORE::print K uc("hi"), "\n";"#,
        ),
        (
            "v2_r4_g21_core_printf_const_fh_uc",
            r#"use constant K => "STDOUT"; CORE::printf K uc("%s\n"), "hi";"#,
        ),
        // G22: constant my sub K () { 42 } and named sub containing format pre-installed for BEGIN (PT-01).
        (
            "v2_r4_g22_const_my_sub_div_in_begin",
            r#"use feature "lexical_subs"; my sub K () { 42 } BEGIN { print K / 2, "\n"; }"#,
        ),
        (
            "v2_r4_g22_const_my_sub_call_in_begin",
            r#"use feature "lexical_subs"; my sub K () { 42 } BEGIN { print K(), "\n"; }"#,
        ),
        (
            "v2_r4_g22_nonconst_my_sub_still_runtime",
            r#"use feature "lexical_subs"; my sub f () { my $x = 1; 42 } BEGIN { print eval { f() } // "UNDEF", "\n"; }"#,
        ),
        (
            "v2_r4_g22_sub_with_format_callable_in_begin",
            "sub f { format FOO =\n@<<<\n\"hi\"\n.\nreturn 42; }\nBEGIN { print f(), \"\\n\"; }\n",
        ),
        (
            "v2_r4_g22_sub_with_format_write_in_begin",
            "sub f { format STDOUT =\n@<<<\n\"fmt\"\n.\nwrite; return 7; }\nBEGIN { print f(), \"\\n\"; }\n",
        ),
    ];

    for (name, code) in cases {
        assert_diff_matches_perl_strict_stderr(name, code);
    }
}

#[test]
fn diff_v2_r5_gaps_g23_to_g27() {
    let cases: &[(&str, &str)] = &[
        // G23: format argument multiline regex/subst/tr/(?#...) continuation (PT-01).
        (
            "v2_r5_g23_format_multiline_m_slash",
            "format STDOUT =\n@<<<\ndo { \"a\" =~ m/a\n/x ? \"Y\" : \"N\" }\n.\nwrite;\n",
        ),
        (
            "v2_r5_g23_format_multiline_qr",
            "format STDOUT =\n@<<<\ndo { my $r = qr/a\n/x; \"a\" =~ $r ? \"Y\" : \"N\" }\n.\nwrite;\n",
        ),
        (
            "v2_r5_g23_format_multiline_bare_regex",
            "format STDOUT =\n@<<<\ndo { \"a\" =~ /a\n/x ? \"Y\" : \"N\" }\n.\nwrite;\n",
        ),
        (
            "v2_r5_g23_format_multiline_m_braces",
            "format STDOUT =\n@<<<\ndo { \"a\" =~ m{\n  a\n}x ? \"Y\" : \"N\" }\n.\nwrite;\n",
        ),
        (
            "v2_r5_g23_format_multiline_s_pat",
            "format STDOUT =\n@<<<\ndo { my $s = \"a\"; $s =~ s/a\n/b/x; $s }\n.\nwrite;\n",
        ),
        (
            "v2_r5_g23_format_multiline_s_repl",
            "format STDOUT =\n@<<<\ndo { my $s = \"a\"; $s =~ s/a/b\n/x; $s }\n.\nwrite;\n",
        ),
        (
            "v2_r5_g23_format_multiline_tr",
            "format STDOUT =\n@<<<\ndo { my $s = \"a\"; $s =~ tr/a\n/b/; $s }\n.\nwrite;\n",
        ),
        (
            "v2_r5_g23_format_multiline_y",
            "format STDOUT =\n@<<<\ndo { my $s = \"a\"; $s =~ y/a\n/b/; $s }\n.\nwrite;\n",
        ),
        (
            "v2_r5_g23_format_multiline_re_comment",
            "format STDOUT =\n@<<<\ndo { \"a\" =~ /(?#\n  comment\n)a/ ? \"Y\" : \"N\" }\n.\nwrite;\n",
        ),
        // G24: line-number preservation across multiline (?{...})/(??{...})/(?(?{...})) and s/// (PT-01).
        (
            "v2_r5_g24_regex_reeval_multiline_line",
            "use re \"eval\";\n\"a\" =~ /(?{\n\n\n  1\n})@{[ do { BEGIN { print __LINE__, \"\\n\" } \"a\" } ]}/;\n",
        ),
        (
            "v2_r5_g24_regex_repost_multiline_line",
            "use re \"eval\";\n\"a\" =~ /(??{\n\n\n  \"a\"\n})@{[ do { BEGIN { print __LINE__, \"\\n\" } \"\" } ]}/;\n",
        ),
        (
            "v2_r5_g24_regex_recond_multiline_line",
            "use re \"eval\";\n\"a\" =~ /(?(?{\n\n\n  1\n})a|b)@{[ do { BEGIN { print __LINE__, \"\\n\" } \"\" } ]}/;\n",
        ),
        (
            "v2_r5_g24_subst_eval_multiline_pat_line",
            "my $s = \"a\";\n$s =~ s/a\n\n\n/BEGIN { print __LINE__, \"\\n\" } \"b\"/ex;\n",
        ),
        (
            "v2_r5_g24_subst_paired_gap_multiline_line",
            "my $s = \"a\";\n$s =~ s{a\n}\n\n{BEGIN { print __LINE__, \"\\n\" } \"b\"}ex;\n",
        ),
        (
            "v2_r5_g24_subst_interp_multiline_pat_line",
            "my $s = \"a\";\n$s =~ s/a\n\n\n/@{[ do { BEGIN { print __LINE__, \"\\n\" } \"b\" } ]}/x;\n",
        ),
        // G25: parenthesized indirect-fh print/printf/say/CORE::*/exec/system with constant FH (PT-01).
        (
            "v2_r5_g25_paren_print_const_fh",
            r#"use constant K => "STDOUT"; print(K uc("hi"), "\n");"#,
        ),
        (
            "v2_r5_g25_paren_printf_const_fh",
            r#"use constant K => "STDOUT"; printf(K uc("%s\n"), "hi");"#,
        ),
        (
            "v2_r5_g25_paren_say_const_fh",
            r#"use feature "say"; use constant K => "STDOUT"; say(K uc("hi"));"#,
        ),
        (
            "v2_r5_g25_paren_core_print_const_fh",
            r#"use constant K => "STDOUT"; CORE::print(K uc("hi"), "\n");"#,
        ),
        (
            "v2_r5_g25_paren_core_printf_const_fh",
            r#"use constant K => "STDOUT"; CORE::printf(K uc("%s\n"), "hi");"#,
        ),
        (
            "v2_r5_g25_paren_core_say_const_fh",
            r#"use constant K => "STDOUT"; CORE::say(K uc("hi"));"#,
        ),
        (
            "v2_r5_g25_spaced_paren_print_const_fh",
            r#"use constant K => "STDOUT"; print (K uc("hi"), "\n");"#,
        ),
        // G26: exact Perl 5 constant my-sub pre-installation predicate (PT-01).
        (
            "v2_r5_g26_const_my_sub_with_inner_begin",
            r#"use feature "lexical_subs"; my sub K () { BEGIN { print "B\n" } 42 } BEGIN { print K / 2, "\n"; }"#,
        ),
        (
            "v2_r5_g26_const_my_sub_void_const_prefix",
            r#"use feature "lexical_subs"; my sub K () { 1; 42 } BEGIN { print K / 2, "\n"; }"#,
        ),
        (
            "v2_r5_g26_const_my_sub_semi_and_folded_expr",
            r#"use feature "lexical_subs"; my sub K () { ;;; "a"; 2 + 3 } BEGIN { print K(), "\n"; }"#,
        ),
        (
            "v2_r5_g26_my_sub_explicit_return_not_const",
            r#"use feature "lexical_subs"; my sub K () { return 42 } BEGIN { print eval { K() } // "UNDEF", "\n"; }"#,
        ),
        (
            "v2_r5_g26_my_sub_lvalue_not_const",
            r#"use feature "lexical_subs"; my sub K () :lvalue { 42 } BEGIN { print eval { K() } // "UNDEF", "\n"; }"#,
        ),
        (
            "v2_r5_g26_state_sub_return_still_preinstalled",
            r#"use feature "lexical_subs", "state"; state sub K () { return 42 } BEGIN { print K(), "\n"; }"#,
        ),
        (
            "v2_r5_g26_pkg_sub_return_not_const_folded",
            r#"sub K () { return 42 } my $a = K; BEGIN { no warnings "redefine"; *K = sub () { 99 }; } print "$a\n";"#,
        ),
        (
            "v2_r5_g26_my_sub_paren_const",
            r#"use feature "lexical_subs"; my sub K () { (42) } BEGIN { print K / 2, "\n"; }"#,
        ),
        (
            "v2_r5_g26_my_sub_do_not_const",
            r#"use feature "lexical_subs"; my sub K () { do { 42 } } BEGIN { print eval { K() } // "UNDEF", "\n"; }"#,
        ),
        (
            "v2_r5_g26_my_sub_block_not_const",
            r#"use feature "lexical_subs"; my sub K () { { 42 } } BEGIN { print eval { K() } // "UNDEF", "\n"; }"#,
        ),
        (
            "v2_r5_g26_my_sub_only_begin_not_const",
            r#"use feature "lexical_subs"; my sub K () { BEGIN { print "B:" } } BEGIN { print eval { K() } // "UNDEF", "\n"; }"#,
        ),
        // G27: exhaustive format detection, hoisting & parse-time registration across all AST shapes (PT-01).
        (
            "v2_r5_g27_top_level_format_before_begin",
            "format STDOUT =\n@<<<\n\"top\"\n.\nBEGIN { write; }\n",
        ),
        (
            "v2_r5_g27_my_sub_format_before_begin",
            "use feature \"lexical_subs\"; my sub f { format STDOUT =\n@<<<\n\"my\"\n.\n}\nBEGIN { write; }\n",
        ),
        (
            "v2_r5_g27_anon_sub_format_before_begin",
            "my $f = sub { format STDOUT =\n@<<<\n\"anon\"\n.\n};\nBEGIN { write; }\n",
        ),
        (
            "v2_r5_g27_sub_format_in_while_cond",
            "sub f { while (do { format STDOUT =\n@<<<\n\"hi\"\n.\n0 }) {} }\nBEGIN { write; }\n",
        ),
        (
            "v2_r5_g27_sub_format_in_modifier_cond",
            "sub f { 1 if do { format STDOUT =\n@<<<\n\"hi\"\n.\n0 }; }\nBEGIN { write; }\n",
        ),
        (
            "v2_r5_g27_sub_format_in_foreach_list",
            "sub f { for my $x (do { format STDOUT =\n@<<<\n\"hi\"\n.\n1 }) {} }\nBEGIN { write; }\n",
        ),
        (
            "v2_r5_g27_sub_format_in_cfor_init",
            "sub f { for (my $i = do { format STDOUT =\n@<<<\n\"hi\"\n.\n0 }; $i < 0; $i++) {} }\nBEGIN { write; }\n",
        ),
        (
            "v2_r5_g27_sub_format_in_array_index",
            "sub f { my @a = (1); return $a[do { format STDOUT =\n@<<<\n\"hi\"\n.\n0 }]; }\nBEGIN { write; }\n",
        ),
        (
            "v2_r5_g27_sub_format_in_interp_str",
            "sub f { my $s = \"x@{[ do { format STDOUT =\n@<<<\n\"hi\"\n.\n1 } ]}\"; }\nBEGIN { write; }\n",
        ),
        (
            "v2_r5_g25_unparen_print_my_const_fh",
            "use feature \"lexical_subs\"; my sub K () { \"STDOUT\" } print K uc(\"hi\"), \"\\n\";",
        ),
        (
            "v2_r5_g25_paren_print_my_const_fh",
            "use feature \"lexical_subs\"; my sub K () { \"STDOUT\" } print(K uc(\"hi\"), \"\\n\");",
        ),
        (
            "v2_r5_g25_paren_core_print_my_const_fh",
            "use feature \"lexical_subs\"; my sub K () { \"STDOUT\" } CORE::print(K uc(\"hi\"), \"\\n\");",
        ),
        (
            "v2_r5_g25_paren_say_my_const_fh",
            "use feature \"lexical_subs\", \"say\"; my sub K () { \"STDOUT\" } say(K uc(\"hi\"));",
        ),
        (
            "v2_r5_g25_paren_print_state_const_fh",
            "use feature \"lexical_subs\", \"state\"; state sub K () { \"STDOUT\" } print(K uc(\"hi\"), \"\\n\");",
        ),
        (
            "v2_r5_g25_paren_print_our_const_fh",
            "use feature \"lexical_subs\"; our sub K () { \"STDOUT\" } print(K uc(\"hi\"), \"\\n\");",
        ),
        (
            "v2_r5_g25_my_const_fh_shadows_nonconst",
            "use feature \"lexical_subs\"; my sub K { \"X\" } { my sub K () { \"STDOUT\" } print(K uc(\"hi\"), \"\\n\"); } print K(), \"\\n\";",
        ),
    ];

    for (name, code) in cases {
        assert_diff_matches_perl_strict_stderr(name, code);
    }
}

#[test]
fn diff_v2_r6_gaps_g28_to_g33() {
    let cases: &[(&str, &str)] = &[
        // G28: format redefinition order across top-level, sub, BEGIN, if(0), eval{}, anon sub, my sub (PT-01).
        (
            "v2_r6_g28_top_then_sub_format",
            "format STDOUT =\n@<<<\n\"top\"\n.\nsub f { format STDOUT =\n@<<<\n\"sub\"\n.\n}\nwrite;\n",
        ),
        (
            "v2_r6_g28_top_begin_sub_begin_write",
            "format STDOUT =\n@<<<\n\"top\"\n.\nBEGIN { write; }\nsub f { format STDOUT =\n@<<<\n\"sub\"\n.\n}\nBEGIN { write; }\nwrite;\n",
        ),
        (
            "v2_r6_g28_top_then_begin_format",
            "format STDOUT =\n@<<<\n\"top\"\n.\nBEGIN { format STDOUT =\n@<<<\n\"bg\"\n.\n}\nwrite;\n",
        ),
        (
            "v2_r6_g28_top_then_if0_format",
            "format STDOUT =\n@<<<\n\"top\"\n.\nif (0) { format STDOUT =\n@<<<\n\"if0\"\n.\n}\nwrite;\n",
        ),
        (
            "v2_r6_g28_top_then_eval_block_format",
            "format STDOUT =\n@<<<\n\"top\"\n.\neval { format STDOUT =\n@<<<\n\"ev\"\n.\n};\nwrite;\n",
        ),
        (
            "v2_r6_g28_top_then_anon_sub_format",
            "format STDOUT =\n@<<<\n\"top\"\n.\nmy $s = sub { format STDOUT =\n@<<<\n\"an\"\n.\n};\nwrite;\n",
        ),
        (
            "v2_r6_g28_top_then_my_sub_format",
            "use feature \"lexical_subs\";\nformat STDOUT =\n@<<<\n\"top\"\n.\nmy sub f { format STDOUT =\n@<<<\n\"ms\"\n.\n}\nwrite;\n",
        ),
        // G29: format compiled inside eval STRING retains outer eval_begin_upvals (PT-01).
        (
            "v2_r6_g29_eval_format_begin_write",
            "my $x = \"WORLD\"; eval \"format STDOUT =\\n@<<<<<\\n\\$x\\n.\\nBEGIN { write; }\\n\"; die $@ if $@;\n",
        ),
        (
            "v2_r6_g29_eval_format_begin_mutate_and_write",
            "my $x = \"FIRST\"; eval \"format STDOUT =\\n@<<<<<\\n\\$x\\n.\\nBEGIN { write; \\$x = \\\"SECOND\\\"; }\\nwrite;\\n\"; die $@ if $@;\n",
        ),
        (
            "v2_r6_g29_eval_sub_format_begin_write",
            "my $x = \"HELLO\"; eval \"sub f { format STDOUT =\\n@<<<<<\\n\\$x\\n.\\n } BEGIN { write; }\"; die $@ if $@;\n",
        ),
        // G30: multiline quote-like operator-to-delimiter newlines and postderef_qq __LINE__ (PT-01).
        (
            "v2_r6_g30_subst_slash_newlines_before_delim",
            "my $s = \"a\";\n$s =~ s\n\n/a\n/\nBEGIN { print __LINE__, \"\\n\" } \"b\"/ex;\n",
        ),
        (
            "v2_r6_g30_subst_brace_newlines_before_delim",
            "my $s = \"a\";\n$s =~ s\n\n{a}\n{BEGIN { print __LINE__, \"\\n\" } \"b\"}e;\n",
        ),
        (
            "v2_r6_g30_match_newlines_before_delim",
            "use re \"eval\";\n\"a\" =~ m\n\n/(?{ BEGIN { print __LINE__, \"\\n\" } })a/;\n",
        ),
        (
            "v2_r6_g30_qq_newlines_before_delim",
            "my $s = qq\n\n/@{[ do { BEGIN { print __LINE__, \"\\n\" } \"a\" } ]}/;\n",
        ),
        (
            "v2_r6_g30_postderef_qq_subst_repl_line",
            "use v5.24;\nmy $s = \"a\";\n$s =~ s/a/\n\n\n@{[ do { BEGIN { print __LINE__, \"\\n\" } q(b) } ]}/;\n",
        ),
        (
            "v2_r6_g30_postderef_qq_double_quoted_line",
            "use feature \"postderef_qq\";\nmy $s = \"a\n\n\n@{[ do { BEGIN { print __LINE__, q(\\n) } q(b) } ]}\";\n",
        ),
        (
            "v2_r6_g30_postderef_qq_heredoc_line",
            "use feature \"postderef_qq\";\nmy $s = <<\"EOF\";\na\n\n@{[ do { BEGIN { print __LINE__, q(\\n) } q(b) } ]}\nEOF\n",
        ),
        // G31: enclosing lexical sub prototypes & constant-sub metadata visible inside eval STRING (PT-01).
        (
            "v2_r6_g31_eval_my_const_div",
            "use feature \"lexical_subs\"; my sub K () { 10 } eval q{ print K / 2, \"\\n\"; }; die $@ if $@;",
        ),
        (
            "v2_r6_g31_eval_my_const_indirect_fh",
            "use feature \"lexical_subs\"; my sub K () { \"STDOUT\" } eval q{ print K uc(\"hi\"), \"\\n\"; }; die $@ if $@;",
        ),
        (
            "v2_r6_g31_eval_my_sub_scalar_proto",
            "use feature \"lexical_subs\"; my sub f ($) { $_[0] * 2 } eval q{ print f 3, 4, \"\\n\"; }; die $@ if $@;",
        ),
        (
            "v2_r6_g31_eval_my_nonconst_empty_proto_div",
            "use feature \"lexical_subs\"; my $n = 10; my sub f () { $n } eval q{ print f / 2, \"\\n\"; }; die $@ if $@;",
        ),
        (
            "v2_r6_g31_eval_my_const_in_begin",
            "use feature \"lexical_subs\"; my sub K () { 10 } eval q{ BEGIN { print K / 2, \"\\n\"; } }; die $@ if $@;",
        ),
        // G32: END blocks compiled inside eval STRING retain outer eval_begin_upvals (PT-01).
        (
            "v2_r6_g32_eval_top_end_upval",
            "my $x = \"EVAL_END\"; eval \"END { print \\$x, \\\"\\\\n\\\" }\"; die $@ if $@;",
        ),
        (
            "v2_r6_g32_eval_sub_end_upval",
            "my $x = \"EVAL_SUB_END\"; eval \"sub f { END { print \\$x, \\\"\\\\n\\\" } }\"; die $@ if $@;",
        ),
        // G33: is_const_sub_body accepts statement-form package and format defs (PT-01).
        (
            "v2_r6_g33_const_sub_with_package_stmt",
            "use feature \"lexical_subs\"; my sub K () { package Foo; 42 } BEGIN { print K / 2, \"\\n\"; }",
        ),
        (
            "v2_r6_g33_const_sub_with_format_def",
            "use feature \"lexical_subs\"; my sub K () { format STDOUT =\n@<<<\n\"hi\"\n.\n42 } BEGIN { print K(), \"\\n\"; }",
        ),
        // V3 R1 residual closures G1-G4 (PT-01).
        (
            "v3_r1_g1_call_earlier_sub_after_later_format",
            "sub f { format STDOUT =\n@<<<\n\"sub\"\n.\n}\nformat STDOUT =\n@<<<\n\"later\"\n.\nf();\nwrite;\n",
        ),
        (
            "v3_r1_g1_call_earlier_anon_sub_after_later_format",
            "my $s = sub { format STDOUT =\n@<<<\n\"anon\"\n.\n};\nformat STDOUT =\n@<<<\n\"later\"\n.\n$s->();\nwrite;\n",
        ),
        (
            "v3_r1_g1_call_earlier_my_sub_after_later_format",
            "use feature \"lexical_subs\";\nmy sub f { format STDOUT =\n@<<<\n\"ms\"\n.\n}\nformat STDOUT =\n@<<<\n\"later\"\n.\nf();\nwrite;\n",
        ),
        (
            "v3_r1_g1_call_earlier_sub_after_later_sub_format",
            "sub f { format STDOUT =\n@<<<\n\"sub1\"\n.\n}\nsub g { format STDOUT =\n@<<<\n\"sub2\"\n.\n}\nf();\nwrite;\n",
        ),
        (
            "v3_r1_g1_call_earlier_sub_my_var_after_later_format",
            "sub f { my $x = shift; format STDOUT =\n@<<<\n$x\n.\n}\nformat STDOUT =\n@<<<\n\"later\"\n.\nf(\"sub\");\nwrite;\n",
        ),
        (
            "v3_r1_g1_eval_sub_then_later_format",
            "eval \"sub f { format STDOUT =\\n@<<<\\n\\\"sub\\\"\\n.\\n}\\nformat STDOUT =\\n@<<<\\n\\\"later\\\"\\n.\\nf();\\nwrite;\\n\"; die $@ if $@;\n",
        ),
        (
            "v3_r1_g2_escaped_nl_subst_postderef_qq",
            "use v5.24;\nmy $s = \"a\";\n$s =~ s/a/\\n\\n\\n@{[ do { BEGIN { print __LINE__, \",\" } q(b) } ]}/;\n",
        ),
        (
            "v3_r1_g2_escaped_nl_dquote_postderef_qq",
            "use feature \"postderef_qq\";\nmy $s = \"a\\n\\n\\n@{[ do { BEGIN { print __LINE__, q(,) } q(b) } ]}\";\n",
        ),
        (
            "v3_r1_g2_escaped_nl_dquote_default",
            "my $s = \"a\\n\\n\\n@{[ do { BEGIN { print __LINE__, q(,) } q(b) } ]}\";\n",
        ),
        (
            "v3_r1_g2_escaped_nl_heredoc_postderef_qq",
            "use feature \"postderef_qq\";\nmy $s = <<\"EOF\";\na\\n\\n@{[ do { BEGIN { print __LINE__, q(,) } q(b) } ]}\nEOF\n",
        ),
        (
            "v3_r1_g2_escaped_nl_heredoc_default",
            "my $s = <<\"EOF\";\na\\n\\n@{[ do { BEGIN { print __LINE__, q(,) } q(b) } ]}\nEOF\n",
        ),
        (
            "v3_r1_g2_escaped_x0a_dquote_postderef_qq",
            "use feature \"postderef_qq\";\nmy $s = \"a\\x0a\\x0a@{[ do { BEGIN { print __LINE__, q(,) } q(b) } ]}\";\n",
        ),
        (
            "v3_r1_g2_escaped_012_dquote_postderef_qq",
            "use feature \"postderef_qq\";\nmy $s = \"a\\012\\012@{[ do { BEGIN { print __LINE__, q(,) } q(b) } ]}\";\n",
        ),
        (
            "v3_r1_g3_eval_my_lvalue_proto_bare",
            "use feature \"lexical_subs\"; my $v = 10; my sub f () :lvalue { $v } eval q{ f = 42; print f / 2, \"\\n\"; }; die $@ if $@;",
        ),
        (
            "v3_r1_g3_eval_my_lvalue_proto_parens",
            "use feature \"lexical_subs\"; my $v = 10; my sub f () :lvalue { $v } eval q{ f() = 42; print f / 2, \"\\n\"; }; die $@ if $@;",
        ),
        (
            "v3_r1_g3_eval_my_lvalue_signatures",
            "use feature \"lexical_subs\", \"signatures\"; no warnings \"experimental::signatures\"; my $v = 10; my sub f :prototype() :lvalue () { $v } eval q{ f = 42; print f / 2, \"\\n\"; }; die $@ if $@;",
        ),
        (
            "v3_r1_g3_eval_pkg_lvalue_proto_bare",
            "my $v = 10; sub f () :lvalue { $v } eval q{ f = 42; print f / 2, \"\\n\"; }; die $@ if $@;",
        ),
        (
            "v3_r1_g4_outer_const_my_sub_with_inner_const_my_sub",
            "use feature \"lexical_subs\"; my sub K () { my sub inner () { 1 } 42 } BEGIN { print K / 2, \"\\n\"; }",
        ),
        // V3 R2 residual closures G5-G7 (PT-01).
        (
            "v3_r2_g5_multiline_match_interp_line",
            "my $x = \"a\" =~ m/\n\n@{[ do { BEGIN { print __LINE__, \",\" } q(a) } ]}/x;",
        ),
        (
            "v3_r2_g5_multiline_qr_interp_line",
            "my $x = qr/\n\n@{[ do { BEGIN { print __LINE__, \",\" } q(a) } ]}/x;",
        ),
        (
            "v3_r2_g5_multiline_subst_pat_interp_line",
            "my $s = \"a\"; $s =~ s/\n\n@{[ do { BEGIN { print __LINE__, \",\" } q(a) } ]}/b/x;",
        ),
        (
            "v3_r2_g5_multiline_match_postderef_qq_line",
            "use feature \"postderef_qq\"; my $x = \"a\" =~ m/\n\n@{[ do { BEGIN { print __LINE__, \",\" } q(a) } ]}/x;",
        ),
        (
            "v3_r2_g5_multiline_bare_slash_interp_line",
            "local $_ = \"a\"; /\n\n@{[ do { BEGIN { print __LINE__, \",\" } q(a) } ]}/x;",
        ),
        (
            "v3_r2_g5_multiline_match_escaped_plus_literal_nl",
            "my $s = \"a\" =~ m/\\n\\n\n\n@{[ do { BEGIN { print __LINE__, \",\" } q(a) } ]}/x;",
        ),
        (
            "v3_r2_g6_line_directive_collision_sub_then_top_format",
            "#line 10 \"same.pl\"\nsub f { format STDOUT =\n@<<<\n\"sub\"\n.\n}\n#line 10 \"same.pl\"\nformat STDOUT =\n@<<<\n\"later\"\n.\nf(); write;\n",
        ),
        (
            "v3_r2_g6_line_directive_collision_sub_then_sub_format",
            "#line 5 \"x.pl\"\nsub f { format STDOUT =\n@<<<\n\"f\"\n.\n}\n#line 5 \"x.pl\"\nsub g { format STDOUT =\n@<<<\n\"g\"\n.\n}\nf(); write;\n",
        ),
        (
            "v3_r2_g6_line_directive_collision_eval_format",
            "eval \"#line 10 \\\"same.pl\\\"\\nsub f { format STDOUT =\\n@<<<\\n\\\"sub\\\"\\n.\\n}\\n#line 10 \\\"same.pl\\\"\\nformat STDOUT =\\n@<<<\\n\\\"later\\\"\\n.\\nf(); write;\\n\"; die $@ if $@;\n",
        ),
        (
            "v3_r2_g7_outer_const_my_sub_with_inner_fwd_my_sub_decl",
            "use feature \"lexical_subs\"; my sub K () { my sub inner (); 42 } BEGIN { print K / 2, \"\\n\"; }",
        ),
        // V3 R3 residual closures G8-G10 (PT-01).
        (
            "v3_r3_g8_top_format_strict_vars_error",
            "use strict; format STDOUT =\n@<<<\n$undeclared\n.\nBEGIN { print \"B\\n\"; }\nprint \"OK\\n\";\n",
        ),
        (
            "v3_r3_g8_top_format_strict_subs_error",
            "use strict; format STDOUT =\n@<<<\nBAREWORD\n.\nBEGIN { print \"B\\n\"; }\nprint \"OK\\n\";\n",
        ),
        (
            "v3_r3_g8_top_format_for_my_strict_lexical_binding",
            "use strict; for my $x (\"A\", \"B\") { format STDOUT =\n@<<<\n$x\n.\nBEGIN { write; } write; }\n",
        ),
        (
            "v3_r3_g8_top_format_try_catch_lexical_binding",
            "use feature \"try\"; try { die \"BOOM\\n\" } catch ($e) { format STDOUT =\n@<<<<<<\n$e\n.\nwrite; }\n",
        ),
        (
            "v3_r3_g8_top_format_for_my_lexical_binding",
            "for my $x (\"A\", \"B\") { format STDOUT =\n@<<<\n$x\n.\nwrite; }\n",
        ),
        (
            "v3_r3_g8_top_format_for_my_write_before_format",
            "for my $x (\"A\", \"B\") { write; format STDOUT =\n@<<<\n$x\n.\n}\n",
        ),
        (
            "v3_r3_g8_top_format_if_my_begin_and_runtime",
            "if (my $x = \"HI\") { format STDOUT =\n@<<<\n$x\n.\nBEGIN { write; } write; }\n",
        ),
        (
            "v3_r3_g8_top_format_while_my_lexical_binding",
            "my @a = (\"X\", \"Y\"); while (my $v = shift @a) { format STDOUT =\n@<<<\n$v\n.\nwrite; }\n",
        ),
        (
            "v3_r3_g8_top_format_cfor_my_lexical_binding",
            "for (my $i = 1; $i <= 2; $i++) { format STDOUT =\n@<<<\n$i\n.\nwrite; }\n",
        ),
        (
            "v3_r3_g8_top_format_eval_for_my_lexical_binding",
            "eval q{ for my $x (\"E1\", \"E2\") { format STDOUT =\n@<<<\n$x\n.\nwrite; } }; die $@ if $@;\n",
        ),
        (
            "v3_r3_g8_eval_format_outer_our_var_under_strict",
            "use strict; our $x = \"HI\"; sub f { eval \"format STDOUT =\\n\\@<<<\\n\\$x\\n.\\n\"; die $@ if $@; write; } f();\n",
        ),
        (
            "v3_r3_g8_eval_local_outer_our_var_under_strict",
            "use strict; our $x = \"A\"; sub f { eval 'local $x = \"B\"; print \"$x\\n\"'; die $@ if $@; print \"$x\\n\"; } f();\n",
        ),
        (
            "v3_r3_g8_top_format_for_my_redefined_later_no_clobber",
            "for my $x (\"A\", \"B\") { format STDOUT =\n@<<<\n$x\n.\nwrite; }\nformat STDOUT =\n@<<<\n\"LATER\"\n.\nwrite;\n",
        ),
        (
            "v3_r3_g9_regex_ctrl_j_escape_line_match",
            "my $x = \"a\" =~ m/\\cJ\\cJ@{[ do { BEGIN { print __LINE__, \",\" } q(a) } ]}/x;",
        ),
        (
            "v3_r3_g9_regex_ctrl_j_plus_literal_nl_line",
            "my $x = \"a\" =~ m/\\cJ\n\\cJ@{[ do { BEGIN { print __LINE__, \",\" } q(a) } ]}/x;",
        ),
        (
            "v3_r3_g9_regex_ctrl_j_escape_line_subst",
            "my $s = \"a\"; $s =~ s/\\cJ\\cJ@{[ do { BEGIN { print __LINE__, \",\" } q(a) } ]}/b/x;",
        ),
        (
            "v3_r3_g9_regex_ctrl_j_escape_line_qr",
            "my $r = qr/\\cJ\\cJ@{[ do { BEGIN { print __LINE__, \",\" } q(a) } ]}/x;",
        ),
        (
            "v3_r3_g9_regex_ctrl_j_escape_line_re_eval",
            "use re \"eval\"; my $x = \"a\" =~ m/\\cJ\\cJ(?{ 1 })\\cJ@{[ do { BEGIN { print __LINE__, \",\" } q(a) } ]}/x;",
        ),
        (
            "v3_r3_g10_const_my_sub_labeled_expr",
            "use feature \"lexical_subs\"; my sub K () { LBL: 42 } BEGIN { print K / 2, \"\\n\"; }",
        ),
        (
            "v3_r3_g10_const_my_sub_nested_labeled_expr",
            "use feature \"lexical_subs\"; my sub K () { LBL1: LBL2: 42 } BEGIN { print K / 2, \"\\n\"; }",
        ),
        (
            "v3_r3_g10_const_my_sub_labeled_empty_then_const",
            "use feature \"lexical_subs\"; my sub K () { LBL: ; 42 } BEGIN { print K / 2, \"\\n\"; }",
        ),
        (
            "v3_r3_g10_non_const_my_sub_trailing_empty_label",
            "use feature \"lexical_subs\"; my sub K () { 42; LBL: ; } BEGIN { print K / 2, \"\\n\"; }",
        ),
        // V3 R4 closures G1-G4 (PT-01).
        (
            "v3_r4_g1_strict_use_before_our",
            "use strict; print $x; our $x = 1;",
        ),
        (
            "v3_r4_g1_eval_strict_use_before_our",
            "use strict; eval q{ print $x; our $x = 1; }; print($@ ? \"ERR\\n\" : \"OK\\n\");",
        ),
        (
            "v3_r4_g1_pkg_a_before_pkg_b_our",
            "BEGIN {} package A; $A::x = \"AX\"; $B::x = \"BX\"; print \"$x\\n\"; package B; our $x; print \"$x\\n\";",
        ),
        (
            "v3_r4_g1_eval_pkg_a_our_before_pkg_b_our",
            "use strict; package A; our $x = \"A\"; eval q{ print \"$x\\n\"; package B; our $x = \"B\"; print \"$x\\n\"; }; die $@ if $@;",
        ),
        (
            "v3_r4_g2_my_shadowed_by_our_in_block_eval_mutate",
            "my $x = \"MY\"; { our $x = \"OUR\"; eval q{ $x = \"MUT\" }; die $@ if $@; } print \"$x,$main::x\\n\";",
        ),
        (
            "v3_r4_g2_my_shadowed_by_our_in_sub_eval",
            "my $x = \"MY\"; sub f { our $x = \"OUR\"; eval q{ print \"$x\\n\" }; die $@ if $@; } f();",
        ),
        (
            "v3_r4_g2_state_shadowed_by_our_in_block_eval",
            "use feature \"state\"; state $x = \"ST\"; { our $x = \"OUR\"; eval q{ print \"$x\\n\" }; die $@ if $@; }",
        ),
        (
            "v3_r4_g2_nested_eval_our_shadows_my_begin",
            "my $x = \"MY\"; eval q{ our $x = \"OUR\"; eval q{ BEGIN { print \"$x\\n\" } }; die $@ if $@; }; die $@ if $@;",
        ),
        (
            "v3_r4_g2_our_shadows_my_eval_format",
            "my $x = \"MY\"; { our $x = \"OUR\"; eval \"format STDOUT =\\n@<<<\\n\\$x\\n.\\nBEGIN { write; }\\nwrite;\\n\"; die $@ if $@; }",
        ),
        (
            "v3_r4_g2_our_shadowed_by_my_in_sub",
            "use strict; our $x = \"OUR\"; { my $x = \"MY\"; sub f { print \"$x\\n\"; } f(); }",
        ),
        (
            "v3_r4_g2_our_shadowed_by_my_in_begin",
            "use strict; our $x; BEGIN { $main::x = \"OUR\"; } { my $x; BEGIN { $x = \"MY\"; print \"$x,$main::x\\n\"; } }",
        ),
        (
            "v3_r4_g2_our_pkg_a_b_a_redecl_begin",
            "use strict; package A; BEGIN { $A::x = \"A\"; $B::x = \"B\"; } our $x; package B; our $x; package A; our $x; BEGIN { print \"$x\\n\"; }",
        ),
        (
            "v3_r4_g2_db_eval_our_shadows_my",
            "package DB; sub run { eval $_[0] } package main; my $x = \"MY\"; sub f { our $x = \"OUR\"; DB::run(q{ print \"$x\\n\" }); } f();",
        ),
        (
            "v3_r4_g3_format_const_assign_error_before_begin",
            "format STDOUT =\n@<<<\n1 = 2\n.\nBEGIN { print \"AFTER_BEGIN\\n\"; }\n",
        ),
        (
            "v3_r4_g3_format_push_const_error_before_begin",
            "format STDOUT =\n@<<<\npush 1, 2\n.\nBEGIN { print \"RAN\\n\"; }\n",
        ),
        (
            "v3_r4_g3_format_proto_error_before_begin",
            "sub p ($) { $_[0] } format STDOUT =\n@<<<\np()\n.\nBEGIN { print \"RAN\\n\"; }\n",
        ),
        (
            "v3_r4_g3_eval_format_error_before_begin",
            "eval \"format STDOUT =\\n@<<<\\n1 = 2\\n.\\nBEGIN { print \\\"RAN\\\\n\\\"; }\\n\"; print \"ERR=\", ($@ ? 1 : 0), \"\\n\";",
        ),
        (
            "v3_r4_g4_if_my_format_in_untaken_then_write_else",
            "if (my $x = 0) { format STDOUT =\n@<<<\n$x\n.\n} else { write; }\n",
        ),
        (
            "v3_r4_g4_if_my_format_in_untaken_then_write_elsif",
            "if (my $x = 0) { format STDOUT =\n@<<<\n$x\n.\n} elsif (1) { write; }\n",
        ),
        (
            "v3_r4_g4_unless_my_format_in_untaken_then_write_else",
            "unless (my $x = \"YES\") { format STDOUT =\n@<<<\n$x\n.\n} else { write; }\n",
        ),
        (
            "v3_r4_g4_if_my_write_then_format_in_untaken_else",
            "if (my $x = \"YES\") { write; } else { format STDOUT =\n@<<<\n$x\n.\n}\n",
        ),
        // V3 R5 closures G5-G7 (PT-01).
        (
            "v3_r5_g5_db_eval_later_block_our_does_not_shadow_my",
            "package DB; sub run { eval $_[0] } package main; sub f { my $x = \"MY\"; DB::run(q{ print \"$x\\n\" }); { our $x = \"OUR\"; } } f();",
        ),
        (
            "v3_r5_g5_db_eval_exited_block_our_does_not_shadow_my",
            "package DB; sub run { eval $_[0] } package main; sub f { my $x = \"MY\"; { our $x = \"OUR\"; } DB::run(q{ print \"$x\\n\" }); } f();",
        ),
        (
            "v3_r5_g5_db_eval_exited_pkg_our_restores_outer_pkg_our",
            "package DB; sub run { eval $_[0] } package main; sub f { package A; our $x = \"A\"; { package B; our $x = \"B\"; } DB::run(q{ print \"$x\\n\" }); } f();",
        ),
        (
            "v3_r5_g5_db_eval_later_block_our_strict_error",
            "package DB; sub run { eval $_[0] } package main; sub f { DB::run(q{ use strict; print \"$x\\n\" }); print($@ ? \"ERR\\n\" : \"OK\\n\"); { our $x = \"OUR\"; } } f();",
        ),
        (
            "v3_r5_g5_db_eval_top_exited_block_our_does_not_shadow_my",
            "package DB; sub run { eval $_[0] } package main; my $x = \"MY\"; { our $x = \"OUR\"; } DB::run(q{ print \"$x\\n\" });",
        ),
        (
            "v3_r5_g6_if_my_no_strict_vars_format",
            "use strict; if (my $x = 0) { no strict \"vars\"; format STDOUT =\n@<<<\n$undef_var\n.\n} else { write; }\n",
        ),
        (
            "v3_r5_g6_if_my_our_before_format",
            "use strict; if (my $x = 0) { our $z = \"Z\"; format STDOUT =\n@<<< @<<<\n$x, $z\n.\n} else { $main::z = \"Z2\"; write; }\n",
        ),
        (
            "v3_r5_g6_if_my_package_bar_format",
            "open my $fh, \">\", \\my $out; select $fh; $~ = \"Bar::FOO\"; if (my $x = 0) { package Bar; format FOO =\nBAR_FOO:@<<<\n$x\n.\n} else { write; } select STDOUT; print $out;\n",
        ),
        (
            "v3_r5_g6_if_my_write_then_elsif_my_format",
            "if (my $x = \"X\") { write; } elsif (my $y = \"Y\") { format STDOUT =\n@<<<\n$x\n.\n}\n",
        ),
        (
            "v3_r5_g6_if_my_write_then_elsif_my_else_format",
            "if (my $x = \"X\") { write; } elsif (my $y = \"Y\") { 1; } else { format STDOUT =\n@<<<\n$x\n.\n}\n",
        ),
        (
            "v3_r5_g6_if_my_nested_block_format",
            "if (my $x = 0) { { format STDOUT =\n@<<<\n$x\n.\n } } else { write; }\n",
        ),
        (
            "v3_r5_g6_if_my_unrelated_branch_my_before_format",
            "if (my $x = 0) { my $y = 1; format STDOUT =\n@<<<\n$x\n.\n} else { write; }\n",
        ),
        (
            "v3_r5_g7_list_my_then_our_order_in_begin",
            "use strict; BEGIN { $main::x = \"O\"; } (my $x, our $x); BEGIN { $x = \"SET\"; print \"$x,$main::x\\n\"; }",
        ),
        (
            "v3_r5_g7_if_our_shadows_outer_my_in_begin",
            "use strict; $main::x = \"G\"; my $x; BEGIN { $x = \"M\"; } if (our $x = \"OUR\") { BEGIN { print \"$x\\n\"; } }",
        ),
        (
            "v3_r5_g7_for_our_in_begin",
            "use strict; $main::x = \"G\"; for our $x (\"A\") { BEGIN { print \"B:$x\\n\"; } print \"R:$x\\n\"; }",
        ),
        (
            "v3_r5_g7_while_our_in_begin",
            "use strict; $main::x = \"G\"; my $i = 0; while (our $x = ($i++ == 0 ? \"A\" : 0)) { BEGIN { print \"B:$x\\n\"; } print \"R:$x\\n\"; }",
        ),
        // V3 R6 closure G8 (PT-01).
        (
            "v3_r6_g8_pkg_bar_branch_pkg_main_no_phantom_bar_foo",
            "package Bar; open my $fh, \">\", \\my $out; select $fh; $~ = \"Bar::FOO\"; if (my $x = 0) { package main; format FOO =\nMAIN_FOO\n.\n} else { eval { write }; print STDOUT ($@ ? \"NO_BAR\\n\" : \"HAD_BAR:$out\\n\"); }\n",
        ),
        (
            "v3_r6_g8_pkg_bar_branch_pkg_main_binds_main_foo",
            "package Bar; open my $fh, \">\", \\my $out; select $fh; $~ = \"main::FOO\"; if (my $x = 0) { package main; format FOO =\nMAIN_FOO:@<<<\n$x\n.\n} else { write; } select STDOUT; print $out;\n",
        ),
        (
            "v3_r6_g8_pkg_bar_elsif_pkg_main_binds_main_foo",
            "package Bar; open my $fh, \">\", \\my $out; select $fh; $~ = \"main::FOO\"; if (my $x = 1) { write; } elsif (my $y = 0) { package main; format FOO =\nE:@<<<\n$x\n.\n} select STDOUT; print $out;\n",
        ),
        (
            "v3_r6_g8_if_my_do_block_format",
            "if (my $x = 0) { do { format STDOUT =\n@<<<\n$x\n.\n }; } else { write; }\n",
        ),
        (
            "v3_r6_g8_if_my_eval_block_format",
            "if (my $x = 0) { eval { format STDOUT =\n@<<<\n$x\n.\n }; } else { write; }\n",
        ),
        (
            "v3_r6_g8_pkg_bar_if_my_format_stdout_forces_main",
            "package Bar; if (my $x = 0) { format STDOUT =\n@<<<\n$x\n.\n} else { write; }\n",
        ),
        (
            "v4_r1_g1_pkg_bar_if_my_format_stdout_main_qualified",
            "package Bar; if (my $x = 0) { format STDOUT =\n@<<<\n$x\n.\n} else { $~ = \"main::STDOUT\"; write; }\n",
        ),
        (
            "v4_r1_g1_pkg_bar_format_stdout_main_qualified_direct",
            "package Bar; my $x = 0; format STDOUT =\n@<<<\n$x\n.\n$~ = \"main::STDOUT\"; write;\n",
        ),
        (
            "v4_r1_g1_pkg_bar_format_stdout_bar_qualified_undef",
            "package Bar; if (my $x = 0) { format STDOUT =\n@<<<\n$x\n.\n} else { eval { $~ = \"Bar::STDOUT\"; write; }; print ($@ ? \"NO_BAR_STDOUT\\n\" : \"BAD\\n\"); }\n",
        ),
    ];

    for (name, code) in cases {
        assert_diff_matches_perl_strict_stderr(name, code);
    }
}
