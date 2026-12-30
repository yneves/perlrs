//! Classic Perl 5.34+ pragma, feature, Exporter, and PerlIO encoding parity verification suite (`SE-06`, `VM-02`).

#![forbid(unsafe_code)]

use perlrs::{execute_captured_with_config, RunConfig};

#[test]
fn final_closure_v13_r1_g54_to_g57_strict_order_malformed_via_warnings_scope_and_exporter_tags() {
    // G54 (V13 R1): strict 'vars' compile-time ordering — referencing globals BEFORE a later
    // `use vars`, `use Config`, or Exporter variable import must fail `use strict 'vars'`,
    // while referencing them AFTER the import succeeds.
    let g54_v13 = r#"
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}
{
    package M54Late;
    require Exporter;
    our @ISA = ('Exporter');
    our @EXPORT = ('$late_v');
    our $late_v = 77;
    $INC{"M54Late.pm"} = 1;
}
{
    my $ok1 = eval q{ package G54O1; use strict; my $v = $foo; use vars '$foo'; 1 } ? 1 : 0;
    my $ok2 = eval q{ package G54O2; use strict; my $v = $Config{osname}; use Config; 1 } ? 1 : 0;
    my $ok3 = eval q{ package G54O3; use strict; my $x = $late_v; use M54Late; 1 } ? 1 : 0;
    my $ok4 = eval q{ package G54O4; use strict; use vars '$foo'; my $v = $foo; 1 } ? 1 : 0;
    my $ok5 = eval q{ package G54O5; use strict; use M54Late; my $x = $late_v; $x } // 'ERR';
    my $ok6 = eval q{ package G54O6; use strict; eval q{ $ev_late = 1; use vars '$ev_late'; 1 } ? 1 : 0 };
    ok_eq("g54_v13_strict_vars_order", "$ok1:$ok2:$ok3:$ok4:$ok5:$ok6", "0:0:0:1:77:0");
}
die "FAILURES=$fail\n" if $fail;
print "G54_V13_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g54_v13), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g54_v13 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G54_V13_OK");

    // G55 (V13 R1): Malformed :via( and :encoding( specs (unclosed paren or trailing text)
    // must be rejected by open/binmode and trigger PerlIO loading on closed-paren trailing junk.
    let g55_v13 = r#"
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}
{
    local @INC = ();
    my $a = eval { open(my $fh, '<:via(Foo::Bar', '/dev/null') ? 1 : 0 } // -1;
    my $b = eval { open(my $fh, '<:via(Foo::Bar)junk', '/dev/null') ? 1 : 0 } // -1;
    my $be = ($@ =~ /Can't locate PerlIO\.pm/) ? 1 : 0;
    my $c = eval { open(my $fh, '<:via(Foo::Bar:utf8', '/dev/null') ? 1 : 0 } // -1;
    my $d = eval { open(my $fh, '<:encoding(utf8)junk', '/dev/null') ? 1 : 0 } // -1;
    my $de = ($@ =~ /Can't locate PerlIO\.pm/) ? 1 : 0;
    ok_eq("g55_v13_malformed_empty_inc", "$a:$b:$be:$c:$d:$de", "0:-1:1:0:-1:1");
}
{
    my $a = eval { open(my $fh, '<:via(Foo::Bar', '/dev/null') ? 1 : 0 } // -1;
    my $b = eval { open(my $fh, '<:via(Foo::Bar)junk', '/dev/null') ? 1 : 0 } // -1;
    my $c = eval { open(my $fh, '<:via(Foo::Bar:utf8', '/dev/null') ? 1 : 0 } // -1;
    open(my $fh3, '<', '/dev/null') or die $!;
    my $d = eval { binmode($fh3, ':via(Foo::Bar') ? 1 : 0 } // -1;
    my $e = eval { binmode($fh3, ':via(Foo::Bar)junk') ? 1 : 0 } // -1;
    my $f = eval { open(my $fh, '<:encoding(utf8', '/dev/null') ? 1 : 0 } // -1;
    my $g = eval { open(my $fh, '<:encoding(utf8)junk', '/dev/null') ? 1 : 0 } // -1;
    ok_eq("g55_v13_malformed_normal", "$a:$b:$c:$d:$e:$f:$g", "0:0:0:0:0:0:0");
}
die "FAILURES=$fail\n" if $fail;
print "G55_V13_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g55_v13), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g55_v13 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G55_V13_OK");

    // G56 (V13 R1): No-op warnings::unimport survives intervening BEGIN/use pragmas (e.g. use strict)
    // and restores category-specific no warnings inside subs (uninitialized, numeric, redefine, prototype, -t taint).
    for (label, code) in [
        (
            "taint_after_use_strict",
            r#"BEGIN { require warnings; *warnings::unimport = sub {}; } no warnings 'taint'; use strict; my $t = substr($ENV{PATH} // '', 0, 0); eval("1" . $t);"#,
        ),
        (
            "taint_use_warn_after_strict_and_sub",
            r#"BEGIN { require warnings; *warnings::unimport = sub {}; } use warnings; no warnings 'taint'; use strict; BEGIN { 1 } sub t2 { my $t = substr($ENV{PATH} // '', 0, 0); eval("1" . $t); } t2();"#,
        ),
    ] {
        let mut cfg = RunConfig::default().with_eval(code);
        cfg.taint_mode = -1;
        let res = execute_captured_with_config(cfg, b"", Some(4096));
        assert_eq!(res.exit_code, 0, "g56_v13[{label}] stderr={}", res.stderr);
        assert!(
            res.stderr.contains("Insecure dependency in eval while running with -t switch"),
            "g56_v13[{label}] expected -t warning, stderr={}",
            res.stderr
        );
    }

    let g56_v13 = r#"
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}
{
    require warnings;
    local *warnings::unimport = sub {};
    my $w1 = '';
    {
        local $SIG{__WARN__} = sub { $w1 .= $_[0] };
        eval q{ use warnings; no warnings 'uninitialized'; sub g56_u1 { my $x; my $y = $x + 1; } g56_u1(); };
    }
    my $w2 = '';
    {
        local $SIG{__WARN__} = sub { $w2 .= $_[0] };
        eval q{ use warnings; no warnings 'numeric'; sub g56_n1 { my $x = "abc" + 1; } g56_n1(); };
    }
    my $w3 = '';
    {
        local $SIG{__WARN__} = sub { $w3 .= $_[0] };
        eval q{ use warnings; no warnings 'uninitialized'; use strict; my $x; my $y = $x + 1; };
    }
    my $w4 = '';
    {
        local $SIG{__WARN__} = sub { $w4 .= $_[0] };
        eval q{ use warnings; no warnings 'redefine'; use strict; sub g56_r1 { 1 } sub g56_r1 { 2 } };
    }
    my $w5 = '';
    {
        local $SIG{__WARN__} = sub { $w5 .= $_[0] };
        eval q{ use warnings; no warnings 'prototype'; use strict; sub g56_p1 ($) { 1 } sub g56_p1 () { 2 } };
    }
    my $r1 = ($w1 =~ /uninitialized/) ? 1 : 0;
    my $r2 = ($w2 =~ /isn't numeric/) ? 1 : 0;
    my $r3 = ($w3 =~ /uninitialized/) ? 1 : 0;
    my $r4 = ($w4 =~ /redefined/) ? 1 : 0;
    my $r5 = ($w5 =~ /Prototype mismatch/) ? 1 : 0;
    ok_eq("g56_v13_warnings_scope_and_subs", "$r1:$r2:$r3:$r4:$r5", "1:1:1:1:1");
}
{
    require feature;
    local *feature::unimport = sub {};
    my $amp = eval q{ use feature 'fc'; no feature 'fc'; eval { &fc('ABC') }; ($@ =~ /Undefined subroutine/) ? 1 : 0 };
    ok_eq("g56_v13_amp_fc_stays_sub_call", "$amp", "1");
}
die "FAILURES=$fail\n" if $fail;
print "G56_V13_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g56_v13), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g56_v13 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G56_V13_OK");

    // G57 (V13 R1): Bare tag names without ':' must NOT expand %EXPORT_TAGS for non-POSIX modules,
    // and untied %EXPORT_TAGS mapped to undef must croak.
    let g57_v13 = r#"
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}
{
    package G57Bare;
    require Exporter;
    our @ISA = ('Exporter');
    our @EXPORT_OK = ('pub_fn');
    our %EXPORT_TAGS = (
        all => ['pub_fn'],
        bad_undef => undef,
    );
    sub pub_fn { 11 }
    $INC{"G57Bare.pm"} = 1;
}
{
    my $ok_bare = eval q{ package G57B1; use G57Bare 'all'; 1 } ? 1 : 0;
    my $ok_colon = eval q{ package G57B2; use G57Bare ':all'; pub_fn() } // 'ERR';
    my $ok_undef = eval q{ package G57B3; use G57Bare ':bad_undef'; 1 } ? 1 : 0;
    my $err_undef = ($@ =~ /is not defined in %G57Bare::EXPORT_TAGS/) ? 1 : 0;
    ok_eq("g57_v13_bare_and_undef_tags", "$ok_bare:$ok_colon:$ok_undef:$err_undef", "0:11:0:1");
}
die "FAILURES=$fail\n" if $fail;
print "G57_V13_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g57_v13), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g57_v13 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G57_V13_OK");
}

#[test]
fn final_closure_v13_r2_g1_to_g6_strict_blocks_dynamic_open_warnings_and_exporter() {
    // G1 & G2: block-scoped use vars / use Config, dynamic strict via BEGIN/$^H/wrapper,
    // and post-error BEGIN abort (LATE_BEGIN_RAN must never execute).
    let g1_g2 = r#"
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}
{
    package MyStrictV13;
    sub import { require strict; strict->import(); }
    $INC{"MyStrictV13.pm"} = 1;
}
# G1: block-scoped package imports persist after PopScope
{
    my $a = eval q{ package G1A; use strict; { use vars '$foo'; } my $x = $foo; 1 } ? 1 : 0;
    my $b = eval q{ package G1B; use strict; { use Config; } my $x = $Config{osname}; 1 } ? 1 : 0;
    my $c = eval q{ package G1C; use strict; if (1) { use vars '$foo'; } my $x = $foo; 1 } ? 1 : 0;
    my $d = eval q{ package G1D; use strict; my $x = $foo; { use vars '$foo'; } 1 } ? 1 : 0;
    ok_eq("g1_block_scoped_vars", "$a:$b:$c:$d", "1:1:1:0");
}
# G2: dynamic strict via BEGIN/strict->import, BEGIN/$^H, wrapper module, and post-error BEGIN abort
{
    my $v1 = eval q{ package G2V1; BEGIN { require strict; strict->import('vars'); } $u = 1; 1 } ? 1 : 0;
    my $s1 = eval q{ package G2S1; BEGIN { require strict; strict->import('subs'); } my $x = BARE_G2; 1 } ? 1 : 0;
    my $r1 = eval q{ package G2R1; BEGIN { require strict; strict->import('refs'); } my $n = 'x'; $$n = 1; 1 } ? 1 : 0;
    my $v2 = eval q{ package G2V2; BEGIN { $^H |= 0x400; } $u = 1; 1 } ? 1 : 0;
    my $s2 = eval q{ package G2S2; BEGIN { $^H |= 0x200; } my $x = BARE_G2B; 1 } ? 1 : 0;
    my $r2 = eval q{ package G2R2; BEGIN { $^H |= 0x002; } my $n = 'x'; $$n = 1; 1 } ? 1 : 0;
    my $w1 = eval q{ package G2W1; use MyStrictV13; $u = 1; 1 } ? 1 : 0;
    my $w2 = eval q{ package G2W2; use MyStrictV13; my $x = BARE_G2C; 1 } ? 1 : 0;
    my $w3 = eval q{ package G2W3; use MyStrictV13; my $n = 'x'; $$n = 1; 1 } ? 1 : 0;
    my $r_out = eval q{ package G2RO; { BEGIN { $^H |= 0x002; } } my $n = 'g2_ok'; $$n = 1; 1 } ? 1 : 0;
    our $late_ran = 0;
    my $ab = eval q{ package G2AB; use strict; my $x = $undef_g2; BEGIN { $main::late_ran = 1; } 1 } ? 1 : 0;
    ok_eq("g2_dynamic_strict_and_abort", "$v1:$s1:$r1:$v2:$s2:$r2:$w1:$w2:$w3:$r_out:$ab:$late_ran", "0:0:0:0:0:0:0:0:0:1:0:0");
}
die "FAILURES=$fail\n" if $fail;
print "G1_G2_V13R2_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g1_g2), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g1_g2 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G1_G2_V13R2_OK");

    // G3: use open default layer validation, unknown :encoding(...) rejection, and adjacent :encoding(utf8)raw
    let g3 = r#"
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}
{
    my $a = eval q{ use open IO => ':via(Foo::Bar'; open(my $fh, '<', '/dev/null') ? 1 : 0 } // -1;
    my $b = eval q{ use open IO => ':via(NoSuchPkgV13)'; open(my $fh, '<', '/dev/null') ? 1 : 0 } // -1;
    my $c = eval q{ use open IO => ':via(Foo::Bar)junk'; open(my $fh, '<', '/dev/null') ? 1 : 0 } // -1;
    my $d = eval q{ use open IO => ':encoding(utf8)junk'; open(my $fh, '<', '/dev/null') ? 1 : 0 } // -1;
    my $e = eval q{ use open IO => ':boguslayer'; open(my $fh, '<', '/dev/null') ? 1 : 0 } // -1;
    my $f = eval q{ use open OUT => ':via(Foo::Bar'; open(my $fh, '>', '/dev/null') ? 1 : 0 } // -1;
    my $g = eval { open(my $fh, '<:encoding(nonexistent_xyz_999)', '/dev/null') ? 1 : 0 } // -1;
    my $h = eval { open(my $fh, '<:encoding(utf8)raw', '/dev/null') ? 1 : 0 } // -1;
    my $i = eval { open(my $fh, '<:encoding(utf8!)', '/dev/null') ? 1 : 0 } // -1;
    my $j = eval q{ use open IO => ':boguslayer'; my $buf = "x"; open(my $fh, '+<', \$buf) ? 1 : 0 } // -1;
    ok_eq("g3_use_open_and_encoding", "$a:$b:$c:$d:$e:$f:$g:$h:$i:$j", "0:0:0:0:0:0:0:1:0:0");
}
die "FAILURES=$fail\n" if $fail;
print "G3_V13R2_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g3), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g3 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G3_V13R2_OK");

    // G4: exact warning category restoration (no over-enabling ALL) + scope-stacked noop warnings::import & feature::import
    let g4 = r#"
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}
{
    require warnings;
    local *warnings::unimport = sub {};
    my $w_uninit = 0;
    my $w_num = 0;
    local $SIG{__WARN__} = sub { $w_uninit++ if $_[0] =~ /uninitialized/; $w_num++ if $_[0] =~ /isn't numeric/; };
    eval q{
        use warnings 'numeric';
        no warnings 'numeric';
        sub g4_num_only { my $x; my $y = $x + 1; my $z = "abc" + 1; }
        g4_num_only();
    };
    ok_eq("g4_exact_category_no_over_enable", "$w_uninit:$w_num", "0:1");
}
{
    require warnings;
    local *warnings::import = sub {};
    my $w = 0;
    local $SIG{__WARN__} = sub { $w++ if $_[0] =~ /uninitialized/; };
    eval q{
        use warnings;
        use strict;
        my $x; my $y = $x + 1;
        sub g4_noop_imp { my $a; my $b = $a + 1; }
        g4_noop_imp();
    };
    ok_eq("g4_noop_warnings_import_across_strict", "$w", "0");
}
{
    require feature;
    local *feature::import = sub {};
    my $r = eval q{ use feature 'bitwise'; use strict; ("a" | "b") } // 'ERR';
    ok_eq("g4_noop_bitwise_across_strict", "$r", "c");
}
die "FAILURES=$fail\n" if $fail;
print "G4_V13R2_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g4), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g4 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G4_V13R2_OK");

    // G5 & G6: Exporter &:all / &:DEFAULT rejection, non-arrayref %EXPORT_TAGS croak, !sym negation, /pat/ regex imports
    let g5_g6 = r#"
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}
{
    package G5Mod;
    require Exporter;
    our @ISA = ('Exporter');
    our @EXPORT = ('def_a', 'def_b');
    our @EXPORT_OK = ('foo_one', 'foo_two', 'bar_one');
    our %EXPORT_TAGS = (
        all => ['def_a', 'def_b', 'foo_one'],
        bad_hash => { a => 1 },
        bad_scal => \1,
    );
    sub def_a { 1 }
    sub def_b { 2 }
    sub foo_one { 10 }
    sub foo_two { 20 }
    sub bar_one { 30 }
    $INC{"G5Mod.pm"} = 1;
}
{
    my $a = eval q{ package G5U1; use G5Mod '&:all'; 1 } ? 1 : 0;
    my $b = eval q{ package G5U2; use G5Mod '&:DEFAULT'; 1 } ? 1 : 0;
    my $c = eval q{ package G5U3; use G5Mod ':bad_hash'; 1 } ? 1 : 0;
    my $d = eval q{ package G5U4; use G5Mod ':bad_scal'; 1 } ? 1 : 0;
    my $e = eval q{ package G5U5; use G5Mod qw(:all !def_b); (def_a() . ':' . foo_one() . ':' . (defined(&def_b) ? 1 : 0)) } // "ERR:$@";
    my $f = eval q{ package G5U6; use G5Mod qw(:DEFAULT !def_b); (def_a() . ':' . (defined(&def_b) ? 1 : 0)) } // "ERR:$@";
    my $g = eval q{ package G5U7; use G5Mod qw(/foo_/); (foo_one() + foo_two()) . ':' . (defined(&bar_one) ? 1 : 0) } // "ERR:$@";
    my $h = eval q{ package G5U8; use G5Mod qw(:DEFAULT !def_b def_b); def_a() . ':' . def_b() } // "ERR:$@";
    my $i = eval q{ package G5U9; use G5Mod qw(!:DEFAULT :all); def_a() . ':' . def_b() . ':' . foo_one() } // "ERR:$@";
    my $j = eval q{ package G5U10; use Socket qw(IPPROTO_TCP TCP_NODELAY); IPPROTO_TCP() . ':' . TCP_NODELAY() } // "ERR:$@";
    ok_eq("g5_g6_exporter", "$a:$b:$c:$d:$e:$f:$g:$h:$i:$j", "0:0:0:0:1:10:0:1:0:30:0:1:2:1:2:10:6:1");
}
die "FAILURES=$fail\n" if $fail;
print "G5_G6_V13R2_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g5_g6), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g5_g6 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G5_G6_V13R2_OK");
}

#[test]
fn final_closure_v13_r3_g7_to_g11_strict_subs_open_warnings_features_exporter_vstr() {
    // G7: strict 'subs' must reject barewords even when a sub of the same name is defined later
    let g7 = r#"
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}
my $a = eval q{ package G7A; use strict; my $x = foo; sub foo { 42 } 1 } ? 1 : 0;
my $b = eval q{ package G7B; BEGIN { require strict; strict->import("subs"); } my $x = foo; sub foo { 42 } 1 } ? 1 : 0;
my $c = eval q{ package G7C; use strict "subs"; my $x = bar; { sub bar { 1 } } 1 } ? 1 : 0;
my $d = eval q{ package G7D; use strict; my $x = foo; sub foo () { 42 } 1 } ? 1 : 0;
my $e = eval q{ package G7E; use strict; sub foo { 42 } my $x = foo; $x } // -1;
my $f = eval q{ package G7F; use strict; BEGIN { *foo = sub { 43 }; } my $x = foo; $x } // -1;
ok_eq("g7_strict_subs_later_sub", "$a:$b:$c:$d:$e:$f", "0:0:0:0:42:43");
die "FAILURES=$fail\n" if $fail;
print "G7_V13R3_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g7), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g7 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G7_V13R3_OK");

    // G8: :encoding(...) reject raw/bytes/locale/gb18030/utf---8 + use open invalid layer-class croaks
    let g8 = r#"
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}
my @r;
push @r, (do { no warnings; open(my $fh, '<:encoding(raw)', '/dev/null') ? 1 : 0 });
push @r, (do { no warnings; open(my $fh, '<:encoding(bytes)', '/dev/null') ? 1 : 0 });
push @r, (do { no warnings; open(my $fh, '<:encoding(locale)', '/dev/null') ? 1 : 0 });
push @r, (do { no warnings; open(my $fh, '<:encoding(gb18030)', '/dev/null') ? 1 : 0 });
push @r, (do { no warnings; open(my $fh, '<:encoding(utf---8)', '/dev/null') ? 1 : 0 });
push @r, (do { no warnings; open(my $fh, '<:encoding(utf-8-strict)', '/dev/null') ? 1 : 0 });
push @r, (eval q{ use open ":bogus"; 1 } ? 1 : 0);
push @r, (eval q{ use open ":std", ":via(NoSuch)"; 1 } ? 1 : 0);
push @r, (eval q{ use open ":std", ":via(Foo::Bar"; 1 } ? 1 : 0);
push @r, (eval q{ use open ":std", ":encoding(utf8)junk"; 1 } ? 1 : 0);
push @r, (eval q{ use open ":std", ":raw"; 1 } ? 1 : 0);
push @r, (eval q{ use open "FOO", ":utf8"; 1 } ? 1 : 0);
push @r, (eval q{ use open ":std", ":utf8"; 1 } ? 1 : 0);
push @r, (eval q{ use open ":encoding(utf8)"; 1 } ? 1 : 0);
ok_eq("g8_encoding_and_open_classes", join(":", @r), "0:0:0:0:0:1:0:0:0:0:0:0:1:1");
die "FAILURES=$fail\n" if $fail;
print "G8_V13R3_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g8), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g8 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G8_V13R3_OK");

    // G9: live ${^WARNING_BITS} multi-pragma/selective/custom overrides + feature fc/say/state overrides
    let g9 = r#"
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}
{
    require warnings;
    local *warnings::unimport = sub {};
    my $w = 0;
    local $SIG{__WARN__} = sub { $w++ if $_[0] =~ /numeric/; };
    eval q{
        use warnings 'numeric';
        no warnings 'numeric';
        use warnings 'uninitialized';
        my $n = "abc" + 1;
        sub g9_multi { my $k = "def" + 1; }
        g9_multi();
    };
    ok_eq("g9_multi_pragma_noop_unimport", "$w", "2");
}
{
    require warnings;
    my $orig = \&warnings::import;
    local *warnings::import = sub { return if $_[1] && $_[1] eq 'numeric'; $orig->(@_); };
    my $w = 0;
    local $SIG{__WARN__} = sub { $w++ if $_[0] =~ /numeric/; };
    eval q{
        use warnings 'uninitialized';
        use warnings 'numeric';
        my $n = "abc" + 1;
    };
    ok_eq("g9_selective_warnings_import", "$w", "0");
}
{
    require warnings;
    my $orig = \&warnings::unimport;
    local *warnings::unimport = sub { return if $_[1] && $_[1] eq 'uninitialized'; $orig->(@_); };
    my ($wn, $wu) = (0, 0);
    local $SIG{__WARN__} = sub { $wn++ if $_[0] =~ /numeric/; $wu++ if $_[0] =~ /uninitialized/; };
    eval q{
        use warnings;
        no warnings 'numeric';
        no warnings 'uninitialized';
        my $a = "abc" + 1;
        my $u; my $b = $u + 1;
    };
    ok_eq("g9_selective_warnings_unimport", "$wn:$wu", "0:1");
}
{
    require warnings;
    local *warnings::unimport = sub { ${^WARNING_BITS} |= $warnings::Bits{uninitialized}; };
    my $wu = 0;
    local $SIG{__WARN__} = sub { $wu++ if $_[0] =~ /uninitialized/; };
    eval q{
        no warnings 'numeric';
        my $u; my $b = $u + 1;
    };
    ok_eq("g9_custom_unimport_wb_write", "$wu", "1");
}
{
    require feature;
    local *feature::import = sub {};
    my $r_fc = eval q{ package G9FC; use feature 'fc'; sub fc { "CUSTOM_FC" } fc("A") } // "ERR:$@";
    my $r_fc_unp = eval q{ package G9FCU; use feature 'fc'; sub fc { "CUSTOM_FC:" . join("|", @_) } fc "A", "B" } // "ERR:$@";
    my $r_say = eval q{ package G9SAY; use feature 'say'; sub say { "CUSTOM_SAY:" . $_[0] } say("hi") } // "ERR:$@";
    my $r_st = eval q{ package G9ST; use feature 'state'; sub state { "CUSTOM_STATE" } state() } // "ERR:$@";
    my $r_st2 = eval q{ package G9ST2; use feature 'state'; sub state { "CUSTOM_STATE:" . $_[0] } state("x") } // "ERR:$@";
    my $r_st3 = eval q{ package G9ST3; use feature 'state'; sub state { "CUSTOM_STATE:" . $_[0] } my $x = 9; state($x) } // "ERR:$@";
    my $r_st_err = eval q{ package G9STE; use feature 'state'; my $x = 9; state($x) } ? 1 : ($@ =~ /Undefined subroutine/ ? 2 : 0);
    my $r_core = eval q{ no feature 'fc'; CORE::fc("ABC") } // "ERR:$@";
    my $r_open_in = eval q{ use open "IN"; "OPEN_IN_OK" } // "ERR:$@";
    ok_eq("g9_feature_fc_say_state_noop", "$r_fc|$r_fc_unp|$r_say|$r_st|$r_st2|$r_st3|$r_st_err|$r_core|$r_open_in", "CUSTOM_FC|CUSTOM_FC:A|B|CUSTOM_SAY:hi|CUSTOM_STATE|CUSTOM_STATE:x|CUSTOM_STATE:9|2|abc|OPEN_IN_OK");
}
{
    my $fc_err = eval q{ use feature 'fc'; fc("a", "b") } ? 1 : ($@ =~ /Too many arguments for fc/ ? 2 : 0);
    ok_eq("g9_feature_fc_too_many_args", "$fc_err", "2");
}
die "FAILURES=$fail\n" if $fail;
print "G9_V13R3_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g9), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g9 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G9_V13R3_OK");

    // G10 & G11: Exporter no whitespace trim, empty '//' regex, and short 2-4 char import strings not misclassified as v-strings
    let g10_g11 = r#"
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}
{
    package G10M;
    require Exporter;
    our @ISA = ('Exporter');
    our @EXPORT = ('a', 'f');
    our @EXPORT_OK = ('$x', '@arr', '%h', 'foo', 'bar');
    our %EXPORT_TAGS = (all => ['a', 'f', 'foo']);
    our $x = 77;
    our @arr = (1, 2);
    our %h = (k => 9);
    sub a { 1 }
    sub f { 2 }
    sub foo { 3 }
    sub bar { 4 }
    $INC{"G10M.pm"} = 1;
}
my @r;
push @r, (eval q{ package G10U1; use G10M " :all "; 1 } ? 1 : 0);
push @r, (eval q{ package G10U2; use G10M " foo "; 1 } ? 1 : 0);
push @r, (eval q{ package G10U3; use G10M " !foo "; 1 } ? 1 : 0);
push @r, (eval q{ package G10U4; G10M->import("//"); (defined(&foo) ? 1 : 0) . ':' . (defined(&bar) ? 1 : 0) } // "ERR");
push @r, (eval q{ package G11U1; use G10M q($x); $x } // "ERR");
push @r, (eval q{ package G11U2; use G10M "!a"; (defined(&a)?1:0) . ':' . f() } // "ERR");
push @r, (eval q{ package G11U3; use G10M "&f"; f() } // "ERR");
push @r, (eval q{ package G11U4; use G10M "/./"; (foo() + bar()) } // "ERR");
push @r, (eval q{ package G11U5; use G10M q(@arr); scalar(@arr) } // "ERR");
push @r, (eval q{ package G11U6; use G10M q(%h); $h{k} } // "ERR");
ok_eq("g10_g11_exporter_trim_empty_rx_short_args", join("|", @r), "0|0|0|0:0|77|0:2|2|7|2|9");
die "FAILURES=$fail\n" if $fail;
print "G10_G11_V13R3_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g10_g11), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g10_g11 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G10_G11_V13R3_OK");
}

#[test]
fn final_closure_v13_r4_g7_g12_to_g15_scope_subs_open_warnings_features_exporter() {
    // G7: strict 'subs' across PopScope / multiple Snapshot(slot)s in same BEGIN interval
    let g7 = r#"
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}
my @r;
push @r, (eval q{ package G7S1; use strict; { use warnings; } my $x = foo; sub foo { 42 } 1 } ? 1 : 0);
push @r, (eval q{ package G7S2; use strict; { no strict "refs"; } my $x = foo; sub foo { 42 } 1 } ? 1 : 0);
push @r, (eval q{ package G7S3; use strict; { use strict; } my $x = foo; sub foo { 42 } 1 } ? 1 : 0);
push @r, (eval q{ package G7S4; BEGIN { require strict; strict->import("subs"); } { BEGIN {} } my $x = foo; sub foo { 42 } 1 } ? 1 : 0);
push @r, (eval q{ package G7S5; use strict; { use integer; } { my $x = foo; } sub foo { 42 } 1 } ? 1 : 0);
push @r, (eval q{ package G7S6; use strict; { BEGIN { *foo = sub { 42 }; } } my $x = foo; $x } // -1);
ok_eq("g7_popscope_strict_subs", join(":", @r), "0:0:0:0:0:42");
die "FAILURES=$fail\n" if $fail;
print "G7_R4_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g7), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g7 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G7_R4_OK");

    // G12: :encoding leading/trailing '-'/'_' rejection & open.pm empty/empty-encoding/bare-non-colon parity
    let g12 = r#"
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}
my @r;
push @r, (do { no warnings; open(my $fh, '<:encoding(-utf8)', '/dev/null') ? 1 : 0 });
push @r, (do { no warnings; open(my $fh, '<:encoding(utf8-)', '/dev/null') ? 1 : 0 });
push @r, (do { no warnings; open(my $fh, '<:encoding(_utf8)', '/dev/null') ? 1 : 0 });
push @r, (do { no warnings; open(my $fh, '<:encoding(utf8_)', '/dev/null') ? 1 : 0 });
push @r, (eval q{ use open; 1 } ? 1 : 0);
push @r, (eval q{ use open ':encoding()'; 1 } ? 1 : 0);
push @r, (eval q{ use open ':std', ':encoding()'; 1 } ? 1 : 0);
push @r, (eval q{ use open 'utf8'; 1 } ? 1 : 0);
push @r, (eval q{ use open 'locale'; 1 } ? 1 : 0);
push @r, (eval q{ use open 'encoding(utf-8)'; 1 } ? 1 : 0);
ok_eq("g12_encoding_and_open_pm", join(":", @r), "0:0:0:0:0:0:0:1:1:1");
die "FAILURES=$fail\n" if $fail;
print "G12_R4_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g12), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g12 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G12_R4_OK");

    // G13: scoped warnings::import/unimport overrides do not bleed into or clobber outer subs after block exit
    let g13_a = r#"
my $w = 0;
local $SIG{__WARN__} = sub { $w++ if $_[0] =~ /numeric/; };
{
    BEGIN { require warnings; *warnings::unimport = sub {}; }
    use warnings "numeric";
    no warnings "numeric";
}
sub g13_outer1 { my $b = "abc" + 1; }
g13_outer1();
print "W=$w\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g13_a), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g13_a stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "W=0");

    let g13_b = r#"
my $w = 0;
local $SIG{__WARN__} = sub { $w++ if $_[0] =~ /numeric/; };
use warnings "numeric";
{
    BEGIN { require warnings; *warnings::import = sub { ${^WARNING_BITS} = ""; }; }
    use warnings "uninitialized";
}
sub g13_outer2 { my $b = "abc" + 1; }
g13_outer2();
print "W=$w\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g13_b), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g13_b stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "W=1");

    // G14: state($x) scalar+list unshadowed under *feature::import=sub{}, and unparen fc/say compile-time errors
    let g14 = r#"
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}
{
    require feature;
    local *feature::import = sub {};
    my $r1 = eval q{ package G14A; use feature "state"; sub state { "ST:@_" } my $x = 99; my $r = state($x); "R=$r X=$x" } // "ERR:$@";
    my $r2 = eval q{ package G14B; use feature "state"; sub state { (10, 20) } my $x = 99; my @r = state($x); "R=@r X=$x" } // "ERR:$@";
    my $r3 = eval q{ package G14C; use feature "fc"; my $r = fc "A"; sub fc { "LATER_FC" } "OK:$r" } ? 1 : 0;
    my $r4 = eval q{ package G14D; use feature "say"; say "hi"; sub say { "LATER_SAY" } 1 } ? 1 : 0;
    my $ran_fc = 0;
    my $r5 = eval q{ package G14E; use feature "fc"; $main::g14_ran_fc = 1; my $r = fc "A"; 1 } ? 1 : 0;
    my $r6 = eval q{ package G14F; use feature "say"; $main::g14_ran_say = 1; say("a"); say "b"; 1 } ? 1 : 0;
    my $r7 = eval q{ package G14G; use feature "say"; BEGIN { *say = sub { "B:@_" }; } say "hi" } // "ERR:$@";
    ok_eq("g14_state_fc_say", "$r1|$r2|$r3|$r4|$r5|" . ($main::g14_ran_fc // 0) . "|$r6|" . ($main::g14_ran_say // 0) . "|$r7",
        "R=ST:99 X=99|R=10 20 X=99|0|0|0|0|0|0|B:hi");
}
die "FAILURES=$fail\n" if $fail;
print "G14_R4_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g14), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g14 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G14_R4_OK");

    // G15: Exporter rejects empty string "" import argument
    let g15 = r#"
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}
{
    package G15M;
    use Exporter "import";
    our @EXPORT = qw(foo);
    sub foo { 1 }
    $INC{"G15M.pm"} = 1;
}
my $ok1 = eval { G15M->import(""); 1 } ? 1 : 0;
my $ok2 = eval q{ package G15U; use G15M ""; 1 } ? 1 : 0;
ok_eq("g15_exporter_empty_str", "$ok1:$ok2", "0:0");
die "FAILURES=$fail\n" if $fail;
print "G15_R4_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g15), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g15 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G15_R4_OK");
}

/// Final closure for V13 Round 5 gaps G16-G18 (SE-06, VM-02):
/// - G16: `state($x)` / `state $x` under overridden `*feature::import = sub {}` preserves outer
///   lexical capture across closures, mutating closures, nested named subs, doubly-nested closures,
///   scalar refs, and unparenthesized `state $x` (sub call vs indirect-object method call).
/// - G17: indirect-object `say $o "hi"` / `say STDOUT "hi"` / `say $fh "hi"` / `say { $o } "hi"`
///   and 0-arg bareword `fc` / `say` (bareword string vs strict subs error vs predeclared sub)
///   under overridden `*feature::import = sub {}`.
/// - G18: `is_known_perlio_encoding` rejects interior-hyphenated malformed encodings
///   (`u-t-f-8`, `as-cii`, `lat-in-1`, `utf8-strict`, `utf_8_strict`, `iso_2022_jp`) while
///   accepting canonical Perl 5.34 encodings.
#[test]
fn final_closure_v13_r5_g16_g17_g18_state_closures_indirect_say_bare_feat_encoding() {
    // G16a: closure read after state($x)
    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "state"; sub state { "ST:@_" } my $x = 99; my $r = state($x); my $c = sub { $x }; $x = 100; print "R=$r C=" . $c->() . " X=$x\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g16a stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "R=ST:99 C=100 X=100");

    // G16b: mutating closure after state($x)
    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "state"; sub state { "ST:@_" } my $x = 99; my $r = state($x); my $c = sub { $x = 77 }; $c->(); print "R=$r X=$x\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g16b stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "R=ST:99 X=77");

    // G16c: nested named sub after state($x)
    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "state"; sub state { "ST:@_" } my $x = 99; my $r = state($x); sub getx { $x } print "R=$r G=" . getx() . "\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g16c stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "R=ST:99 G=99");

    // G16d: doubly-nested closure + ref + closure-only state($x)
    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "state"; sub state { "ST:@_" } my $x = 99; my $r = state($x); my $c = sub { sub { $x } }; my $ref = \$x; $$ref = 88; my $c2 = sub { state($x) }; print "R=$r C=" . $c->()->() . " C2=" . $c2->() . " X=$x\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g16d stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "R=ST:99 C=88 C2=ST:88 X=88");

    // G16e: unparenthesized `state $x`, `state @a`, `state $x = 5`, and indirect-object `state $obj`
    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "state"; sub state { "ST:@_" } my $x = 99; my $r = state $x; my $c = sub { $x }; $x = 101; my @a = (1, 2); my $ra = state @a; print "R=$r C=" . $c->() . " X=$x RA=$ra\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g16e stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "R=ST:99 C=101 X=101 RA=ST:1 2");

    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "state"; sub state { (10, 20, @_) } my $x = 99; my @r = state $x; print "R=@r X=$x\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g16e_list stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "R=10 20 99 X=99");

    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "state"; sub state { "ST:@_" } my $x = 99; my $r = (state $x = 5); print "R=$r X=$x\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g16e_assign stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "R=ST:5 X=5");

    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "state"; package O; sub state { "O_OK" } package main; my $x = bless {}, "O"; my $r = state $x; print "R=$r\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g16e_obj stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "R=O_OK");

    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "state"; my $x = 99; my $r = state $x; print "R=$r\n"; sub state { "LATER" }"#,
        ),
        b"",
        Some(4096),
    );
    assert_ne!(r.exit_code, 0, "g16e_later_sub must fail indirect method lookup");
    assert!(r.stderr.contains("Can't locate object method \"state\""));

    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "state"; my @a = (1, 2); my $r = state @a; print "R=$r\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_ne!(r.exit_code, 0, "g16e_arr_nosub must fail at compile time");

    // G16f: real (non-overridden) `use feature "state"` with closure still preserves state semantics
    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"use feature "state"; my $x = 99; { state $x = 10; my $c = sub { ++$x }; print "C=" . $c->() . "," . $c->() . "\n"; } print "X=$x\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g16f stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "C=11,12\nX=99");

    // G17a: indirect-object `say $o "hi"`, `say STDOUT "hi"`, `say $fh "hi"`, `say { $o } "hi"`
    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "say"; package Obj; sub say { shift; print "OBJ_SAY:@_\n" } package main; my $o = bless {}, "Obj"; say $o "hi"; say { $o } "blk";"#,
        ),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g17a_obj stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "OBJ_SAY:hi\nOBJ_SAY:blk");

    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "say"; print "RAN\n"; say STDOUT "hi"; my $fh = *STDOUT; say $fh "glob";"#,
        ),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g17a_stdout stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "RAN\nhi\nglob");

    // G17b: parenthesized `say(STDOUT "hi")` still aborts at compile time when feature 'say' is off
    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "say"; print "RAN\n"; say(STDOUT "hi");"#,
        ),
        b"",
        Some(4096),
    );
    assert_ne!(r.exit_code, 0, "g17b_paren_fh must abort at compile time");
    assert_eq!(r.stdout, "");

    // G17c: 0-arg bareword `fc` and `say` (bareword string vs strict subs vs predeclared sub vs parens)
    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "fc", "say"; $_ = "A"; my $r1 = fc; my @a1 = (1, fc); say; my $r2 = say; my @a2 = say; print "$r1|@a1|$r2|@a2\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g17c_bare stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "fc|1 fc|say|say");

    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"use strict; BEGIN { require feature; *feature::import = sub {}; } use feature "fc"; my $r = fc; print "R=$r\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_ne!(r.exit_code, 0, "g17c_fc_strict must fail strict subs");
    assert!(r.stderr.contains("Bareword \"fc\" not allowed"));

    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"use strict; BEGIN { require feature; *feature::import = sub {}; } use feature "say"; say;"#,
        ),
        b"",
        Some(4096),
    );
    assert_ne!(r.exit_code, 0, "g17c_say_strict must fail strict subs");
    assert!(r.stderr.contains("Bareword \"say\" not allowed"));

    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "fc", "say"; sub fc { "SUBFC" } sub say { "SUBSAY" } print fc . ":" . say . "\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g17c_predecl stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "SUBFC:SUBSAY");

    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "fc"; my $r = fc(); print "R=$r\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_ne!(r.exit_code, 0, "g17c_fc_paren must die Undefined subroutine");
    assert!(r.stderr.contains("Undefined subroutine"));

    // G18: interior-hyphenated malformed encodings rejected, valid canonical encodings accepted
    let g18 = r#"
my @bad = qw(u-t-f-8 as-cii lat-in-1 utf8-strict utf_8_strict iso_2022_jp utf_16_le -utf8 utf8- _utf8 utf8_);
for my $e (@bad) {
    my $ok = open(my $fh, "<:encoding($e)", "/dev/null") ? 1 : 0;
    die "BAD_ACCEPTED:$e\n" if $ok;
}
my @good = qw(utf8 utf-8 UTF-8 utf_8 utf-8-strict ascii us-ascii latin1 latin-1 iso-8859-1 iso-8859-15 cp1252 windows-1252 utf-16 utf-16-le utf-16-be utf-32 koi8-r shift_jis euc-jp iso-2022-jp mime-header);
for my $e (@good) {
    my $ok = open(my $fh, "<:encoding($e)", "/dev/null") ? 1 : 0;
    die "GOOD_REJECTED:$e\n" unless $ok;
    close($fh);
}
print "G18_R5_OK\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g18), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g18 stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "G18_R5_OK");
}

/// Final closure for V14 Round 1 gaps G17, G19, G20 (SE-06, VM-02):
/// - G17: 0-arg indirect-object `say $o;`, `say {$o};`, `say Obj;`, `say $fh;`, `eval { say $o; }`
///   and all indirect-object `fc` forms (`fc $o;`, `fc Obj;`, `fc {$o};`, `fc $o "hi";`,
///   `fc Obj "hi";`, `fc {$o} "hi";`, `eval { fc $o; }`) under overridden `*feature::import = sub {}`,
///   while preserving compile errors on `say "hi"`, `fc "A"`, and active-feature `fc $o "hi"`.
/// - G19: unparenthesized `state $o = 42` lvalue check (non-lvalue method dies, `:lvalue` assigns)
///   and predeclared `sub state` with `state @a = (1, 2)` / `state %h = (k => 1)`.
/// - G20: exact Perl 5.34 `Encode::find_encoding` parity in `is_known_perlio_encoding` (rejecting
///   `asciictrl`, `ascii ctrl`, `7bitjis`, `7bit jis`, `mimeheader`, `mime header`, `ucs_2_le`,
///   `ucs_2_be`, `iso_8859 1`, `iso-8859 1`; accepting `iso-2022-kr`, `iso-2022-jp-1`, `mime-b`,
///   `mime-q`, `ascii-ctrl`, `ascii_ctrl`, `7bit-jis`, `7bit_jis`, `mime-header`, `mime_header`).
#[test]
fn final_closure_v14_r1_g17_g19_g20_indirect_say_fc_state_assign_encoding() {
    // G17a: 0-arg indirect-object say (`say $o;`, `say {$o};`, `say Obj;`, `say $fh;`, `eval { say $o; }`)
    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "say"; package Obj; sub say { my $s = shift; print "OBJ0:" . (ref($s) || $s) . "\n" } package main; my $o = bless {}, "Obj"; say $o; say {$o}; say Obj; $_ = "IGNORED"; my $fh = *STDOUT; say $fh; my $bad = 42; eval { say $bad; }; print "ERR=" . ($@ =~ /Can't locate object method/ ? 1 : 0) . "\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g17a stderr={}", r.stderr);
    assert_eq!(r.stdout, "OBJ0:Obj\nOBJ0:Obj\nOBJ0:Obj\n\nERR=1\n");

    // G17b: indirect-object fc (`fc $o;`, `fc Obj;`, `fc {$o};`, `fc $o "hi";`, `fc Obj "hi";`, `fc {$o} "hi";`, `eval { fc $o; }`)
    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "fc"; package Obj; sub fc { my $s = shift; "FC:" . (ref($s) || $s) . ":@_" } package main; my $o = bless {}, "Obj"; my $r1 = fc $o; my $r2 = fc Obj; my $r3 = fc {$o}; my $r4 = fc $o "hi"; my $r5 = fc Obj "hi"; my $r6 = fc {$o} "hi"; my $bad = 42; eval { my $z = fc $bad; }; my $err = ($@ =~ /Can't locate object method/ ? 1 : 0); print "$r1|$r2|$r3|$r4|$r5|$r6|$err\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g17b stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "FC:Obj:|FC:Obj:|FC:Obj:|FC:Obj:hi|FC:Obj:hi|FC:Obj:hi|1");

    // G17c: active `use feature "fc"` still rejects `fc $o "hi"` at compile time and runs `fc $o` normally
    let r = execute_captured_with_config(
        RunConfig::default().with_eval(r#"use feature "fc"; my $o = "ABC"; my $r = fc $o "hi"; print "$r\n";"#),
        b"",
        Some(4096),
    );
    assert_ne!(r.exit_code, 0, "active feature fc $o \"hi\" must abort at compile time");
    assert_eq!(r.stdout, "");

    let r = execute_captured_with_config(
        RunConfig::default().with_eval(r#"use feature "fc", "say"; my $o = "ABC"; say fc $o;"#),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g17c_active stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "abc");

    // G19a: `state $o = 42` with non-lvalue method dies; with `:lvalue` method assigns
    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "state"; package Obj; sub state { "OBJ:@_" } package main; my $o = bless {}, "Obj"; my $r = state $o = 42; print "R=$r\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_ne!(r.exit_code, 0, "g19a_nonlv must fail non-lvalue subroutine call");
    assert!(r.stderr.contains("non-lvalue"), "g19a_nonlv stderr={}", r.stderr);

    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "state"; package Obj; our $v = 0; sub state :lvalue { $v } package main; my $o = bless {}, "Obj"; my $r = (state $o = 42); print "R=$r V=$Obj::v\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g19a_lv stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "R=42 V=42");

    // G19b: `state @a = (1, 2)` and `state %h = (k => 1)` with predeclared `sub state` vs without
    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "state"; sub state { "ST:@_" } my @a = (9); my $r1 = (state @a = (1, 2)); my %h = (z => 9); my $r2 = (state %h = (k => 1)); print "R1=$r1 A=@a R2=$r2 H=$h{k}\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g19b_sub stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "R1=ST:1 2 A=1 2 R2=ST:k 1 H=1");

    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "state"; my @a = (9); my $r = (state @a = (1, 2)); print "R=$r\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_ne!(r.exit_code, 0, "g19b_nosub must fail at compile time");

    // G20: exact Perl 5.34 Encode::find_encoding parity in is_known_perlio_encoding
    let g20 = r#"
my @bad = (
    "asciictrl", "ascii ctrl", "7bitjis", "7bit jis",
    "mimeheader", "mime header", "ucs_2_le", "ucs_2_be",
    "iso_8859 1", "iso-8859 1", "iso_2022_jp", "iso_2022_kr",
    "utf_16_le", "utf_32_le", "utf8-strict", "utf_8_strict",
    "u-t-f-8", "as-cii", "lat-in-1", "raw", "bytes", "locale", "gb18030"
);
for my $e (@bad) {
    my $ok = open(my $fh, "<:encoding($e)", "/dev/null") ? 1 : 0;
    die "BAD_ACCEPTED:$e\n" if $ok;
}
my @good = (
    "iso-2022-jp", "iso-2022-jp-1", "iso-2022-kr",
    "ascii-ctrl", "ascii_ctrl", "7bit-jis", "7bit_jis",
    "mime-header", "mime_header", "MIME-Header", "MIME-B", "MIME-Q",
    "utf-8-strict", "utf8", "utf-8", "utf_8", "utf 8",
    "iso-8859-1", "iso_8859_1", "iso 8859-1", "iso 8859 1",
    "ucs-2", "ucs-2le", "ucs-2-le", "utf-16-le", "utf-32-be",
    "cp1252", "windows-1252", "koi8-r", "shift_jis", "euc-jp"
);
for my $e (@good) {
    my $ok = open(my $fh, "<:encoding($e)", "/dev/null") ? 1 : 0;
    die "GOOD_REJECTED:$e\n" unless $ok;
    close($fh);
}
print "G20_V14_OK\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g20), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g20 stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "G20_V14_OK");
}

/// Final closure for V14 Round 2 gaps G1, G2, G3, G4 (SE-06, VM-02):
/// - G1 (P0 regression fix): active `use feature "fc"` preserves hashref stringification on
///   `fc { $x }`, active `use feature "say"` rejects 0-arg `say { $fh };` at compile time, and
///   0-arg bareword `say FH;` writes `$_` to filehandle `FH` even under `use strict;`.
/// - G2 (G17 closure): indirect `fc $o + 1`, `fc $o . "X"`, `say $o, "x"`, multi-statement
///   indirect blocks (`say { my $t = $o; $t };`, `fc { my $t = $o; $t };`), and exact
///   `BEGIN { *fc = sub ... }` / `BEGIN { *say = sub ... }` precedence (`fc $o "hi"` compile
///   error, `fc {$o}` / `say {$o}` hashref to package sub, `fc Obj` / `say Obj` class method).
/// - G3 (G19 closure): `state Obj = 42`, `state {$o} = 42`, compound `state $o += 5` (lvalue,
///   non-lvalue error, package sub, active feature), `state Obj += 5` / `state {$o} += 5` syntax
///   errors, and 0-arg `state Obj` / `state {$o}` / `state { my $t = $o; $t }`.
/// - G4 (G20 closure): exact Perl 5.34 `Encode::getEncoding` + `Encode::Alias` parity across
///   all 125 canonical encodings, separator variants (`utf-8_strict`, `utf_8-strict`, `mime_b`,
///   `mime_q`, `iso-2022_jp`, `iso_2022-jp`, `iso-2022_kr`, `iso_2022-kr`, `iso 88591`,
///   `iso 885915`, `latin  1`), and core encodings (`cp855`..`cp950`, `cp1047`, `cp37`, `cp500`,
///   `euc-cn`, `big5-hkscs`, `hp-roman8`, `hz`, `viscii`, `gsm0338`, `AdobeStandardEncoding`,
///   `symbol`, `dingbats`, `MIME-Header-ISO_2022_JP`, `koi8-f`, `tis-620`, `posix-bc`).
#[test]
fn final_closure_v14_r2_g1_to_g4_active_say_fc_indirect_state_encode_parity() {
    // G1(1): active `use feature "fc"` hashref stringification on `fc { $x }`
    let r = execute_captured_with_config(
        RunConfig::default().with_eval(r#"use feature "fc"; my $x = "ABC"; my $r = fc { $x }; print "$r\n";"#),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g1_fc_hashref stderr={}", r.stderr);
    assert!(r.stdout.starts_with("hash(0x"), "g1_fc_hashref stdout={}", r.stdout);

    // G1(2): active `use feature "say"` rejects 0-arg `say { $fh };`
    let r = execute_captured_with_config(
        RunConfig::default().with_eval(r#"use feature "say"; my $fh = *STDOUT; say { $fh };"#),
        b"",
        Some(4096),
    );
    assert_ne!(r.exit_code, 0, "g1_say_0arg_blk_active must abort at compile time");
    assert_eq!(r.stdout, "");

    // G1(3): active `use strict; use feature "say";` bareword filehandle `say FH;`
    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"use strict; use feature "say"; open(FH, ">", \my $buf); $_ = "HI"; say FH; print "BUF=$buf";"#,
        ),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g1_say_fh stderr={}", r.stderr);
    assert_eq!(r.stdout, "BUF=HI\n");

    // G2(1): `fc $o + 1`, `fc $o . "X"`, and `say $o, "x"` under overridden feature::import
    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "fc", "say"; package Obj; sub fc { 10 } sub say { "RET" } package main; my $o = bless {}, "Obj"; my $a = fc $o + 1; my $b = fc $o . "X"; my @c = (say $o, "x"); print "$a|$b|@c\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g2_ops stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "11|10X|RET x");

    // G2(2): BEGIN-defined `*fc`/`*say` alongside overridden `feature::import`
    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; *fc = sub { "SUB:@_" }; } use feature "fc"; package Obj; sub fc { "OBJ:@_" } package main; my $o = bless {}, "Obj"; my $r = fc $o "hi"; print "$r\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_ne!(r.exit_code, 0, "g2_fc_sub_args must fail at compile time");

    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; *fc = sub { "SUB:" . ref($_[0]) }; *say = sub { print "SUB:" . ref($_[0]) . "\n" }; } use feature "fc", "say"; package Obj; sub fc { "OBJ:" . $_[0] } sub say { print "OBJ:" . $_[0] . "\n" } package main; my $o = bless {}, "Obj"; my $r1 = fc {$o}; my $r2 = fc Obj; say {$o}; say Obj; print "$r1|$r2\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g2_sub_pkg stderr={}", r.stderr);
    assert_eq!(r.stdout, "SUB:HASH\nOBJ:Obj\nSUB:HASH|OBJ:Obj\n");

    // G2(3): multi-statement indirect blocks `say { my $t = $o; $t };` and `fc { my $t = $o; $t };`
    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "fc", "say"; package Obj; sub say { print "S:" . ref($_[0]) . "\n" } sub fc { "F:" . ref($_[0]) . ":@_[1..$#_]" } package main; my $o = bless {}, "Obj"; say { my $t = $o; $t }; my $r1 = fc { my $t = $o; $t }; my $r2 = fc { my $t = $o; $t } "hi"; print "$r1|$r2\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g2_multiblk stderr={}", r.stderr);
    assert_eq!(r.stdout, "S:Obj\nF:Obj:|F:Obj:hi\n");

    // G3(1-3): `state Obj = 42`, `state {$o} = 42`, `state $o += 5`, `state Obj`, `state {$o}`
    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "state"; package Obj; our $v = 0; sub state :lvalue { $v } package main; my $o = bless {}, "Obj"; my $r1 = (state Obj = 42); my $r2 = (state {$o} = 10); my $r3 = (state $o += 5); my $r4 = state Obj; my $r5 = state {$o}; my $r6 = state { my $t = $o; $t }; print "$r1|$r2|$r3|$Obj::v|$r4|$r5|$r6\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g3_lv stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "42|10|15|15|15|15|15");

    // G3: active `use feature "state"` rejects `state Obj = 42` & `state {$o} = 42`, and `state Obj += 5` is syntax error
    for bad_code in [
        r#"use feature "state"; package Obj; state Obj = 42;"#,
        r#"use feature "state"; my $o = 1; state {$o} = 42;"#,
        r#"BEGIN { require feature; *feature::import = sub {}; } use feature "state"; package Obj; our $v = 10; sub state :lvalue { $v } package main; state Obj += 5;"#,
        r#"BEGIN { require feature; *feature::import = sub {}; } use feature "state"; package Obj; our $v = 10; sub state :lvalue { $v } package main; my $o = bless {}, "Obj"; state {$o} += 5;"#,
        r#"BEGIN { require feature; *feature::import = sub {}; } use feature "state"; package Obj; sub state { 10 } package main; my $o = bless {}, "Obj"; state $o += 5;"#,
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(bad_code), b"", Some(4096));
        assert_ne!(r.exit_code, 0, "expected error for: {bad_code}");
    }

    // G4: exact Perl 5.34 Encode::find_encoding parity across separator variants + all core encodings
    let g4 = r#"
my @good = (
    "utf-8_strict", "utf_8-strict", "mime_b", "mime_q",
    "iso-2022_jp", "iso_2022-jp", "iso-2022_kr", "iso_2022-kr",
    "iso 88591", "iso 885915", "latin  1",
    "cp855", "cp857", "cp858", "cp860", "cp861", "cp862", "cp863", "cp864", "cp865",
    "cp869", "cp874", "cp932", "cp936", "cp949", "cp950", "cp1047", "cp37", "cp500",
    "euc-cn", "big5-hkscs", "hp-roman8", "hz", "viscii", "gsm0338",
    "AdobeStandardEncoding", "symbol", "dingbats", "MIME-Header-ISO_2022_JP",
    "koi8-f", "tis-620", "posix-bc", "C", "null", "utf-7", "cp65001", "macintosh"
);
for my $e (@good) {
    my $ok = open(my $fh, "<:encoding($e)", "/dev/null") ? 1 : 0;
    die "GOOD_REJECTED:$e\n" unless $ok;
    close($fh);
}
my @bad = (
    "asciictrl", "ascii ctrl", "7bitjis", "7bit jis", "mimeheader", "mime header",
    "ucs_2_le", "ucs_2_be", "iso_8859 1", "iso-8859 1", "iso_2022_jp", "iso_2022_kr",
    "utf_16_le", "utf_32_le", "utf8-strict", "utf_8_strict", "u-t-f-8", "as-cii",
    "lat-in-1", "raw", "bytes", "locale", "gb18030", "latin0", "roman8", "Internal"
);
for my $e (@bad) {
    my $ok = open(my $fh, "<:encoding($e)", "/dev/null") ? 1 : 0;
    die "BAD_ACCEPTED:$e\n" if $ok;
}
print "G4_V14_R2_OK\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g4), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g4 stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "G4_V14_R2_OK");
}

#[test]
fn final_closure_v14_r3_g5_g2_g3_g6_list_state_indirect_say_fc_compound_encode_parity() {
    // G5 (P0): list-context `state` under active `use feature "state"` must reject bareword/block
    // targets at compile time with zero internal sentinel leakage, and under overridden
    // `feature::import` must invoke `Obj->state()` / `$o->state()` or `main::state(...)`.
    for bad_active in [
        r#"package Obj; package main; use feature "state"; my @r = (state Obj, "x");"#,
        r#"use feature "state"; my $o = 1; my @r = (state {$o}, "x");"#,
        r#"use feature "state"; my $o = 1; my @r = (state { my $t = $o; $t }, "x");"#,
        r#"use feature "state"; my @r = (state Foo, "x");"#,
        r#"package Obj; package main; use feature "state"; print(state Obj, "\n");"#,
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(bad_active), b"", Some(4096));
        assert_ne!(r.exit_code, 0, "G5 active must reject: {bad_active} stdout={:?}", r.stdout);
        assert!(
            !r.stdout.contains("\x00pkg:") && !r.stderr.contains("\x00pkg:"),
            "G5 sentinel leaked for: {bad_active}"
        );
    }

    let g5_no_sub = r#"
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; }
package Obj;
sub state { "M:" . join(",", @_) }
package main;
use feature "state";
my $o = bless {}, "Obj";
my @r1 = (state Obj, "x");
my @r2 = (state {$o}, "x");
my @r3 = (state { my $t = $o; $t }, "x");
my @r4 = (state $o, "x");
print join("|", @r1), "\n";
print join("|", @r2) =~ /^M:Obj=HASH\(0x[0-9a-f]+\)\|x$/ ? "R2_OK\n" : "R2_BAD:" . join("|", @r2) . "\n";
print join("|", @r3) =~ /^M:Obj=HASH\(0x[0-9a-f]+\)\|x$/ ? "R3_OK\n" : "R3_BAD:" . join("|", @r3) . "\n";
print join("|", @r4) =~ /^M:Obj=HASH\(0x[0-9a-f]+\)\|x$/ ? "R4_OK\n" : "R4_BAD:" . join("|", @r4) . "\n";
print(state Obj, "\n");
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g5_no_sub), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g5_no_sub stderr={}", r.stderr);
    assert_eq!(r.stdout, "M:Obj|x\nR2_OK\nR3_OK\nR4_OK\nM:Obj\n");

    let g5_with_sub = r#"
BEGIN {
    $INC{"feature.pm"} = 1;
    *feature::import = sub {};
    *state = sub { "S:" . scalar(@_) . ":" . join(",", map { ref($_) || $_ } @_) };
}
package Obj;
sub state { "M:" . join(",", @_) }
package main;
use feature "state";
my $o = bless {}, "Obj";
my @r1 = (state Obj, "x");
my @r2 = (state {$o}, "x");
my @r3 = (state Foo, "x");
my @r4 = (state $o, "x");
my @r5 = (1, state {$o}, "x");
print join("|", @r1), "\n";
print join("|", @r2), "\n";
print join("|", @r3), "\n";
print join("|", @r4), "\n";
print join("|", @r5), "\n";
print(state Obj, "\n");
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g5_with_sub), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g5_with_sub stderr={}", r.stderr);
    assert_eq!(
        r.stdout,
        "M:Obj|x\nS:2:HASH,x\nS:2:Foo,x\nS:2:Obj,x\n1|S:2:HASH,x\nM:Obj\n"
    );

    // G2 (P1): indirect say/fc binary ops, declared-package precedence under BEGIN *say/*fc,
    // and unprototyped BEGIN *fc list arity `(fc $o, "x")`.
    let g2_no_sub = r#"
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; }
package Obj;
sub fc  { 10 + (@_ - 1) * 100 }
sub say { 20 + (@_ - 1) * 100 }
package main;
use feature "say", "fc";
my $o = bless {}, "Obj";
print join("|",
    (say $o + 1),
    (say $o - 1),
    (say $o * 3),
    (say $o . "X"),
    (say $o == 20),
    (say Obj + 1),
    (say Obj - 1),
    (say Obj * 3),
    (say Obj . "X"),
    (say Obj == 20),
    (fc Obj + 1),
    (fc Obj - 1),
    (fc Obj * 3),
    (fc Obj . "X"),
    join(",", (say Obj, "x")),
    join(",", (say $o + 1, "z")),
    join(",", (say Obj . "X", "z")),
    join(",", (fc $o, "x")),
    join(",", (fc Obj, "x")),
), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g2_no_sub), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g2_no_sub stderr={}", r.stderr);
    assert_eq!(
        r.stdout.trim(),
        "21|19|60|20X|1|120|120|120|20X|1|110|110|110|10X|20,x|21,z|20X,z|10,x|10,x"
    );

    let g2_with_sub = r#"
BEGIN {
    $INC{"feature.pm"} = 1;
    *feature::import = sub {};
    *fc  = sub { "SFC:"  . scalar(@_) . ":" . join(",", map { ref($_) || $_ } @_) };
    *say = sub { "SSAY:" . scalar(@_) . ":" . join(",", map { ref($_) || $_ } @_) };
}
package Obj;
sub fc  { 10 + (@_ - 1) * 100 }
sub say { 20 + (@_ - 1) * 100 }
package main;
use feature "say", "fc";
my $o = bless {}, "Obj";
print join("|",
    (say Obj + 1),
    (say Obj - 1),
    (say Obj * 3),
    (say Obj . "X"),
    (say Obj == 20),
    (fc Obj + 1),
    (fc Obj - 1),
    (fc Obj * 3),
    (fc Obj . "X"),
    join(",", (say Obj, "x")),
    join(",", (fc Obj, "x")),
    join(",", (fc $o, "x")),
    join(",", (1, fc $o, "x")),
    join(",", (say $o, "x")),
), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g2_with_sub), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g2_with_sub stderr={}", r.stderr);
    assert_eq!(
        r.stdout.trim(),
        "120|120|120|20X|1|110|110|110|10X|20,x|10,x|SFC:2:Obj,x|1,SFC:2:Obj,x|SSAY:2:Obj,x"
    );

    // G3 (P1): logical & non-unary compound lvalue assignments on indirect state,
    // BEGIN *state + state {$o} = 42 rejection, and indirect state trailing arguments.
    let g3_compound_and_args = r#"
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; }
package Obj;
our $v;
our @log;
sub state :lvalue {
    if (@_ > 1) { push @log, join(",", @_[1..$#_]); }
    $v
}
package main;
use feature "state";
my $o = bless {}, "Obj";
$Obj::v = undef; state $o //= 7;   my $a = $Obj::v;
$Obj::v = 0;     state $o ||= 9;   my $b = $Obj::v;
$Obj::v = 10;    state $o &&= 8;   my $c = $Obj::v;
$Obj::v = 10;    state Obj &&= 2;  my $d = $Obj::v;
$Obj::v = 10;    state {$o} &&= 3; my $e = $Obj::v;
$Obj::v = 10;    state { my $t = $o; $t } &&= 4; my $f = $Obj::v;
$Obj::v = 10;    state Obj .= "!"; my $g = $Obj::v;
$Obj::v = 10;    state {$o} .= "!"; my $h = $Obj::v;
$Obj::v = 10;    state { my $t = $o; $t } |= 5; my $i = $Obj::v;
$Obj::v = 10;    state Obj ^= 2;   my $j = $Obj::v;
$Obj::v = 10;    state {$o} >>= 2; my $k = $Obj::v;
$Obj::v = 10;    state Obj **= 2;  my $l = $Obj::v;
@Obj::log = ();
state $o "hi", "yo";
state Obj "a", "b";
state {$o} "c", "d";
state { my $t = $o; $t } "e", "f";
print join("|", $a, $b, $c, $d, $e, $f, $g, $h, $i, $j, $k, $l, join(";", @Obj::log)), "\n";
"#;
    let r = execute_captured_with_config(
        RunConfig::default().with_eval(g3_compound_and_args),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g3_compound_and_args stderr={}", r.stderr);
    assert_eq!(
        r.stdout.trim(),
        "7|9|8|2|3|4|10!|10!|15|8|2|10|hi,yo;a,b;c,d;e,f"
    );

    for bad_g3 in [
        r#"BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; } package Obj; our $v = 10; sub state :lvalue { $v } package main; use feature "state"; state Obj //= 2;"#,
        r#"BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; *state = sub { 1 }; } package Obj; our $v = 10; sub state :lvalue { $v } package main; use feature "state"; my $o = bless {}, "Obj"; state {$o} = 42;"#,
        r#"BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; *state = sub { 1 }; } package Obj; our $v = 10; sub state :lvalue { $v } package main; use feature "state"; my $o = bless {}, "Obj"; state {$o} .= "!";"#,
        r#"BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; *state = sub { 1 }; } package Obj; our $v = 10; sub state :lvalue { $v } package main; use feature "state"; my $o = bless {}, "Obj"; state {$o} &&= 2;"#,
        r#"BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; *state = sub { 1 }; } package Obj; sub state { 1 } package main; use feature "state"; my $o = bless {}, "Obj"; state $o "hi", "yo";"#,
        r#"use feature "state"; package Obj; sub state { 1 } package main; state Obj "hi", "yo";"#,
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(bad_g3), b"", Some(4096));
        assert_ne!(r.exit_code, 0, "G3 expected compile error for: {bad_g3}");
    }

    // G6 (P2): vertical tab `\x0b`, unanchored `uhc`/`windows-949` suffixes, and >=5 stacked `@euro`.
    let g6 = r#"
my @good = (
    "utf\x0b8", "latin\x0b1",
    "foo-uhc", "baruhc", "foo-x-uhc", "barwindows-949", "foo-x-windows-949",
    "utf-8@euro@euro@euro@euro@euro",
    "iso-8859-1@euro@euro@euro@euro@euro@euro",
);
for my $e (@good) {
    my $ok = open(my $fh, "<:encoding($e)", "/dev/null") ? 1 : 0;
    die "G6_GOOD_REJECTED:$e\n" unless $ok;
    close($fh);
}
my @bad = ("uhc-foo", "windows-949-foo", "@euro@euro@euro@euro@euro");
for my $e (@bad) {
    my $ok = open(my $fh, "<:encoding($e)", "/dev/null") ? 1 : 0;
    die "G6_BAD_ACCEPTED:$e\n" if $ok;
}
print "G6_V14_R3_OK\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g6), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g6 stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "G6_V14_R3_OK");
}

#[test]
fn final_closure_v14_r4_g7_g8_g9_xterm_list_args_state_array_hash_ucs_alias_parity() {
    // G7 (P1): declared-package indirect say/fc XTERM list args (+1, -1, *3, %2) & compile errors
    let g7_nosub = r#"
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; }
package Obj;
sub say { "OS:" . join(",", @_[1..$#_]) }
sub fc  { "OF:" . join(",", @_[1..$#_]) }
package main;
use feature "say", "fc";
print join("|",
    (say Obj + 1, "z"),
    (say Obj - 1, "z"),
    (fc Obj + 1, "z"),
    (fc Obj - 1, "z"),
    (say Obj * 3),
    (fc Obj * 3),
    (say Obj % 2),
    (fc Obj % 2),
), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g7_nosub), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g7_nosub stderr={}", r.stderr);
    assert_eq!(
        r.stdout.trim(),
        "OS:1,z|OS:-1,z|OF:1,z|OF:-1,z|OS:*main::3|OF:*main::3|OS:|OF:"
    );

    let g7_sub = r#"
BEGIN {
    $INC{"feature.pm"} = 1;
    *feature::import = sub {};
    *say = sub { "MS:" . join(",", @_) };
    *fc  = sub { "MF:" . join(",", @_) };
}
package Obj;
sub say { "OS:" . join(",", @_[1..$#_]) }
sub fc  { "OF:" . join(",", @_[1..$#_]) }
package main;
use feature "say", "fc";
print join("|",
    (say Obj + 1, "z"),
    (say Obj - 1, "z"),
    (fc Obj + 1, "z"),
    (fc Obj - 1, "z"),
    (say Obj * 3),
    (fc Obj * 3),
    (say Obj % 2),
    (fc Obj % 2),
), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g7_sub), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g7_sub stderr={}", r.stderr);
    assert_eq!(
        r.stdout.trim(),
        "OS:1,z|OS:-1,z|OF:1,z|OF:-1,z|OS:*main::3|OF:*main::3|OS:|OF:"
    );

    // G7 active `use feature "say"`: `say Obj + 1, "z"` writes to closed fh `Obj` (not STDOUT)
    let g7_active_say = r#"
package Obj;
package main;
use feature "say";
my @r = (say Obj + 1, "z");
print "R=", join("|", map { defined($_) ? $_ : "" } @r), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g7_active_say), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g7_active_say stderr={}", r.stderr);
    assert_eq!(r.stdout, "R=\n");

    // G7 active `use feature "fc"` still evaluates `fc(Obj / 2)` etc. cleanly
    let g7_active_fc = r#"
package Obj;
package main;
use feature "fc";
print join("|", (fc Obj / 2), (fc Obj ** 2), (fc Obj x 2), (fc Obj & 1), (fc Obj << 1), (fc Obj // 1)), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g7_active_fc), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g7_active_fc stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "0|0|objobj|0|0|obj");

    // G8 (P1): `BEGIN *state` list arity on `@a`/`%h` + indirect `state Obj` XTERM `* 3` / `% 2`
    let g8_sub = r#"
BEGIN {
    $INC{"feature.pm"} = 1;
    *feature::import = sub {};
    *state = sub { "MS:" . scalar(@_) . ":" . join(",", @_) };
}
package Obj;
sub state { "OT:" . join(",", @_[1..$#_]) }
package main;
use feature "state";
my @a = (1, 2);
my %h = (k => 1);
my @r1 = (state @a, "x");
my @r2 = (9, state @a, "x");
my @r3 = (state %h, "x");
my @r4 = (9, state %h, "x");
print join("|", @r1), "\n";
print join("|", @r2), "\n";
print join("|", @r3), "\n";
print join("|", @r4), "\n";
print join("|", (state Obj * 3), (state Obj % 2), (state Obj + 1, "z")), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g8_sub), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g8_sub stderr={}", r.stderr);
    assert_eq!(
        r.stdout,
        "MS:3:1,2,x\n9|MS:3:1,2,x\nMS:3:k,1,x\n9|MS:3:k,1,x\nOT:*main::3|OT:|OT:1,z\n"
    );

    // G7 & G8 XTERM compile-time syntax errors under overridden `feature::import`
    for kw in ["say", "fc", "state"] {
        for op in ["/", "**", "x", "&", "<<", "<", "<=", "//"] {
            let code = format!(
                r#"BEGIN {{ $INC{{"feature.pm"}} = 1; *feature::import = sub {{}}; }} package Obj; sub {kw} {{ 1 }} package main; use feature "{kw}"; my $r = ({kw} Obj {op} 2);"#
            );
            let r = execute_captured_with_config(RunConfig::default().with_eval(&code), b"", Some(4096));
            assert_ne!(r.exit_code, 0, "expected compile error for `{kw} Obj {op} 2`");
        }
    }

    // G9 (P1): UCS-2/UCS-4 trailing-hyphen/underscore and `@euro` Perl 5.34 Encode::Alias parity
    let g9 = r#"
my @good = (
    "ucs2-", "ucs-2-", "ucs4-", "ucs-4-",
    "ucs2_", "ucs-2_", "ucs4_", "ucs-4_",
    "ucs2-@euro", "ucs-4_@euro@euro@euro@euro@euro"
);
for my $e (@good) {
    my $ok = open(my $fh, "<:encoding($e)", "/dev/null") ? 1 : 0;
    die "G9_GOOD_REJECTED:$e\n" unless $ok;
    close($fh);
}
print "G9_V14_R4_OK\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g9), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g9 stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "G9_V14_R4_OK");
}

#[test]
fn final_closure_v14_r5_g10_g11_g12_compound_xterm_deref_containers_typed_hash_eucn_parity() {
    // G10 (P1): compound left-associative XTERM exprs, dynamic *$v/%$v derefs,
    // =~ / !~ / ?:, list-context fc Obj // 1 & <=>, and container/call-arg list arity
    let g10_over = r#"
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; }
package Obj;
sub say { "OS:" . join(",", @_[1..$#_]) }
sub fc  { "OF:" . join(",", @_[1..$#_]) }
package main;
use feature "say", "fc";
sub g { join("|", @_) }
my $v = 4;
my @r = (
    (say Obj + 1 + 2),
    (say Obj - 1 + 2),
    (say Obj * 3 + 1),
    (say Obj + 1 . "X"),
    (say Obj + 1 + 2, "z"),
    (fc Obj + 1 + 2),
    (fc Obj - 1 + 2),
    (fc Obj * 3 + 1),
    (fc Obj + 1 . "X"),
    (fc Obj + 1 == 2),
    (fc Obj + 1 && 9),
    (fc Obj + 1 || 9, "z"),
    (say Obj * $v),
    (say Obj % $v),
    (fc Obj * $v),
    (fc Obj % $v),
    (say Obj =~ /O/),
    (say Obj !~ /O/),
    (say Obj ? 1 : 2),
    (fc Obj =~ /O/),
    (fc Obj !~ /O/),
    join(",", @{[fc Obj + 1, "z"]}),
    join(",", sort keys %{{fc Obj + 1, "z"}}),
    g(fc Obj + 1, "z"),
    scalar(fc Obj + 1, "z"),
    g((fc Obj + 1), "z"),
);
print join("|", map { defined($_) ? $_ : "" } @r), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g10_over), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g10_over stderr={}", r.stderr);
    assert_eq!(
        r.stdout.trim(),
        "OS:3|OS:1|OS:1|OS:1X|OS:3,z|OF:3|OF:1|OF:1|OF:1X|OF:|OF:9|OF:1,z|OS:*main::4|OS:|OF:*main::4|OF:|1||1|1||OF:1,z|OF:1,z|OF:1,z|OF:1,z|OF:1|z"
    );

    // G10 active `use feature "say"` compound XTERM writes to closed fh Obj (not STDOUT)
    let g10_active_say = r#"
package Obj;
package main;
use feature "say";
my @r = (say Obj + 1 + 2, "z");
print "R=", join("|", map { defined($_) ? $_ : "" } @r), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g10_active_say), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g10_active_say stderr={}", r.stderr);
    assert_eq!(r.stdout, "R=\n");

    // G10 & G11 compile-time errors: <=>, list-context (fc Obj // 1, "z"), and state Obj => 1
    for code in [
        r#"BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; } package Obj; sub say { 1 } package main; use feature "say"; my $r = (say Obj <=> 2);"#,
        r#"BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; } package Obj; sub fc { 1 } package main; use feature "fc"; my $r = (fc Obj <=> 2);"#,
        r#"BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; } package Obj; sub state { 1 } package main; use feature "state"; my $r = (state Obj <=> 2);"#,
        r#"BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; } package Obj; sub fc { 1 } package main; use feature "fc"; my @r = (fc Obj // 1, "z");"#,
        r#"package Obj; package main; use feature "state"; my @r = (state Obj => 1);"#,
        r#"BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; } package Obj; sub state { 1 } package main; use feature "state"; my @r = (state Obj => 1);"#,
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(code), b"", Some(4096));
        assert_ne!(r.exit_code, 0, "expected compile error for: {code}");
    }

    // G11 (P1): active typed `state Obj % foo`, indirect `state Obj * $v` / `% $v` / `* 3 + 1`,
    // `BEGIN *state` fatcomma `state Obj => 1`, assignment list arity, and container/call-arg rewrites
    let g11_active_typed = r#"
package Obj;
package main;
use feature "state";
state Obj % foo;
state Obj % bar = (a => 1);
my @r = (state Obj % baz, "z");
print "OK:", $bar{a}, ":", join("|", @r), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g11_active_typed), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g11_active_typed stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "OK:1:z");

    let g11_nosub = r#"
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; }
package Obj;
sub state { "OT:" . join(",", @_[1..$#_]) }
package main;
use feature "state";
my $v = 4;
state Obj % foo;
state Obj % bar = (a => 1);
print join("|",
    $bar{a},
    (state Obj % baz, "z"),
    (state Obj * $v),
    (state Obj % $v),
    (state Obj * 3 + 1),
    (state Obj * 3 + 1, "z"),
), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g11_nosub), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g11_nosub stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "1|OT:z|OT:*main::4|OT:|OT:1|OT:1,z");

    let g11_sub = r#"
BEGIN {
    $INC{"feature.pm"} = 1;
    *feature::import = sub {};
    *state = sub { "MT:" . join(",", @_) };
}
package Obj;
sub state { "OT:" . join(",", @_[1..$#_]) }
package main;
use feature "state";
sub g { join("|", @_) }
my @a = (1, 2);
my %h = (k => 1);
my $o = "a";
print join("|",
    (state Obj => 1),
    (state @a = (7, 8), "z"),
    (9, state @a = (7, 8), "z"),
    (state %h = (x => 2), "z"),
    (state $o = "v", "z"),
    (state $o .= "w", "z"),
    join(",", @{[state @a, "z"]}),
    join(",", @{[state %h, "z"]}),
    g(state @a, "z"),
    g(state %h, "z"),
    scalar(state @a, "z"),
    g((state @a), "z"),
), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g11_sub), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g11_sub stderr={}", r.stderr);
    assert_eq!(
        r.stdout.trim(),
        "MT:Obj,1|MT:7,8,z|9|MT:7,8,z|MT:x,2,z|MT:v,z|MT:vw,z|MT:7,8,z|MT:x,2,z|MT:7,8,z|MT:x,2,z|MT:7,8,z|MT:7,8|z"
    );

    // G12 (P1): Encode::Alias `euc.*cn` non-overlapping length check (`eucn` rejected, `euccn`/`euc-cn` accepted)
    let g12 = r#"
for my $bad ("eucn", "x-eucn", "foo-eucn") {
    my $ok = open(my $fh, "<:encoding($bad)", "/dev/null") ? 1 : 0;
    die "G12_BAD_ACCEPTED:$bad\n" if $ok;
}
for my $good ("euccn", "euc-cn", "x-euc-cn", "eucjp", "euckr", "cneuc", "shiftjis") {
    my $ok = open(my $fh, "<:encoding($good)", "/dev/null") ? 1 : 0;
    die "G12_GOOD_REJECTED:$good\n" unless $ok;
    close($fh);
}
print "G12_V14_R5_OK\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g12), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g12 stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "G12_V14_R5_OK");
}

#[test]
fn final_closure_v15_r1_g13_g14_g15_fc_ternary_lowprec_strict_state_hash_encoding_ws_parity() {
    // G13 (P1): declared-package indirect `fc` XTERM ternary / TernaryChain (scalar, list, void)
    // and low-precedence `and`/`or`/`xor` vs high-precedence `&&`/`||`.
    let g13_override = r#"
package Obj;
our @VOID_LOG;
sub fc {
    my $res = "OF:" . join(",", @_[1..$#_]);
    push @VOID_LOG, $res;
    $res;
}
package EmptyObj;
sub fc { "" }
package main;
BEGIN {
    $INC{"feature.pm"} = 1;
    *feature::import = sub {};
}
use feature "fc";
my $s1 = (fc Obj + 1 ? "Y" : "N");
my $s2 = (fc Obj + 1 == 2 ? "Y" : "N");
my $s3 = (fc Obj - 1 + 1 ? "A" : 1 ? "B" : "C");
my $s4 = (fc Obj - 1 + 1 ? "A" : 0 ? "B" : 1 ? "C" : "D");
my @l1 = (fc Obj + 1 ? "Y" : "N");
my @l2 = ("a", fc Obj + 1 ? "Y" : "N");
my @l3 = ("a", fc Obj - 1 + 1 ? "A" : 0 ? "B" : 1 ? "C" : "D");
my @l4 = (fc Obj + 1 ? "Y" : "N", "z");
my @l5 = (fc Obj - 1 + 1 ? "A" : 0 ? "B" : 1 ? "C" : "D", "z");
@Obj::VOID_LOG = ();
fc Obj + 1 ? "Y" : "N";
fc Obj - 1 + 1 ? "A" : 0 ? "B" : 1 ? "C" : "D";
my $vlog = join(",", @Obj::VOID_LOG);
my $a1 = (fc Obj + 1 and "z");
my $o1 = (fc EmptyObj + 1 or "z");
my $x1 = (fc Obj + 1 xor 0);
my $hi1 = (fc Obj + 1 && 9);
my $hi2 = (fc Obj - 1 + 1 || 9);
print join("|",
    $s1, $s2, $s3, $s4,
    join(",", @l1), join(",", @l2), join(",", @l3), join(",", @l4), join(",", @l5),
    $vlog,
    $a1, $o1, $x1, $hi1, $hi2,
), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g13_override), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g13_override stderr={}", r.stderr);
    assert_eq!(
        r.stdout.trim(),
        "OF:Y|OF:N|OF:B|OF:C|OF:Y|a,OF:Y|a,OF:C|OF:Y,z|OF:C,z|OF:Y,OF:C|z|z|1|OF:9|OF:9"
    );

    let g13_active = r#"
package Obj;
sub fc { "OF:" . join(",", @_[1..$#_]) }
package main;
use feature "fc";
my $s1 = (fc Obj + 1 ? "Y" : "N");
my $s2 = (fc Obj + 1 == 2 ? "Y" : "N");
my $s3 = (fc Obj - 1 + 1 ? "A" : 0 ? "B" : 1 ? "C" : "D");
my @l1 = ("a", fc Obj + 1 ? "Y" : "N");
my @l2 = ("a", fc Obj - 1 + 1 ? "A" : 0 ? "B" : 1 ? "C" : "D");
my $a1 = (fc Obj + 1 and "z");
my $o1 = (fc Obj + 1 or "z");
print join("|", $s1, $s2, $s3, join(",", @l1), join(",", @l2), $a1, $o1), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g13_active), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g13_active stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "Y|N|C|a,Y|a,C|z|1");

    // G14 (P1): `use strict; use feature "state"; state Obj % foo` must succeed in active mode
    // while overridden `feature::import` + `use strict` still rejects undeclared `%foo`.
    let g14_strict_active = r#"
use strict;
use feature "state";
package Obj;
sub state { "OT:" . join(",", @_[1..$#_]) }
package main;
state Obj % plain;
state Obj % foo = (a => 1);
sub f { state Obj % c = (n => 1); $c{n}++ }
my @r = (state Obj % lst = (k => 7), "z");
my $b = (state Obj % bar) ? "Y" : "N";
print join("|", $foo{a}, f(), f(), join(",", @r), $lst{k}, $b), "\n";
"#;
    let r = execute_captured_with_config(
        RunConfig::default().with_eval(g14_strict_active),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g14_strict_active stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "1|1|2|z|7|N");

    let g14_strict_override_undecl = r#"
use strict;
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; }
package Obj;
sub state { "OT:" . join(",", @_[1..$#_]) }
package main;
use feature "state";
state Obj % foo;
"#;
    let r = execute_captured_with_config(
        RunConfig::default().with_eval(g14_strict_override_undecl),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 255, "g14_strict_override_undecl must fail under strict");
    assert!(
        r.stderr.contains("Global symbol \"%foo\""),
        "g14_strict_override_undecl stderr={}",
        r.stderr
    );

    let g14_strict_override_our = r#"
use strict;
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; }
package Obj;
sub state { "OT:" . join(",", @_[1..$#_]) }
package main;
use feature "state";
our %foo = (k => 9);
my @r = (state Obj % foo, "z");
print join("|", @r), "\n";
"#;
    let r = execute_captured_with_config(
        RunConfig::default().with_eval(g14_strict_override_our),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g14_strict_override_our stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "OT:k,9,z");

    // G15 (P1): `:encoding(...)` trims only ASCII whitespace (never non-ASCII Unicode whitespace).
    let g15 = r#"
my @bad = (
    "utf-8\xa0", "utf-8\x{00a0}", "utf-8\x{2000}", "utf-8\x{3000}",
    "\xa0ascii", "\x{00a0}ascii", "\x{2000}ascii", "\x{3000}ascii",
    "ascii\x{00a0}", "ascii\x{2000}", "utf-8\x{0085}", "utf-8\x{feff}",
);
for my $e (@bad) {
    my ($b1, $b2) = ("", "");
    my $ok_o = open(my $fh1, ">:encoding($e)", \$b1) ? 1 : 0;
    die "G15_OPEN_BAD_ACCEPTED\n" if $ok_o;
    open(my $fh2, ">", \$b2) or die;
    my $ok_b = binmode($fh2, ":encoding($e)") ? 1 : 0;
    die "G15_BINMODE_BAD_ACCEPTED\n" if $ok_b;
}
my @good = (
    "utf-8 ", " utf-8", "utf-8\t", "\tutf-8", "utf-8\x0b", "utf-8\x0c",
    " ascii ", "\x{00a0}utf-8", "\x{2000}utf-8",
);
for my $e (@good) {
    my ($b1, $b2) = ("", "");
    my $ok_o = open(my $fh1, ">:encoding($e)", \$b1) ? 1 : 0;
    die "G15_OPEN_GOOD_REJECTED\n" unless $ok_o;
    open(my $fh2, ">", \$b2) or die;
    my $ok_b = binmode($fh2, ":encoding($e)") ? 1 : 0;
    die "G15_BINMODE_GOOD_REJECTED\n" unless $ok_b;
}
print "G15_V15_R1_OK\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g15), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g15 stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "G15_V15_R1_OK");
}

#[test]
fn final_closure_v15_r2_g1_to_g6_fc_return_list_assign_glob_state_typed_decl_scalar_encode_canon() {
    // G1 & G2 (P1): explicit `return`, range `..`/`...`, 10-branch `TernaryChain` (>8 branches),
    // and list-context `wantarray` propagation for declared-package indirect `fc` XTERM expressions.
    let g1_g2 = r#"
package Obj;
sub fc {
    my $w = wantarray ? "L" : defined(wantarray) ? "S" : "V";
    my @args = @_[1..$#_];
    return wantarray ? ("W:$w", @args) : "W:$w:" . join(",", @args);
}
package main;
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; }
use feature "fc";
sub f_tern { return fc Obj + 1 ? "Y" : "N" }
sub f_chain { return fc Obj - 1 + 1 ? "A" : 0 ? "B" : 0 ? "C" : 0 ? "D" : 0 ? "E" : 0 ? "F" : 0 ? "G" : 0 ? "H" : 0 ? "I" : 1 ? "J" : "K" }
sub f_range { return fc Obj + 1 .. 3 }
sub f_eq { return fc Obj + 1 == 1 }
sub g { join(",", @_) }
my $rs1 = f_tern();
my @rl1 = f_tern();
my $rs2 = f_chain();
my @rl2 = f_chain();
my @rl3 = f_range();
my @rl4 = f_eq();
my @a1 = fc Obj + 1 .. 3;
my @a2 = fc Obj + 1 ... 3;
my @a3 = fc Obj + 1 ? "Y" : "N";
my @a4 = fc Obj + 1 == 1;
my @a5 = fc Obj + 1 && 9;
my @a6 = fc Obj - 1 + 1 ? "A" : 0 ? "B" : 0 ? "C" : 0 ? "D" : 0 ? "E" : 0 ? "F" : 0 ? "G" : 0 ? "H" : 0 ? "I" : 1 ? "J" : "K";
my @p; push @p, fc Obj + 1 ? "Y" : "N";
my $c1 = g(fc Obj + 1 ? "Y" : "N");
print join("|",
    $rs1, join(",", @rl1), $rs2, join(",", @rl2), join(",", @rl3), join(",", @rl4),
    join(",", @a1), join(",", @a2), join(",", @a3), join(",", @a4), join(",", @a5), join(",", @a6),
    join(",", @p), $c1,
), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g1_g2), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g1_g2 stderr={}", r.stderr);
    assert_eq!(
        r.stdout.trim(),
        "W:S:Y|W:L,Y|W:S:J|W:L,J|W:L,1,2,3|W:L,1|W:L,1,2,3|W:L,1,2,3|W:L,Y|W:L,1|W:L,9|W:L,J|W:L,Y|W:L,Y"
    );

    // G3 (P1): `fc Obj + $a = 5`, `fc Obj + $a += 5`, active rejection without sentinel leak,
    // and `fc Obj *foo ? "Y" : "N"` in both active and overridden modes.
    let g3_ov = r#"
package Obj;
sub fc { "OF:" . join(",", @_[1..$#_]) }
package main;
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; }
use feature "fc";
my $a = 1;
my $x1 = fc Obj + $a = 5;
my $x2 = fc Obj + $a += 3;
my $x3 = fc Obj *foo ? "Y" : "N";
print "$x1|$x2|$a|$x3\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g3_ov), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g3_ov stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "OF:5|OF:8|8|OF:Y");

    let g3_act_assign = r#"
package Obj;
use feature "fc";
my $a = 1;
my $x = fc Obj + $a = 5;
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g3_act_assign), b"", Some(4096));
    assert_eq!(r.exit_code, 255, "g3_act_assign must fail");
    assert!(!r.stderr.contains('\0'), "stderr must never leak sentinel: {}", r.stderr);

    let g3_act_glob = r#"
package Obj;
use feature "fc";
my $x = fc Obj *foo ? "Y" : "N";
print "[$x]\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g3_act_glob), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g3_act_glob stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "[N]");

    // G4 (P1): `state Obj % foo ? "Y" : "N"`, `=~ /0/`, `state Obj $ foo`, `state Obj @ bar`,
    // `my Obj $ baz`, plus overridden `state Obj $foo/@bar/%baz`.
    let g4_strict_act = r#"
use strict;
use feature "state";
package Obj;
sub state { "OT:" . join(",", @_[1..$#_]) }
package main;
my $s1 = state Obj % foo ? "Y" : "N";
my $s2 = state Obj % bar =~ /0/;
state Obj $ s = 1;
state Obj @ a = (2, 3);
my Obj $ m = 4;
my Obj % mh = (k => 5);
print "$s1|$s2|$s|@a|$m|$mh{k}\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g4_strict_act), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g4_strict_act stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "N|1|1|2 3|4|5");

    let g4_ov = r#"
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; }
use strict;
use feature "state";
package Obj;
sub state { "OT:" . join(",", @_[1..$#_]) }
package main;
my $foo = 9;
my @bar = (2, 3);
my %baz = (k => 1);
print join("|", (state Obj $foo), (state Obj $ foo), (state Obj @bar), (state Obj @ bar), (state Obj %baz), (state Obj % baz)), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g4_ov), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g4_ov stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "OT:9|OT:9|OT:2,3|OT:2,3|OT:k,1|OT:k,1");

    // G5 (P1): parenthesized `my`/`our`/`state` container Decl in scalar context returns count, never raw ref.
    let g5 = r#"
use feature "state";
package Obj;
package main;
our %oh = (a => 1, b => 2);
our @oa = (1, 2, 3);
my $x1 = my (%h);
my $x2 = my (@a);
my $x3 = our (%oh);
my $x4 = our (@oa);
my $x5 = state (%sh);
my $x6 = state (@sa);
my $x7 = my ($p, %qh);
my $x8 = state Obj (%th);
my $x9 = my ();
print join("|", $x1, $x2, $x3, $x4, $x5, $x6, $x7, $x8, defined($x9) ? $x9 : "U"), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g5), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g5 stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "0|0|2|3|0|0|0|0|U");

    // G6 (P2): canonical PerlIO::get_layers encoding names & `use open` newline rejection.
    let g6_canon = r#"
my @out;
for my $s ("u t f 8", "UTF8", "utf-8", "lat in1", "cp 1252", "ucs2", "big5", "us-ascii") {
    my $b = "";
    open(my $fh, ">:encoding($s)", \$b) or die "open failed: $s";
    my @l = PerlIO::get_layers($fh, details => 1);
    push @out, $l[-2];
}
print join("|", @out), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g6_canon), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g6_canon stderr={}", r.stderr);
    assert_eq!(
        r.stdout.trim(),
        "utf8|utf8|utf-8-strict|iso-8859-1|cp1252|UCS-2BE|big5-eten|ascii"
    );

    for bad_open in [
        "use open \":encoding(\\nutf8\\n)\";",
        "use open ':std', \":encoding(\\nutf8\\n)\";",
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(bad_open), b"", Some(4096));
        assert_eq!(r.exit_code, 255, "bad_open must fail: {bad_open}");
        assert!(
            r.stderr.contains("Unknown PerlIO layer class"),
            "bad_open stderr={}",
            r.stderr
        );
    }
}

#[test]
fn final_closure_v15_r3_g3_g4_g6_fc_assign_strict_glob_comma_typed_state_identity_encode_open() {
    // G3 (P1): list/return/push wantarray on `fc Obj + $a = 5`, `fc Obj * $a = 5`,
    // strict overridden `fc Obj *foo`, trailing comma `fc Obj + 1, 99`, and exact non-lvalue errors.
    let g3_ov = r#"
use strict;
package Obj;
sub fc {
    my $w = wantarray ? "L" : defined(wantarray) ? "S" : "V";
    wantarray ? ("W:$w", @_) : "W:$w:" . join(",", @_);
}
package main;
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; }
use feature "fc";
my $a = 1;
my @x1 = fc Obj + $a = 5;
sub f { return fc Obj + $a = 6 }
my @x2 = f();
my @arr = ("p");
push @arr, fc Obj + $a = 7;
my $g = 2;
my $x3 = do { no strict "refs"; fc Obj * $g = 5 };
my $x4 = fc Obj *foo;
my $x5 = fc Obj *foo ? "Y" : "N";
my $x6 = fc Obj + 1, 99;
my @x7 = fc Obj + 1, 99;
print join("|",
    join(",", @x1), join(",", @x2), join(",", @arr),
    $x3, $g, $x4, $x5, $x6, join(",", @x7),
), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g3_ov), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g3_ov stderr={}", r.stderr);
    assert_eq!(
        r.stdout.trim(),
        "W:L,Obj,5|W:L,Obj,6|p,W:L,Obj,7|W:S:Obj,*main::5|2|W:S:Obj,*main::foo|W:S:Obj,Y|W:S:Obj,1,99|W:L,Obj,1,99"
    );

    let g3_errs = [
        (
            r#"package Obj; sub fc{"OF"} package main; use feature "fc"; my $a=1; my $x = fc Obj - $a = 5;"#,
            "Can't modify fc in scalar assignment",
        ),
        (
            r#"package Obj; sub fc{"OF"} package main; BEGIN{$INC{"feature.pm"}=1;*feature::import=sub{};} use feature "fc"; my $a=1; my $x = fc Obj - $a = 5;"#,
            "Can't modify negation (-) in scalar assignment",
        ),
        (
            r#"package Obj; sub fc{"OF"} package main; BEGIN{$INC{"feature.pm"}=1;*feature::import=sub{};} use feature "fc"; my $x = fc Obj + 1 = 5;"#,
            "Can't modify constant item in scalar assignment",
        ),
        (
            r#"package Obj; sub fc{"OF"} package main; BEGIN{$INC{"feature.pm"}=1;*feature::import=sub{};} use feature "fc"; my $a=1; my $x = fc Obj + 1 + $a = 5;"#,
            "Can't modify addition (+) in scalar assignment",
        ),
        (
            r#"use strict; package Obj; sub fc{"OF"} package main; use feature "fc"; my $x = fc Obj *foo ? "Y" : "N";"#,
            "not allowed while \"strict subs\" in use",
        ),
    ];
    for (code, needle) in g3_errs {
        let r = execute_captured_with_config(RunConfig::default().with_eval(code), b"", Some(4096));
        assert_eq!(r.exit_code, 255, "g3_err must fail: {code}");
        assert!(
            r.stderr.contains(needle),
            "g3_err stderr missing '{needle}': {}",
            r.stderr
        );
    }

    // G4 (P1): active typed `state Obj $var/@var/%var` comma precedence & ref/inc/push/keys identity,
    // plus overridden `state Obj (%foo)`, comma args, list return, and `\state Obj $x`.
    let g4_act = r#"
use strict;
use feature "state";
package Obj;
sub state { "OS:" . join(",", @_) }
package main;
my $c1 = state Obj $a, 99;
my $c2 = state Obj % h, 99;
my $c3 = state Obj @ a, 99;
my @c4 = state Obj $b, 99;
my $c5 = state Obj $d = 1, my $y = 99;
sub f_ref { my $r = \state Obj $x; $$r++; $$r }
sub f_inc { ++state Obj $x }
sub f_incp { ++(state Obj $x) }
sub f_push { push state Obj @pa, 1 }
my $refs = ref(\state Obj @ra) . "/" . ref(\state Obj %rh);
my $ks = scalar(keys state Obj %kh);
print join("|",
    defined($c1) ? $c1 : "U", $c2, $c3,
    join(",", map { defined ? $_ : "U" } @c4),
    "$c5/$y",
    f_ref() . "," . f_ref(),
    f_inc() . "," . f_inc(),
    f_incp() . "," . f_incp(),
    f_push() . "," . f_push(),
    $refs, $ks,
), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g4_act), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g4_act stderr={}", r.stderr);
    assert_eq!(
        r.stdout.trim(),
        "U|0|0|U|1/99|1,2|1,2|1,2|1,2|ARRAY/HASH|0"
    );

    let g4_ov = r#"
use strict;
package Obj;
sub state {
    my $w = wantarray ? "L" : "S";
    wantarray ? ("W:$w", @_) : "W:$w:" . join(",", @_);
}
package main;
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; }
use feature "state";
my %foo = (a => 1);
my $p1 = state Obj (%foo);
my $v = 7;
my $p2 = state Obj $v, 99;
my @p3 = state Obj $v, 99;
my $p4 = state Obj $v = 1, my $y = 99;
my $r1 = \state Obj $v;
sub f_ret { return state Obj $v + 2 }
my @p5 = f_ret();
print join("|",
    $p1, $p2, join(",", @p3), "$p4/$y", ref($r1) . ":" . $$r1, join(",", @p5),
), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g4_ov), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g4_ov stderr={}", r.stderr);
    assert_eq!(
        r.stdout.trim(),
        "W:S:Obj,a,1|W:S:Obj,7,99|W:L,Obj,7,99|W:S:Obj,1,99/99|SCALAR:1|W:L,Obj,3"
    );

    // G6 (P1): big5-hkscs precedence over big5-eten, gb2312_raw -> gb2312-raw,
    // `use open ":utf8\n"` acceptance, and `use open IO => ":encoding( utf-8 )"` whitespace split.
    let g6_enc = r#"
my @out;
for my $s ("hk-big5", "hkscs-big5", "x-hk-big5", "x-hkscs-big5", "big5", "gb2312_raw", "gb-2312_raw") {
    my $b = "";
    open(my $fh, ">:encoding($s)", \$b) or die "open failed: $s";
    my @l = PerlIO::get_layers($fh, details => 1);
    push @out, $l[-2];
}
print join("|", @out), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g6_enc), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g6_enc stderr={}", r.stderr);
    assert_eq!(
        r.stdout.trim(),
        "big5-hkscs|big5-hkscs|big5-hkscs|big5-hkscs|big5-eten|gb2312-raw|euc-cn"
    );

    let g6_open_ok = r#"
use open ":utf8\n";
use open ":encoding(utf8)\n";
my $b = "";
open(my $fh, ">", \$b) or die;
my @l = PerlIO::get_layers($fh, details => 1);
print $l[-2], "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g6_open_ok), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g6_open_ok stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "utf8");

    let g6_open_ws = r#"
use open IO => ":encoding( utf-8 )";
my $b = "";
open(my $fh, ">", \$b);
my @l = PerlIO::get_layers($fh, details => 1);
print "N=", scalar(@l), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g6_open_ws), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g6_open_ws stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "N=0");
    assert!(
        r.stderr.contains("Cannot find encoding \" :utf-8 :\""),
        "g6_open_ws stderr={}",
        r.stderr
    );
}

#[test]
fn final_closure_v15_r4_g7_g8_g9_g10_same_line_state_paren_refgen_postinc_capture_fc_lval_vtab() {
    // G7 (P1): per-AST-node typed_pkg on ExprKind::Decl eliminates same-line (line, key) collisions
    let g7_same_line = r#"
use strict;
package Obj;
sub state { my $w = wantarray ? "L" : "S"; wantarray ? ("W:$w", @_) : "W:$w:" . join(",", @_) }
package Obj1;
sub state { "O1:" . join(",", @_) }
package Obj2;
sub state { "O2:" . join(",", @_) }
package main;
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; *state = sub { "M:" . join(",", @_) }; }
use feature "state";
my $x = 5; my $r1 = state Obj $x; my $r2 = state $x;
my $a = state Obj $x = 2; my $b = state $x = 3;
my $ra = \state Obj $x; my $rb = \state $x;
my $p1 = state Obj1 $x; my $p2 = state Obj2 $x;
print join("|", $r1, $r2, $a, $b, $x, $$ra, $$rb, $p1, $p2), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g7_same_line), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g7_same_line stderr={}", r.stderr);
    assert_eq!(
        r.stdout.trim(),
        "W:S:Obj,5|M:5|W:S:Obj,2|M:3|3|3|M:3|O1:Obj1,3|O2:Obj2,3"
    );

    // G8 (P1): parenthesized `state Obj (...)` does not steal outer commas, preserves `\state Obj (...)`
    // in scalar/list/active/overridden modes, and supports empty `state Obj ()`
    let g8_ov = r#"
use strict;
package Obj;
sub state { my $w = wantarray ? "L" : "S"; wantarray ? ("W:$w", @_) : "W:$w:" . join(",", @_) }
package main;
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; }
use feature "state";
my ($v, $w) = (7, 8);
my %h = (a => 1);
my $c1 = state Obj ($v), 99;
my @c2 = state Obj ($v), 99;
my $c3 = (state Obj ($v), 99);
my @c4 = state Obj ($v, $w), 99;
my $e1 = state Obj ();
my @e2 = state Obj ();
my $p1 = state Obj ($v) + 2;
my $rs1 = \state Obj ($v);
my $rs2 = \state Obj (%h);
my $rs3 = \state Obj ($v, $w);
my $rs0 = \state Obj ();
my @rl1 = \state Obj ($v);
my @rl2 = \state Obj ($v, $w);
print join("|",
    $c1,
    join(",", @c2),
    $c3,
    join(",", @c4),
    $e1,
    join(",", @e2),
    $p1,
    ref($rs1) . ":" . $$rs1,
    ref($rs2) . ":" . $$rs2,
    ref($rs3) . ":" . $$rs3,
    ref($rs0) . ":" . $$rs0,
    join(",", map { ref($_) . ":" . $$_ } @rl1),
    join(",", map { ref($_) . ":" . $$_ } @rl2),
), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g8_ov), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g8_ov stderr={}", r.stderr);
    assert_eq!(
        r.stdout.trim(),
        "W:S:Obj,7|W:L,Obj,7|99|W:L,Obj,7,8|W:S:Obj|W:L,Obj|2|SCALAR:7|SCALAR:1|SCALAR:8|SCALAR:Obj|SCALAR:W:L,SCALAR:Obj,SCALAR:7|SCALAR:W:L,SCALAR:Obj,SCALAR:7,SCALAR:8"
    );

    let g8_act = r#"
use strict;
package Obj;
sub state { "OS" }
package main;
use feature "state";
my $e1 = state Obj ();
my @e2 = state Obj ();
my $r0 = \state Obj ();
my $r1 = \state Obj ($x);
my @r2 = \state Obj ($y, $z);
print join("|", defined($e1) ? $e1 : "U", scalar(@e2), ref($r0), ref($r1), join(",", map { ref($_) } @r2)), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g8_act), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g8_act stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "U|0|SCALAR|SCALAR|SCALAR,SCALAR");

    // G9 (P1): list-context `\state Obj $v/@a`, `\state Obj $v = 9`, unparenthesized postfix
    // `state Obj $x++`/`--` vs parenthesized `(state Obj $x)++`, and captured outer-lexical assignment
    let g9_ov = r#"
use strict;
package Obj;
sub state { my $w = wantarray ? "L" : "S"; wantarray ? ("W:$w", @_) : "W:$w:" . join(",", @_) }
package main;
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; }
use feature "state";
my $v = 7;
my @a = (1, 2);
my @rlv = \state Obj $v;
my @rla = \state Obj @a;
my $ra = \state Obj $v = 9;
my $x = 10;
my $pi = state Obj $x++;
my $pd = state Obj $x--;
my $cap = 7;
sub f1 { return state Obj $cap = 9 }
my @f1r = f1();
my $cap1 = $cap;
sub f2 { state Obj $cap = 12; }
f2();
my $cap2 = $cap;
my $cl = sub { state Obj $cap = 15; };
$cl->();
print join("|",
    join(",", map { ref($_) . ":" . $$_ } @rlv),
    join(",", map { ref($_) . ":" . $$_ } @rla),
    ref($ra) . ":" . $$ra . "/" . $v,
    "$pi/$pd/$x",
    join(",", @f1r) . "/$cap1/$cap2/$cap",
), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g9_ov), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g9_ov stderr={}", r.stderr);
    assert_eq!(
        r.stdout.trim(),
        "SCALAR:W:L,SCALAR:Obj,SCALAR:7|SCALAR:W:L,SCALAR:Obj,SCALAR:1,SCALAR:2|SCALAR:9/9|W:S:Obj,10/W:S:Obj,11/10|W:L,Obj,9/9/12/15"
    );

    let g9_act_refalias_err = r#"
use strict;
package Obj; sub state { "OS" }
package main;
use feature "state";
my $v = 1;
my $r = \state Obj $v = 9;
"#;
    let r = execute_captured_with_config(
        RunConfig::default().with_eval(g9_act_refalias_err),
        b"",
        Some(4096),
    );
    assert_ne!(r.exit_code, 0);
    assert!(
        r.stderr.contains("Experimental aliasing via reference not enabled"),
        "g9_act_refalias_err stderr={}",
        r.stderr
    );

    let g9_ov_paren_postinc_err = r#"
use strict;
package Obj; sub state { "OS" }
package main;
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; }
use feature "state";
my $x = 10;
my $r = (state Obj $x)++;
"#;
    let r = execute_captured_with_config(
        RunConfig::default().with_eval(g9_ov_paren_postinc_err),
        b"",
        Some(4096),
    );
    assert_ne!(r.exit_code, 0);
    assert!(
        r.stderr.contains("Can't modify non-lvalue subroutine call of &Obj::state"),
        "g9_ov_paren_postinc_err stderr={}",
        r.stderr
    );

    // G10 (P2): `fc Obj + substr/keys/(1 ? $a : 2) = ...` & `use open` vertical-tab `\x0b` splitting
    let g10_fc_lval = r#"
use strict;
package Obj;
sub fc { my $w = wantarray ? "L" : "S"; wantarray ? ("W:$w", @_) : "W:$w:" . join(",", @_) }
package main;
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; }
use feature "fc";
my $s = "abcd";
my @r1 = fc Obj + substr($s, 1, 2) = "XY";
my %h;
my $r2 = fc Obj + keys(%h) = 8;
my $a = 1;
my @r3 = fc Obj + (1 ? $a : 2) = 9;
print join("|", join(",", @r1), $s, $r2, join(",", @r3), $a), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g10_fc_lval), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g10_fc_lval stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "W:L,Obj,XY|aXYd|W:S:Obj,0|W:L,Obj,9|9");

    let g10_open_vtab = r#"
use open IO => ":encoding(\x0butf-8\x0b)";
my $b = "";
open(my $fh, ">", \$b);
my @l = PerlIO::get_layers($fh, details => 1);
print "N=", scalar(@l), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g10_open_vtab), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g10_open_vtab stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "N=0");
    assert!(
        r.stderr.contains("Cannot find encoding \" :utf-8 :\""),
        "g10_open_vtab stderr={}",
        r.stderr
    );
}

#[test]
fn final_closure_v15_r5_g16_to_g20_persisted_state_ref_untyped_fc_predecl_perlio_nbsp() {
    // G16: Active-mode persisted `\state Obj (@a)`/`(%h)` and untyped `\state (@a)`/`(%h)`
    // preserve live elements on subsequent calls, while multi-item `\state ($a, @b)` takes container refs.
    let g16 = r#"
use strict;
package Obj;
package main;
use feature "state";
sub f1 { my @r = \state Obj (@a); push @a, 10, 20; join(",", map { ref($_).":".$$_ } @r) }
sub f2 { my $r = \state Obj (@a); push @a, 10, 20; ref($r).":".(defined($$r) ? $$r : "U") }
sub f3 { my @r = \state Obj (%h); $h{k} = 42; scalar(@r) }
sub f4 { my $r = \state Obj (%h); $h{k} = 42; ref($r).":".(defined($$r) ? $$r : "U") }
sub f5 { my @r = \state (@a); push @a, 10, 20; join(",", map { ref($_).":".$$_ } @r) }
sub f6 { my $r = \state (@a); push @a, 10, 20; ref($r).":".(defined($$r) ? $$r : "U") }
sub f7 { my @r = \state (%h); $h{k} = 42; scalar(@r) }
sub f8 { my $r = \state (%h); $h{k} = 42; ref($r).":".(defined($$r) ? $$r : "U") }
sub f9 { my @r = \state Obj ($a, @b); push @b, 10; join(",", map { ref($_) } @r) }
sub f10 { my $r = \state ($a, @b); push @b, 10; ref($r) }
print join("|",
    f1(), f1(), f2(), f2(), f3(), f3(), f4(), f4(),
    f5(), f5(), f6(), f6(), f7(), f7(), f8(), f8(),
    f9(), f9(), f10(), f10()
), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g16), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g16 stderr={}", r.stderr);
    assert_eq!(
        r.stdout.trim(),
        "|SCALAR:10,SCALAR:20|SCALAR:U|SCALAR:20|0|2|SCALAR:U|SCALAR:42||SCALAR:10,SCALAR:20|SCALAR:U|SCALAR:20|0|2|SCALAR:U|SCALAR:42|SCALAR,ARRAY|SCALAR,ARRAY|ARRAY|ARRAY"
    );

    // G17: Overridden `\state Obj $v++`/`--` (scalar & list), compound assign, binop, and ternary.
    let g17 = r#"
use strict;
package Obj;
sub state { my $w = wantarray ? "L" : "S"; wantarray ? ("W:$w", @_) : "W:$w:" . join(",", @_) }
package main;
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; }
use feature "state";
my $v1 = 7; my $r1 = \state Obj $v1++;
my $v2 = 7; my $r2 = \state Obj $v2--;
my $v3 = 7; my $r3 = \state Obj $v3 += 3;
my $v4 = 7; my $r4 = \state Obj $v4 -= 2;
my $v5 = "a"; my @r5 = \state Obj $v5 .= "x";
my $v6 = 7; my $r6 = \state Obj $v6 + 1;
my $v7 = 7; my @r7 = \state Obj $v7 + 1;
my $v8 = 7; my $r8 = \state Obj $v8 ? 10 : 20;
my $v9 = 7; my @r9 = \state Obj $v9 ? 10 : 20;
print join("|",
    ref($r1).":".$$r1.":".$v1,
    ref($r2).":".$$r2.":".$v2,
    ref($r3).":".$$r3.":".$v3,
    ref($r4).":".$$r4.":".$v4,
    join(",", map { ref($_).":".$$_ } @r5).":".$v5,
    ref($r6).":".$$r6,
    join(",", map { ref($_).":".$$_ } @r7),
    ref($r8).":".$$r8,
    join(",", map { ref($_).":".$$_ } @r9)
), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g17), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g17 stderr={}", r.stderr);
    assert_eq!(
        r.stdout.trim(),
        "SCALAR:7:8|SCALAR:7:6|SCALAR:10:10|SCALAR:5:5|SCALAR:W:L,SCALAR:Obj,SCALAR:ax:ax|SCALAR:8|SCALAR:W:L,SCALAR:Obj,SCALAR:8|SCALAR:10|SCALAR:W:L,SCALAR:Obj,SCALAR:10"
    );

    // G17 active-mode compound assignment on `\state Obj $v += 3` must still fail at compile time.
    let g17_act_err = r#"
use strict;
package Obj;
package main;
use feature "state";
my $v = 7;
my $r = \state Obj $v += 3;
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g17_act_err), b"", Some(4096));
    assert_eq!(r.exit_code, 255);
    assert!(r.stderr.contains("Can't modify single ref constructor"), "stderr={}", r.stderr);

    // G18: Overridden untyped `\state` list refgen, `state $x++`/`--`, `\state $x++`, `\state $x = 9`.
    let g18 = r#"
use strict;
package main;
BEGIN {
    $INC{"feature.pm"} = 1;
    *feature::import = sub {};
    *state = sub { my $w = wantarray ? "L" : "S"; wantarray ? ("M:$w", @_) : "M:$w:" . join(",", @_) };
}
use feature "state";
my $v = 7; my @r1 = \state $v;
my @a = (1, 2); my @r2 = \state @a;
my ($x, $y) = (7, 8); my @r3 = \state ($x, $y);
my $p = 10; my $r4 = state $p++;
my $q = 10; my $r5 = state $q--;
my $t = 7; my $r6 = \state $t++;
my $u = 1; my $r7 = \state $u = 9;
my $z = 1; my @r8 = \state $z = 9;
my $c = 7; my $r9 = \state $c += 3;
my $d = 7; my $r10 = \state $d + 1;
print join("|",
    join(",", map { ref($_).":".$$_ } @r1),
    join(",", map { ref($_).":".$$_ } @r2),
    join(",", map { ref($_).":".$$_ } @r3),
    "$r4:$p",
    "$r5:$q",
    ref($r6).":".$$r6.":".$t,
    ref($r7).":".$$r7.":".$u,
    join(",", map { ref($_).":".$$_ } @r8).":".$z,
    ref($r9).":".$$r9.":".$c,
    ref($r10).":".$$r10
), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g18), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g18 stderr={}", r.stderr);
    assert_eq!(
        r.stdout.trim(),
        "SCALAR:M:L,SCALAR:7|SCALAR:M:L,SCALAR:1,SCALAR:2|SCALAR:M:L,SCALAR:7,SCALAR:8|M:S:10:11|M:S:10:9|SCALAR:7:8|SCALAR:9:9|SCALAR:M:L,SCALAR:9:9|SCALAR:10:10|SCALAR:8"
    );

    // G19: Declared-package `fc Obj <XTERM>` when `sub fc` is predeclared in main (overridden & active).
    let g19_ov = r#"
use strict;
package Obj { sub fc { "OBJ:" . join(",", @_) } }
package main;
sub fc { "MAIN:" . join(",", @_) }
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; }
use feature "fc";
my $x = 5;
my %h = (a => 1);
print join("|", fc("A"), (fc Obj + 1), (fc Obj - 1), (fc Obj *foo), (fc Obj %h), (fc Obj $x), (fc Obj), (fc "A", "B")), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g19_ov), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g19_ov stderr={}", r.stderr);
    assert_eq!(
        r.stdout.trim(),
        "MAIN:A|OBJ:Obj,1|OBJ:Obj,-1|OBJ:Obj,*main::foo|OBJ:Obj,a,1|OBJ:Obj,5|OBJ:Obj|MAIN:A,B"
    );

    let g19_act = r#"
package Obj { sub fc { "OBJ:" . join(",", @_) } }
package main;
sub fc { "MAIN:" . join(",", @_) }
use feature "fc";
print join("|", (fc Obj + 1), (fc Obj - 1), (fc Obj), (fc "A", "B")), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g19_act), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g19_act stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "1|-1|obj|a|B");

    // G20: PerlIO layer splitting trims ASCII whitespace only, rejecting Unicode NBSP `\xa0`.
    let g20 = r#"
use open IO => ":raw\xa0:encoding(utf-8)";
my $buf = "";
my $ok1 = open(my $fh1, ">", \$buf) ? 1 : 0;
my $ok2 = open(my $fh2, ">:raw\xa0:utf8", \$buf) ? 1 : 0;
my $ok3 = open(my $fh3, ">:raw\x0b:encoding(utf-8)", \$buf) ? 1 : 0;
my $ok4 = open(my $fh4, ">:encoding(   )", \$buf) ? 1 : 0;
print "$ok1|$ok2|$ok3|$ok4\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g20), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g20 stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "0|0|1|0");
}

#[test]
fn final_closure_v16_r1_g21_to_g24_live_state_ref_subst_tr_untyped_fc_proto_objcc() {
    // G21: Active-mode persisted `\state (@a)` / `\state (%h)` (untyped & typed) returns live element aliases.
    let g21 = r#"
use strict;
package Obj;
use feature "state";
sub arr_l  { my @r = \state (@a); if (@r) { ${$r[0]} = 99 } else { push @a, 10, 20 } join(",", @a) }
sub arr_s  { my $r = \state (@a); if (defined $$r) { $$r = 99 } else { push @a, 10, 20 } join(",", @a) }
sub hash_l { my @r = \state (%h); if (@r) { ${$r[1]} = 99 } else { $h{k} = 42 } $h{k} }
sub hash_s { my $r = \state (%h); if (defined $$r) { $$r = 88 } else { $h{k} = 42 } $h{k} }
sub t_arr_l  { my @r = \state Obj (@a); if (@r) { ${$r[0]} = 99 } else { push @a, 10, 20 } join(",", @a) }
sub t_hash_s { my $r = \state Obj (%h); if (defined $$r) { $$r = 88 } else { $h{k} = 42 } $h{k} }
print join("|",
    arr_l(), arr_l(), arr_l(),
    arr_s(), arr_s(),
    hash_l(), hash_l(),
    hash_s(), hash_s(),
    t_arr_l(), t_arr_l(),
    t_hash_s(), t_hash_s()
), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g21), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g21 stderr={}", r.stderr);
    assert_eq!(
        r.stdout.trim(),
        "10,20|99,20|99,20|10,20|10,99|42|99|42|88|10,20|99,20|42|88"
    );

    // G22: `\state ... =~ s///`, `=~ tr///`, active compile-time rejection, `s///r`,
    // overridden `\state Obj ++$v` / `state ++$v`, and `(\state Obj $v, $w)`.
    let g22_ov = r#"
use strict;
package Obj { sub state { my $w=wantarray?"L":"S"; wantarray?("W:$w",@_):"W:$w:".join(",",@_) } }
package main;
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; *state = sub { my $w=wantarray?"L":"S"; wantarray?("M:$w",@_):"M:$w:".join(",",@_) }; }
use feature "state";
my $s1 = "abc"; my $r1 = \state Obj $s1 =~ s/b/X/;
my $s2 = "abc"; my @r2 = \state Obj $s2 =~ tr/b/X/;
my $s3 = "abc"; my $r3 = \state $s3 =~ s/b/X/;
my $s4 = "abc"; my @r4 = \state $s4 =~ tr/b/X/;
my $v1 = 7; my $r5 = \state Obj ++$v1;
my $v2 = 7; my @r6 = state Obj ++$v2;
my $v3 = 7; my $r7 = \state ++$v3;
my $v4 = 7; my @r8 = state ++$v4;
my ($a, $b) = (7, 8);
my @r9  = (\state Obj $a, $b);
my @r10 = (\state $a, $b);
print join("|",
    ref($r1).":".$$r1.":".$s1,
    join(",", map { ref($_).":".$$_ } @r2).":".$s2,
    ref($r3).":".$$r3.":".$s3,
    join(",", map { ref($_).":".$$_ } @r4).":".$s4,
    ref($r5).":".$$r5.":".$v1,
    join(",", @r6).":".$v2,
    ref($r7).":".$$r7.":".$v3,
    join(",", @r8).":".$v4,
    join(",", map { ref($_).":".$$_ } @r9),
    join(",", map { ref($_).":".$$_ } @r10),
), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g22_ov), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g22_ov stderr={}", r.stderr);
    assert_eq!(
        r.stdout.trim(),
        "SCALAR:1:aXc|SCALAR:W:L,SCALAR:Obj,SCALAR:1:aXc|SCALAR:1:aXc|SCALAR:M:L,SCALAR:1:aXc|SCALAR:8:8|W:L,Obj,8:8|SCALAR:8:8|M:L,8:8|SCALAR:W:L,SCALAR:Obj,SCALAR:7,SCALAR:8|SCALAR:M:L,SCALAR:7,SCALAR:8"
    );

    for bad_active in [
        r#"use strict; use feature "state"; my $r = \state $v =~ s/b/X/;"#,
        r#"use strict; package Obj; use feature "state"; my $r = \state Obj $v =~ s/b/X/;"#,
        r#"use strict; use feature "state"; my $r = \state $v =~ tr/b/X/;"#,
        r#"use strict; package Obj; use feature "state"; my $v = 7; my $r = \state Obj ++$v;"#,
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(bad_active), b"", Some(4096));
        assert_ne!(r.exit_code, 0, "expected compile error for: {bad_active}");
    }

    let g22_act_r = r#"
use strict;
use feature "state";
my $r1 = \state $v1 =~ s/ZZZ/X/r;
my $r2 = \state $v2 =~ s/SCALAR/Z/r;
my $r3 = \state $v3 =~ tr/S/Z/r;
print join("|", ref($r1), ref($r2), ($r2 =~ /^Z/?1:0), ref($r3), ($r3 =~ /^Z/?1:0)), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g22_act_r), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g22_act_r stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "SCALAR||1||1");

    // G23: Untyped overridden `state $x++/--` (list) and `state $x <binop|assign|ternary|match|subst|tr>`.
    let g23 = r#"
use strict;
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; *state = sub { my $w=wantarray?"L":"S"; wantarray?("M:$w",@_):"M:$w:".join(",",@_) }; }
use feature "state";
my $x1 = 10; my @a1 = state $x1++;
my $x2 = 10; my @a2 = state $x2--;
my $x3 = 7;  my $s3 = state $x3 + 1;
my $x4 = 7;  my @a4 = state $x4 + 1;
my $x5 = 7;  my @a5 = state $x5 ? 10 : 20;
my $x6 = 7;  my @a6 = state $x6 += 3;
my $x7 = 1;  my @a7 = state $x7 = 9;
my $x8 = "abc"; my $s8 = state $x8 =~ s/b/X/;
my $x9 = "abc"; my @a9 = state $x9 =~ s/b/X/;
my $x10 = "abc"; my $s10 = state $x10 =~ tr/b/X/;
my $x11 = "abc"; my @a11 = state $x11 =~ /b/;
print join("|",
    join(",", @a1).":".$x1,
    join(",", @a2).":".$x2,
    $s3,
    join(",", @a4),
    join(",", @a5),
    join(",", @a6).":".$x6,
    join(",", @a7).":".$x7,
    "$s8:$x8",
    join(",", @a9).":".$x9,
    "$s10:$x10",
    join(",", @a11),
), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g23), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g23 stderr={}", r.stderr);
    assert_eq!(
        r.stdout.trim(),
        "M:L,10:11|M:L,10:9|M:S:8|M:L,8|M:L,10|M:L,10:10|M:L,9:9|M:S:1:aXc|M:L,1:aXc|M:S:1:aXc|M:L,1"
    );

    // G24: Prototyped `sub fc ($)` / `($$)`, `fc Obj::`, and `fc Obj (1, 2)`.
    let g24_proto1 = r#"
use strict;
sub fc ($) { "P1:" . join(",", @_) }
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; }
use feature "fc";
print fc "A", "B", "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g24_proto1), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g24_proto1 stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "P1:AB");

    let g24_proto2_ok = r#"
use strict;
package Obj { sub fc { my $w=wantarray?"L":"S"; wantarray?("OL:$w",@_):"OS:$w:".join(",",@_) } }
package main;
sub fc ($$) { "P2:" . join(",", @_) }
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; }
use feature "fc";
print join("|", fc "A", "B"), "|", join("|", fc Obj + 1, fc "A", "B"), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g24_proto2_ok), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g24_proto2_ok stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "P2:A,B|OL:L|Obj|1|P2:A,B");

    for bad_proto in [
        r#"use strict; sub fc ($$) { "P2:".join(",",@_) } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "fc"; print fc "A", "B", "C";"#,
        r#"use strict; sub fc ($$) { "P2:".join(",",@_) } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "fc"; print fc "A";"#,
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(bad_proto), b"", Some(4096));
        assert_ne!(r.exit_code, 0, "expected proto arity error for: {bad_proto}");
    }

    let g24_objcc_ov = r#"
use strict;
package Obj { sub fc { "OBJ:" . join(",", @_) } }
package main;
sub fc { "MAIN:" . join(",", @_) }
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; }
use feature "fc";
print join("|", (fc Obj:: 42), (fc Obj:: + 1), (fc Obj:: (1, 2)), (fc Obj (1, 2)), (fc Obj::)), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g24_objcc_ov), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g24_objcc_ov stderr={}", r.stderr);
    assert_eq!(
        r.stdout.trim(),
        "OBJ:Obj,42|OBJ:Obj,1|OBJ:Obj,1,2|OBJ:Obj,1,2|OBJ:Obj"
    );

    let g24_objcc_act = r#"
use strict;
package Obj { sub fc { "OBJ:" . join(",", @_) } }
package main;
sub fc { "MAIN:" . join(",", @_) }
sub Obj { "HI:" . join(",", @_) }
use feature "fc";
print join("|", (fc Obj::), (fc Obj (1, 2))), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g24_objcc_act), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g24_objcc_act stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "obj|hi:1,2");

    for bad_objcc_act in [
        r#"use strict; package Obj { sub fc { "OBJ" } } package main; sub fc { "M" } use feature "fc"; print fc Obj:: 42;"#,
        r#"use strict; package Obj { sub fc { "OBJ" } } package main; sub fc { "M" } use feature "fc"; print fc Obj:: + 1;"#,
        r#"use strict; package Obj { sub fc { "OBJ" } } package main; use feature "fc"; print fc Obj:: (1, 2);"#,
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(bad_objcc_act), b"", Some(4096));
        assert_ne!(r.exit_code, 0, "expected active Obj:: syntax error for: {bad_objcc_act}");
    }
}

#[test]
fn final_closure_v16_r2_g25_to_g28_state_ref_postinc_assign_fc_proto_dyn_obj() {
    // G25: Overridden outer expressions on `\state $x++/--` and `\state Obj $x++/--`.
    let g25 = r#"
use strict;
package Obj { sub state { my $w=wantarray?"L":"S"; wantarray?("OL:$w",@_):"OS:$w:".join(",",@_) } }
package main;
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; *state = sub { my $w=wantarray?"L":"S"; wantarray?("ML:$w",@_):"MS:$w:".join(",",@_) }; }
use feature "state";
my $x = 5; my @a1 = \state $x++ + 1;
my $y = 5; my @a2 = \state Obj $y++ + 1;
my $z = 5; my @a3 = \state $z-- + 1;
my $t1 = 5; my @a4 = \state $t1++ ? 10 : 20;
my $t2 = 5; my @a5 = \state Obj $t2++ ? 10 : 20;
my $s = "aa"; my @a6 = \state $s++ =~ /a/;
print join("|",
    join(",", map { $$_ } @a1).":".$x,
    join(",", map { $$_ } @a2).":".$y,
    join(",", map { $$_ } @a3).":".$z,
    join(",", map { $$_ } @a4).":".$t1,
    join(",", map { $$_ } @a5).":".$t2,
    join(",", map { $$_ } @a6).":".$s,
), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g25), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g25 stderr={}", r.stderr);
    assert_eq!(
        r.stdout.trim(),
        "ML:L,6:6|OL:L,Obj,6:6|ML:L,6:4|ML:L,10:6|OL:L,Obj,10:6|ML:L,1:ab"
    );

    // G26: List-context comma expressions with outer scalar assignment on state / state Obj / fc Obj.
    let g26 = r#"
use strict;
package Obj {
    sub state { my $w=wantarray?"L":"S"; wantarray?("OL:$w",@_):"OS:$w:".join(",",@_) }
    sub fc    { my $w=wantarray?"L":"S"; wantarray?("OL:$w",@_):"OS:$w:".join(",",@_) }
}
package main;
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; *state = sub { my $w=wantarray?"L":"S"; wantarray?("ML:$w",@_):"MS:$w:".join(",",@_) }; }
use feature "state";
use feature "fc";
my $x = 7;
my $r1; my @a1 = ($r1 = state $x + 1, 20);
my $r2 = "PRE:"; my @a2 = ($r2 .= state $x + 1, 20);
my $r3; my @a3 = ($r3 = state Obj $x + 1, 20);
my $r4; my @a4 = ($r4 = fc Obj + 1, 20);
my $r5; my @a5 = ("P", $r5 = state $x + 1, 20);
print join("|",
    join(",", @a1),
    join(",", @a2),
    join(",", @a3),
    join(",", @a4),
    join(",", @a5),
), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g26), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g26 stderr={}", r.stderr);
    assert_eq!(
        r.stdout.trim(),
        "MS:S:8,20|PRE:MS:S:8,20|OS:S:Obj,8,20|OS:S:Obj,1,20|P,MS:S:8,20"
    );

    // G27: Prototyped `sub fc ($)/($$)/(\@)/()` coercion + active `fc @arr` scalar context.
    let g27_p1 = r#"
use strict;
sub fc ($) { "P1:" . join(",", @_) }
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; }
use feature "fc";
my @arr = (10, 20, 30);
print join("|", (fc @arr), fc(@arr)), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g27_p1), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g27_p1 stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "P1:3|P1:3");

    let g27_p2 = r#"
use strict;
sub fc ($$) { "P2:" . join(",", @_) }
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; }
use feature "fc";
my @a = (10, 20);
my @b = (30, 40, 50);
print join("|", (fc @a, @b), fc(@a, @b)), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g27_p2), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g27_p2 stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "P2:2,3|P2:2,3");

    let g27_pref = r#"
use strict;
sub fc (\@) { "PREF:" . ref($_[0]) . ":" . join(",", @{$_[0]}) }
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; }
use feature "fc";
my @arr = (10, 20);
print join("|", (fc @arr), fc(@arr)), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g27_pref), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g27_pref stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "PREF:ARRAY:10,20|PREF:ARRAY:10,20");

    let g27_p0_err = r#"
use strict;
sub fc () { "Z0" }
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; }
use feature "fc";
my $x = fc "A";
print $x, "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g27_p0_err), b"", Some(4096));
    assert_ne!(r.exit_code, 0, "expected 0-arg proto fc error");

    let g27_p0_ok = r#"
use strict;
sub fc () { "Z0" }
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; }
use feature "fc";
my $x = fc;
my $y = fc();
print "$x|$y\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g27_p0_ok), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g27_p0_ok stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "Z0|Z0");

    let g27_act = r#"
use strict;
use feature "fc";
my @arr = (10, 20, 30);
print join("|", (fc @arr), fc(@arr)), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g27_act), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g27_act stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "3|3");

    // G28: Dynamic `*Obj = sub { ... }` installed in BEGIN with `fc Obj (1, 2)`.
    let g28_ov = r#"
use strict;
package Obj { sub fc { "OBJ:" . join(",", @_) } }
package main;
sub fc { "MAIN:" . join(",", @_) }
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; *Obj = sub { "SUBOBJ:" . join(",", @_) }; }
use feature "fc";
print fc Obj (1, 2), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g28_ov), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g28_ov stderr={}", r.stderr);
    assert_eq!(r.stdout, "MAIN:SUBOBJ:1,2,\n");

    let g28_act = r#"
use strict;
package Obj { sub fc { "OBJ:" . join(",", @_) } }
package main;
sub fc { "MAIN:" . join(",", @_) }
BEGIN { *Obj = sub { "SUBOBJ:" . join(",", @_) }; }
use feature "fc";
print fc Obj (1, 2), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g28_act), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g28_act stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "subobj:1,2");

    // G26 + G28 extended parity: push/unshift with scalar assignment in pragma list items,
    // and dynamic `*Obj = sub` with `fc Obj + 1`, `fc Obj`, and `(fc Obj, 99)`.
    let g26_push = r##"
use strict;
package Obj { sub state { my $w=wantarray?"L":"S"; wantarray?("OL:$w",@_):"OS:$w:".join(",",@_) } }
package main;
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; *state = sub { my $w=wantarray?"L":"S"; wantarray?("ML:$w",@_):"MS:$w:".join(",",@_) }; }
use feature "state";
my $x = 7; my $r; my @a = ();
push @a, ($r = state $x + 1, 20);
print join("|", @a), "#", $r, "\n";
"##;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g26_push), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g26_push stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "MS:S:8,20#MS:S:8,20");

    let g28_ext = r#"
use strict;
package Obj { sub fc { "OBJ:" . join(",", @_) } }
package main;
sub fc { "MAIN:" . join(",", @_) }
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; *Obj = sub { "SUBOBJ:" . join(",", @_) }; }
use feature "fc";
my $a = fc Obj + 1;
my $b = fc Obj;
my @c = (fc Obj, 99);
print "$a|$b|", join(":", @c), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g28_ext), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g28_ext stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "MAIN:SUBOBJ:1|MAIN:SUBOBJ:|MAIN:SUBOBJ:,99");

    let g28_ext_act = r#"
use strict;
package Obj { sub fc { "OBJ:" . join(",", @_) } }
package main;
BEGIN { *Obj = sub { "SUBOBJ:" . join(",", @_) }; }
use feature "fc";
my $a = fc Obj + 1;
my $b = fc Obj;
print "$a|$b\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g28_ext_act), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g28_ext_act stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "subobj:1|subobj:");

    let g28_nosub_err = r#"
use strict;
package Obj { sub fc { "OBJ:" . join(",", @_) } }
package main;
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; *Obj = sub { "SUBOBJ:" . join(",", @_) }; }
use feature "fc";
my $a = fc Obj + 1;
print $a, "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g28_nosub_err), b"", Some(4096));
    assert_ne!(r.exit_code, 0, "expected bareword error for dynobj fc Obj + 1 without sub fc");

    let g28_list_and_proto = r#"
use strict;
package Obj { sub fc { "OBJ:" . join(",", @_) } }
package main;
sub fc ($) { "P1:" . join(",", @_) }
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; *Obj = sub { "SUBOBJ:" . join(",", @_) }; }
use feature "fc";
my @a = (fc Obj + 1, 99);
print join("|", (fc Obj + 1), @a), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g28_list_and_proto), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g28_list_and_proto stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "P1:SUBOBJ:1|P1:SUBOBJ:1,99");
}

#[test]
fn final_closure_v16_r3_g28_to_g31_dynobj_list_state_assign_ref_fc_proto0_inc_subst() {
    // G28: Complete dynamic BEGIN *Obj = sub dispatch across comma lists, assignments,
    // assign-LHS, and non-XTERM operators.
    let g28 = r##"
use strict;
package Obj { sub fc { "OBJ:" . join(",", @_) } }
package main;
sub fc { "MAIN:" . join(",", @_) }
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; *Obj = sub { "SUBOBJ:" . join(",", @_) }; }
use feature "fc";
my $j = join("|", fc Obj (1, 2), 20);
my @out = ("X"); push @out, fc Obj (1, 2), 20;
my ($r1, $r2, $r3, $x);
my @a1 = ($r1 = fc Obj (1, 2), 20);
my @a2 = ($r2 = fc Obj, 20);
my @a3 = ($r3 = fc Obj + 1, 20);
my $lhs = fc Obj + $x = 5;
my $cat = fc Obj . "X";
my $lt_t = fc Obj lt "Z" ? "Y" : "N";
my $objcc_j = join("|", fc Obj:: (1, 2), 20);
my $r4; my @a4 = ($r4 = fc Obj:: (1, 2), 20);
print join(";", $j, join("|", @out), "$r1:" . join("|", @a1), "$r2:" . join("|", @a2), "$r3:" . join("|", @a3), "$lhs:$x", $cat, $lt_t, $objcc_j, "$r4:" . join("|", @a4)), "\n";
"##;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g28), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g28 stderr={}", r.stderr);
    assert_eq!(
        r.stdout.trim(),
        "MAIN:SUBOBJ:1,2,20;X|MAIN:SUBOBJ:1,2,20;MAIN:SUBOBJ:1,2,20:MAIN:SUBOBJ:1,2,20;MAIN:SUBOBJ:,20:MAIN:SUBOBJ:,20;MAIN:SUBOBJ:1,20:MAIN:SUBOBJ:1,20;MAIN:SUBOBJ:5:5;MAIN:SUBOBJ:X;MAIN:Y;OBJ:Obj,1,2,20;OBJ:Obj,1,2,20:OBJ:Obj,1,2,20"
    );

    let g28_p2 = r#"
use strict;
package Obj { sub fc { "OBJ:" . join(",", @_) } }
package main;
sub fc ($$) { "P2:" . join(",", @_) }
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; *Obj = sub { "SUBOBJ:" . join(",", @_) }; }
use feature "fc";
print fc Obj (1, 2), 20;
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g28_p2), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g28_p2 stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "P2:SUBOBJ:1,2,20");

    // G29: Bare overridden `($r = state $x, 20)` + subsequent `state Obj $x` non-shadowing,
    // and `($r = \state ..., 20)` outer-assignment refgen list parity.
    let g29 = r##"
use strict;
package Obj { sub state { "OS:" . join(",", @_) } }
package main;
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; *state = sub { "MS:" . join(",", @_) }; }
use feature "state";
my $x = 7; my ($r1, $r2, $r3);
my @a1 = ($r1 = state $x, 20);
my @a2 = ($r2 = state Obj $x, 20);
my @a3 = ("P", $r3 = state $x, 20);
my ($u1, $u2, $u3, $u4, $u5);
my ($v1, $v2, $v3, $v4, $v5) = (5, 5, 5, 5, 5);
my @b1 = ($u1 = \state $v1 + 1, 20);
my @b2 = ($u2 = \state Obj $v2 + 1, 20);
my @b3 = ($u3 = \state $v3++ + 1, 20);
my @b4 = ($u4 = \state $v4, 20);
my @b5 = ($u5 = \state Obj $v5, 20);
print join("|",
    scalar(@a1) . ":" . $r1 . ":" . $a1[0],
    scalar(@a2) . ":" . $r2 . ":" . $a2[0],
    scalar(@a3) . ":" . join(",", @a3),
    scalar(@b1) . ":" . $$u1,
    scalar(@b2) . ":" . $$u2,
    scalar(@b3) . ":" . $$u3 . ":" . $v3,
    scalar(@b4) . ":" . $$u4,
    scalar(@b5) . ":" . $$u5,
), "\n";
"##;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g29), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g29 stderr={}", r.stderr);
    assert_eq!(
        r.stdout.trim(),
        "1:MS:7,20:MS:7,20|1:OS:Obj,7,20:OS:Obj,7,20|2:P,MS:7,20|1:MS:6,20|1:OS:Obj,6,20|1:MS:6,20:6|1:MS:5,20|1:OS:Obj,5,20"
    );

    // G30: Overridden `sub fc () { 10 }` with binary `+`, `-`, `%`, `/` vs active `use feature "fc"`.
    let g30_ovr = r#"
use strict;
sub fc () { 10 }
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; }
use feature "fc";
my $h = { a => 1 };
print join("|", (fc + 1), (fc - 3), (fc % 3), (fc / 2), (fc * 2), (fc %$h), (fc %{$h})), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g30_ovr), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g30_ovr stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "11|7|1|5|20|10|10");

    let g30_act = r#"
use strict;
sub fc () { 10 }
use feature "fc";
$_ = "";
my %h = (a => 1);
my $hr = { a => 1 };
print join("|", (fc + 1), (fc - 3), (fc % 3), (fc %h), (fc %$hr), (fc %{$hr})), "\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g30_act), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g30_act stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "1|-3|0|1|1|1");

    let g30_act_div = r#"
use strict;
sub fc () { 10 }
use feature "fc";
my $x = fc / 2;
print $x;
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g30_act_div), b"", Some(4096));
    assert_ne!(r.exit_code, 0, "expected active fc / 2 compile error");

    // G31: Reject postinc/postdec/preinc/predec in non-/r `s///` and `tr///` (standalone & overridden `\state`).
    for bad in [
        r#"use strict; my $s = "abc"; my $r = $s++ =~ s/b/X/; print $r;"#,
        r#"use strict; my $s = "10"; my $r = $s-- =~ s/1/9/; print $r;"#,
        r#"use strict; my $s = "abc"; my $r = $s++ =~ tr/b/X/; print $r;"#,
        r#"use strict; my $s = "10"; my $r = $s-- =~ tr/1/9/; print $r;"#,
        r#"use strict; my $s = "abc"; my $r = ++$s =~ s/b/X/; print $r;"#,
        r#"use strict; BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; *state=sub{ @_ }; } use feature "state"; my $s = "abc"; my @a = \state $s++ =~ s/b/X/; print scalar(@a);"#,
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(bad), b"", Some(4096));
        assert_ne!(r.exit_code, 0, "expected G31 compile error for: {bad}");
    }
    let g31_r_ok = r#"use strict; my $s = "abc"; my $r = $s++ =~ s/b/X/r; print "$r|$s\n";"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g31_r_ok), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g31_r_ok stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "aXc|abd");
}

#[test]
fn final_closure_v16_r4_g28_g30_dynobj_outer_ops_and_fc_proto0_regex_prec() {
    // G28: Dynamic BEGIN *Obj = sub and `fc Obj:: (args)` with outer high-prec operators,
    // logical/comparison/ternary ops, and ternary-in-comma-list contexts.
    let g28_dyn_num = r##"
use strict;
package Obj { sub fc { "OBJ:" . join(",", @_) } }
package main;
sub fc { "MAIN:" . join(",", @_) }
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; *Obj = sub { 10 }; }
use feature "fc";
my $r1 = fc Obj (1, 2) + 5;
my $r2 = fc Obj:: (1, 2) + 5;
my $r3 = fc Obj (1, 2) ? "Y" : "N";
my $r4 = fc Obj (1, 2) == 10;
my $r5 = fc Obj && "RIGHT";
my @a1 = (fc Obj ? "Y" : "N", 20);
my $r6; my @a2 = ($r6 = fc Obj ? "Y" : "N", 20);
my $joined = join("|", (fc Obj (1, 2) + 5), (fc Obj:: (1, 2) + 5), (fc Obj (1, 2) ? "Y" : "N"), (fc Obj && "R"));
print join("|", $r1, $r2, $r3, $r4, $r5, scalar(@a1) . ":" . $a1[0], scalar(@a2) . ":" . $r6 . ":" . $a2[0], $joined), "\n";
"##;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g28_dyn_num), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g28_dyn_num stderr={}", r.stderr);
    assert_eq!(
        r.stdout.trim(),
        "MAIN:15|OBJ:Obj,7|MAIN:Y|MAIN:1|MAIN:RIGHT|1:MAIN:Y,20|1:MAIN:Y,20:MAIN:Y,20|MAIN:15|OBJ:Obj,7|MAIN:Y|MAIN:R"
    );

    let g28_dyn_falsy = r##"
use strict;
package Obj { sub fc { "OBJ:" . join(",", @_) } }
package main;
sub fc { "MAIN:" . join(",", @_) }
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; *Obj = sub { "" }; }
use feature "fc";
my $r1 = fc Obj (1, 2) ? "Y" : "N";
my $r2 = fc Obj (1, 2) || "FALLBACK";
my $r3 = fc Obj || "FALLBACK";
print join("|", $r1, $r2, $r3), "\n";
"##;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g28_dyn_falsy), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g28_dyn_falsy stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "MAIN:N|MAIN:FALLBACK|MAIN:FALLBACK");

    let g28_dyn_undef_and_eq = r##"
use strict;
package Obj { sub fc { "OBJ:" . join(",", @_) } }
package main;
sub fc { "MAIN:" . join(",", @_) }
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; *Obj = sub { undef }; }
use feature "fc";
my $v = fc Obj (1, 2) // "FALLBACK";
print $v, "\n";
"##;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g28_dyn_undef_and_eq), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g28_dyn_undef stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "MAIN:FALLBACK");

    let g28_dyn_str = r##"
use strict;
package Obj { sub fc { "OBJ:" . join(",", @_) } }
package main;
sub fc { "MAIN:" . join(",", @_) }
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; *Obj = sub { "A" }; }
use feature "fc";
print join("|", (fc Obj eq "A"), (fc Obj lt "Z" ? "Y" : "N")), "\n";
"##;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g28_dyn_str), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g28_dyn_str stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "MAIN:1|MAIN:Y");

    let g28_nodyn = r##"
use strict;
package Obj { sub fc { "OBJ:" . join(",", @_) } }
package main;
sub fc { "MAIN:" . join(",", @_) }
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; }
use feature "fc";
my @a = (fc Obj ? "Y" : "N", 20);
print join("|", (fc Obj:: (1, 2) + 5), (fc Obj (1, 2) ? "Y" : "N"), (fc Obj || "F"), (fc Obj && "R"), scalar(@a) . ":" . join(",", @a)), "\n";
"##;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g28_nodyn), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g28_nodyn stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "OBJ:Obj,7|Y|OBJ:Obj|R|2:Y,20");

    // G30: Active regex parity, named-unary precedence, and overridden `%` postfix/exponentiation.
    let g30_act = r##"
use strict;
sub fc () { 10 }
use feature "fc";
$_ = "ABC";
my $rx1 = fc /A/;
my $rx2 = fc /A/ . "X";
$_ = " 2 ";
my $rx3 = fc / 2 /;
my $h = { a => 1 };
print join("|",
    $rx1, $rx2, $rx3,
    (fc + 1 . "A"),
    (fc + "A" . "B"),
    (fc - "A" . "B"),
    (fc %$h . "A"),
    (fc %{$h} . "A"),
    (fc % 3 . "A"),
    (fc + 2 * 3 . "A"),
), "\n";
"##;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g30_act), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g30_act stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "1|1x|1|1a|ab|-ab|1a|1a|0a|6a");

    let g30_ovr = r##"
use strict;
sub fc () { 10 }
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; }
use feature "fc";
my $n = 2;
my $a = [3];
my %h = (k => 3);
my $hr = { a => 1 };
print join("|",
    (fc % $n ** 3),
    (fc % $a->[0]),
    (fc % $h{k}),
    (fc + 1 . "A"),
    (fc + "A" . "B"),
    (fc - "A" . "B"),
    (fc %$hr . "A"),
    (fc %{$hr} . "A"),
    (fc % 3 . "A"),
    (fc / 2 / 5),
    (fc / 2 . "A"),
    (fc / 2), (fc / 4),
    (fc + 2 * 3 . "A"),
), "\n";
"##;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g30_ovr), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g30_ovr stderr={}", r.stderr);
    assert_eq!(
        r.stdout.trim(),
        "2|1|1|11A|10B|10B|10A|10A|1A|1|5A|5|2.5|16A"
    );

    for bad in [
        r#"use strict; sub fc () { 10 } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "fc"; $_ = "ABC"; print fc /A/, "\n";"#,
        r#"use strict; sub fc () { 10 } use feature "fc"; my $n = 2; print fc % $n ** 3;"#,
        r#"use strict; sub fc () { 10 } use feature "fc"; my $a = [3]; print fc % $a->[0];"#,
        r#"use strict; sub fc () { 10 } use feature "fc"; my %h = (k => 3); print fc % $h{k};"#,
        r#"use strict; sub fc () { 10 } use feature "fc"; print fc / 2 / 5;"#,
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(bad), b"", Some(4096));
        assert_ne!(r.exit_code, 0, "expected G30 error for: {bad}");
    }
}

#[test]
fn final_closure_v16_r5_g28_g30_g32_postfix_range_regex_kvslice_star_state_inc() {
    // G28: Postfix arrow deref/call, range `..`/`...`, and `fc Obj:: ()` trailing bitwise/range ops.
    let g28_dyn_cases = [
        (r#"*Obj = sub { ["HI"] };"#, r#"print fc Obj (1, 2)->[0], "\n";"#, "MAIN:HI,\n"),
        (r#"*Obj = sub { [10] };"#, r#"print fc Obj (1, 2)->[0] + 5, "\n";"#, "MAIN:15,\n"),
        (r#"*Obj = sub { { k => "VAL" } };"#, r#"print fc Obj (1, 2)->{k}, "\n";"#, "MAIN:VAL,\n"),
        (r#"*Obj = sub { sub { "CB" } };"#, r#"print fc Obj (1, 2)->(), "\n";"#, "MAIN:CB,\n"),
        (r#"*Obj = sub { bless {}, "X" };"#, r#"print fc Obj (1, 2)->foo, "\n";"#, "MAIN:FOO,\n"),
        (r#"*Obj = sub { ["A", "B"] };"#, r#"print fc Obj (1, 2)->@*, "\n";"#, "MAIN:A,B,\n"),
        (r#"*Obj = sub { ["A", "B", "C"] };"#, r#"print fc Obj (1, 2)->@[0, 2], "\n";"#, "MAIN:A,C,\n"),
        (
            r#"*Obj = sub { 1 };"#,
            r#"print join("|", (fc Obj .. 3), (fc Obj (1, 2) .. 3), (fc Obj ... 3), (fc Obj (1, 2) ... 3)), "\n";"#,
            "MAIN:1,2,3|MAIN:1,2,3|MAIN:1,2,3|MAIN:1,2,3\n",
        ),
    ];
    for (bind, body, expected) in g28_dyn_cases {
        let code = format!(
            "package X {{ sub foo {{ \"FOO\" }} }}\npackage Obj {{ sub fc {{ \"OBJ:\" . join(\",\", @_) }} }}\npackage main;\nsub fc {{ \"MAIN:\" . join(\",\", @_) }}\nBEGIN {{ $INC{{\"feature.pm\"}} = 1; *feature::import = sub {{}}; {bind} }}\nuse feature \"fc\";\n{body}\n"
        );
        let r = execute_captured_with_config(RunConfig::default().with_eval(&code), b"", Some(4096));
        assert_eq!(r.exit_code, 0, "g28_dyn ({body}) stderr={}", r.stderr);
        assert_eq!(r.stdout, expected, "g28_dyn ({body})");
    }

    let g28_act_cases = [
        (r#"*Obj = sub { ["HI"] };"#, r#"print fc Obj (1, 2)->[0], "\n";"#, "hi\n"),
        (r#"*Obj = sub { [10] };"#, r#"print fc Obj (1, 2)->[0] + 5 == 15, "\n";"#, "1\n"),
        (r#"*Obj = sub { ["A", "B"] };"#, r#"print fc Obj (1, 2)->@*, "\n";"#, "2\n"),
        (r#"*Obj = sub { ["A", "B", "C"] };"#, r#"print fc Obj (1, 2)->@[0, 2], "\n";"#, "c\n"),
        (r#"*Obj = sub { 1 };"#, r#"print join(",", fc Obj ... 3), "\n";"#, "1,2,3\n"),
    ];
    for (bind, body, expected) in g28_act_cases {
        let code = format!(
            "package X {{ sub foo {{ \"FOO\" }} }}\npackage Obj {{ sub fc {{ \"OBJ:\" . join(\",\", @_) }} }}\npackage main;\nsub fc {{ \"MAIN:\" . join(\",\", @_) }}\nBEGIN {{ {bind} }}\nuse feature \"fc\";\n{body}\n"
        );
        let r = execute_captured_with_config(RunConfig::default().with_eval(&code), b"", Some(4096));
        assert_eq!(r.exit_code, 0, "g28_act ({body}) stderr={}", r.stderr);
        assert_eq!(r.stdout, expected, "g28_act ({body})");
    }

    let g28_pkg_colon = r##"
package Obj { sub fc { "OBJ:" . join(",", @_) } }
package main;
sub fc { "MAIN:" . join(",", @_) }
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; }
use feature "fc";
print join("|",
    (fc Obj:: () | 8),
    (fc Obj:: () & 3),
    (fc Obj:: () ^ 3),
    (fc Obj:: () .. 3),
    (fc Obj:: () ... 3),
    join(",", fc Obj:: ... 3),
), "\n";
"##;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g28_pkg_colon), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g28_pkg_colon stderr={}", r.stderr);
    assert_eq!(
        r.stdout.trim(),
        "OBJ:Obj,8|OBJ:Obj,0|OBJ:Obj,3|OBJ:Obj,0,1,2,3|OBJ:Obj,0,1,2,3|0,1,2,3"
    );

    // G30: Lexer `//` & later-regex without/with `use feature "fc"`, `=~` prec, `% $h{k}`/`% $a[0]`, `* 3`.
    let g30_nofeat = r##"
use strict;
sub fc () { undef }
print join("|", (fc // +1), (fc // -1), (fc // !0), (fc // "FALLBACK")), "\n";
"##;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g30_nofeat), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g30_nofeat stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "1|-1|1|FALLBACK");

    let g30_nofeat_div = r##"
use strict;
sub fc () { 10 }
my $s = "ai";
$_ = "a";
print fc / 2, $s =~ /a/, "|", fc / 2, $s =~ /i/, "|", fc / 2, $s =~ /./, "|";
print fc / 2; print /a/, "\n";
"##;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g30_nofeat_div), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g30_nofeat_div stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "51|51|51|51");

    let g30_act = r##"
use strict;
sub fc () { 10 }
use feature "fc";
$_ = "ab";
my $s = "ABC";
my $h = { k => "ABC", a => "AA", b => "BB" };
my $a = ["ABC"];
print join("|",
    (fc /a
b/x),
    (fc // +1),
    (fc // -1),
    (fc + $s =~ /A/),
    (fc + $s =~ s/A/Z/r),
    (fc - $s =~ s/A/B/r),
    (fc - $s !~ /Z/),
    (fc % $h{k}),
    (fc % $h{k} . "X"),
    (fc % $h{k} =~ /A/),
    (fc % $a[0]),
    (fc % $h{"a", "b"}),
    (fc * 3),
    (fc * 3 . "X"),
    (fc * foo),
), "\n";
"##;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g30_act), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g30_act stderr={}", r.stderr);
    assert_eq!(
        r.stdout.trim(),
        "1|2|0|1|zbc|-bbc|1|abc|abcx|1|abc|bb|*main::3|*main::3x|*main::foo"
    );

    let g30_ovr = r##"
use strict;
sub fc () { 10 }
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; }
use feature "fc";
my $s1 = "ABC";
my $s2 = "1";
my $s3 = "2";
my %h = (k => 3);
my @a = (3);
my $hr = { k => 3 };
print join("|",
    (fc + $s1 =~ /A/),
    (fc + $s2 =~ s/1/9/r),
    (fc + 1 + $s1 =~ /A/),
    (fc / $s3 =~ /2/),
    (fc % $s3 =~ /2/),
    (fc * $s3 =~ /2/),
    (fc % $h{k}),
    (fc % $a[0]),
    (fc % $hr->{k}),
    (fc * 3),
    (fc * 3 . "X"),
), "\n";
"##;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g30_ovr), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g30_ovr stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "11|19|12|10|0|10|1|1|1|30|30X");

    for bad in [
        r#"use strict; sub fc () { 10 } use feature "fc"; my $h = { k => "V" }; print fc % $h->{k}, "\n";"#,
        r#"use strict; sub fc () { 10 } use feature "fc"; my $a = [3]; print fc % $a->[0], "\n";"#,
        r#"use strict; sub fc () { 10 } use feature "fc"; my $s = "2"; print fc % $s =~ /2/, "\n";"#,
        r#"use strict; sub fc () { 10 } use feature "fc"; my $s = "2"; print fc * $s =~ /2/, "\n";"#,
        r#"use strict; sub fc () { undef } use feature "fc"; print fc // "FALLBACK", "\n";"#,
        r#"use strict; sub fc () { undef } use feature "fc"; print fc // !0, "\n";"#,
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(bad), b"", Some(4096));
        assert_ne!(r.exit_code, 0, "expected G30 active error for: {bad}");
    }

    // G32: Untyped overridden `state ++$x` / `--$x` / `$x++` / `$x--` in comma-list contexts.
    let g32 = r##"
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; }
sub state { "S:" . join(",", @_) }
use feature "state";
my $x1 = 1; my @a1 = (state ++$x1, 20);
my $x2 = 5; my @a2 = (state --$x2, 20);
my $x3 = 1; my @a3 = (state $x3++, 20);
my $x4 = 5; my @a4 = (state $x4--, 20);
print join(";",
    scalar(@a1) . "|" . join("|", @a1) . "|$x1",
    scalar(@a2) . "|" . join("|", @a2) . "|$x2",
    scalar(@a3) . "|" . join("|", @a3) . "|$x3",
    scalar(@a4) . "|" . join("|", @a4) . "|$x4",
), "\n";
my $p1 = 1; print state ++$p1, "|", $p1, "\n";
my $p2 = 5; print state --$p2, "|", $p2, "\n";
"##;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g32), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g32 stderr={}", r.stderr);
    assert_eq!(
        r.stdout,
        "1|S:2,20|2;1|S:4,20|4;1|S:1,20|2;1|S:5,20|4\nS:2,|,2,\nS:4,|,4,\n"
    );

    let g32_proto1 = r##"
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; }
sub state ($) { "S:" . join(",", @_) }
use feature "state";
my $x1 = 1; my @a1 = (state ++$x1, 20);
my $x2 = 1; my @a2 = (state $x2++, 20);
print scalar(@a1), "|", join("|", @a1), "|$x1;", scalar(@a2), "|", join("|", @a2), "|$x2\n";
"##;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g32_proto1), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g32_proto1 stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "2|S:2|20|2;2|S:1|20|2");
}

#[test]
fn final_closure_v17_r1_g28_g30_g32_postinc_assign_lexer_dor_star_pct_state_proto() {
    // G28: Postfix ++/-- and lvalue assignments (=, +=, .=, //=, ->$*++) on dynamic `fc Obj (args)->...`.
    let g28_ovr = r##"
package Obj { sub fc { "OBJ:" . join(",", @_) } };
sub fc { "MAIN:" . join(",", @_) };
our ($a, $h, $s);
my $sx = 10;
$s = \$sx;
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; $a = [10, 10, 10]; $h = { k => 10 }; *Obj = sub { $a }; }
use feature "fc";
print fc Obj (1, 2)->[0]++, "|", $a->[0], "\n";
print fc Obj (1, 2)->[1]--, "|", $a->[1], "\n";
print fc Obj (1, 2)->[2] = 99, "|", $a->[2], "\n";
print fc Obj (1, 2)->[2] += 1, "|", $a->[2], "\n";
"##;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g28_ovr), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g28_ovr stderr={}", r.stderr);
    assert_eq!(
        r.stdout,
        "MAIN:10,|,11,\nMAIN:10,|,9,\nMAIN:99,|,99,\nMAIN:100,|,100,\n"
    );

    let g28_act = r##"
package Obj { sub fc { "OBJ:" . join(",", @_) } };
sub fc { "MAIN:" . join(",", @_) };
our $a;
BEGIN { $a = [10, 10]; *Obj = sub { $a }; }
use feature "fc";
print fc Obj (1, 2)->[0]++, "|", $a->[0], "\n";
print fc Obj (1, 2)->[1]--, "|", $a->[1], "\n";
"##;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g28_act), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g28_act stderr={}", r.stderr);
    assert_eq!(r.stdout, "10|11\n10|9\n");

    let g28_sref = r##"
package Obj { sub fc { "OBJ:" . join(",", @_) } };
sub fc { "MAIN:" . join(",", @_) };
our $s;
my $x = 10;
$s = \$x;
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; *Obj = sub { $s }; }
use feature "fc";
print fc Obj (1)->$*++, "|", $$s, "\n";
print fc Obj (1)->$* = 55, "|", $$s, "\n";
"##;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g28_sref), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g28_sref stderr={}", r.stderr);
    assert_eq!(r.stdout, "MAIN:10,|,11,\nMAIN:55,|,55,\n");

    for bad in [
        r#"package Obj { sub fc { "OBJ:".join(",",@_) } }; sub fc { "MAIN:".join(",",@_) }; our $a; BEGIN { $a=[10]; *Obj=sub{$a}; } use feature "fc"; print fc Obj (1, 2)->[0] = 99, "|", $a->[0], "\n";"#,
        r#"package Obj { sub fc { "OBJ:".join(",",@_) } }; sub fc ($) { "U:$_[0]" }; our $a; BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; $a=[10]; *Obj=sub{$a}; } use feature "fc"; print fc Obj (1, 2)->[0] = 99, "|", $a->[0], "\n";"#,
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(bad), b"", Some(4096));
        assert_ne!(r.exit_code, 0, "expected G28 assign error for: {bad}");
    }

    // G30-1 & G30-2: Lexer false positives, dual `fc / 2 / +3`, and `sub fc ()`/`($)` without `use feature "fc"`.
    let g30_nofeat = r##"
use strict;
sub fc () { 12 }
sub foo { $_[0] }
$_ = "abc";
my $v = fc / 2;
print join("|",
    (fc / 2, /^a/),
    (fc / 2, /.*$/),
    (fc / 2 + /^a/),
    $v, foo(/^a/),
    (fc / 2 / +3),
    (fc / 2 / -3),
    (fc / 2 / !0),
), "\n";
"##;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g30_nofeat), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g30_nofeat stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "6|1|6|1|7|6|1|2|-2|6");

    let g30_nostrict = r##"
sub fc () { 10 }
$_ = "ZZ";
print join("|", fc, fc / 2, CORE::fc("AB")), "\n";
"##;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g30_nostrict), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g30_nostrict stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "10|5|ab");

    let g30_nostrict_u = r##"
sub fc ($) { "M:$_[0]" }
print fc "A", "|", CORE::fc("B"), "\n";
"##;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g30_nostrict_u), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g30_nostrict_u stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "M:A|b");

    // G30-3, G30-4, G30-5: `fc //`, `fc *foo` / `fc * foo`, `fc % $h{k}...`, `use v5.16`.
    let g30_ovr_full = r##"
use strict;
sub foo () { 3 }
sub fc () { 10 }
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; }
use feature "fc";
$_ = "eq";
my %h = (k => { k2 => 3 }, a => [3]);
my $hr = { k => { k2 => 3 }, s => "V" };
print join("|",
    (fc / 2, /eq/),
    (fc // +1 && 0),
    (fc // +1 == 0),
    (fc // +1 & 0),
    (fc *foo),
    (fc * foo),
    (fc % $h{k}{k2}),
    (fc % $h{a}->[0]),
    (fc % $h{k}->{k2}),
    (fc % $hr->{k}->{k2}),
    (fc % $hr->{s} =~ /V/),
), "\n";
"##;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g30_ovr_full), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g30_ovr_full stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "5|1|10|10|10|30|30|1|1|1|1|0");

    let g30_act_full = r##"
use strict;
sub foo () { 3 }
sub fc () { undef }
use feature "fc";
$_ = "a";
my $h = { k => [3], m => { k2 => 3 } };
print join("|",
    (fc // == 1),
    (fc // eq "1"),
    (fc // ? "Y" : "N"),
    (fc // || "Z"),
    (fc // && "Z"),
    (fc //i),
    (fc *foo),
    (fc * foo),
    (fc % $h{k}->[0]),
    (fc % $h{m}->{k2}),
), "\n";
"##;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g30_act_full), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g30_act_full stderr={}", r.stderr);
    assert_eq!(
        r.stdout.trim(),
        "1|1|Y|1|Z|1|*main::foo|*main::foo|3|3"
    );

    let g30_div_dual_act = r##"
use strict;
sub fc () { 12 }
use feature "fc";
$_ = " 2 ";
print fc / 2 / +3, "|", fc / 2 / -3, "\n";
"##;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g30_div_dual_act), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g30_div_dual_act stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "4|-2");

    let g30_v516 = r##"
use strict;
sub fc () { 10 }
use v5.16;
$_ = "A";
print fc /A/, "\n";
"##;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g30_v516), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g30_v516 stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "1");

    for bad in [
        r#"use strict; sub fc () { 12 } use feature "fc"; $_ = " 2 "; print fc / 2 / !0, "\n";"#,
        r#"use strict; sub fc () { undef } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "fc"; $_ = "a"; print fc //i, "\n";"#,
        r#"use strict; sub fc () { 10 } use feature "fc"; my $h = { k => { k2 => 3 } }; print fc % $h{k}{k2}, "\n";"#,
        r#"use strict; sub fc () { 10 } use feature "fc"; my $h = { k => { k2 => 3 } }; print fc % $h->{k}->{k2}, "\n";"#,
        r#"use strict; sub fc () { 10 } use feature "fc"; my $h = { k => "V" }; print fc % $h->{k} =~ /V/, "\n";"#,
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(bad), b"", Some(4096));
        assert_ne!(r.exit_code, 0, "expected G30 error for: {bad}");
    }

    // G32: `sub state ($)` (no list-eating, scalar prototype coercion, non-lvalue assign error, :lvalue)
    // and `sub state ()` (compile errors when given arguments under overridden `use feature "state"`).
    let g32_u = r##"
use strict;
sub state ($) { "S:" . join(",", @_) }
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; }
use feature "state";
my $x = 1;
my @a = (state $x, 20);
my @vals = (10, 20, 30);
my @b = (state @vals, 99);
print scalar(@a), "|", join("|", @a), ";", scalar(@b), "|", join("|", @b), "\n";
"##;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g32_u), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g32_u stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "2|S:1|20;2|S:3|99");

    let g32_u_lv = r##"
use strict;
my $slot = 0;
sub state ($) :lvalue { $slot }
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; }
use feature "state";
my $x = 1;
my @a = (state $x = 5, 20);
print scalar(@a), "|", join("|", @a), "|$slot\n";
"##;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g32_u_lv), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g32_u_lv stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "2|5|20|5");

    for bad in [
        r#"use strict; sub state ($) { "S:".join(",",@_) } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "state"; my $x = 1; my @a = (state $x = 5, 20); print join("|", @a);"#,
        r#"use strict; sub state ($) { "S:".join(",",@_) } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "state"; my $x = 1; state $x += 5; print "$x\n";"#,
        r#"use strict; sub state () { "S" } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "state"; my $x = 1; my @a = (state $x, 20); print join("|", @a);"#,
        r#"use strict; sub state () { "S" } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "state"; my $x = 1; my @a = (state ++$x, 20); print join("|", @a);"#,
        r#"use strict; sub state () { "S" } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "state"; my $x = 1; my @a = (state $x++, 20); print join("|", @a);"#,
        r#"use strict; sub state () { "S" } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "state"; my $x = 1; my @a = (state($x), 20); print join("|", @a);"#,
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(bad), b"", Some(4096));
        assert_ne!(r.exit_code, 0, "expected G32 compile error for: {bad}");
    }
}

#[test]
fn final_closure_v17_r2_g1_to_g6_lvalue_fc_lexer_dor_state_proto() {
    // G1: dynamic `fc Obj (args)->[idx]` with `sub fc ($) :lvalue` assignment, compound assign,
    // prefix `++`, parenthesized postfix `++`, and non-sub `Obj::fc` prefix `++`.
    for (label, code, expected) in [
        (
            "g1_lv_assign",
            r##"use strict; my $lv = ""; sub Obj { [10, 20] } sub fc ($) :lvalue { $lv } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "fc"; my $r = (fc Obj (1, 2)->[0] = 99); print "$r|$lv|", Obj()->[0], "\n";"##,
            "99|99|10",
        ),
        (
            "g1_lv_add_assign",
            r##"use strict; my $lv = 5; sub Obj { [10, 20] } sub fc ($) :lvalue { $lv } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "fc"; my $r = (fc Obj (1, 2)->[0] += 7); print "$r|$lv|", Obj()->[0], "\n";"##,
            "12|12|10",
        ),
        (
            "g1_lv_preinc_unary",
            r##"use strict; my $lv = 5; sub Obj { [10, 20] } sub fc ($) :lvalue { $lv } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "fc"; my $r = ++fc Obj (1, 2)->[0]; print "$r|$lv|", Obj()->[0], "\n";"##,
            "6|6|10",
        ),
        (
            "g1_lv_preinc_noproto",
            r##"use strict; my $lv = 5; sub Obj { [10, 20] } sub fc :lvalue { $lv } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "fc"; my $r = ++fc Obj (1, 2)->[0]; print "$r|$lv|", Obj()->[0], "\n";"##,
            "6|6|10",
        ),
        (
            "g1_lv_postinc_paren",
            r##"use strict; my $lv = 5; sub Obj { [10, 20] } sub fc ($) :lvalue { $lv } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "fc"; my $r = (fc Obj (1, 2)->[0])++; print "$r|$lv\n";"##,
            "5|6",
        ),
        (
            "g1_preinc_nonsub_obj",
            r##"use strict; my $arr = [10, 20]; sub Obj::fc { $arr } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "fc"; my $r = ++fc Obj (1, 2)->[0]; print "$r|$arr->[0]\n";"##,
            "11|11",
        ),
        // G2: active `fc /regex/ / 2` and `use feature "say"` false-positive guard.
        (
            "g2_active_rx_div",
            r##"use strict; use feature "fc"; local $_ = "aa,a="; print join("|", fc /a+/ / 2, fc /a*/ / 2, fc /a,/ / 2, fc /a=/ / 2), "\n";"##,
            "0.5|0.5|0.5|0.5",
        ),
        (
            "g2_active_rx_join_and_stmt",
            r##"use strict; use feature "fc"; local $_ = "aa"; my $x = fc /a+/; my $y = 10 / 2; print join("|", fc /a+/, 10 / 2, $x, $y), "\n";"##,
            "1|5|1|5",
        ),
        (
            "g2_say_not_fc",
            r##"use strict; use feature "say"; sub fc () { 12 } local $_ = "a eq b"; print join("|", fc / 2, /eq b/ / 2), "\n";"##,
            "6|0.5",
        ),
        (
            "g2_overridden_fc_eq_b",
            r##"use strict; sub fc () { 12 } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "fc"; local $_ = "a eq b"; print join("|", fc / 2, /eq b/ / 2), "\n";"##,
            "6|0.5",
        ),
        // G3: `fc // i 5` whitespace/arg preservation and `=~` tighter-than-`fc` precedence.
        (
            "g3_dor_ws_arg",
            r##"use strict; sub fc () { undef } sub i { "I:$_[0]" } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "fc"; print fc // i 5, "\n";"##,
            "I:5",
        ),
        (
            "g3_active_bind_prec",
            r##"use strict; use feature "fc"; local $_ = "AA"; my $a = (fc // =~ s/1/A/r); my $b = (fc //i =~ s/1/A/r); my $c = (fc /A/ =~ s/1/A/r); my $d = (fc *foo =~ s/foo/FOO/r); my $e = (fc * foo =~ s/foo/FOO/r); print join("|", $a, $b, $c, $d, $e), "\n";"##,
            "a||a|*main::foo|*main::foo",
        ),
        // G4: `sub state ($)` precedence with binary + ternary operators.
        (
            "g4_state_unary_prec",
            r##"use strict; sub state ($) { $_[0] + 10 } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "state"; my $x = 1; my $r1 = (state $x == 11 ? "Y" : "N"); my $r2 = (state $x < 20 ? "Y" : "N"); print "$r1|$r2\n";"##,
            "Y|Y",
        ),
        (
            "g4_state_unary_or",
            r##"use strict; sub state ($) { 0 } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "state"; my $x = 1; print(state $x || 99), "\n";"##,
            "99",
        ),
        (
            "g4_state_unary_tight_ops",
            r##"use strict; sub state ($) { $_[0] * 10 } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "state"; my $x = 2; print(state $x + 3), "\n";"##,
            "50",
        ),
        (
            "g4_state_unary_bind_tight",
            r##"use strict; sub state ($) { "abc" } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "state"; my $x = "xyz"; print(state $x =~ s/a/A/r), "\n";"##,
            "abc",
        ),
        (
            "g4_state_unary_list_ternary",
            r##"use strict; sub state ($) { $_[0] + 10 } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "state"; my $x = 2; print join("|", (state $x <= 12 ? 1 : 0), (state $x >= 12 ? 1 : 0), (state $x ? "Y" : "N")), "\n";"##,
            "1|1|Y",
        ),
        // G5: `sub state ($) :lvalue` compound assign, array/hash assign, list-paren assign, pre/post inc.
        (
            "g5_lv_compound_and_list",
            r##"use strict; my $slot = 10; sub state ($) :lvalue { $slot } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "state"; my $x = 1; state $x += 5; my $s1 = "$slot|$x"; $slot = "hi"; my $y = "no"; state $y .= "!"; my $s2 = "$slot|$y"; $slot = undef; state $x //= 42; my $s3 = "$slot|$x"; $slot = 0; my @a = (state $x += 5, 20); print "$s1;$s2;$s3;", join("|", @a), "|$slot|$x\n";"##,
            "15|1;hi!|no;42|1;5|20|5|1",
        ),
        (
            "g5_lv_array_hash_list_inc",
            r##"use strict; my $slot = 0; sub state ($) :lvalue { $slot } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "state"; my @v = (10, 20); state @v = 7; my $s1 = "$slot|" . join(",", @v); my %h = (a => 1); state %h = 9; my $s2 = "$slot|" . scalar(keys %h); my $x = 1; state($x) = 5; my $s3 = "$slot|$x"; state($x) += 5; my $s4 = "$slot|$x"; ++state $x; my $s5 = "$slot|$x"; my $p = (state $x)++; my $s6 = "$p|$slot|$x"; my $p2 = state($x)++; my $p3 = ++state($x); print "$s1;$s2;$s3;$s4;$s5;$s6;$p2|$p3|$slot|$x\n";"##,
            "7|10,20;9|1;5|1;10|1;11|1;11|12|1;12|14|14|1",
        ),
        (
            "g5_active_preinc",
            r##"use strict; use feature "state"; sub f { my $r = ++state $x; $r } print f(), "|", f(), "\n";"##,
            "1|2",
        ),
        // G6: `sub state ()` bare expression/division and `sub state ($$)` 2-arg call.
        (
            "g6_zero_arg_and_two_arg",
            r##"use strict; sub state () { 42 } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "state"; my @a = (state, 20); print join("|", @a, state + 1, state / 2, state % 5, (state ? "Y" : "N")), "\n";"##,
            "42|20|43|21|2|Y",
        ),
        (
            "g6_two_arg_proto",
            r##"use strict; sub state ($$) { "S:$_[0]:$_[1]" } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "state"; my $x = 1; my @a = (state $x, 20); print join("|", @a), "\n";"##,
            "S:1:20",
        ),
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(code), b"", Some(4096));
        assert_eq!(r.exit_code, 0, "{label} failed: stderr={}", r.stderr);
        assert_eq!(r.stdout.trim(), expected, "{label} mismatch");
    }

    for (label, bad) in [
        (
            "g1_preinc_nlv_noproto",
            r#"use strict; sub Obj { [10,20] } sub fc { $_[0] } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "fc"; my $r = ++fc Obj (1,2)->[0]; print "$r\n";"#,
        ),
        (
            "g1_preinc_nlv_unary",
            r#"use strict; sub Obj { [10,20] } sub fc ($) { $_[0] } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "fc"; my $r = ++fc Obj (1,2)->[0]; print "$r\n";"#,
        ),
        (
            "g1_preinc_active",
            r#"use strict; use feature "fc"; sub Obj { [10,20] } my $r = ++fc Obj (1,2)->[0]; print "$r\n";"#,
        ),
        (
            "g3_active_dor_ws_i",
            r#"use strict; use feature "fc"; local $_ = "a"; print fc // i, "\n";"#,
        ),
        (
            "g3_active_dori_5",
            r#"use strict; use feature "fc"; local $_ = "a"; sub i { "I:$_[0]" } print fc //i 5, "\n";"#,
        ),
        (
            "g3_active_dori_paren",
            r#"use strict; use feature "fc"; local $_ = "a"; sub i { "I:$_[0]" } print fc //i(5), "\n";"#,
        ),
        (
            "g5_active_state_list_init",
            r#"use strict; use feature "state"; my $x = 1; state($x) = 5; print "$x\n";"#,
        ),
        (
            "g5_preinc_nlv",
            r#"use strict; sub state ($) { $_[0] } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "state"; my $x = 1; ++state $x; print "$x\n";"#,
        ),
        (
            "g5_postinc_paren_nlv",
            r#"use strict; sub state ($) { $_[0] } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "state"; my $x = 1; (state $x)++; print "$x\n";"#,
        ),
        (
            "g6_bare_state_active",
            r#"use strict; use feature "state"; my @a = (state, 20); print join("|", @a), "\n";"#,
        ),
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(bad), b"", Some(4096));
        assert_ne!(r.exit_code, 0, "expected error for {label}: stdout={}", r.stdout);
    }
}

/// PT-01/SE-01: Overridden and active `use feature "fc"` / `use feature "state"` parity
/// across unprototyped `sub fc` assignment/ternary precedence, `fc_slash_looks_like_regex`
/// flag-char and `no feature "fc"` boundaries, `fc //i` list-op arguments, `state` array/hash
/// compound assignment and increment, in-place `s///`/`tr///`, bare `state` `:lvalue`
/// operations, `sub state (;$)`, and `sub state ($$)` scalar/return/after-pragma contexts.
#[test]
fn final_closure_v17_r3_g7_to_g11_fc_lvalue_lexer_dori_state_bare_proto() {
    for (label, code, expected) in [
        (
            "g7_noproto_lv_obj_sub_eq",
            r#"my $lv; my $arr = [10,20]; sub Obj { $arr } sub fc :lvalue { $lv } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "fc"; my $r = (fc Obj (1, 2)->[0] = 99); print "$r|$lv|$arr->[0]\n";"#,
            "||99",
        ),
        (
            "g7_noproto_lv_obj_sub_addeq",
            r#"my $lv = 5; my $arr = [10,20]; sub Obj { $arr } sub fc :lvalue { $lv } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "fc"; my $r = (fc Obj (1, 2)->[0] += 7); print "$r|$lv|$arr->[0]\n";"#,
            "5|5|17",
        ),
        (
            "g7_noproto_lv_obj_begin_eq",
            r#"my $lv; my $arr = [10,20]; BEGIN { *Obj = sub { $arr }; } sub fc :lvalue { $lv } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "fc"; my $r = (fc Obj (1, 2)->[0] = 99); print "$r|$lv|$arr->[0]\n";"#,
            "||99",
        ),
        (
            "g7_noproto_lv_scalar_eq",
            r#"my $lv; sub fc :lvalue { $lv } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "fc"; my $x = 1; my $r = (fc $x = 99); print "$r|$lv|$x\n";"#,
            "||99",
        ),
        (
            "g7_noproto_nlv_scalar_eq",
            r#"sub fc { "FC:$_[0]" } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "fc"; my $x = 1; my $r = (fc $x = 99); print "$r|$x\n";"#,
            "FC:99|99",
        ),
        (
            "g7_noproto_nlv_obj_addeq",
            r#"my $arr = [10,20]; sub Obj { $arr } sub fc { "FC:$_[0]" } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "fc"; my $r = (fc Obj (1, 2)->[0] += 7); print "$r|$arr->[0]\n";"#,
            "FC:17|17",
        ),
        (
            "g7_noproto_nlv_comma_eq",
            r#"sub fc { "FC:" . join("|", @_) } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "fc"; my $x = 1; my $r = (fc $x = 99, 100); print "$r|$x\n";"#,
            "FC:99|100|99",
        ),
        (
            "g7_noproto_nlv_tern",
            r#"sub fc { "FC:$_[0]" } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "fc"; my $x = 1; my $r = fc $x ? "T" : "F"; print "$r\n";"#,
            "FC:T",
        ),
        (
            "g7_zero_lv_bare_postinc",
            r#"my $lv = 5; sub fc () :lvalue { $lv } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "fc"; my $r = fc++; print "$r|$lv\n";"#,
            "5|6",
        ),
        (
            "g7_begin_lv_obj_pkg_preinc",
            r#"my $lv = 5; BEGIN { *fc = sub :lvalue { $lv }; } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "fc"; package Obj; sub fc { "M:$_[1]" } package main; my $arr = [10,20]; BEGIN { *Obj = sub { $arr }; } my $r = ++fc Obj (1,2)->[0]; print "$r|$lv|$arr->[0]\n";"#,
            "6|6|10",
        ),
        (
            "g8_ovr_plus_ix",
            r#"BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "fc"; sub fc () { 12 } local $_ = "i x"; print fc / 2 + /i x/, "\n";"#,
            "7",
        ),
        (
            "g8_ovr_comma_nosp_ix",
            r#"BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "fc"; sub fc () { 12 } local $_ = "i x"; print join("|", fc / 2,/i x/), "\n";"#,
            "6|1",
        ),
        (
            "g8_ovr_tern_or_minus_paren_ix",
            r#"BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "fc"; sub fc () { 12 } local $_ = "i x"; print join("|", (0 ? fc / 2 : /i x/), (fc / 2 || /i x/), (fc / 2 - /i x/), fc / 2, (/i x/)), "\n";"#,
            "1|6|5|6|1",
        ),
        (
            "g8_ovr_aeqb_and_iplus1",
            r#"BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "fc"; sub fc () { 12 } local $_ = "a eq b i + 1"; print join("|", fc / 2 + /a eq b/, fc / 2,/a eq b/, fc / 2 + /i + 1/), "\n";"#,
            "7|6|1|6",
        ),
        (
            "g8_nofeat_fc_and_bare",
            r#"use feature "fc"; no feature "fc"; sub fc () { 12 } local $_ = "i x"; my $a = fc / 2 + /i x/; no feature; my $b = fc / 2 + /i x/; print "$a|$b\n";"#,
            "7|7",
        ),
        (
            "g8_reenable_rx_i_div",
            r#"use feature "fc"; no feature "fc"; use feature "fc"; local $_ = "AA"; print fc /a+/i + 1 / 2, "\n";"#,
            "1.5",
        ),
        (
            "g9_ovr_list_scalar_print",
            r#"BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "fc"; sub fc () { undef } sub i { "I:" . join(",", @_) } my @a = (fc //i 5, 6); my $r = (fc //i 5, 6); print join("|", @a), "|$r\n";"#,
            "I:5,6|I:5,6",
        ),
        (
            "g9_ovr_unary_comma",
            r#"BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "fc"; sub fc () { undef } sub i ($) { "I:" . join(",", @_) } my @a = (fc //i 5, 6); print join("|", @a), "\n";"#,
            "I:5|6",
        ),
        (
            "g9_act_unary_bare",
            r#"use feature "fc"; local $_ = "a"; sub i ($) { "I:$_[0]" } sub fc () { undef } my @a = (fc //i, 7); print join("|", @a), "\n";"#,
            "1|7",
        ),
        (
            "g10_arr_hash_compound_and_inc",
            r#"my $slot = 10; sub state ($) :lvalue { $slot } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "state"; my @v = (10,20); my %h = (a=>1); state @v += 5; my $a = $slot; state @v -= 3; my $b = $slot; my $c = ++state @v; my $d = (state %h)++; state %h += 5; print "$a|$b|$c|$d|$slot|", join(",",@v), "|", scalar(keys %h), "\n";"#,
            "15|12|13|13|19|10,20|1",
        ),
        (
            "g10_arr_doteq_doreq",
            r#"my $slot = "hi"; sub state ($) :lvalue { $slot } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "state"; my @v = (10,20); state @v .= "!"; my $a = $slot; $slot = undef; state @v //= 42; print "$a|$slot|", join(",",@v), "\n";"#,
            "hi!|42|10,20",
        ),
        (
            "g10_subst_tr_inplace_no_corrupt",
            r#"my $slot = "abc"; sub state ($) :lvalue { $slot } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "state"; my $x = "xyz"; state($x) =~ s/b/B/; my $a = "$slot|$x"; $slot = "abc"; (state $x) =~ s/b/B/; my $b = "$slot|$x"; $slot = "abc"; state($x) =~ tr/b/B/; print "$a|$b|$slot|$x\n";"#,
            "aBc|xyz|aBc|xyz|aBc|xyz",
        ),
        (
            "g10_act_two_lv_subst",
            r#"use feature "state"; my $slot = "abc"; sub state ($$) :lvalue { $slot } my $x = "xyz"; state($x) =~ s/b/B/; print "$slot|", (defined $x ? $x : "u"), "\n";"#,
            "abc|u",
        ),
        (
            "g11_bare_lv_ops",
            r#"my $slot = 10; sub state () :lvalue { $slot } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "state"; state = 9; my $a = $slot; state += 5; my $b = $slot; my $c = ++state; my $d = --state; my $e = state++; my $f = state--; $slot = "abc"; state =~ s/b/B/; print "$a|$b|$c|$d|$e|$f|$slot\n";"#,
            "9|14|15|14|14|15|aBc",
        ),
        (
            "g11_bare_opt_and_plus1_and_unary_doreq",
            r#"sub state (;$) { "S:" . scalar(@_) . ":" . join(",", @_) } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "state"; my @a = (state, 20); my $b = state; my $c = state + 1; print join("|", @a), "|$b|$c\n";"#,
            "S:0:|20|S:0:|S:1:1",
        ),
        (
            "g11_bare_unary_doreq",
            r#"my $slot = undef; sub state ($) :lvalue { $slot } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "state"; state //= 42; print "$slot\n";"#,
            "42",
        ),
        (
            "g11_two_scalar_before_after_ret_act",
            r#"BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "state"; sub state ($$) { "S:" . join(":", @_) } sub f { my $x = 1; return state $x, 20 } my $x = 1; my $r = state $x, 20; my @a = (state $x, 30); print "$r|", join(",",@a), "|", f(), "\n";"#,
            "S:1:20|S:1:30|S:1:20",
        ),
        (
            "g11_two_scalar_active",
            r#"use feature "state"; sub state ($$) { "S:" . join(":", @_) } my $x = 1; my $r = state $x, 20; my $r2 = state $x, 20, 30; print((defined $r ? $r : "u"), "|", (defined $r2 ? $r2 : "u"), "\n");"#,
            "u|u",
        ),
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(code), b"", Some(4096));
        assert_eq!(r.exit_code, 0, "{label} failed: stderr={}", r.stderr);
        assert_eq!(r.stdout.trim(), expected, "{label} mismatch");
    }

    for (label, bad) in [
        (
            "g7_act_fc_eq",
            r#"use feature "fc"; sub fc { "FC:$_[0]" } my $x = 1; my $r = (fc $x = 99); print "$r\n";"#,
        ),
        (
            "g7_act_fc_paren_addeq",
            r#"use feature "fc"; sub fc { "FC:$_[0]" } my $x = 10; my $r = (fc($x) += 7); print "$r\n";"#,
        ),
        (
            "g7_ovr_unary_nlv_addeq",
            r#"sub fc ($) { "FC:$_[0]" } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "fc"; my $x = 10; my $r = (fc $x += 7); print "$r\n";"#,
        ),
        (
            "g7_ovr_after_paren_tr_nlv",
            r#"BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "fc"; sub fc ($) { "abc" } my $x = "xyz"; fc($x) =~ tr/b/B/; print "$x\n";"#,
        ),
        (
            "g7_ovr_noproto_lv_bare_addeq",
            r#"my $lv = 5; sub fc :lvalue { $lv } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "fc"; my $r = (fc += 7); print "$r\n";"#,
        ),
        (
            "g8_act_plus_ix_div2_err",
            r#"use feature "fc"; local $_ = "i x"; print fc / 2 + /i x/ / 2, "\n";"#,
        ),
        (
            "g8_nofeat_aeq_div_err",
            r#"use feature "fc"; no feature "fc"; sub fc () { 12 } local $_ = "a="; print fc /a=/ / 2, "\n";"#,
        ),
        (
            "g9_ovr_zero_ss_print_err",
            r#"BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "fc"; sub fc () { undef } sub i () { "I0" } print fc //i 5, "\n";"#,
        ),
        (
            "g10_arr_addeq_nlv",
            r#"sub state ($) { $_[0] } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "state"; my @v = (10,20); state @v += 5; print join(",",@v), "\n";"#,
        ),
        (
            "g10_arr_addeq_noproto",
            r#"my $slot = 10; sub state :lvalue { $slot } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "state"; my @v = (10,20); state @v += 5; print "$slot\n";"#,
        ),
        (
            "g10_arr_addeq_active",
            r#"use feature "state"; my @v = (10,20); state @v += 5; print join(",",@v), "\n";"#,
        ),
        (
            "g10_subst_nlv",
            r#"sub state ($) { "abc" } BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } use feature "state"; my $x = "xyz"; state($x) =~ s/b/B/; print "$x\n";"#,
        ),
        (
            "g10_act_arr_subst",
            r#"use feature "state"; my $slot = "abc"; sub state ($) :lvalue { $slot } my @v = (1,2); state(@v) =~ s/b/B/; print "$slot\n";"#,
        ),
        (
            "g11_bare_act_eq",
            r#"use feature "state"; my $slot = 10; sub state () :lvalue { $slot } state = 9; print "$slot\n";"#,
        ),
        (
            "g11_bare_act_postinc",
            r#"use feature "state"; my $slot = 10; sub state () :lvalue { $slot } state++; print "$slot\n";"#,
        ),
        (
            "g11_bare_act_doreq",
            r#"use feature "state"; my $slot = undef; sub state ($) :lvalue { $slot } state //= 42; print "$slot\n";"#,
        ),
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(bad), b"", Some(4096));
        assert_ne!(r.exit_code, 0, "expected error for {label}: stdout={}", r.stdout);
    }
}

/// PT-01/SE-01: Overridden and active `use feature "fc"` / `use feature "state"` parity across
/// trailing-whitespace regexes after `fc / 2`, lexical brace scoping of `use`/`no feature "fc"`,
/// `fc //i` binary/parenthesized/lvalue forms with zero sentinel leakage, overridden `sub fc` and
/// `BEGIN *fc` binary/match/subst/tr precedence, active `fc %` chained subscript rejection,
/// parenthesized zero-arg `state()` lvalue operations, and overridden `sub state` non-var/expr args.
#[test]
fn final_closure_v17_r4_g12_to_g16_lexer_dori_fc_state_args() {
    const OVR: &str = "BEGIN { $INC{\"feature.pm\"} = 1; *feature::import = sub {}; } ";

    for (label, code, expected) in [
        // G12(1): trailing-ws flag-like regexes after fc / 2
        (
            "g12_add_i_sp",
            format!("{OVR}sub fc () {{ 12 }} use feature \"fc\"; local $_ = \"i \"; print fc / 2 + /i /, \"\\n\";"),
            "7\n",
        ),
        (
            "g12_add_im_sp",
            format!("{OVR}sub fc () {{ 12 }} use feature \"fc\"; local $_ = \"im \"; print fc / 2 + /im /, \"\\n\";"),
            "7\n",
        ),
        (
            "g12_add_a_tab",
            format!("{OVR}sub fc () {{ 12 }} use feature \"fc\"; local $_ = \"a\\t\"; print fc / 2 + /a\\t/, \"\\n\";"),
            "7\n",
        ),
        (
            "g12_join_i_sp",
            format!("{OVR}sub fc () {{ 12 }} use feature \"fc\"; local $_ = \"i \"; print join(\"|\", fc / 2, /i /), \"\\n\";"),
            "6|1\n",
        ),
        (
            "g12_eq_i_sp",
            format!("{OVR}sub fc () {{ 12 }} use feature \"fc\"; local $_ = \"i \"; my $x = fc / 2 == /i /; print \"[$x]\\n\";"),
            "[]\n",
        ),
        (
            "g12_act_regex_div",
            "sub fc () { 12 } use feature \"fc\"; local $_ = \"aaa\"; print fc /a+/i / 2, \"\\n\";".to_owned(),
            "0.5\n",
        ),
        // G12(2): lexical brace scoping of use/no feature "fc"
        (
            "g12_block_no_fc",
            "use feature \"fc\"; { no feature \"fc\"; } sub fc () { 12 } local $_ = \"A\"; print fc /A/, \"\\n\";".to_owned(),
            "1\n",
        ),
        (
            "g12_block_use_fc",
            "sub fc () { 12 } { use feature \"fc\"; local $_ = \"A\"; print fc /A/, \"|\"; } print fc / 2, \"\\n\";".to_owned(),
            "1|6\n",
        ),
        (
            "g12_sub_no_fc",
            "use feature \"fc\"; sub f { no feature \"fc\"; return 1; } sub fc () { 12 } local $_ = \"A\"; print f(), \"|\", fc /A/, \"\\n\";".to_owned(),
            "1|1\n",
        ),
        (
            "g12_no_all_div",
            "use feature \"fc\"; no feature \":all\"; sub fc () { 12 } my $x = fc / 2; print \"$x\\n\";".to_owned(),
            "6\n",
        ),
        // G13(1): zero-arg sub i () followed by binary ops after fc //i
        (
            "g13_zarg_add",
            format!("{OVR}sub fc () {{ undef }} sub i () {{ 10 }} use feature \"fc\"; print fc //i + 5, \"\\n\";"),
            "15\n",
        ),
        (
            "g13_zarg_sub",
            format!("{OVR}sub fc () {{ undef }} sub i () {{ 10 }} use feature \"fc\"; print fc //i - 5, \"\\n\";"),
            "5\n",
        ),
        (
            "g13_zarg_mod",
            format!("{OVR}sub fc () {{ undef }} sub i () {{ 10 }} use feature \"fc\"; print fc //i % 3, \"\\n\";"),
            "1\n",
        ),
        (
            "g13_zarg_mul",
            format!("{OVR}sub fc () {{ undef }} sub i () {{ 10 }} use feature \"fc\"; print fc //i * 2, \"\\n\";"),
            "20\n",
        ),
        // G13(2): parenthesized args on unprototyped sub i after fc //i
        (
            "g13_paren_list",
            format!("{OVR}sub fc () {{ undef }} sub i {{ \"I:\" . join(\",\", @_) }} use feature \"fc\"; my @a = (fc //i (5, 6), 7); print join(\"|\", @a), \"\\n\";"),
            "I:5,6|7\n",
        ),
        (
            "g13_paren_infix_add",
            format!("{OVR}sub fc () {{ undef }} sub i {{ \"I:\" . join(\",\", @_) }} use feature \"fc\"; my @a = (fc //i (5, 6) + 1, 7); print join(\"|\", @a), \"\\n\";"),
            "1|7\n",
        ),
        // G13(3): (fc //i) as lvalue target (constant undef folding)
        (
            "g13_lv_asgn",
            format!("{OVR}sub fc () {{ undef }} my $s = \"abc\"; sub i () :lvalue {{ $s }} use feature \"fc\"; (fc //i) = 99; print \"$s\\n\";"),
            "99\n",
        ),
        (
            "g13_lv_const_undef",
            format!("{OVR}use constant fc => undef; my $s = \"abc\"; sub i () :lvalue {{ $s }} use feature \"fc\"; (fc //i) = 99; print \"$s\\n\";"),
            "99\n",
        ),
        (
            "g13_lv_unary_arg",
            format!("{OVR}sub fc () {{ undef }} my $s = \"abc\"; sub i ($) :lvalue {{ $s }} use feature \"fc\"; (fc //i 5) = 99; print \"$s\\n\";"),
            "99\n",
        ),
        (
            "g13_lv_addasgn",
            format!("{OVR}sub fc () {{ undef }} my $s = 10; sub i () :lvalue {{ $s }} use feature \"fc\"; (fc //i) += 5; print \"$s\\n\";"),
            "15\n",
        ),
        (
            "g13_lv_postinc",
            format!("{OVR}sub fc () {{ undef }} my $s = 10; sub i () :lvalue {{ $s }} use feature \"fc\"; my $r = (fc //i)++; print \"$r|$s\\n\";"),
            "10|11\n",
        ),
        (
            "g13_lv_preinc",
            format!("{OVR}sub fc () {{ undef }} my $s = 10; sub i () :lvalue {{ $s }} use feature \"fc\"; my $r = ++(fc //i); print \"$r|$s\\n\";"),
            "11|11\n",
        ),
        (
            "g13_lv_subst",
            format!("{OVR}sub fc () {{ undef }} my $s = \"abc\"; sub i () :lvalue {{ $s }} use feature \"fc\"; (fc //i) =~ s/b/B/; print \"$s\\n\";"),
            "aBc\n",
        ),
        (
            "g13_lv_tr",
            format!("{OVR}sub fc () {{ undef }} my $s = \"abc\"; sub i () :lvalue {{ $s }} use feature \"fc\"; (fc //i) =~ tr/b/B/; print \"$s\\n\";"),
            "aBc\n",
        ),
        // G14(1): overridden sub fc with binary/comparison/match/subst/tr & BEGIN *fc
        (
            "g14_add_unproto",
            format!("{OVR}sub fc {{ \"FC:$_[0]\" }} use feature \"fc\"; my $x = 10; my $r = fc $x + 5; print \"$r\\n\";"),
            "FC:15\n",
        ),
        (
            "g14_cat_unproto",
            format!("{OVR}sub fc {{ \"FC:$_[0]\" }} use feature \"fc\"; my $x = \"abc\"; my $r = (fc $x . \"!\"); print \"$r\\n\";"),
            "FC:abc!\n",
        ),
        (
            "g14_mul_unary",
            format!("{OVR}sub fc ($) {{ \"FC:$_[0]\" }} use feature \"fc\"; my $x = 10; my $r = (fc $x * 5); print \"$r\\n\";"),
            "FC:50\n",
        ),
        (
            "g14_match_unproto",
            format!("{OVR}sub fc {{ \"FC:$_[0]\" }} use feature \"fc\"; my $x = \"abc\"; my $r = (fc $x =~ /b/); print \"$r\\n\";"),
            "FC:1\n",
        ),
        (
            "g14_subst_unproto",
            format!("{OVR}sub fc {{ \"FC:$_[0]\" }} use feature \"fc\"; my $x = \"abc\"; my $r = (fc $x =~ s/b/B/); print \"$r|$x\\n\";"),
            "FC:1|aBc\n",
        ),
        (
            "g14_tr_unproto",
            format!("{OVR}sub fc {{ \"FC:$_[0]\" }} use feature \"fc\"; my $x = \"abc\"; my $r = (fc $x =~ tr/b/B/); print \"$r|$x\\n\";"),
            "FC:1|aBc\n",
        ),
        (
            "g14_lv_subst",
            format!("{OVR}my $lv = \"xyz\"; sub fc :lvalue {{ $lv }} use feature \"fc\"; my $x = \"abc\"; my $r = (fc $x =~ s/b/B/); print \"$r|$lv|$x\\n\";"),
            "xyz|xyz|aBc\n",
        ),
        (
            "g14_eq_unproto",
            format!("{OVR}sub fc {{ \"FC:$_[0]\" }} use feature \"fc\"; my $x = 10; my $r = (fc $x == 10); print \"$r\\n\";"),
            "FC:1\n",
        ),
        (
            "g14_begin_star_act",
            "BEGIN { *fc = sub { \"FC:$_[0]\" }; } use feature \"fc\"; my $x = \"ABC\"; print fc($x), \"|\", (fc $x // 8), \"\\n\";".to_owned(),
            "abc|abc\n",
        ),
        (
            "g14_begin_star_ovr",
            format!("{OVR}BEGIN {{ *fc = sub {{ \"FC:$_[0]\" }}; }} use feature \"fc\"; my $x = 10; my $r = (fc $x != 5); print \"$r\\n\";"),
            "FC:1\n",
        ),
        // G15: parenthesized zero-arg state() lvalue inc/dec/subst/tr/assign
        (
            "g15_subst_ovr",
            format!("{OVR}my $slot = \"abc\"; sub state () :lvalue {{ $slot }} use feature \"state\"; state() =~ s/b/B/; print \"$slot\\n\";"),
            "aBc\n",
        ),
        (
            "g15_tr_ovr",
            format!("{OVR}my $slot = \"abc\"; sub state () :lvalue {{ $slot }} use feature \"state\"; state() =~ tr/b/B/; print \"$slot\\n\";"),
            "aBc\n",
        ),
        (
            "g15_preinc_ovr",
            format!("{OVR}my $slot = 10; sub state () :lvalue {{ $slot }} use feature \"state\"; my $r = ++state(); print \"$r|$slot\\n\";"),
            "11|11\n",
        ),
        (
            "g15_predec_ovr",
            format!("{OVR}my $slot = 10; sub state () :lvalue {{ $slot }} use feature \"state\"; my $r = --state(); print \"$r|$slot\\n\";"),
            "9|9\n",
        ),
        (
            "g15_postinc_ovr",
            format!("{OVR}my $slot = 10; sub state () :lvalue {{ $slot }} use feature \"state\"; my $r = state()++; print \"$r|$slot\\n\";"),
            "10|11\n",
        ),
        (
            "g15_postdec_ovr",
            format!("{OVR}my $slot = 10; sub state () :lvalue {{ $slot }} use feature \"state\"; my $r = state()--; print \"$r|$slot\\n\";"),
            "10|9\n",
        ),
        (
            "g15_paren_asgn_ovr",
            format!("{OVR}my $slot = 10; sub state () :lvalue {{ $slot }} use feature \"state\"; (state()) = 99; print \"$slot\\n\";"),
            "99\n",
        ),
        (
            "g15_asgn_act",
            "my $slot = 10; sub state () :lvalue { $slot } use feature \"state\"; state() = 99; (state()) = 88; print \"$slot\\n\";".to_owned(),
            "10\n",
        ),
        // G16: overridden state non-var/literal/negative/unary/expression args
        (
            "g16_int_unary",
            format!("{OVR}sub state ($) {{ \"S:$_[0]\" }} use feature \"state\"; my @a = (state 42, 99); print join(\"|\", @a), \"\\n\";"),
            "S:42|99\n",
        ),
        (
            "g16_int_opt",
            format!("{OVR}sub state (;$) {{ \"S:\" . join(\",\", @_) }} use feature \"state\"; my @a = (state 42, 99); print join(\"|\", @a), \"\\n\";"),
            "S:42|99\n",
        ),
        (
            "g16_str_unary",
            format!("{OVR}sub state ($) {{ \"S:$_[0]\" }} use feature \"state\"; my @a = (state \"hi\", 99); print join(\"|\", @a), \"\\n\";"),
            "S:hi|99\n",
        ),
        (
            "g16_arr_unary",
            format!("{OVR}sub state ($) {{ \"S:\" . ref($_[0]) }} use feature \"state\"; print state [1,2], \"\\n\";"),
            "S:ARRAY\n",
        ),
        (
            "g16_hash_unary",
            format!("{OVR}sub state ($) {{ \"S:\" . ref($_[0]) }} use feature \"state\"; print state {{a=>1}}, \"\\n\";"),
            "S:HASH\n",
        ),
        (
            "g16_int_unproto",
            format!("{OVR}sub state {{ \"S:\" . join(\",\", @_) }} use feature \"state\"; my @a = (state 42, 99); print join(\"|\", @a), \"\\n\";"),
            "S:42,99\n",
        ),
        (
            "g16_asgn_two",
            format!("{OVR}sub state ($$) {{ \"S:$_[0]:$_[1]\" }} use feature \"state\"; my $r = state 10, 20; print \"$r\\n\";"),
            "S:10:20\n",
        ),
        (
            "g16_neg_unary",
            format!("{OVR}sub state ($) {{ \"S:$_[0]\" }} use feature \"state\"; print state -5, \"\\n\";"),
            "S:-5\n",
        ),
        (
            "g16_neg_unproto",
            format!("{OVR}sub state {{ \"S:\" . join(\",\", @_) }} use feature \"state\"; print state -5, \"\\n\";"),
            "S:-5,\n",
        ),
        (
            "g16_undef_unary",
            format!("{OVR}sub state ($) {{ \"S:\" . (defined($_[0]) ? $_[0] : \"U\") }} use feature \"state\"; print state undef, \"\\n\";"),
            "S:U\n",
        ),
        (
            "g16_not_unary",
            format!("{OVR}sub state ($) {{ \"S:$_[0]\" }} use feature \"state\"; print state !0, \"\\n\";"),
            "S:1\n",
        ),
        (
            "g16_add_unary",
            format!("{OVR}sub state ($) {{ \"S:$_[0]\" }} use feature \"state\"; my $x = 3; print state $x + 1, \"\\n\";"),
            "S:4\n",
        ),
        (
            "g16_add_two_list",
            format!("{OVR}sub state ($$) {{ \"S:\" . join(\",\", @_) }} use feature \"state\"; my $x = 3; print state $x + 1, \"\\n\";"),
            "S:4,\n",
        ),
        (
            "g16_subst_lv",
            format!("{OVR}my $s = \"abc\"; sub state ($) :lvalue {{ $s }} use feature \"state\"; my $x = \"xyz\"; state $x =~ s/y/Y/; print \"$s|$x\\n\";"),
            "abc|xYz\n",
        ),
        (
            "g16_subst_nlv",
            format!("{OVR}sub state ($) {{ \"S:$_[0]\" }} use feature \"state\"; my $x = \"xyz\"; my $r = (state $x =~ s/y/Y/); print \"$r|$x\\n\";"),
            "S:1|xYz\n",
        ),
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(&code), b"", Some(4096));
        assert_eq!(
            (r.exit_code, r.stdout.as_str()),
            (0, expected),
            "case {label} failed: rc={} stdout={:?} stderr={:?}",
            r.exit_code,
            r.stdout,
            r.stderr
        );
    }

    // Negative / rejection checks & zero internal sentinel leak
    for (label, bad) in [
        (
            "g13_zarg_bad_term",
            format!("{OVR}sub fc () {{ undef }} sub i () {{ 10 }} use feature \"fc\"; print fc //i 5, \"\\n\";"),
        ),
        (
            "g13_lv_nonconst_err",
            format!("{OVR}my $u; sub fc () {{ $u }} my $s = \"abc\"; sub i () :lvalue {{ $s }} use feature \"fc\"; (fc //i) = 99;"),
        ),
        (
            "g13_lv_nonlv_err",
            format!("{OVR}sub fc () {{ undef }} my $s = \"abc\"; sub i () {{ $s }} use feature \"fc\"; (fc //i) = 99;"),
        ),
        (
            "g13_lv_active_err",
            "sub fc () { undef } my $s = \"abc\"; sub i () :lvalue { $s } use feature \"fc\"; (fc //i) = 99;".to_owned(),
        ),
        (
            "g14_kv_hash_act",
            "use feature \"fc\"; my %h = (k => { k2 => \"ABC\" }); local $_ = \"XYZ\"; print fc % $h{k}{k2}, \"\\n\";".to_owned(),
        ),
        (
            "g14_kv_arr_act",
            "use feature \"fc\"; my %h = (k => [\"ABC\"]); local $_ = \"XYZ\"; print fc % $h{k}[0], \"\\n\";".to_owned(),
        ),
        (
            "g15_subst_act_err",
            "my $slot = \"abc\"; sub state () :lvalue { $slot } use feature \"state\"; state() =~ s/b/B/;".to_owned(),
        ),
        (
            "g15_tr_act_err",
            "my $slot = \"abc\"; sub state () :lvalue { $slot } use feature \"state\"; state() =~ tr/b/B/;".to_owned(),
        ),
        (
            "g16_zarg_arr_err",
            format!("{OVR}sub state () {{ \"S:\" . join(\",\", @_) }} use feature \"state\"; print state [1,2], \"\\n\";"),
        ),
        (
            "g16_two_eq_err",
            format!("{OVR}sub state ($$) {{ \"S:\" . join(\",\", @_) }} use feature \"state\"; my $x = 3; print (state $x == 3), \"\\n\";"),
        ),
        (
            "g16_act_lit_err",
            "sub state ($) { \"S:$_[0]\" } use feature \"state\"; my @a = (state 42, 99);".to_owned(),
        ),
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(&bad), b"", Some(4096));
        assert_ne!(r.exit_code, 0, "expected error for {label}: stdout={}", r.stdout);
        assert!(
            !r.stderr.contains("fc_proto0_dual"),
            "internal sentinel leaked in stderr for {label}: {:?}",
            r.stderr
        );
    }
}

/// PT-01/SE-01: Overridden and active `use feature "fc"` / `use feature "state"` parity across
/// `fc / 2 + /i /-1` lexer disambiguation, hashref `use constant { fc => ... }` & `BEGIN *fc`,
/// lexical version downgrades (`use v5.14`, `use 5.014`, `no feature ":all"`), `fc //i` `* 2` &
/// `/ 2` / `/a/i` dispatch, rvalue undef arrow-deref & undef kv-slice parity, and overridden
/// `sub state` literal/call/builtin/anon-sub/do-block args and `:lvalue` list-assignment LHS.
#[test]
fn final_closure_v17_r5_g17_to_g20_lexer_fc_kvslice_state() {
    const OVR: &str = "BEGIN { $INC{\"feature.pm\"} = 1; *feature::import = sub {}; } ";

    for (label, code, expected) in [
        // G17(1): fc / 2 + /i /-1 and /-$y vs active fc /a+/i / -2
        (
            "g17_1_ovr_i_ws_neg1",
            format!("{OVR}use feature \"fc\"; sub fc () {{ 12 }} local $_ = \"i \"; print fc / 2 + /i /-1, \"\\n\";"),
            "6\n",
        ),
        (
            "g17_1_ovr_i_ws_negy",
            format!("{OVR}use feature \"fc\"; sub fc () {{ 12 }} my $y = 1; local $_ = \"i \"; print fc / 2 + /i /-$y, \"\\n\";"),
            "6\n",
        ),
        (
            "g17_1_act_div_neg2",
            "use feature \"fc\"; sub fc () { 12 } local $_ = \"aaa\"; print fc /a+/i / -2, \"\\n\";".to_owned(),
            "-0.5\n",
        ),
        (
            "g17_1_act_sub_div_neg2",
            "use feature \"fc\"; local $_ = \"aaa\"; print fc /a+/i - 1 / -2, \"\\n\";".to_owned(),
            "1.5\n",
        ),
        // G17(2): hashref use constant { fc => 12 } and BEGIN { *fc = sub () { 12 } }
        (
            "g17_2_const_hash_div",
            format!("{OVR}use constant {{ fc => 12 }}; use feature \"fc\"; print fc / 2, \"\\n\";"),
            "6\n",
        ),
        (
            "g17_2_const_hash_plus_rx",
            format!("{OVR}use constant {{ fc => 12 }}; use feature \"fc\"; local $_ = \"i \"; print fc / 2 + /i /, \"\\n\";"),
            "7\n",
        ),
        (
            "g17_2_const_plushash_div",
            format!("{OVR}use constant +{{ fc => 12 }}; use feature \"fc\"; print fc / 2, \"\\n\";"),
            "6\n",
        ),
        (
            "g17_2_begin_glob_div",
            format!("{OVR}BEGIN {{ *fc = sub () {{ 12 }}; }} use feature \"fc\"; print fc / 2, \"\\n\";"),
            "6\n",
        ),
        (
            "g17_2_begin_glob_plus_rx",
            format!("{OVR}BEGIN {{ *fc = sub () {{ 12 }}; }} use feature \"fc\"; local $_ = \"i \"; print fc / 2 + /i /, \"\\n\";"),
            "7\n",
        ),
        // G17(3): lexical version downgrades & no feature bundles
        (
            "g17_3_v516_v514",
            "use v5.16; { use v5.14; sub fc () { 12 } my $x = fc / 2; print \"$x|\"; } local $_ = \"A\"; print fc /A/, \"\\n\";".to_owned(),
            "6|1\n",
        ),
        (
            "g17_3_feat_5014",
            "use feature \"fc\"; { use 5.014; sub fc () { 12 } my $x = fc / 2; print \"$x\\n\"; }".to_owned(),
            "6\n",
        ),
        (
            "g17_3_no_feat_all",
            "use feature \"fc\"; { no feature \":all\"; sub fc () { 12 } my $x = fc / 2; print \"$x\\n\"; }".to_owned(),
            "6\n",
        ),
        // G18: fc //i * 2, /a/i, and active fc //i * 2 & / 2
        (
            "g18_ovr_unproto_star2",
            format!("{OVR}use feature \"fc\"; sub fc () {{ undef }} sub i {{ \"N=\" . scalar(@_) . \":$_[0]\" }} my $r = fc //i * 2; print \"$r\\n\";"),
            "N=1:*main::2\n",
        ),
        (
            "g18_ovr_unary_star2",
            format!("{OVR}use feature \"fc\"; sub fc () {{ undef }} sub i ($) {{ \"N=\" . scalar(@_) . \":$_[0]\" }} my $r = fc //i * 2; print \"$r\\n\";"),
            "N=1:*main::2\n",
        ),
        (
            "g18_ovr_unproto_star2_add",
            format!("{OVR}use feature \"fc\"; sub fc () {{ undef }} sub i {{ \"N=\" . scalar(@_) . \":$_[0]\" }} my $r = fc //i * 2 + 1; print \"$r\\n\";"),
            "N=1:1\n",
        ),
        (
            "g18_ovr_unproto_rxa_i",
            format!("{OVR}use feature \"fc\"; sub fc () {{ undef }} sub i {{ \"I:$_[0]\" }} local $_ = \"A\"; my $r = fc //i /a/i; print \"$r\\n\";"),
            "I:1\n",
        ),
        (
            "g18_ovr_proto0_slash2",
            format!("{OVR}use feature \"fc\"; sub fc () {{ undef }} sub i () {{ 10 }} my $r = fc //i / 2; print \"$r\\n\";"),
            "5\n",
        ),
        (
            "g18_act_unproto_star2_and_slash2",
            "use feature \"fc\"; sub fc () { undef } sub i { 10 } my $a = fc //i * 2; my $b = fc //i / 2; print \"$a|$b\\n\";".to_owned(),
            "2|0.5\n",
        ),
        (
            "g18_act_list_print_and_arr_star2_slash2",
            "use feature \"fc\"; sub fc () { undef } sub i { 10 } my @a = (fc //i * 2, 99); print fc //i * 2, \"|\", fc //i / 2, \"|\", join(\",\", @a), \"\\n\";".to_owned(),
            "2|0.5|2,99\n",
        ),
        (
            "g18_ovr_list_multi_return_star2",
            format!("{OVR}use feature \"fc\"; sub fc () {{ undef }} sub i {{ (\"X\", \"Y\") }} my @a = (fc //i * 2); print join(\"|\", @a), \"\\n\";"),
            "X|Y\n",
        ),
        (
            "g18_ovr_closure_tail_return_star2",
            format!("{OVR}use strict; use feature \"fc\"; sub fc () {{ undef }} sub i {{ \"N=\" . scalar(@_) . \":$_[0]\" }} my $fn = sub {{ fc //i * 2 }}; print $fn->(), \"\\n\";"),
            "N=1:*main::2\n",
        ),
        // G19: undef kv-slice length & defined kv-slice arrow deref & overridden fc %
        (
            "g19_undef_kv_hash_and_arr",
            "my $h; my @a = %$h{k}; my $ar; my @b = %$ar[0]; print scalar(@a), \"|\", scalar(@b), \"\\n\";".to_owned(),
            "2|2\n",
        ),
        (
            "g19_strict_undef_kv_hash",
            "use strict; my $h; my @a = %$h{k}; print scalar(@a), \"\\n\";".to_owned(),
            "2\n",
        ),
        (
            "g19_defined_kv_arrow",
            "my $h = { k => { k2 => \"ABC\" } }; my $r = %$h{k}->{k2}; print \"$r\\n\";".to_owned(),
            "ABC\n",
        ),
        (
            "g19_ovr_fc_pct_arrow",
            format!("{OVR}use feature \"fc\"; sub fc () {{ 10 }} my %h = (k => {{ k2 => 3 }}); my $r = fc % $h{{k}}->{{k2}}; print \"$r\\n\";"),
            "1\n",
        ),
        // G20(1): overridden sub state literal expression args
        (
            "g20_1_lit_exprs",
            format!("{OVR}use feature \"state\"; sub state ($) {{ \"<$_[0]>\" }} my $b = \"b\"; print join(\"|\", (state 40 + 2), (state 6 * 7), (state 1.5 + 2.5), (state \"a\" . $b), (state \"abc\" =~ /b/)), \"\\n\";"),
            "<42>|<42>|<4>|<ab>|<1>\n",
        ),
        (
            "g20_1_unproto_list_add",
            format!("{OVR}use feature \"state\"; sub state {{ \"<\" . join(\",\", @_) . \">\" }} my @a = (state 40 + 2, 99); print join(\"|\", @a), \"\\n\";"),
            "<42,99>\n",
        ),
        (
            "g20_1_unary_list_multi_ret_add",
            format!("{OVR}use feature \"state\"; sub state ($) {{ (\"S\", $_[0]) }} my @a = (state 40 + 2, 99); print join(\":\", @a), \"\\n\";"),
            "S:42:99\n",
        ),
        // G20(2): overridden sub state call/builtin/proto0/anon-sub/do-block/ternary args
        (
            "g20_2_calls_and_anonsub",
            format!("{OVR}use feature \"state\"; sub f {{ $_[0] + 1 }} sub g () {{ 7 }} sub state ($) {{ \"<$_[0]>\" }} print join(\"|\", (state f(6)), (state uc(\"ab\")), (state length(\"abcd\")), (state g), (state g + 1), (state do {{ 42 }}), (state eval {{ 43 }}), (state (1 ? 2 : 3)), (state sub {{ 44 }}->())), \"\\n\";"),
            "<7>|<AB>|<4>|<7>|<8>|<42>|<43>|<2>|<44>\n",
        ),
        (
            "g20_2_anonsub_ref",
            format!("{OVR}use feature \"state\"; sub state ($) {{ \"<\" . $_[0]->() . \">\" }} print state sub {{ 42 }}, \"\\n\";"),
            "<42>\n",
        ),
        (
            "g20_2_unproto_do_list",
            format!("{OVR}use feature \"state\"; sub state {{ \"<\" . join(\",\", @_) . \">\" }} my @a = (state do {{ 42 }}, 99); print join(\"|\", @a), \"\\n\";"),
            "<42,99>\n",
        ),
        // G20(3): overridden :lvalue list-assignment LHS
        (
            "g20_3_unary_lv_list",
            format!("{OVR}use feature \"state\"; my $slot = \"a\"; my $y = \"z\"; sub state ($) :lvalue {{ $slot }} my $n1 = ((state $x) = (\"b\")); my $a = \"$slot|$n1\"; my $n2 = ((state($x)) = (\"d\")); my $b = \"$slot|$n2\"; (state $x, $y) = (\"e\", \"c\"); print \"$a|$b|$slot|$y\\n\";"),
            "b|1|d|1|e|c\n",
        ),
        (
            "g20_3_unproto_lv_list",
            format!("{OVR}use feature \"state\"; my $slot = \"a\"; my $y = \"z\"; sub state :lvalue {{ $slot }} (state $x, $y) = (\"b\", \"c\"); print \"$slot|$y\\n\";"),
            "b|z\n",
        ),
        (
            "g20_3_expr_arg_lv_list",
            format!("{OVR}use feature \"state\"; my $slot = \"a\"; sub state ($) :lvalue {{ $slot }} my $x = 1; (state $x + 1) = (\"B\"); print \"$slot\\n\";"),
            "B\n",
        ),
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(&code), b"", Some(4096));
        assert_eq!(r.exit_code, 0, "{label} failed: stderr={}", r.stderr);
        assert_eq!(r.stdout, expected, "{label} mismatch");
    }

    for (label, bad) in [
        (
            "g18_ovr_unproto_slash2_err",
            format!("{OVR}use feature \"fc\"; sub fc () {{ undef }} sub i {{ 10 }} my $r = fc //i / 2;"),
        ),
        (
            "g18_ovr_unary_slash2_err",
            format!("{OVR}use feature \"fc\"; sub fc () {{ undef }} sub i ($) {{ 10 }} my $r = fc //i / 2;"),
        ),
        (
            "g18_ovr_unproto_amp_err",
            format!("{OVR}use feature \"fc\"; sub fc () {{ undef }} sub i {{ 10 }} my $r = fc //i & 1;"),
        ),
        (
            "g19_act_fc_pct_arrow_k2_err",
            "use feature \"fc\"; my %h = (k => { k2 => \"ABC\" }); local $_ = \"XYZ\"; my $r = fc % $h{k}->{k2};".to_owned(),
        ),
        (
            "g19_act_fc_pct_arrow_0_err",
            "use feature \"fc\"; my %h = (k => [\"ABC\"]); local $_ = \"XYZ\"; my $r = fc % $h{k}->[0];".to_owned(),
        ),
        (
            "g19_act_fc0_pct_arrow_k2_err",
            "use feature \"fc\"; sub fc () { 10 } my %h = (k => { k2 => \"ABC\" }); local $_ = \"XYZ\"; my $r = fc % $h{k}->{k2};".to_owned(),
        ),
        (
            "g19_act_fc0_pct_arrow_k2_k3_err",
            "use feature \"fc\"; sub fc () { 10 } my %h = (k => { k2 => { k3 => \"ABC\" } }); local $_ = \"XYZ\"; my $r = fc % $h{k}->{k2}->{k3};".to_owned(),
        ),
        (
            "g19_plain_pct_arrow_k2_err",
            "my %h = (k => { k2 => \"ABC\" }); my $r = % $h{k}->{k2};".to_owned(),
        ),
        (
            "g19_plain_undef_arrow_err",
            "my $r = (undef)->{k};".to_owned(),
        ),
        (
            "g19_plain_sub_undef_arrow_err",
            "sub f { undef } my $r = f()->{k};".to_owned(),
        ),
        (
            "g20_1_act_lit_add_err",
            "use feature \"state\"; sub state ($) { \"<$_[0]>\" } print state 40 + 2;".to_owned(),
        ),
        (
            "g20_2_act_uc_err",
            "use feature \"state\"; sub state ($) { 1 } print state uc(\"ab\");".to_owned(),
        ),
        (
            "g20_2_act_anonsub_err",
            "use feature \"state\"; sub state ($) { 1 } print state sub { 42 };".to_owned(),
        ),
        (
            "g20_3_ovr_nonlv_list_err",
            format!("{OVR}use feature \"state\"; sub state ($) {{ 1 }} (state $x) = (\"b\");"),
        ),
        (
            "g20_3_act_lv_list_err",
            "use feature \"state\"; my $slot = \"a\"; sub state ($) :lvalue { $slot } (state $x) = (\"b\");".to_owned(),
        ),
        (
            "g20_3_act_lv_list_paren_err",
            "use feature \"state\"; my $slot = \"a\"; sub state ($) :lvalue { $slot } (state($x)) = (\"b\");".to_owned(),
        ),
        (
            "g20_3_act_lv_list_two_err",
            "use feature \"state\"; my $slot = \"a\"; my $y; sub state ($) :lvalue { $slot } (state $x, $y) = (\"b\", \"c\");".to_owned(),
        ),
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(&bad), b"", Some(4096));
        assert_ne!(r.exit_code, 0, "expected error for {label}: stdout={}", r.stdout);
        assert!(
            !r.stderr.contains("fc_proto0_dual"),
            "internal sentinel leaked in stderr for {label}: {:?}",
            r.stderr
        );
    }
}

#[test]
fn final_closure_v18_r1_g21_to_g23_lexer_dual_fc_state_declrefs() {
    const OVR: &str = "BEGIN { $INC{\"feature.pm\"} = 1; *feature::import = sub {}; } ";

    for (label, code, expected) in [
        // G21(1): lexer m_closes_regex whitespace/flags before '-' & active dual parse
        (
            "g21_1_ovr_sp_neg1",
            format!("{OVR}use feature \"fc\"; sub fc () {{ 12 }} local $_ = \"i \"; print fc / 2 + /i / -1, \"\\n\";"),
            "6\n",
        ),
        (
            "g21_1_ovr_sp_negvar",
            format!("{OVR}use feature \"fc\"; sub fc () {{ 12 }} my $y = 1; local $_ = \"i \"; print fc / 2 + /i / -$y, \"\\n\";"),
            "6\n",
        ),
        (
            "g21_1_ovr_sp_negpar",
            format!("{OVR}use feature \"fc\"; sub fc () {{ 12 }} local $_ = \"i \"; print fc / 2 + /i / -(1), \"\\n\";"),
            "6\n",
        ),
        (
            "g21_1_ovr_flg_sp_neg1",
            format!("{OVR}use feature \"fc\"; sub fc () {{ 12 }} local $_ = \"i \"; print fc / 2 + /i /i -1, \"\\n\";"),
            "6\n",
        ),
        (
            "g21_1_ovr_flg_neg1",
            format!("{OVR}use feature \"fc\"; sub fc () {{ 12 }} local $_ = \"i \"; print fc / 2 + /i /i-1, \"\\n\";"),
            "6\n",
        ),
        (
            "g21_1_act_tight_neg1",
            "use feature \"fc\"; sub fc () { 12 } local $_ = \"i \"; print fc / 2 + /i /-1, \"\\n\";".to_owned(),
            "0\n",
        ),
        (
            "g21_1_act_sp_neg1",
            "use feature \"fc\"; sub fc () { 12 } local $_ = \"i \"; print fc / 2 + /i / -1, \"\\n\";".to_owned(),
            "0\n",
        ),
        (
            "g21_1_act_match_neg1",
            "use feature \"fc\"; sub fc () { 12 } local $_ = \" 2  \"; print fc / 2 + /i /-1, \"\\n\";".to_owned(),
            "-1\n",
        ),
        (
            "g21_1_act_rx_div_neg",
            "use feature \"fc\"; sub fc () { 12 } local $_ = \"aaa\"; print fc /a+/i + 1 / -2, \"\\n\";".to_owned(),
            "0.5\n",
        ),
        // G21(2): constant-sub tracking (comma hashref, paren hashref, symref glob)
        (
            "g21_2_const_comma_hash",
            format!("{OVR}use constant {{ \"fc\", 12 }}; use feature \"fc\"; my $r = fc / 2; print \"$r\\n\";"),
            "6\n",
        ),
        (
            "g21_2_const_paren_hash",
            format!("{OVR}use constant ({{ fc => 12 }}); use feature \"fc\"; my $r = fc / 2; print \"$r\\n\";"),
            "6\n",
        ),
        (
            "g21_2_const_symref_glob",
            format!("{OVR}BEGIN {{ no strict \"refs\"; *{{\"fc\"}} = sub () {{ 12 }}; }} use feature \"fc\"; my $r = fc / 2; print \"$r\\n\";"),
            "6\n",
        ),
        // G22(1): fc //i unary precedence
        (
            "g22_1_unary_sub_eq",
            format!("{OVR}use feature \"fc\"; sub fc () {{ undef }} sub i ($) {{ \"<$_[0]>\" }} print fc //i - 2 == 0, \"\\n\";"),
            "1\n",
        ),
        (
            "g22_1_unary_add_eq",
            format!("{OVR}use feature \"fc\"; sub fc () {{ undef }} sub i ($) {{ \"<$_[0]>\" }} print fc //i + 2 == 0, \"\\n\";"),
            "1\n",
        ),
        (
            "g22_1_unary_mul_streq",
            format!("{OVR}use feature \"fc\"; sub fc () {{ undef }} sub i ($) {{ \"<$_[0]>\" }} print fc //i * 2 eq \"<*main::2>\", \"\\n\";"),
            "1\n",
        ),
        (
            "g22_1_unary_add_and",
            format!("{OVR}use feature \"fc\"; sub fc () {{ undef }} sub i ($) {{ \"<$_[0]>\" }} print fc //i + 2 && \"YES\", \"\\n\";"),
            "YES\n",
        ),
        (
            "g22_1_unary_sub_lt",
            format!("{OVR}use feature \"fc\"; sub fc () {{ undef }} sub i ($) {{ 10 }} print fc //i - 2 < 20, \"\\n\";"),
            "1\n",
        ),
        (
            "g22_1_unary_lit_eq",
            format!("{OVR}use feature \"fc\"; sub fc () {{ undef }} sub i ($) {{ 5 }} print fc //i 5 == 5, \"\\n\";"),
            "1\n",
        ),
        // G22(2): lossless fc //i /pat/ & active /a/ 2
        (
            "g22_2_rx_capture",
            format!("{OVR}use feature \"fc\"; sub fc () {{ undef }} sub i {{ \"<$_[0]|$1>\" }} local $_ = \"foo\"; print fc //i /(foo)/;"),
            "<foo|foo>",
        ),
        (
            "g22_2_rx_charclass",
            format!("{OVR}use feature \"fc\"; sub fc () {{ undef }} sub i {{ \"<$_[0]>\" }} local $_ = \"m\"; print fc //i /[a-z]/;"),
            "<1>",
        ),
        (
            "g22_2_rx_space",
            format!("{OVR}use feature \"fc\"; sub fc () {{ undef }} sub i {{ \"<$_[0]>\" }} local $_ = \"a b\"; print fc //i /a b/;"),
            "<1>",
        ),
        (
            "g22_2_rx_backslash",
            format!("{OVR}use feature \"fc\"; sub fc () {{ undef }} sub i {{ \"<$_[0]>\" }} local $_ = \"123\"; print fc //i /\\d+/;"),
            "<1>",
        ),
        (
            "g22_2_rx_unary_flags_w5",
            format!("{OVR}use feature \"fc\"; sub fc () {{ undef }} sub i ($) {{ \"S:$_[0]\" }} local $_ = \"a\"; my $r = (fc //i /a/i); print \"$r\\n\";"),
            "S:1\n",
        ),
        (
            "g22_2_act_a_div2",
            "use feature \"fc\"; sub fc () { undef } sub i { 10 } sub a () { 2 } local $_ = \"x\"; print fc //i /a/ 2;".to_owned(),
            "0.25",
        ),
        // G22(3): fc //i * ... and fc //i % ...
        (
            "g22_3_act_star_const",
            "use feature \"fc\"; sub fc () { undef } sub i { 10 } sub X () { 3 } local $_ = \"x\"; print fc //i * X;".to_owned(),
            "3",
        ),
        (
            "g22_3_act_star_call",
            "use feature \"fc\"; sub fc () { undef } sub i { 10 } sub f { $_[0] + 1 } local $_ = \"x\"; print fc //i * f(2);".to_owned(),
            "3",
        ),
        (
            "g22_3_ovr_star_float",
            format!("{OVR}use feature \"fc\"; sub fc () {{ undef }} sub i {{ \"N=\" . scalar(@_) . \":$_[0]\" }} print fc //i * 2.5;"),
            "N=1:*main::25",
        ),
        (
            "g22_3_act_star_paren",
            "use feature \"fc\"; sub fc () { undef } sub i { 10 } local $_ = \"x\"; print fc //i * (2 + 3);".to_owned(),
            "5",
        ),
        (
            "g22_3_ovr_pct_kv",
            format!("{OVR}use feature \"fc\"; sub fc () {{ undef }} sub i {{ join(\"|\", @_) }} my %h = (k => \"v\"); print fc //i % $h{{k}};"),
            "k|",
        ),
        (
            "g22_3_act_pct_arrow",
            "use feature \"fc\"; sub fc () { undef } sub i { 10 } my $h = { k => 5 }; local $_ = \"x\"; print fc //i % $h->{k};".to_owned(),
            "1",
        ),
        // G23(1): list-context short-circuit deduplication
        (
            "g23_1_sc_undef_arr",
            format!("{OVR}use feature \"state\"; sub state ($) {{ defined($_[0]) ? \"<$_[0]>\" : \"U\" }} my @a = (state undef // \"FALL\"); print join(\"|\", @a), \"\\n\";"),
            "U\n",
        ),
        (
            "g23_1_sc_var_arr",
            format!("{OVR}use feature \"state\"; sub state ($) {{ defined($_[0]) ? \"<$_[0]>\" : \"U\" }} my $x = undef; my @a = (state $x // \"FALL\"); print join(\"|\", @a), \"\\n\";"),
            "U\n",
        ),
        (
            "g23_1_sc_print",
            format!("{OVR}use feature \"state\"; sub state ($) {{ defined($_[0]) ? \"<$_[0]>\" : \"U\" }} print state undef // \"FALL\", \"\\n\";"),
            "U\n",
        ),
        // G23(2): post-use sub state ++$x / --$x
        (
            "g23_2_preinc_after",
            format!("{OVR}use feature \"state\"; sub state ($) {{ \"<$_[0]>\" }} my $x = 5; my $r = state ++$x; print \"$r|$x\\n\";"),
            "<6>|6\n",
        ),
        (
            "g23_2_predec_after",
            format!("{OVR}use feature \"state\"; sub state ($) {{ \"<$_[0]>\" }} my $x = 5; my $r = state --$x; print \"$r|$x\\n\";"),
            "<4>|4\n",
        ),
        // G23(3): declared_refs deferral under overridden state
        (
            "g23_3_ref_scalar_array_hash_lit",
            format!("{OVR}use feature \"state\"; sub state ($) {{ ref($_[0]) eq \"SCALAR\" ? \"<${{$_[0]}}>\" : ref($_[0]) eq \"ARRAY\" ? \"<$_[0]->[0]>\" : \"<$_[0]->{{k}}>\" }} my $x = 42; my @a = (7); my %h = (k => 9); print state \\$x, state \\@a, state \\%h, state \\42, state(\\$x), \"\\n\";"),
            "<42><7><9><42><42>\n",
        ),
        // G23(4): __LINE__, __PACKAGE__, __FILE__, and not
        (
            "g23_4_special_toks_and_not",
            format!("{OVR}use feature \"state\"; sub state ($) {{ \"<$_[0]>\" }} print state __LINE__, \"|\", state __PACKAGE__, \"|\", state __FILE__, \"|\", (state not 0), \"\\n\";"),
            "<1>|<main>|<-e>|<1>\n",
        ),
        (
            "g23_4_not_comma",
            format!("{OVR}use feature \"state\"; sub state ($) {{ \"<$_[0]>\" }} print state not 0, \"\\n\";"),
            "<>",
        ),
        (
            "g22_3_pkg_star_float_main_glob",
            format!("{OVR}package Foo; use feature \"fc\"; sub fc () {{ undef }} sub i {{ \"N=\" . scalar(@_) . \":$_[0]\" }} print fc //i * 2.5;"),
            "N=1:*main::25",
        ),
        (
            "g23_3_tern_ref_colon",
            format!("{OVR}use feature \"state\"; sub state ($) {{ \"<${{$_[0]}}>\" }} my $x = 42; print (1 ? state \\$x : \"no\");"),
            "<42>",
        ),
        (
            "g23_1_map_state_underscore",
            format!("{OVR}use feature \"state\"; sub state ($) {{ defined($_[0]) ? \"<$_[0]>\" : \"U\" }} my @a = map {{ state $_ // \"F\" }} (undef, 1, undef); print join(\"|\", @a);"),
            "U|<1>|U",
        ),
        (
            "g23_1_state_underscore_postinc",
            format!("{OVR}use feature \"state\"; sub state ($) {{ \"<$_[0]>\" }} local $_ = 5; print state $_++, \"|\", $_;"),
            "<5>|6",
        ),
        (
            "g23_1_state_underscore_postinc_scalar",
            format!("{OVR}use feature \"state\"; sub state ($) {{ \"<$_[0]>\" }} local $_ = 5; my $r = state $_++; print \"$r|$_\";"),
            "<5>|6",
        ),
        (
            "g23_1_ref_state_underscore",
            format!("{OVR}use feature \"state\"; sub state ($) {{ \"<$_[0]>\" }} local $_ = 7; my $r = \\state $_; print $$r;"),
            "<7>",
        ),
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(&code), b"", Some(4096));
        assert_eq!(r.exit_code, 0, "{label} failed: stderr={}", r.stderr);
        assert_eq!(r.stdout, expected, "{label} mismatch");
    }

    for (label, bad) in [
        (
            "g21_1_act_flg_divzero",
            "use feature \"fc\"; sub fc () { 12 } local $_ = \"i \"; print fc / 2 + /i /i -1;".to_owned(),
        ),
        (
            "g22_2_ovr_a_div2_err",
            format!("{OVR}use feature \"fc\"; sub fc () {{ undef }} sub i {{ 10 }} sub a () {{ 2 }} local $_ = \"a\"; print fc //i /a/ 2;"),
        ),
        (
            "g22_3_ovr_star_paren_err",
            format!("{OVR}use feature \"fc\"; sub fc () {{ undef }} sub i {{ \"N=\" . scalar(@_) }} print fc //i * (2 + 3);"),
        ),
        (
            "g22_3_ovr_star_call_err",
            format!("{OVR}use feature \"fc\"; sub fc () {{ undef }} sub i {{ 10 }} sub f {{ $_[0] + 1 }} print fc //i * f(2);"),
        ),
        (
            "g22_3_ovr_pct_arrow_err",
            format!("{OVR}use feature \"fc\"; sub fc () {{ undef }} sub i {{ join(\"|\", @_) }} my $h = {{ k => \"v\" }}; print fc //i % $h->{{k}};"),
        ),
        (
            "g23_2_act_preinc_err",
            "use feature \"state\"; sub state ($) { \"<$_[0]>\" } my $x = 5; my $r = state ++$x;".to_owned(),
        ),
        (
            "g23_2_ovr_nosub_preinc_err",
            format!("{OVR}use feature \"state\"; my $x = 5; my $r = state ++$x;"),
        ),
        (
            "g23_3_act_ref_scalar_err",
            "use feature \"state\"; sub state ($) { 1 } my $x = 42; print state \\$x;".to_owned(),
        ),
        (
            "g23_3_act_ref_lit_err",
            "use feature \"state\"; sub state ($) { 1 } print state \\42;".to_owned(),
        ),
        (
            "g23_4_act_line_err",
            "use feature \"state\"; sub state ($) { 1 } print state __LINE__;".to_owned(),
        ),
        (
            "g23_4_act_not_err",
            "use feature \"state\"; sub state ($) { 1 } print state not 0;".to_owned(),
        ),
        (
            "g23_1_act_state_underscore_err",
            "use feature \"state\"; sub state ($) { 1 } my @a = map { state $_ } (1);".to_owned(),
        ),
        (
            "g23_1_act_state_underscore_postinc_err",
            "use feature \"state\"; sub state ($) { \"<$_[0]>\" } local $_ = 5; print state $_++;".to_owned(),
        ),
        (
            "g23_1_ovr_state_underscore_assign_err",
            format!("{OVR}use feature \"state\"; sub state ($) {{ \"<$_[0]>\" }} local $_ = 1; print state $_ = 9;"),
        ),
        (
            "g23_1_act_state_underscore_assign_err",
            "use feature \"state\"; sub state ($) { \"<$_[0]>\" } local $_ = 1; print state $_ = 9;".to_owned(),
        ),
        (
            "g23_1_ovr_state_underscore_addassign_err",
            format!("{OVR}use feature \"state\"; sub state ($) {{ \"<$_[0]>\" }} local $_ = 1; print state $_ += 5;"),
        ),
        (
            "g23_1_act_state_underscore_addassign_err",
            "use feature \"state\"; sub state ($) { \"<$_[0]>\" } local $_ = 1; print state $_ += 5;".to_owned(),
        ),
        (
            "g23_1_act_ref_state_underscore_err",
            "use feature \"state\"; sub state ($) { \"<$_[0]>\" } local $_ = 7; my $r = \\state $_; print $$r;".to_owned(),
        ),
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(&bad), b"", Some(4096));
        assert_ne!(r.exit_code, 0, "expected error for {label}: stdout={}", r.stdout);
        assert!(
            !r.stderr.contains("fc_proto0_dual")
                && !r.stderr.contains("state_no_declrefs")
                && !r.stderr.contains("state_bad_var")
                && !r.stderr.contains("state_declref"),
            "internal sentinel leaked in stderr for {label}: {:?}",
            r.stderr
        );
    }
}

/// Regression parity suite for V18 Round 2 (`SE-04`, `VM-03`, `RE-01`):
/// - List-context short-circuit (`&&`/`||`/`//`) with overridden `state` in `map`/`do`/`eval`
/// - `declared_refs` deferral across assignment, `\state \$x`, typed `state Foo \$x`, and overridden `declared_refs`
/// - `ovr_err_raw` list context without double `CORE::fc` application
/// - `fc //i * <float>` precedence/scientific/octal/leading-dot and `fc //i %{$h}` block hash deref
/// - Lexer current-package glob/symref `const_subs`, versioned `use constant`, `m_closes_regex` `;`/`==`, and multiline regex after `//flags`
#[test]
fn final_closure_v18_r2_g1_to_g5_list_sc_declrefs_fc_lexer() {
    const OVR: &str = r#"BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; } "#;

    for (label, code, expected) in [
        (
            "g1_map_state_topic_and",
            format!(r#"{OVR}use feature "state"; sub state ($) {{ $_[0] }} my @a = map {{ state $_ && "OK" }} (0, 1, 2); print join("|", @a), "\n";"#),
            "0|OK|OK\n",
        ),
        (
            "g1_map_state_lex_and",
            format!(r#"{OVR}use feature "state"; sub state ($) {{ $_[0] }} my @a = map {{ my $x = $_; state $x && "OK" }} (0, 1, 2); print join("|", @a), "\n";"#),
            "0|OK|OK\n",
        ),
        (
            "g1_map_state_defor",
            format!(r#"{OVR}use feature "state"; sub state ($) {{ defined($_[0]) ? "<$_[0]>" : undef }} my @a = map {{ state $_ // "D" }} (undef, 1, undef); print join("|", @a), "\n";"#),
            "D|<1>|D\n",
        ),
        (
            "g1_do_eval_state_and",
            format!(r#"{OVR}use feature "state"; sub state ($) {{ 1 }} my $x = 1; my @a = do {{ state $x && "OK" }}; my @b = eval {{ state $x && "OK" }}; print join("|", @a, @b), "\n";"#),
            "OK|OK\n",
        ),
        (
            "g1_map_state_or_list",
            format!(r#"{OVR}use feature "state"; sub state ($) {{ $_[0] }} my @a = map {{ state $_ || ("A","B") }} (0, 1); print join("|", @a), "\n";"#),
            "A|B|1\n",
        ),
        (
            "g1_sub_return_short_circuit_list",
            format!(r#"{OVR}use feature "state"; sub state ($) {{ $_[0] }} sub f {{ local $_ = shift; state $_ && ("A", "B") }} print join("|", f(0), f(1)), "\n";"#),
            "0|A|B\n",
        ),
        (
            "g2_ovr_ref_of_state_ref",
            format!(r#"{OVR}use feature "state"; sub state ($) {{ "S:" . ${{$_[0]}} }} my $x = 7; my $r = \state \$x; my @l = (1, \state \$x, 2); print $$r, "|", $l[0], "|", ${{$l[1]}}, "|", $l[2], "\n";"#),
            "S:7|1|S:7|2\n",
        ),
        (
            "g2_ovr_assign_lvalue_unary",
            format!(r#"{OVR}use feature "state"; my $slot = 10; sub state ($) :lvalue {{ $slot }} my $x = 1; state \$x = 77; print "$slot\n";"#),
            "77\n",
        ),
        (
            "g2_ovr_typed_state_foo_ref",
            format!(r#"{OVR}use feature "state"; package Foo {{ sub state {{ "F:" . ${{$_[1]}} }} }} my $x = 42; print state Foo \$x, "\n";"#),
            "F:42",
        ),
        (
            "g2_ovr_declared_refs_state_ref",
            format!(r#"{OVR}use feature "declared_refs"; use feature "state"; sub state {{ "S:" . ref($_[0]) }} my $x = 42; print state \$x, "\n";"#),
            "S:SCALAR",
        ),
        (
            "g2_active_declared_refs_refaliasing",
            r#"use feature "declared_refs"; use feature "refaliasing"; use feature "state"; no warnings "experimental"; my $v = 42; state \$x = \$v; print "$x\n";"#.to_owned(),
            "42\n",
        ),
        (
            "g3_active_fc_mul_paren_comma_and_list",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } local $_ = "a"; my @a = (fc //i * (2 + 3), 9); print fc //i * (2 + 3), "ABC|", join(",", @a), "\n";"#.to_owned(),
            "5ABC|5,9\n",
        ),
        (
            "g3_active_fc_mul_call_and_mod_hash",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } sub f { $_[0] + 1 } local $_ = "a"; my $h = { k => 3 }; my %h = (a => { b => 3 }); print fc //i * f(2), "|", fc //i % $h->{k}, "|", fc //i %$h{a}{b}, "\n";"#.to_owned(),
            "3|1|1\n",
        ),
        (
            "g4_ovr_float_prec_sci_octal",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} print +(fc //i *1.5 * 2), "|", +(fc //i *1.5 ** 2), "|", +(fc //i *1.5 x 2), "|", +(fc //i *1.5e2), "|", +(fc //i *1.5e-1), "|", +(fc //i *1.05), "|", +(fc //i *1.010), "\n";"#),
            "I:*main::110|I:*main::125|I:*main::155|I:*main::1500|I:*main::10.5|I:*main::15|I:*main::18\n",
        ),
        (
            "g4_ovr_float_unary_add",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i ($) {{ "I:@_" }} print fc //i *1.5 + 2, "|", fc //i *1.5 * 2, "\n";"#),
            "I:2|I:*main::110\n",
        ),
        (
            "g4_active_float_sci_and_leading_dot",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } local $_ = "a"; print fc //i *1e2, "|", fc //i *.5, "|", fc //i *1.5e2, "\n";"#.to_owned(),
            "100|0.5|150\n",
        ),
        (
            "g4_ovr_and_active_percent_block_deref",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:" . join("|", sort @_) }} my $h = {{ a => 1 }}; print +(fc //i %{{$h}}), "\n";"#),
            "I:1|a\n",
        ),
        (
            "g4_active_percent_block_deref",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } local $_ = "x"; my $h = { a => 1 }; print fc //i %{$h}, "\n";"#.to_owned(),
            "1\n",
        ),
        (
            "g5_ovr_pkg_symref_and_glob_const",
            format!(r#"{OVR}package Foo; BEGIN {{ no strict "refs"; *{{"Foo::fc"}} = sub () {{ 12 }}; }} use feature "fc"; print fc / 2, "|"; package Bar {{ BEGIN {{ *Bar::fc = sub () {{ 14 }}; }} use feature "fc"; print fc / 2, "\n"; }}"#),
            "6|7\n",
        ),
        (
            "g5_ovr_versioned_use_constant",
            format!(r#"{OVR}use constant 1.03 {{ fc => 12 }}; use feature "fc"; print fc / 2, "|"; package Q {{ use constant 1.03 fc => 18; use feature "fc"; print fc / 2, "|"; }} package R {{ use constant v1.03 {{ fc => 20 }}; use feature "fc"; print fc / 2, "|"; }} package S {{ use constant 1.03 +{{ fc => 24 }}; use feature "fc"; print fc / 3, "\n"; }}"#),
            "6|9|10|8\n",
        ),
        (
            "g5_m_closes_regex_semi_and_eq",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ 12 }} local $_ = "i;j"; print fc / 2 + /i;/ -1, "|", (fc / 2 == /a/ -1), "\n";"#),
            "6|\n",
        ),
        (
            "g5_active_m_closes_regex_eq",
            r#"use feature "fc"; sub fc () { 12 } local $_ = "a"; print fc / 2 == /a/ -1, "\n";"#.to_owned(),
            "0\n",
        ),
        (
            "g5_ovr_multiline_regex_after_ss",
            format!("{OVR}use feature \"fc\"; sub fc () {{ undef }} sub i {{ \"I:@_\" }} local $_ = \"a\\nb\"; print +(fc //i /a\nb/), \"\\n\";"),
            "I:1\n",
        ),
        (
            "g5_active_two_stmt_div_after_ss",
            "use feature \"fc\"; sub fc () { undef } sub i { \"I:@_\" } my $x = fc //i / 2;\nmy $y = 10 / 2; print \"$x,$y\\n\";".to_owned(),
            "0.5,5\n",
        ),
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(&code), b"", Some(4096));
        assert_eq!(
            r.exit_code, 0,
            "expected success for {label}: stderr={:?}",
            r.stderr
        );
        assert_eq!(r.stdout, expected, "stdout mismatch for {label}");
    }

    // Active typed `state Foo \$x` and active `use feature "declared_refs"; state \$x` return SCALAR refs.
    for (label, code) in [
        (
            "g2_active_typed_state_foo_ref",
            r#"use feature "state"; package Foo { sub state { "F:" . ${$_[1]} } } my $x = 42; print state Foo \$x;"#,
        ),
        (
            "g2_active_declared_refs_state_ref",
            r#"use feature "declared_refs"; use feature "state"; no warnings "experimental"; my $x = 42; print state \$x;"#,
        ),
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(code), b"", Some(4096));
        assert_eq!(r.exit_code, 0, "expected success for {label}: stderr={:?}", r.stderr);
        assert!(
            r.stdout.starts_with("SCALAR(0x") && r.stdout.ends_with(')'),
            "expected SCALAR ref for {label}, got {:?}",
            r.stdout
        );
    }

    // Experimental declared_refs warning fires ONLY when feature_state is active (and not silenced).
    {
        let r_act = execute_captured_with_config(
            RunConfig::default().with_eval(r#"use feature "state", "declared_refs"; state \$x;"#),
            b"",
            Some(4096),
        );
        assert_eq!(r_act.exit_code, 0);
        assert!(
            r_act.stderr.contains("Declaring references is experimental"),
            "expected experimental warning in active mode, got {:?}",
            r_act.stderr
        );
        let r_ovr = execute_captured_with_config(
            RunConfig::default().with_eval(&format!(
                r#"{OVR}use feature "state", "declared_refs"; sub state {{ "S" }} state \$x;"#
            )),
            b"",
            Some(4096),
        );
        assert_eq!(r_ovr.exit_code, 0);
        assert!(
            r_ovr.stderr.is_empty(),
            "expected no warning in overridden mode, got {:?}",
            r_ovr.stderr
        );
        let r_nowarn = execute_captured_with_config(
            RunConfig::default().with_eval(
                r#"use feature "state", "declared_refs"; no warnings "experimental"; state \$x;"#,
            ),
            b"",
            Some(4096),
        );
        assert_eq!(r_nowarn.exit_code, 0);
        assert!(
            r_nowarn.stderr.is_empty(),
            "expected no warning with no warnings 'experimental', got {:?}",
            r_nowarn.stderr
        );
    }

    for (label, bad) in [
        (
            "g2_active_undeclared_class_foo_ref",
            r#"use feature "state"; state Foo \$x;"#.to_owned(),
        ),
        (
            "g2_active_assign_no_declrefs",
            r#"use feature "state"; my $x = 1; my $y = 2; state \$x = \$y;"#.to_owned(),
        ),
        (
            "g2_ovr_assign_nonlvalue_unary",
            format!(r#"{OVR}use feature "state"; sub state ($) {{ "S:" . ${{$_[0]}} }} my $x = 1; my $y = 2; state \$x = \$y;"#),
        ),
        (
            "g2_active_typed_state_foo_ref_assign_no_refalias",
            r#"use feature "state"; package Foo {} my $x = 42; my $y = 99; state Foo \$x = \$y;"#.to_owned(),
        ),
        (
            "g2_ovr_typed_state_foo_ref_assign_no_refalias",
            format!(r#"{OVR}use feature "state"; my $box = 0; package Foo {{ sub state :lvalue {{ $box }} }} my $x = 5; state Foo \$x = 88;"#),
        ),
        (
            "g2_active_ref_of_state_no_declrefs",
            r#"use feature "state"; sub state ($) { 1 } my $x = 7; my $r = \state \$x;"#.to_owned(),
        ),
        (
            "g3_ovr_fc_mul_paren_err",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} print fc //i * (2 + 3), "ABC\n";"#),
        ),
        (
            "g4_ovr_float_no_dot_1e2",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} print fc //i *1e2, "\n";"#),
        ),
        (
            "g4_ovr_float_leading_dot",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} print fc //i *.5, "\n";"#),
        ),
        (
            "g4_ovr_float_bad_octal_08",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} print fc //i *1.08, "\n";"#),
        ),
        (
            "g5_active_m_closes_regex_semi",
            r#"use feature "fc"; sub fc () { 12 } local $_ = "i;j"; print fc / 2 + /i;/ -1, "\n";"#.to_owned(),
        ),
        (
            "g5_active_multiline_regex_after_ss",
            "use feature \"fc\"; sub fc () { undef } sub i { \"I:@_\" } local $_ = \"a\\nb\"; print fc //i /a\nb/, \"\\n\";".to_owned(),
        ),
        (
            "g5_ovr_two_stmt_div_after_ss",
            format!("{OVR}use feature \"fc\"; sub fc () {{ undef }} sub i {{ \"I:@_\" }} my $x = fc //i / 2;\nmy $y = 10 / 2; print \"$x,$y\\n\";"),
        ),
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(&bad), b"", Some(4096));
        assert_ne!(r.exit_code, 0, "expected error for {label}: stdout={}", r.stdout);
        assert!(
            !r.stderr.contains('\0')
                && !r.stderr.contains("fc_proto0_dual")
                && !r.stderr.contains("state_no_declrefs")
                && !r.stderr.contains("state_bad_var")
                && !r.stderr.contains("state_declref"),
            "internal sentinel leaked in stderr for {label}: {:?}",
            r.stderr
        );
    }
}

#[test]
fn final_closure_v18_r3_g6_to_g10_declrefs_shadow_fc_lexer() {
    const OVR: &str = r#"BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; } "#;
    for (label, code, expected) in [
        // G6: overridden `state \$x` / `state (\$x, \$y)` / `\state \$x` must not shadow outer `my $x`
        (
            "g6_ovr_declrefs_no_shadow_scalar",
            format!(r#"{OVR}use feature "state", "declared_refs"; sub state ($) {{ ${{$_[0]}} }} my $x = 9; my $r = state \$x; print "$r:$x";"#),
            "9:9",
        ),
        (
            "g6_ovr_declrefs_no_shadow_list",
            format!(r#"{OVR}use feature "state", "declared_refs"; sub state {{ join(",", map {{ $$_ }} @_) }} my ($x, $y) = (3, 4); my $r = state (\$x, \$y); print "$r:$x:$y";"#),
            "3,4:3:4",
        ),
        (
            "g6_ovr_declrefs_no_shadow_ref_of_state",
            format!(r#"{OVR}use feature "state", "declared_refs"; sub state ($) {{ "S:${{$_[0]}}" }} my $x = 9; my $r = \state \$x; print "$$r:$x";"#),
            "S:9:9",
        ),
        (
            "g6_ovr_declrefs_no_shadow_list_ref_of_state",
            format!(r#"{OVR}use feature "state", "declared_refs"; sub state ($) {{ "S:${{$_[0]}}" }} my $x = 9; my @l = (\state \$x, $x); print "${{$l[0]}}:$l[1]";"#),
            "S:9:9",
        ),
        (
            "g6_ovr_declrefs_no_shadow_map_sc",
            format!(r#"{OVR}use feature "state", "declared_refs"; sub state ($) {{ ${{$_[0]}} }} my @a = map {{ my $x = $_; state \$x && ("Y", $x) }} (0, 1); print join("|", @a);"#),
            "0|Y|1",
        ),
        // G7: top-level typed `state Foo \$x, <more>` consumes trailing comma args into `Foo->state(...)`
        (
            "g7_ovr_typed_state_foo_ref_extra_arg",
            format!(r#"{OVR}use feature "state"; package Foo {{ sub state {{ join(":", $_[0], ${{$_[1]}}, @_[2..$#_]) }} }} my $x = 42; print state Foo \$x, "EXTRA";"#),
            "Foo:42:EXTRA",
        ),
        (
            "g7_ovr_typed_state_foo_ref_list_count",
            format!(r#"{OVR}use feature "state"; package Foo {{ sub state {{ scalar(@_) }} }} my $x = 42; my @a = (state Foo \$x, "A"); print join("|", @a);"#),
            "3",
        ),
        (
            "g7_act_typed_state_foo_ref_comma_keeps_rest",
            r#"use feature "state"; package Foo {} my $x = 42; my @a = (state Foo \$x, "A"); print ref($a[0]), "|", $a[1];"#.to_owned(),
            "SCALAR|A",
        ),
        // G8: list-proto `sub state` with active refaliasing, BEGIN-defined state, active list refaliasing
        (
            "g8_ovr_list_proto_state_assign_with_active_refalias",
            format!(r#"use feature "refaliasing"; no warnings "experimental"; {OVR}use feature "state", "declared_refs"; sub state {{ "S:${{$_[0]}}" }} my $x = 1; my $y = 2; my $r = (state \$x = \$y); print "$r:$x";"#),
            "S:2:2",
        ),
        (
            "g8_ovr_begin_defined_state_ref",
            format!(r#"{OVR}use feature "state"; BEGIN {{ *state = sub {{ "B:${{$_[0]}}" }}; }} my $x = 5; my $r = state \$x; print $r;"#),
            "B:5",
        ),
        (
            "g8_act_state_list_declref_assign",
            r#"use feature "state", "declared_refs", "refaliasing"; no warnings "experimental"; my ($a, $b) = (10, 20); state (\$x, \$y) = (\$a, \$b); print "$x|$y";"#.to_owned(),
            "10|20",
        ),
        // G9: `fc //i %{...}` block-deref/empty/slice and `fc //i *<num>` hex repeat
        (
            "g9_act_fc_empty_hashref",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } local $_ = "a"; my $v = fc //i %{}; print ($v == 1 ? "ONE" : "OTHER:$v");"#.to_owned(),
            "ONE",
        ),
        (
            "g9_ovr_fc_block_hash_deref",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} my $h = {{ k => 7 }}; print join("|", fc //i %{{ my $t = $h; $t }});"#),
            "I:k 7",
        ),
        (
            "g9_ovr_fc_block_hash_kv_slice",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} my $h = {{ a => 1, b => 2 }}; print +(fc //i %{{$h}}{{"a"}}), "|", +(fc //i %{{ my $t = $h; $t }}{{"b"}});"#),
            "I:a 1|I:b 2",
        ),
        (
            "g9_ovr_fc_star_0x10_repeat_prec",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} print +(fc //i *0x10), "|", +(fc //i *0x10 * 2), "|", +(fc //i *0x10 + 1);"#),
            "I:*main::0*main::0*main::0*main::0*main::0*main::0*main::0*main::0*main::0*main::0|I:0|I:1",
        ),
        (
            "g9_act_fc_star_hex_oct_bin_underscore",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } local $_ = "a"; print +(fc //i *0x10), "|", +(fc //i *0X10), "|", +(fc //i *0b10), "|", +(fc //i *077), "|", +(fc //i *1_0), "|", +(fc //i *1_0.5);"#.to_owned(),
            "16|16|2|63|10|10.5",
        ),
        // G10: `fc / 2 || /a/ -1`, `fc / 2 // /a/ -1`, and multiline versioned `use constant`
        (
            "g10_act_fc_slash_or_dor_and",
            r#"use feature "fc"; sub fc () { 12 } local $_ = "a"; print +(fc / 2 || /a/ -1), "|", +(fc / 2 // /a/ -1), "|", +(fc / 2 && /a/ -1);"#.to_owned(),
            "-1|-1|0",
        ),
        (
            "g10_ovr_fc_slash_or_dor_and",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ 12 }} local $_ = "a"; print +(fc / 2 || /a/ -1), "|", +(fc / 2 // /a/ -1), "|", +(fc / 2 && /a/ -1);"#),
            "6|6|0",
        ),
        (
            "g10_multiline_versioned_use_constant_kv",
            "use constant 1.03\n  FOO => 42;\nprint FOO;".to_owned(),
            "42",
        ),
        (
            "g10_multiline_versioned_use_constant_hashref",
            format!("{OVR}use constant 1.03\n  {{ fc => 12 }};\nuse feature \"fc\"; print fc / 2;"),
            "6",
        ),
        (
            "g10_versioned_use_constant_empty_and_semi",
            "use constant 1.03 (); use constant 1.03; print \"OK\";".to_owned(),
            "OK",
        ),
        (
            "g10_multiline_versioned_use_constant_paren_kv_and_strict",
            "use strict 1.00\n  qw(vars);\nuse constant 1.03\n  (\n    FOO => 7,\n  );\nmy $x = 5; print FOO, \"|\", $x;".to_owned(),
            "7|5",
        ),
        (
            "g9_act_fc_hashref_arrow_deref",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } local $_ = "a"; print fc //i %{"a" => 3}->{"a"};"#.to_owned(),
            "1",
        ),
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(&code), b"", Some(4096));
        assert_eq!(r.exit_code, 0, "failed {label}: stderr={}", r.stderr);
        assert_eq!(r.stdout, expected, "stdout mismatch for {label}");
        assert!(
            !r.stderr.contains("Declaring references is experimental"),
            "unexpected experimental warning for {label}: {:?}",
            r.stderr
        );
    }

    for (label, bad) in [
        (
            "g8_act_state_ovr_declared_refs_err",
            format!(r#"use feature "state"; {OVR}use feature "declared_refs"; my $x = 1; my $r = state \$x; print ref($r);"#),
        ),
        (
            "g8_ovr_all_three_features_assign_err",
            format!(r#"{OVR}use feature "state", "declared_refs", "refaliasing"; sub state {{ "S:${{$_[0]}}" }} my $x = 1; my $y = 2; print state \$x = \$y;"#),
        ),
        (
            "g8_ovr_state_declrefs_no_refalias_assign_err",
            format!(r#"{OVR}use feature "state", "declared_refs"; sub state {{ "S:${{$_[0]}}" }} my $x = 1; my $y = 2; print state \$x = \$y;"#),
        ),
        (
            "g8_ovr_post_use_sub_state_ref_err",
            format!(r#"{OVR}use feature "state"; my $x = 5; my $r = state \$x; print $r; sub state {{ "P:${{$_[0]}}" }}"#),
        ),
        (
            "g8_ovr_unary_proto_state_assign_with_refalias_err",
            format!(r#"use feature "refaliasing"; no warnings "experimental"; {OVR}use feature "state", "declared_refs"; sub state ($) {{ "S:${{$_[0]}}" }} my $x = 1; my $y = 2; print state \$x = \$y;"#),
        ),
        (
            "g9_ovr_fc_empty_hash_deref_err",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} print fc //i %{{}};"#),
        ),
        (
            "g9_act_fc_block_hash_deref_err",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } local $_ = "a"; my $h = { a => 1 }; print fc //i %{ my $t = $h; $t };"#.to_owned(),
        ),
        (
            "g9_act_fc_hash_kv_slice_err",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } local $_ = "a"; my $h = { a => 1 }; print fc //i %{$h}{"a"};"#.to_owned(),
        ),
        (
            "g9_ovr_fc_star_1_0_5_err",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} print fc //i *1_0.5;"#),
        ),
        (
            "g9_ovr_fc_star_1_0_err",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} print fc //i *1_0;"#),
        ),
        (
            "g9_ovr_fc_star_0X10_err",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} print fc //i *0X10;"#),
        ),
        (
            "g9_ovr_fc_star_0x1a_err",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} print fc //i *0x1a;"#),
        ),
        (
            "g9_ovr_fc_star_0b10_err",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} print fc //i *0b10;"#),
        ),
        (
            "g9_ovr_fc_star_077_err",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} print fc //i *077;"#),
        ),
        (
            "g9_ovr_fc_block_hash_arrow_err",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} my $h = {{ a => 1 }}; print fc //i %{{$h}}->{{"a"}};"#),
        ),
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(&bad), b"", Some(4096));
        assert_ne!(r.exit_code, 0, "expected error for {label}: stdout={}", r.stdout);
        assert!(
            !r.stderr.contains('\0')
                && !r.stderr.contains("fc_proto0_dual")
                && !r.stderr.contains("state_no_declrefs")
                && !r.stderr.contains("state_bad_var")
                && !r.stderr.contains("state_declref")
                && !r.stderr.contains("use_mod_ver"),
            "internal sentinel leaked in stderr for {label}: {:?}",
            r.stderr
        );
    }
}

/// Regression coverage for `SE-04` and `PT-01`:
/// - Runtime `%^H` checks for `declared_refs` and `refaliasing` under `use v5.26;` / `use feature ":all"` / `use experimental "declared_refs"`.
/// - Overridden `state \$x++` / `state \$x--` / `state \$x ** 2` / `state \++$x` / `state (\$x++, \$y--)` / `state Foo \$x++`.
/// - `fc //i %{}` postfix handling, `fc //i *0x<underscores>`, and `fc //i *1.` trailing-dot precedence.
/// - Active `fc / 2 <op> /a/ -1` across low-precedence operators (`or`, `and`, `xor`, `,`, `=>`, `..`, `...`).
/// - `use constant [ver] qw(...)` and bareword feature-keyword constants (`fc, 12`, `state, 12`, `say, 12`).
#[test]
fn final_closure_v18_r4_g11_to_g15_v526_declref_op_fc_const() {
    const OVR: &str = r#"BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; } "#;

    for (label, code, expected) in [
        (
            "g11_v526_act_refalias_ok",
            r#"use v5.26; use feature "declared_refs", "refaliasing"; no warnings "experimental"; my $y = 42; state \$x = \$y; print $x;"#.to_owned(),
            "42",
        ),
        (
            "g11_feat_all_refalias_ok",
            r#"use feature ":all"; no warnings "experimental"; my $y = 7; state \$x = \$y; print $x;"#.to_owned(),
            "7",
        ),
        (
            "g11_exp_declared_refs_enables_refaliasing",
            r#"use experimental 0.01 "declared_refs"; use feature "state"; my $y = 5; state \$x = \$y; print $x;"#.to_owned(),
            "5",
        ),
        (
            "g11_versioned_use_feature_fc_and_state",
            "use feature 1.00\n  \"fc\";\nuse feature 1.00 \"state\";\nsub f { state $c = 0; ++$c }\nprint fc(\"ABC\"), \":\", f(), f();".to_owned(),
            "abc:12",
        ),
        (
            "g12_ovr_state_ref_postinc_postdec",
            format!(r#"{OVR}use feature "state", "declared_refs"; sub state ($) {{ ${{$_[0]}} }} my $x = 9; my $a = state \$x++; my $b = state \$x--; print "$a:$b:$x";"#),
            "9:10:9",
        ),
        (
            "g12_ovr_state_ref_pow_preinc_predec",
            format!(r#"{OVR}use feature "state", "declared_refs"; sub state ($) {{ ${{$_[0]}} }} my $x = 3; my $p = state \$x ** 2; my $q = state \++$x; my $r = state \--$x; print "$p:$q:$r:$x";"#),
            "9:4:3:3",
        ),
        (
            "g12_ovr_state_foo_ref_postinc_pow_preinc",
            format!(r#"{OVR}use feature "state"; package Foo {{ sub state {{ join(":", $_[0], ${{$_[1]}}, @_[2..$#_]) }} }} my $x = 3; my $a = state Foo \$x++, "Z"; my $b = state Foo \$x ** 2; my $c = state Foo \++$x; print "$a|$b|$c|$x";"#),
            "Foo:3:Z|Foo:16|Foo:5|5",
        ),
        (
            "g12_ovr_state_list_ref_postinc_postdec",
            format!(r#"{OVR}use feature "state", "declared_refs"; sub state {{ join(",", map {{ $$_ }} @_) }} my ($x, $y) = (3, 4); my $r = state (\$x++, \$y--); print "$r:$x:$y";"#),
            "3,4:4:3",
        ),
        (
            "g12_ovr_state_ref_expr_neg_idx",
            format!(r#"{OVR}use feature "state", "declared_refs"; sub state ($) {{ ${{$_[0]}} }} my $x = 3; my @a = (7, 8); print join(":", state \($x + 1), state \-$x, state \$a[1]);"#),
            "4:-3:8",
        ),
        (
            "g13_ovr_fc_star_0x_underscores",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} print +(fc //i *0x1_0), "|", +(fc //i *0x0_10), "|", +(fc //i *0x10_);"#),
            "I:*main::0*main::0*main::0*main::0*main::0*main::0*main::0*main::0*main::0*main::0|I:*main::0*main::0*main::0*main::0*main::0*main::0*main::0*main::0|I:*main::0*main::0*main::0*main::0*main::0*main::0*main::0*main::0*main::0*main::0",
        ),
        (
            "g13_ovr_fc_star_trailing_dot_ops",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} my %h = (a => 1); print join("|", +(fc //i *1. + 2), +(fc //i *1. + 2 + 3), +(fc //i *1. * 2), +(fc //i *1. * 2 * 3), +(fc //i *1. - 2), +(fc //i *1. % h), +(fc //i *1.e2), +(fc //i *1.e2 * 2));"#),
            "I:*main::12|I:3|I:*main::1*main::2|I:*main::10|I:*main::1-2|I:*main::11|I:*main::1e2|I:*main::10",
        ),
        (
            "g14_act_fc_slash_low_ops",
            r#"use feature "fc"; sub fc () { 12 } local $_ = "a"; print join("|", (fc / 2 or /a/ -1), (fc / 2 and /a/ -1), (fc / 2 xor /a/ -1), join(":", fc / 2, /a/ -1), join(":", fc / 2, /a/ -1, "T"), join(",", fc / 2 => /a/ -1), join(",", fc / 2 .. /a/ + 2), join(",", fc / 2 ... /a/ + 2));"#.to_owned(),
            "0|0|0|0|0:T|0|0|0",
        ),
        (
            "g14_ovr_fc_slash_low_ops",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ 12 }} local $_ = "a"; print join("|", (fc / 2 or /a/ -1), (fc / 2 and /a/ -1), (fc / 2 xor /a/ -1), join(":", fc / 2, /a/ -1), join(":", fc / 2, /a/ -1, "T"), join(",", fc / 2 => /a/ -1));"#),
            "6|0|1|6:0|6:0:T|6,0",
        ),
        (
            "g15_use_constant_qw_and_versioned_ml",
            format!("{OVR}use constant qw(FOO 42);\nuse constant 1.03\n  qw(BAR 7);\nuse constant 1.03\n  qw(fc 12);\nuse feature \"fc\";\nprint join(\":\", FOO, BAR, fc / 2);"),
            "42:7:6",
        ),
        (
            "g15_use_constant_bareword_keyword_commas",
            "use constant fc, 12;\nuse constant 1.03\n  state, 34;\nuse constant say, 56;\nprint join(\":\", fc, state, say);".to_owned(),
            "12:34:56",
        ),
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(&code), b"", Some(4096));
        assert_eq!(r.exit_code, 0, "failed {label}: stderr={}", r.stderr);
        assert_eq!(r.stdout, expected, "stdout mismatch for {label}");
        assert!(
            !r.stderr.contains("Declaring references is experimental"),
            "unexpected experimental warning for {label}: {:?}",
            r.stderr
        );
    }

    for (label, bad) in [
        (
            "g11_v526_ovr_declared_refs_scalar_err",
            format!(r#"use v5.26; {OVR}use feature "declared_refs"; my $x = 1; my $r = state \$x; print ref($r);"#),
        ),
        (
            "g11_v526_ovr_declared_refs_list_err",
            format!(r#"use v5.26; {OVR}use feature "declared_refs"; my ($x, $y) = (1, 2); my @r = (state \$x, state \$y); print scalar(@r);"#),
        ),
        (
            "g11_v526_ovr_refaliasing_err",
            format!(r#"use v5.26; use feature "declared_refs"; {OVR}use feature "refaliasing"; my $y = 42; state \$x = \$y; print $x;"#),
        ),
        (
            "g11_my_ovr_refaliasing_err",
            format!(r#"use feature "declared_refs"; {OVR}use feature "refaliasing"; my $x = 1; my \$r = \$x; print $r;"#),
        ),
        (
            "g11_ovr_state_proto0_ref_err",
            format!(r#"{OVR}use feature "state"; sub state () {{ 99 }} my $x = 7; my $r = \state \$x; print $$r;"#),
        ),
        (
            "g12_act_state_ref_postinc_err",
            r#"use feature "state", "declared_refs"; my $x = 9; my $r = state \$x++; print "$r:$x";"#.to_owned(),
        ),
        (
            "g12_act_state_foo_ref_postinc_err",
            r#"use feature "state"; package Foo { sub state { "F" } } my $x = 9; my $r = state Foo \$x++; print "$r:$x";"#.to_owned(),
        ),
        (
            "g12_act_state_ref_pow_err",
            r#"use feature "state", "declared_refs"; my $x = 3; print state \$x ** 2;"#.to_owned(),
        ),
        (
            "g12_act_state_ref_preinc_err",
            r#"use feature "state", "declared_refs"; my $x = 9; my $r = state \++$x; print "$r:$x";"#.to_owned(),
        ),
        (
            "g12_act_state_list_ref_postinc_err",
            r#"use feature "state", "declared_refs"; my ($x, $y) = (3, 4); my $r = state (\$x++, \$y--); print "$r:$x:$y";"#.to_owned(),
        ),
        (
            "g13_act_fc_empty_hash_brace_err",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } local $_ = "a"; print fc //i %{}{"a"};"#.to_owned(),
        ),
        (
            "g13_act_fc_empty_hash_brack_err",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } local $_ = "a"; print fc //i %{}[0];"#.to_owned(),
        ),
        (
            "g13_act_fc_empty_hash_arrow_err",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } local $_ = "a"; print fc //i %{}->{k};"#.to_owned(),
        ),
        (
            "g13_act_fc_empty_hash_postderef_err",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } local $_ = "a"; print fc //i %{}->%*;"#.to_owned(),
        ),
        (
            "g13_ovr_fc_star_0x_leading_underscore_err",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} print fc //i *0x_10;"#),
        ),
        (
            "g15_act_feature_fc_constant_comma_err",
            r#"use feature "fc"; use constant fc, 12; print fc;"#.to_owned(),
        ),
        (
            "g15_act_feature_state_constant_comma_err",
            r#"use feature "state"; use constant state, 12; print state;"#.to_owned(),
        ),
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(&bad), b"", Some(4096));
        assert_ne!(r.exit_code, 0, "expected error for {label}: stdout={}", r.stdout);
        assert!(
            !r.stderr.contains('\0')
                && !r.stderr.contains("fc_proto0_dual")
                && !r.stderr.contains("state_no_declrefs")
                && !r.stderr.contains("state_bad_var")
                && !r.stderr.contains("state_bad_ref")
                && !r.stderr.contains("state_declref")
                && !r.stderr.contains("use_mod_ver"),
            "internal sentinel leaked in stderr for {label}: {:?}",
            r.stderr
        );
    }
}

/// Regression test for SE-04 and PT-01 covering V18 R5 G16-G19:
/// statement-level dual-mode `fc /` precedence, call args, and modifiers;
/// `use constant` keyword rejection, overridden feature keys, and `{qw(...)}`/`+qw(...)`;
/// `fc //i` trailing-dot `*1. <term>`, `*0x0b`/`*0x0x`, and `%{$h}{a}{b}`;
/// and overridden `state \$x = \$y` lvalue assignment with `refaliasing`.
#[test]
fn final_closure_v18_r5_g16_to_g19_fc_stmt_const_star_lval() {
    const OVR: &str = r#"BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; } "#;

    for (label, code, expected) in [
        (
            "g16_ovr_assign_or_and_xor_comma_fat",
            format!(
                r#"{OVR}use feature "fc"; sub fc () {{ 0 }} local $_ = "a"; my $a = fc / 2 or /a/ + 5; print "a=$a";"#
            ),
            "a=0",
        ),
        (
            "g16_ovr_assign_and_xor_comma_fat_12",
            format!(
                r#"{OVR}use feature "fc"; sub fc () {{ 12 }} local $_ = "a"; my $a = fc / 2 and /a/ + 99; my $b = fc / 2 xor /a/ + 99; my $c = fc / 2, /a/ + 99; my $d = fc / 2 => /a/ + 99; print "$a|$b|$c|$d";"#
            ),
            "6|6|6|6",
        ),
        (
            "g16_act_assign_or_and_xor_comma_fat",
            r#"use feature "fc"; sub fc () { 12 } local $_ = "a"; my $a = fc / 2 or /a/ + 5; my $b = fc / 2 and /a/ + 99; my $c = fc / 2 xor /a/ + 99; print "$a|$b|$c";"#.to_owned(),
            "0|0|0",
        ),
        (
            "g16_ovr_f_proto2_comma_and_fat",
            format!(
                r#"{OVR}use feature "fc"; sub fc () {{ 12 }} sub f ($$) {{ "$_[0]|$_[1]" }} local $_ = "a"; print f(fc / 2, /a/ -1), "/", f(fc / 2 => /a/ -1);"#
            ),
            "6|0/6|0",
        ),
        (
            "g16_act_stmt_modifiers_if_unless_while_until",
            r#"use feature "fc"; sub fc () { 12 } local $_ = "a"; print fc / 2 if /a/ -1; print "|"; print fc / 2 unless /a/ -1; print "|"; print fc / 2 while /a/ -1; print "|"; print fc / 2 until /a/ -1;"#.to_owned(),
            "0|0|0|0",
        ),
        (
            "g16_ovr_stmt_modifiers_if_unless_assign",
            format!(
                r#"{OVR}use feature "fc"; sub fc () {{ 12 }} local $_ = "a"; print fc / 2 if /a/ -1; print "|"; print fc / 2 unless /a/ -1; my $x = 9; $x = fc / 2 if /a/ -1; print "|$x";"#
            ),
            "|6|9",
        ),
        (
            "g16_closure_and_my_list_dual",
            format!(
                r#"{OVR}use feature "fc"; sub fc () {{ 12 }} local $_ = "a"; my $x = fc / 2 and /a/ + 99; my $cb = sub {{ $x }}; my ($p, $q) = (fc / 2, /a/ -1); print $cb->(), ":$p:$q";"#
            ),
            "6:6:0",
        ),
        (
            "g17_ovr_feat_before_use_constant_comma_and_hash",
            format!(
                r#"{OVR}use feature "fc", "state", "say"; use constant fc, 12; use constant state, 34; use constant say, 56; print join(":", fc / 2, state, say);"#
            ),
            "6:34:56",
        ),
        (
            "g17_ovr_hash_fc_state_say_before_and_after",
            format!(
                r#"{OVR}use constant {{ fc, 12, state, 34 }}; use feature "fc", "state", "say"; use constant {{ say, 56 }}; print join(":", fc / 2, state, say);"#
            ),
            "6:34:56",
        ),
        (
            "g17_use_constant_hash_qw_and_plus_qw",
            format!(
                "{OVR}use constant {{ qw(FOO 42 BAR 99) }};\nuse constant 1.03 {{ qw(fc 12) }};\nuse constant +qw(BAZ 7);\nuse feature \"fc\";\nprint join(\":\", FOO, BAR, BAZ, fc / 2);"
            ),
            "42:99:7:6",
        ),
        (
            "g17_use_constant_plus_qw_fc_and_fat_keywords",
            format!(
                "{OVR}use constant 1.03 +qw(fc 12);\nuse constant {{ if => 5, or => 6 }};\nuse feature \"fc\";\nprint join(\":\", fc / 2, main::if(), main::or());"
            ),
            "6:5:6",
        ),
        (
            "g18_ovr_fc_star1dot_terms_and_amp",
            format!(
                r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} sub f {{ "F" }} my @a = (7, 8); print join("|", +(fc //i *1. !0), +(fc //i *1. (1 + 2)), +(fc //i *1. f()), +(fc //i *1. @a), +(fc //i *1. &f));"#
            ),
            "I:*main::11|I:*main::13|I:*main::1F|I:*main::12|I:*main::1F",
        ),
        (
            "g18_ovr_and_act_fc_star0x_bin_hex",
            format!(
                r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} print join("|", +(fc //i *0x0b10), +(fc //i *0x0b_10), length(+(fc //i *0x0x10)), length(+(fc //i *0x0x_10)), length(+(fc //i *0x0X10)), length(+(fc //i *0x0xFF)));"#
            ),
            "I:*main::0*main::0|I:*main::0*main::0|130|130|130|2042",
        ),
        (
            "g18_act_fc_star0x_bin_hex_and_amp3",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } local $_ = "a"; print join("|", +(fc //i *0x0b10), +(fc //i *0x0x10), +(fc //i *0x0_x10), +(fc //i *1. & 3));"#.to_owned(),
            "2832|0000000000|0000000000|1",
        ),
        (
            "g18_ovr_fc_star0x_0_x10",
            format!(
                r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} local $_ = "a"; print fc //i *0x0_x10;"#
            ),
            "I:",
        ),
        (
            "g18_ovr_pct_brace_arrow_valid",
            format!(
                r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} my $h = {{ a => {{ b => 9 }} }}; print fc //i %{{$h}}{{a}}->{{b}};"#
            ),
            "I:9",
        ),
        (
            "g19_ovr_lval_state_ref_with_refaliasing",
            format!(
                r#"{OVR}use feature "state", "declared_refs", "refaliasing"; my $slot = 0; sub state ($) :lvalue {{ $slot }} my $x = 1; my $y = 42; state \$x = \$y; print $$slot;"#
            ),
            "42",
        ),
        (
            "g19_ovr_lval_state_ref_split_features",
            format!(
                r#"use feature "declared_refs"; {OVR}use feature "state", "refaliasing"; my $slot = 0; sub state ($) :lvalue {{ $slot }} my $x = 1; my $y = 42; state \$x = \$y; print $$slot;"#
            ),
            "42",
        ),
        (
            "g16_state_init_sync_and_g17_not_x_print_plusqw_and_g19_list_lval",
            format!(
                r#"use feature "state", "declared_refs", "refaliasing"; {OVR}use feature "fc"; sub fc () {{ 12 }} local $_ = "a"; state $sa = fc / 2 and /a/ + 99; use constant not => 1; use constant x, 2; use constant print => 3; use constant +qw(BAZ 7), 8; my $slot = 0; sub state ($) :lvalue {{ $slot }} my ($x, $y, $a, $b) = (1, 2, 10, 20); state (\$x, \$y) = (\$a, \$b); print join("|", $sa, main::not(), x, main::print(), BAZ, $x);"#
            ),
            "6|1|2|3|7|8|10",
        ),
        (
            "g16_eval_ovr_fc_div_and_act_fc_regex",
            format!(
                r#"{OVR}use feature "fc"; sub fc () {{ 12 }} local $_ = "a"; my $r1 = eval q{{ fc / 2 or /a/ + 5 }}; my $r2 = eval q{{ fc / 2 }}; print "$r1:$r2";"#
            ),
            "6:6",
        ),
        (
            "g16_eval_act_fc_regex",
            r#"use feature "fc"; sub fc () { 12 } local $_ = "a"; my $r = eval q{ fc / 2 or /a/ + 5 }; print "r=$r";"#.to_owned(),
            "r=0",
        ),
        (
            "g17_const_pos_qw_print_does_not_shadow_core_print",
            r#"use constant +qw(print 77); print "hi:", main::print();"#.to_owned(),
            "hi:77",
        ),
        (
            "g16_eval_pkg_isolation_and_proto_shadowing",
            r#"sub bar () { 10 } sub fc ($) { 99 } sub baz () { 12 } package Foo; sub bar ($) { $_[0] + 1 } sub fc () { 12 } my $a = eval q{ bar 5 }; my $b = eval q{ fc / 2 }; my $c = eval q{ baz / 2 }; print "$a|$b|$c";"#.to_owned(),
            "6|6|0",
        ),
        (
            "g18_star_1dot_derefs_and_sigils",
            format!(
                r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} my $x = 5; my $r = \$x; my $ar = [1, 2]; my $hr = {{ a => 99, b => 2 }}; my $gr = \*main::z; my @a = (1, 2, 3); print join("|", +(fc //i *1. ${{\$x}}), +(fc //i *1. $$r), +(fc //i *1. @{{[1, 2]}}), +(fc //i *1. @$ar), +(fc //i *1. %{{$hr}}), +(fc //i *1. *{{$gr}}), +(fc //i *1. *{{$gr, $gr}}), +(fc //i *1. %{{$hr, $hr}}), +(fc //i *1. %{{$hr}}{{a}}), +(fc //i *1. *{{$gr}}{{NAME}}), +(fc //i *1. $#a), +(fc //i *1. v65.66));"#
            ),
            "I:*main::15|I:*main::15|I:*main::12|I:*main::12|I:*main::12|I:*main::1*main::z|I:*main::1*main::z|I:*main::12|I:*main::199|I:*main::1z|I:*main::12|I:*main::1AB",
        ),
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(&code), b"", Some(4096));
        assert_eq!(r.exit_code, 0, "failed {label}: stderr={}", r.stderr);
        assert_eq!(r.stdout, expected, "stdout mismatch for {label}");
    }

    for (label, bad) in [
        (
            "g16_act_f_proto2_comma_err",
            r#"use feature "fc"; sub fc () { 12 } sub f ($$) { "$_[0]|$_[1]" } local $_ = "a"; print f(fc / 2, /a/ -1);"#.to_owned(),
        ),
        (
            "g17_const_kw_my_err",
            r#"use constant my, 12; print "ok";"#.to_owned(),
        ),
        (
            "g17_const_kw_if_err",
            r#"use constant if, 12; print "ok";"#.to_owned(),
        ),
        (
            "g17_const_ver_my_err",
            r#"use constant 1.03 my, 12; print "ok";"#.to_owned(),
        ),
        (
            "g17_const_paren_my_err",
            r#"use constant (my, 12); print "ok";"#.to_owned(),
        ),
        (
            "g17_const_undef_err",
            r#"use constant undef, 12; print "ok";"#.to_owned(),
        ),
        (
            "g17_const_hash_if_err",
            r#"use constant { if, 12 }; print "ok";"#.to_owned(),
        ),
        (
            "g17_act_feature_say_const_err",
            r#"use feature "say"; use constant say, 12; print say;"#.to_owned(),
        ),
        (
            "g17_act_v516_fc_const_err",
            r#"use v5.16; use constant fc, 12; print fc;"#.to_owned(),
        ),
        (
            "g17_act_v510_state_const_err",
            r#"use v5.10; use constant state, 12; print state;"#.to_owned(),
        ),
        (
            "g18_act_star1dot_paren_err",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } local $_ = "a"; print fc //i *1. (1 + 2);"#.to_owned(),
        ),
        (
            "g18_act_star0x_0X10_err",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } local $_ = "a"; print fc //i *0x0X10;"#.to_owned(),
        ),
        (
            "g18_ovr_star0x_0_X10_err",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} local $_ = "a"; print fc //i *0x0_X10;"#),
        ),
        (
            "g18_act_star0x_0_X10_err",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } local $_ = "a"; print fc //i *0x0_X10;"#.to_owned(),
        ),
        (
            "g18_ovr_pct_brace_nested_err",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} my $h = {{ a => {{ b => 9 }} }}; print fc //i %{{$h}}{{a}}{{b}};"#),
        ),
        (
            "g18_ovr_pct_brace_nested_arr_err",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} my $h = {{ a => [9] }}; print fc //i %{{$h}}{{a}}[0];"#),
        ),
        (
            "g19_act_state_no_refaliasing_err",
            format!(r#"use feature "state", "declared_refs"; {OVR}use feature "refaliasing"; my $slot = 0; sub state ($) :lvalue {{ $slot }} my $x = 1; my $y = 42; state \$x = \$y; print $x;"#),
        ),
        (
            "g19_act_paren_state_no_refaliasing_err",
            format!(r#"use feature "state", "declared_refs"; {OVR}use feature "refaliasing"; my $y = 42; \(state $x) = \$y; print $x;"#),
        ),
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(&bad), b"", Some(4096));
        assert_ne!(r.exit_code, 0, "expected error for {label}: stdout={}", r.stdout);
        assert!(
            !r.stderr.contains('\0')
                && !r.stderr.contains("fc_proto0_dual")
                && !r.stderr.contains("fc_stmt_dual")
                && !r.stderr.contains("const_feat_key")
                && !r.stderr.contains("state_no_declrefs")
                && !r.stderr.contains("state_bad_var")
                && !r.stderr.contains("state_bad_ref")
                && !r.stderr.contains("state_declref")
                && !r.stderr.contains("use_mod_ver"),
            "internal sentinel leaked in stderr for {label}: {:?}",
            r.stderr
        );
    }
}

/// PT-01, PT-02, PT-03, SE-04: fc_stmt_dual nested blocks/state vars/string eval/control headers,
/// `use constant` strict-subs and pre-declared feature subs, and `fc //i` `*1.`/`*0x0x...` parity.
#[test]
fn final_closure_v19_r1_g24_to_g26_fc_blocks_state_const_strict_star1dot_hex() {
    const OVR: &str = r#"BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; } "#;

    for (label, code, expected) in [
        // G24(1): `no feature "fc"` inside blocks must not be broken by outer stmt scan
        (
            "g24_sub_no_fc",
            r#"use feature "fc"; sub fc () { 12 } my $f = sub { no feature "fc"; fc / 2 }; print $f->();"#.to_owned(),
            "6",
        ),
        (
            "g24_do_no_fc",
            r#"use feature "fc"; sub fc () { 12 } my $x = do { no feature "fc"; fc / 2 }; print $x;"#.to_owned(),
            "6",
        ),
        (
            "g24_eval_block_no_fc",
            r#"use feature "fc"; sub fc () { 12 } my $x = eval { no feature "fc"; fc / 2 }; print $x;"#.to_owned(),
            "6",
        ),
        (
            "g24_map_no_fc",
            r#"use feature "fc"; sub fc () { 12 } my @a = map { no feature "fc"; fc / 2 } (1); print "@a";"#.to_owned(),
            "6",
        ),
        (
            "g24_hash_act",
            r#"use feature "fc"; sub fc () { 12 } local $_ = "a"; my $h = { a => fc / 2, b => /a/ + 5 }; print "$h->{a}|", ($h->{b} // "");"#.to_owned(),
            "0|",
        ),
        (
            "g24_hash_ovr",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ 12 }} local $_ = "a"; my $h = {{ a => fc / 2, b => /a/ + 5 }}; print "$h->{{a}}|$h->{{b}}";"#),
            "6|6",
        ),
        // G24(2): `state` scalar and array persistence across repeated calls
        (
            "g24_state_scalar_act",
            r#"use feature "fc", "state"; sub fc () { 12 } sub f { local $_ = "a"; state $x = (fc / 2, /a/ + 10); ++$x } print f(), ",", f();"#.to_owned(),
            "1,2",
        ),
        (
            "g24_state_array_act",
            r#"use feature "fc", "state"; sub fc () { 12 } sub f { local $_ = "a"; state @a = (fc / 2, /a/ + 10); push @a, 9; scalar @a } print f(), ",", f();"#.to_owned(),
            "2,3",
        ),
        (
            "g24_state_scalar_ovr",
            format!(r#"use feature "state"; {OVR}use feature "fc"; sub fc () {{ 12 }} sub f {{ local $_ = "a"; state $x = (fc / 2, /a/ + 10); ++$x }} print f(), ",", f();"#),
            "12,13",
        ),
        // G24(3): string eval inheriting `feature "fc"` with inner `no feature "fc"`
        (
            "g24_eval_str_no_fc",
            r#"use feature "fc"; sub fc () { 12 } eval q{ no feature "fc"; print fc / 2; }; die $@ if $@;"#.to_owned(),
            "6",
        ),
        (
            "g24_eval_str_mixed_fc",
            r#"use feature "fc"; sub fc () { 12 } eval q{ { no feature "fc"; print fc / 2, "|"; } local $_ = "a"; print fc / 2 or /a/ + 5; }; die $@ if $@;"#.to_owned(),
            "6|0",
        ),
        // G24(4): `if` / `for` control headers with bare `fc /`
        (
            "g24_if_act",
            r#"use feature "fc"; sub fc () { 0 } local $_ = "a"; my $x = 9; if (my $y = fc / 2 or /a/ + 5) { print "y=$y"; }"#.to_owned(),
            "",
        ),
        (
            "g24_if_ovr",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ 0 }} local $_ = "a"; my $x = 9; if (my $y = fc / 2 or /a/ + 5) {{ print "y=$y"; }}"#),
            "y=0",
        ),
        (
            "g24_if_my_scope_ovr",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ 12 }} local $_ = "a"; if (my $y = fc / 2) {{ print "in=$y|"; }} print "out=", ($y // "U");"#),
            "in=6|out=U",
        ),
        (
            "g24_if_my_shadow_ovr",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ 12 }} my $y = 99; local $_ = "a"; if (my $y = fc / 2) {{ print "in=$y|"; }} print "out=$y";"#),
            "in=6|out=99",
        ),
        (
            "g24_for_act",
            r#"use feature "fc"; sub fc () { 12 } local $_ = "a"; my @out; for my $v (fc / 2, /a/ + 3) { push @out, $v } print join("|", @out);"#.to_owned(),
            "0",
        ),
        (
            "g24_for_ovr",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ 12 }} local $_ = "a"; my @out; for my $v (fc / 2, /a/ + 3) {{ push @out, $v }} print join("|", @out);"#),
            "6|4",
        ),
        // G25(1)-(2): `use constant` with active feature value and pre-declared feature subs
        (
            "g25_val_act_strict",
            r#"use strict; use feature "fc"; local $_ = "AB"; use constant FOO => fc, 12; print join("|", FOO);"#.to_owned(),
            "|12",
        ),
        (
            "g25_predecl_fc_ovr",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ "BAR" }} use constant fc, 12; print BAR;"#),
            "12",
        ),
        (
            "g25_predecl_fc_ovr_strict",
            format!(r#"{OVR}use strict; use feature "fc"; sub fc () {{ "BAR" }} use constant fc, 12; print BAR;"#),
            "12",
        ),
        (
            "g25_predecl_say_ovr",
            format!(r#"{OVR}use feature "say"; sub say () {{ "FOO" }} use constant say, 12; print FOO;"#),
            "12",
        ),
        (
            "g25_predecl_state_ovr",
            format!(r#"{OVR}use feature "state"; sub state () {{ "MYKEY" }} use constant state, 12; print MYKEY;"#),
            "12",
        ),
        (
            "g25_predecl_fc_hash_ovr",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ "BAR" }} use constant {{ fc, 12 }}; print BAR;"#),
            "12",
        ),
        (
            "g25_val_nocomma_fc_ovr",
            format!(r#"{OVR}use feature "fc"; use constant FOO => fc; print FOO;"#),
            "fc",
        ),
        (
            "g25_val_nocomma_say_ovr",
            format!(r#"{OVR}use feature "say"; use constant FOO => say; print FOO;"#),
            "say",
        ),
        (
            "g25_val_nocomma_state_ovr",
            format!(r#"{OVR}use feature "state"; use constant FOO => state; print FOO;"#),
            "state",
        ),
        (
            "g25_dyn_bar_in_begin",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ "BAR" }} use constant fc, 12; BEGIN {{ my $x = BAR; print "$x|"; }} print BAR;"#),
            "12|12",
        ),
        (
            "g25_predecl_say_nofeat",
            r#"use strict; sub say () { "MYK" } use constant say, 12; print MYK;"#.to_owned(),
            "12",
        ),
        (
            "g25_predecl_say_hash_nofeat",
            r#"use strict; sub say () { "MYK" } use constant { say, 12 }; print MYK;"#.to_owned(),
            "12",
        ),
        (
            "g26_act_0x0x0b10_no_sub_i",
            r#"use feature "fc"; sub fc () { 12 } local $_ = "a"; print fc //i *0x0x0b10;"#.to_owned(),
            "00",
        ),
        (
            "g26_act_0x0_x0x10_no_sub_i",
            r#"use feature "fc"; sub fc () { 12 } local $_ = "a"; print fc //i *0x0_x0x10;"#.to_owned(),
            "0000000000000000",
        ),
        // G26(1): `*1.` followed by `++`/`--`, `/a/`, `/a/ + 2`, `//`, `// 9`
        (
            "g26_ovr_plusplus",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} my $n = 4; print fc //i *1. ++$n;"#),
            "I:*main::15",
        ),
        (
            "g26_ovr_minusminus",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} my $n = 4; print fc //i *1. --$n;"#),
            "I:*main::13",
        ),
        (
            "g26_ovr_slash",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} local $_ = "a"; print fc //i *1. /a/;"#),
            "I:*main::11",
        ),
        (
            "g26_ovr_slash_i",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} local $_ = "A"; print fc //i *1. /a/i;"#),
            "I:*main::11",
        ),
        (
            "g26_ovr_slash_plus",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} local $_ = "a"; print fc //i *1. /a/ + 2;"#),
            "I:2",
        ),
        (
            "g26_ovr_slashslash_only",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} local $_ = "a"; print fc //i *1. //;"#),
            "I:*main::11",
        ),
        (
            "g26_act_slashslash_9",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } local $_ = "a"; print fc //i *1. // 9;"#.to_owned(),
            "1",
        ),
        // G26(2): `*1.` followed by `%$h{a}`, `%$a[1]`, `&{$cr}`, `&$cr`
        (
            "g26_ovr_pct_h_a",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} my $h = {{ a => 7 }}; print fc //i *1. %$h{{a}};"#),
            "I:*main::17",
        ),
        (
            "g26_act_pct_h_a",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } local $_ = "a"; my %h = (a => 7); print fc //i *1. %$h{a};"#.to_owned(),
            "1",
        ),
        (
            "g26_ovr_pct_a_1",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} my $a = [10, 20]; print fc //i *1. %$a[1];"#),
            "I:*main::120",
        ),
        (
            "g26_ovr_pct_h_multi",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} my $h = {{ a => 7, b => 8 }}; print fc //i *1. %$h{{a,b}};"#),
            "I:*main::18",
        ),
        (
            "g26_act_pct_h_a_b",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } local $_ = "a"; my %h = (a => { b => 7 }); print fc //i *1. %$h{a}{b};"#.to_owned(),
            "1",
        ),
        (
            "g26_ovr_amp_brace_cr",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} my $cr = sub {{ "Z" }}; print fc //i *1. &{{$cr}};"#),
            "I:*main::1Z",
        ),
        (
            "g26_ovr_amp_scalar_cr",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} my $cr = sub {{ "Z" }}; print fc //i *1. &$cr;"#),
            "I:*main::1Z",
        ),
        // G26(3): `*0x0x...` / `*0x0_x...` binary/hex repeat counts
        (
            "g26_act_0x0x0b10",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } local $_ = "a"; print fc //i *0x0x0b10;"#.to_owned(),
            "00",
        ),
        (
            "g26_act_0x0x0B10",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } local $_ = "a"; print fc //i *0x0x0B10;"#.to_owned(),
            "00",
        ),
        (
            "g26_act_0x0x0b1_0",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } local $_ = "a"; print fc //i *0x0x0b1_0;"#.to_owned(),
            "00",
        ),
        (
            "g26_act_0x0x0x10",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } local $_ = "a"; print fc //i *0x0x0x10;"#.to_owned(),
            "0000000000000000",
        ),
        (
            "g26_ovr_0x0x0x10",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} print fc //i *0x0x0x10;"#),
            "I:",
        ),
        (
            "g26_act_0x0x0X10",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } local $_ = "a"; print fc //i *0x0x0X10;"#.to_owned(),
            "0000000000000000",
        ),
        (
            "g26_act_0x0_x0b10",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } local $_ = "a"; print fc //i *0x0_x0b10;"#.to_owned(),
            "00",
        ),
        (
            "g26_ovr_0x0_x0b10",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} print fc //i *0x0_x0b10;"#),
            "I:",
        ),
        (
            "g26_act_0x0_x0x10",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } local $_ = "a"; print fc //i *0x0_x0x10;"#.to_owned(),
            "0000000000000000",
        ),
        (
            "g26_ovr_0x0_x0x10",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} print fc //i *0x0_x0x10;"#),
            "I:",
        ),
        (
            "g26_act_0x0_x2",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } local $_ = "a"; print fc //i *0x0_x2;"#.to_owned(),
            "00",
        ),
        (
            "g26_ovr_0x0_x2",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} print fc //i *0x0_x2;"#),
            "I:",
        ),
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(&code), b"", Some(4096));
        assert_eq!(r.exit_code, 0, "expected rc=0 for {label}: stderr={}", r.stderr);
        assert_eq!(r.stdout, expected, "stdout mismatch for {label}: stderr={}", r.stderr);
    }

    for (label, bad) in [
        // G25(1): `use strict "subs"` must reject bareword fc/state/say before `,`
        ("g25_strict_fc_comma", r#"use strict; use constant fc, 12; print fc;"#.to_owned()),
        ("g25_strict_state_comma", r#"use strict; use constant state, 12; print state;"#.to_owned()),
        ("g25_strict_say_comma", r#"use strict; use constant say, 12; print say;"#.to_owned()),
        (
            "g25_ovr_strict_fc_comma",
            format!(r#"{OVR}use strict; use feature "fc"; use constant fc, 12; print fc;"#),
        ),
        (
            "g25_strict_val_fc_comma",
            r#"use strict; use constant FOO => fc, 12; print FOO;"#.to_owned(),
        ),
        (
            "g25_ovr_strict_hash_val_fc",
            format!(r#"{OVR}use strict; use feature "fc"; use constant {{ FOO => fc, BAR => 2 }}; print FOO, "|", BAR;"#),
        ),
        // G25(2): active feature still overrides pre-declared sub
        (
            "g25_act_predecl_fc_err",
            r#"use feature "fc"; sub fc () { "BAR" } use constant fc, 12; print BAR;"#.to_owned(),
        ),
        (
            "g25_act_predecl_say_err",
            r#"use feature "say"; sub say () { "FOO" } use constant say, 12; print FOO;"#.to_owned(),
        ),
        (
            "g25_act_predecl_state_err",
            r#"use feature "state"; sub state () { "MYKEY" } use constant state, 12; print MYKEY;"#.to_owned(),
        ),
        // G26 negative parity cases
        (
            "g26_act_plusplus_err",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } local $_ = "a"; my $n = 4; print fc //i *1. ++$n;"#.to_owned(),
        ),
        (
            "g26_act_slash_only_err",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } local $_ = "a"; print fc //i *1. /a/;"#.to_owned(),
        ),
        (
            "g26_act_slash_plus_div0",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } local $_ = "a"; print fc //i *1. /a/ + 2;"#.to_owned(),
        ),
        (
            "g26_act_slashslash_only_err",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } local $_ = "a"; print fc //i *1. //;"#.to_owned(),
        ),
        (
            "g26_ovr_slashslash_9_err",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} local $_ = "a"; print fc //i *1. // 9;"#),
        ),
        (
            "g26_ovr_pct_h_nested_err",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} my $h = {{ a => {{ b => 7 }} }}; print fc //i *1. %$h{{a}}{{b}};"#),
        ),
        (
            "g26_ovr_0x0x0X10_err",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} print fc //i *0x0x0X10;"#),
        ),
        (
            "g26_no_sub_i_ovr_inc_err",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ 12 }} my $n = 4; print fc //i *1. ++$n;"#),
        ),
        (
            "g26_no_sub_i_ovr_bhslice_err",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ 12 }} my $h = {{ a => 7 }}; print fc //i *1. %{{$h}}{{a}};"#),
        ),
        (
            "g26_no_sub_i_ovr_m_a_err",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ 12 }} local $_ = "a"; print fc //i *1. m/a/;"#),
        ),
        (
            "g26_no_sub_i_ovr_aslice_err",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ 12 }} my $a = [7]; print fc //i *1. @$a[0];"#),
        ),
        (
            "g26_no_sub_i_ovr_sref_err",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ 12 }} my $v = 7; my $sr = \$v; print fc //i *1. $$sr;"#),
        ),
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(&bad), b"", Some(4096));
        assert_ne!(r.exit_code, 0, "expected error for {label}: stdout={}", r.stdout);
        assert!(
            !r.stderr.contains('\0')
                && !r.stderr.contains("fc_proto0_dual")
                && !r.stderr.contains("fc_stmt_dual")
                && !r.stderr.contains("const_feat_key")
                && !r.stderr.contains("const_feat_call"),
            "internal sentinel leaked in stderr for {label}: {:?}",
            r.stderr
        );
    }
}

/// Parity coverage for mixed `no feature "fc"` blocks inside `fc_stmt_dual`,
/// argument-taking pre-declared `fc`/`say` in `use constant`, `fc //i *1.`
/// slash/deref/call/subscript tails, and `x<num>` repeat literal validation
/// (PT-01, PT-02, PT-03, SE-04).
#[test]
fn final_closure_v19_r2_g27_to_g31_fc_mix_const_args_star1dot_xrep() {
    const OVR: &str = r#"BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; } "#;
    const ACT_FC: &str = r#"use feature "fc"; sub fc () { undef } sub i { 2 } "#;
    const OVR_FC: &str = r#"BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; } use feature "fc"; sub fc () { undef } sub i { "I:@_" } "#;

    for (label, code, expected) in [
        // G27: mixed inner `no feature "fc"` block + outer `fc /`
        (
            "g27_do_mix_act",
            r#"use feature "fc"; sub fc () { 12 } local $_ = "a"; my $x = do { no feature "fc"; fc / 2 } + fc / 2 or /a/ + 5; print $x;"#.to_owned(),
            "6",
        ),
        (
            "g27_do_mix_ovr",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ 12 }} local $_ = "a"; my $x = do {{ no feature "fc"; fc / 2 }} + fc / 2 or /a/ + 5; print $x;"#),
            "12",
        ),
        (
            "g27_hash_mix_act",
            r#"use feature "fc"; sub fc () { 12 } local $_ = "a"; my $h = { a => do { no feature "fc"; fc / 2 }, b => fc / 2, c => /a/ + 5 }; print "$h->{a}|$h->{b}|", ($h->{c}//"");"#.to_owned(),
            "6|0|",
        ),
        (
            "g27_hash_mix_ovr",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ 12 }} local $_ = "a"; my $h = {{ a => do {{ no feature "fc"; fc / 2 }}, b => fc / 2, c => /a/ + 5 }}; print "$h->{{a}}|$h->{{b}}|", ($h->{{c}}//"");"#),
            "6|6|6",
        ),
        // G28: argument-taking pre-declared sub fc($)/say($) in use constant
        (
            "g28_fc_ovr_proto",
            format!(r#"{OVR}use feature "fc"; sub fc ($) {{ "K_$_[0]" }} use constant fc "X", 12; print K_X;"#),
            "12",
        ),
        (
            "g28_say_ovr_proto",
            format!(r#"{OVR}use feature "say"; sub say ($) {{ "K_$_[0]" }} use constant say "X", 12; print K_X;"#),
            "12",
        ),
        (
            "g28_fc_act_proto",
            r#"use feature "fc"; sub fc ($) { "K_$_[0]" } use constant fc "X", 12; print x;"#.to_owned(),
            "12",
        ),
        (
            "g28_fc_act_val",
            r#"use feature "fc"; sub fc ($) { "K_$_[0]" } use constant K => fc "X"; print K;"#.to_owned(),
            "x",
        ),
        (
            "g28_fc_ovr_val",
            format!(r#"{OVR}use feature "fc"; sub fc ($) {{ "K_$_[0]" }} use constant K => fc "X"; print K;"#),
            "K_X",
        ),
        (
            "g28_fc_nofeat",
            r#"sub fc ($) { "K_$_[0]" } use constant fc "X", 12; print K_X;"#.to_owned(),
            "12",
        ),
        (
            "g28_say_nofeat",
            r#"sub say ($) { "K_$_[0]" } use constant say "X", 12; print K_X;"#.to_owned(),
            "12",
        ),
        (
            "g28_fc_act_paren",
            r#"use feature "fc"; sub fc ($) { "K_$_[0]" } use constant fc("X"), 12; print x;"#.to_owned(),
            "12",
        ),
        (
            "g28_fc_ovr_paren",
            format!(r#"{OVR}use feature "fc"; sub fc ($) {{ "K_$_[0]" }} use constant fc("X"), 12; print K_X;"#),
            "12",
        ),
        (
            "g28_fc_act_noproto",
            r#"use feature "fc"; sub fc { "K_$_[0]" } use constant fc "X", 12; print x;"#.to_owned(),
            "12",
        ),
        (
            "g28_fc_ovr_noproto",
            format!(r#"{OVR}use feature "fc"; sub fc {{ "K_$_[0]" }} use constant fc "X", 12; print defined(K_X) ? K_X : "U";"#),
            "U",
        ),
        (
            "g28_fc_0proto_with_arg_act",
            r#"use feature "fc"; sub fc () { "K0" } use constant fc "X", 12; print x;"#.to_owned(),
            "12",
        ),
        (
            "g28_fc_0proto_paren_val_act",
            r#"use feature "fc","say"; sub fc () { "SUB:" . (@_ ? $_[0] : "") } use constant K => fc("X"); print K;"#.to_owned(),
            "x",
        ),
        (
            "g28_say_0proto_paren_val_act",
            r#"use feature "fc","say"; sub say () { "SAY:" . join(",", @_) } use constant S => say("hi"); print S;"#.to_owned(),
            "hi\n1",
        ),
        (
            "g28_fc_opt_proto_hashref_act",
            r#"use feature "fc","say"; sub fc ($;$) { "SUB:" . join(",", @_) } use constant { K => fc "X", M => 12 }; print K, "|", M;"#.to_owned(),
            "x|12",
        ),
        (
            "g28_fc_noproto_hashref_act",
            r#"use feature "fc"; sub fc { "S:" . join(",", @_) } use constant { K => fc "X", M => 12 }; print K, "|", M;"#.to_owned(),
            "x|12",
        ),
        (
            "g28_print_x_fh_strict",
            r#"use strict; print x; print "OK";"#.to_owned(),
            "OK",
        ),
        (
            "g31_chained_x2x3",
            r#"print "a" x2x3;"#.to_owned(),
            "aaaaaa",
        ),
        (
            "g31_chained_star0x0x0x10",
            r#"my $r = *0x0x0x10; print defined($r) ? "[$r]" : "U";"#.to_owned(),
            "[]",
        ),
        (
            "g31_chained_star0x0x0x1_0",
            r#"my $r = *0x0x0x1_0; print defined($r) ? "[$r]" : "U";"#.to_owned(),
            "[]",
        ),
        (
            "g29_act_ss_i_plus2",
            format!(r#"{ACT_FC}local $_ = "a"; print fc //i *1. //i + 2;"#),
            "1",
        ),
        (
            "g29_act_ss_i_mul4",
            format!(r#"{ACT_FC}local $_ = "a"; print fc //i *1. //i * 4;"#),
            "1",
        ),
        (
            "g29_act_s2s_i_mul4",
            format!(r#"{ACT_FC}local $_ = "2"; print fc //i *1. /2/i * 4;"#),
            "0.25",
        ),
        (
            "g29_act_s2s_1plus1",
            format!(r#"{ACT_FC}local $_ = "a"; print fc //i *1. /1+1/ + 1;"#),
            "2",
        ),
        (
            "g29_ovr_ss_slash2",
            format!(r#"{OVR_FC}local $_ = "a"; print fc //i *1. // / 2;"#),
            "I:*main::10.5",
        ),
        // G29: fc //i *1. Slash/SlashSlash term starters and variable/sub-flag parity
        (
            "g29_ovr_ss_i",
            format!(r#"{OVR_FC}local $_ = "a"; print fc //i *1. //i;"#),
            "I:*main::11",
        ),
        (
            "g29_act_ss_i",
            format!(r#"{ACT_FC}local $_ = "a"; print fc //i *1. //i;"#),
            "1",
        ),
        (
            "g29_ovr_ss_plus2",
            format!(r#"{OVR_FC}local $_ = "a"; print fc //i *1. // + 2;"#),
            "I:2",
        ),
        (
            "g29_act_ss_plus2",
            format!(r#"{ACT_FC}local $_ = "a"; print fc //i *1. // + 2;"#),
            "1",
        ),
        (
            "g29_ovr_ss_mul4",
            format!(r#"{OVR_FC}local $_ = "a"; print fc //i *1. // * 4;"#),
            "I:*main::14",
        ),
        (
            "g29_act_ss_mul4",
            format!(r#"{ACT_FC}local $_ = "a"; print fc //i *1. // * 4;"#),
            "1",
        ),
        (
            "g29_ovr_ss_dot",
            format!(r#"{OVR_FC}local $_ = "a"; print fc //i *1. // . "Z";"#),
            "I:*main::11Z",
        ),
        (
            "g29_ovr_s2s_mul4",
            format!(r#"{OVR_FC}local $_ = "2"; print fc //i *1. /2/ * 4;"#),
            "I:*main::14",
        ),
        (
            "g29_ovr_s2s_div4",
            format!(r#"{OVR_FC}local $_ = "2"; print fc //i *1. /2/ / 4;"#),
            "I:*main::10.25",
        ),
        (
            "g29_ovr_s2s_dot",
            format!(r#"{OVR_FC}local $_ = "2"; print fc //i *1. /2/ . "Z";"#),
            "I:*main::11Z",
        ),
        (
            "g29_ovr_s2s_mod4",
            format!(r#"{OVR_FC}local $_ = "2"; print fc //i *1. /2/ % 4;"#),
            "I:*main::11",
        ),
        (
            "g29_ovr_s2s_x3",
            format!(r#"{OVR_FC}local $_ = "2"; print fc //i *1. /2/ x 3;"#),
            "I:*main::1111",
        ),
        (
            "g29_ovr_s2s_pow2",
            format!(r#"{OVR_FC}local $_ = "2"; print fc //i *1. /2/ ** 2;"#),
            "I:*main::11",
        ),
        (
            "g29_act_var_p",
            format!(r#"{ACT_FC}my $p = 2; local $_ = "a"; print fc //i *1. /$p/ + 1;"#),
            "0.5",
        ),
        (
            "g29_ovr_var_p",
            format!(r#"{OVR_FC}my $p = 2; local $_ = "2"; print fc //i *1. /$p/ + 1;"#),
            "I:1",
        ),
        (
            "g29_act_i_noproto",
            format!(r#"{ACT_FC}local $_ = "a"; print fc //i *1. /2/i + 1;"#),
            "0.25",
        ),
        (
            "g29_act_i_0proto",
            r#"use feature "fc"; sub fc () { undef } sub i () { 2 } local $_ = "a"; print fc //i *1. /2/i + 1;"#.to_owned(),
            "1.25",
        ),
        (
            "g29_act_i_1proto",
            r#"use feature "fc"; sub fc () { undef } sub i ($) { $_[0] + 1 } local $_ = "a"; print fc //i *1. /2/i + 1;"#.to_owned(),
            "0.25",
        ),
        // G30: deref/subscript/coderef-call parity after *1.
        (
            "g30_ovr_h_arrow",
            format!(r#"{OVR_FC}my $h = {{ a => {{ b => 7 }} }}; print fc //i *1. %$h{{a}}->{{b}};"#),
            "I:*main::17",
        ),
        (
            "g30_ovr_h_multi_arrow",
            format!(r#"{OVR_FC}my $h = {{ a => {{ b => 7 }}, c => {{ b => 9 }} }}; print fc //i *1. %$h{{a,c}}->{{b}};"#),
            "I:*main::19",
        ),
        (
            "g30_ovr_cr_brace",
            format!(r#"{OVR_FC}my $cr = sub {{ "Z:@_" }}; print fc //i *1. &{{$cr}}(1,2);"#),
            "I:*main::1Z:1 2",
        ),
        (
            "g30_ovr_cr_var",
            format!(r#"{OVR_FC}my $cr = sub {{ "Z:@_" }}; print fc //i *1. &$cr(1,2);"#),
            "I:*main::1Z:1 2",
        ),
        (
            "g30_ovr_gr_name",
            format!(r#"{OVR_FC}my $gr = \*main::z; print fc //i *1. *$gr{{NAME}};"#),
            "I:*main::1z",
        ),
        (
            "g30_act_gr_name",
            format!(r#"{ACT_FC}my $gr = \*main::z; our %gr = (NAME => 5); print fc //i *1. *$gr{{NAME}};"#),
            "5",
        ),
        (
            "g30_act_gr_arr",
            format!(r#"{ACT_FC}my $gr = \*main::z; our @gr = (5); print fc //i *1. *$gr[0];"#),
            "5",
        ),
        // G31: valid x-repeat forms and active *0x0x0x_10/*0x0x0xa/*0x0x0x1a
        ("g31_x1_5", r#"print "a" x1.5;"#.to_owned(), "a"),
        ("g31_x1e_plus1", r#"print "a" x1e+1;"#.to_owned(), "aaaaaaaaaa"),
        ("g31_x1e_minus1", r#"print "a" x1e-1;"#.to_owned(), ""),
        ("g31_x0x1p_plus2", r#"print "a" x0x1p+2;"#.to_owned(), "aaaa"),
        ("g31_x0x1p2", r#"print "a" x0x1p2;"#.to_owned(), "aaaa"),
        ("g31_x0x1_fp_plus2", r#"print "a" x0x1.fp+2;"#.to_owned(), "aaaaaaa"),
        (
            "g31_act_0x0x0x_10",
            format!(r#"{ACT_FC}print fc //i *0x0x0x_10;"#),
            "0000000000000000",
        ),
        (
            "g31_act_0x0x0xa",
            format!(r#"{ACT_FC}print fc //i *0x0x0xa;"#),
            "0000000000",
        ),
        (
            "g31_act_0x0x0x1a",
            format!(r#"{ACT_FC}print fc //i *0x0x0x1a;"#),
            "00000000000000000000000000",
        ),
        (
            "g31_act_0x0x0b_10",
            format!(r#"{ACT_FC}print fc //i *0x0x0b_10;"#),
            "00",
        ),
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(&code), b"", Some(4096));
        assert_eq!(r.exit_code, 0, "expected exit 0 for {label}: stderr={}", r.stderr);
        assert_eq!(r.stdout, expected, "stdout mismatch for {label}");
    }

    for (label, bad) in [
        (
            "g28_say_act_proto_err",
            r#"use feature "say"; sub say ($) { "K_$_[0]" } use constant say "X", 12; print "DONE";"#.to_owned(),
        ),
        (
            "g29_act_ss_dot_err",
            format!(r#"{ACT_FC}local $_ = "a"; print fc //i *1. // . "Z";"#),
        ),
        (
            "g29_act_s2s_mul4_err",
            format!(r#"{ACT_FC}local $_ = "2"; print fc //i *1. /2/ * 4;"#),
        ),
        (
            "g29_act_s2s_div4_err",
            format!(r#"{ACT_FC}local $_ = "2"; print fc //i *1. /2/ / 4;"#),
        ),
        (
            "g29_act_s2s_dot_err",
            format!(r#"{ACT_FC}local $_ = "2"; print fc //i *1. /2/ . "Z";"#),
        ),
        (
            "g29_act_s2s_mod4_err",
            format!(r#"{ACT_FC}local $_ = "2"; print fc //i *1. /2/ % 4;"#),
        ),
        (
            "g29_act_s2s_x3_err",
            format!(r#"{ACT_FC}local $_ = "2"; print fc //i *1. /2/ x 3;"#),
        ),
        (
            "g29_act_s2s_pow2_err",
            format!(r#"{ACT_FC}local $_ = "2"; print fc //i *1. /2/ ** 2;"#),
        ),
        (
            "g30_act_h_arrow_err",
            format!(r#"{ACT_FC}my $h = {{ a => {{ b => 7 }} }}; print fc //i *1. %$h{{a}}->{{b}};"#),
        ),
        (
            "g30_act_cr_brace_err",
            format!(r#"{ACT_FC}my $cr = sub {{ 5 }}; print fc //i *1. &{{$cr}}(1,2);"#),
        ),
        (
            "g30_act_cr_var_err",
            format!(r#"{ACT_FC}my $cr = sub {{ 5 }}; print fc //i *1. &$cr(1,2);"#),
        ),
        (
            "g30_ovr_gr_arr_err",
            format!(r#"{OVR_FC}my $gr = \*main::z; our @gr = (5); print fc //i *1. *$gr[0];"#),
        ),
        (
            "g30_act_gr_brace_arr_err",
            format!(r#"{ACT_FC}my $gr = \*main::z; print fc //i *1. *{{$gr}}[0];"#),
        ),
        ("g31_x1a_err", r#"print "a" x1a;"#.to_owned()),
        ("g31_x2foo_err", r#"print "a" x2foo;"#.to_owned()),
        ("g31_x2_foo_err", r#"print "a" x2_foo;"#.to_owned()),
        ("g31_x0x1g_err", r#"print "a" x0x1g;"#.to_owned()),
        ("g31_x0b12_err", r#"print "a" x0b12;"#.to_owned()),
        ("g31_x018_err", r#"print "a" x018;"#.to_owned()),
        (
            "g31_ovr_0x0x0x_10_err",
            format!(r#"{OVR_FC}print fc //i *0x0x0x_10;"#),
        ),
        (
            "g31_ovr_0x0x0xa_err",
            format!(r#"{OVR_FC}print fc //i *0x0x0xa;"#),
        ),
        (
            "g31_ovr_0x0x0x1a_err",
            format!(r#"{OVR_FC}print fc //i *0x0x0x1a;"#),
        ),
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(&bad), b"", Some(4096));
        assert_ne!(r.exit_code, 0, "expected error for {label}: stdout={}", r.stdout);
        assert!(
            !r.stderr.contains('\0')
                && !r.stderr.contains("fc_proto0_dual")
                && !r.stderr.contains("fc_stmt_dual")
                && !r.stderr.contains("const_feat_key")
                && !r.stderr.contains("const_feat_call"),
            "internal sentinel leaked in stderr for {label}: {:?}",
            r.stderr
        );
    }
}

/// Parity coverage for `use constant` feature binary operators/arity/list-context/state,
/// `fc //i *1.` Slash/SlashSlash low-precedence and flagged-sub division tails,
/// `&` coderef/sub `@_` inheritance and arrow deref chains, and `0o`/exponent-chained/`*0x0x0a`
/// repeat literals (PT-01, PT-02, PT-03, SE-04).
#[test]
fn final_closure_v19_r3_g32_to_g35_const_ops_slash_amp_xrep() {
    const OVR: &str = r#"BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; } "#;
    const OVR_FC: &str = r#"BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; } use feature "fc"; sub fc () { undef } sub i { "I:@_" } "#;
    const ACT_FC: &str = r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } "#;

    for (label, code, expected) in [
        // G32: use constant fc/say/state binary ops, arity, list context, and no-feature
        (
            "g32_nofeat_fc_plus",
            r#"sub fc () { 10 } use constant K => fc + 1; print K;"#.to_owned(),
            "11",
        ),
        (
            "g32_nofeat_say_plus",
            r#"sub say () { 10 } use constant K => say + 1; print K;"#.to_owned(),
            "11",
        ),
        (
            "g32_nofeat_fc_div_dot",
            r#"sub fc () { 10 } use constant K => fc / 2; print K;"#.to_owned(),
            "5",
        ),
        (
            "g32_nofeat_state_unary",
            r#"sub state ($) { "K_$_[0]" } use constant state "X", 12; print K_X;"#.to_owned(),
            "12",
        ),
        (
            "g32_ovr_fc_plus_minus_div",
            format!(
                r#"{OVR}use feature "fc"; sub fc () {{ 10 }} use constant A => fc + 1; use constant B => fc - 1; use constant C => fc / 2; print join("|", A, B, C);"#
            ),
            "11|9|5",
        ),
        (
            "g32_act_fc_plus_minus",
            r#"use feature "fc"; sub fc () { 10 } use constant A => fc + 1; use constant B => fc - 1; print join("|", A, B);"#.to_owned(),
            "1|-1",
        ),
        (
            "g32_ovr_say_plus",
            format!(
                r#"{OVR}use feature "say"; sub say () {{ 10 }} use constant K => say + 1; print K;"#
            ),
            "11",
        ),
        (
            "g32_act_say_plus",
            r#"use feature "say"; sub say () { 10 } use constant K => say + 1; print K;"#.to_owned(),
            "1\n1",
        ),
        (
            "g32_ovr_fc_dot",
            format!(
                r#"{OVR}use feature "fc"; sub fc () {{ "K" }} use constant fc . "_1", 12; print K_1;"#
            ),
            "12",
        ),
        (
            "g32_act_fc_dot",
            r#"use feature "fc"; sub fc () { "K" } use constant fc . "_1", 12; print _1;"#.to_owned(),
            "12",
        ),
        (
            "g32_ovr_fc_2arg_paren",
            format!(
                r#"{OVR}use feature "fc"; sub fc ($$) {{ "$_[0]_$_[1]" }} use constant fc("X", "Y"), 12; print X_Y;"#
            ),
            "12",
        ),
        (
            "g32_act_fc_list_bare_and_paren",
            r#"use feature "fc"; sub fc ($) { "K_$_[0]" } use constant fc "X", "Y", 12; use constant fc("Z"), "W", 34; print join(",", x), "|", join(",", z);"#.to_owned(),
            "Y,12|W,34",
        ),
        (
            "g32_ovr_state_unary_and_paren",
            format!(
                r#"{OVR}use feature "state"; sub state ($) {{ "K_$_[0]" }} use constant state "X", 12; use constant state("Y"), 34; print K_X, "|", K_Y;"#
            ),
            "12|34",
        ),
        // G33: fc //i *1. SlashSlash and Slash low/mid precedence and flagged-sub division
        (
            "g33_ovr_ss_or_and_eq",
            format!(
                r#"{OVR_FC}local $_ = "a"; print join("|", +(fc //i *1. // || 5), +(fc //i *1. // && 5), +(fc //i *1. // == 1));"#
            ),
            "I:*main::11|I:5|I:",
        ),
        (
            "g33_ovr_ss_or_precedence",
            format!(
                r#"{OVR}use feature "fc"; sub fc () {{ 0 }} sub i {{ "I:@_" }} local $_ = "a"; print fc //i *1. // || 5;"#
            ),
            "0",
        ),
        (
            "g33_ovr_rx_or_and_eq",
            format!(
                r#"{OVR_FC}local $_ = "a"; print join("|", +(fc //i *1. /a/ || 5), +(fc //i *1. /b/ || 5), +(fc //i *1. /a/ && 5), +(fc //i *1. /a/ == 1));"#
            ),
            "I:*main::11|I:*main::1|I:5|I:",
        ),
        (
            "g33_ovr_rx_i_div4",
            format!(
                r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ 2 }} local $_ = "a"; print fc //i *1. /2/i / 4;"#
            ),
            "2",
        ),
        // G34: fc //i *1. & coderef/sub @_ inheritance and arrow deref chains
        (
            "g34_ovr_inherit_all",
            format!(
                r#"{OVR_FC}my $cr = sub {{ "Z:@_" }}; sub f {{ "F:@_" }} sub t {{ join("|", +(fc //i *1. &$cr), +(fc //i *1. &{{$cr}}), +(fc //i *1. &f)) }} print t(7,8);"#
            ),
            "I:*main::1Z:7 8|I:*main::1Z:7 8|I:*main::1F:7 8",
        ),
        (
            "g34_ovr_arrow_chains",
            format!(
                r#"{OVR_FC}my $cr = sub {{ my @o = @_; sub {{ "O:@o|I:@_" }} }}; sub f {{ sub {{ "FA:@_" }} }} sub g {{ "GP:@_" }} sub t {{ join(";", +(fc //i *1. &$cr->(1,2)), +(fc //i *1. &{{$cr}}->(3,4)), +(fc //i *1. &f->(5,6)), +(fc //i *1. &g(9))) }} print t(7,8);"#
            ),
            "I:*main::1O:7 8|I:1 2;I:*main::1O:7 8|I:3 4;I:*main::1FA:5 6;I:*main::1GP:9",
        ),
        (
            "g34_act_arrow_inner",
            format!(
                r#"{ACT_FC}my $cr = sub {{ sub {{ "INNER:@_" }} }}; print fc //i *1. &$cr->(1,2);"#
            ),
            "\x01",
        ),
        // G35: x-repeat 0o/0O, exp-chained repeat, octal dot, and *0x0x0a/08
        (
            "g35_x0o_and_exp_chains",
            r#"print join("|", "a" x0o10, "a" x0O10, "a" x0o10x2, "a" x1e1x2, "a" x0x1p1x2, "a" x01.5, "a" x0.5, "a" x00.5);"#.to_owned(),
            "aaaaaaaa|aaaaaaaa|aaaaaaaaaaaaaaaa|aaaaaaaaaaaaaaaaaaaa|aaaa|a5||5",
        ),
        (
            "g35_ovr_star0x0x_hex_and_exp",
            format!(
                r#"{OVR_FC}print join("|", length(+(fc //i *0x0x1e1x2)), length(+(fc //i *0x0x0a)), length(+(fc //i *0x0x0f)), length(+(fc //i *0x0x0_a)), length(+(fc //i *0x0x08)), length(+(fc //i *0x0x0ax2)));"#
            ),
            "7698|82|122|82|66|162",
        ),
        (
            "g35_act_star0x0x1e1x2",
            format!(r#"{ACT_FC}print length(fc //i *0x0x1e1x2);"#),
            "20",
        ),
        // Additional pre-flight differential coverage for G32-G35
        (
            "g32_preflight_nofeat_say_and_state_ops",
            r#"sub say () { 10 } sub state { 10 } use constant A => say / 2; use constant B => say == 10; use constant C => say || 5; use constant D => state || 5; print join("|", A, B, C, D);"#.to_owned(),
            "5|1|10|10",
        ),
        (
            "g32_preflight_act_fc_mul_mod_and_say_mul_comma",
            r#"use feature "fc", "say"; sub fc () { 10 } sub say () { 10 } use constant A => fc * 2; use constant B => fc % 3; use constant C => say * 2; print join("|", A, B, C);"#.to_owned(),
            "*main::2\n*main::2|0|1",
        ),
        (
            "g32_preflight_ovr_fc_say_state_ops_and_dyn_arr",
            format!(
                r#"{OVR}use strict; use feature "fc", "say", "state"; sub fc () {{ 10 }} sub say () {{ 10 }} sub state () {{ 10 }} use constant A => fc ** 2; use constant B => fc == 10; use constant C => fc || 5; use constant D => fc // 5; use constant E => say / 2; use constant F => say + 1, 2; use constant G => state == 10; use constant H => state || 5; print join("|", A, B, C, D, E, join(",", F), G, H);"#
            ),
            "100|1|10|10|5|11,2|1|10",
        ),
        (
            "g32_preflight_dyn_const_my_array_and_do_state",
            format!(
                r#"use v5.16; sub state () {{ 99 }} use constant K => do {{ state $x = 1; $x + 1 }}; print K;"#
            ),
            "2",
        ),
        (
            "g32_preflight_dyn_list_my_array",
            format!(
                r#"{OVR}use feature "fc"; use strict; sub fc ($) {{ $_[0] }} use constant fc "X", "Y", 12; my @a = X; print join("-", @a);"#
            ),
            "Y-12",
        ),
        (
            "g33_preflight_cmp_dor_tern_amp_unary_rxi",
            format!(
                r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i ($) {{ "I:@_" }} local $_ = "a"; print join("|", scalar(fc //i *1. // <=> 1), scalar(fc //i *1. /a/ <=> 1), scalar(fc //i *1. // // 5), scalar(fc //i *1. /a/ // 5), scalar(fc //i *1. // & 3));"#
            ),
            "-1|-1|I:*main::11|I:*main::11|0",
        ),
        (
            "g33_preflight_tern_and_unary_rxi_or",
            format!(
                r#"{OVR}use feature "fc"; sub fc () {{ 0 }} sub i {{ "" }} local $_ = "a"; print scalar(fc //i *1. // ? 1 : 2), "|", scalar(fc //i *1. /a/ ? 1 : 2);"#
            ),
            "0|0",
        ),
        (
            "g33_preflight_unary_rxi_or_and_eq",
            format!(
                r#"{OVR}use feature "fc"; sub fc () {{ 1 }} sub i ($) {{ 2 }} print join("|", scalar(fc //i *1. /2/i || 5), scalar(fc //i *1. /2/i && 5), scalar(fc //i *1. /2/i == 1));"#
            ),
            "1|1|1",
        ),
        (
            "g34_preflight_proto_bypass_and_cr_idx_ovr",
            format!(
                r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} sub f ($) {{ "P:@_" }} my $cr = sub {{ return ["CV"] }}; sub t {{ join("|", scalar(fc //i *1. &f(1,2)), scalar(fc //i *1. &f), scalar(fc //i *1. &$cr->[0])) }} print t(7,8);"#
            ),
            "I:*main::1P:1 2|I:*main::1P:7 8|I:*main::1CV",
        ),
        (
            "g35_preflight_act_star0x0x0o10",
            format!(r#"{ACT_FC}local $_ = "a"; print fc //i *0x0x0o10;"#),
            "00000000",
        ),
        (
            "g32_preflight_ovr_do_state_withsub",
            format!(
                r#"{OVR}use feature "state"; sub state {{ 99 }} use constant K => do {{ state $x = 1; $x + 1 }}; print K;"#
            ),
            "2",
        ),
        (
            "g32_preflight_ovr_say_dor",
            format!(
                r#"{OVR}use feature "say"; sub say () {{ 10 }} use constant K => say // 5; print K;"#
            ),
            "10",
        ),
        (
            "g33_preflight_act_ss_amp3",
            r#"use feature "fc"; sub fc () { undef } sub i { "" } print scalar(fc //i *1. // & 3);"#.to_owned(),
            "1",
        ),
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(&code), b"", Some(8192));
        assert_eq!(r.exit_code, 0, "expected exit 0 for {label}: stderr={}", r.stderr);
        assert_eq!(r.stdout, expected, "stdout mismatch for {label}");
    }

    for (label, bad) in [
        (
            "g32_act_fc_div_err",
            r#"use feature "fc"; sub fc () { 10 } use constant K => fc / 2; print K;"#.to_owned(),
        ),
        (
            "g32_act_fc_2arg_paren_err",
            r#"use feature "fc"; sub fc ($$) { "$_[0]_$_[1]" } use constant fc("X", "Y"), 12; print X_Y;"#.to_owned(),
        ),
        (
            "g32_act_state_unary_err",
            r#"use feature "state"; sub state ($) { "K_$_[0]" } use constant state "X", 12; print K_X;"#.to_owned(),
        ),
        (
            "g32_act_state_paren_err",
            r#"use feature "state"; sub state ($) { "K_$_[0]" } use constant state("X"), 12; print K_X;"#.to_owned(),
        ),
        (
            "g33_act_ss_or_err",
            format!(r#"{ACT_FC}local $_ = "a"; print fc //i *1. // || 5;"#),
        ),
        (
            "g33_act_ss_and_err",
            format!(r#"{ACT_FC}local $_ = "a"; print fc //i *1. // && 5;"#),
        ),
        (
            "g33_act_ss_eq_err",
            format!(r#"{ACT_FC}local $_ = "a"; print fc //i *1. // == 1;"#),
        ),
        (
            "g33_act_rx_or_err",
            format!(r#"{ACT_FC}local $_ = "a"; print fc //i *1. /a/ || 5;"#),
        ),
        (
            "g33_act_rx_eq_err",
            format!(r#"{ACT_FC}local $_ = "a"; print fc //i *1. /a/ == 1;"#),
        ),
        (
            "g33_act_rx_i_div4_err",
            r#"use feature "fc"; sub fc () { undef } sub i { 2 } local $_ = "a"; print fc //i *1. /2/i / 4;"#.to_owned(),
        ),
        (
            "g34_ovr_cr_arrow_nonref_err",
            format!(
                r#"{OVR_FC}my $cr = sub {{ "Z:@_" }}; print fc //i *1. &$cr->(1,2);"#
            ),
        ),
        ("g35_x08_dot_5_err", r#"print "a" x08.5;"#.to_owned()),
        (
            "g35_act_star0x0x0a_err",
            format!(r#"{ACT_FC}print fc //i *0x0x0a;"#),
        ),
        (
            "g35_act_star0x0x08_err",
            format!(r#"{ACT_FC}print fc //i *0x0x08;"#),
        ),
        (
            "g32_preflight_act_fc_pow_err",
            r#"use feature "fc"; sub fc () { 10 } use constant K => fc ** 2; print K;"#.to_owned(),
        ),
        (
            "g32_preflight_act_fc_dor_err",
            r#"use feature "fc"; sub fc () { 10 } use constant K => fc // 5; print K;"#.to_owned(),
        ),
        (
            "g32_preflight_act_say_dor_err",
            r#"use feature "say"; sub say () { 10 } use constant K => say // 5; print K;"#.to_owned(),
        ),
        (
            "g32_preflight_v516_fc_dor_err",
            r#"use v5.16; sub fc () { 10 } use constant K => fc // 5; print K;"#.to_owned(),
        ),
        (
            "g32_preflight_v516_state_eq_err",
            r#"use v5.16; sub state () { 10 } use constant K => state == 10; print K;"#.to_owned(),
        ),
        (
            "g32_preflight_ovr_fc_2arg_0_err",
            format!(r#"{OVR}use feature "fc"; sub fc ($$) {{ join(":", @_) }} use constant K => fc; print K;"#),
        ),
        (
            "g32_preflight_ovr_do_state_nosub_err",
            format!(r#"{OVR}use feature "state"; use constant K => do {{ state $x = 1; $x + 1 }}; print K;"#),
        ),
        (
            "g34_preflight_act_fp_proto_err",
            r#"use feature "fc"; sub fc () { undef } sub i { "" } sub f ($) { "P:@_" } print scalar(fc //i *1. &f(1,2));"#.to_owned(),
        ),
        (
            "g34_preflight_act_cr_idx_err",
            r#"use feature "fc"; sub fc () { undef } sub i { "" } my $cr = sub { return ["CV"] }; print scalar(fc //i *1. &$cr->[0]);"#.to_owned(),
        ),
        (
            "g35_preflight_ovr_0o10_err",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ 1 }} sub i {{ "" }} print scalar(fc //i *0x0x0o10);"#),
        ),
        (
            "g35_preflight_ovr_0O10_err",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ 1 }} sub i {{ "" }} print scalar(fc //i *0x0x0O10);"#),
        ),
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(&bad), b"", Some(4096));
        assert_ne!(r.exit_code, 0, "expected error for {label}: stdout={}", r.stdout);
        assert!(
            !r.stderr.contains('\0')
                && !r.stderr.contains("fc_proto0_dual")
                && !r.stderr.contains("fc_stmt_dual")
                && !r.stderr.contains("const_feat_key")
                && !r.stderr.contains("const_feat_call"),
            "internal sentinel leaked in stderr for {label}: {:?}",
            r.stderr
        );
    }
}

/// PT-01, PT-02, PT-03, SE-04: `use constant` feature operator precedence/regex/term-starters,
/// `fc //i *1.` Slash/SlashSlash/match/`&` binary-op tails, `fc_hex_tail`/hex-float/exp-underscore
/// lexer parity, and `BEGIN` overridden `use feature "state"` dispatch.
#[test]
fn final_closure_v19_r4_g36_to_g39_const_ops_slash_amp_begin_state() {
    const OVR: &str = r#"BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; } "#;

    for (label, code, expected) in [
        // G36: use constant fc/say/state operator precedence, regexes, and term-starters
        (
            "g36_say_act_mul_add",
            r#"use feature "say"; sub say () { 10 } use constant K => say * 2 + 1; print join(",", K);"#.to_owned(),
            "1\n1",
        ),
        (
            "g36_say_ovr_mul_add",
            format!(r#"{OVR}use feature "say"; sub say () {{ 10 }} use constant K => say * 2 + 1; print join(",", K);"#),
            "21",
        ),
        (
            "g36_fc_act_mul_add",
            r#"use feature "fc"; sub fc () { 10 } use constant K => fc * 2 + 1; print join(",", K);"#.to_owned(),
            "1",
        ),
        (
            "g36_say_act_slash_i",
            r#"use feature "say"; sub say () { 10 } use constant K => say /2/i; print join(",", K);"#.to_owned(),
            "\n1",
        ),
        (
            "g36_say_act_hash_slash_i",
            r#"use feature "say"; sub say () { 10 } use constant { K => say /2/i }; print join(",", K);"#.to_owned(),
            "\n1",
        ),
        (
            "g36_say_act_x2",
            r#"use feature "say"; sub say () { 10 } use constant K => say x 2; print join(",", K);"#.to_owned(),
            "",
        ),
        (
            "g36_say_act_nosub_x2",
            r#"use feature "say"; use constant K => say x 2; print join(",", K);"#.to_owned(),
            "",
        ),
        (
            "g36_fc_act_ss",
            r#"use feature "fc"; sub fc () { 10 } use constant K => fc //; print join(",", K);"#.to_owned(),
            "1",
        ),
        (
            "g36_say_act_ss",
            r#"use feature "say"; sub say () { 10 } use constant K => say //; print join(",", K);"#.to_owned(),
            "1\n1",
        ),
        (
            "g36_fc_ovr_div_div",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ 10 }} use constant K => fc / 2 / 5; print join(",", K);"#),
            "1",
        ),
        // G37: fc //i *1. Slash/SlashSlash/match/& binary-op tails
        (
            "g37_act_ss_mod2",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:$_[0]" } local $_ = "a"; print fc //i *1. // % 2;"#.to_owned(),
            "1",
        ),
        (
            "g37_ovr_ss_mod2",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} local $_ = "a"; print fc //i *1. // % 2;"#),
            "I:*main::11",
        ),
        (
            "g37_ovr_ss_match",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} local $_ = "a"; print fc //i *1. // =~ /1/;"#),
            "I:*main::11",
        ),
        (
            "g37_ovr_ss_notmatch",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} local $_ = "a"; print fc //i *1. // !~ /1/;"#),
            "I:*main::1",
        ),
        (
            "g37_ovr_pat_match",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} local $_ = "a"; print fc //i *1. /a/ =~ /1/;"#),
            "I:*main::11",
        ),
        (
            "g37_ovr_flagi_dor",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} local $_ = "a"; print fc //i *1. /2/i // 5;"#),
            "I:*main::1",
        ),
        (
            "g37_ovr_flagi_div_div",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} local $_ = "a"; print fc //i *1. /2/i / 4 / 2;"#),
            "I:*main::10",
        ),
        (
            "g37_ovr_flagm_div",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} local $_ = "a"; print fc //i *1. /2/m / 4;"#),
            "I:*main::10",
        ),
        (
            "g37_ovr_flags_div",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ 2 }} local $_ = "a"; print fc //i *1. /2/s / 4;"#),
            "2",
        ),
        (
            "g37_ovr_cr_add",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} my $cr = sub {{ 5 }}; print fc //i *1. &$cr + 1;"#),
            "I:1",
        ),
        (
            "g37_ovr_f_add",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} sub f {{ 5 }} print fc //i *1. &f + 1;"#),
            "I:1",
        ),
        (
            "g37_ovr_f_dot",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} sub f {{ "X" }} print fc //i *1. &f . "Y";"#),
            "I:*main::1XY",
        ),
        (
            "g37_ovr_f_mul",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} sub f {{ 5 }} print fc //i *1. &f * 2;"#),
            "I:*main::110",
        ),
        (
            "g37_ovr_f_mod",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} sub f {{ 5 }} print fc //i *1. &f % 2;"#),
            "I:*main::11",
        ),
        (
            "g37_ovr_f_div",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} sub f {{ 5 }} print fc //i *1. &f / 2;"#),
            "I:*main::12.5",
        ),
        (
            "g37_ovr_f_dor",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} sub f {{ 5 }} print fc //i *1. &f // 5;"#),
            "I:*main::15",
        ),
        (
            "g37_ovr_f_match",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} sub f {{ 5 }} print fc //i *1. &f =~ /5/;"#),
            "I:*main::11",
        ),
        (
            "g37_ovr_cr_match",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} my $cr = sub {{ 5 }}; print fc //i *1. &$cr =~ /5/;"#),
            "I:*main::11",
        ),
        (
            "g37_act_f_mul",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } sub f { 5 } print fc //i *1. &f * 2;"#.to_owned(),
            "1",
        ),
        (
            "g37_act_f_match",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } sub f { 5 } print fc //i *1. &f =~ /5/;"#.to_owned(),
            "1",
        ),
        // G38: *0x0x0ap1 hex float & x1e+_1 decimal exponent underscore
        (
            "g38_ovr_hexfloat_p1",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} print fc //i *0x0x0ap1;"#),
            "I:*main::0*main::0*main::0*main::0*main::0*main::0*main::0*main::0*main::0*main::0*main::0*main::0*main::0*main::0*main::0*main::0*main::0*main::0*main::0*main::0",
        ),
        (
            "g38_exp_plus_us",
            r#"print "a" x1e+_1;"#.to_owned(),
            "aaaaaaaaaa",
        ),
        (
            "g38_exp_us",
            r#"print "a" x1e_1;"#.to_owned(),
            "aaaaaaaaaa",
        ),
        // G39: BEGIN overridden & inner use feature "state"
        (
            "g39_begin_print_state1",
            format!(r#"{OVR}use feature "state"; sub state {{ "S:@_" }} BEGIN {{ print state 1; }}"#),
            "S:1",
        ),
        (
            "g39_begin_my_r_state1",
            format!(r#"{OVR}use feature "state"; sub state {{ "S:@_" }} BEGIN {{ my $r = state 1; print $r; }}"#),
            "S:1",
        ),
        (
            "g39_begin_state_empty",
            format!(r#"{OVR}use feature "state"; sub state {{ "S:@_" }} BEGIN {{ print state(); }}"#),
            "S:",
        ),
        (
            "g39_begin_inner_use_state",
            r#"BEGIN { use feature "state"; my $r = (state $x = 7); print $r; }"#.to_owned(),
            "7",
        ),
        (
            "g39_begin_ovr_inner_use_state",
            format!(r#"{OVR}sub state {{ "S:@_" }} BEGIN {{ use feature "state"; my $r = (state $x = 7); print $r; }}"#),
            "S:7",
        ),
        (
            "g39_begin_ovr_outer_inner_use_state",
            format!(r#"{OVR}use feature "state"; sub state {{ "S:@_" }} BEGIN {{ use feature "state"; my $r = (state $x = 7); print $r; }}"#),
            "S:7",
        ),
        (
            "g39_begin_ovr_use_fc",
            format!(r#"{OVR}sub fc {{ "FC:@_" }} BEGIN {{ use feature "fc"; print fc "A"; }}"#),
            "FC:A",
        ),
        (
            "g39_begin_ovr_outer_fc",
            format!(r#"{OVR}use feature "fc"; sub fc {{ "FC:@_" }} BEGIN {{ print fc "A"; }}"#),
            "FC:A",
        ),
        (
            "g39_begin_ovr_use_say",
            format!(r#"{OVR}sub say {{ "SAY:@_" }} BEGIN {{ use feature "say"; print say "A"; }}"#),
            "SAY:A",
        ),
        (
            "g39_begin_ovr_helper_fc",
            format!(r#"{OVR}use feature "fc"; sub fc {{ "FC:@_" }} sub helper {{ print fc "A"; }} BEGIN {{ helper(); }}"#),
            "FC:A",
        ),
        (
            "g39_begin_ovr_anon_fc",
            format!(r#"{OVR}use feature "fc"; sub fc {{ "FC:@_" }} BEGIN {{ my $f = sub {{ print fc "A"; }}; $f->(); }}"#),
            "FC:A",
        ),
        (
            "g39_begin_ovr_integer",
            r#"BEGIN { $INC{"integer.pm"} = 1; *integer::import = sub {}; } BEGIN { use integer; print 5 / 2; }"#.to_owned(),
            "2.5",
        ),
        (
            "g39_begin_ovr_bytes",
            r#"BEGIN { $INC{"bytes.pm"} = 1; *bytes::import = sub {}; } BEGIN { use bytes; print length("\x{100}"); }"#.to_owned(),
            "1",
        ),
        (
            "g39_closure_state_ovr_begin",
            format!(r#"{OVR}use feature "state"; sub state {{ "S:@_" }} my $x = 99; BEGIN {{ my $f = sub {{ my $r = (state $x = 7); "$r|$x" }}; print $f->(); }}"#),
            "S:7|7",
        ),
        (
            "g39_closure_state_ovr_main",
            format!(r#"{OVR}use feature "state"; sub state {{ "S:@_" }} my $x = 99; my $f = sub {{ my $r = (state $x = 7); "$r|$x" }}; print $f->();"#),
            "S:7|7",
        ),
        (
            "g37_ovr_f_spaceship",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} sub f {{ 5 }} print fc //i *1. &f <=> 6;"#),
            "I:-1",
        ),
        (
            "g37_act_f_nmatch_bool_bitand",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } sub f { 5 } print fc //i *1. &f !~ /5/;"#.to_owned(),
            "0",
        ),
        (
            "g37_ovr_f_div_div",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} sub f {{ 10 }} print fc //i *1. &f / 2 / 2;"#),
            "I:*main::12.5",
        ),
        (
            "g37_act_f_rx",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } sub f { 10 } print fc //i *1. &f /2/;"#.to_owned(),
            "0",
        ),
        (
            "g37_ovr_f_proto1_div",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} sub f ($) {{ $_[0] }} print fc //i *1. &f / 2;"#),
            "I:*main::10",
        ),
        (
            "g37_ovr_f_proto1_div_div",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} sub f ($) {{ $_[0] }} print fc //i *1. &f / 2 / 3;"#),
            "I:*main::10",
        ),
        (
            "g39_closure_state_nested_outer",
            format!(r#"{OVR}use feature "state"; sub state {{ "S:@_" }} my $x = 99; my $f = sub {{ my $r = (state $x = 7); my $g = sub {{ "$r|$x" }}; $g->() }}; print $f->();"#),
            "S:7|7",
        ),
        (
            "g39_closure_state_nested_3lvl",
            format!(r#"{OVR}use feature "state"; sub state {{ "S:@_" }} my $x = 99; my $f = sub {{ my $m = sub {{ my $r = (state $x = 7); my $g = sub {{ "$r|$x" }}; $g->() . "|$x" }}; $m->() }}; print $f->();"#),
            "S:7|7|7",
        ),
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(&code), b"", Some(4096));
        assert_eq!(
            r.exit_code, 0,
            "expected exit 0 for {label}: stderr={}",
            r.stderr
        );
        assert_eq!(r.stdout, expected, "stdout mismatch for {label}");
    }

    for (label, bad) in [
        (
            "g36_fc_act_amp3_err",
            r#"use feature "fc"; sub fc () { 10 } use constant K => fc & 3; print K;"#.to_owned(),
        ),
        (
            "g36_fc_act_hash_amp3_err",
            r#"use feature "fc"; sub fc () { 10 } use constant { K => fc & 3 }; print K;"#.to_owned(),
        ),
        (
            "g36_fc_act_nosub_amp3_err",
            r#"use feature "fc"; use constant K => fc & 3; print K;"#.to_owned(),
        ),
        (
            "g36_fc_act_nosub_x2_err",
            r#"use feature "fc"; use constant K => fc x 2; print K;"#.to_owned(),
        ),
        (
            "g36_fc_act_nosub_shl1_err",
            r#"use feature "fc"; use constant K => fc << 1; print K;"#.to_owned(),
        ),
        (
            "g36_fc_act_nosub_pow2_err",
            r#"use feature "fc"; use constant K => fc ** 2; print K;"#.to_owned(),
        ),
        (
            "g36_say_act_nosub_amp3_err",
            r#"use feature "say"; use constant K => say & 3; print K;"#.to_owned(),
        ),
        (
            "g36_say_act_nosub_shl1_err",
            r#"use feature "say"; use constant K => say << 1; print K;"#.to_owned(),
        ),
        (
            "g36_fc_noproto_pow2_err",
            r#"sub fc { "N:@_" } use constant K => fc ** 2; print K;"#.to_owned(),
        ),
        (
            "g36_fc_unary_div_div_err",
            r#"sub fc ($) { "U:$_[0]" } use constant K => fc / 2 / 5; print K;"#.to_owned(),
        ),
        (
            "g37_fc_cr_arrow_nonref_err",
            r#"use feature "fc"; my $cr = sub { 2 }; print fc &$cr->(1,2) + 1;"#.to_owned(),
        ),
        (
            "g38_act_0_x0a_err",
            r#"use feature "fc"; sub fc () { undef } print 0 x0a;"#.to_owned(),
        ),
        (
            "g38_ovr_0_x0a_err",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} print 0 x0a;"#),
        ),
        (
            "g38_hex_exp_us_err",
            r#"print "a" x0x1p+_1;"#.to_owned(),
        ),
        (
            "g39_v526_state_1_err",
            r#"use v5.26; print state 1;"#.to_owned(),
        ),
        (
            "g39_v516_state_1_err",
            r#"use v5.16; my $r = state 1; print $r;"#.to_owned(),
        ),
        (
            "g39_v516_const_state_rx_err",
            r#"use v5.16; use constant K => state /2/i; print K;"#.to_owned(),
        ),
        (
            "g37_act_f_spaceship_err",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } sub f { 5 } print fc //i *1. &f <=> 6;"#.to_owned(),
        ),
        (
            "g37_act_f_div_div_err",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } sub f { 10 } print fc //i *1. &f / 2 / 2;"#.to_owned(),
        ),
        (
            "g37_ovr_f_rx_err",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} sub f {{ 10 }} print fc //i *1. &f /2/;"#),
        ),
        (
            "g38_hexfloat_p_plus_us_err",
            r#"print 0x1p+_1;"#.to_owned(),
        ),
        (
            "g38_hexfloat_p_neg_us_err",
            r#"print 0x4p-_1;"#.to_owned(),
        ),
        (
            "g38_hexfloat_p_us_err",
            r#"print 0x1p_1;"#.to_owned(),
        ),
        (
            "g38_hexfloat_frac_p_plus_us_err",
            r#"print 0x1.8p+_1;"#.to_owned(),
        ),
        (
            "g38_hexfloat_frac_p_neg_us_err",
            r#"print 0x1.8p-_1;"#.to_owned(),
        ),
        (
            "g38_hexfloat_frac_p_us_err",
            r#"print 0x1.0p_2;"#.to_owned(),
        ),
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(&bad), b"", Some(4096));
        assert_ne!(r.exit_code, 0, "expected error for {label}: stdout={}", r.stdout);
        assert!(
            !r.stderr.contains('\0')
                && !r.stderr.contains("fc_proto0_dual")
                && !r.stderr.contains("fc_stmt_dual")
                && !r.stderr.contains("const_feat_key")
                && !r.stderr.contains("const_feat_call"),
            "internal sentinel leaked in stderr for {label}: {:?}",
            r.stderr
        );
    }
}

/// PT-01, PT-02, PT-03, SE-04: use constant & / /rx/ / x tails, fc //i *1. &f/&f(2)/&$cr(2)//2/i
/// active+overridden tails and unary sub i ($) precedence, scoped fc_hex_tail + fractional/binary
/// hexfloat repeats + standalone 0x1.p_1, and non-init closure state shadows + active state(...)
/// constant-item rejection + string eval caller_feature_state inheritance.
#[test]
fn final_closure_v19_r5_g40_to_g43_const_tails_amp_hexfloat_state_eval() {
    const OVR: &str = r#"BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; } "#;

    for (label, code, expected) in [
        // G40(1): use constant fc/say/state & argument/call/precedence tails
        (
            "g40_ovr_fc_amp_3_plus_1",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ 10 }} use constant K => fc & 3 + 1; print join(",", K);"#),
            "0",
        ),
        (
            "g40_ovr_say_amp_3_plus_1",
            format!(r#"{OVR}use feature "say"; sub say () {{ 10 }} use constant K => say & 3 + 1; print join(",", K);"#),
            "0",
        ),
        (
            "g40_ovr_state_amp_3_plus_1",
            format!(r#"{OVR}use feature "state"; sub state () {{ 10 }} use constant K => state & 3 + 1; print join(",", K);"#),
            "0",
        ),
        (
            "g40_ovr_fc_unary_amp_f_plus_1",
            format!(r#"{OVR}use feature "fc"; sub fc ($) {{ "U:$_[0]" }} sub f {{ 3 }} use constant K => fc & f + 1; print join(",", K);"#),
            "U:4",
        ),
        (
            "g40_ovr_fc_zero_amp_f",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ 10 }} sub f {{ 3 }} use constant K => fc & f; print join(",", K);"#),
            "2",
        ),
        (
            "g40_ovr_fc_zero_amp_f_plus_1",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ 10 }} sub f {{ 3 }} use constant K => fc & f + 1; print join(",", K);"#),
            "2",
        ),
        (
            "g40_ovr_fc_zero_amp_f_unary_plus_1",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ 10 }} sub f ($) {{ 3 + $_[0] }} use constant K => fc & f + 1; print join(",", K);"#),
            "0",
        ),
        (
            "g40_act_say_amp_f_plus_1",
            r#"use feature "say"; sub say () { 10 } sub f { 3 } use constant K => say & f + 1; print join(",", K);"#.to_owned(),
            "4\n1",
        ),
        (
            "g40_act_fc_amp_f_call",
            r#"use feature "fc"; sub fc () { 10 } sub f { 3 + ($_[0]//0) } use constant K => fc & f(1); print join(",", K);"#.to_owned(),
            "4",
        ),
        (
            "g40_ovr_fc_amp_f_call",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ 10 }} sub f {{ 3 + ($_[0]//0) }} use constant K => fc & f(1); print join(",", K);"#),
            "0",
        ),
        (
            "g40_nofeat_fc_amp_f_call",
            r#"sub fc { "N:@_" } sub f { 3 + ($_[0]//0) } use constant K => fc & f(1); print join(",", K);"#.to_owned(),
            "N:4",
        ),
        // G40(2): use constant /rx/ tails & commas (say & fc)
        (
            "g40_act_say_rx_plus_1",
            r#"use feature "say"; sub say () { 10 } use constant K => say /2/i + 1; print join(",", K);"#.to_owned(),
            "1\n1",
        ),
        (
            "g40_act_say_rx_plus_inside",
            r#"use feature "say"; sub say () { 10 } use constant K => say /2 + 3/i; print join(",", K);"#.to_owned(),
            "\n1",
        ),
        (
            "g40_act_say_rx_comma",
            r#"use feature "say"; sub say () { 10 } use constant K => say /2/i, 9; print join(",", K);"#.to_owned(),
            "9\n1",
        ),
        (
            "g40_ovr_say_rx_plus_1_sub_i",
            format!(r#"{OVR}use feature "say"; sub say () {{ 10 }} sub i {{ 5 }} use constant K => say /2/i + 1; print join(",", K);"#),
            "1",
        ),
        (
            "g40_ovr_fc_rx_div_variants",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ 10 }} sub i {{ 5 }} use constant A => fc /2/i; use constant B => fc /2 + 3/i; use constant C => fc /2/i == 1; print join("|", A, B, C);"#),
            "1|5.6|1",
        ),
        (
            "g40_ovr_noproto_fc_say_rx_eq",
            format!(r#"{OVR}use feature "fc", "say"; sub fc {{ "N:@_" }} sub say {{ "M:@_" }} use constant A => fc /2/i == 1; use constant B => say /2/i == 1; print join("|", A, B);"#),
            "N:|M:",
        ),
        // G40(3): use constant say x 2 + 1 / * 3
        (
            "g40_act_say_x_2_plus_1",
            r#"use feature "say"; sub say () { 10 } use constant K => say x 2 + 1; print join(",", K);"#.to_owned(),
            "",
        ),
        (
            "g40_act_say_x_2_mul_3",
            r#"use feature "say"; sub say () { 10 } use constant K => say x 2 * 3; print join(",", K);"#.to_owned(),
            "",
        ),
        (
            "g40_ovr_say_x_2_plus_1_mul_3",
            format!(r#"{OVR}use feature "say"; sub say () {{ 10 }} use constant A => say x 2 + 1; use constant B => say x 2 * 3; print join("|", A, B);"#),
            "1011|3030",
        ),
        // G41(1)-(4): fc //i *1. &f / &f(2) / &$cr(2) / /2/i active & overridden + unary sub i ($)
        (
            "g41_act_f_unary_ops",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } sub f ($) { 5 } local $_ = "2"; print join("|", (fc //i *1. &f + 1), (fc //i *1. &f - 1), (fc //i *1. &f * 2), (fc //i *1. &f % 2));"#.to_owned(),
            "1|1|1|1",
        ),
        (
            "g41_act_f_paren_tails",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } sub f ($) { 5 } local $_ = "2"; print join("|", (fc //i *1. &f(2) + 1), (fc //i *1. &f(2) / 2), (fc //i *1. &f(2) =~ /5/), (fc //i *1. &f(2) . "Y"));"#.to_owned(),
            "0|0|1|0",
        ),
        (
            "g41_act_noproto_f_paren_div",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } sub f { 5 } local $_ = "2"; print fc //i *1. &f(2) / 2;"#.to_owned(),
            "0",
        ),
        (
            "g41_act_rx_flag_match",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } local $_ = "2"; print join("|", (fc //i *1. /2/i !~ /1/), (fc //i *1. /2/i =~ /I/));"#.to_owned(),
            "0.5|0.5",
        ),
        (
            "g41_ovr_f_paren_cr_tails",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} sub f () {{ 5 }} sub g ($) {{ 5 }} my $cr = sub {{ 5 }}; local $_ = "2"; print join("|", (fc //i *1. &f(2) + 1), (fc //i *1. &f(2) / 2), (fc //i *1. &f(2) =~ /5/), (fc //i *1. &$cr(2) =~ /5/), (fc //i *1. &g =~ /5/));"#),
            "I:1|I:*main::12.5|I:*main::11|I:*main::11|I:*main::11",
        ),
        (
            "g41_ovr_rx_spaceship_and_unary_i",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} local $_ = "2"; print fc //i *1. /2/i <=> 2;"#),
            "I:-1",
        ),
        (
            "g41_ovr_unary_i_spaceship_and_rx_match",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i ($) {{ "I:$_[0]" }} sub f {{ 5 }} my $cr = sub {{ 5 }}; local $_ = "2"; print join("|", (fc //i *1. &f <=> 2), (fc //i *1. &$cr <=> 2), (fc //i *1. /2/i <=> 2), (fc //i *1. /2/i !~ /1/), (fc //i *1. /2/i =~ /I/));"#),
            "-1|-1|-1|I:*main::1|I:*main::1",
        ),
        // G42(2)-(3): fractional/binary hexfloat in fc //i *0x0x... & standalone 0x1.p_1
        (
            "g42_ovr_frac_bin_hexfloat_repeats",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} print join("|", length(fc //i *0x0x0a.8p1), length(fc //i *0x0x0a.p1), length(fc //i *0x0x0b1p1), length(fc //i *0x0x0a.8p+1), length(fc //i *0x0x0a.8p-1));"#),
            "170|162|2834|170|42",
        ),
        (
            "g42_standalone_hex_dot_p",
            r#"print join("|", 0x1.p_1, 0x1.p+_1, 0x1.p-_1, 0x1.p1, 0x1.p1_0, 0x1._8p1);"#.to_owned(),
            "1p_1|1|1|2|1024|1_8p1",
        ),
        (
            "g40_undeclared_const_amp_x_tails",
            format!(r#"use feature "fc", "say"; sub f () {{ 3 }} use constant A => fc & f(1); use constant B => fc & f . "X"; use constant C => say & f + 1; use constant D => say x 2 + 1; print join("|", A, B, C, D);"#),
            "4\n3|3x|1|",
        ),
        (
            "g40_ovr_undeclared_state_amp_x",
            format!(r#"{OVR}use feature "state"; sub f () {{ 3 }} use constant A => state & 3; use constant B => state & f; use constant C => state x 2; print join("|", A, B, C);"#),
            "0|0|statestate",
        ),
        (
            "g43_eval_nostate_array_hash_err",
            format!(r#"{OVR}use feature "state"; my $r1 = eval q{{state @a; 1}}; my $e1 = $@ ? "ERR" : "OK"; my $r2 = eval q{{state %h; 1}}; my $e2 = $@ ? "ERR" : "OK"; print "$e1|$e2";"#),
            "ERR|ERR",
        ),
        // G43(1)-(3): non-init closure state shadows, overridden state(1,2), string eval state
        (
            "g43_ovr_noninit_closure_state_shadows",
            format!(r#"{OVR}use feature "state"; sub state {{ "S:@_" }} my $x = 10; my @a = (1, 2); my %h = (k => 9); my $f1 = sub {{ state $x; $x }}; my $f3 = sub {{ state $x; sub {{ sub {{ $x }} }} }}; my $fa = sub {{ state @a; sub {{ sub {{ "@a" }} }} }}; my $fh = sub {{ state %h; sub {{ sub {{ $h{{k}} }} }} }}; my $fm = sub {{ state $x; sub {{ $x += 5 }} }}; my $r = join("|", $f1->(), $f3->()->()->(), $fa->()->()->(), $fh->()->()->()); $fm->()->(); print "$r|$x";"#),
            "10|10|1 2|9|15",
        ),
        (
            "g43_ovr_begin_noninit_closure_state",
            format!(r#"{OVR}use feature "state"; sub state {{ "S:@_" }} BEGIN {{ my $x = 10; my $f = sub {{ state $x; sub {{ sub {{ $x }} }} }}; print $f->()->()->(); }}"#),
            "10",
        ),
        (
            "g43_ovr_state_list_main_and_begin",
            format!(r#"{OVR}use feature "state"; sub state {{ "S:@_" }} BEGIN {{ my @b = state (1, 2); print "@b|"; }} my @a = state (3, 4); print "@a";"#),
            "S:1 2|S:3 4",
        ),
        (
            "g43_ovr_string_eval_state_main_and_begin",
            format!(r#"{OVR}use feature "state"; sub state {{ "S:@_" }} BEGIN {{ my $x = 42; print eval q{{state 1}}, "|", eval q{{state $x}}, "|"; }} my $y = 99; print eval q{{state 2}}, "|", eval q{{state $y}};"#),
            "S:1|S:42|S:2|S:99",
        ),
        (
            "g43_act_string_eval_state_main_and_begin",
            r#"use feature "state"; sub state { "S:@_" } BEGIN { print eval q{state $x = 7; $x}, "|"; } print eval q{state $y = 8; $y}, "|", (defined(eval q{state 1}) ? "OK" : "ERR");"#.to_owned(),
            "7|8|ERR",
        ),
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(&code), b"", Some(4096));
        assert_eq!(r.exit_code, 0, "failed {label}: stderr={}", r.stderr);
        assert_eq!(r.stdout, expected, "stdout mismatch for {label}");
    }

    for (label, bad) in [
        (
            "g41_act_noproto_f_amp_3_err",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } sub f { 5 } local $_ = "2"; print fc //i *1. &f & 3;"#.to_owned(),
        ),
        (
            "g41_act_unary_f_amp_3_err",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } sub f ($) { 5 } local $_ = "2"; print fc //i *1. &f & 3;"#.to_owned(),
        ),
        (
            "g42_act_1_mul_0x0x0a_err",
            r#"use feature "fc"; sub fc () { undef } print 1 * 0x0x0a;"#.to_owned(),
        ),
        (
            "g42_ovr_1_mul_0x0x0a_err",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} print 1 * 0x0x0a;"#),
        ),
        (
            "g42_act_1_mul_0x0x0ap1_err",
            r#"use feature "fc"; sub fc () { undef } print 1 * 0x0x0ap1;"#.to_owned(),
        ),
        (
            "g42_act_1_mul_0_x0a_err",
            r#"use feature "fc"; sub fc () { undef } print 1 * 0_x0a;"#.to_owned(),
        ),
        (
            "g42_act_0_mul_0x0x0a_err",
            r#"use feature "fc"; sub fc () { undef } print 0 * 0x0x0a;"#.to_owned(),
        ),
        (
            "g43_act_state_const_list_main_err",
            r#"use feature "state"; sub state { "S:@_" } my @a = state (1, 2); print "@a";"#.to_owned(),
        ),
        (
            "g43_act_state_const_list_begin_err",
            r#"use feature "state"; sub state { "S:@_" } BEGIN { my @a = state (1, 2); print "@a"; }"#.to_owned(),
        ),
        (
            "g40_act_undeclared_state_amp_err",
            r#"use feature "state"; sub f () { 3 } use constant K => state & f + 1; print K;"#.to_owned(),
        ),
        (
            "g42_fc_nonempty_rx_hex_tail_err",
            r#"use feature "fc"; sub fc () { undef } $_ = "2"; print fc /2/i *0x0x0a;"#.to_owned(),
        ),
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(&bad), b"", Some(4096));
        assert_ne!(r.exit_code, 0, "expected error for {label}: stdout={}", r.stdout);
        assert!(
            !r.stderr.contains('\0')
                && !r.stderr.contains("fc_proto0_dual")
                && !r.stderr.contains("fc_stmt_dual")
                && !r.stderr.contains("const_feat_key")
                && !r.stderr.contains("const_feat_call"),
            "internal sentinel leaked in stderr for {label}: {:?}",
            r.stderr
        );
    }
}

#[test]
fn final_closure_v20_r1_g44_to_g47_const_match_bareword_i0_hexfloat_state_undef() {
    // G44..G47 (PT-01, PT-02, PT-03, SE-04):
    // - G44: `=~` / `!~` tails in `use constant`, undeclared overridden & no-feature bareword
    //   evaluation with lexical `strict subs`, `/2/i` & `/ 2` dual-parse, and `fc x2` / `say x2`
    // - G45: `fc //i *1.` with nullary `sub i ()` across operator/amp/regex tails
    // - G46: `fc_hex_tail` `._` boundary, radix floats (`0b1.p1`, `010.p1`), and decimal/0x0o rejections
    // - G47: active `state ($x, undef)` / `state (undef)` list-context placeholders and BEGIN init abort
    const OVR: &str = r#"BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; } "#;

    for (label, code, expected) in [
        // G44(1): =~ / !~ tails in use constant
        (
            "g44_act_say0_amp_f1_match",
            r#"use feature "say"; sub say () { 10 } sub f { 3 } use constant K => say & f(1) =~ /3/; print join(",", K);"#.to_owned(),
            "1\n1",
        ),
        (
            "g44_act_say0_rx_notmatch",
            r#"use feature "say"; sub say () { 10 } use constant K => say /2/i !~ /1/; print join(",", K);"#.to_owned(),
            "1\n1",
        ),
        (
            "g44_ovr_fc0_amp_3_match",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ 10 }} use constant K => fc & 3 =~ /1/; print join(",", K);"#),
            "0",
        ),
        (
            "g44_ovr_fc1_amp_f1_match",
            format!(r#"{OVR}use feature "fc"; sub fc ($) {{ "U:$_[0]" }} sub f {{ 3 }} use constant K => fc & f(1) =~ /3/; print join(",", K);"#),
            "U:1",
        ),
        (
            "g44_ovr_fc0_rx_notmatch_i",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ 10 }} sub i {{ 2 }} use constant K => fc /2/i !~ /1/; print join(",", K);"#),
            "5",
        ),
        (
            "g44_ovr_fc0_rx_notmatch_noi",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ 10 }} use constant K => fc /2/i !~ /1/; print join(",", K);"#),
            "5",
        ),
        (
            "g44_act_fc1_rx_match",
            r#"use feature "fc"; sub fc ($) { "U:$_[0]" } use constant K => fc /2/i =~ /1/; print join(",", K);"#.to_owned(),
            "",
        ),
        (
            "g44_ovr_fc1_rx_notmatch",
            format!(r#"{OVR}use feature "fc"; sub fc ($) {{ "U:$_[0]" }} use constant K => fc /2/i !~ /1/; print join(",", K);"#),
            "U:1",
        ),
        // G44(2): undeclared overridden & no-feature bareword evaluation & strict subs
        (
            "g44_ovr_undecl_fc_amp_3",
            format!(r#"{OVR}use feature "fc"; use constant K => fc & 3; print "<", join(",", K), ">";"#),
            "<0>",
        ),
        (
            "g44_ovr_undecl_say_x_2_comma_9",
            format!(r#"{OVR}use feature "say"; use constant K => say x 2, 9; print "<", join(",", K), ">";"#),
            "<saysay,9>",
        ),
        (
            "g44_ovr_undecl_state_defor_2",
            format!(r#"{OVR}use feature "state"; use constant K => state // 2; print "<", join(",", K), ">";"#),
            "<state>",
        ),
        (
            "g44_ovr_undecl_fc_spaceship_2",
            format!(r#"{OVR}use feature "fc"; use constant K => fc <=> 2; print "<", join(",", K), ">";"#),
            "<-1>",
        ),
        (
            "g44_ovr_undecl_fc_div_2",
            format!(r#"{OVR}use feature "fc"; use constant K => fc / 2; print "<", join(",", K), ">";"#),
            "<0>",
        ),
        (
            "g44_nofeat_undecl_fc_div_2",
            r#"use constant K => fc / 2; print "<", join(",", K), ">";"#.to_owned(),
            "<0>",
        ),
        (
            "g44_ovr_undecl_say_rx_notmatch",
            format!(r#"{OVR}use feature "say"; use constant K => say /2/i !~ /1/; print "<", join(",", K), ">";"#),
            "<0>",
        ),
        (
            "g44_nofeat_undecl_say_rx_notmatch",
            r#"use constant K => say /2/i !~ /1/; print "<", join(",", K), ">";"#.to_owned(),
            "<0>",
        ),
        (
            "g44_nofeat_undecl_fc_defor_2",
            r#"use constant K => fc // 2; print "<", join(",", K), ">";"#.to_owned(),
            "<fc>",
        ),
        (
            "g44_nofeat_undecl_state_defor_2",
            r#"use constant K => state // 2; print "<", join(",", K), ">";"#.to_owned(),
            "<state>",
        ),
        (
            "g44_ovr_undecl_nostrict_subs",
            format!(r#"{OVR}use strict "subs"; no strict "subs"; use feature "fc"; use constant K => fc x 2; print "<", join(",", K), ">";"#),
            "<fcfc>",
        ),
        // G44(3): fc x2 / say x2 bareword and indirect filehandle
        (
            "g44_act_fc0_x2",
            r#"use feature "fc"; sub fc () { 10 } use constant K => fc x2; print "<", join(",", K), ">";"#.to_owned(),
            "<x2>",
        ),
        (
            "g44_ovr_fc0_x2",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ 10 }} use constant K => fc x2; print "<", join(",", K), ">";"#),
            "<1010>",
        ),
        (
            "g44_act_fc0_x2_subx2",
            r#"use feature "fc"; sub fc () { 10 } sub x2 { "HI" } use constant K => fc x2; print "<", join(",", K), ">";"#.to_owned(),
            "<hi>",
        ),
        (
            "g44_act_fc0_x2_dot",
            r#"use feature "fc"; sub fc () { 10 } use constant K => fc x2 . "a"; print "<", join(",", K), ">";"#.to_owned(),
            "<x2a>",
        ),
        (
            "g44_ovr_say1_x2",
            format!(r#"{OVR}use feature "say"; sub say ($) {{ "U:$_[0]" }} use constant K => say x2; print "<", join(",", K), ">";"#),
            "<U:x2>",
        ),
        // G45: fc //i *1. with nullary sub i ()
        (
            "g45_act_i0_f0_amp_f_div_2",
            r#"use feature "fc"; sub fc () { undef } sub i () { 4 } sub f () { 5 } local $_ = "2"; print fc //i *1. &f / 2;"#.to_owned(),
            "0",
        ),
        (
            "g45_ovr_i0_f0_amp_f_div_2",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i () {{ 4 }} sub f () {{ 5 }} local $_ = "2"; print fc //i *1. &f / 2;"#),
            "0",
        ),
        (
            "g45_ovr_i0_str_amp_f_add_1",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i () {{ "I0" }} sub f {{ 5 }} local $_ = "2"; print fc //i *1. &f + 1;"#),
            "0",
        ),
        (
            "g45_ovr_i0_num_rx_add_1",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i () {{ 4 }} local $_ = "2"; print fc //i *1. /2/i + 1;"#),
            "1.5",
        ),
        (
            "g45_ovr_i0_num_amp_f_call_add_1",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i () {{ 4 }} sub f {{ 5 }} local $_ = "2"; print fc //i *1. &f(2) + 1;"#),
            "4",
        ),
        (
            "g45_act_i0_num_amp_f_call_add_1",
            r#"use feature "fc"; sub fc () { undef } sub i () { 4 } sub f { 5 } local $_ = "2"; print fc //i *1. &f(2) + 1;"#.to_owned(),
            "0",
        ),
        // G46: fc_hex_tail ._ and active radix floats
        (
            "g46_ovr_0a_dot_u8p1",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} print length(fc //i *0x0x0a._8p1);"#),
            "86",
        ),
        (
            "g46_act_0b1_dot_p1",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } print length(fc //i *0x0x0b1.p1);"#.to_owned(),
            "2",
        ),
        (
            "g46_act_0b1_dot_1p1",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } print length(fc //i *0x0x0b1.1p1);"#.to_owned(),
            "3",
        ),
        (
            "g46_act_010_dot_p1",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } print length(fc //i *0x0x010.p1);"#.to_owned(),
            "16",
        ),
        (
            "g46_ovr_0x0o10_dot_p1",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} print length(fc //i *0x0o10.p1);"#),
            "130",
        ),
        (
            "g46_ovr_0x0o10_dot_u4p1",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} print length(fc //i *0x0o10._4p1);"#),
            "70",
        ),
        (
            "g46_act_0x0b1_dot_p1",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } print length(fc //i *0x0b1.p1);"#.to_owned(),
            "3",
        ),
        (
            "g46_ovr_0x0b1_dot_p1",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} print length(fc //i *0x0b1.p1);"#),
            "18",
        ),
        // G47: active state list-context undef placeholders
        (
            "g47_act_state_x_undef",
            r#"use feature "state"; my $x = 1; my @a = state ($x, undef); print scalar(@a);"#.to_owned(),
            "2",
        ),
        (
            "g47_act_state_undef_x",
            r#"use feature "state"; my $x = 1; my @a = state (undef, $x); print scalar(@a);"#.to_owned(),
            "2",
        ),
        (
            "g47_act_state_only_undef",
            r#"use feature "state"; my @a = state (undef); print scalar(@a);"#.to_owned(),
            "1",
        ),
        (
            "g47_act_state_only_undef_assign",
            r#"use feature "state"; my @a = (state (undef) = (10)); print scalar(@a), "|", defined($a[0]) ? 1 : 0;"#.to_owned(),
            "1|1",
        ),
        (
            "g47_ovr_substate_x_undef",
            format!(r#"{OVR}use feature "state"; sub state {{ "S:" . scalar(@_) }} my $x = 1; my @a = state ($x, undef); print "@a";"#),
            "S:2",
        ),
        (
            "g47_act_begin_substate_x_undef",
            r#"use feature "state"; sub state { "S:" . scalar(@_) } BEGIN { my $x = 1; my @a = state ($x, undef); print scalar(@a); }"#.to_owned(),
            "2",
        ),
        // Helium 937daa29 catches: hashref list-context match, say unopened fh undef,
        // undeclared overridden fc //i *..., and no-feature state (undef)
        (
            "g44_hashref_fc_match_undef",
            r#"$_ = "a"; use feature "fc"; use strict "subs"; use constant { C => fc =~ /a/ }; print "<", (defined C ? C : "U"), ">";"#.to_owned(),
            "<U>",
        ),
        (
            "g44_hashref_ovr_fc_match_undef",
            format!(r#"$_ = "a"; {OVR}use feature "fc"; no strict "subs"; use constant {{ C => fc =~ /a/ }}; print "<", (defined C ? C : "U"), ">";"#),
            "<U>",
        ),
        (
            "g44_hashref_say_match_undef",
            r#"$_ = "a"; use feature "say"; use strict "subs"; use constant { C => say =~ /a/ }; print "<", (defined C ? C : "U"), ">";"#.to_owned(),
            "\n<U>",
        ),
        (
            "g44_const_say_x_2_undef",
            r#"use feature "say"; use strict "subs"; use constant C => say x 2; print "<", (defined C ? C : "U"), ">";"#.to_owned(),
            "<U>",
        ),
        (
            "g44_const_say_x2_undef",
            r#"use feature "say"; use strict "subs"; use constant C => say x2; print "<", (defined C ? C : "U"), ">";"#.to_owned(),
            "<U>",
        ),
        (
            "g45_undecl_ovr_fc_dori_i0_add",
            format!(r#"{OVR}use feature "fc"; sub i () {{ 3 }} $_ = "a1"; my $x = fc //i *1. + 2; print "<$x>";"#),
            "<fc>",
        ),
        (
            "g45_undecl_act_fc_dori_i0_add",
            r#"use feature "fc"; sub i () { 3 } $_ = "a1"; my $x = fc //i *1. + 2; print "<$x>";"#.to_owned(),
            "<3>",
        ),
        (
            "g46_undecl_ovr_fc_dori_0x0b1_p1",
            format!(r#"{OVR}use feature "fc"; my $x = fc //i *0x0b1.p1; print "<$x>";"#),
            "<fc>",
        ),
        (
            "g46_undecl_act_fc_dori_0x0b1_p1",
            r#"use feature "fc"; my $x = fc //i *0x0b1.p1; print "<$x>";"#.to_owned(),
            "<354>",
        ),
        (
            "g46_undecl_ovr_fc_dori_0x1_p1",
            format!(r#"{OVR}use feature "fc"; my $x = fc //i *0x1.p1; print "<$x>";"#),
            "<fc>",
        ),
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(&code), b"", Some(4096));
        assert_eq!(r.exit_code, 0, "failed {label}: stderr={}", r.stderr);
        assert_eq!(r.stdout, expected, "stdout mismatch for {label}");
    }

    for (label, bad) in [
        (
            "g44_ovr_undecl_strict_subs_fc_x2_err",
            format!(r#"{OVR}use strict "subs"; use feature "fc"; use constant K => fc x 2; print K;"#),
        ),
        (
            "g44_ovr_undecl_strict_subs_state_defor_err",
            format!(r#"{OVR}use strict "subs"; use feature "state"; use constant K => state // 2; print K;"#),
        ),
        (
            "g44_act_fc0_x2_strict_subs_err",
            r#"use strict "subs"; use feature "fc"; sub fc () { 10 } use constant K => fc x2; print K;"#.to_owned(),
        ),
        (
            "g44_act_say0_x2_comma_9_err",
            r#"use feature "say"; sub say () { 10 } use constant K => say x2, 9; print "<", join(",", K), ">";"#.to_owned(),
        ),
        (
            "g45_ovr_i0_amp_f_amp_3_err",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i () {{ "I0" }} sub f {{ 5 }} local $_ = "2"; print fc //i *1. &f & 3;"#),
        ),
        (
            "g45_ovr_i0_noproto_amp_f_div_2_err",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i () {{ "I0" }} sub f {{ 5 }} local $_ = "2"; print fc //i *1. &f / 2;"#),
        ),
        (
            "g45_ovr_i0_amp_f_pow_2_err",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i () {{ 4 }} sub f {{ 5 }} local $_ = "2"; print fc //i *1. &f ** 2;"#),
        ),
        (
            "g46_act_0a_dot_u8p1_err",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } print length(fc //i *0x0x0a._8p1);"#.to_owned(),
        ),
        (
            "g46_act_0b1_dot_8p1_err",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } print length(fc //i *0x0x0b1.8p1);"#.to_owned(),
        ),
        (
            "g46_act_0x0o10_dot_p1_err",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } print length(fc //i *0x0o10.p1);"#.to_owned(),
        ),
        (
            "g46_act_0x0x1_dot_p1_err",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } print length(fc //i *0x0x1.p1);"#.to_owned(),
        ),
        (
            "g46_act_0x0x1_dot_u8p1_err",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } print length(fc //i *0x0x1._8p1);"#.to_owned(),
        ),
        (
            "g46_act_0x0x1_dot_8p1_err",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } print length(fc //i *0x0x1.8p1);"#.to_owned(),
        ),
        (
            "g47_act_begin_list_state_init_err",
            r#"use feature "state"; sub state { "S:" . scalar(@_) } BEGIN { state ($x, undef) = (10, 20); print "ok\n"; }"#.to_owned(),
        ),
        (
            "g47_ovr_begin_undef_state_assign_err",
            format!(r#"{OVR}use feature "state"; sub state {{ "S:" . scalar(@_) }} BEGIN {{ state (undef) = (10); print "ok\n"; }}"#),
        ),
        (
            "g47_nofeat_state_undef_err",
            r#"state (undef); print "ok\n";"#.to_owned(),
        ),
        (
            "g47_nofeat_state_undef_assign_err",
            r#"state (undef) = (10); print "ok\n";"#.to_owned(),
        ),
        (
            "g47_nofeat_begin_state_undef_assign_err",
            r#"BEGIN { state (undef) = (10); print "ok\n"; }"#.to_owned(),
        ),
        (
            "g46_undecl_ovr_strict_fc_dori_0x0b1_p1_err",
            format!(r#"{OVR}use strict "subs"; use feature "fc"; my $x = fc //i *0x0b1.p1; print "<$x>";"#),
        ),
        (
            "g45_undecl_ovr_strict_fc_dori_i0_add_err",
            format!(r#"use strict "subs"; {OVR}use feature "fc"; sub i () {{ 3 }} $_ = "a1"; my $x = fc //i *1. + 2; print "<$x>";"#),
        ),
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(&bad), b"", Some(4096));
        assert_ne!(r.exit_code, 0, "expected error for {label}: stdout={}", r.stdout);
        assert_eq!(r.stdout, "", "expected empty stdout on error for {label}");
        assert!(
            !r.stderr.contains('\0')
                && !r.stderr.contains("fc_proto0_dual")
                && !r.stderr.contains("fc_stmt_dual")
                && !r.stderr.contains("const_feat_key")
                && !r.stderr.contains("const_feat_call")
                && !r.stderr.contains("ovr_bareword")
                && !r.stderr.contains("feat_expr_dual"),
            "internal sentinel leaked in stderr for {label}: {:?}",
            r.stderr
        );
    }
}

#[test]
fn final_closure_v20_r2_g1_to_g8() {
    const OVR: &str = r#"BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; } "#;

    // Positive parity matrix covering G1-G8 (VM-05, SE-01, FM-24).
    for (label, code, expected) in [
        // G1: undeclared fc/say/state x2 when sub x2 is declared
        (
            "g1_ovr_const_say_x2",
            format!(r#"{OVR}use feature "say"; sub x2 {{ "HI" }} use constant K => say x2; print "<", K, ">";"#),
            "<saysay>",
        ),
        (
            "g1_ovr_const_fc_x2",
            format!(r#"{OVR}use feature "fc"; sub x2 {{ "HI" }} use constant K => fc x2; print "<", K, ">";"#),
            "<fcfc>",
        ),
        (
            "g1_ovr_const_state_x2",
            format!(r#"{OVR}use feature "state"; sub x2 {{ "HI" }} use constant K => state x2; print "<", K, ">";"#),
            "<statestate>",
        ),
        (
            "g1_ovr_const_hr_say_x2",
            format!(r#"{OVR}use feature "say"; sub x2 {{ "HI" }} use constant {{ K => say x2 }}; print "<", K, ">";"#),
            "<saysay>",
        ),
        (
            "g1_ovr_const_comma_say_x2",
            format!(r#"{OVR}use feature "say"; sub x2 {{ "HI" }} use constant K => say x2, 9; print "<", join("|", K), ">";"#),
            "<saysay|9>",
        ),
        (
            "g1_nofeat_const_say_x2",
            r#"sub x2 { "HI" } use constant K => say x2; print "<", K, ">";"#.to_owned(),
            "<saysay>",
        ),
        (
            "g1_nofeat_const_fc_x2",
            r#"sub x2 { "HI" } use constant K => fc x2; print "<", K, ">";"#.to_owned(),
            "<fcfc>",
        ),
        (
            "g1_nofeat_const_state_x2",
            r#"sub x2 { "HI" } use constant K => state x2; print "<", K, ">";"#.to_owned(),
            "<statestate>",
        ),
        (
            "g1_act_const_fc_x2",
            r#"use feature "fc"; sub x2 { "HI" } use constant K => fc x2; print "<", K, ">";"#.to_owned(),
            "<hi>",
        ),
        (
            "g1_out_ovr_say_x2",
            format!(r#"{OVR}use feature "say"; sub x2 {{ "HI" }} print "<", (say x2), ">";"#),
            "<saysay>",
        ),
        // G2: BEGIN strict subs active & local no strict "subs"
        (
            "g2_begin_act_strict",
            r#"use strict "subs"; use feature "fc"; sub i () { 3 } BEGIN { if (0) { my $x = fc //i *1. + 2; } print "inside\n"; } print "ok\n";"#.to_owned(),
            "inside\nok\n",
        ),
        (
            "g2_begin_ovr_local_nostrict",
            format!(r#"{OVR}use strict "subs"; use feature "fc"; sub i () {{ 3 }} BEGIN {{ no strict "subs"; if (0) {{ my $x = fc //i *1. + 2; }} print "inside\n"; }} print "ok\n";"#),
            "inside\nok\n",
        ),
        (
            "g2_const_act_strict_fc",
            r#"use strict "subs"; use feature "fc"; use constant K => fc + 1; print "<", K, ">";"#.to_owned(),
            "<1>",
        ),
        // G3: indirect filehandle print/printf fc //i ...
        (
            "g3_ovr_print_unopen",
            format!(r#"{OVR}use feature "fc"; sub i () {{ 4 }} local $_ = "2"; print fc //i *1. + 2;"#),
            "",
        ),
        (
            "g3_ovr_printf_unopen",
            format!(r#"{OVR}use feature "fc"; sub i () {{ 4 }} local $_ = "2"; printf fc //i *1. + 2;"#),
            "",
        ),
        (
            "g3_ovr_print_open",
            format!(r#"{OVR}use feature "fc"; sub i () {{ 4 }} local $_ = "2"; my $b = ""; open(fc, ">", \$b); print fc //i *1. + 2; print "|<$b>";"#),
            "|<3>",
        ),
        (
            "g3_ovr_print_open_div",
            format!(r#"{OVR}use feature "fc"; sub i () {{ 4 }} local $_ = "2"; my $b = ""; open(fc, ">", \$b); print fc //i /2/i / 4; print "|<$b>";"#),
            "|<0.03125>",
        ),
        (
            "g3_ovr_print_open_bit",
            format!(r#"{OVR}use feature "fc"; sub i () {{ 4 }} local $_ = "2"; my $b = ""; open(fc, ">", \$b); print fc //i & 3; print "|<$b>";"#),
            "|<1>",
        ),
        (
            "g3_act_print_fc",
            r#"use feature "fc"; sub i () { 4 } local $_ = "2"; print fc //i *1. + 2;"#.to_owned(),
            "3",
        ),
        // G4: nullary flag sub /2/i / 4, /2/i / 4 / 2, /2/i/4, /2/g / 4
        (
            "g4_act_div_i0",
            r#"use feature "fc"; sub fc () { undef } sub i () { 4 } local $_ = "2"; print fc //i *1. /2/i / 4;"#.to_owned(),
            "0.03125",
        ),
        (
            "g4_ovr_div_i0",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i () {{ 4 }} local $_ = "2"; print fc //i *1. /2/i / 4;"#),
            "0.125",
        ),
        (
            "g4_act_div_i0_2",
            r#"use feature "fc"; sub fc () { undef } sub i () { 4 } local $_ = "2"; print fc //i *1. /2/i / 4 / 2;"#.to_owned(),
            "0.015625",
        ),
        (
            "g4_ovr_div_i0_2",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i () {{ 4 }} local $_ = "2"; print fc //i *1. /2/i / 4 / 2;"#),
            "0.0625",
        ),
        (
            "g4_act_div_g0",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } sub g () { 2 } local $_ = "2"; print fc //i *1. /2/g / 4;"#.to_owned(),
            "0.0625",
        ),
        (
            "g4_ovr_div_g0",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} sub g () {{ 2 }} local $_ = "2"; print fc //i *1. /2/g / 4;"#),
            "I:*main::10.25",
        ),
        // G5: overridden fractional octal-radix float fc //i *0x0o10.4p1
        (
            "g5_ovr_0x0o10_4p1",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} print length(fc //i *0x0o10.4p1);"#),
            "138",
        ),
        (
            "g5_ovr_0x0o10_4_2p1",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} print length(fc //i *0x0o10.4_2p1);"#),
            "138",
        ),
        (
            "g5_ovr_0x0o10_4pm1",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} print length(fc //i *0x0o10.4p-1);"#),
            "34",
        ),
        (
            "g5_ovr_0x0O10_4p1",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} print length(fc //i *0x0O10.4p1);"#),
            "138",
        ),
        (
            "g5_ovr_0x0o10_04p2",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} print length(fc //i *0x0o10.04p2);"#),
            "258",
        ),
        // G6: radix-float and decimal-float lexing parity
        (
            "g6_empty_exp_concat",
            r#"print join("|", 010.p, 0b1.p, 0o10.p, 0b1.pfoo, 0b1.p_1, 0o10.p_1, 010.p_1, 0b1.p+_1, 0b1.p-_1);"#.to_owned(),
            "8p|1p|8p|1pfoo|1p_1|8p_1|8p_1|1|1",
        ),
        (
            "g6_dec_dot_underscore",
            r#"print join("|", 1._1, 1._23, 1._2e1, 1._e1, 1._, 1.5x2);"#.to_owned(),
            "1.1|1.23|12|10|1|1.51.5",
        ),
        // G7: version-bundle pragmas enable active state (undef)
        (
            "g7_v516_state_undef",
            r#"use v5.16; my @a = state (undef); print scalar(@a), "|", defined($a[0]) ? $a[0] : "U";"#.to_owned(),
            "1|U",
        ),
        (
            "g7_v516_state_undef_assign",
            r#"use v5.16; my @a = (state (undef) = (10)); print scalar(@a), "|", defined($a[0]) ? $a[0] : "U";"#.to_owned(),
            "1|10",
        ),
        (
            "g7_5010_state_undef_begin",
            r#"use 5.010; BEGIN { my @a = state (undef); print scalar(@a); }"#.to_owned(),
            "1",
        ),
        (
            "g7_v534_state_undef_assign",
            r#"use v5.34; my @a = (state (undef) = (10, 20)); print scalar(@a), "|", defined($a[0]) ? $a[0] : "U";"#.to_owned(),
            "1|10",
        ),
        // G8: list-context string eval with state/my (undef) = (10, 20)
        (
            "g8_eval_state_undef_assign",
            r#"use feature "state"; my @a = eval q{state (undef) = (10, 20)}; print scalar(@a), "|", join(",", map { defined($_) ? $_ : "U" } @a);"#.to_owned(),
            "1|10",
        ),
        (
            "g8_eval_my_undef_assign",
            r#"my @a = eval q{my (undef) = (10, 20)}; print scalar(@a), "|", join(",", map { defined($_) ? $_ : "U" } @a);"#.to_owned(),
            "1|10",
        ),
        (
            "g8_eval_my_list_assign",
            r#"my @a = eval q{my ($x, $y) = (10, 20, 30)}; print scalar(@a), "|", join(",", map { defined($_) ? $_ : "U" } @a);"#.to_owned(),
            "2|10,20",
        ),
        (
            "g8_eval_my_list_decl",
            r#"my @a = eval q{my ($x, $y)}; print scalar(@a), "|", join(",", map { defined($_) ? $_ : "U" } @a);"#.to_owned(),
            "2|U,U",
        ),
        (
            "g8_eval_state_undef_only",
            r#"use feature "state"; my @a = eval q{state (undef)}; print scalar(@a), "|", join(",", map { defined($_) ? $_ : "U" } @a);"#.to_owned(),
            "1|U",
        ),
        (
            "g8_sub_state_undef_sc_and_list",
            r#"use feature "state"; sub f { state (undef) = (10, 20) } my $r = f(); my @a = f(); print "$r|", scalar(@a), ":", join(",", @a);"#.to_owned(),
            "2|1:10",
        ),
        (
            "g8_v516_sub_state_undef_sc_and_list",
            r#"use v5.16; sub f { state (undef) = (10, 20) } my $r = f(); my @a = f(); print "$r|", scalar(@a), ":", join(",", @a);"#.to_owned(),
            "2|1:10",
        ),
        (
            "g3_paren_print_fc_dori_open",
            r#"local $_ = "2"; my $b = ""; open(fc, ">", \$b); print(fc //i *1. + 2); print "|<$b>";"#.to_owned(),
            "|<3>",
        ),
        (
            "g3_print_fc_varcode_and_rx",
            r#"local $_ = "2"; sub f { 10 } my $b = ""; open(fc, ">", \$b); print fc &f / 2; print "|"; print fc /2/i / 4; print "|<$b>";"#.to_owned(),
            "||<50.25>",
        ),
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(&code), b"", Some(4096));
        assert_eq!(r.exit_code, 0, "expected exit 0 for {label}: stderr={}", r.stderr);
        assert_eq!(r.stdout, expected, "stdout mismatch for {label}");
    }

    // Negative parity matrix (compile/runtime errors, empty stdout, zero internal sentinel leaks).
    for (label, bad) in [
        (
            "g1_act_const_state_x2_err",
            r#"use feature "state"; sub x2 { "HI" } use constant K => state x2; print "<", K, ">";"#.to_owned(),
        ),
        (
            "g1_ovr_strict_const_say_x2_err",
            format!(r#"{OVR}use strict "subs"; use feature "say"; sub x2 {{ "HI" }} use constant K => say x2; print "<", K, ">";"#),
        ),
        (
            "g2_begin_ovr_strict_sub_i_err",
            format!(r#"{OVR}use strict "subs"; use feature "fc"; sub i () {{ 3 }} BEGIN {{ if (0) {{ my $x = fc //i *1. + 2; }} print "inside\n"; }} print "ok\n";"#),
        ),
        (
            "g2_begin_ovr_strict_no_i_err",
            format!(r#"{OVR}use strict "subs"; use feature "fc"; BEGIN {{ if (0) {{ my $x = fc //i *1. + 2; }} print "inside\n"; }} print "ok\n";"#),
        ),
        (
            "g5_act_0x0o10_4p1_err",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } print length(fc //i *0x0o10.4p1);"#.to_owned(),
        ),
        (
            "g5_ovr_0x0o10_8p1_err",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} print length(fc //i *0x0o10.8p1);"#),
        ),
        (
            "g6_0b1_1p_1_err",
            r#"print 0b1.1p_1;"#.to_owned(),
        ),
        (
            "g6_1p5p_err",
            r#"print 1.5p;"#.to_owned(),
        ),
        (
            "g6_1p5pfoo_err",
            r#"print 1.5pfoo;"#.to_owned(),
        ),
        (
            "g6_1p5efoo_err",
            r#"print 1.5efoo;"#.to_owned(),
        ),
        (
            "g6_0x1_p1foo_err",
            r#"print 0x1.p1foo;"#.to_owned(),
        ),
        (
            "g6_0b1_p1foo_err",
            r#"print 0b1.p1foo;"#.to_owned(),
        ),
        (
            "g6_1dot_u8p1_err",
            r#"print 1._8p1;"#.to_owned(),
        ),
        (
            "g7_v58_state_undef_err",
            r#"use v5.8; my @a = state (undef); print scalar(@a);"#.to_owned(),
        ),
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(&bad), b"", Some(4096));
        assert_ne!(r.exit_code, 0, "expected error for {label}: stdout={}", r.stdout);
        assert_eq!(r.stdout, "", "expected empty stdout on error for {label}");
        assert!(
            !r.stderr.contains('\0')
                && !r.stderr.contains("fc_proto0_dual")
                && !r.stderr.contains("fc_stmt_dual")
                && !r.stderr.contains("const_feat_key")
                && !r.stderr.contains("const_feat_call")
                && !r.stderr.contains("ovr_bareword")
                && !r.stderr.contains("feat_expr_dual"),
            "internal sentinel leaked in stderr for {label}: {:?}",
            r.stderr
        );
    }
}

/// Regression closure for V20 R2 P1 parity gaps G9-G14 (PT-01, PT-02, SE-04):
/// - G9: declared `sub x2` binding precedence (`=~` / `!~`) and non-nullary arg handling
/// - G10: indirect filehandle `fc` in `print`/`printf`/`say`/`CORE::say` for scalar/block/`//i` args
/// - G11: overridden undeclared `fc //i *0x0o10.4p1` and `fc //i *0x0o10.p1` (non-nullary `sub i`)
/// - G12: decimal float trailing-dot exponent forms (`1.e1`, `1.e+1`, `1_.e1`, `1.eq`, invalid rejects)
/// - G13: empty `no feature;` clearing both `version_feature_state` and `saw_use_feature_state`
/// - G14: list-assignment `state (undef) = (...)` / `my (undef) = (...)` in `return (...)`, paren sub tails, and `if`/`unless`/block tails
#[test]
fn final_closure_v20_r3_g9_to_g14() {
    const OVR: &str = r#"BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; } "#;

    for (label, code, expected) in [
        // G9: x2 binding precedence & non-nullary arg parity
        (
            "g9_ovr_const_fc_match",
            format!(r#"{OVR}use feature "fc"; sub x2 {{ 9 }} use constant K => fc x2 =~ /2/; print K;"#),
            "fc",
        ),
        (
            "g9_ovr_const_say_match",
            format!(r#"{OVR}use feature "say"; sub x2 {{ 9 }} use constant K => say x2 =~ /2/; print K;"#),
            "say",
        ),
        (
            "g9_ovr_const_state_match",
            format!(r#"{OVR}use feature "state"; sub x2 {{ 9 }} use constant K => state x2 =~ /2/; print K;"#),
            "state",
        ),
        (
            "g9_ovr_const_fc_notmatch",
            format!(r#"{OVR}use feature "fc"; sub x2 {{ 9 }} use constant K => fc x2 !~ /f/; print K;"#),
            "fc",
        ),
        (
            "g9_nofeat_out_say_match",
            r#"sub x2 { 9 } my $r = say x2 =~ /2/; print $r;"#.to_owned(),
            "say",
        ),
        (
            "g9_act_const_fc_match_A",
            r#"use feature "fc"; sub x2 { "AB" } use constant K => fc x2 =~ /A/; print K;"#.to_owned(),
            "1",
        ),
        (
            "g9_act_const_fc_match_a",
            r#"use feature "fc"; sub x2 { "AB" } use constant K => fc x2 =~ /a/; print K;"#.to_owned(),
            "",
        ),
        (
            "g9_act_const_fc_mul_nonnull",
            r#"use feature "fc"; sub x2 { 9 } use constant K => fc x2 * 2; print K;"#.to_owned(),
            "9",
        ),
        (
            "g9_act_const_fc_mul_args",
            r#"use feature "fc"; sub x2 { "X:@_" } use constant K => fc x2 * 2; print K;"#.to_owned(),
            "x:*main::2",
        ),
        (
            "g9_act_const_fc_mul_null",
            r#"use feature "fc"; sub x2 () { 9 } use constant K => fc x2 * 2; print K;"#.to_owned(),
            "18",
        ),
        (
            "g9_act_out_fc_add_nonnull",
            r#"use feature "fc"; sub x2 { "X:@_" } my $r = fc x2 + 2; print $r;"#.to_owned(),
            "x:2",
        ),
        (
            "g9_act_say_mul_nonnull",
            r#"use feature "say"; sub x2 { "X:@_" } say x2 * 2;"#.to_owned(),
            "X:*main::2\n",
        ),
        (
            "g9_act_const_fc_mul_comma",
            r#"use feature "fc"; sub x2 { "A(@_)" } use constant K => fc x2 * 2, 9; print join("|", K);"#.to_owned(),
            "a(*main::2 9)",
        ),
        (
            "g9_act_const_fc_mul_float",
            r#"use feature "fc"; sub x2 { "@_" } use constant K => fc x2 * 2.5; print K;"#.to_owned(),
            "*main::25",
        ),
        (
            "g9_nofeat_out_fc_div",
            r#"no feature; sub x2 { "A(@_)" } my $v = fc x2 / 2; print $v;"#.to_owned(),
            "0",
        ),
        (
            "g10_nofeat_csay_block_open",
            r#"my $b = ""; open(fc, ">", \$b); CORE::say fc { 1 }; print substr($b, 0, 4);"#.to_owned(),
            "HASH",
        ),
        (
            "g11_act_undecl_0x0x0b1_p1",
            r#"use feature "fc"; sub i { "I:@_" } my $x = fc //i *0x0x0b1.p1; print "<$x>";"#.to_owned(),
            "<00>",
        ),
        (
            "g14_eval_do_state_ls",
            r#"use feature "state"; my @a = eval q{ do { state (undef) = (10, 20) } }; print scalar(@a), ":", join(",", @a);"#.to_owned(),
            "1:10",
        ),
        (
            "g14_sub_eval_block_ret_state",
            r#"use feature "state"; sub f { eval { return (state (undef) = (10, 20)) } } my @a = f(); my $s = f(); print scalar(@a), ":", join(",", @a), "|", $s;"#.to_owned(),
            "1:10|2",
        ),
        // G10: indirect filehandle fc for print/printf/say/CORE::say with scalar/block/str///i
        (
            "g10_ovr_print_fc_scalar",
            format!(r#"{OVR}use feature "fc"; my $x = "AB"; print fc $x;"#),
            "",
        ),
        (
            "g10_ovr_print_paren_scalar",
            format!(r#"{OVR}use feature "fc"; my $x = "AB"; print(fc $x);"#),
            "",
        ),
        (
            "g10_ovr_print_open_scalar",
            format!(r#"{OVR}use feature "fc"; my $b = ""; open(fc, ">", \$b); my $x = "AB"; print fc $x; print "BUF=[$b]";"#),
            "BUF=[AB]",
        ),
        (
            "g10_ovr_printf_open_scalar",
            format!(r#"{OVR}use feature "fc"; my $b = ""; open(fc, ">", \$b); my $x = "AB"; printf fc $x; print "<$b>";"#),
            "<AB>",
        ),
        (
            "g10_ovr_print_fc_block",
            format!(r#"{OVR}use feature "fc"; print fc {{ 1 }};"#),
            "",
        ),
        (
            "g10_ovr_print_open_block",
            format!(r#"{OVR}use feature "fc"; my $b = ""; open(fc, ">", \$b); print fc {{ a => 1 }}; print "B=<", substr($b, 0, 4), ">";"#),
            "B=<HASH>",
        ),
        (
            "g10_say_ovr_fc_dori",
            format!(r#"use feature "say"; {OVR}use feature "fc"; sub i () {{ 4 }} local $_ = "2"; say fc //i *1. + 2;"#),
            "",
        ),
        (
            "g10_csay_ovr_fc_dori",
            format!(r#"{OVR}use feature "fc"; sub i () {{ 4 }} local $_ = "2"; CORE::say fc //i *1. + 2;"#),
            "",
        ),
        (
            "g10_say_ovr_fc_str_open",
            format!(r#"use feature "say"; {OVR}use feature "fc"; my $b = ""; open(fc, ">", \$b); say fc "AB"; print "<$b>";"#),
            "<AB\n>",
        ),
        (
            "g10_say_ovr_fc_scalar_open",
            format!(r#"use feature "say"; {OVR}use feature "fc"; my $b = ""; open(fc, ">", \$b); my $x = "AB"; say fc $x; print "<$b>";"#),
            "<AB\n>",
        ),
        (
            "g10_say_act_fc_str",
            r#"use feature "say", "fc"; say fc "AB";"#.to_owned(),
            "ab\n",
        ),
        // G11: overridden undeclared fc //i *0x0o10.4p1 & *0x0o10.p1
        (
            "g11_ovr_undecl_4p1",
            format!(r#"{OVR}use feature "fc"; sub i {{ "I:@_" }} print length(fc //i *0x0o10.4p1);"#),
            "2",
        ),
        (
            "g11_ovr_undecl_p1",
            format!(r#"{OVR}use feature "fc"; sub i {{ "I:@_" }} print length(fc //i *0x0o10.p1);"#),
            "2",
        ),
        (
            "g11_ovr_undecl_4pm1",
            format!(r#"{OVR}use feature "fc"; sub i {{ "I:@_" }} print length(fc //i *0x0o10.4p-1);"#),
            "2",
        ),
        // G12: decimal float trailing-dot exponent forms
        (
            "g12_trailing_dot_exp",
            r#"print join("|", 1.e1, 1.E1, 1.e+1, 1.e-1, 1.e_1, 1.e+_1, 1.e-_1, 0.e1, 1_.e1, 1.eq "1");"#.to_owned(),
            "10|10|10|0.1|10|10|0.1|0|10|1",
        ),
        // G13: no feature; followed by re-enable
        (
            "g13_v516_nofeat_then_use",
            r#"use v5.16; no feature; use feature "state"; my @a = (state (undef) = (10)); print scalar(@a), "|", $a[0];"#.to_owned(),
            "1|10",
        ),
        // G14: return (...), parenthesized sub tails, and if/unless/block tails
        (
            "g14_sub_ret_state",
            r#"use feature "state"; sub f { return (state (undef) = (10, 20)); } my @a = f(); my $s = f(); print scalar(@a), ":", join(",", @a), "|", $s;"#.to_owned(),
            "1:10|2",
        ),
        (
            "g14_sub_ret_my",
            r#"sub f { return (my (undef) = (10, 20)); } my @a = f(); my $s = f(); print scalar(@a), ":", join(",", @a), "|", $s;"#.to_owned(),
            "1:10|2",
        ),
        (
            "g14_eval_ret_state_sc_and_ls",
            r#"use feature "state"; my $s = eval q{ return (state (undef) = (10, 20)) }; my @a = eval q{ return (state (undef) = (10, 20)) }; print "$s|", scalar(@a), ":", join(",", @a);"#.to_owned(),
            "2|1:10",
        ),
        (
            "g14_sub_if_state",
            r#"use feature "state"; sub f { if (1) { state (undef) = (10, 20) } } my @a = f(); my $s = f(); print scalar(@a), ":", join(",", @a), "|", $s;"#.to_owned(),
            "1:10|2",
        ),
        (
            "g14_sub_if_false",
            r#"use feature "state"; sub f { if (0) { state (undef) = (10, 20) } } my @a = f(); my $s = f(); print scalar(@a), "|", $s;"#.to_owned(),
            "1|0",
        ),
        (
            "g14_sub_paren_state",
            r#"use feature "state"; sub f { my $x = 1; (state (undef) = (10, 20)) } my @a = f(); my $s = f(); print scalar(@a), ":", join(",", @a), "|", $s;"#.to_owned(),
            "1:10|2",
        ),
        (
            "g14_eval_if_state_and_my_ls",
            r#"use feature "state"; my @a = eval q{ if (1) { state (undef) = (10, 20) } }; my @b = eval q{ if (1) { my (undef) = (10, 20) } }; print scalar(@a), ":", join(",", @a), "|", scalar(@b), ":", join(",", @b);"#.to_owned(),
            "1:10|1:10",
        ),
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(&code), b"", Some(4096));
        assert_eq!(r.exit_code, 0, "expected exit 0 for {label}: stderr={}", r.stderr);
        assert_eq!(r.stdout, expected, "stdout mismatch for {label}");
    }

    for (label, bad) in [
        (
            "g9_act_const_fc_div_nonnull_err",
            r#"use feature "fc"; sub x2 { "X:@_" } use constant K => fc x2 / 2; print K;"#.to_owned(),
        ),
        (
            "g9_act_out_fc_x2_x_2_err",
            r#"use feature "fc"; sub x2 { "X:@_" } my $v = fc x2 x 2; print $v;"#.to_owned(),
        ),
        (
            "g13_v516_nofeat_state_scalar_err",
            r#"use v5.16; no feature; state $x = 1; print $x;"#.to_owned(),
        ),
        (
            "g13_v516_nofeat_state_named_err",
            r#"use v5.16; no feature "state"; state $x = 1; print $x;"#.to_owned(),
        ),
        (
            "g13_usefeat_nofeat_state_scalar_err",
            r#"use feature "state"; no feature; state $x = 1; print $x;"#.to_owned(),
        ),
        (
            "g10_ovr_printf_fc_scalar_err",
            format!(r#"{OVR}use feature "fc"; my $x = "AB"; printf fc $x;"#),
        ),
        (
            "g11_act_undecl_4p1_err",
            r#"use feature "fc"; sub i { "I:@_" } print length(fc //i *0x0o10.4p1);"#.to_owned(),
        ),
        (
            "g11_act_undecl_p1_err",
            r#"use feature "fc"; sub i { "I:@_" } print length(fc //i *0x0o10.p1);"#.to_owned(),
        ),
        (
            "g11_ovr_i_nullary_4p1_err",
            format!(r#"{OVR}use feature "fc"; sub i () {{ 4 }} print length(fc //i *0x0o10.4p1);"#),
        ),
        (
            "g11_ovr_i_undecl_4p1_err",
            format!(r#"{OVR}use feature "fc"; print length(fc //i *0x0o10.4p1);"#),
        ),
        ("g12_1_dot_e_err", r#"print 1.e;"#.to_owned()),
        ("g12_1_dot_efoo_err", r#"print 1.efoo;"#.to_owned()),
        ("g12_1_dot_epfoo_err", r#"print 1.e+foo;"#.to_owned()),
        ("g12_1_dot_eu_err", r#"print 1.e_;"#.to_owned()),
        ("g12_1_dot_e1foo_err", r#"print 1.e1foo;"#.to_owned()),
        (
            "g13_v516_nofeat_undef_err",
            r#"use v5.16; no feature; my @a = state (undef); print scalar(@a);"#.to_owned(),
        ),
        (
            "g13_v516_nofeat_assign_err",
            r#"use v5.16; no feature; my @a = (state (undef) = (10)); print scalar(@a);"#.to_owned(),
        ),
        (
            "g13_usefeat_nofeat_undef_err",
            r#"use feature "state"; no feature; my @a = state (undef); print scalar(@a);"#.to_owned(),
        ),
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(&bad), b"", Some(4096));
        assert_ne!(r.exit_code, 0, "expected error for {label}: stdout={}", r.stdout);
        assert_eq!(r.stdout, "", "expected empty stdout on error for {label}");
        assert!(
            !r.stderr.contains('\0')
                && !r.stderr.contains("fc_proto0_dual")
                && !r.stderr.contains("fc_stmt_dual")
                && !r.stderr.contains("const_feat_key")
                && !r.stderr.contains("const_feat_call")
                && !r.stderr.contains("ovr_bareword")
                && !r.stderr.contains("feat_expr_dual"),
            "internal sentinel leaked in stderr for {label}: {:?}",
            r.stderr
        );
    }
}

/// Regression closure for V20 R3 parity gaps G15-G20 (PT-01, PT-02, SE-04):
/// - G15: `fc`/`say` `x2` concat precedence, non-const comma folding, and `* $y` / `% 2` arg parity
/// - G16: space-separated indirect filehandle `fc (...)` and bareword-only `printf fc $x`
/// - G17: overridden `fc //i *...` radix/float compile errors and `1.e+1` constant folding
/// - G18: unconditional decimal trailing-dot float lexing (`1.ne`, `1.if`, reject `1.foo`/`1."a"`)
/// - G19: multi-element `return`, logical tails, and postfix `if`/`unless` list-assign context
/// - G20: empty-argument `use feature;` compile-time rejection unless `feature.pm` is overridden
#[test]
fn final_closure_v20_r4_g15_to_g20() {
    const OVR: &str = r#"BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; } "#;

    for (label, code, expected) in [
        // G15: fc/say x2 precedence, comma folding, and * $y / % 2
        (
            "g15_act_fc_dot",
            r#"use feature "fc"; sub x2 { "AB" } my $r = fc x2 . "Z"; print $r;"#.to_owned(),
            "abz",
        ),
        (
            "g15_act_const_fc_dot",
            r#"use feature "fc"; sub x2 () { "AB" } use constant K => fc x2 . "Z"; print K;"#.to_owned(),
            "abz",
        ),
        (
            "g15_act_fc_bind_dot",
            r#"use feature "fc"; sub x2 { "AB" } my $r = fc x2 =~ /A/ . "Z"; print $r;"#.to_owned(),
            "1z",
        ),
        (
            "g15_act_fc_mul_comma",
            r#"use feature "fc"; sub x2 { join(":", @_) } my @a = (fc x2 * 2, 3); print join("|", @a);"#.to_owned(),
            "*main::2:3",
        ),
        (
            "g15_act_fc_add_comma",
            r#"use feature "fc"; sub x2 { join(":", @_) } my @a = (fc x2 + 1, 2); print join("|", @a);"#.to_owned(),
            "1:2",
        ),
        (
            "g15_act_say_mul_comma",
            r#"use feature "say"; sub x2 { join(":", @_) } say x2 * 2, 3;"#.to_owned(),
            "*main::2:3\n",
        ),
        (
            "g15_act_say_add_comma",
            r#"use feature "say"; sub x2 { join(":", @_) } say x2 + 1, 2;"#.to_owned(),
            "1:2\n",
        ),
        (
            "g15_act_fc_mul_var",
            r#"use feature "fc"; sub x2 { join(":", @_) } my $y = 3; my $r = fc x2 * $y; print $r;"#.to_owned(),
            "*main::3",
        ),
        (
            "g15_act_fc_mod_num",
            r#"use feature "fc"; sub x2 { 9 } my $r = fc x2 % 2; print $r;"#.to_owned(),
            "9",
        ),
        (
            "g15_act_const_fc_mod_num",
            r#"use feature "fc"; sub x2 { 9 } use constant K => fc x2 % 2; print K;"#.to_owned(),
            "9",
        ),
        // G16: space-separated indirect filehandle `fc (...)`
        (
            "g16_ovr_print_sp_paren_open",
            format!(r#"{OVR}use feature "fc"; my $b=""; open(my $fh, ">", \$b); *fc = $fh; print fc (1+2); print "BUF=[$b]";"#),
            "BUF=[3]",
        ),
        (
            "g16_ovr_say_sp_paren_open",
            format!(r#"use feature "say"; {OVR}use feature "fc"; my $b=""; open(my $fh, ">", \$b); *fc = $fh; say fc (1+2); print "BUF=[$b]";"#),
            "BUF=[3\n]",
        ),
        (
            "g16_ovr_csay_sp_paren_open",
            format!(r#"{OVR}use feature "fc"; my $b=""; open(my $fh, ">", \$b); *fc = $fh; CORE::say fc (1+2); print "BUF=[$b]";"#),
            "BUF=[3\n]",
        ),
        (
            "g16_ovr_printf_sp_paren_open",
            format!(r#"{OVR}use feature "fc"; my $b=""; open(my $fh, ">", \$b); *fc = $fh; printf fc ("%s", "AB"); print "BUF=[$b]";"#),
            "BUF=[AB]",
        ),
        (
            "g16_act_print_sp_paren",
            r#"use feature "fc"; print fc (1+2);"#.to_owned(),
            "3",
        ),
        (
            "g16_act_print_sp_paren_bind_dot",
            r#"use v5.16; my $x = "ab"; print fc ($x) =~ /a/ . "Z";"#.to_owned(),
            "1Z",
        ),
        (
            "g16_nofeat_printf_openfc_var",
            r#"my $b=""; open(fc, ">", \$b); my $x="AB"; printf fc $x; print "BUF=[$b]";"#.to_owned(),
            "BUF=[AB]",
        ),
        (
            "g16_say_obj_sp_paren",
            format!(r#"{OVR}*say = sub {{ print "SUB:@_\n" }}; use feature "say"; package Obj; sub say {{ print "OBJ:@_\n" }} package main; say Obj ("hi", "yo");"#),
            "OBJ:Obj hi yo\n",
        ),
        (
            "g16_print_pkg_fh_sp_paren",
            r#"package Foo; package main; open(my $fh, ">", \my $buf); *Foo = $fh; print Foo ("hi"); print "BUF=$buf";"#.to_owned(),
            "BUF=hi",
        ),
        // G17: overridden fc //i *1.e+1 & *0x0o10.4p1
        (
            "g17_ovr_const_1ep1",
            format!(r#"{OVR}use feature "fc"; use constant fc => "FC"; sub i {{ "I:@_" }} print length(fc //i *1.e+1);"#),
            "2",
        ),
        (
            "g17_ovr_subfc_undef_1ep1",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} print(fc //i *1.e+1);"#),
            "I:1",
        ),
        (
            "g17_ovr_undecl_0x0o10_4p1",
            format!(r#"{OVR}use feature "fc"; sub i {{ "I:@_" }} print length(fc //i *0x0o10.4p1);"#),
            "2",
        ),
        // G18: trailing-dot decimal floats before word ops and statement modifiers
        (
            "g18_word_ops",
            r#"print join("|", 1.ne "2", 1.lt "2", 1.gt "0", 1.le "1", 1.ge "1", 1.cmp "1", 1.x 3, (1.and 2), (1.or 2), (1.xor 0));"#.to_owned(),
            "1|1|1|1|1|0|111|2|1|1",
        ),
        (
            "g18_stmt_mods",
            r#"print 1.if 1; print "|"; print 1.unless 0; print "|"; print 1.for 1; print "|"; print 1.while 0; print "|END";"#.to_owned(),
            "1|1|1||END",
        ),
        // G19: multi-element return, logical tails, and postfix if/unless list-assign context
        (
            "g19_ret_multi_state",
            r#"use feature "state"; sub f { return (1, state (undef) = (10, 20)); } my @a = f(); my $s = f(); print scalar(@a), ":", join(",", @a), "|", $s;"#.to_owned(),
            "2:1,10|2",
        ),
        (
            "g19_ret_multi_my",
            r#"sub f { return (1, my (undef) = (10, 20)); } my @a = f(); my $s = f(); print scalar(@a), ":", join(",", @a), "|", $s;"#.to_owned(),
            "2:1,10|2",
        ),
        (
            "g19_eval_ret_multi_state",
            r#"use feature "state"; my @a = eval q{ return (1, state (undef) = (10, 20)) }; my $s = eval q{ return (1, state (undef) = (10, 20)) }; print scalar(@a), ":", join(",", @a), "|", $s;"#.to_owned(),
            "2:1,10|2",
        ),
        (
            "g19_ret_multi_logical_wrap",
            r#"use feature "state"; sub f { return (1, (1 && (state (undef) = (10, 20)))); } sub g { return (1, (0 || (my (undef) = (10, 20)))); } my @a=f(); my $s=f(); my @b=g(); my $t=g(); print scalar(@a), ":", join(",", @a), "|", $s, ";", scalar(@b), ":", join(",", @b), "|", $t;"#.to_owned(),
            "2:1,10|2;2:1,10|2",
        ),
        (
            "g19_logical_tails_state",
            r#"use feature "state"; sub f1 { 1 && (state (undef) = (10, 20)) } sub f2 { 0 || (state (undef) = (10, 20)) } sub f3 { undef // (state (undef) = (10, 20)) } sub f4 { 1 and (state (undef) = (10, 20)) } sub f5 { 0 or (state (undef) = (10, 20)) } my @r; for my $fn (\&f1,\&f2,\&f3,\&f4,\&f5) { my @a=$fn->(); my $s=$fn->(); push @r, scalar(@a).":".join(",",@a)."|".$s; } print join(";", @r);"#.to_owned(),
            "1:10|2;1:10|2;1:10|2;1:10|2;1:10|2",
        ),
        (
            "g19_mod_if_unless_state_and_my",
            r#"use feature "state"; sub f1 { (state (undef) = (10, 20)) if 1; } sub f2 { (state (undef) = (10, 20)) unless 0; } sub f3 { (state (undef) = (10, 20)) if 0; } sub f4 { (my (undef) = (10, 20)) if 1; } my @a1=f1(); my $s1=f1(); my @a2=f2(); my $s2=f2(); my @a3=f3(); my $s3=f3(); my @a4=f4(); my $s4=f4(); print join(";", scalar(@a1).":$a1[0]|$s1", scalar(@a2).":$a2[0]|$s2", scalar(@a3).":$a3[0]|$s3", scalar(@a4).":$a4[0]|$s4");"#.to_owned(),
            "1:10|2;1:10|2;1:0|0;1:10|2",
        ),
        (
            "g19_eval_mod_if_state",
            r#"use feature "state"; my @a = eval q{ (state (undef) = (10, 20)) if 1 }; my $s = eval q{ (state (undef) = (10, 20)) if 1 }; print scalar(@a), ":", join(",", @a), "|", $s;"#.to_owned(),
            "1:10|2",
        ),
        // G20: overridden empty `use feature;` succeeds
        (
            "g20_ovr_use_feature_empty",
            format!(r#"{OVR}use feature; print 1;"#),
            "1",
        ),
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(&code), b"", Some(4096));
        assert_eq!(r.exit_code, 0, "expected exit 0 for {label}: stderr={}", r.stderr);
        assert_eq!(r.stdout, expected, "stdout mismatch for {label}");
    }

    for (label, bad) in [
        (
            "g15_const_mul_undef_var_err",
            r#"use feature "fc"; sub x2 { join(":", @_) } my $y = 3; use constant K => fc x2 * $y; print K;"#.to_owned(),
        ),
        (
            "g16_nofeat_printf_starfc_var_err",
            r#"my $b=""; open(my $fh, ">", \$b); *fc = $fh; my $x = "AB"; printf fc $x;"#.to_owned(),
        ),
        (
            "g16_act_printf_sp_paren_multi_err",
            r#"use feature "fc"; printf fc ("%s", "AB");"#.to_owned(),
        ),
        (
            "g17_ovr_undecl_0x1_4p1_err",
            format!(r#"{OVR}use feature "fc"; sub i {{ "I:@_" }} print length(fc //i *0x1.4p1);"#),
        ),
        (
            "g17_ovr_undecl_0x1_p1_err",
            format!(r#"{OVR}use feature "fc"; sub i {{ "I:@_" }} print length(fc //i *0x1.p1);"#),
        ),
        (
            "g17_ovr_undecl_0x1_u4p1_err",
            format!(r#"{OVR}use feature "fc"; sub i {{ "I:@_" }} print length(fc //i *0x1._4p1);"#),
        ),
        (
            "g17_ovr_undecl_0x0b1_2p1_err",
            format!(r#"{OVR}use feature "fc"; sub i {{ "I:@_" }} print length(fc //i *0x0b1.2p1);"#),
        ),
        (
            "g17_ovr_undecl_0o10_4p1_err",
            format!(r#"{OVR}use feature "fc"; sub i {{ "I:@_" }} print length(fc //i *0o10.4p1);"#),
        ),
        (
            "g17_ovr_undecl_0b1_p1_err",
            format!(r#"{OVR}use feature "fc"; sub i {{ "I:@_" }} print length(fc //i *0b1.p1);"#),
        ),
        (
            "g17_ovr_const_0x1_u4p1_err",
            format!(r#"{OVR}use feature "fc"; use constant fc => "FC"; sub i {{ "I:@_" }} print length(fc //i *0x1._4p1);"#),
        ),
        ("g18_1_dot_foo_err", r#"print 1.foo;"#.to_owned()),
        ("g18_1_dot_bar_err", r#"print 1.bar;"#.to_owned()),
        ("g18_1_dot_str_err", r#"print 1."a";"#.to_owned()),
        ("g18_1_dot_var_err", r#"my $x="a"; print 1.$x;"#.to_owned()),
        ("g18_1_dot_par_err", r#"print 1.(2);"#.to_owned()),
        (
            "g20_use_feature_empty_err",
            r#"use v5.16; use feature; my @a = (state (undef) = (10)); print scalar(@a);"#.to_owned(),
        ),
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(&bad), b"", Some(4096));
        assert_ne!(r.exit_code, 0, "expected error for {label}: stdout={}", r.stdout);
        assert_eq!(r.stdout, "", "expected empty stdout on error for {label}");
        assert!(
            !r.stderr.contains('\0')
                && !r.stderr.contains("fc_proto0_dual")
                && !r.stderr.contains("fc_stmt_dual")
                && !r.stderr.contains("const_feat_key")
                && !r.stderr.contains("const_feat_call")
                && !r.stderr.contains("ovr_bareword")
                && !r.stderr.contains("feat_expr_dual"),
            "internal sentinel leaked in stderr for {label}: {:?}",
            r.stderr
        );
    }
}

/// PT-01, PT-02, PT-03, SE-04: non-nullary `sub x2` sigil/operator parity (`% Ident`, `& Ident`,
/// `& $var`, `<<`), empty `print`/`say`/`printf fc ()` & capitalized indirect filehandle
/// `printf FOO $x`, overridden `fc //i *1.<term>` & leading-zero multi-digit `*010` rejection,
/// float literals followed by `y///`/`\`/`~`/`!` and whitespace-separated terms, and
/// `state`/`my (undef) = (...)` list-assignment context through `eval {}` / `do {}`.
#[test]
fn final_closure_v20_r5_g21_to_g25() {
    const OVR: &str = r#"BEGIN { $INC{"feature.pm"}=1; *feature::import=sub{}; } "#;

    for (label, code, expected) in [
        // G21: % Ident, & Ident, & $var, << after non-nullary sub x2
        (
            "g21_fc_x2_pct_hash",
            r#"use feature "fc"; sub x2 { join(":", @_) } our %h = (a => 1); my $r = fc x2 % h; print $r;"#.to_owned(),
            "a:1",
        ),
        (
            "g21_const_fc_x2_pct_hash_rt",
            r#"use feature "fc"; sub x2 { join(":", @_) } our %h = (a => 1); use constant K => fc x2 % h; print K;"#.to_owned(),
            "",
        ),
        (
            "g21_const_fc_x2_pct_hash_begin",
            r#"use feature "fc"; sub x2 { join(":", @_) } BEGIN { our %h = (a => 1); } use constant K => fc x2 % h; print K;"#.to_owned(),
            "a:1",
        ),
        (
            "g21_say_x2_pct_hash",
            r#"use feature "say"; sub x2 { join(":", @_) } our %h = (a => 1); say x2 % h;"#.to_owned(),
            "a:1\n",
        ),
        (
            "g21_fc_x2_amp_sub",
            r#"use feature "fc"; sub x2 { join(":", @_) } sub g { "G" } my $r = fc x2 & g; print $r;"#.to_owned(),
            "g",
        ),
        (
            "g21_const_fc_x2_amp_sub",
            r#"use feature "fc"; sub x2 { join(":", @_) } sub g { "G" } use constant K => fc x2 & g; print K;"#.to_owned(),
            "g",
        ),
        (
            "g21_say_x2_amp_sub",
            r#"use feature "say"; sub x2 { join(":", @_) } sub g { "G" } say x2 & g;"#.to_owned(),
            "G\n",
        ),
        (
            "g21_fc_x2_amp_coderef",
            r#"use feature "fc"; sub x2 { join(":", @_) } my $y = sub { "CR" }; my $r = fc x2 & $y; print $r;"#.to_owned(),
            "cr",
        ),
        (
            "g21_ovr_fc_x2_amp_var",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ 5 }} sub x2 {{ 9 }} my $y = 3; my $r = fc x2 & $y; print $r;"#),
            "3",
        ),
        (
            "g21_ovr_const_fc_x2_shl",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ 5 }} sub x2 {{ 1 }} use constant K => fc x2 << 2; print K;"#),
            "220",
        ),
        // G22: active print/say/printf fc () + overridden print fc () + capitalized printf FOO $x
        (
            "g22_act_print_fc_empty",
            r#"use feature "fc"; $_ = "AB"; print fc ();"#.to_owned(),
            "ab",
        ),
        (
            "g22_act_say_fc_empty",
            r#"use feature "fc", "say"; $_ = "AB"; say fc ();"#.to_owned(),
            "ab\n",
        ),
        (
            "g22_act_printf_fc_empty",
            r#"use feature "fc"; $_ = "AB"; printf fc ();"#.to_owned(),
            "ab",
        ),
        (
            "g22_act_print_fc_empty_concat",
            r#"use feature "fc"; $_ = "AB"; print fc () . "Z";"#.to_owned(),
            "abZ",
        ),
        (
            "g22_ovr_print_fc_empty",
            format!(r#"{OVR}use feature "fc"; $_ = "AB"; my $b=""; open(my $fh, ">", \$b); *fc = $fh; print fc (); print "B=[$b]";"#),
            "B=[]",
        ),
        (
            "g22_printf_upper_FOO",
            r#"my $buf=""; open(my $fh, ">", \$buf); *FOO = $fh; my $x = "AB"; printf FOO $x; print "BUF=[$buf]";"#.to_owned(),
            "BUF=[AB]",
        ),
        (
            "g22_printf_title_Foo",
            r#"my $buf=""; open(my $fh, ">", \$buf); *Foo = $fh; my $x = "AB"; printf Foo $x; print "BUF=[$buf]";"#.to_owned(),
            "BUF=[AB]",
        ),
        (
            "g22_printf_upper_FOO_1",
            r#"my $buf=""; open(my $fh, ">", \$buf); *FOO_1 = $fh; my $x = "AB"; printf FOO_1 $x; print "BUF=[$buf]";"#.to_owned(),
            "BUF=[AB]",
        ),
        (
            "g22_printf_paren_FOO",
            r#"my $buf=""; open(my $fh, ">", \$buf); *FOO = $fh; my $x = "AB"; printf(FOO $x); print "BUF=[$buf]";"#.to_owned(),
            "BUF=[AB]",
        ),
        (
            "g22_printf_pkg_FOO",
            r#"my $buf=""; open(my $fh, ">", \$buf); *Pkg::FOO = $fh; my $x = "hi"; printf Pkg::FOO $x; print "BUF=[$buf]";"#.to_owned(),
            "BUF=[hi]",
        ),
        (
            "g22_printf_paren_pkg_FOO",
            r#"my $buf=""; open(my $fh, ">", \$buf); *Pkg::FOO = $fh; my $x = "hi"; printf(Pkg::FOO $x); print "BUF=[$buf]";"#.to_owned(),
            "BUF=[hi]",
        ),
        // G23: overridden fc //i *1.<term>
        (
            "g23_ovr_undecl_1p1",
            format!(r#"{OVR}use feature "fc"; sub i {{ "I:@_" }} print length(fc //i *1.p1);"#),
            "2",
        ),
        (
            "g23_ovr_const_1p1",
            format!(r#"{OVR}use feature "fc"; use constant fc => "FC"; sub i {{ "I:@_" }} print length(fc //i *1.p1);"#),
            "2",
        ),
        (
            "g23_ovr_subfc_1p1",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} print(fc //i *1.p1);"#),
            "I:*main::1p1",
        ),
        (
            "g23_ovr_undecl_1_terms",
            format!(r#"{OVR}use feature "fc"; sub i {{ "I:@_" }} my $x=5; print join("|", length(fc //i *1.p+1), length(fc //i *1._p1), length(fc //i *1."a"), length(fc //i *1.!0), length(fc //i *1.y/a/b/));"#),
            "2|2|2|2|2",
        ),
        (
            "g23_ovr_subfc_1_terms",
            format!(r#"{OVR}use feature "fc"; sub fc () {{ undef }} sub i {{ "I:@_" }} my $x=5; print join("|", (fc //i *1."a"), (fc //i *1.$x), (fc //i *1.(2)), (fc //i *1.!0), (fc //i *1.foo));"#),
            "I:*main::1a|I:*main::15|I:*main::12|I:*main::11|I:*main::1foo",
        ),
        // G24: valid float operators preserved
        (
            "g24_valid_float_ops",
            r#"print join("|", (1. != 2 ? 1 : 0), (1. !~ /z/ ? 1 : 0), (1.0 == 1 ? 1 : 0));"#.to_owned(),
            "1|1|1",
        ),
        // G25: state/my (undef) = (...) through eval {} / do {}
        (
            "g25_return_eval_state_undef",
            r#"use feature "state"; sub f { return eval { state (undef) = (10, 20) }; } my @a = f(); my $s = f(); print scalar(@a), ":", join(",", @a), "|", $s;"#.to_owned(),
            "1:10|2",
        ),
        (
            "g25_eval_if_state_undef",
            r#"use feature "state"; sub f { eval { (state (undef) = (10, 20)) if 1 } if 1; } my @a = f(); my $s = f(); print scalar(@a), ":", join(",", @a), "|", $s;"#.to_owned(),
            "1:10|2",
        ),
        (
            "g25_and_do_state_undef",
            r#"use feature "state"; sub f { 1 && do { state (undef) = (10, 20) } } my @a = f(); my $s = f(); print scalar(@a), ":", join(",", @a), "|", $s;"#.to_owned(),
            "1:10|2",
        ),
        (
            "g25_ternary_do_state_undef",
            r#"use feature "state"; sub f { 1 ? do { state (undef) = (10, 20) } : 0 } my @a = f(); my $s = f(); print scalar(@a), ":", join(",", @a), "|", $s;"#.to_owned(),
            "1:10|2",
        ),
        (
            "g25_do_and_if_state_undef",
            r#"use feature "state"; sub f { do { 1 && (state (undef) = (10, 20)) } if 1; } my @a = f(); my $s = f(); print scalar(@a), ":", join(",", @a), "|", $s;"#.to_owned(),
            "1:10|2",
        ),
        (
            "g25_eval_and_if_state_undef",
            r#"use feature "state"; sub f { eval { 1 && (state (undef) = (10, 20)) } if 1; } my @a = f(); my $s = f(); print scalar(@a), ":", join(",", @a), "|", $s;"#.to_owned(),
            "1:10|2",
        ),
        (
            "g25_return_do_my_undef",
            r#"sub f { return do { my (undef) = (10, 20) }; } my @a = f(); my $s = f(); print scalar(@a), ":", join(",", @a), "|", $s;"#.to_owned(),
            "1:10|2",
        ),
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(&code), b"", Some(4096));
        assert_eq!(r.exit_code, 0, "expected exit 0 for {label}: stderr={}", r.stderr);
        assert_eq!(r.stdout, expected, "stdout mismatch for {label}");
    }

    for (label, bad) in [
        (
            "g21_fc_x2_amp_num_err",
            r#"use feature "fc"; sub x2 { join(":", @_) } my $y = 3; my $r = fc x2 & $y; print $r;"#.to_owned(),
        ),
        (
            "g21_const_fc_x2_amp_num_err",
            r#"use feature "fc"; sub x2 { join(":", @_) } my $y = 3; use constant K => fc x2 & $y; print K;"#.to_owned(),
        ),
        (
            "g21_say_x2_amp_num_err",
            r#"use feature "say"; sub x2 { join(":", @_) } my $y = 3; say x2 & $y;"#.to_owned(),
        ),
        (
            "g21_fc_x2_shl_err",
            r#"use feature "fc"; sub x2 { 1 } my $r = fc x2 << 2; print $r;"#.to_owned(),
        ),
        (
            "g21_const_fc_x2_shl_err",
            r#"use feature "fc"; sub x2 { 1 } use constant K => fc x2 << 2; print K;"#.to_owned(),
        ),
        (
            "g22_printf_lower_bar_err",
            r#"my $buf=""; open(my $fh, ">", \$buf); *bar = $fh; my $x = "AB"; printf bar $x;"#.to_owned(),
        ),
        (
            "g23_star_010_5_err",
            r#"print *010.5;"#.to_owned(),
        ),
        (
            "g23_ovr_undecl_010_5_err",
            format!(r#"{OVR}use feature "fc"; sub i {{ "I:@_" }} print length(fc //i *010.5);"#),
        ),
        (
            "g23_ovr_undecl_010_e1_err",
            format!(r#"{OVR}use feature "fc"; sub i {{ "I:@_" }} print length(fc //i *010.e1);"#),
        ),
        (
            "g23_ovr_undecl_010_eplus1_err",
            format!(r#"{OVR}use feature "fc"; sub i {{ "I:@_" }} print length(fc //i *010.e+1);"#),
        ),
        (
            "g23_ovr_undecl_010_p1_err",
            format!(r#"{OVR}use feature "fc"; sub i {{ "I:@_" }} print length(fc //i *010.p1);"#),
        ),
        (
            "g23_act_subfc_1p1_err",
            r#"use feature "fc"; sub fc () { undef } sub i { "I:@_" } print(fc //i *1.p1);"#.to_owned(),
        ),
        ("g24_1_dot_y_err", r#"print 1.y/a/b/;"#.to_owned()),
        ("g24_assign_1_dot_y_err", r#"my $r = 1.y/a/b/; print $r;"#.to_owned()),
        ("g24_1_dot_bs_err", r#"my $x=1; print 1.\$x;"#.to_owned()),
        ("g24_1_dot_tilde_err", r#"print 1.~0;"#.to_owned()),
        ("g24_1_dot_bang_err", r#"print 1.!0;"#.to_owned()),
        ("g24_1_0_bs_err", r#"my $x=1; print 1.0\$x;"#.to_owned()),
        ("g24_1_0_tilde_err", r#"print 1.0~0;"#.to_owned()),
        ("g24_1_0_bang_err", r#"print 1.0!0;"#.to_owned()),
        ("g24_sp_bs_err", r#"my $x=1; print 1. \$x;"#.to_owned()),
        ("g24_sp_tilde_err", r#"print 1. ~0;"#.to_owned()),
        ("g24_sp_bang_err", r#"print 1. !0;"#.to_owned()),
        ("g24_sp_y_err", r#"print 1. y/a/b/;"#.to_owned()),
        ("g24_sp_str_err", r#"print 1. "a";"#.to_owned()),
        ("g24_sp_subst_err", r#"print 1. s/a/b/;"#.to_owned()),
        ("g24_sp_match_err", r#"print 1. m/a/;"#.to_owned()),
        ("g24_sp_qr_err", r#"print 1. qr/a/;"#.to_owned()),
        ("g24_sp_q_err", r#"print 1. q/a/;"#.to_owned()),
        ("g24_sp_assign_str_err", r#"my $r = 1. "a"; print $r;"#.to_owned()),
        (
            "g21_fc_x2_amp_3_err",
            r#"use feature "fc"; sub x2 { 7 } my $r = fc x2 & 3; print $r;"#.to_owned(),
        ),
        (
            "g21_say_x2_amp_3_err",
            r#"use feature "say"; sub x2 { 7 } my $r = say x2 & 3; print $r;"#.to_owned(),
        ),
        (
            "g21_const_fc_x2_amp_3_err",
            r#"use feature "fc"; sub x2 { 7 } use constant K => fc x2 & 3; print K;"#.to_owned(),
        ),
        (
            "g21_print_fc_x2_shl_err",
            r#"use feature "fc"; sub x2 { 7 } print fc x2 << 2;"#.to_owned(),
        ),
        (
            "g21_print_fc_x2_amp3_err",
            r#"use feature "fc"; sub x2 { 7 } print fc x2 & 3;"#.to_owned(),
        ),
        (
            "g21_print_fc_x2_slash_err",
            r#"use feature "fc"; sub x2 { 6 } print fc x2 / 2;"#.to_owned(),
        ),
        (
            "g21_print_fc_x2_x3_err",
            r#"use feature "fc"; sub x2 { "A" } print fc x2 x 3;"#.to_owned(),
        ),
        (
            "g22_printf_main_FOO_err",
            r#"my $buf=""; open(my $fh, ">", \$buf); *main::FOO = $fh; my $x = "hi"; printf main::FOO $x;"#.to_owned(),
        ),
        (
            "g23_act_1_us_p1_err",
            r#"use feature "fc"; sub i { 2 } my $r = fc //i *1_.p1; print $r;"#.to_owned(),
        ),
        (
            "g23_act_1_0_us_p1_err",
            r#"use feature "fc"; sub i { 2 } my $r = fc //i *1_0.p1; print $r;"#.to_owned(),
        ),
        ("g24_print_1_dot_brack_err", r#"print 1. [2];"#.to_owned()),
        ("g24_print_0x1p2_brack_err", r#"print 0x1p2[2];"#.to_owned()),
        ("g24_return_1_dot_2_err", r#"sub f { return 1. 2; } print f();"#.to_owned()),
        ("g24_return_1_dot_y_err", r#"sub f { return 1. y/a/b/; } print f();"#.to_owned()),
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(&bad), b"", Some(4096));
        assert_ne!(r.exit_code, 0, "expected error for {label}: stdout={}", r.stdout);
        assert_eq!(r.stdout, "", "expected empty stdout on error for {label}");
        assert!(
            !r.stderr.contains('\0')
                && !r.stderr.contains("fc_proto0_dual")
                && !r.stderr.contains("fc_stmt_dual")
                && !r.stderr.contains("const_feat_key")
                && !r.stderr.contains("const_feat_call")
                && !r.stderr.contains("ovr_bareword")
                && !r.stderr.contains("feat_expr_dual"),
            "internal sentinel leaked in stderr for {label}: {:?}",
            r.stderr
        );
    }
}





