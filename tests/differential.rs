use std::fs;
use std::process::Command;

const PERLRS_BIN: &str = env!("CARGO_BIN_EXE_perlrs");

fn run_bin(bin: &str, args: &[&str], stdin_data: Option<&str>) -> (String, i32) {
    let mut cmd = Command::new(bin);
    cmd.args(args);
    if stdin_data.is_some() {
        cmd.stdin(std::process::Stdio::piped());
    }
    cmd.stdout(std::process::Stdio::piped());
    cmd.stderr(std::process::Stdio::piped());
    let mut child = cmd.spawn().expect("failed to spawn binary");
    if let Some(data) = stdin_data {
        use std::io::Write;
        child.stdin.as_mut().unwrap().write_all(data.as_bytes()).unwrap();
    }
    let out = child.wait_with_output().expect("wait failed");
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        out.status.code().unwrap_or(-1),
    )
}

fn assert_matches_perl(name: &str, code: &str) {
    let (got, got_code) = run_bin(PERLRS_BIN, &["-e", code], None);
    let (exp, exp_code) = run_bin("perl", &["-e", code], None);
    assert_eq!(
        got_code, exp_code,
        "[{}] exit code mismatch: perlrs={} perl={}\ncode:\n{}\nperlrs out: {:?}\nperl out: {:?}",
        name, got_code, exp_code, code, got, exp
    );
    assert_eq!(
        got, exp,
        "[{}] stdout mismatch!\ncode:\n{}\nperlrs: {:?}\nperl:   {:?}",
        name, code, got, exp
    );
}

fn assert_cli_matches_perl(name: &str, args: &[&str], stdin_data: Option<&str>) {
    let (got, got_code) = run_bin(PERLRS_BIN, args, stdin_data);
    let (exp, exp_code) = run_bin("perl", args, stdin_data);
    assert_eq!(
        got_code, exp_code,
        "[{}] exit code mismatch: perlrs={} perl={}",
        name, got_code, exp_code
    );
    assert_eq!(
        got, exp,
        "[{}] stdout mismatch!\nargs: {:?}\nperlrs: {:?}\nperl:   {:?}",
        name, args, got, exp
    );
}

#[test]
fn diff_arithmetic_and_precedence() {
    assert_matches_perl("arith", r#"
        print 2 + 3 * 4, "\n";
        print (2 + 3) * 4, "\n";
        print 2 ** 10, "\n";
        print 17 % 5, "\n";
        print int(7 / 2), "\n";
    "#);
}

#[test]
fn diff_coercions_and_truthiness() {
    assert_matches_perl("coercions", r#"
        print ("10" + "25"), "\n";
        print ("3.5" * 2), "\n";
        print ("42px" + 8), "\n";
        print (("0" ? "T" : "F"), ("00" ? "T" : "F"), ("" ? "T" : "F"), (" " ? "T" : "F"), "\n");
        print (undef ? "T" : "F"), (defined(undef) ? "T" : "F"), "\n";
    "#);
}

#[test]
fn diff_string_ops_and_magic_inc() {
    assert_matches_perl("string_ops", r#"
        my $s = "ab" x 3;
        $s .= "!";
        print "$s\n";
        my $a = "a";
        $a++;
        print "$a\n";
        my $z = "z";
        $z++;
        print "$z\n";
        my $c = "A9";
        $c++;
        print "$c\n";
        print length($s), " ", uc("hi"), " ", lc("BYE"), " ", ucfirst("perl"), "\n";
        print substr("hello world", 6, 5), " ", substr("hello world", -5), "\n";
        print index("banana", "na"), " ", rindex("banana", "na"), "\n";
        print ord("A"), " ", chr(66), " ", hex("ff"), " ", oct("0755"), "\n";
    "#);
}

#[test]
fn diff_defined_or_and_short_circuit() {
    assert_matches_perl("def_or", r#"
        my $x;
        my $y = $x // "fallback";
        print "$y\n";
        my $z = 0;
        print ($z // "bad"), "\n";
        print ($z || "good"), "\n";
        $x //= "set";
        print "$x\n";
    "#);
}

#[test]
fn diff_control_flow_and_loops() {
    assert_matches_perl("control_flow", r#"
        my $sum = 0;
        for (my $i = 1; $i <= 10; $i++) {
            next if $i % 2 == 0;
            $sum += $i;
        }
        print "sum=$sum\n";
        my $k = 5;
        print "ok\n" unless $k < 3;
        my $out = "";
        OUTER: for my $i (1..3) {
            for my $j (1..3) {
                last OUTER if $i == 2 && $j == 2;
                $out .= "$i$j,";
            }
        }
        print "$out\n";
    "#);
}

#[test]
fn diff_arrays_and_list_ops() {
    assert_matches_perl("arrays", r#"
        my @a = (1, 2, 3);
        push @a, 4, 5;
        my $p = pop @a;
        my $s = shift @a;
        unshift @a, 10;
        print "$p $s ", join(",", @a), " len=", scalar(@a), " last=$#a\n";
        my @r = reverse @a;
        print join("-", @r), "\n";
        my $rs = reverse "hello";
        print "$rs\n";
        my @sl = @a[0, 2];
        print join(":", @sl), "\n";
    "#);
}

#[test]
fn diff_splice() {
    assert_matches_perl("splice", r#"
        my @a = qw(a b c d e);
        my @rem = splice(@a, 1, 2, "X", "Y", "Z");
        print join(",", @rem), "|", join(",", @a), "\n";
    "#);
}

#[test]
fn diff_hashes_and_slices() {
    assert_matches_perl("hashes", r#"
        my %h = (foo => 1, bar => 2, baz => 3);
        $h{qux} = 4;
        delete $h{bar};
        print exists($h{foo}) ? "Y" : "N", exists($h{bar}) ? "Y" : "N", "\n";
        print join(",", sort keys %h), "\n";
        print join(",", @h{'foo', 'qux'}), "\n";
    "#);
}

#[test]
fn diff_nested_refs_and_deref() {
    assert_matches_perl("refs", r#"
        my $data = {
            name => "Perl",
            nums => [10, 20, 30],
            nested => { ok => 1 },
        };
        print $data->{name}, " ", $data->{nums}->[1], " ", $data->{nested}{ok}, "\n";
        my @items = @{$data->{nums}};
        push @items, 40;
        print join(",", @items), "\n";
        print join(",", $data->{nums}->@*), "\n";
        my $x = 5;
        my $rx = \$x;
        $$rx = 99;
        print "$x $$rx\n";
    "#);
}

#[test]
fn diff_list_assignment_and_wantarray() {
    assert_matches_perl("wantarray", r#"
        sub ctx {
            return wantarray ? (10, 20, 30) : "scalar";
        }
        my ($a, $b, @rest) = ctx();
        my $s = ctx();
        print "$a:$b:", join(",", @rest), ":$s\n";
    "#);
}

#[test]
fn diff_closures_and_currying() {
    assert_matches_perl("closures", r#"
        sub make_counter {
            my $n = shift;
            return sub { $n += shift; return $n; };
        }
        my $c1 = make_counter(10);
        my $c2 = make_counter(100);
        print $c1->(5), " ", $c1->(3), " ", $c2->(1), "\n";
    "#);
}

#[test]
fn diff_recursion_fib() {
    assert_matches_perl("fib", r#"
        sub fib {
            my $n = shift;
            return $n if $n < 2;
            return fib($n - 1) + fib($n - 2);
        }
        print fib(15), "\n";
    "#);
}

#[test]
fn diff_local_dynamic_scoping() {
    assert_matches_perl("local", r#"
        our $g = "outer";
        sub inner { print "$g\n"; }
        sub middle {
            local $g = "mid";
            inner();
        }
        inner();
        middle();
        inner();
    "#);
}

#[test]
fn diff_eval_block_and_die() {
    assert_matches_perl("eval_die", r#"
        my $r = eval {
            die "boom!\n";
            return 42;
        };
        print defined($r) ? "def" : "undef", "|$@\n";
        my $ok = eval { return 7 * 6; };
        print "ok=$ok err='$@'\n";
    "#);
}

#[test]
fn diff_eval_string() {
    assert_matches_perl("eval_str", r#"
        my $v = eval '6 * 7';
        print "$v\n";
        eval 'die "bad\n"';
        print "$@";
    "#);
}

#[test]
fn diff_oo_bless_inheritance_super() {
    assert_matches_perl("oo_basic", r#"
        package Animal;
        sub new {
            my ($class, $name) = @_;
            return bless { name => $name }, $class;
        }
        sub speak {
            my $self = shift;
            return $self->{name} . " makes a sound";
        }
        package Dog;
        our @ISA = ('Animal');
        sub speak {
            my $self = shift;
            return $self->SUPER::speak() . " (woof)";
        }
        package main;
        my $d = Dog->new("Rex");
        print ref($d), "|", $d->speak(), "|", $d->isa("Animal") ? 1 : 0, "|", $d->can("speak") ? 1 : 0, "\n";
    "#);
}

#[test]
fn diff_oo_autoload() {
    assert_matches_perl("autoload", r#"
        package Magic;
        our $AUTOLOAD;
        sub new { bless {}, shift }
        sub AUTOLOAD {
            my $self = shift;
            return "called:$AUTOLOAD:" . join(",", @_);
        }
        package main;
        my $m = Magic->new();
        print $m->hello(1, 2), "\n";
    "#);
}

#[test]
fn diff_deterministic_destroy_lifo() {
    assert_matches_perl("destroy_order", r#"
        package Guard;
        sub new { my ($c, $id) = @_; bless { id => $id }, $c; }
        sub DESTROY { my $self = shift; print "bye:$self->{id}\n"; }
        package main;
        {
            my $a = Guard->new(1);
            my $b = Guard->new(2);
            print "in\n";
        }
        print "out\n";
    "#);
}

#[test]
fn diff_regex_match_and_captures() {
    assert_matches_perl("regex_match", r#"
        my $s = "User: alice, Age: 30";
        if ($s =~ /User:\s+(\w+),\s+Age:\s+(\d+)/) {
            print "$1|$2|$&\n";
        }
        my @nums = ("a1 b22 c333" =~ /(\d+)/g);
        print join(",", @nums), "\n";
        print ("FOO" =~ /foo/i ? "Y" : "N"), "\n";
        print ("abc" !~ /\d/ ? "Y" : "N"), "\n";
    "#);
}

#[test]
fn diff_regex_backref_and_lookaround() {
    assert_matches_perl("regex_fancy", r#"
        my $s = "the the quick brown fox";
        print ($s =~ /\b(\w+)\s+\1\b/ ? $1 : "none"), "\n";
        my $p = "10em 42px 8pt";
        print ($p =~ /(\d+)(?=px)/ ? $1 : "none"), "\n";
    "#);
}

#[test]
fn diff_regex_subst_and_eval_and_r() {
    assert_matches_perl("regex_subst", r#"
        my $s = "foo bar foo";
        my $c = ($s =~ s/foo/baz/g);
        print "$c|$s\n";
        my $n = "a1 b2 c3";
        $n =~ s/(\d+)/$1 * 10/ge;
        print "$n\n";
        my $orig = "hello";
        my $copy = $orig =~ s/l/L/gr;
        print "$orig|$copy\n";
        my $rx = qr/\d+/;
        print ("abc123" =~ $rx ? "M" : "N"), "\n";
    "#);
}

#[test]
fn diff_translit_and_split() {
    assert_matches_perl("tr_split", r#"
        my $s = "Hello, World!";
        my $c = ($s =~ tr/a-z/A-Z/);
        print "$c|$s\n";
        my $d = "a1b2c3";
        $d =~ tr/0-9//d;
        print "$d\n";
        my @p = split /[:,]/, "a:b,c:d";
        print join("|", @p), "\n";
        my @w = split ' ', "  one   two\tthree  ";
        print join("|", @w), "\n";
    "#);
}

#[test]
fn diff_map_grep_sort() {
    assert_matches_perl("map_grep_sort", r#"
        my @nums = (5, 2, 9, 1, 7, 3);
        my @evens = grep { $_ % 2 == 1 } @nums;
        my @sq = map { $_ * $_ } @evens;
        my @sorted = sort { $a <=> $b } @sq;
        print join(",", @sorted), "\n";
        print join(",", sort qw(pear apple cherry)), "\n";
        my @rev_s = sort { $b <=> $a } (3, 1, 4, 1, 5);
        print join(",", @rev_s), "\n";
    "#);
}

#[test]
fn diff_sprintf_formatting() {
    assert_matches_perl("sprintf", r#"
        print sprintf("[%05d][%-6s][%.2f][%x][%X][%o][%c][%%]\n", 42, "hi", 3.14159, 255, 255, 64, 65);
    "#);
}

#[test]
fn diff_heredocs_and_interp() {
    assert_matches_perl("heredoc", r#"
        my $who = "Perl";
        my $msg = <<"EOF";
Hello, $who!
Line 2.
EOF
        print $msg;
        my $lit = <<'RAW';
No $who interp
RAW
        print $lit;
        my $case = "\uhello \Uworld\E \LFOO\E";
        print "$case\n";
    "#);
}

#[test]
fn diff_qw_and_ranges() {
    assert_matches_perl("qw_range", r#"
        my @w = qw(alpha beta gamma);
        print join("-", @w), "\n";
        print join(",", 1..5), "\n";
        print join(",", 'a'..'e'), "\n";
    "#);
}

#[test]
fn diff_data_section() {
    let dir = std::env::temp_dir().join("perlrs_test_data");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let script = dir.join("data.pl");
    fs::write(&script, "while (<DATA>) { chomp; print \"[$_]\\n\"; }\n__DATA__\nfirst\nsecond\nthird\n").unwrap();
    assert_cli_matches_perl("data_sec", &[&script.to_string_lossy()], None);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn diff_begin_and_end_order() {
    assert_matches_perl("begin_end", r#"
        END { print "end1\n"; }
        print "main\n";
        BEGIN { print "begin1\n"; }
        END { print "end2\n"; }
        BEGIN { print "begin2\n"; }
    "#);
}

#[test]
fn diff_in_memory_filehandle() {
    assert_matches_perl("mem_fh", r#"
        my $buf = "one\ntwo\nthree\n";
        open my $fh, '<', \$buf or die $!;
        while (<$fh>) {
            chomp;
            print uc($_), "\n";
        }
        close $fh;
        my $out = "";
        open my $wfh, '>', \$out or die $!;
        print $wfh "hello ";
        print $wfh "mem\n";
        close $wfh;
        print $out;
    "#);
}

#[test]
fn diff_pack_unpack() {
    assert_matches_perl("pack_unpack", r#"
        my $bin = pack("N n C*", 0x12345678, 0xabcd, 1, 2, 3);
        my ($n, $s, @b) = unpack("N n C*", $bin);
        print "$n $s ", join(",", @b), "\n";
    "#);
}

#[test]
fn diff_list_util_and_scalar_util() {
    assert_matches_perl("utils", r#"
        use List::Util qw(min max sum any all uniq);
        use Scalar::Util qw(blessed reftype looks_like_number);
        print min(3, 1, 4), " ", max(3, 1, 4), " ", sum(1, 2, 3, 4), "\n";
        print (any { $_ > 3 } (1, 2, 4)) ? "Y" : "N";
        print (all { $_ > 0 } (1, 2, 3)) ? "Y" : "N", "\n";
        print join(",", uniq(1, 2, 1, 3, 2)), "\n";
        my $o = bless {}, "Foo";
        print blessed($o), "|", reftype($o), "|", looks_like_number("3.14") ? 1 : 0, "\n";
    "#);
}

#[test]
fn diff_json_roundtrip() {
    assert_matches_perl("json_rt", r#"
        use JSON::PP;
        my $enc = JSON::PP->new->canonical->encode({ b => [1, 2, 3], a => "hi" });
        print "$enc\n";
        my $dec = decode_json($enc);
        print $dec->{a}, "|", $dec->{b}[2], "\n";
    "#);
}

#[test]
fn diff_test_more_tap() {
    assert_matches_perl("test_more", r#"
        use Test::More tests => 4;
        ok(1, "truth");
        is(2 + 2, 4, "math");
        like("perl5", qr/perl\d/, "regex");
        is_deeply([1, { a => 2 }], [1, { a => 2 }], "deep");
    "#);
}

#[test]
fn diff_external_pm_module_via_inc() {
    let dir = std::env::temp_dir().join("perlrs_test_mod");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("MyGreeter.pm"),
        r#"
package MyGreeter;
use Exporter 'import';
our @EXPORT = qw(greet);
sub greet {
    my $who = shift;
    return "Hello, $who!";
}
1;
"#,
    )
    .unwrap();
    let inc_arg = format!("-I{}", dir.to_string_lossy());
    assert_cli_matches_perl(
        "external_pm",
        &[&inc_arg, "-e", r#"use MyGreeter; print greet("World"), "\n";"#],
        None,
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
#[allow(non_snake_case)]
fn diff_cli_n_p_a_F_l_0777() {
    let input = "alice:10:admin\nbob:25:user\ncara:30:admin\n";
    assert_cli_matches_perl("cli_p", &["-p", "-e", "s/admin/ADMIN/"], Some(input));
    assert_cli_matches_perl("cli_n_a_F", &["-n", "-a", "-F:", "-e", "print \"$F[0]=$F[1]\\n\" if $F[1] >= 20"], Some(input));
    assert_cli_matches_perl("cli_l_n", &["-l", "-n", "-e", "print uc($_)"], Some(input));
    assert_cli_matches_perl("cli_slurp", &["-0777", "-n", "-e", "print length($_), \"\\n\""], Some(input));
}

#[test]
fn diff_cli_inplace_edit() {
    let dir = std::env::temp_dir().join("perlrs_test_inplace");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let f1 = dir.join("a.txt");
    let f2 = dir.join("b.txt");
    fs::write(&f1, "hello foo\n").unwrap();
    fs::write(&f2, "hello foo\n").unwrap();

    run_bin(PERLRS_BIN, &["-i.bak", "-p", "-e", "s/foo/bar/g", &f1.to_string_lossy()], None);
    run_bin("perl", &["-i.bak", "-p", "-e", "s/foo/bar/g", &f2.to_string_lossy()], None);

    assert_eq!(fs::read_to_string(&f1).unwrap(), fs::read_to_string(&f2).unwrap());
    assert_eq!(
        fs::read_to_string(dir.join("a.txt.bak")).unwrap(),
        fs::read_to_string(dir.join("b.txt.bak")).unwrap()
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn diff_cli_check_only_and_eval_args() {
    let (_, code) = run_bin(PERLRS_BIN, &["-c", "-e", "my $x = 1 + 2; print $x;"], None);
    assert_eq!(code, 0);
    assert_cli_matches_perl("argv", &["-e", r#"print join(",", @ARGV), "\n";"#, "x", "y", "z"], None);
}

#[test]
fn diff_split_vtab_and_coderef_and_legacy_pkg_interp() {
    assert_matches_perl(
        "split_vtab",
        r#"my $s = "a\x0bb c\td\fe\nf\rg"; print join("|", split(' ', $s)), "\n";"#,
    );
    assert_matches_perl(
        "amp_coderef_call",
        r#"sub add { return $_[0] + $_[1]; } sub wrap { my ($c, @rest) = @_; return &$c(@rest); } my $f = \&add; print(&$f(3, 4), ",", wrap($f, 5, 6), "\n");"#,
    );
    assert_matches_perl(
        "legacy_pkg_quote_interp",
        r#"$main'val = 42; print "v=$main'val\n";"#,
    );
}

#[test]
fn diff_na_eof_undef_and_autoviv_and_exact_i64_and_nonlocal_last() {
    // GAP-02: -n -a EOF leaves $_ undef
    assert_cli_matches_perl(
        "na_eof_undef",
        &[
            "-n",
            "-a",
            "-e",
            r#"$s += $F[1]; END { print "$s|", (defined $_ ? $_ : "UNDEF"), "\n"; }"#,
        ],
        Some("u1 10 ok\nu2 20 ok\n"),
    );

    // GAP-03: hashref increment autovivification for lexical and package scalars
    assert_matches_perl(
        "hashref_inc_autoviv",
        r#"
            my $h;
            $h->{k1}++;
            print scalar(keys %$h), ":", $h->{k1}, "\n";
            our $g;
            $g->{"k" . ($_ % 3)}++ for 0..5;
            print scalar(keys %$g), ":", $g->{k0}, "\n";
        "#,
    );

    // GAP-04: exact 64-bit integer arithmetic without float rounding/scientific notation
    assert_matches_perl(
        "exact_i64_arith",
        r#"
            print 999999999999999 + 1, "\n";
            print 9007199254740993 + 2, "\n";
        "#,
    );

    // GAP-07: dynamic non-local `last LABEL` from helper sub across call frame
    assert_matches_perl(
        "nonlocal_last_label",
        r#"
            my $out = "";
            sub bail { last SKIP; }
            SKIP: {
                $out .= "a";
                bail();
                $out .= "b";
            }
            $out .= "c";
            sub stop_outer { last OUTER; }
            OUTER: while (1) {
                $out .= "d";
                stop_outer();
                $out .= "e";
            }
            print "$out\n";
        "#,
    );
}

#[test]
fn diff_round3_reg_rewind_nested_autoviv_unlabeled_last_uv_lineno_unparen() {
    // GAP-12: compound assignment between two uncaptured locals must NOT free RHS local reg
    assert_matches_perl(
        "compound_assign_local_reg_safety",
        r#"
            my $s = "";
            for my $i (1..4) {
                $s .= $i;
                print "i=$i\n";
            }
            print "s=$s\n";
            my $t = 0;
            for my $j (1..4) {
                $t += $j;
                print "j=$j\n";
            }
            print "t=$t\n";
        "#,
    );

    // GAP-03: nested hashref/arrayref autovivification on ++
    assert_matches_perl(
        "nested_autoviv",
        r#"
            my $h;
            $h->{a}{b}++;
            print ref($h), ":", ref($h->{a}), ":", $h->{a}{b}, "\n";
            $h->{c}[0]++;
            print ref($h->{c}), ":", $h->{c}[0], "\n";
        "#,
    );

    // GAP-07: unlabeled non-local last across sub frame
    assert_matches_perl(
        "unlabeled_nonlocal_last",
        r#"
            sub stop { last }
            my $s = "";
            for my $i (1..4) {
                stop() if $i == 3;
                $s .= $i;
            }
            print "$s\n";
        "#,
    );

    // GAP-13: unparenthesized call to declared user sub
    assert_matches_perl(
        "unparen_user_sub_call",
        r#"
            sub _say { print "S:@_\n"; }
            _say "hello", 42;
        "#,
    );

    // GAP-14: empty-stdin $. == 0 and exact i64::MAX + 1 UV promotion
    assert_cli_matches_perl(
        "na_empty_stdin_lineno",
        &[
            "-n",
            "-a",
            "-e",
            r#"$s += $F[1]; END { print "$s|", (defined $_ ? $_ : "UNDEF"), "|$.|", join(",", @F), "\n" }"#,
        ],
        Some(""),
    );
    assert_matches_perl(
        "uv_i64_max_plus_1",
        r#"
            my $x = 9223372036854775807;
            print $x + 1, "\n";
        "#,
    );

    // Single-quoted quote-like delimiters (m'...', q'...', qq'...', s'...')
    assert_matches_perl(
        "single_quoted_quotelike_delims",
        r#"
            my $s = "ABC";
            print(($s =~ m'abc'i) ? "1" : "0");
            my $lit = 'a$b';
            print(($lit =~ m'a$b') ? "1" : "0");
            print "|", q'hello', "|", qq'world', "|";
            my $t = "foo";
            $t =~ s'foo'bar';
            print "$t\n";
        "#,
    );
}

#[test]
fn diff_round4_nested_last_push_autoviv_mod_nan_print_block_xeq_return_map_nonutf8() {
    // GAP-07: nested unlabeled non-local last must target innermost loop
    assert_matches_perl(
        "nested_unlabeled_nonlocal_last",
        r#"
            sub stop { last }
            my $out = "";
            for my $i (1..3) {
                for my $j (1..3) {
                    stop() if $j == 2;
                    $out .= "$i:$j,";
                }
                $out .= "|";
            }
            print "$out\n";
        "#,
    );

    // GAP-16: push @{$h->{a}{b}}, "@{$h->{a}{b}}", and read-side autovivification
    assert_matches_perl(
        "nested_push_interp_autoviv",
        r#"
            my $h;
            push @{$h->{a}{b}}, 1, 2, 3;
            print ref($h), "|", ref($h->{a}), "|@{$h->{a}{b}}\n";
            my $r;
            my $v = $r->{x}{y};
            print ref($r), "|", ref($r->{x}), "|", (defined $v ? $v : "UNDEF"), "\n";
            my $s;
            my $w = $s->{k};
            print ref($s), "|", (defined $w ? $w : "UNDEF"), "\n";
        "#,
    );

    // GAP-17: floored modulo (negative divisor + float truncation) and NaN <=>
    assert_matches_perl(
        "floored_mod_and_nan_spaceship",
        r#"
            print join("|", 1 % -4, -1 % -4, -5 % 3, 13.333333 % 5, -13.9 % 5, 13.9 % -5), "\n";
            print join("|", abs(13e21 % 4e21 - 1e21) < 1e6, abs(-13e21 % 4e21 - 3e21) < 1e6, abs(13e21 % -4e21 - -3e21) < 1e6, abs(-13e21 % -4e21 - -1e21) < 1e6), "\n";
            my $inf = 9**9**9;
            my $nan = $inf - $inf;
            print((defined($nan <=> 1) ? ($nan <=> 1) : "undef"), "\n");
            print((defined(1 <=> $nan) ? (1 <=> $nan) : "undef"), "\n");
        "#,
    );

    // GAP-18: x= assignment and indirect block filehandle print { ... }
    assert_matches_perl(
        "xeq_and_print_block_fh",
        r#"
            my $a = "ab";
            $a x= 3;
            print "$a\n";
            sub emit { print { $_[0] } "ok\n"; }
            emit(*STDOUT);
            print { STDOUT } "direct\n";
        "#,
    );

    // UNK-01: return map { ... } in scalar context
    assert_matches_perl(
        "return_map_scalar_ctx",
        r#"
            sub m { return map { $_ * 2 } @_ }
            my $cnt = m(10, 20, 30);
            my @arr = m(10, 20, 30);
            print "$cnt|", join(",", @arr), "\n";
        "#,
    );

    // UNK-03: invalid UTF-8 bytes in -n -a input
    let out_rs = std::process::Command::new(env!("CARGO_BIN_EXE_perlrs"))
        .args(["-n", "-a", "-e", r#"$s += $F[1]; END { print "$s\n" }"#])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            use std::io::Write;
            c.stdin.as_mut().unwrap().write_all(b"a\xff 10\nb\xfe 20\nc 30\n")?;
            c.wait_with_output()
        })
        .expect("perlrs nonutf8");
    let out_pl = std::process::Command::new("perl")
        .args(["-n", "-a", "-e", r#"$s += $F[1]; END { print "$s\n" }"#])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            use std::io::Write;
            c.stdin.as_mut().unwrap().write_all(b"a\xff 10\nb\xfe 20\nc 30\n")?;
            c.wait_with_output()
        })
        .expect("perl nonutf8");
    assert_eq!(out_rs.status.code(), out_pl.status.code());
    assert_eq!(out_rs.stdout, out_pl.stdout);

    // Package L: magic_str only on ++ (not +=), plus fused pure hash RMW assignments
    assert_matches_perl(
        "hash_magic_str_and_rmw_fusion",
        r#"
            my %h;
            $h{a} = "x";
            $h{a} += 1;
            $h{b} = "x";
            $h{b}++;
            $h{c} = "x";
            $h{c} = ($h{c} || 0) + 1;
            my $k = "k1";
            $h{$k} = ($h{$k} || 0) + 1;
            $h{$k} = ($h{$k} || 0) + 1;
            $h{$k} = ($h{$k} // 0) + 3;
            $h{$k} = $h{$k} - 2;
            $h{flt} = 1.5;
            $h{flt} = ($h{flt} || 0) + 2;
            my $r = {};
            $r->{$k} = ($r->{$k} || 0) + 4;
            print "$h{a}|$h{b}|$h{c}|$h{$k}|$h{flt}|$r->{$k}\n";
        "#,
    );
}

#[test]
fn diff_round5_leaf_overflow_inmem_fh_and_exists_autoviv() {
    // GAP-21: warm-IC multi-op LeafMethod INT48 overflow must not double-increment
    assert_matches_perl(
        "leaf_method_multi_op_int48_overflow",
        r#"
            package C1;
            sub new { bless { n => $_[1] }, $_[0] }
            sub inc2 { $_[0]->{n}++; $_[0]->{n}++ }
            sub add_both { $_[0]->{n} += 2; $_[0]->{n} += $_[1] }
            package main;
            my $a = C1->new(0);
            for (my $i = 0; $i < 10; $i++) { $a->inc2() }
            $a->{n} = 140737488355326;
            my $r1 = $a->inc2();
            print "$r1:$a->{n}\n";

            my $b = C1->new(0);
            for (my $i = 0; $i < 10; $i++) { $b->add_both(1) }
            $b->{n} = 140737488355325;
            my $r2 = $b->add_both(2);
            print "$r2:$b->{n}\n";
        "#,
    );

    // GAP-22: PerlIO::scalar immediate visibility on write + inline `\my $buf`
    assert_matches_perl(
        "in_memory_write_immediate_and_my_ref",
        r#"
            my $buf = '';
            open my $fh, '>', \$buf or die $!;
            print $fh 'hi ', 'there';
            print "[$buf]\n";
            close $fh;
            print "[$buf]\n";

            open my $fh2, '>', \my $buf2 or die $!;
            print { $fh2 } 'alpha', '-', 'beta';
            print "[$buf2]\n";
            close $fh2;
            print "[$buf2]\n";
        "#,
    );

    // GAP-16: exists/delete chained deref intermediate autovivification
    assert_matches_perl(
        "exists_delete_chained_autoviv",
        r#"
            { my $h; exists $h->{a}; print "1e:", defined($h)?"H":"u", "\n"; }
            { my $h; exists $h->{a}{b}; print "2e:", defined($h)?"H":"u", defined($h->{a})?"A":"u", "\n"; }
            { my $h; exists $h->{a}{b}{c}; print "3e:", defined($h)?"H":"u", defined($h->{a})?"A":"u", defined($h->{a}{b})?"B":"u", "\n"; }
            { my $h; delete $h->{a}; print "1d:", defined($h)?"H":"u", "\n"; }
            { my $h; delete $h->{a}{b}; print "2d:", defined($h)?"H":"u", defined($h->{a})?"A":"u", "\n"; }
        "#,
    );
}

#[test]
fn diff_round6_inmem_refcount_and_foreach() {
    // GAP-22 & UNK-01: InMemoryWrite must retain target ScalarCell on open and release on Close
    // so implicit drop on scope exit or undef $fh never frees a live outer scalar cell.
    assert_matches_perl(
        "in_memory_write_implicit_drop_and_undef",
        r#"
            my $b = "old";
            { open my $fh, ">", \$b or die $!; print $fh "new"; }
            print "def=", defined($b)?1:0, " b=[$b]\n";

            my $b2 = "pre-";
            { open my $fh2, ">>", \$b2 or die $!; print $fh2 "post"; }
            print "def2=", defined($b2)?1:0, " b2=[$b2]\n";

            my $b3 = "keep";
            open my $fh3, ">", \$b3 or die $!;
            print $fh3 "live";
            undef $fh3;
            print "def3=", defined($b3)?1:0, " b3=[$b3]\n";

            for (1..10) {
                my $bx = "old";
                { open my $fhx, ">", \$bx or die $!; print $fhx "new"; }
                die "bad:$bx" if $bx ne "new";
            }
            for (1..10) {
                my $by = "old";
                { open my $fhy, ">", \$by or die $!; print $fhy "new"; }
                my $z = 1;
                die "bad:$by" if $by ne "new";
            }
            print "loop-ok\n";
        "#,
    );

    // AnchoredClassCapture edge cases (prefix/suffix greedy disjointness vs fallback)
    assert_matches_perl(
        "anchored_class_capture_parity",
        r#"
            my $a = "foo ok 42 ok";
            print(($a =~ /(\d+) ok/) ? "1:$1\n" : "1:no\n");
            my $b = "12311";
            print(($b =~ /(\d+)1/) ? "2:$1\n" : "2:no\n");
            my $c = "x id=abc_9!";
            print(($c =~ /id=(\w+)/) ? "3:$1\n" : "3:no\n");
            my $d = "id=7 no id=99 ok";
            print(($d =~ /id=(\d+) ok/) ? "4:$1\n" : "4:no\n");
        "#,
    );
}

#[test]
fn diff_round6_post_audit_regex_and_open_fixes() {
    // GAP-23: cross-sub $&, $`, $' after AnchoredClassCapture, Literal, and Fast matches
    // when the calling sub does not mention match vars.
    assert_matches_perl(
        "gap23_cross_sub_match_globals",
        r#"
            sub f { print "amp=[$&] pre=[$`] post=[$']\n" }
            sub g_anchored {
                my $s = shift;
                if ($s =~ /(\d+) ok/) { f() }
            }
            sub g_literal {
                my $s = shift;
                if ($s =~ /ok/) { f() }
            }
            sub g_fast {
                my $s = shift;
                if ($s =~ /([a-z]+):(\d+)/) { f() }
            }
            g_anchored("a 11 ok b");
            g_anchored("c 22 ok d");
            g_literal("p ok q");
            g_literal("r ok s");
            g_fast("x foo:3 y");
            g_fast("z bar:4 w");
        "#,
    );

    // UNK-02: string eval reading $& inside a loop match.
    assert_matches_perl(
        "unk02_eval_match_global",
        r#"
            for my $s ("a 11 ok", "b 22 ok") {
                if ($s =~ /(\d+) ok/) {
                    print eval('$&'), "\n";
                }
            }
        "#,
    );

    // GAP-24: RegexBackend::Literal must clear $1 on successful match.
    assert_matches_perl(
        "gap24_literal_clears_captures",
        r#"
            for my $s ("ab", "c") {
                if ($s =~ /(b)/) { print "1:$1\n" }
                if ($s =~ /c/) { print "2:", (defined $1 ? $1 : "undef"), "\n" }
            }
        "#,
    );

    // UNK-01: open() in read mode on an array reference must not treat it as an in-memory ScalarCell.
    assert_matches_perl(
        "unk01_open_arrayref_not_scalar_cell",
        r#"
            my $a = [];
            my $ok = open(my $fh, "<", $a) ? 1 : 0;
            print "$ok:", scalar(@$a), "\n";
        "#,
    );
}

#[test]
fn diff_undef_each_phase_yadayada_and_anchored_regex() {
    assert_matches_perl(
        "undef_targets",
        r#"
            my $s = 5;
            undef $s;
            $s -= -1;
            print "s=$s\n";
            my @a = (1, 2, 3);
            undef @a;
            print "a=", scalar(@a), "\n";
            my %h = (x => 1, y => 2);
            undef %h;
            print "h=", scalar(keys %h), "\n";
            my %m = (k => 9);
            undef $m{k};
            print "mk=", (defined($m{k}) ? $m{k} : "undef"), "\n";
        "#,
    );

    assert_matches_perl(
        "each_array",
        r#"
            my @arr = qw(alpha beta gamma);
            while (my ($i, $v) = each @arr) {
                print "$i:$v\n";
            }
            while (defined(my $i = each @arr)) {
                print "idx=$i\n";
            }
        "#,
    );

    assert_matches_perl(
        "global_phase_order",
        r#"
            BEGIN { print "B:${^GLOBAL_PHASE}\n" }
            CHECK { print "C:${^GLOBAL_PHASE}\n" }
            INIT  { print "I:${^GLOBAL_PHASE}\n" }
            print "R:${^GLOBAL_PHASE}\n";
            sub G::DESTROY { print "D:${^GLOBAL_PHASE}\n" }
            our $g = bless {}, G::;
            END { print "E:${^GLOBAL_PHASE}\n" }
        "#,
    );

    assert_matches_perl(
        "yadayada_unimplemented",
        r#"
            eval { ... };
            print(($@ =~ /^Unimplemented at /) ? "yada-ok\n" : "yada-bad:$@\n");
        "#,
    );

    assert_matches_perl(
        "split_space_and_anchored_literals",
        r#"
            my @f = split / /, "a  b c";
            print join("|", @f), "\n";
            for my $s ("ok", "ok\n", "no", "prefix ok", "start here", "nope") {
                print(($s =~ /^start/) ? "P" : ".");
                print(($s =~ /ok$/) ? "S" : ".");
                print "\n";
            }
        "#,
    );

    assert_matches_perl(
        "arg_list_with_nested_calls",
        r#"
            sub t { return join("|", @_); }
            my $i = 1;
            print t($i++, abs(-1) < 2, "x" . uc("y")), "\n";
            print t($i++, "a" . (join("-", 1, 2)), length("hello") + 1), "\n";
            my $r = [10, 20];
            print t("pre", @{ [ $r->[0] + abs(-5), uc("z") ] }, "post"), "\n";
            my @n = map { { id => $_ } } 0..2;
            $n[0]->{next} = $n[1];
            $n[1]->{next} = $n[2];
            $n[2]->{next} = $n[0];
            print ref($n[0]), "|", $n[0]->{next}->{next}->{next}->{id}, "\n";
            sub empty_h { {} }
            sub kv_h { { a => 1, b => 2 } }
            print ref(empty_h()), "|", kv_h()->{b}, "|", { k => 42 }->{k}, "\n";
            my $h = {};
            print "C:", (defined($h->{x}->{y}) ? $h->{x}->{y} : "undef"), "\n";
        "#,
    );
}

fn run_bin_full(bin: &str, args: &[&str]) -> (String, String, i32) {
    let out = Command::new(bin)
        .args(args)
        .output()
        .expect("failed to execute binary");
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.status.code().unwrap_or(-1),
    )
}

fn assert_matches_perl_with_stderr(name: &str, code: &str) {
    let (got_out, got_err, got_code) = run_bin_full(PERLRS_BIN, &["-e", code]);
    let (exp_out, exp_err, exp_code) = run_bin_full("perl", &["-e", code]);
    assert_eq!(
        got_code, exp_code,
        "[{}] exit code mismatch: perlrs={} perl={}\nperlrs err: {:?}\nperl err:   {:?}",
        name, got_code, exp_code, got_err, exp_err
    );
    assert_eq!(
        got_out, exp_out,
        "[{}] stdout mismatch!\nperlrs: {:?}\nperl:   {:?}",
        name, got_out, exp_out
    );
    assert_eq!(
        got_err, exp_err,
        "[{}] stderr mismatch!\nperlrs: {:?}\nperl:   {:?}",
        name, got_err, exp_err
    );
}

#[test]
fn diff_tie_array_splice_and_defor_split() {
    assert_matches_perl(
        "tie_array_splice",
        r#"
            package TArrSplice;
            sub TIEARRAY  { bless [], $_[0] }
            sub FETCH     { $_[0]->[$_[1]] }
            sub STORE     { $_[0]->[$_[1]] = $_[2] }
            sub FETCHSIZE { scalar @{$_[0]} }
            sub STORESIZE { $#{$_[0]} = $_[1] - 1 }
            sub EXTEND    {}
            sub CLEAR     { @{$_[0]} = () }
            sub SPLICE {
                my $s = shift;
                my $o = shift // 0;
                my $l = shift // (@$s - $o);
                splice(@$s, $o, $l, @_);
            }
            package main;
            tie my @a, "TArrSplice";
            @a = (1, 2, 3, 4);
            my @r = splice(@a, 1, 2, 99);
            print join(",", @r), "|", join(",", @a), "\n";
        "#,
    );

    assert_matches_perl(
        "shift_pop_defor_and_split_empty",
        r#"
            sub f {
                my $a = shift // 10;
                my $b = pop // 20;
                return "$a:$b";
            }
            print f(), "|", f(3, 4), "\n";
            print join("-", split //, "abc"), "|", join("-", split(//, "xyz", 2)), "\n";
        "#,
    );
}

#[test]
fn diff_substr4_lvalue_array_and_nested_deref() {
    assert_matches_perl(
        "substr4_array_elem_and_nested_deref",
        r#"
            my @a = ("abcdef");
            my $r1 = substr($a[0], 2, 2, "XY");
            print "$r1|$a[0]\n";

            my $s = { in => ["ab\n"] };
            my $r2 = substr($s->{in}[0], 0, 1, "");
            print "$r2|$s->{in}[0]";
        "#,
    );
}

#[test]
fn diff_warnings_our_redeclared_and_neg_repeat() {
    assert_matches_perl_with_stderr(
        "warn_our_redeclared_same_block",
        r#"use warnings; our $x = 1; our $x = 2; print "$x\n";"#,
    );
    assert_matches_perl_with_stderr(
        "warn_our_redeclared_inner_block",
        r#"use warnings; our $x = 1; { our $x = 2; } print "$x\n";"#,
    );
    assert_matches_perl_with_stderr(
        "warn_neg_repeat_scalar_and_list",
        r#"use warnings; my $s = "x" x -1; my $t = (1) x -2; my @a = (1, 2) x -2; print "[$s][$t]", scalar(@a), "\n";"#,
    );
}

#[test]
fn diff_paren_list_repeat_slice_and_jit_bitwise_branches() {
    assert_matches_perl(
        "paren_single_list_repeat_and_sort_slice",
        r#"
            my $inf = 999;
            my @dist = ($inf) x 5;
            my $str = ("ab") x 3;
            my @arr = ("ab") x 3;
            print scalar(@dist), ":", join(",", @dist), "|$str|", join(",", @arr), "\n";

            my %h = (alpha => 3, beta => 1, gamma => 5, delta => 2);
            my @top2 = (sort { $h{$b} <=> $h{$a} || $a cmp $b } keys %h)[0..1];
            my $top1 = (sort { $h{$b} <=> $h{$a} || $a cmp $b } keys %h)[0];
            my @pick = (10, 20, 30, 40)[1, 3];
            print join(",", @top2), "|$top1|", join(",", @pick), "\n";
        "#,
    );

    assert_matches_perl(
        "jit_collatz_and_lcg_bitwise_branches",
        r#"
            my ($tot, $max_s, $max_n) = (0, 0, 1);
            for (my $start = 1; $start <= 5000; $start++) {
                my $n = $start;
                my $steps = 0;
                while ($n != 1) {
                    if (($n & 1) == 0) { $n = $n >> 1 }
                    else               { $n = 3 * $n + 1 }
                    $steps++;
                }
                $tot += $steps;
                if ($steps > $max_s) { $max_s = $steps; $max_n = $start; }
            }
            my ($st, $hits, $acc) = (123456789, 0, 0);
            for (my $i = 0; $i < 200000; $i++) {
                $st = ($st * 1103515245 + 12345) & 0x7fffffff;
                $hits++ if (($st & 3) == 0);
                $acc = ($acc + ($st & 0xff)) & 0x3fffffff;
            }
            print "collatz=$tot:$max_s:$max_n lcg=$hits:$acc:$st\n";
        "#,
    );

    assert_matches_perl(
        "jit_float_while_loop_mandelbrot_and_div",
        r#"
            my ($tot, $in, $h) = (0, 0, 0);
            for (my $py = 0; $py < 30; $py++) {
                my $ci = -1.2 + (2.4 * $py) / 29.0;
                for (my $px = 0; $px < 40; $px++) {
                    my $cr = -2.0 + (2.7 * $px) / 39.0;
                    my ($zr, $zi) = (0.0, 0.0);
                    my $it = 0;
                    while ($it < 80) {
                        my $zr2 = $zr * $zr;
                        my $zi2 = $zi * $zi;
                        last if $zr2 + $zi2 > 4.0;
                        $zi = 2.0 * $zr * $zi + $ci;
                        $zr = $zr2 - $zi2 + $cr;
                        $it++;
                    }
                    $tot += $it;
                    $in++ if $it == 80;
                    $h = ($h * 31 + $it) % 1000000007;
                }
            }
            # Newton-Raphson sqrt(2) with float div in while loop
            my $x = 1.5;
            my $k = 0;
            while ($k < 12) {
                $x = 0.5 * ($x + 2.0 / $x);
                $k++;
            }
            printf "mandel=%d:%d:%d sqrt2=%.12f\n", $in, $tot, $h, $x;
        "#,
    );
}
