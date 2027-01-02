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

#[test]
fn diff_examples_regex_lvalue_and_hires_parity() {
    // Adjacent character classes inside a capture group must not be merged by build_ascii_class_meta.
    assert_matches_perl(
        "adjacent_bracket_classes_capture",
        r#"
            my $s = "Select Event Loop HTTPServer XMLParser";
            $s =~ s/([A-Z]+)([A-Z][a-z])/$1 $2/g;
            print "split=[$s]\n";
            my $w = "SelectEventLoop";
            $w =~ s/([a-z0-9])([A-Z])/$1 $2/g;
            $w =~ s/([A-Z]+)([A-Z][a-z])/$1 $2/g;
            print "camel=[$w]\n";
        "#,
    );

    // Passing hash/array elements directly into native stdlib subs (JSON::PP::decode_json, etc.).
    assert_matches_perl(
        "native_sub_lvalue_elem_args",
        r#"
            use JSON::PP qw(decode_json encode_json);
            my $h = { body => '{"k":"v","n":42}', arr => [1, 2, 3] };
            my $d = decode_json($h->{body});
            print "k=$d->{k} n=$d->{n}\n";
            my @xs = ('{"ok":1}');
            my $d2 = decode_json($xs[0]);
            print "ok=$d2->{ok}\n";
            print "arr=", encode_json($h->{arr}), "\n";
        "#,
    );

    // Imported Time::HiRes::time overrides core integer time(), and Fcntl :flock/:seek tags + flock() work.
    assert_matches_perl(
        "hires_time_override_and_fcntl_flock",
        r#"
            use Fcntl qw(:flock :seek);
            print "fcntl=", (LOCK_EX > 0 ? 1 : 0), ",", SEEK_SET, ",", SEEK_END, "\n";
            my $tmp = "/tmp/perlrs_diff_flock_$$.tmp";
            open my $fh, "+>", $tmp or die $!;
            print "ex=", (flock($fh, LOCK_EX | LOCK_NB) ? 1 : 0), "\n";
            print "sh=", (flock($fh, LOCK_SH | LOCK_NB) ? 1 : 0), "\n";
            print "un=", (flock($fh, LOCK_UN) ? 1 : 0), "\n";
            close $fh;
            unlink $tmp;
            use Time::HiRes qw(time);
            my $t = time();
            print "hires_gt=", ($t > 1_000_000_000 ? 1 : 0), "\n";
        "#,
    );

    // GAP-01 regression guard: Scalar::Util::weaken/unweaken MUST still mutate hash/array elements in place!
    assert_matches_perl(
        "weaken_unweaken_hash_and_array_elems",
        r#"
            use Scalar::Util qw(weaken isweak unweaken);
            my $a = { v => 7 };
            my $b = { p => $a };
            print "h0=", (isweak($b->{p}) ? 1 : 0), "\n";
            weaken($b->{p});
            print "h1=", (isweak($b->{p}) ? 1 : 0), " v=", $b->{p}{v}, "\n";
            unweaken($b->{p});
            print "h2=", (isweak($b->{p}) ? 1 : 0), "\n";
            my @arr = ($a);
            weaken($arr[0]);
            print "a1=", (isweak($arr[0]) ? 1 : 0), " v=", $arr[0]{v}, "\n";
            unweaken($arr[0]);
            print "a2=", (isweak($arr[0]) ? 1 : 0), "\n";
        "#,
    );
}

#[test]
fn diff_float_array_jit_and_scoped_capture_parity() {
    // 1) ARM64 FloatFor JIT: array reads, array writes, sqrt, and safe deopt on OOB / string element / negative sqrt.
    assert_matches_perl(
        "float_array_for_jit_and_deopt",
        r#"
            my @a = (1.5, 2.5, 3.5, 4.5, 5.5, 6.5, 7.5, 8.5);
            my @b = (2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0);
            my $sum = 0.0;
            for (my $i = 0; $i < 8; $i++) {
                $sum += $a[$i] * $b[$i] + sqrt($a[$i] + $b[$i]);
            }
            for (my $i = 0; $i < 8; $i++) {
                my $t = $a[$i] + $b[$i];
                $a[$i] = $t * 0.5;
                $b[$i] = $b[$i] - $a[$i];
            }
            # Mixed numeric + string element forces clean deopt mid-loop
            my @mix = (1.0, 2.0, "3.5", 4.0);
            my $msum = 0.0;
            for (my $i = 0; $i < 4; $i++) {
                $msum += $mix[$i] * 2.0;
            }
            printf "sum=%.6f a3=%.4f b3=%.4f mix=%.4f\n", $sum, $a[3], $b[3], $msum;
        "#,
    );

    // 2) Scoped closure capture analysis: inner `my $x = $x + 1` must still capture outer `$x`,
    //    while unrelated inner `my $i` / `my $j` must not break outer loop vars or closures.
    assert_matches_perl(
        "scoped_capture_shadowing_and_outer_loops",
        r#"
            my $x = 10;
            sub bump_shadow {
                my $x = $x + 5;
                my $i = 99;
                return "$x:$i";
            }
            my $acc = 0;
            for (my $i = 0; $i < 6; $i++) {
                $acc += $i * 2;
            }
            $x = 20;
            print "bump=", bump_shadow(), " x=$x acc=$acc\n";
        "#,
    );
}

#[test]
fn diff_anchored_json_tokens_reverse_join_and_bigint_lcg() {
    assert_matches_perl(
        "anchored_json_reverse_join_bigint_lcg",
        r#"
            my $src = qq{ { "k" : "a\\"b\\nc" , "ok" : true , "no" : false , "z" : null , "n" : -42.5 } };
            pos($src) = 0;
            my @toks;
            $src =~ /\G\s*\{\s*/gc and push @toks, "{";
            $src =~ /\G"/gc;
            my $k = "";
            while ($src =~ /\G(?:([^"\\]+)|\\(["\\\/bfnrt]))/gc) { $k .= defined($1) ? $1 : $2; }
            $src =~ /\G"/gc;
            $src =~ /\G\s*:\s*/gc and push @toks, "key=$k";
            $src =~ /\G"/gc;
            my $v = "";
            while ($src =~ /\G(?:([^"\\]+)|\\(["\\\/bfnrt]))/gc) { $v .= defined($1) ? $1 : ($2 eq 'n' ? '<NL>' : $2); }
            $src =~ /\G"/gc;
            push @toks, "val=$v";
            $src =~ /\G\s*,\s*"ok"\s*:\s*/gc;
            push @toks, ($src =~ /\Gtrue\b/gc ? "T" : "?");
            $src =~ /\G\s*,\s*"no"\s*:\s*/gc;
            push @toks, ($src =~ /\Gfalse\b/gc ? "F" : "?");
            $src =~ /\G\s*,\s*"z"\s*:\s*/gc;
            push @toks, ($src =~ /\Gnull\b/gc ? "N" : "?");
            $src =~ /\G\s*,\s*"n"\s*:\s*/gc;
            push @toks, ($src =~ /\G(-?\d+(?:\.\d+)?)/gc ? "num=$1" : "?");

            # 64-bit LCG crossing 48-bit inline int boundary + ASCII/Unicode reverse + join
            my $seed = 42;
            my @out;
            for (my $i = 0; $i < 16; $i++) {
                $seed = ($seed * 1103515245 + 12345) & 0x7fffffff;
                push @out, ($seed >> 16) & 7;
            }
            my $joined = join("-", @out);
            my $rev_ascii = reverse("ACGTACGT");
            # Repeat-assigned register reused after earlier Move must resolve its own pos() key
            my $big_ab = ("ab" x 500) . "c";
            my $ab_m = ($big_ab =~ /^(?:a|b)+c$/) ? 1 : 0;
            my $corp = ("alpha12 beta34 ") x 40;
            my $hits = 0;
            while ($corp =~ /\b(?:alpha|beta)\d+\b/g) { $hits++; }
            print join("|", @toks), " lcg=$joined rev=$rev_ascii rep=$ab_m:$hits\n";
        "#,
    );
}

#[test]
fn diff_jit_untaken_branch_partial_deopt_and_vtab_anchored_ws() {
    assert_matches_perl(
        "jit_untaken_branch_partial_deopt_vtab_ws",
        r#"
            use strict;
            use warnings;
            # Run enough iterations/reps so ARM64 IntLoop, FloatWhileLoop, and FloatForLoop JITs trigger!
            my ($sum, $last_num, $last_str) = (0.0, 99.0, "ok");
            my @a = (1.0, 2.0, 3.0, 4.0);
            for (my $rep = 0; $rep < 80; $rep++) {
                $sum = 0.0;
                $last_num = 99.0;
                $last_str = "ok";
                for (my $i = 0; $i < 4; $i++) {
                    $sum += $a[$i];
                    if ($i > 10) {
                        $last_num = $a[$i];
                        $last_str = $a[$i];
                    }
                }
            }
            # 2. IntLoop untaken branch must preserve numeric and SmallStr outer vars
            my ($isum, $ilast, $istr) = (0, 77, "hi");
            for (my $rep = 0; $rep < 80; $rep++) {
                $isum = 0;
                $ilast = 77;
                $istr = "hi";
                for (my $i = 0; $i < 200; $i++) {
                    $isum += $i;
                    if ($i > 1000) {
                        $ilast = $i;
                        $istr = $i;
                    }
                }
            }
            # 3. FloatWhileLoop untaken branch + 0-iteration loop must preserve outer vars
            my ($wsum, $wlast, $wstr, $zlast) = (0.0, 55.5, "yo", "zero");
            for (my $rep = 0; $rep < 80; $rep++) {
                $wsum = 0.0;
                $wlast = 55.5;
                $wstr = "yo";
                my $wi = 0.0;
                while ($wi < 200.0) {
                    $wsum += $wi;
                    if ($wi > 1000.0) {
                        $wlast = $wi;
                        $wstr = $wi;
                    }
                    $wi = $wi + 1.0;
                }
                $zlast = "zero";
                my $zi = 10.0;
                while ($zi < 5.0) {
                    $zlast = $zi;
                    $zi = $zi + 1.0;
                }
            }
            # 4. FloatForLoop rc==2 partial-progress deopt must preserve non-live-in updates
            my @b = (1.0, 2.0, 3.0, 4.0);
            my ($plast, $untouched, $err) = (99.0, "keep", 0);
            for (my $rep = 0; $rep < 80; $rep++) {
                @b = (1.0, 2.0, 3.0, 4.0);
                $plast = 99.0;
                $untouched = "keep";
                eval {
                    for (my $i = 0; $i < 4; $i++) {
                        my $x = 1.0 / ($i - 2);
                        $b[$i] = $x;
                        $plast = $x;
                        if ($i > 10) {
                            $untouched = $x;
                        }
                    }
                };
                $err = $@ ? 1 : 0;
            }
            # 5. Anchored \G\s* and \G<lit>\s* must match vertical tab \x0b like Perl 5.34
            my $s = " \x0bfoo \x0bbar";
            pos($s) = 0;
            $s =~ /\G\s*/gc;
            my $p1 = pos($s);
            $s =~ /\Gfoo\s*/gc;
            my $p2 = pos($s);
            my $m3 = ($s =~ /\Gbar/gc) ? 1 : 0;
            print "ff=$sum:$last_num:$last_str int=$isum:$ilast:$istr fw=$wsum:$wlast:$wstr:$zlast deopt=$err:$plast:$untouched:", join(",", @b), " vtab=$p1:$p2:$m3\n";
        "#,
    );
}

#[test]
fn diff_jit_inner_while_deopt_and_false_numcmp_parity() {
    assert_matches_perl(
        "jit_inner_while_deopt_and_false_numcmp",
        r#"
            use strict;
            use warnings;
            # 1. FloatForLoop + inner while with IndexSet followed by Div-by-0 deopt
            my @a1;
            for (my $rep = 0; $rep < 80; $rep++) {
                @a1 = (10.0, 20.0);
                eval {
                    for (my $i = 0; $i < 2; $i++) {
                        my $k = 0;
                        while ($k < 2) {
                            my $v = 1.0 / ($k - 1);
                            $a1[0] = $a1[0] + $v;
                            $k = $k + 1;
                        }
                    }
                };
            }
            # 2. FloatForLoop + inner while with IndexSet followed by OOB IndexGet
            my @a2;
            for (my $rep = 0; $rep < 80; $rep++) {
                @a2 = (10.0, 20.0, 30.0);
                for (my $i = 0; $i < 2; $i++) {
                    my $k = 0;
                    while ($k < 4) {
                        my $v = $a2[$k];
                        if ($k < 2) {
                            $a2[$k] = $v + 1.0;
                        }
                        $k = $k + 1;
                    }
                }
            }
            # 3. FloatForLoop + inner while with OOB IndexSet ($a[$k] = $a[$k] + 1.0)
            my @a3;
            for (my $rep = 0; $rep < 80; $rep++) {
                @a3 = (10.0, 20.0);
                for (my $i = 0; $i < 2; $i++) {
                    my $k = 0;
                    while ($k < 3) {
                        $a3[$k] = ($a3[$k] // 0.0) + 1.0;
                        $k = $k + 1;
                    }
                }
            }
            # 4. Escaping false numeric comparison in FloatWhileLoop & FloatForLoop must be "" (not "0")
            my ($cw_f, $cw_m, $cw_t) = ("x", "x", "x");
            for (my $rep = 0; $rep < 80; $rep++) {
                my $i = 0.0;
                while ($i < 4.0) {
                    $cw_f = ($i < 0.0);
                    $cw_m = $cw_f;
                    $cw_t = ($i >= 0.0);
                    $i = $i + 1.0;
                }
            }
            my @arr = (1.0, 2.0, 3.0, 4.0);
            my ($cf_f, $cf_m, $cf_t) = ("x", "x", "x");
            my @out = (0.0, 0.0, 0.0, 0.0);
            for (my $rep = 0; $rep < 80; $rep++) {
                for (my $i = 0; $i < 4; $i++) {
                    $cf_f = ($arr[$i] == 99.0);
                    $cf_m = $cf_f;
                    $cf_t = ($arr[$i] > 0.0);
                    $out[$i] = ($arr[$i] == 99.0);
                }
            }
            # 5. FloatForLoop ForIntStep must clear false_mask/undef_mask on idx register
            my @fa = (1.0, 2.0, 3.0, 4.0, 5.0, 6.0);
            my ($fi, $fy, $fz) = (0, 0, 0);
            for (my $rep = 0; $rep < 80; $rep++) {
                for ($fi = 5; $fi >= -2; $fi -= 2) {
                    my $x = $fa[$fz];
                    if ($fi == 3) {
                        $fi = ($x == 99.0);
                    } else {
                        $fy = $fi;
                    }
                }
            }
            print "a1=", join(",", @a1),
                  " a2=", join(",", @a2),
                  " a3=", join(",", @a3),
                  " cw=[$cw_f][$cw_m][$cw_t]",
                  " cf=[$cf_f][$cf_m][$cf_t]",
                  " out=[", join("|", @out), "]",
                  " fi=[$fi] fy=[$fy]\n";
        "#,
    );
}

#[test]
fn diff_tr_count_only_vec_and_latin1_syswrite_parity() {
    assert_matches_perl(
        "tr_count_only_vec_latin1_syswrite",
        r#"
            use strict;
            use warnings;
            # 1. Count-only tr/// must preserve target scalar intact
            my $slug = "rs42";
            my $bad  = ($slug =~ tr/0-9a-zA-Z//c);
            my $good = ($slug =~ tr/0-9a-zA-Z//);
            my $neg  = ($slug !~ tr/0-9a-zA-Z//c);
            print "tr:slug=$slug bad=[$bad] good=$good neg=$neg\n";
            my $esc = "a\\b\"c\nd";
            my $ec  = ($esc =~ tr/\x00-\x1f\\"//);
            print "esc:[$ec] len=", length($esc), "\n";
            # 2. vec() across ASCII and high-bit (>= 7) offsets
            my $bits = '';
            for my $fd (0, 3, 7, 8, 15, 23) {
                vec($bits, $fd, 1) = 1;
            }
            my @got = map { vec($bits, $_, 1) } (0..24);
            print "vec:", join('', @got), "\n";
            # 3. Latin-1 high bytes syswrite roundtrip via temp file
            my $tmp = "/tmp/perlrs_latin1_test_$$.bin";
            my $payload = ("A" x 64) . chr(0xE2) . chr(0x80) . chr(0x94) . ("B" x 64);
            open my $wfh, '>:raw', $tmp or die $!;
            my $nw = syswrite($wfh, $payload);
            close $wfh;
            open my $rfh, '<:raw', $tmp or die $!;
            my $rd = '';
            my $nr = sysread($rfh, $rd, 1024);
            close $rfh;
            unlink $tmp;
            print "io:nw=$nw nr=$nr eq=", ($rd eq $payload ? 1 : 0),
                  " mid=", ord(substr($rd, 64, 1)), ",", ord(substr($rd, 65, 1)), ",", ord(substr($rd, 66, 1)), "\n";
            # 4. ConcatRange followed by AppendStr must NOT clobber a live local variable
            my $out = "0123456789";
            $out .= "!";
            my $x = "hello";
            my $tmp = "[$x]";
            $out .= $tmp;
            my @seen;
            for my $i (1..3) {
                my $row = "<$i:$x>";
                $out .= $row;
                push @seen, $row;
            }
            print "cr:out=$out tmp=", (defined $tmp ? $tmp : "UNDEF"), " seen=", join(",", @seen), "\n";
            # 5. \G.../gc lexer (AnchoredGBytes + first_bytes pre-filter + UTF-8 fallback) & substr fast path
            my $src = "my \$x = 0x1A + 42; # note\n\"hi\\\"there\" 'ok'";
            pos($src) = 0;
            my @toks;
            while (pos($src) < length($src)) {
                if ($src =~ /\G([ \t\n]+)/gc) { next; }
                elsif ($src =~ /\G(#[^\n]*)/gc) { push @toks, "CM:$1"; }
                elsif ($src =~ /\G("(?:\\.|[^"\\])*")/gcs) { push @toks, "DQ:$1"; }
                elsif ($src =~ /\G('(?:\\.|[^'\\])*')/gcs) { push @toks, "SQ:$1"; }
                elsif ($src =~ /\G((?:\$#|\$|\@|%)[A-Za-z_][A-Za-z0-9_]*)/gc) { push @toks, "VR:$1"; }
                elsif ($src =~ /\G(0[xX][0-9a-fA-F]+|\d+)/gc) { push @toks, "NM:$1"; }
                elsif ($src =~ /\G([A-Za-z_][A-Za-z0-9_]*)/gc) { push @toks, "ID:$1"; }
                elsif ($src =~ /\G(==|!=|[+=;])/gc) { push @toks, "OP:$1"; }
                else { $src =~ /\G(.)/gcs; push @toks, "CH:$1"; }
            }
            print "lex:", join("|", @toks), "\n";
            my $alt = "xxbar";
            pos($alt) = 0;
            print "galt:", ($alt =~ /\Gfoo|bar/gc ? "1:" . pos($alt) : "0"), "\n";
            my $sub_s = "GET /api/stats HTTP/1.1\r\n";
            print "sub:", substr($sub_s, 0, 4), "|", substr($sub_s, 4, 10), "|", substr($sub_s, 15, 8), "|", substr($sub_s, 25), "\n";
            # 6. Non-ASCII UTF-8 fallback on multi-word \G regex (must never panic with CompiledTooBig)
            use utf8;
            my $u1 = "héllo";
            pos($u1) = 0;
            print "utf8g1:", ($u1 =~ /\G(\w+\s+\w+\s+\w+\s+\w+\s+\w+)/gc ? "OK:$1" : "NO"), "\n";
            my $u2 = "héllo wörld föo bär bäz";
            pos($u2) = 0;
            print "utf8g2:", ($u2 =~ /\G(\w+\s+\w+\s+\w+\s+\w+\s+\w+)/gc ? "OK:" . length($1) : "NO"), "\n";
            # 7. select() on regular file at EOF + >128 incrementally registered writable pipes
            my $eof_tmp = "/tmp/perlrs_eof_sel_$$.txt";
            open my $efw, '>', $eof_tmp or die $!;
            print $efw "abc";
            close $efw;
            open my $efr, '<', $eof_tmp or die $!;
            my $dummy = '';
            sysread($efr, $dummy, 16);
            my $erin = '';
            vec($erin, fileno($efr), 1) = 1;
            my $erout = $erin;
            my $en = select($erout, undef, undef, 0.05);
            close $efr;
            unlink $eof_tmp;
            print "eofsel:$en\n";
            my (@rpipes, @wpipes);
            my $win = '';
            my @batches;
            for my $b (1..3) {
                for (1..50) {
                    pipe(my $pr, my $pw) or die $!;
                    push @rpipes, $pr;
                    push @wpipes, $pw;
                    vec($win, fileno($pw), 1) = 1;
                }
                my $wout = $win;
                my $pn = select(undef, $wout, undef, 0.05);
                push @batches, $pn;
            }
            for (@rpipes, @wpipes) { close $_; }
            print "pipesel:", join(",", @batches), "\n";
        "#,
    );
}

#[test]
fn diff_nan_truthiness_and_int48_for_boundary_jit_and_nojit() {
    let code = r#"
        use strict;
        use warnings;
        # 1. NaN truthiness in VM, FloatWhileLoop, and FloatForLoop (Perl 5: NaN is truthy)
        my $nan = "NaN" + 0;
        my $vm_t = $nan ? 1 : 0;
        my $vm_neg = (!$nan) ? 1 : 0;
        my $w_res = 0.0;
        for (my $rep = 0; $rep < 80; $rep++) {
            my $i = 0.0;
            my $s = 0.0;
            while ($i < 25.0) {
                if ($nan) { $s = $s + 1.0; }
                $i = $i + 1.0;
            }
            $w_res = $s;
        }
        my @a = (1.0, 2.0, 3.0, 4.0);
        my $f_cnt = 0.0;
        for (my $rep = 0; $rep < 80; $rep++) {
            my $c = 0.0;
            for (my $i = 0; $i < 4; $i++) {
                my $x = $a[$i];
                if ($nan) { $c = $c + $x; }
            }
            $f_cnt = $c;
        }
        # 2. INT48_MAX / INT48_MIN inclusive & exclusive ForIntStep boundaries (JIT & --no-jit)
        my $s1 = 0;
        my $k = 1;
        my $i1;
        for ($i1 = 140737488355326; $i1 <= 140737488355327; $i1++) {
            $s1 += $k;
        }
        my $s2 = 0;
        my $i2;
        for ($i2 = 140737488355325; $i2 < 140737488355327; $i2++) {
            $s2 += $k;
        }
        my $s3 = 0;
        my $i3;
        for ($i3 = -140737488355327; $i3 >= -140737488355328; $i3--) {
            $s3 += $k;
        }
        my $s4 = 0;
        my $i4;
        for ($i4 = 140737488355326; $i4 <= 140737488355327; $i4++) {
            $s4 += $i4;
        }
        print "nan=$vm_t:$vm_neg w=$w_res f=$f_cnt s1=$s1:$i1 s2=$s2:$i2 s3=$s3:$i3 s4=$s4:$i4\n";
    "#;
    // Verify with default JIT enabled
    assert_matches_perl("nan_truthiness_int48_jit", code);
    // Verify with PERLRS_NO_JIT=1 (exercises portable fast loop + pure VM)
    let (exp, exp_code) = run_bin("perl", &["-e", code], None);
    let out = Command::new(PERLRS_BIN)
        .env("PERLRS_NO_JIT", "1")
        .args(["-e", code])
        .output()
        .expect("failed to run perlrs --no-jit");
    let got = String::from_utf8_lossy(&out.stdout).into_owned();
    let got_code = out.status.code().unwrap_or(-1);
    assert_eq!(got_code, exp_code, "[nan_truthiness_int48_nojit] exit code mismatch");
    assert_eq!(got, exp, "[nan_truthiness_int48_nojit] stdout mismatch!\nperlrs: {:?}\nperl:   {:?}", got, exp);
}

#[test]
fn diff_zero_loss_vm_gc_regex_optimizations() {
    let code = r#"
        use strict;
        use warnings;

        # 1. O(1) scalar keys/values + each reset + ref() small string
        my %h = (a => 1, b => 2, c => 3, d => 4, e => 5, f => 6);
        my ($ek) = each %h;
        my $sk = scalar(keys %h);
        my $sv = scalar(values %h);
        # Confirm MedKeyMap 6-key (8-slot) -> 7+ key grow & lookup/delete parity
        $h{longkey7} = 7;
        $h{longkey8} = 8;
        delete $h{c};
        my $sk2 = scalar(keys %h);
        my $hsum = 0;
        $hsum += $h{$_} for sort keys %h;
        my $refs = join(",", ref(\%h), ref([]), ref(sub {}), ref(42));

        # 2. Zero-copy direct foreach over @arr and @$aref (read-only + mutable aliasing)
        my @arr = (10, 20, 30, 40);
        my $aref = \@arr;
        my $s_ro = 0;
        for my $x (@arr) { $s_ro += $x; }
        for my $y (@$aref) { $s_ro += $y; }
        for my $m (@arr) { $m += 1; } # mutable alias must still write back!
        my $mut = join(":", @arr);

        # 3. Ownership-moving ArrayPush (void & scalar ctx, ternary, anon array/hash)
        my @bag;
        for (my $i = 0; $i < 5; $i++) {
            push @bag, [$i, ($i % 2 == 0) ? "even" : "odd"];
        }
        my $cnt = push @bag, { tail => 99 };
        my $bag_s = join("|", map { ref($_) eq 'ARRAY' ? "$_->[0]=$_->[1]" : "T=$_->{tail}" } @bag);

        # 4. Empty-list-spill-free map + ArrayExtendList (0, 1, 2 elements per item)
        sub expand {
            my ($n) = @_;
            return () if $n == 0;
            return ($n) if $n == 1;
            return ($n, $n * 10);
        }
        my @mres = map { expand($_) } @arr[0..2];
        my @mzero = map { expand($_) } (0, 1, 2);

        # 5. ExactLiteral ^lit$ + MatchRegexDyn qr// after \G.../gc populated pos_map + inline-int regex
        my $src = "foo;bar)baz";
        my @toks;
        while ($src =~ /\G([a-z]+|[;)])/gc) {
            push @toks, $1;
        }
        my $p_semi = qr/^;$/;
        my $p_rpar = qr/^\)$/;
        my $p_nl   = qr/^hi$/;
        my $hits = join(",",
            map { ($_ =~ $p_semi ? "S" : $_ =~ $p_rpar ? "R" : "W") } @toks
        );
        my $nl_ok = ("hi\n" =~ $p_nl ? 1 : 0) . ":" . ("hi\nx" =~ $p_nl ? 1 : 0);
        my $int_rx = (12345 =~ /^-?\d+$/ ? 1 : 0) . ":" . (-7 =~ /^-?\d+$/ ? 1 : 0) . ":" . ("abc" =~ /^-?\d+$/ ? 1 : 0);

        # 6. Closure accessing @_ (args_id fast Return)
        my $fn = sub {
            my @a = @_;
            return $a[0] + $a[1];
        };
        my $fres = $fn->(17, 25);

        print "k=$sk:$sv:$sk2 sum=$hsum refs=$refs ro=$s_ro mut=$mut cnt=$cnt bag=$bag_s m=",
              join(",", @mres), "/", join(",", @mzero),
              " rx=$hits nl=$nl_ok irx=$int_rx f=$fres\n";
    "#;
    assert_matches_perl("zero_loss_opts_jit", code);
    let (exp, exp_code) = run_bin("perl", &["-e", code], None);
    let out = Command::new(PERLRS_BIN)
        .env("PERLRS_NO_JIT", "1")
        .args(["-e", code])
        .output()
        .expect("failed to run perlrs --no-jit");
    let got = String::from_utf8_lossy(&out.stdout).into_owned();
    let got_code = out.status.code().unwrap_or(-1);
    assert_eq!(got_code, exp_code, "[zero_loss_opts_nojit] exit code mismatch");
    assert_eq!(got, exp, "[zero_loss_opts_nojit] stdout mismatch!\nperlrs: {:?}\nperl:   {:?}", got, exp);
}

#[test]
fn diff_perlfunc_100pct_builtins() {
    // 1. Differential parity vs C perl v5.34.1 for deterministic perlfunc additions
    let code = r#"
        use strict;
        use warnings;
        use feature 'evalbytes';
        my $c1 = crypt("hello", "ab");
        my $c2 = crypt("perlrs2030", "Z9");
        my $c3 = crypt("", "..");
        print "crypt=$c1|$c2|$c3\n";

        # defined &Sub / exists &Sub without invoking the sub
        sub real_sub { return 99; }
        my $d1 = defined(&real_sub) ? 1 : 0;
        my $d2 = defined(&NoSuchPkg::no_sub) ? 1 : 0;
        my $e1 = exists(&real_sub) ? 1 : 0;
        my $e2 = exists(&NoSuchPkg::no_sub) ? 1 : 0;
        print "sub=$d1:$d2:$e1:$e2\n";

        # Repeat without space before digits: x5 / x3
        my $rep = ("ab" x3) . ":" . join(",", (7) x4);
        print "rep=$rep\n";

        # formline + $^A + format/write
        $^A = "";
        formline("@<<<<< @>>> @###.##\n", "perlrs", 42, 3.14159);
        my $fl = $^A;
        $^A = "";
        print "fl=$fl";

        my ($item, $qty, $price) = ("widget", 7, 12.5);
        format STDOUT =
FMT: @<<<<<<< @>> @###.##
$item, $qty, $price
.
        write;

        # POSIX network & user DB lookups
        my ($pname, $paliases, $pnum) = getprotobyname("tcp");
        my $pnum_s = getprotobyname("tcp");
        my $pname_bynum = getprotobynumber(6);
        my $http_port = getservbyname("http", "tcp");
        my $http_name = getservbyport(80, "tcp");
        my ($pw_name, undef, $pw_uid) = getpwuid(0);
        my $pw_uid2 = getpwnam($pw_name);
        my ($gr_name, undef, $gr_gid) = getgrgid(0);
        my $gr_gid2 = getgrnam($gr_name);
        my $lh_packed = gethostbyname("localhost");
        my $lh_ip = defined($lh_packed) ? join(".", unpack("C4", $lh_packed)) : "none";
        print "db=$pname:$pnum:$pnum_s:$pname_bynum:$http_port:$http_name:$pw_name:$pw_uid:$pw_uid2:$gr_name:$gr_gid:$gr_gid2:$lh_ip\n";

        # times, getpgrp, getpriority, study, lock, readpipe, evalbytes, reset
        my @t = times();
        my $t_ok = (scalar(@t) == 4 && $t[0] >= 0 && $t[1] >= 0) ? 1 : 0;
        my $pg_ok = (getpgrp(0) > 0) ? 1 : 0;
        my $pr = getpriority(0, 0);
        my $pr_ok = defined($pr) ? 1 : 0;
        my $s_val = "hello";
        my $st_ok = study($s_val) ? 1 : 0;
        my $rp = readpipe("echo ok_rp");
        chomp($rp);
        my $eb = evalbytes("21 * 2");
        our $Z_RESET = "before";
        reset "Z";
        my $rst_ok = defined($Z_RESET) ? 0 : 1;
        print "misc=$t_ok:$pg_ok:$pr_ok:$st_ok:$rp:$eb:$rst_ok\n";

        # rewinddir / seekdir / telldir
        opendir(my $dh, ".") or die $!;
        my $p0 = telldir($dh);
        my $e_first = readdir($dh);
        my $p1 = telldir($dh);
        my $e_second = readdir($dh);
        rewinddir($dh);
        my $e_first2 = readdir($dh);
        seekdir($dh, $p1);
        my $e_second2 = readdir($dh);
        closedir($dh);
        print "dir=", (($e_first eq $e_first2) ? 1 : 0), ":", (($e_second eq $e_second2) ? 1 : 0), "\n";
    "#;
    assert_matches_perl("perlfunc_100pct", code);

    // 2. Test given/when/default/break + dbmopen/dbmclose + lock directly on perlrs
    let perlrs_only = r#"
        use strict;
        use warnings;

        sub classify {
            my ($v) = @_;
            my $out = "";
            given ($v) {
                when (42) { $out = "answer"; }
                when (/^foo/) { $out = "foo-re"; }
                when ("bar") { $out = "bar-str"; }
                default { $out = "other"; }
            }
            return $out;
        }
        print join(",", classify(42), classify("foobar"), classify("bar"), classify("zzz")), "\n";

        my $base = "/tmp/perlrs_test_dbm_$$";
        my %db;
        dbmopen(%db, $base, 0644) or die "dbmopen failed: $!";
        $db{alpha} = "100";
        $db{beta} = "200";
        delete $db{alpha};
        dbmclose(%db);

        my %db2;
        dbmopen(%db2, $base, undef) or die "dbmopen ro failed: $!";
        my $ex_a = exists($db2{alpha}) ? 1 : 0;
        my $v_b = $db2{beta} // "missing";
        my $k_cnt = scalar(keys %db2);
        dbmclose(%db2);
        unlink("$base.db");
        my $lv = "locked";
        lock($lv);
        print "dbm=$ex_a:$v_b:$k_cnt:$lv\n";
    "#;
    let out = Command::new(PERLRS_BIN)
        .args(["-e", perlrs_only])
        .output()
        .expect("failed to run perlrs");
    assert_eq!(out.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(stdout, "answer,foo-re,bar-str,other\ndbm=0:200:1:locked\n");
}

#[test]
fn diff_round2_posix_builtins_and_semantics() {
    let code = r#"
        use strict;
        use warnings;
        use Fcntl qw(F_GETFL);
        use feature 'evalbytes';

        # 1. All 8 POSIX builtins: chown, fcntl, link, symlink, readlink, truncate, umask, utime
        my $dir = "/tmp/perlrs_r2_posix_$$";
        mkdir($dir, 0755) or die $!;
        my $f1 = "$dir/orig.txt";
        my $f2 = "$dir/hard.txt";
        my $f3 = "$dir/sym.txt";
        open(my $wfh, '>', $f1) or die $!;
        print $wfh "hello world\n";
        close($wfh);

        my $ln = link($f1, $f2) ? 1 : 0;
        my $sl = symlink($f1, $f3) ? 1 : 0;
        my $rl = readlink($f3) // '';
        my $ch = chown(-1, -1, $f1);
        my $ut = utime(1700000000, 1700000000, $f1);
        my @st_ut = stat($f1);
        my $old_um = umask();
        my $um2 = umask($old_um);

        # truncate by path & by filehandle
        my $tr1 = truncate($f2, 5) ? 1 : 0;
        my $sz1 = (stat($f2))[7];
        open(my $rwfh, '+<', $f1) or die $!;
        my $fl = fcntl($rwfh, F_GETFL, 0);
        my $tr2 = truncate($rwfh, 3) ? 1 : 0;
        close($rwfh);
        my $sz2 = (stat($f1))[7];

        # File tests (-p, -S, -b, -c, -u, -g, -k, -T, -B)
        my $ft = join(":",
            (-p $f1 ? 1 : 0),
            (-S $f1 ? 1 : 0),
            (-b $f1 ? 1 : 0),
            (-c $f1 ? 1 : 0),
            (-u $f1 ? 1 : 0),
            (-g $f1 ? 1 : 0),
            (-k $f1 ? 1 : 0),
            (-T $f1 ? 1 : 0),
            (-B $f1 ? 1 : 0),
        );

        unlink($f3, $f2, $f1);
        rmdir($dir);
        print "posix=$ln:$sl:", ($rl eq $f1 ? 1 : 0), ":$ch:$ut:$st_ut[9]:", ($um2 == $old_um ? 1 : 0), ":$tr1:$sz1:", (defined($fl) ? 1 : 0), ":$tr2:$sz2 ft=$ft\n";

        # 2. getnetbyname('loopback') + getpriority(0, 0)
        my ($nname, $naliases, $natype, $naddr) = getnetbyname('loopback');
        my $prio = getpriority(0, 0);
        print "net=", ($nname // 'undef'), ":", (defined($naddr) ? $naddr : -1), " prio=", (defined($prio) ? 1 : 0), "\n";

        # 3. formline ^<<< write-back and ~ space replacement
        $^A = "";
        my $para = "hello world";
        formline("^<<<<<", $para);
        my $fl_line = $^A;
        $^A = "";
        my $blank = "";
        formline("~@<<<", "hi");
        my $fl_tilde = $^A;
        $^A = "";
        print "form=<$fl_line> rest=<$para> tilde=<$fl_tilde>\n";

        # 4. evalbytes preserving enclosing lexicals & Latin-1 bytes + rejecting wide chars
        my $lex = 10;
        my $eb_lex = evalbytes('$lex + 32');
        my $eb_lat = evalbytes('ord("\x80")');
        my $eb_wide = eval { evalbytes("my \$x = \"\x{100}\"; 1") };
        my $eb_wide_err = ($@ =~ /Wide character/) ? 1 : 0;
        print "eb=$eb_lex:$eb_lat:", (defined($eb_wide) ? 1 : 0), ":$eb_wide_err\n";
    "#;
    assert_matches_perl("round2_posix_and_semantics", code);

    // 5. given/when continue; + arrayref/hashref/coderef smartmatch (perlrs parity vs perl 5.34)
    let gw_code = r#"
        use strict;
        use warnings;
        use feature 'switch';
        no warnings 'experimental::smartmatch';

        my $log = "";
        for my $v (10, 'b', 75, 'err_1', 'z') {
            given ($v) {
                when ([10, 20])         { $log .= "A"; continue; }
                when (10)               { $log .= "1"; }
                when ({ a => 1, b => 2 }) { $log .= "H"; }
                when (sub { $_[0] =~ /^\d+$/ && $_[0] > 50 }) { $log .= "C"; }
                when (/^err_/)          { $log .= "R"; }
                default                 { $log .= "D"; }
            }
        }
        print "gw=$log\n";
    "#;
    assert_matches_perl("round2_given_when_smartmatch", gw_code);

    // 6. Round 3 parity: negative truncate (EINVAL + file untouched), __SUB__ (named/anon/top-level),
    //    -o/-O ownership + dir -T/-B, rindex("", -1), oct/hex wide-char die, Internals::SvREADONLY
    let r3_code = r#"
        use strict;
        use warnings;
        use feature 'current_sub';

        # Negative truncate must fail with EINVAL and leave file untouched
        my $tf = "/tmp/perlrs_r3_trunc_$$.txt";
        open(my $fh, '>', $tf) or die $!;
        print $fh "123456";
        close($fh);
        $! = 0;
        my $tr_neg = truncate($tf, -1) ? 1 : 0;
        my $tr_err = int($!);
        my $sz_after = (stat($tf))[7];

        # -o/-O on user-owned file + -T/-B on directory
        my $ft_o = (-o $tf ? 1 : 0);
        my $ft_O = (-O $tf ? 1 : 0);
        my $dir_T = (-T "/tmp" ? 1 : 0);
        my $dir_B = (-B "/tmp" ? 1 : 0);
        unlink($tf);

        # __SUB__ at top-level, named sub, and anonymous closure
        my $top_sub = defined(__SUB__) ? 1 : 0;
        sub fact_named {
            my ($n) = @_;
            return $n <= 1 ? 1 : $n * __SUB__->($n - 1);
        }
        my $fact_anon = sub {
            my ($n) = @_;
            return $n <= 1 ? 1 : $n * __SUB__->($n - 1);
        };
        my $fn5 = fact_named(5);
        my $fa6 = $fact_anon->(6);

        # rindex empty needle with negative pos + wide-char oct/hex die + Internals::SvREADONLY
        my $ri0 = rindex("abc", "", -1);
        eval { oct("\x{100}") };
        my $oct_w = ($@ =~ /Wide character/) ? 1 : 0;
        eval { hex("\x{100}") };
        my $hex_w = ($@ =~ /Wide character/) ? 1 : 0;
        my @ro = (1, 2);
        Internals::SvREADONLY(@ro, 1);
        eval { unshift @ro, 0 };
        my $ro_err = ($@ =~ /Modification of a read-only value/) ? 1 : 0;

        print "r3=$tr_neg:$tr_err:$sz_after:$ft_o:$ft_O:$dir_T:$dir_B:$top_sub:$fn5:$fa6:$ri0:$oct_w:$hex_w:$ro_err\n";

        # Undef array index assignment must write slot 0 (NOT resize $#arr!), while $#arr still resizes
        my @arr_u = (10, 20, 30);
        my $u_idx;
        { no warnings 'uninitialized'; $arr_u[$u_idx] = 99; }
        my $u_res = join(",", @arr_u);
        $#arr_u = 1;
        my $u_shr = join(",", @arr_u);

        # 2-arg and 3-arg lvalue substr assignment
        my $sb = "abcdef1234";
        substr($sb, -4) = "";
        substr($sb, 1, 2) = "XYZ";
        print "lval=$u_res|$u_shr|$sb\n";
    "#;
    assert_matches_perl("round3_truncate_sub_filetest_core", r3_code);
}

#[test]
fn diff_attempt9_10_fast_paths_parity() {
    assert_matches_perl(
        "attempt9_10_fast_paths_parity",
        r#"
            use strict;
            use warnings;
            # 1. RegexBackend::SignedInt edge cases (^-?\d+$, ^\d+$, \A-?\d+\z, trailing \n, double \n, int/str)
            my @si;
            for my $v (0, 42, -7, "0", "123", "-456", "123\n", "-9\n", "123\n\n", "-", "", "\n", "12a", "+5") {
                push @si, (($v =~ /^-?\d+$/) ? 1 : 0)
                    . (($v =~ /^\d+$/) ? 1 : 0)
                    . (($v =~ /\A-?\d+\z/) ? 1 : 0)
                    . (($v =~ /\A\d+\z/) ? 1 : 0);
            }
            # 2. MultiBranchLexer (\G\s*(?:...)) with \b keywords, sigils, idents, numbers, multi-char ops
            my $code = "sub sub_foo { my \$x = 123; if (\$x <= 456 && \$x != 0) { return \$x += 1; } }";
            my @toks;
            while ($code =~ /\G\s*(?:(sub|my|while|if|else|return)\b|\$([a-z_]\w*)|([a-z_]\w*)|(\d+)|(<=|>=|==|!=|\+=|-=|[{}();,+\-*\/<>=&]))/gc) {
                if    (defined $1) { push @toks, "K:$1" }
                elsif (defined $2) { push @toks, "V:$2" }
                elsif (defined $3) { push @toks, "I:$3" }
                elsif (defined $4) { push @toks, "N:$4" }
                else               { push @toks, "O:$5" }
            }
            # 3. Fast-loop ref(), SaveLocalGlobal($_) + map + SliceToList + ArrayLastIdx + LoadArgsArray + Return $_ restore
            { package Box9; sub new { bless { v => $_[1] }, $_[0] } }
            sub apply_slice {
                my @args = @_;
                my $arr = $args[0];
                my @mapped = map { ref($_) ? ref($_) : ($_ * 2) } @{$arr}[1 .. $#$arr];
                return join(",", @mapped);
            }
            local $_ = "outer_keep";
            my $r_box = Box9->new(9);
            my $ms = apply_slice([0, 3, [1], {}, $r_box, 7]);
            my $after_us = $_;
            my $r_non = ref(42) . "|" . ref(\1) . "|" . ref($r_box);
            print "si=", join(":", @si), "\n";
            print "toks=", scalar(@toks), "|", join(" ", @toks), "\n";
            print "map=$ms us=$after_us ref=$r_non\n";
        "#,
    );
}

#[test]
fn diff_consecutive_match_offset_arrays_and_warn_reentrancy() {
    assert_matches_perl(
        "consecutive_match_offset_arrays_and_warn_reentrancy",
        r#"
            use strict;
            use warnings;
            "abc" =~ /(a)(b)(c)/;
            my $p1 = join(",", @-) . "|" . join(",", @+);
            "abcd" =~ /((a)(b)c)(d)/;
            my $p2 = join(",", @-) . "|" . join(",", @+);
            "zxy" =~ /(x)(y)/;
            my $p3 = "$-[0]:$+[0]:$-[1]:$+[1]:$-[2]:$+[2]";
            my $wcount = 0;
            my $wlast = "";
            {
                local $SIG{__WARN__} = sub { $wcount++; $wlast = $_[0]; };
                warn "first_warn\n";
            }
            print "$p1\n$p2\n$p3\nw=$wcount:$wlast";
        "#,
    );
}

#[test]
fn diff_ternary_parenthesized_else_precedence() {
    assert_matches_perl(
        "ternary_parenthesized_else_precedence",
        r#"
            use strict;
            use warnings;
            print (1 ? 100 : (0 ? 2 : 3) + 10), "\n";
            print (0 ? 100 : (0 ? 2 : 3) + 10), "\n";
            print (1 ? 100 : (0 ? 2 : 3) ? 4 : 5), "\n";
            print (0 ? 100 : (0 ? 2 : 3) ? 4 : 5), "\n";
            print (1 ? "a" : (0 ? "b" : "c") . "d"), "\n";
            print (0 ? "a" : (0 ? "b" : "c") . "d"), "\n";
            print (1 ? 100 : (0 ? 2 : (0 ? 3 : 4) + 5)), "\n";
            print (0 ? 100 : (0 ? 2 : (0 ? 3 : 4) + 5)), "\n";
            print (0 ? 1 : 0 ? 2 : (0 ? 3 : 4) + 10), "\n";
            print (0 ? 1 : 1 ? 2 : (0 ? 3 : 4) + 10), "\n";
        "#,
    );
}

#[test]
fn diff_use_integer_wrapping_compound_and_bitwise() {
    assert_matches_perl(
        "use_integer_wrapping_compound_and_bitwise",
        r#"
            use strict;
            use warnings;
            {
                use integer;
                my $x = 9223372036854775807;
                $x = $x + 1;
                print "wrap_add=$x\n";
                my $y = -9223372036854775808;
                $y = $y - 1;
                print "wrap_sub=$y\n";
                my $a = 5;
                $a /= 2;
                print "div_assign=$a\n";
                my $b = 9223372036854775807;
                $b += 1;
                print "add_assign=$b\n";
                my $m = 9223372036854775807;
                $m *= 2;
                print "mul_assign=$m\n";
                print "bit=", (-1 & -1), "|", (-5 | -3), "|", (-1 ^ 0), "|", (~0), "\n";
                my $c = -5;
                $c |= -3;
                print "bitor_assign=$c\n";
            }
            print "unsigned_not=", (~0), "\n";
        "#,
    );
}

#[test]
fn diff_lvalue_substr_typed_my_and_lvalue_ternary() {
    assert_matches_perl(
        "lvalue_substr_typed_my_and_lvalue_ternary",
        r#"
            use strict;
            use warnings;
            my $s1 = "abcdef";
            for (substr($s1, 1, 3)) { $_ = "XY" }
            my $s2 = "abcdef";
            for my $x (substr($s2, 1, 3)) { $x = "XY" }
            my $s3 = "abcdef";
            sub mutate_arg { $_[0] = "XY" }
            mutate_arg(substr($s3, 1, 3));
            print "$s1|$s2|$s3\n";
            eval q{ my $t = "abc"; substr($t, 10, 2) = "X" };
            print(($@ =~ /substr outside of string/ ? "oob_err" : "oob_ok"), "\n");
            eval q{ my $t = "abc"; my $r = \substr($t, 10, 2); $$r = "X" };
            print(($@ =~ /substr outside of string/ ? "ref_oob_err" : "ref_oob_ok"), "\n");
            eval q{ my LaterPkg $x; package LaterPkg; };
            print(($@ =~ /No such class LaterPkg/ ? "typed_err" : "typed_ok"), "\n");
            eval q{ package EarlierPkg; my EarlierPkg $x; 1 };
            print(($@ eq "" ? "typed_earlier_ok" : "typed_earlier_err:$@"), "\n");
            my ($a, $b) = (1, 2);
            0 ? $a : (0 ? $b : $a) = 9;
            print "tern=$a,$b\n";
        "#,
    );
}

#[test]
fn diff_round4_lvalue_substr_const_integer_encode_ref() {
    // Deliberately contains NO `eval` string in main so lexical cell-boxing is genuinely tested!
    assert_matches_perl(
        "round4_lvalue_substr_const_integer_encode_ref",
        r#"
            use strict;
            use warnings;
            use Encode;
            use Scalar::Util;
            sub g1 { my ($x) = @_; return "($x)" }
            sub g2 { my $x = shift; return "[$x]" }
            sub g3 { my @a = @_; return "<@a>" }
            sub g4 { return "{$_[0]}" }
            sub g5 { my $r = \$_[0]; $$r = "XY"; }
            my $s = "abcdef";
            my $r1 = g1(substr($s, 1, 3)) . g2(substr($s, 2, 2)) . g3(substr($s, 0, 2), substr($s, 4, 2)) . g4(substr($s, 1, 2));
            my $r_lit = g1(substr("hello", 1, 3));
            g5(substr($s, 1, 2));
            my $a = "hello"; my $b = "world";
            for (substr($a, 1, 2)) { $_ = "AA"; }
            for my $x (substr($b, 1, 2)) { $x = "BB"; }
            my $c = "12345"; my $d = "67890";
            for (substr($c, 1, 2), substr($d, 1, 2)) { $_ = "Z"; }
            my $oob = substr($a, 99, 2);
            my $oob_ref = \substr($a, 99, 2);
            my $oob_v = defined($$oob_ref) ? "DEF" : "UNDEF";
            use constant LIST => (10, 20, 30);
            sub nums () { (10, 20, 30) }
            sub none () { () }
            my $g = 42;
            sub getg () { $g }
            use constant ROREF => \2;
            my @fl; for (LIST) { push @fl, $_; }
            my @fn; for (nums) { push @fn, $_; }
            my @f0; for (none) { push @f0, $_; }
            my @fg; for (getg) { push @fg, $_; $_ = 99; }
            my $ro_val = 0; for (ROREF) { $ro_val = $$_; }
            my $int_res = do {
                use integer;
                my $m = -9223372036854775808;
                join("|", -$m, (1.1 == 1.9 ? 1 : 0), (1.9 <=> 1.1), (1.1 < 1.9 ? 1 : 0))
            };
            my $es = "abc";
            Encode::_utf8_on($es);
            my $u1 = Encode::is_utf8($es) ? 1 : 0;
            Encode::_utf8_off($es);
            my $u2 = Encode::is_utf8($es) ? 1 : 0;
            my $u3 = Encode::is_utf8(Encode::decode("iso-8859-1", "\xe9")) ? 1 : 0;
            my $ref_isa = UNIVERSAL::isa(\\1, "REF") ? 1 : 0;
            my Scalar::Util $typed_u;
            BEGIN { $BeginPkgR4::v = 1 }
            my BeginPkgR4 $typed_b;
            sub EarlierSubPkgR4::foo {}
            my EarlierSubPkgR4 $typed_s;
            print "$r1|$r_lit|$s|$a|$b|$c|$d|", (defined($oob)?"D":"U"), "|$oob_v|@fl|@fn|", scalar(@f0), "|@fg:$g:$ro_val|$int_res|$u1$u2$u3|$ref_isa\n";
        "#,
    );
}

#[test]
fn diff_round5_verifier_gaps_and_wave_fixes() {
    // Deliberately eval-free in main to verify lexical cell-boxing for LvalueSubstr targets!
    assert_matches_perl(
        "round5_lvalue_substr_const_encode_lock",
        r#"
            use strict;
            use warnings;
            use Encode;
            sub mut_sub { $_[0] = "ZZ"; }
            package R5M;
            sub mut_m { $_[1] = "XX"; }
            package main;
            my @arr = ("abcdef", "abcdef");
            mut_sub(substr($arr[0], 1, 2));
            for (substr($arr[1], 1, 2)) { $_ = "YY"; }
            my %h = (k => "abcdef");
            mut_sub(substr($h{k}, 1, 2));
            my $sv = "abcdef";
            my $sr = \$sv;
            mut_sub(substr($$sr, 1, 2));
            my $ms = "abcdef";
            R5M->mut_m(substr($ms, 1, 2));
            my $v = "hi";
            my $c = "12345";
            for my $x ($v, substr($c, 1, 2)) { $x .= "!"; }
            use constant C_DO => do { (10, 20, 30) };
            use constant C_TERN => (1 ? (4, 5, 6) : (7, 8));
            use constant C_MAP => map { $_ * 2 } (1, 2, 3);
            my (@cd, @ct, @cm);
            for (C_DO) { push @cd, $_; }
            for (C_TERN) { push @ct, $_; }
            for (C_MAP) { push @cm, $_; }
            my $eb = "\xc3\xa9";
            my $r1 = Encode::_utf8_on($eb) ? 1 : 0;
            my $l1 = length($eb);
            my $o1 = ord($eb);
            my $r2 = Encode::_utf8_on($eb) ? 1 : 0;
            my $r3 = Encode::_utf8_off($eb) ? 1 : 0;
            my $l2 = length($eb);
            my $r4 = Encode::_utf8_off($eb) ? 1 : 0;
            my @la = (1, 2);
            my %lh = (a => 1);
            sub lf { 1 }
            my $lr1 = ref(lock(@la));
            my ($ra, $rh, $rc) = (lock(@la), lock(%lh), lock(&lf));
            my @sc1 = (0 || (10, 20));
            my @sc2 = ("ok" || (10, 20));
            print join("|", @arr, $h{k}, $sv, $ms, $v, $c, "@cd", "@ct", "@cm", "$r1$r2$r3$r4:$l1:$o1:$l2", $lr1, ref($ra), ref($rh), ref($rc), "@sc1", "@sc2"), "\n";
        "#,
    );
    // Typed-my declaration-order checks (in separate test so eval does not affect lexical boxing above)
    assert_matches_perl(
        "round5_typed_my_decl_order",
        r#"
            eval q{ my LaterTwoR5 $x; sub LaterTwoR5::a {} sub LaterTwoR5::b {} };
            my $e1 = $@ =~ /No such class LaterTwoR5/ ? "ERR" : "OK";
            eval q{ my LaterBeginR5 $x; BEGIN { $LaterBeginR5::v = 1 } };
            my $e2 = $@ =~ /No such class LaterBeginR5/ ? "ERR" : "OK";
            eval q{ my LaterUseR5 $x; use Scalar::Util; };
            my $e3 = $@ =~ /No such class LaterUseR5/ ? "ERR" : "OK";
            eval q{ my Scalar::Util $x; use Scalar::Util; };
            my $e4 = $@ =~ /No such class Scalar::Util/ ? "ERR" : "OK";
            print "$e1|$e2|$e3|$e4\n";
        "#,
    );
}

#[test]
fn diff_round6_verifier_gaps_and_parity_fixes() {
    // Eval-free test covering GAP-14, GAP-15 (legal forms), GAP-16, GAP-12 (Encode exact), and GAP-17
    assert_matches_perl(
        "round6_verifier_gaps_eval_free",
        r#"
            use Encode ();
            use IO::File;
            use feature 'state';

            # GAP-14: push @arr with list-capable ||/&& and my @b
            my @p1; push @p1, (0 || (10, 20));
            my @src = (1, 2, 3);
            my @p2; push @p2, (1 && @src);
            my @p3; push @p3, my @empty_b;

            # GAP-15: legal my $x = 1 if 0, state $x if 0, 0 && (my $x = 1)
            my $m1 = 1 if 0;
            my ($m2) = (2) if 0;
            state $st1 if 0;
            state $st2 = 3 if 0;
            my $sc_my = (0 && (my $m3 = 4));

            # GAP-16: (?{...}) with alternation, list-context captures, and $var interpolation
            my $hit1 = 0;
            "a" =~ /a|b(?{ $hit1 = 1 })/;
            my $c2 = 0;
            my @m_list = ("ab" =~ /(a)(?{ $c2++ })/);
            my $pat = "ab";
            my $hit3 = 0;
            "ab" =~ /$pat(?{ $hit3 = 1 })/;

            # GAP-12: Encode::_utf8_on/_utf8_off exact string/definedness parity (no ? 1 : 0)
            my $u;
            my $ru1 = Encode::_utf8_on($u);
            my $ru2 = Encode::_utf8_off($u);
            my $eb = "\xc3\xa9";
            my $e1 = Encode::_utf8_on($eb);
            my $e2 = Encode::_utf8_on($eb);
            my $e3 = Encode::_utf8_off($eb);
            my $e4 = Encode::_utf8_off($eb);
            my $enc_str = join(",",
                defined($ru1) ? "D:$ru1" : "U",
                defined($ru2) ? "D:$ru2" : "U",
                defined($e1) ? "D:$e1" : "U",
                defined($e2) ? "D:$e2" : "U",
                defined($e3) ? "D:$e3" : "U",
                defined($e4) ? "D:$e4" : "U",
                length($eb),
            );

            # GAP-17: list-assign repeat slurpy targets, IO::File C-mode, NamedCapture NEXTKEY, \$a[0] & mixed foreach
            my (@sl_a, %sl_h);
            ((undef) x 2, @sl_a) = (1..5);
            ((undef) x 1, %sl_h) = (0, a => 1, b => 2);
            my $iof = IO::File->new("/etc/hosts", "r");
            my $hdr = defined($iof) ? <$iof> : undef;
            my $io_ok = (defined($iof) && ref($iof) eq "IO::File" && defined($hdr) && length($hdr) > 0) ? 1 : 0;
            close($iof) if defined $iof;
            "xy" =~ /(?<k1>x)(?<k2>y)/;
            my @nc_keys = sort keys %+;
            sub mut6 { $_[0] = "ZZ"; }
            my @ga = ("abcdef", "ghijkl");
            my $gr = \$ga[0];
            mut6(substr($$gr, 1, 2));
            my $gc = "12345";
            for my $x ($ga[1], substr($gc, 1, 2)) { $x .= "!"; }
            my @gb = ("p", "q");
            my $gd = "abcd";
            for my $x (@gb, substr($gd, 1, 2)) { $x .= "+"; }

            print join("|",
                "@p1", "@p2", scalar(@p3),
                defined($m1) ? $m1 : "U", defined($m2) ? $m2 : "U",
                defined($st1) ? $st1 : "U", defined($st2) ? $st2 : "U",
                $sc_my,
                "$hit1:@m_list:$c2:$hit3",
                $enc_str,
                "@sl_a", "$sl_h{a},$sl_h{b}", $io_ok, "@nc_keys",
                $ga[0], $ga[1], $gc, "@gb", $gd,
            ), "\n";
        "#,
    );

    // GAP-15 illegal my-in-false-conditional + GAP-17 lexical-capturing use overload typed-my sync
    assert_matches_perl(
        "round6_compile_checks",
        r#"
            eval q{ my $x if 0; };
            my $e1 = $@ =~ /This use of my\(\) in false conditional is no longer allowed/ ? "ERR" : "OK";
            eval q{
                package OvSyncR6;
                my $cap = 1;
                use overload '""' => sub { $cap };
                package main;
                my LateOvR6 $x;
                BEGIN { $LateOvR6::v = 1 }
            };
            my $e2 = $@ =~ /No such class LateOvR6/ ? "ERR" : "OK";
            print "$e1|$e2\n";
        "#,
    );
}

#[test]
fn diff_round7_verifier_gaps_and_parity_fixes() {
    // Eval-free test covering GAP-18, GAP-19, GAP-20, and GAP-21
    assert_matches_perl(
        "round7_verifier_gaps_eval_free",
        r#"
            use Encode ();
            use Errno qw(ENOENT EACCES);
            use Fcntl qw(O_RDWR O_CREAT O_TRUNC O_APPEND);
            use IO::File;
            use POSIX qw(locale_h);
            use Tie::Hash::NamedCapture;

            # GAP-18: POSIX locale_h bare tag import
            my $loc_ok = (defined(&LC_ALL) && defined(&LC_CTYPE) && defined(&setlocale)) ? 1 : 0;

            # GAP-19: (?{...}) leftmost-first alternation, unified captures, $var interp, empty-branch list ctx, /g list ctx
            my ($r1, $r2, $r3, $r4, $r5) = (0, "", 0, 0, 0);
            "ab" =~ /b(?{ $r1 = 1 })|a(?{ $r1 = 2 })/;
            "b" =~ /(a)(?{ $r2 = "A:$1" })|(b)(?{ $r2 = "B:$2:" . (defined($1) ? $1 : "U") })/;
            my $p = "b";
            "b" =~ /a(?{ $r3 = 1 })|$p(?{ $r3 = 2 })/;
            my @m4 = ("x" =~ /(?{ $r4 = 1 })|y(?{ $r4 = 2 })/);
            my @m5 = ("aaa" =~ /(a)(?{ $r5++ })/g);

            # GAP-20: live %! tracking $!
            $! = ENOENT;
            my $e_a = "$!{ENOENT},$!{EACCES}";
            $! = EACCES;
            my $e_b = "$!{ENOENT},$!{EACCES}";

            # GAP-21: Tie::Hash::NamedCapture::TIEHASH, IO::File numeric O_TRUNC/O_APPEND, Encode::_utf8_on($$ref) small string
            my %tied_nc;
            tie %tied_nc, 'Tie::Hash::NamedCapture';
            "hi" =~ /(?<greet>hi)/;
            my $tnc_val = $tied_nc{greet} // "";
            my $tmp = "/tmp/perlrs_r7_gap21_$$.txt";
            my $fh1 = IO::File->new($tmp, O_RDWR | O_CREAT | O_TRUNC);
            print $fh1 "hello\n";
            close($fh1);
            my $fh2 = IO::File->new($tmp, O_RDWR | O_APPEND);
            print $fh2 "world\n";
            close($fh2);
            open(my $rfh, "<", $tmp);
            local $/;
            my $fcontent = <$rfh>;
            close($rfh);
            unlink $tmp;
            $fcontent =~ s/\n/;/g;
            my $s = "\xc3\xa9";
            my $sr = \$s;
            my $er = Encode::_utf8_on($$sr);
            my $enc_ref_ok = (defined($er) ? "D:$er" : "U") . ":" . length($s);

            print join("|",
                $loc_ok,
                "$r1;$r2;$r3;(@m4:$r4);(@m5:$r5)",
                "$e_a/$e_b",
                $tnc_val,
                $fcontent,
                $enc_ref_ok,
            ), "\n";
        "#,
    );

    // GAP-20 readonly hash keys (delete clears lock, ++/+= and alias write fail) + no warnings 'redefine'
    assert_matches_perl(
        "round7_gap20_readonly_and_redefine",
        r#"
            my %h = (a => 1, b => 2, c => 3);
            Internals::SvREADONLY($h{a}, 1);
            Internals::SvREADONLY($h{b}, 1);
            Internals::SvREADONLY($h{c}, 1);
            eval { $h{a}++ };
            my $inc_err = $@ =~ /read-only/ ? "RO" : "OK";
            eval { $h{b} += 5 };
            my $add_err = $@ =~ /read-only/ ? "RO" : "OK";
            eval { for my $v ($h{c}) { $v = 9; } };
            my $for_err = $@ =~ /read-only/ ? "RO" : "OK";
            delete $h{a};
            $h{a} = 42;
            my $del_ok = $h{a};

            my $warns = "";
            local $SIG{__WARN__} = sub { $warns .= $_[0] };
            eval q{
                use warnings;
                sub r7_f () { 1 }
                {
                    no warnings 'redefine';
                    sub r7_f () { 2 }
                }
            };
            my $no_redef_ok = ($warns eq "" && r7_f() == 2) ? 1 : 0;
            print "$inc_err|$add_err|$for_err|$del_ok|$no_redef_ok\n";
        "#,
    );
}

#[test]
fn diff_round7_wave7b_parity_fixes() {
    assert_matches_perl(
        "round7_wave7b_core_parity",
        r#"
            use warnings 'deprecated';
            use IPC::SysV qw(IPC_PRIVATE IPC_CREAT IPC_RMID);

            # 1. Indirect-object POSIX locale_h import (loc_tools.pl pattern) + utf8::valid
            eval { require POSIX; import POSIX 'locale_h'; };
            my $loc_imp = (!$@ && defined(&setlocale) && defined(&LC_ALL) && utf8::valid("abc")) ? 1 : 0;

            # 2. Keyword autoquoting before => (and/or/xor)
            my %kw = (and => 1, or => 2, xor => 3);
            my $kw_s = "$kw{and}:$kw{or}:$kw{xor}";

            # 3. Foldcase \F in strings + pack/unpack l! native long size
            my $fc = "\xC0\F0AB";
            my $l_sz = length(pack("l!", 0x1F0));
            my ($l_rt) = unpack("l!", pack("l!", 0x1F0));

            # 4. In-memory read-write scalar handle (+<), fileno, seek, tell, ref(\$glob)
            my $buf = "";
            open(my $mfh, "+<", \$buf);
            my $fn_def = defined(fileno($mfh)) ? 1 : 0;
            print $mfh "ok\n";
            seek($mfh, 0, 0);
            my $ml = <$mfh>;
            chomp($ml);
            my $mt = tell($mfh);
            close($mfh);
            my $gcopy = *main::STDIN;
            my $gref = ref(\$gcopy);

            # 5. Match vars restored across bare block exit / redo / next / last + while return val
            "abc" =~ /b/;
            my $i = 0;
            my $ok_match = 1;
            WHILE7: while (1) {
                $i++;
                $ok_match = 0 unless ($` . $& . $') eq "abc";
                {
                    "end" =~ /end/;
                    redo WHILE7 if $i == 1;
                    next WHILE7 if $i == 2;
                    last WHILE7 if $i == 4;
                }
            }
            $ok_match = 0 unless ($` . $& . $') eq "abc";
            my $wret = sub { my $x = 1; while ($x--) { 99; } }->();

            # 6. foreach (@_) undef aliases \undef + warnings::enabled('deprecated') + exists/delete +(...)
            my $u_alias = sub {
                my $ok = 0;
                foreach (@_) { $ok = (\$_) == (\undef) ? 1 : 0; }
                $ok;
            }->(undef);
            my $w_dep = warnings::enabled('deprecated') ? 1 : 0;
            my $hr = { a => { b => 77 } };
            my $ex_p = exists(+($hr // 0)->{a}{b}) ? 1 : 0;
            my $del_p = delete(+($hr // 0)->{a}{b});
            my $ex_after = exists(+($hr // 0)->{a}{b}) ? 1 : 0;

            # 7. PerlIO invalid layer sets $! and returns undef
            my $w = "";
            local $SIG{__WARN__} = sub { $w .= $_[0] };
            open(my $bfh, "<", "/etc/hosts");
            $! = 0;
            my $bm_res = binmode($bfh, ":-)") ? 1 : 0;
            my $bm_err = $! != 0 ? 1 : 0;
            close($bfh);

            print join("|",
                $loc_imp,
                $kw_s,
                length($fc), unpack("H*", $fc), $l_sz, $l_rt,
                "$fn_def:$ml:$mt:$gref",
                "$ok_match:$wret",
                "$u_alias:$w_dep:$ex_p:$del_p:$ex_after",
                "$bm_res:$bm_err",
            ), "\n";
        "#,
    );
}

#[test]
fn round8_verifier_gaps_and_parity() {
    assert_matches_perl(
        "round8_verifier_gaps_and_parity",
        r#"
            use strict;
            use warnings;

            # GAP-18: Native module Exporter::import + Errno constants
            require Errno;
            import Errno qw(EACCES EISDIR);
            my $errno_ok = (EACCES() > 0 && EISDIR() > 0 && EACCES() != EISDIR()) ? 1 : 0;

            # GAP-19: (?{...}) alternation under /g, lookahead context, and branch-2 backrefs
            my ($g1, $g2) = (0, 0);
            my @gm = ("ab ab" =~ /(a)(?{ $g1++ })|(b)(?{ $g2++ })/g);
            my $gm_s = join(",", map { defined($_) ? $_ : "U" } @gm);
            my $la = 0;
            "ab" =~ /a(?=b)(?{ $la = 1 })|a(?{ $la = 2 })/;
            my $br = 0;
            my $cap2 = "";
            if ("bb" =~ /(a)\1(?{ $br = 1 })|(b)\2(?{ $br = 2; $cap2 = $2 })/) {
                $br += 0;
            }

            # GAP-20: %! live refresh (copy/values/each) + SvREADONLY hash elem + no warnings 'redefine' vs prototype
            $! = EACCES();
            my %ecopy = %!;
            my @nz = grep { $ecopy{$_} } keys %ecopy;
            my $vc = scalar(grep { $_ } values %!);
            my $ec = 0;
            while (my ($k, $v) = each %!) { $ec++ if $v; }
            my $errno_hash = join(":", (grep { $_ eq "EACCES" } @nz) ? "EACCES" : "NONE", $vc, $ec);

            my %ro = (a => 1);
            Internals::SvREADONLY($ro{a}, 1);
            my $ro1 = eval { sub { $_[0] = 99 }->($ro{a}); "OK" } // ($@ =~ /Modification of a read-only/ ? "RO" : "ERR");
            my $ro2 = eval { sub { $_[0]++ }->($ro{a}); "OK" } // ($@ =~ /Modification of a read-only/ ? "RO" : "ERR");

            my $pw = "";
            {
                local $SIG{__WARN__} = sub { $pw .= $_[0] };
                no warnings 'redefine';
                eval 'sub r8_p ($) { 1 } sub r8_p ($$) { 2 }';
            }
            my $proto_warn = ($pw =~ /Prototype mismatch/ && $pw !~ /redefined/) ? 1 : 0;

            # GAP-22 + UNK-01: f(undef) + eval + deterministic DESTROY + generation-guarded tied array slots
            sub r8_sink { my $v = shift }
            r8_sink(undef);
            my $r8_e = eval "sub { 1 }";
            my $td = 0;
            {
                package R8TieS;
                sub TIESCALAR { bless { v => $_[1] }, $_[0] }
                sub FETCH { $_[0]{v} }
                sub STORE { $_[0]{v} = $_[1] }
                package R8Obj;
                sub DESTROY { $td++ }
                package R8TieA;
                sub TIEARRAY { bless [], $_[0] }
                sub FETCHSIZE { die "stale_tie" }
            }
            my $d_in_loop = "";
            for (0..1) {
                $td = 0;
                my $obj = bless {}, 'R8Obj';
                undef $obj;
                $d_in_loop .= $td;
            }
            {
                tie my $ts, 'R8TieS', bless({}, 'R8Obj');
                $ts = 42;
            }
            {
                tie my @ta, 'R8TieA';
                eval { my $n = scalar @ta; };
            }
            my $after_tie = sub { scalar(@_) }->(10, 20, 30);

            # GAP-23: Non-constant empty-proto sub in `do {} until check` must not pre-call
            my $n23 = 0;
            sub r8_check () { ++$n23 >= 3 }
            my $iters23 = 0;
            do { $iters23++ } until r8_check;

            # GAP-24: @INC array order & coderef hook returning scalar ref AND generator coderef
            my $hook_called = 0;
            {
                local @INC = (@INC, sub {
                    my ($self, $f) = @_;
                    $hook_called++ if $f eq "strict.pm";
                    if ($f eq "R8HookMod.pm") {
                        my $src = "package R8HookMod; sub ans { 123 } 1;\n";
                        return \$src;
                    }
                    if ($f eq "R8GenMod.pm") {
                        my @lines = ("package R8GenMod;\n", "sub val { 456 }\n", "1;\n");
                        return sub { $_ = shift @lines; defined $_ ? 1 : 0 };
                    }
                    return;
                });
                delete $INC{"strict.pm"};
                require strict;
                require R8HookMod;
                require R8GenMod;
            }
            my $hook_ans = R8HookMod::ans() . ":" . R8GenMod::val();

            # GAP-25: Block (`my $m = ...`) & `if` block match var localization including @-/@+/$+
            "abcd" =~ /(b)(c)/;
            my $m_before = join("|", $&, $+, "@-", "@+", "$1$2");
            { my $m = ("xyz" =~ /(y)/); }
            my $m_after_blk = join("|", $&, $+, "@-", "@+", "$1$2");
            if (1) { "xyz" =~ /(z)/; }
            my $m_after_if = join("|", $&, $+, "@-", "@+", "$1$2");

            # Unicode multi-char casefold (/iu) + :const anon sub
            my $ufold = join("",
                ("\x{00DF}" =~ /^\x{0073}\x{0073}$/iu ? 1 : 0),
                ("ss" =~ /^[\x{00DF}]$/iu ? 1 : 0),
                ("\x{0130}" =~ /^\x{0069}\x{0307}$/iu ? 1 : 0),
                ("k" =~ /^[\x{212A}]$/iu ? 1 : 0),
            );
            my $cv = 10;
            no warnings 'experimental::const_attr';
            my $csub = sub :const { $cv };
            $cv = 99;
            my $const_ans = $csub->();

            print join(";",
                "G18=$errno_ok",
                "G19=$g1:$g2:$gm_s:$la:$br:$cap2",
                "G20=$errno_hash:$ro1:$ro2:$proto_warn",
                "G22=$d_in_loop:$td:$after_tie",
                "G23=$iters23:$n23",
                "G24=$hook_called:$hook_ans",
                "G25=" . ($m_before eq $m_after_blk && $m_before eq $m_after_if ? $m_before : "DIFF"),
                "W8B=$ufold:$const_ans",
            ), "\n";
        "#,
    );
}

#[test]
fn round9_verifier_gaps_and_parity() {
    assert_matches_perl(
        "round9_verifier_gaps_and_parity",
        r#"
            use strict;
            use warnings;
            use feature qw(state try);
            no warnings 'experimental::const_attr';
            no warnings 'experimental::try';
            use Fcntl qw(S_IMODE S_IFMT);
            use PerlIO;

            # GAP-24: @INC generator receives (0, $state), module returning false removed from %INC
            my $gen_sig = "";
            {
                my $state = "ST";
                my @lines = ("package R9Gen; sub ok { 42 } 1;\n");
                local @INC = (sub {
                    my ($self, $f) = @_;
                    if ($f eq "R9Gen.pm") {
                        return (sub {
                            $gen_sig = scalar(@_) . ":" . $_[0] . ":" . (defined $_[1] ? $_[1] : "U");
                            $_ = shift @lines;
                            defined $_ ? 1 : 0;
                        }, $state);
                    }
                    if ($f eq "R9False.pm") {
                        my $src = "package R9False; 0;\n";
                        return \$src;
                    }
                    return;
                }, @INC);
                require R9Gen;
                eval { require R9False; };
                my $inc_gone = exists($INC{"R9False.pm"}) ? 0 : 1;
                $gen_sig .= ":" . R9Gen::ok() . ":" . $inc_gone;
            }

            # GAP-25: Match localization in while/foreach/C-for/do and zero-capture clears $+
            "abcd" =~ /(b)(c)/;
            my $before25 = join("|", $&, $+, "$1$2");
            my $i25 = 0;
            while ($i25++ < 1) { "xyz" =~ /(y)/; }
            my $w25 = join("|", $&, $+, "$1$2");
            for (1) { "xyz" =~ /(z)/; }
            my $f25 = join("|", $&, $+, "$1$2");
            for (my $j = 0; $j < 1; $j++) { "xyz" =~ /(x)/; }
            my $c25 = join("|", $&, $+, "$1$2");
            do { "xyz" =~ /(y)/; };
            my $d25 = join("|", $&, $+, "$1$2");
            "hello" =~ /ell/;
            my $nc25 = defined($+) ? $+ : "UNDEF";
            my $g25 = ($before25 eq $w25 && $before25 eq $f25 && $before25 eq $c25 && $before25 eq $d25 ? "OK" : "DIFF") . ":$nc25";

            # GAP-26: += and .= suppress LHS undef warn (lexical & tied), while *= warns on LHS undef and += warns on RHS undef
            {
                package R9Tie;
                sub TIESCALAR { my $x; bless \$x }
                sub FETCH { ${$_[0]} }
                sub STORE { ${$_[0]} = $_[1] }
            }
            my $w26 = "";
            {
                local $SIG{__WARN__} = sub { $w26 .= "W" };
                my ($a, $b, $u);
                $a += 1;
                $b .= "x";
                tie my $ta, 'R9Tie';
                tie my $tb, 'R9Tie';
                $ta += 1;
                $tb .= "y";
                my $m_lhs = $w26;
                my $c = 1;
                $c += $u;
                my $d;
                $d *= 1;
                $w26 = "$m_lhs:" . length($w26) . ":$a:$b:$ta:$tb";
            }

            # GAP-27: sub :const with state + @a scalar/list context
            my $cs_state = sub :const { state $x = 42; ++$x };
            my @arr27 = (10, 20, 30);
            my $cs_arr = sub :const { @arr27 };
            my $dyn_arr = sub { @arr27 };
            my $g27 = join(":", $cs_state->(), $cs_state->(), scalar($cs_arr->()), join(",", $cs_arr->()), scalar($dyn_arr->()), join(",", $dyn_arr->()));

            # GAP-28: exact hex float normalization
            my $g28 = sprintf("%.6e", 0x0.0001p1025);

            # GAP-29: above-Unicode chr(0x110000) without sentinel collision on \x{10FFFE}41\x{10FFFF}
            my $hi = chr(0x110000);
            my $lit = "\x{10FFFE}41\x{10FFFF}";
            my $g29 = join(":", length($hi), ord($hi), length($lit), sprintf("%x", ord($lit)));

            # Wave 9 core parity: map $_ restore, /p & ^MATCH, try/catch + :lvalue, m?pat? + reset, PerlIO::get_layers, map +(...)
            $_ = "KEEP";
            my @ords = map ord, split //, "ab\n";
            my $map_u = $_;

            $_ = "012-345-6789";
            my $pat = "345";
            my $pm1 = (/$pat/p ? (${^PREMATCH} . "|" . ${^MATCH} . "|" . ${^POSTMATCH}) : "NO");
            my $pm2 = (/345/ ? (defined(${^MATCH}) ? ${^MATCH} : "U") : "NO");
            my $pm3;
            "a" =~ /(?p:a(?{ $pm3 = ${^MATCH} }))/;

            my $tc_out = "";
            eval { die "outer\n" };
            try { die "boom\n" } catch ($e) { $tc_out = "$e|err=$@" };
            $tc_out =~ s/\n//g;
            my $tc_after = $@;
            $tc_after =~ s/\n//g;
            my $lv_s;
            sub r9_lv :lvalue { try { return $lv_s } catch ($e) {} }
            r9_lv = 77;
            my $tc_do = do { try { die 0 } catch ($e) { "caught:$e" } };

            my $mo_cnt = 0;
            for (1..3) { $mo_cnt++ if "abc" =~ m?b?; }
            reset;
            for (1..2) { $mo_cnt++ if "abc" =~ m?b?; }

            my %mp = map +($_ => 1), ("a".."e");
            my $fc_ok = (S_IMODE(0100755) == 0755 && S_IFMT(0100755) == 0100000) ? 1 : 0;

            print join(";",
                "G24=$gen_sig",
                "G25=$g25",
                "G26=$w26",
                "G27=$g27",
                "G28=$g28",
                "G29=$g29",
                "MAP=$map_u:@ords",
                "PM=$pm1/$pm2/$pm3",
                "TC=$tc_out|$tc_after|$lv_s|$tc_do",
                "MO=$mo_cnt",
                "MP=" . scalar(keys %mp),
                "FC=$fc_ok",
            ), "\n";
        "#,
    );
}

#[test]
fn round10_match_once_fast_path() {
    // GAP-30: Standalone test WITHOUT $&/$+ so exec_fast MatchRegex and MatchRegexDyn stay active.
    assert_matches_perl(
        "round10_match_once_fast_path",
        r#"
            my $c1 = 0;
            for (1..3) { $c1++ if "abc" =~ m?b?; }
            reset;
            for (1..2) { $c1++ if "abc" =~ m?b?; }

            my $p = "b";
            my $c2 = 0;
            for (1..3) { $c2++ if "abc" =~ m?$p?; }
            reset;
            for (1..2) { $c2++ if "abc" =~ m?$p?; }

            my @r1 = map { m?b? ? $_ : "-" } qw(a b b c);
            my @r2 = map { m?$p? ? $_ : "-" } qw(a b b c);
            print "$c1:$c2:", join(",", @r1), "|", join(",", @r2), "\n";
        "#,
    );
}

#[test]
fn round10_verifier_gaps_and_parity() {
    assert_matches_perl(
        "round10_verifier_gaps_and_parity",
        r#"
            use feature 'try';
            no warnings 'experimental::try';
            use PerlIO;

            # GAP-29: substr, index, rindex on above-Unicode chr(0x110000) sentinel spans
            my $s29 = "a" . chr(0x110000) . "b";
            my $g29 = join(":", length($s29), ord(substr($s29, 1, 1)), substr($s29, 2, 1), index($s29, "b"), rindex($s29, "b"));

            # GAP-31: try/catch unwind on last/next/catch-last and return-in-eval without zombie catch
            my $g31 = "";
            eval { die "outer31\n" };
            for (1..2) {
                try { last if $_ == 1; } catch ($e) { $g31 .= "Z1:$e;"; }
            }
            my $at1 = $@; $at1 =~ s/\n//g;
            for (1..2) {
                try { next if $_ == 1; $g31 .= "N2;"; } catch ($e) { $g31 .= "Z2:$e;"; }
            }
            for (1..2) {
                try { die "in_c\n" } catch ($e) { last; }
            }
            my $at2 = $@; $at2 =~ s/\n//g;
            my $ev31 = eval { try { return 42 } catch ($e) { 99 } };
            eval { die "after31\n" };
            my $at3 = $@; $at3 =~ s/\n//g;
            $g31 .= "$at1|$at2|$ev31|$at3";

            # GAP-32: sub :lvalue explicit & implicit return in both lvalue & rvalue contexts
            my ($lx, $ly) = (10, 20);
            sub lv_exp :lvalue { return $lx; }
            sub lv_imp :lvalue { $ly }
            lv_exp() = 77;
            lv_imp() = 88;
            my $v1 = lv_exp();
            my $v2 = lv_imp();
            my $g32 = join(":", $lx, $v1, ref($v1), $ly, $v2, ref($v2));

            # GAP-33: trailing SubDef compiled even after container tail return
            sub f33 { my @a = (1, 2, 3); @a; sub helper33 { 99 } }
            my $g33 = join(":", scalar(f33()), join(",", f33()), helper33());

            # GAP-35: lexical use open, +(10,20,30) list assign, CFor cond regex, empty /dev/null slurp
            my ($l_in, $l_out);
            {
                use open IN => ':utf8';
                open my $f1, '<', '/dev/null' or die $!;
                $l_in = grep { $_ eq 'utf8' } PerlIO::get_layers($f1);
            }
            open my $f2, '<', '/dev/null' or die $!;
            $l_out = grep { $_ eq 'utf8' } PerlIO::get_layers($f2);
            my @b35 = +(10, 20, 30);
            "abcd" =~ /(b)(c)/;
            for (my $i = 0; $i < 1 && "xyz" =~ /(y)/; $i++) {}
            my $cfor1 = $1;
            open my $fn, '<', '/dev/null' or die $!;
            my ($sl1, $sl2);
            { local $/; $sl1 = <$fn>; $sl2 = <$fn>; }
            my $g35 = join(":", $l_in, $l_out, join(",", @b35), $cfor1, (defined($sl1) && $sl1 eq "" ? 1 : 0), (!defined($sl2) ? 1 : 0));

            # Round 10 parity wave: symbolcache, uproto _, die/PROPAGATE, strict refs/vars, delete ref id, pos/lastidx lvalue
            sub sc_rem { 23 }
            sub sc_bnd { sc_rem() }
            delete $main::{sc_rem};
            my $sc_ok = sc_bnd() . ":" . (main->can('sc_rem') ? 1 : 0);

            sub up_dbl (_) { $_[0] *= 2 }
            $_ = 21;
            up_dbl();
            my $up_ok = $_;

            {
                package R10Err;
                sub PROPAGATE { bless [ $_[0]->[0] + 1 ], 'R10Out' }
            }
            eval { eval { die bless [7], 'R10Err' }; die if $@; };
            my $die_ok = ref($@) . ":" . $@->[0] . ":" . ($@->isa('ARRAY') ? 1 : 0);

            eval 'use strict; $r10_undecl = 1;';
            my $sv_ok = ($@ =~ /Global symbol "\$r10_undecl"/) ? 1 : 0;
            eval 'use strict; my $p = pack("C @6 C", 1, 2); length($p)';
            my $sv_num_ok = ($@ eq "") ? 1 : 0;
            eval 'use strict; my @a = ("foo"); $a[0]{k} = 7;';
            my $sr_ok = ($@ =~ /Can't use string/) ? 1 : 0;

            my %dh = (bar => 33);
            my ($da) = \(values %dh);
            my $db = \$dh{bar};
            my $dc = \delete $dh{bar};
            my $del_ok = ($da == $db && $db == $dc && $$dc == 33) ? 1 : 0;

            my ($px, $py) = (undef, " ");
            for (pos $px || pos $py) { eval { $_++ }; }
            my $or_ok = pos($py) // -1;

            my @ra;
            $#ra = 7;
            for (($#ra) x 2) { $_ *= 2; }
            my $rep_ok = $#ra;

            print join(";",
                "G29=$g29",
                "G31=$g31",
                "G32=$g32",
                "G33=$g33",
                "G35=$g35",
                "SC=$sc_ok",
                "UP=$up_ok",
                "DIE=$die_ok",
                "STR=$sv_ok:$sv_num_ok:$sr_ok",
                "DEL=$del_ok",
                "OR=$or_ok",
                "REP=$rep_ok",
            ), "\n";
        "#,
    );
}

#[test]
fn wave2_round1_gap36_40_and_parity() {
    assert_matches_perl(
        "wave2_round1_gap36_40_and_parity",
        r#"
            use strict;
            use warnings;

            # GAP-36: elem_ref_cells ABA safety on delete after freed LvalueElem slot reuse
            my (%h1, %h2);
            $h1{a} = "FROM_H1";
            $h2{b} = "FROM_H2";
            { my $r1 = \$h1{a}; }
            my $r2 = \$h2{b};
            delete $h1{a};
            my $g36_before = "$$r2|$h2{b}";
            $$r2 = "UPDATED";
            my $g36 = "$g36_before|$$r2|$h2{b}";

            # GAP-37: prototype Ref unwrapping +(%h), star2 (**&), tied unary precedence
            sub g37_href (\%) { join(",", sort keys %{$_[0]}) }
            my %h37 = (x => 1, y => 2);
            my $g37_a = g37_href +(%h37);
            sub g37_star2 (**&) { $_[2]->($_[0], $_[1]) }
            my $g37_b = g37_star2(FOO, BAR, sub { "ok" });
            sub g37_is ($$;$) { defined($_[0]) ? 0 : 1 }
            sub g37_empty () { 99 }
            my $sv37 = 1;
            my $rv37 = \$sv37;
            my $g37_c = g37_is tied $$rv37, undef, "msg";
            my $g37_d = g37_empty + 1;

            # GAP-38: local our $x = $x, \(my $lex) = \$a, s/${qr||}/baz/, ${*__}[0]
            our $g38_rec = 10;
            my $g38_a = do { local our $g38_rec = $g38_rec + 5; $g38_rec };
            my $g38_b = do {
                use feature 'refaliasing';
                no warnings 'experimental::refaliasing';
                our $pkg38 = 77;
                \(my $lex38) = \$pkg38;
                $lex38;
            };
            my $s38 = "abc";
            $s38 =~ s/${qr||}/Z/;
            sub g38_check ($$) { $_[0] // "U" }
            my $g38_c = do {
                no strict 'refs';
                local *__ = [ "rough" ];
                g38_check ${*__}[0], "x";
            };
            my $g38 = "$g38_a:$g38_rec:$g38_b:$s38:$g38_c";

            # GAP-39: \(@a)[0] and ${(&$sub())[0]} postfix indexing
            my @a39 = (10, 20);
            my $r39 = \(@a39)[0];
            my $sub39 = sub { return (11, 22) };
            my $v39 = ${\(&$sub39())[0]};
            my $g39 = "$$r39:$v39";

            # GAP-40: :lvalue +=, ++, \lv(), for(lv()), chained, lv_arg($y), STRICT_REFS, post-BEGIN delete, io/utf8 getc
            my $lx = 10;
            sub lv40 :lvalue { $lx }
            lv40() += 5;
            lv40()++;
            my $rlv = \lv40();
            $$rlv = 100;
            for (lv40()) { $_ = 42 }
            sub lv40_chain :lvalue { lv40() }
            lv40_chain() = 77;
            my $ly = 10;
            sub lv40_arg :lvalue { $_[0] }
            lv40_arg($ly) = 99;
            my $n40 = "g40_sym";
            my $sr1 = eval { $$n40 = 1; 1 } ? 0 : 1;
            my $sr2 = eval { $n40->[0] = 1; 1 } ? 0 : 1;
            my $sr3 = eval { &$n40(); 1 } ? 0 : 1;
            sub g40_del { 1 }
            BEGIN { delete $main::{g40_del} }
            sub g40_after { g40_del() }
            my $bd = eval { g40_after(); 1 } ? 0 : 1;
            my $buf40;
            open my $fh40, "<:raw", \($buf40 = chr 255) or die $!;
            my $ch40 = ord(getc $fh40);
            my $g40 = "$lx:$ly:$sr1:$sr2:$sr3:$bd:$ch40";

            # Wave 2 Round 1 parity unlocks: gmtime yday, bless, takeuchi, localref, kvaslice/kvhslice, hexfp, fold_grind_aa, alpha_assertions, bare ref
            my @gm0 = gmtime(0);
            my @gm_mar = gmtime(59 * 86400);
            my @gm_leap = gmtime(365 * 86400 * 2 + 60 * 86400); # 1972-03-01 (leap)
            my $t_ok = "$gm0[7]:$gm_mar[7]:$gm_leap[7]";

            my @bw;
            my $bl_ok;
            {
                local $SIG{__WARN__} = sub { push @bw, shift };
                my $m1 = bless [], '';
                my $m2 = bless [], undef;
                $bl_ok = ref($m1) . ":" . ref($m2) . ":" . scalar(@bw);
            }
            sub tak { $_[1] < $_[0] ? tak(tak($_[0]-1,$_[1],$_[2]), tak($_[1]-1,$_[2],$_[0]), tak($_[2]-1,$_[0],$_[1])) : $_[2] }
            my $tak_ok = tak(12, 6, 3);

            our $lr_v = 1;
            my $lr_in = do { no strict 'refs'; my $n = "lr_v"; local $$n; $lr_v = 7; $lr_v };
            my $lr_err = eval { my $r = \$lr_v; local $$r; 1 } ? 0 : ($@ =~ /Can't localize through a reference/ ? 1 : 0);

            my @kva = ('a'..'f');
            my $kvs = scalar eval '%kva[1,2,3]';
            my @kvr = \%kva[1,2];
            my $kv_ref_bad = scalar(grep !ref, @kvr);
            my $kv_ref_str = join(":", map { $$_ } @kvr);
            my @kvi = (1, 3);
            $_++ for %kva[@kvi];

            my $aa_qr = qr/\x{004B}|q/iaa;
            my $aa_hit = ("\x{00DF}" =~ qr/(?aa:[\x{1E9E}])/i) ? 1 : 0;
            my $aa_miss = ("\x{212A}" !~ $aa_qr) ? 1 : 0;
            my $alpha_ok = ("ab" =~ /^(*pla:a)ab$/ && "xbz" =~ /^((?(*pla:x)xb|ya)z)$/) ? 1 : 0;

            # Stash undef container_ic4 invalidation + unopened glob readline warning
            eval q{ package W2R1_Stash::Sub; sub x { 1 } };
            undef *{W2R1_Stash::Sub::};
            eval q{ package W2R1_Stash::Sub; sub x { 2 } };
            undef %{W2R1_Stash::Sub::};
            eval q{ package W2R1_Stash::Sub; sub x { 3 } };
            %{W2R1_Stash::Sub::} = ();
            my $rl_warn = "";
            {
                local $SIG{__WARN__} = sub { $rl_warn .= shift };
                no warnings 'once';
                *W2R1_RL_X = <W2R1_RL_Y>;
            }
            my $rl_ok = ($rl_warn =~ /readline\(\) on unopened filehandle W2R1_RL_Y/) ? 1 : 0;

            print join(";",
                "G36=$g36",
                "G37=$g37_a:$g37_b:$g37_c:$g37_d",
                "G38=$g38",
                "G39=$g39",
                "G40=$g40",
                "TIME=$t_ok",
                "BL=$bl_ok",
                "TAK=$tak_ok",
                "LR=$lr_in:$lr_v:$lr_err",
                "KV=$kvs:$kv_ref_bad:$kv_ref_str:$kva[1]:$kva[3]",
                "RE=$aa_hit:$aa_miss:$alpha_ok",
                "RL=$rl_ok",
            ), "\n";
        "#,
    );
}

#[test]
fn wave2_round2_verifier_gaps_and_parity() {
    assert_matches_perl(
        "wave2_round2_verifier_gaps_and_parity",
        r#"
            use strict 'refs';
            # GAP-05: strict 'refs' on direct @$n/%$n/*$n/$$u and inside string eval
            my $n = "foo";
            my @sr;
            for my $code (
                'my @x = @$n',
                'my %x = %$n',
                'my $x = *$n',
                'my $u; my $x = $$u',
                'eval q($$n); die $@ if $@',
                'eval q(@$n); die $@ if $@',
                'eval q(%$n); die $@ if $@',
                'eval q(*$n); die $@ if $@',
                'eval q($n->[0]); die $@ if $@',
                'eval q($n->{a}); die $@ if $@',
            ) {
                eval $code;
                push @sr, ($@ ? "E" : "O");
            }

            # GAP-06: :lvalue subs returning substr() and vec()
            my $s = "hello";
            sub lvs :lvalue { substr($s, 1, 3) }
            my $s_before = lvs();
            lvs() = "XYZ";
            my $v = "";
            sub lvv :lvalue { vec($v, 0, 8) }
            lvv() = 65;
            my $v_after = lvv();

            # GAP-07: localtime with UTC / EST TZ
            my $utc_s = do { local $ENV{TZ} = "UTC"; scalar localtime(0) };

            # local *_ + multi-dim hash key $; + caller deleted sub & bare &sub hasargs
            $_ = "outer";
            my $y_cnt = do { local *_; $_ = "foo"; scalar(3 =~ (1 ? y/fo// : /bar/)) };
            my %mh;
            $mh{"a", "b"} = 42;
            my $mh_ok = exists($mh{"a\034b"}) ? $mh{"a\034b"} : 0;

            my @ci;
            sub w2r2_leaf { @ci = caller(1) }
            sub w2r2_call { w2r2_leaf() }
            w2r2_call();
            my $ha1 = $ci[4] ? 1 : 0;
            &w2r2_call;
            my $ha0 = $ci[4] ? 1 : 0;

            print join("|",
                "SR=" . join("", @sr),
                "LV=$s_before:$s:$v:$v_after",
                "TZ=$utc_s",
                "YM=$y_cnt:$_:$mh_ok",
                "HA=$ha1:$ha0",
            ), "\n";
        "#,
    );
}

#[test]
fn wave2_round3_tz_nul_and_coderef_lvalue() {
    assert_matches_perl(
        "wave2_round3_tz_nul_and_coderef_lvalue",
        r#"
            use strict;
            use warnings;

            # GAP-08: $ENV{TZ} with embedded NUL matches perl v5.34.1 without aborting
            # Use POSIX EST5 (unambiguous UTC-5 across macOS BSD, Linux glibc, and musl)
            my $tz_nul = do { local $ENV{TZ} = "EST5\0foo"; scalar localtime(0) };
            my $tz_utc = do { local $ENV{TZ} = "UTC\0bar"; scalar localtime(0) };

            # GAP-06: coderef :lvalue subs returning substr/vec via &$code() and $code->()
            my $val = "hello";
            my $pie = sub :lvalue { substr($val, 1, 3) };
            &$pie() = "A";
            my $after_amp = $val;
            $val = "world";
            $pie->() = "B";
            my $after_arrow = $val;

            my $vbuf = "";
            my $vsub = sub :lvalue { vec($vbuf, 0, 8) };
            $vsub->() = 66;
            my $after_vec = $vbuf;

            print join("|", $tz_nul, $tz_utc, $after_amp, $after_arrow, $after_vec), "\n";
        "#,
    );
}

#[test]
fn wave2_round4_svreadonly_threads_and_lvalue_chains() {
    assert_matches_perl(
        "wave2_round4_svreadonly_threads_and_lvalue_chains",
        r#"
            use strict;
            use warnings;
            use threads;
            use threads::shared;

            # GAP-10: Internals::SvREADONLY on uncaptured lexical scalar
            my $ro_lex = "hi";
            Internals::SvREADONLY($ro_lex, 1);
            my $ro_flag = Internals::SvREADONLY($ro_lex) ? 1 : 0;
            eval { $ro_lex = "no" };
            my $ro_err = ($@ =~ /Modification of a read-only value attempted/) ? 1 : 0;
            Internals::SvREADONLY($ro_lex, 0);
            $ro_lex = "ok";

            # GAP-04: threads parent/child global isolation, non-stalling lock(), share/is_shared on uncaptured lexical
            our $iso_x = 1;
            my $child_ret = threads->create(sub { $iso_x = 99; return $iso_x })->join;
            my $parent_after = $iso_x;

            my $v :shared = 10;
            { lock($v); $v = 11; }
            my $after_lock = threads->create(sub { $v + 31 })->join;

            my $lex_sh = "hello";
            share($lex_sh);
            my $lex_is_sh = is_shared($lex_sh) ? 1 : 0;

            # GAP-06: chained :lvalue argument aliasing
            my $st = 20;
            sub w2r4_get :lvalue { $st }
            sub w2r4_id  :lvalue { ${\shift} }
            sub w2r4_id1 :lvalue { $_[0] }
            sub w2r4_inc :lvalue { ${\++$_[0]} }
            w2r4_inc(w2r4_id(w2r4_get()));
            my $lv1 = $st;
            ++w2r4_inc(w2r4_id1(w2r4_id(w2r4_get())));
            my $lv2 = $st;

            print join("|",
                "RO=$ro_flag:$ro_err:$ro_lex",
                "THR=$child_ret:$parent_after:$after_lock:$lex_is_sh",
                "LV=$lv1:$lv2",
            ), "\n";
        "#,
    );
}

#[test]
fn wave2_round5_unicode_props_signatures_and_utf8_warnings() {
    assert_matches_perl(
        "wave2_round5_unicode_props_signatures_and_utf8_warnings",
        r#"
            use strict;
            use warnings;
            use feature 'signatures';
            no warnings 'experimental::signatures';

            # GAP-12: full Unicode General_Category, Script, and Binary properties
            my @props = (
                ("-"        =~ /\p{Pd}/     ? 1 : 0),
                ("\x{05D0}" =~ /\p{Hebrew}/ ? 1 : 0),
                ("+"        =~ /\p{Math}/   ? 1 : 0),
                ("\x{03B1}" =~ /\p{XIDS}/   ? 1 : 0),
                ("A"        =~ /\p{Pd}/     ? 1 : 0),
                ("A"        =~ /\p{Hebrew}/ ? 1 : 0),
            );

            # GAP-13: anonymous optional signature parameters ($ = ...)
            sub anon_opt ($ = undef) { return 42 }
            sub anon_opt2 ($, $ = 333) { return 99 }
            my $s1 = anon_opt();
            my $s2 = anon_opt(7);
            my $s3 = anon_opt2(1);
            my $s4 = anon_opt2(1, 2);

            # GAP-14: lexical `no warnings 'utf8'` suppresses Wide character in print,
            # and `use open qw(:utf8 :std)` applies :utf8 to STDOUT/STDERR regardless of arg order.
            my $buf = "";
            open my $fh, ">", \$buf or die $!;
            {
                no warnings 'utf8';
                print $fh "\x{30cd}\n";
            }
            close $fh;
            eval q{ use open qw(:utf8 :std); print "\x{30cd}"; };
            my $open_err = $@ ? 1 : 0;

            print join("|",
                "PROPS=" . join(",", @props),
                "SIG=$s1:$s2:$s3:$s4",
                "LEN=" . length($buf),
                "OPEN=$open_err",
            ), "\n";
        "#,
    );
    // Explicitly assert zero stderr for `no warnings 'utf8'; print "\x{30cd}\n";` (GAP-14)
    let out = Command::new(PERLRS_BIN)
        .args(["-e", r#"no warnings 'utf8'; print "\x{30cd}\n";"#])
        .output()
        .expect("failed to run perlrs");
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "",
        "expected zero stderr with `no warnings 'utf8'`"
    );
}

#[test]
fn wave2_round5_threads_lexical_isolation_and_lvalue_closure() {
    assert_matches_perl(
        "wave2_round5_threads_lexical_isolation_and_lvalue_closure",
        r#"
            use strict;
            use warnings;

            # GAP-04: lexical isolation across threads + :shared + lock()
            use threads;
            use threads::shared;
            my $lex = 10;
            my @arr = (1, 2);
            my %h = (a => 1);
            my $sh :shared = 5;
            my $sh2 = 7;
            share($sh2);
            my $t = threads->create(sub {
                $lex = 99;
                push @arr, 3;
                $h{b} = 2;
                {
                    lock($sh);
                    $sh = 42;
                }
                {
                    lock($sh2);
                    $sh2 = 77;
                }
                return "$lex|@arr|" . join(",", sort keys %h) . "|$sh|$sh2";
            });
            my $child = $t->join;
            my $parent = "$lex|@arr|" . join(",", sort keys %h) . "|$sh|$sh2";
            eval { my $unshared = 1; lock($unshared); };
            my $lock_err = ($@ =~ /lock can only be used on shared values/) ? 1 : 0;

            # GAP-06: :lvalue keys(), tied hash/array element, forward declaration
            sub lv_keys :lvalue;
            my %kh = (x => 1, y => 2);
            sub lv_keys :lvalue { keys %kh }
            lv_keys() = 64;
            my $kcnt = scalar keys %kh;

            {
                package R5TiedHash;
                sub TIEHASH { bless { store => {} }, shift }
                sub FETCH { my ($s, $k) = @_; $s->{store}{$k} }
                sub STORE { my ($s, $k, $v) = @_; $s->{store}{$k} = "T:$v" }
            }
            my %th;
            tie %th, 'R5TiedHash';
            sub lv_th :lvalue { $th{$_[0]} }
            lv_th("k") = "val";
            my $th_val = $th{k};

            # Single /a flag stringification on extended regex sets
            my $re_a = "" . qr/(?[ \w ])/a;
            my $has_a = ($re_a =~ /\(\?\^a:/ ? 1 : 0);

            print join(" || ", "CHILD=$child", "PARENT=$parent", "LOCKERR=$lock_err", "KCNT=$kcnt", "TH=$th_val", "REA=$has_a"), "\n";
        "#,
    );
}

#[test]
fn wave2_round6_gap04_15_16_17_and_lane_parity() {
    assert_matches_perl(
        "wave2_round6_gap04_15_16_17_and_lane_parity",
        r#"
            use strict;
            use warnings;
            use feature qw(state fc unicode_strings refaliasing declared_refs);
            no warnings 'experimental';

            # GAP-15 (Lane 1): filetest -f immediately after labeled and consecutive blocks
            my $ft_res;
            SKIP: { my $x = 1; }
            { my $y = 2; }
            $ft_res = (-f "/nonexistent_perlrs_gap15_probe") ? 1 : 0;

            # GAP-16 (Lane 5 + Lane 3): variable attributes inside string eval dispatch to enclosing package
            {
                package R6Gap16Pkg;
                our @seen;
                sub MODIFY_SCALAR_ATTRIBUTES {
                    my ($pkg, $ref, @attrs) = @_;
                    push @seen, "$pkg:@attrs";
                    return ();
                }
                eval 'sub r6_state_fn { use feature "state"; state $x :A0 = 1; $x++ }';
                die $@ if $@;
            }
            my $g16 = join(",", R6Gap16Pkg::r6_state_fn(), R6Gap16Pkg::r6_state_fn(), @R6Gap16Pkg::seen);

            # GAP-17 (Lane 8 + Lane 9): Is_*=... Unicode properties + \p{Hyphen} + Age/Ccc/Bidi/scx + tr///c
            my $g17 = join("",
                ("A" =~ /^\p{Is_Block=Basic_Latin}$/ ? 1 : 0),
                ("Z" =~ /^\p{Is_Gc=Lu}$/ && "z" !~ /^\p{Is_Gc=Lu}$/ ? 1 : 0),
                ("a" =~ /^\p{Is_Script=Latin}$/ && "1" !~ /^\p{Is_Script=Latin}$/ ? 1 : 0),
                ("A" =~ /^\p{Is_Alphabetic=T}$/ ? 1 : 0),
                ("-" =~ /^\p{Hyphen}$/ && "\x{2010}" =~ /^\p{Is_Hyphen}$/ && "a" !~ /^\p{Hyphen}$/ ? 1 : 0),
                ("A" =~ /^\p{Age=1.1}$/ && "\x{0591}" =~ /^\p{Present_In=2.0}$/ ? 1 : 0),
                ("\x{0300}" =~ /^\p{Ccc=+0_0_230}$/ && "\x{070E}" =~ /^\p{BidiClass: AL}$/ ? 1 : 0),
                ("\x{1DF8}" =~ /^\p{Syriac}$/ && "\x{1DF8}" !~ /^\p{sc=Syriac}$/ ? 1 : 0),
                ("\x{26B0}" =~ /^\p{  ^  In Latin 1 Supplement  }$/ ? 1 : 0),
                ("za-9z" =~ /([a-[:digit:]]+)/ && $1 eq "a-9" ? 1 : 0),
            );
            my $tr_s = "abcde";
            $tr_s =~ tr/bd/123/c;

            # GAP-04 (Lane 3 + Lane 4): lexical-scope-bound lock($sh) release + child thread lock($sh)
            require threads;
            require threads::shared;
            threads::shared->import(qw(share lock));
            my $sh :shared = 0;
            {
                lock($sh);
                $sh = 1;
            }
            my $g04_r = threads->create(sub {
                lock($sh);
                $sh = 2;
                return $sh;
            })->join;
            my $g04_sc = scalar(threads->create(sub { return (10, 20, 30) })->join);

            # Lane 2 (Builtins): use bytes casefold + tied handle PRINT/EOF
            my $bytes_fc = do { use bytes; unpack("H*", lc("\xc0") . fc("\xc0")) };
            {
                package R6TieFH;
                sub TIEHANDLE { bless { out => [] }, shift }
                sub PRINT { my $s = shift; push @{$s->{out}}, join("|", @_); 1 }
                sub EOF { 1 }
            }
            tie *R6FH, 'R6TieFH';
            print R6FH "a", "b";
            my $tie_out = join(",", @{(tied *R6FH)->{out}}) . ":" . (eof(R6FH) ? 1 : 0);

            # Lane 4 (Compiler): decl-refs + hashassign + aassign + do FREETMPS
            my $ry = 10;
            for my \$rx (\$ry) { $rx = 20; }
            my (%ha, $hx);
            my $ha_cnt = scalar(%ha = (1, 2, 1, 3, 1, 4, 1, 5));
            $_++ for ($hx, %ha) = (0, 1, 2, 3, 4);
            my $sx = 1;
            my $sref = \$sx;
            ($sref, $$sref) = (2, 3);

            # Lane 5 (Parser): sort CORE::reverse + proto *&
            my $sort_rev = join(",", sort CORE::reverse ("a", "c", "b"));
            eval '@R6BadBind =~ s/a/b/; sub r6_never_def {}';
            my $no_def = defined($::{r6_never_def}) ? 1 : 0;

            # Lane 6 (VM): negated s/// returns 1 + 64-bit negative range + DB::args after shift
            my $ns = "abc";
            my $ns_r = ($ns !~ s/zzz/y/) ? 1 : 0;
            my @rng64 = (-0x7fffffffffffffff .. -0x7ffffffffffffffe);
            my $db_args = do {
                package DB;
                sub cap { my @c = caller(1); return join(",", @DB::args); }
                package main;
                sub sh_wrap { shift; return DB::cap(); }
                sh_wrap("x", "y", "z");
            };

            # Lane 10 (Value/PerlfuncExt): formline ellipsis/subunit
            my @fm;
            for my $p ('@<<<...', '@>>>...', '@|||...') {
                $^A = '';
                formline("$p\n", "abc\nhi");
                push @fm, $^A;
            }
            $^A = '';
            for my $n (-0.5, -0.55, -0.99, -0.999) {
                formline('@.##', $n);
            }
            my $fm_num = $^A;

            print join(" || ",
                "FT=$ft_res",
                "G16=$g16",
                "G17=$g17:$tr_s",
                "G04=$g04_r,$sh,$g04_sc",
                "L2=$bytes_fc:$tie_out",
                "L4=$ry:$ha_cnt:$hx:$ha{1}:$ha{3}:$sref:$sx",
                "L5=$sort_rev:$no_def",
                "L6=$ns_r:" . scalar(@rng64) . ":$db_args",
                "L10=" . join("/", map { s/\n/\\n/gr } @fm) . ":$fm_num",
            ), "\n";
        "#,
    );
}

#[test]
fn wave2_round7_gap18_19_20_and_10lane_parity() {
    assert_matches_perl(
        "wave2_round7_gap18_19_20_and_10lane_parity",
        r#"
            use strict;
            use warnings;
            use Scalar::Util qw(weaken looks_like_number);

            # GAP-18 (Lane 3): threads::join list / empty-list / scalar / void contexts
            require threads;
            require threads::shared;
            threads::shared->import(qw(share lock));
            my @j1 = threads->create({context => 'list'}, sub { return (10, 20, 30) })->join;
            my @j2 = threads->create({context => 'list'}, sub { return () })->join;
            my @j3 = (threads->create(sub { return "hello" })->join);
            my $j4 = threads->create({context => 'list'}, sub { return (10, 20, 30) })->join;
            my ($t5) = threads->create(sub { return wantarray ? (10, 20, 30) : "s" });
            my @j5 = $t5->join;
            my $g18 = join("|", join(",", @j1), scalar(@j2), join(",", @j3), $j4, join(",", @j5));

            # GAP-19 (Lane 6): implicit list-context push/join, split //, qr// dyn match, /gc
            sub r7_push { push @{$_[0]}, $_[1] }
            sub r7_join { join("-", @_) }
            my @pa;
            my @pr = r7_push(\@pa, "x");
            my @jr = r7_join("a", "b");
            my @sp = split //, "abcd";
            my $qr_semi = qr/^;$/;
            my $gc_str = "a1b2c3";
            my @gc_out;
            while ($gc_str =~ /\G([a-z])(\d)/gc) { push @gc_out, "$1:$2"; }
            my $g19 = join(",", @pr, @jr, scalar(@sp), (";" =~ $qr_semi ? 1 : 0), @gc_out);

            # GAP-20 (Lane 9 + cross-lane wire): non-strict vs strict [a-[:digit:]]
            my $ns_ok = ("za-9z" =~ /([a-[:digit:]]+)/ && $1 eq "a-9") ? 1 : 0;
            eval q{ use re 'strict'; my $x = qr/[a-[:digit:]]\x{100}/; };
            my $st_err = ($@ =~ /False \[\] range/) ? 1 : 0;

            # Lane 1 + Lane 2: filetest _ vs sub _, op/each.t insert warn, op/lc.t delete, op/tiehandle.t @lines=<$fh>
            my $ft_ok = do {
                no warnings;
                -d ".";
                sub _ { "nonexistent_r7_xyz" }
                (-d _ ? 1 : 0)
            };
            my %lh = (k => "ABC");
            my $lc_del = lc delete $lh{k};
            {
                package R7TieFH;
                sub TIEHANDLE { bless { n => 0 }, shift }
                sub READLINE { return ("line1\n", "line2\n") if wantarray; return "one\n"; }
            }
            tie *R7FH, 'R7TieFH';
            my @rl = <R7FH>;

            # Lane 4 + Lane 5: range slice LHS, map RO, comp/proto.t, feature 'fc'
            my ($ra, @rbcd, $re);
            ($ra, @rbcd[0..2], $re) = ('a'..'e');
            eval { map ++$_, 1 };
            my $map_ro = ($@ =~ /Modification of a read-only value/) ? 1 : 0;
            my $fc_ok = do {
                no feature 'fc';
                eval { fc("ABC") };
                my $e1 = ($@ =~ /Undefined subroutine/) ? 1 : 0;
                $e1 . ":" . CORE::fc("ABC")
            };

            # Lane 8 + Lane 9: pure static (??{}), _Perl_IDStart, surrogate & >0x10FFFF props
            my $pp_ok = ("abcd" =~ /^a(?>(??{q(b)}))(??{q(c)})d/ ? 1 : 0)
                . ("_" =~ /^\p{_Perl_IDStart}$/ && "A" =~ /^\p{_Perl_IDStart}$/ ? 1 : 0)
                . ("\x{DBFF}" =~ /^\p{Surrogate}$/ && "\x{87FFF7}" =~ /^\p{All}$/ && "\x{87FFF7}" !~ /^\p{Any}$/ ? 1 : 0);

            # Lane 10: 64-bit float->UV, dead WeakRef numify, \x0b ws, Latin-1 crypt, formline NaN
            my @w; { my $r = {}; $w[0] = $r; weaken($w[0]); }
            my $w_num = do { no warnings 'uninitialized'; $w[0] + 0 };
            my $v64 = (9223372036854775808.0 ^ 1) . ":" . $w_num . ":" . (looks_like_number("\x0b42") ? 1 : 0) . ":" . (looks_like_number("\x{3000}42") ? 1 : 0);
            my $cr = crypt("foo\x80bar", "09");
            local $^A = "";
            formline('@###', 'NaN');
            # x86_64 glibc strtod("NaN") yields negative quiet NaN (-nan); normalize sign bit
            (my $fm = $^A) =~ s/-nan/ nan/i;

            print join(" || ",
                "G18=$g18",
                "G19=$g19",
                "G20=$ns_ok:$st_err",
                "L12=$ft_ok:$lc_del:" . scalar(@rl) . ":" . join("", @rl),
                "L45=$ra-" . join("", @rbcd) . "-$re:$map_ro:$fc_ok",
                "L89=$pp_ok",
                "L10=$v64:$cr:[$fm]",
            ), "\n";
        "#,
    );
}

#[test]
fn wave2_round8_r9_parity_and_regressions() {
    assert_matches_perl(
        "wave2_round8_r9_parity_and_regressions",
        r#"
            use strict;
            use warnings;

            # 1. R8/R9 Lane 1: op/do.t ternary/if list return + op/pack.t static $^R + op/stat.t bare -t
            my @do_list = do { 1 ? (10, 20) : (30, 40) };
            my @do_if = do { if (1) { ("x", "y") } else { ("z") } };
            my $re_r = ("ab" =~ /a(?{ 11 })|b(?{ 22 })/) ? $^R : "NONE";
            my $t_bare = defined(-t) ? ((-t) ? 1 : 0) : "U";

            # 2. R9 Lane 2: op/cproto.t CORE croak, op/sselect.t empty ro-cow, op/pack.t edge cases, io/defout.t $%
            eval { my $p = prototype("CORE::CORE") };
            my $cproto_err = ($@ =~ /Can't find an opnumber for "CORE"/) ? 1 : 0;
            my $empty_ro = "";
            eval { select($empty_ro, undef, undef, 0) };
            my $sselect_ok = ($@ eq "") ? 1 : 0;
            my $p_chk = unpack("%32u*", "");
            my $p_w = unpack("W", pack("W", 0x10ffff));
            $_ = "ABCD";
            my $u1 = unpack("A2");
            my $pct_init = $%;

            # 3. R9 Lane 8: comp/proto.t sub prototype \[$*&], op/sub.t bad use File::{Spec}, uni/variables.t braced slice
            sub r9_proto_star (\[$*&]) { ref($_[0]) }
            my $s_val = 42;
            my $proto_ok = r9_proto_star($s_val);
            my %br_h = (a => 99);
            sub br_h { \%br_h }
            my @br_slice = @{ br_h { "a" } };
            eval 'use File::{Spec}';
            my $bad_use = ($@ ne "") ? 1 : 0;

            # 4. vm_hot.rs LvalueElem alias read via $_[$i] (re/reg_mesg.t #1816-1829)
            sub read_alias_idx {
                my $out = "";
                for (my $i = 0; $i < @_; $i++) { $out .= $_[$i]; }
                return $out;
            }
            my @al_arr = ("foo", "bar", "baz");
            my $al_res = read_alias_idx($al_arr[0], $al_arr[2]);

            # 5. io/utf8.t UTF-8 roundtrip via :utf8 layer and sprintf %vd
            my $tf = "/tmp/perlrs_r9_utf8_$$.bin";
            open my $wfh, ">:utf8", $tf or die $!;
            print $wfh "\x{0100}\x{2603}\x{1F600}\n";
            close $wfh;
            open my $mfh, "<:utf8", $tf or die $!;
            my $line = <$mfh>;
            close $mfh;
            unlink $tf;
            chomp $line;
            my $vd = sprintf("%vd", $line);

            print join(" || ",
                "DO=" . join(",", @do_list) . ":" . join(",", @do_if) . ":$re_r:$t_bare",
                "BI=$cproto_err:$sselect_ok:$p_chk:$p_w:$u1:$pct_init",
                "FE=$proto_ok:" . join(",", @br_slice) . ":$bad_use",
                "AL=$al_res",
                "VD=$vd",
            ), "\n";
        "#,
    );
}

#[test]
fn wave2_round9_r10_r12_parity_and_regressions() {
    assert_matches_perl(
        "wave2_round9_r10_r12_parity_and_regressions",
        r#"
            use strict;
            use warnings;
            use feature qw(fc);
            use Scalar::Util qw(weaken);

            # 1. R10/R11 Lane 2: unpack %65c* float checksum + Greek final sigma lc + fc
            my $p65 = unpack('%65c*', "\xff");
            my $greek = lc("\x{03A3}\x{03A4}\x{0399}\x{0393}\x{039C}\x{0391}\x{03A3}");
            my $fc_s = fc("STRASSE");

            # 2. R10/R11 Lane 3: smartmatch Hash~~Hash & undef~~Array, tr RO zero-len, qr SvREFCNT, CORE::uc
            no warnings 'experimental::smartmatch';
            my %h1 = (a => 1, b => 2);
            my %h2 = (a => 9, b => 8);
            my %h3 = (a => 1);
            my $sm = ((\%h1 ~~ \%h2) ? 1 : 0) . ((\%h1 ~~ \%h3) ? 1 : 0) . ((undef ~~ [1, undef]) ? 1 : 0);
            my $tr_err = "";
            eval { for ("") { tr/a/b/ } };
            $tr_err = ($@ =~ /Modification of a read-only value/) ? 1 : 0;
            my $re = qr/abcdef/;
            my $re_c = $re;
            my $re_w = $re;
            weaken($re_w);
            my $rc1 = Internals::SvREFCNT($$re_w);
            undef $re;
            my $rc2 = Internals::SvREFCNT($$re_w);
            my $core_uc = (&CORE::uc("hello") eq "HELLO") ? 1 : 0;

            # 3. R11 Lane 1: ++my $x->{foo} fresh per call, print Foo() no $_ fallback, *f = *f = \&g no redefine warn
            sub r11_foo3 {
                ++my $x->{foo};
                my $was_undef = !defined($x->{bar}) ? 1 : 0;
                ++$x->{bar};
                return $was_undef;
            }
            my $m3 = r11_foo3() . r11_foo3();
            sub r11_empty {}
            my $buf = "";
            {
                local $_ = "LEAK";
                open my $bfh, ">", \$buf or die $!;
                print $bfh r11_empty();
                close $bfh;
            }
            my $redef_w = 0;
            {
                local $SIG{__WARN__} = sub { $redef_w++ if $_[0] =~ /redefined/ };
                eval 'sub r11_tgt { 1 } *r11_alias = *r11_alias = \&r11_tgt;';
            }

            # 4. R11 Lane 5: block-scoped package user-defined Unicode property
            my $uprop_ok = 0;
            {
                package R11PropPkg;
                sub IsMyA { return "0061\n" }
                $uprop_ok = ("a" =~ qr/\p{IsMyA}/ && "b" !~ qr/\p{IsMyA}/) ? 1 : 0;
            }

            # 5. R12 Lane 6: default non-:utf8 handle reads raw 1-byte octets without U+FFFD loss
            my $raw_tf = "/tmp/perlrs_r12_raw_$$.bin";
            open my $rw, ">", $raw_tf or die $!;
            print $rw "\xc3\xc1\n";
            close $rw;
            open my $rr, "<", $raw_tf or die $!;
            my $rl = <$rr>;
            close $rr;
            unlink $raw_tf;
            my $raw_hex = unpack("H*", $rl);

            print join(" || ",
                "P65=$p65:" . (ord(substr($greek, -1, 1)) == 0x03C2 ? 1 : 0) . ":$fc_s",
                "VM=$sm:$tr_err:$rc1>$rc2:$core_uc",
                "CM=$m3:[$buf]:$redef_w",
                "UP=$uprop_ok",
                "IO=$raw_hex",
            ), "\n";
        "#,
    );
}

#[test]
fn r13_parity_milestone_regression_tests() {
    assert_matches_perl(
        "r13_parity_milestone_regression_tests",
        r#"
            use strict;
            use warnings;
            use Scalar::Util qw(dualvar isdual readonly);

            # 1. R13 Lane 1D: refaliasing (op/lvref.t) + UTF-8 goto undef (uni/goto.t) + delete return copy (op/sub.t)
            my $lv_ok = 0;
            {
                no warnings 'experimental::refaliasing';
                use feature 'refaliasing';
                my @a = (10, 20, 30);
                my $x = 99;
                \$a[1] = \$x;
                $x = 77;
                my %h = (k => 1);
                my $y = 42;
                \$h{k} = \$y;
                $y = 55;
                $lv_ok = ($a[1] == 77 && $h{k} == 55) ? 1 : 0;
            }
            eval { goto &r13_nonexistent_sub };
            my $goto_undef = ($@ =~ /Goto undefined subroutine &main::r13_nonexistent_sub/) ? 1 : 0;
            my @del_a = ("keep", "gone");
            sub r13_ret_del { delete $del_a[1] }
            my $del_v = r13_ret_del();
            my $del_ok = (defined($del_v) && $del_v eq "gone" && !exists($del_a[1])) ? 1 : 0;

            # 2. R13 Lane 2D/2E: &CORE::substr lvalue + &CORE::vec lvalue + &CORE::not dualvar
            my $s = "abcdef";
            &CORE::substr($s, 1, 2) = "XY";
            our $v = "\0\0";
            BEGIN { *r13_myvec = \&CORE::vec; }
            ++&r13_myvec($v, 0, 8);
            my $not_f = &CORE::not(1);
            my $core_ok = ($s eq "aXYdef" && ord($v) == 1 && $not_f eq "" && !$not_f) ? 1 : 0;

            # 3. R13 Lane 4/6: grep block aliasing + no corruption on read-only filter (re/fold_grind_aa.t) + array holes
            my @vals = (1, 2, 3, 4);
            my @evens = grep { $_ % 2 == 0 } @vals;
            my @mut = (1, 2, 3);
            my @kept = grep { $_ *= 2; $_ > 2 } @mut;
            my $grep_ok = (join(",", @evens) eq "2,4" && join(",", @mut) eq "2,4,6" && join(",", @kept) eq "4,6") ? 1 : 0;
            my @sparse;
            $sparse[3] = "end";
            my $sparse_ok = (!exists($sparse[0]) && exists($sparse[3]) && @sparse == 4) ? 1 : 0;

            # 4. R13 Lane 5: constant->import + Scalar::Util::isdual/readonly
            BEGIN {
                require constant;
                constant->import(R13_CONST => "hello_const");
            }
            my $dv = dualvar(42, "forty-two");
            my $c_ok = (R13_CONST eq "hello_const" && isdual($dv) && !isdual($s) && !readonly($s)) ? 1 : 0;

            print join(" || ",
                "LV=$lv_ok:$goto_undef:$del_ok",
                "CORE=$core_ok",
                "HOT=$grep_ok:$sparse_ok",
                "CONST=$c_ok",
            ), "\n";
        "#,
    );
}

#[test]
fn r14_parity_milestone_regression_tests() {
    assert_matches_perl(
        "r14_parity_milestone_regression_tests",
        r#"
            use strict;
            use warnings;
            use Scalar::Util qw(readonly);

            # 1. Direct ++&CORE::vec on lexical scalar + readonly constant (caught in R13/R14)
            my $lex_v = "\0\0";
            ++&CORE::vec($lex_v, 0, 8);
            BEGIN {
                require constant;
                constant->import(R14_RO_CONST => "immutable");
            }
            my $direct_ok = (ord($lex_v) == 1 && R14_RO_CONST eq "immutable" && readonly(R14_RO_CONST)) ? 1 : 0;

            # 2. op/local.t #267 + op/gmagic.t 78/78: lazy tied foreach + obscured ternary autoviv
            my ($f_cnt, $s_cnt) = (0, 0);
            {
                package R14TieHash;
                sub TIEHASH { bless {}, shift }
                sub FETCH   { ++$f_cnt; 42 }
                sub STORE   { ++$s_cnt }
            }
            tie my %th, "R14TieHash";
            for ($th{k}) { local $_ = 2; }
            my $local_tie_ok = ($f_cnt == 0 && $s_cnt == 0) ? 1 : 0;

            # 3. op/kvaslice.t & op/kvhslice.t 100%: bare ref inside grep over slice
            my @ka = (\1, \2, \3);
            my @kr = grep { ref eq "SCALAR" } @ka[0, 2];
            my $kv_ok = (@kr == 2) ? 1 : 0;

            # 4. op/goto.t #122: csh-style glob splitting literal tokens
            my @gw = glob("alpha beta");
            my $glob_ok = (join(",", @gw) eq "alpha,beta") ? 1 : 0;

            # 5. op/coresubs.t 1098/1098: aliased CORE::defined arity
            *r14_mydef = \&CORE::defined;
            eval 'sub { r14_mydef(1, 2) }';
            my $def_ok = ($@ =~ /Too many arguments for defined/) ? 1 : 0;

            print join(" || ",
                "DIR=$direct_ok",
                "LTIE=$local_tie_ok",
                "KV=$kv_ok",
                "GLOB=$glob_ok",
                "CSUB=$def_ok",
            ), "\n";
        "#,
    );
}

#[test]
fn r14b_parity_milestone_regression_tests() {
    assert_matches_perl(
        "r14b_parity_milestone_regression_tests",
        r#"
            use strict;
            use warnings;

            # 1. op/write.t 100%: pp_leavewrite pagination + top-of-page header + $^L
            my $wbuf = "";
            open my $wfh, ">", \$wbuf or die $!;
            my $wval = "";
            {
                my $old = select($wfh);
                $= = 3;
                $- = 0;
                $^ = "R14B_TOP";
                $~ = "R14B_ROW";
                format R14B_TOP =
HDR
.
                format R14B_ROW =
@<<<
$wval
.
                for my $item (qw(aa bb cc)) {
                    $wval = $item;
                    write($wfh);
                }
                select($old);
            }
            close $wfh;
            my $write_ok = ($wbuf eq "HDR\naa\nbb\n\fHDR\ncc\n") ? 1 : 0;

            # 2. op/bop.t 100%: string/numeric bitwise + feature 'bitwise'
            my $bop_ok = do {
                no warnings 'experimental::bitwise';
                use feature 'bitwise';
                my $s = ("abc" &. "ABC");
                my $n = ("12" & "10");
                my $x = ("AB" ^. "\x20\x20");
                ($s eq "ABC" && $n == 8 && $x eq "ab") ? 1 : 0
            };

            # 3. op/incfilter.t 100%: coderef @INC with source filter callback
            my $inc_ok = 0;
            {
                local @INC = (
                    sub {
                        my ($self, $fname) = @_;
                        return unless $fname eq "R14BFiltMod.pm";
                        my $src = "package R14BFiltMod; sub ans { PLACEHOLDER } 1;\n";
                        return (\$src, sub { return 0 unless length; s/PLACEHOLDER/42/g; 1 });
                    },
                    @INC,
                );
                require R14BFiltMod;
                $inc_ok = (R14BFiltMod::ans() == 42) ? 1 : 0;
            }

            # 4. P0 regression lock: lvalue sub returning substr + tie fetch count + hash assign
            my $lv_str = "abcdef";
            sub r14b_lv : lvalue { substr($lv_str, 1, 2) }
            r14b_lv() = "ZZ";
            my $tf = 0;
            {
                package R14BTieScalar;
                sub TIESCALAR { my $v = 0; bless \$v, shift }
                sub FETCH { ++$tf; ${$_[0]} }
                sub STORE { ${$_[0]} = $_[1] }
            }
            tie my $ts, "R14BTieScalar";
            $ts = 7;
            my $tv = $ts + 1;
            my %ha = (x => 1, y => 2);
            my ($hx, $hy) = @ha{"x", "y"};
            my $p0_ok = ($lv_str eq "aZZdef" && $tv == 8 && $tf == 1 && $hx == 1 && $hy == 2) ? 1 : 0;

            print join(" || ",
                "WRITE=$write_ok",
                "BOP=$bop_ok",
                "INC=$inc_ok",
                "P0=$p0_ok",
            ), "\n";
        "#,
    );
}

#[test]
fn r15_parity_milestone_regression_tests() {
    assert_matches_perl(
        "r15_parity_milestone_regression_tests",
        r#"
            use strict;
            use warnings;

            # 1. op/coreamp.t 776/776 (100%): &CORE::lock(\*foo) identity
            our $r15_g = 1;
            BEGIN { *r15_mylock = \&CORE::lock; }
            my $lock_ok = (&r15_mylock(\*r15_g) == \*r15_g) ? 1 : 0;

            # 2. op/method.t 162/162 (100%): readonly constant class name invocant
            {
                package R15MethodTarget;
                sub ping { "pong:$_[1]" }
            }
            use constant R15_CLS => "R15MethodTarget";
            my $meth_ok = (R15_CLS->ping("ok") eq "pong:ok") ? 1 : 0;

            # 3. op/gv.t PCS + array-ref stash const list + *_{ARRAY}
            {
                no strict 'refs';
                $::{r15_pcs} = \"hello_pcs";
                $::{r15_arr} = [4, 5, 6];
                sub r15_get_args_ref { *_{ARRAY} }
                my $ar = r15_get_args_ref(10, 20);
                my $pcs_ok = (
                    ref($::{r15_pcs}) eq "SCALAR"
                    && eval("r15_pcs") eq "hello_pcs"
                    && ref($::{r15_arr}) eq "ARRAY"
                    && join("-", eval("r15_arr()")) eq "4-5-6"
                    && scalar(eval("r15_arr")) == 3
                    && join(",", @$ar) eq "10,20"
                ) ? 1 : 0;

                # 4. op/sort.t: sort(routine(1)), undef active sub, goto from sort sub
                sub r15_routine { ("one", "two") }
                my @s1 = sort(r15_routine(1));
                sub r15_self_immolate { undef &r15_self_immolate; $a <=> $b }
                eval { my @s2 = sort r15_self_immolate 1, 2, 3 };
                my $undef_err = ($@ =~ /Can't undef active subroutine/) ? 1 : 0;
                sub r15_goto_sub { goto sub {} }
                eval { my @s3 = sort r15_goto_sub 1, 2 };
                my $goto_err = ($@ =~ /Can't goto subroutine from a sort sub/) ? 1 : 0;
                my $sort_ok = (join(" ", @s1) eq "one two" && $undef_err && $goto_err) ? 1 : 0;

                # 5. op/tie.t #31/#32: tied hash boolean/scalar context invokes SCALAR
                my $sc_calls = 0;
                {
                    package R15TieScalarHash;
                    sub TIEHASH { bless {}, shift }
                    sub STORE { $_[0]{$_[1]} = $_[2] }
                    sub FETCH { $_[0]{$_[1]} }
                    sub SCALAR { ++$sc_calls; scalar keys %{$_[0]} }
                }
                tie my %r15h, "R15TieScalarHash";
                my $b0 = (%r15h ? 1 : 0);
                $r15h{k} = 1;
                my $b1 = (%r15h ? 1 : 0);
                my $tie_ok = ($b0 == 0 && $b1 == 1 && $sc_calls == 2) ? 1 : 0;

                print join(" || ",
                    "LOCK=$lock_ok",
                    "METH=$meth_ok",
                    "PCS=$pcs_ok",
                    "SORT=$sort_ok",
                    "TIE=$tie_ok",
                ), "\n";
            }
        "#,
    );
}

#[test]
fn r16_vstr_debugline_final_parity_tests() {
    assert_matches_perl(
        "r16_vstr_debugline_final_parity_tests",
        r#"
            use strict;
            use warnings;
            use feature qw(lexical_subs state);
            no warnings 'experimental::lexical_subs';

            # 1. V-strings (op/ver.t 52/52, op/ref.t 254/254, op/tie.t 93/93)
            my $v1 = 1.2.3;
            my $v2 = v1.2_3;
            my %vh = (v65 => 1, v65.66 => 2, 65.66.67 => 3);
            my $vf = v102;
            $vf =~ s/f/f/;
            my %defh;
            my $def_ref = sub { $_[0] = v3; ref \$defh{missing} }->($defh{missing});
            my $vstr_ok = (
                ref(\$v1) eq 'VSTRING'
                && ref(\$v2) eq 'VSTRING'
                && ref(\v1) eq 'VSTRING'
                && sprintf("%vd", $v2) eq '1.23'
                && exists $vh{v65}
                && exists $vh{"AB"}
                && exists $vh{"ABC"}
                && ref(\$vf) eq 'SCALAR'
                && $def_ref eq 'VSTRING'
            ) ? 1 : 0;

            # 2. op/ref.t temp-reg MYHASH::DESTROY & LIFO block unwind order
            my @destroy_log;
            {
                package R16HashObj;
                sub DESTROY { push @destroy_log, $_[0]{tag}; }
            }
            {
                our $r16_h = { FOO => "BAR", ABC => "XYZ", tag => "h" };
                my $joined = join("", sort values %$r16_h);
                my $obj = bless $r16_h, "R16HashObj";
                undef $obj;
                $r16_h = "gone";
                push @destroy_log, "after:$joined";
            }
            {
                our $r16_loc;
                my $m1 = bless { tag => "my" }, "R16HashObj";
                local $r16_loc = bless { tag => "loc" }, "R16HashObj";
                1;
            }
            my $ref_ok = (join(",", @destroy_log) eq "h,after:BARXYZh,loc,my") ? 1 : 0;

            # 3. op/lexsub.t #149/#150: inherited lexical stub AUTOLOAD
            my $autoload_got = "";
            {
                my sub r16_stub;
                *R16Super::blah = \&r16_stub;
                sub R16Super::AUTOLOAD { $autoload_got = $R16Super::AUTOLOAD; }
                our @R16Sub_ISA;
                @R16Sub::ISA = ('R16Super');
                R16Sub->blah;
            }
            my $lexauto_ok = ($autoload_got eq "R16Super::blah") ? 1 : 0;

            # 4. op/gv.t #280-#282: gv_downgrade compact -> full -> compact & ::sub in eval
            our $gvd_seen = "";
            sub r16_record { $gvd_seen = shift; }
            my ($gvd_pre, $gvd_full, $gvd_post);
            {
                package R16GvDowngrade;
                use constant FOO => 1;
                $gvd_pre = "$R16GvDowngrade::{FOO}" =~ /SCALAR/ ? 1 : 0;
                eval q{
                    my $x = \&FOO;
                    ::r16_record "$R16GvDowngrade::{FOO}";
                };
                $gvd_full = $gvd_seen =~ /^\*/ ? 1 : 0;
                $gvd_post = "$R16GvDowngrade::{FOO}" =~ /SCALAR/ ? 1 : 0;
            }
            my $gvd_ok = ($gvd_pre && $gvd_full && $gvd_post) ? 1 : 0;

            # 5. run/switchd-78586.t: $^P = 0x122 eval line tracing & (eval N)[file:line]
            our @dbg_lines;
            our $dbg_eval_fmt = 0;
            {
                package DB;
                sub DB {
                    my ($p, $f, $l) = caller;
                    if ($f =~ /^\(eval \d+\)\[.+:\d+\]$/) {
                        $dbg_eval_fmt = 1;
                        push @dbg_lines, $l;
                    }
                }
            }
            {
                local $^P = 0x122;
                local $DB::single = 1;
                my $b = 0;
                eval "++\$b;\n{\n  ++\$b;\n}\n++\$b;\n";
            }
            my $dbg_ok = ($dbg_eval_fmt && join(" ", @dbg_lines) eq "1 3 3 5") ? 1 : 0;

            print join(" || ",
                "VSTR=$vstr_ok",
                "REF=$ref_ok",
                "LEXAUTO=$lexauto_ok",
                "GVD=$gvd_ok",
                "DBG=$dbg_ok",
            ), "\n";
        "#,
    );
}

#[test]
fn diff_compat_stress_and_adversarial_fixes() {
    assert_matches_perl_with_stderr(
        "compat_stress_and_adversarial_fixes",
        r#"
            use strict;
            use warnings;

            # 1. Flat large arrayref / hashref / binary '+' chains (057, 058, 087)
            my $arr = eval "[" . join(", ", 1 .. 1000) . "]";
            my $hsh = eval "{" . join(", ", map { "k$_ => $_" } 1 .. 500) . "}";
            my $sum_code = join(" + ", map { "($_ * 2)" } 1 .. 220);
            my $sum = eval $sum_code;
            my $p_ok = (ref($arr) eq 'ARRAY' && @$arr == 1000 && $arr->[999] == 1000
                && ref($hsh) eq 'HASH' && scalar(keys %$hsh) == 500 && $hsh->{k500} == 500
                && $sum == 48620) ? 1 : 0;

            # 2. Foreach aliasing mixing scalar lexicals with hash elements (486)
            my $s1 = "a";
            my $s2 = "b";
            my %hh = (k => "c");
            my @seen;
            for my $v ($s1, $s2, $hh{k}) {
                push @seen, $v;
                $v .= "!";
            }
            my $fe_ok = (join(",", @seen) eq "a,b,c" && "$s1,$s2,$hh{k}" eq "a!,b!,c!") ? 1 : 0;

            # 3. IANA zoneinfo TZ winter/summer DST & Tokyo (360)
            local $ENV{TZ} = 'America/New_York';
            my @ny_w = localtime(1704067200); # 2024-01-01 00:00:00 UTC -> 2023-12-31 19:00 EST
            my @ny_s = localtime(1720785600); # 2024-07-12 12:00:00 UTC -> 2024-07-12 08:00 EDT
            local $ENV{TZ} = 'Asia/Tokyo';
            my @tyo  = localtime(1704067200); # 2024-01-01 09:00 JST
            my $tz_ok = ($ny_w[5] + 1900 == 2023 && $ny_w[4] == 11 && $ny_w[3] == 31 && $ny_w[2] == 19 && $ny_w[8] == 0
                && $ny_s[2] == 8 && $ny_s[8] == 1
                && $tyo[5] + 1900 == 2024 && $tyo[2] == 9 && $tyo[8] == 0) ? 1 : 0;

            # 4. Overload int() autogeneration via 0+ before nomethod unless fallback=>0 (Stress 21)
            {
                package OvIntFb1;
                use overload '0+' => sub { 7.9 }, nomethod => sub { "NO:$_[3]" }, fallback => 1;
                package OvIntFb0;
                use overload '0+' => sub { 7.9 }, nomethod => sub { "NO:$_[3]" }, fallback => 0;
            }
            my $ov1 = bless {}, 'OvIntFb1';
            my $ov0 = bless {}, 'OvIntFb0';
            my $ov_ok = (int($ov1) == 7 && abs($ov1) eq 'NO:abs' && int($ov0) eq 'NO:int') ? 1 : 0;

            # 5. caller() wantarray for eval {} in list context + our variable no spurious once warning (Stress 17)
            our $cross_pkg_val = "";
            {
                package EvalCtxProbe;
                sub inner {
                    my @c = caller(1);
                    return "$c[3]:" . ($c[5] ? "L" : defined($c[5]) ? "S" : "V");
                }
                sub wrap { return eval { inner() }; }
                sub set_main { $main::cross_pkg_val = "ok"; }
            }
            my @el = EvalCtxProbe::wrap();
            my $es = EvalCtxProbe::wrap();
            EvalCtxProbe::set_main();
            my $ev_ok = ($el[0] eq '(eval):L' && $es eq '(eval):S' && $cross_pkg_val eq 'ok') ? 1 : 0;

            print "P=$p_ok FE=$fe_ok TZ=$tz_ok OV=$ov_ok EV=$ev_ok\n";
        "#,
    );
}

#[test]
fn diff_real_world_tools_compat_regressions() {
    assert_matches_perl_with_stderr(
        "real_world_tools_compat_regressions",
        r#"
            use strict;
            use warnings;
            use Digest::MD5 qw(md5_hex md5_base64);
            use POSIX qw(strftime getcwd ceil);
            use File::Spec::Functions qw(:ALL);
            use Encode qw(encode decode);
            use Storable qw(freeze thaw);

            # 1. Digest::MD5 (functional + OO)
            my $md5_f = md5_hex("hello world");
            my $ctx = Digest::MD5->new;
            $ctx->add("hello ", "world");
            my $md5_ok = ($md5_f eq "5eb63bbbe01eeed093cb22bb8f5acdc3" && $ctx->hexdigest eq $md5_f) ? 1 : 0;

            # 2. POSIX::strftime (used by cloc & prove/TAP::Formatter)
            my $dt = strftime("%Y-%m-%d %H:%M:%S %a %b", 5, 4, 3, 2, 0, 126);
            my $stf_ok = ($dt eq "2026-01-02 03:04:05 Fri Jan") ? 1 : 0;

            # 3. File::Spec canonpath / abs2rel / tmpdir :ALL (GNU Stow & latexmk)
            my $fs_ok = (canonpath("/a/b/./c//d") eq "/a/b/c/d"
                && canonpath("./bin") eq "bin"
                && abs2rel("/tmp/x/src/pkg1/bin", "/tmp/x/tgt") eq "../src/pkg1/bin"
                && length(tmpdir()) > 0) ? 1 : 0;

            # 4. Encode FB_CROAK / LEAVE_SRC constants (cloc & latexmk)
            my $enc_ok = ((Encode::FB_CROAK | Encode::LEAVE_SRC) == 9
                && Encode::FB_WARN == 6 && Encode::FB_PERLQQ == 0x108) ? 1 : 0;

            # 5. Storable freeze / thaw roundtrip (latexmk)
            my $st_in = { a => [1, undef, "hi"], b => "val" };
            my $st_out = thaw(freeze($st_in));
            my $sto_ok = ($st_out->{a}[0] == 1 && !defined($st_out->{a}[1])
                && $st_out->{a}[2] eq "hi" && $st_out->{b} eq "val") ? 1 : 0;

            # 6. map & keys autovivification under use strict (prove / TAP::Base)
            my ($arr_u, $hsh_u);
            my %m1 = map { $_ => 1 } @$arr_u;
            my $k1 = keys %$hsh_u;
            my $av_ok = (ref($arr_u) eq 'ARRAY' && ref($hsh_u) eq 'HASH' && $k1 == 0 && !%m1) ? 1 : 0;

            # 7. s/// \U$1 / \u$1 case modifiers (ExifTool Qualcomm)
            my $qn = "aec_current_sensor_luma";
            $qn =~ s/^(asf|awb|aec)/\U$1/;
            $qn =~ s/_([a-z])/_\u$1/g;
            my $case_ok = ($qn eq "AEC_Current_Sensor_Luma") ? 1 : 0;

            # 8. $$pt call-arg aliasing & pos($$pt) with \Q...\E (ExifTool CanonVRD + XMP + JSON)
            my $buf = "";
            my $pt = \$buf;
            my $writer = sub { my $s = shift; $_[0] = "PAYLOAD"; };
            $writer->(1, $$pt);
            my $xmp = "\x00<\x00?\x00x\x00p\xfe\xff";
            my $xpt = \$xmp;
            my $beg = join "\0", split //, "<?xp";
            pos($$xpt) = 0;
            my $m1_ok = ($$xpt =~ /\G(\0)?\Q$beg\E/sg) ? 1 : 0;
            my $p_after = pos($$xpt);
            my $m2_ok = ($$xpt =~ /\G\xfe\xff/g) ? 1 : 0;
            my $pt_ok = ($buf eq "PAYLOAD" && $m1_ok && $p_after == 8 && $m2_ok) ? 1 : 0;

            # 9. quotemeta(substr(...)) must not clobber list return context (cloc Regexp::Common)
            my $qm_sub = sub {
                my $b = ";";
                my $te = quotemeta(substr($b, 1));
                "ok:$te";
            };
            my @qm_ret = $qm_sub->();
            my $qm_ok = (@qm_ret == 1 && $qm_ret[0] eq "ok:") ? 1 : 0;

            # 10. next LABEL must not double-pop outer local $/ when readonly_ids is active (ExifTool ProcessJPEG)
            my $ro_tmp = 1;
            my $next_sep_ok = 1;
            {
                my $s = "ab";
                $s =~ /a/;
                local $/ = "\xff";
                my $n = 0;
                my $m;
                M: for (;;) {
                    $next_sep_ok = 0 unless $/ eq "\xff";
                    last if ++$n >= 3;
                    my $cur = $m;
                    undef $m;
                    until ($cur && $cur == 9) {
                        $m = 1;
                        next M unless defined $cur;
                        last;
                    }
                    local $::tmp_ro_local = 1;
                    last;
                }
            }

            # 11. Buffered read() across >8 KiB raw_buf boundary (ExifTool File::RandomAccess)
            my $payload = ("A" x 3000) . "\xff" . ("B" x 7000) . "\xff" . ("C" x 100);
            open my $mfh, '<', \$payload or die $!;
            binmode $mfh;
            my $rd_ok = 0;
            {
                local $/ = "\xff";
                my $l1 = <$mfh>;
                my $chunk;
                my $got = read($mfh, $chunk, 7000);
                $rd_ok = (length($l1) == 3001 && $got == 7000 && $chunk eq ("B" x 7000)) ? 1 : 0;
            }
            close $mfh;

            # 12. Flat >250 comma/fat-arrow hash & print list (cloc & latexmk)
            my $big_h = eval "{" . join(",", map { "k$_ => $_" } 1..300) . "}";
            my $flat_ok = (ref($big_h) eq 'HASH' && $big_h->{k300} == 300) ? 1 : 0;

            # 13. require Bareword with same-named local sub + our @ISA tail without redeclare warn (ExifTool + ack)
            {
                package ReqShadowTest;
                sub Encode($$;$$) { "shadow" }
                my $req_r = eval { require Encode; 1 };
                package AckTailWarnTest;
                sub set_isa { our @ISA = ('Base') }
                set_isa();
            }

            print "MD5=$md5_ok STF=$stf_ok FS=$fs_ok ENC=$enc_ok STO=$sto_ok AV=$av_ok CASE=$case_ok PT=$pt_ok QM=$qm_ok NEXT=$next_sep_ok RD=$rd_ok FLAT=$flat_ok\n";
        "#,
    );
}

