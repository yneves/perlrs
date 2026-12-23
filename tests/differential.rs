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
        use JSON;
        my $enc = JSON->new->canonical->encode({ b => [1, 2, 3], a => "hi" });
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
