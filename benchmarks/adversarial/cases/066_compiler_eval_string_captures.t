#!/usr/bin/env perl
# META: module=compiler class=parity title=String eval capturing and mutating outer lexicals across nested closures
use strict;
use warnings;

our @RESULTS;
sub ok ($;$) {
    my ($cond, $msg) = @_;
    push @RESULTS, [$cond ? 1 : 0, $msg // ''];
}
sub is ($$;$) {
    my ($got, $exp, $msg) = @_;
    my $ok = (!defined($got) && !defined($exp))
          || (defined($got) && defined($exp) && $got eq $exp);
    push @RESULTS, [$ok ? 1 : 0, $msg // ''];
}
sub is_num ($$;$) {
    my ($got, $exp, $msg) = @_;
    my $ok = defined($got) && defined($exp) && $got == $exp;
    push @RESULTS, [$ok ? 1 : 0, $msg // ''];
}
sub finish {
    my $n = scalar(@RESULTS);
    print "1..$n\n";
    my $fail = 0;
    for my $i (0 .. $#RESULTS) {
        my $num = $i + 1;
        my ($pass, $msg) = @{$RESULTS[$i]};
        if ($pass) { print "ok $num - $msg\n"; }
        else       { print "not ok $num - $msg\n"; $fail++; }
    }
    exit($fail ? 1 : 0);
}

my $x = 10;
my $y = 20;
my $res = eval '$x += 5; $x + $y';
ok(!$@, "string eval succeeded");
is_num($res, 35, "string eval read outer lexicals");
is_num($x, 15, "string eval mutated outer lexical \$x");

my $maker = sub {
    my ($base) = @_;
    return eval 'sub { my $d = shift; $base += $d; $base }';
};
my $fn = $maker->(100);
is_num($fn->(7), 107, "closure created inside string eval captures enclosing lexical");
is_num($fn->(3), 110, "eval-created closure mutates captured lexical persistently");

my $bad = eval 'my $z = (1 + ;';
ok(!defined($bad) && $@, "syntax error in string eval returns undef and sets \$@");

finish();
