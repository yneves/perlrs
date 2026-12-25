#!/usr/bin/env perl
# META: module=parser class=breaker title=Parsing and evaluating 250-deep nested parens, ternaries, and structures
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

# 60-deep nested parenthesized arithmetic expression
my $depth = 60;
my $expr = ("(1 + " x $depth) . "0" . (")" x $depth);
my $v1 = eval $expr;
ok(!$@, "60-deep nested parenthesized expression parsed cleanly");
is_num($v1, $depth, "60-deep nested parens evaluated to $depth");

# 200-deep nested right-associative ternary chain
my $td = 200;
my $texpr = join("", map { "(\$_ == $_ ? " . ($_ * 10) . " : " } 1..$td) . "9999" . (")" x $td);
my $tfn = eval "sub { local \$_ = shift; $texpr }";
ok(!$@, "200-deep nested ternary parsed cleanly");
is_num($tfn->(1), 10, "ternary depth 1");
is_num($tfn->(100), 1000, "ternary depth 100");
is_num($tfn->(200), 2000, "ternary depth 200");
is_num($tfn->(201), 9999, "ternary fallback");

# 40-deep nested hash/array literal
my $nd = 40;
my $nexpr = ("{ k => [" x $nd) . "42" . ("] }" x $nd);
my $obj = eval $nexpr;
ok(!$@, "40-deep nested hash/array literal parsed");
my $cur = $obj;
for (1..$nd) { $cur = $cur->{k}[0]; }
is_num($cur, 42, "40-deep nested literal traversed to leaf 42");

# 250-deep pathological nesting caught cleanly without crashing
my $bomb = ("(1 + " x 250) . "0" . (")" x 250);
my $bv = eval $bomb;
ok($@ || (defined($bv) && $bv == 250), "250-deep nesting either safely evaluated or cleanly rejected without crash");

finish();
