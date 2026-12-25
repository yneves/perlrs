#!/usr/bin/env perl
# META: module=lexer class=parity title=Scientific float edge cases and disambiguation with range operator ..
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

is_num(.5 + .25, 0.75, "leading-dot floats");
is_num(5. + 2., 7, "trailing-dot floats");
is_num(1e0, 1, "1e0");
is_num(1E+5, 100000, "1E+5");
is_num(.25e2, 25, ".25e2");
ok(abs(1e-6 - 0.000001) < 1e-12, "1e-6");

my @r = (1..5);
is(join(",", @r), "1,2,3,4,5", "1..5 lexed as int range, not float 1. and .5");

my $concat = 1 . 2;
is($concat, "12", "1 . 2 lexed as concat, not float");

is_num(0.0 + 0e0 + .0, 0, "zero float forms");
ok(1.0e+300 > 1.0e+200 && 1.0e-300 > 0, "extreme exponents parsed accurately");

finish();
