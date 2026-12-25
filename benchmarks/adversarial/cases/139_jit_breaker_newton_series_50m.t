#!/usr/bin/env perl
# META: module=jit class=breaker title=JIT Crusher: 50,000,000-iteration floating-point series convergence kernel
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

# 25M Nilakantha + 25M Leibniz iterations in tight FloatWhile JIT loops
my $pi1 = 3.0;
my $sign = 1.0;
my $n = 2.0;
my $k = 0.0;
while ($k < 25000000.0) {
    $pi1 += $sign * 4.0 / ($n * ($n + 1.0) * ($n + 2.0));
    $sign = -$sign;
    $n += 2.0;
    $k += 1.0;
}

my $pi2 = 0.0;
my $s2 = 1.0;
my $j = 0.0;
while ($j < 25000000.0) {
    $pi2 += $s2 / (2.0 * $j + 1.0);
    $s2 = -$s2;
    $j += 1.0;
}
$pi2 *= 4.0;

ok(abs($pi1 - 3.14159265358979) < 1e-12, "25M-term Nilakantha Pi exact to 1e-12");
ok(abs($pi2 - 3.14159265) < 1e-6, "25M-term Leibniz Pi exact to 1e-6");
ok(abs($pi1 - $pi2) < 1e-6, "both 25M-term series agree tightly");

finish();
