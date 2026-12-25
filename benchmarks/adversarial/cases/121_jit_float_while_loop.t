#!/usr/bin/env perl
# META: module=jit class=parity title=Hot floating-point while loops: Leibniz Pi, harmonic sum, Newton sqrt(2)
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

my $pi = 0.0;
my $sign = 1.0;
my $i = 0.0;
while ($i < 200000.0) {
    $pi += $sign / (2.0 * $i + 1.0);
    $sign = -$sign;
    $i += 1.0;
}
$pi *= 4.0;
ok(abs($pi - 3.14159265) < 1e-4, "200k-term Leibniz Pi converges near 3.14159");

my $x = 1.0;
my $step = 0;
while ($step < 50) {
    $x = 0.5 * ($x + 2.0 / $x);
    $step++;
}
ok(abs($x - sqrt(2.0)) < 1e-14, "Newton-Raphson sqrt(2) converges to 1e-14");

my $harm = 0.0;
my $k = 1.0;
while ($k <= 100000.0) {
    $harm += 1.0 / $k;
    $k += 1.0;
}
ok(abs($harm - 12.0901461298634) < 1e-9, "100k harmonic series matches analytical value");

finish();
