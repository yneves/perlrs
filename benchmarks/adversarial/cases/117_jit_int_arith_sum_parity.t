#!/usr/bin/env perl
# META: module=jit class=parity title=Hot counted integer arithmetic loop (+, -, *, %) with closed-form checks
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

my $s1 = 0;
for (my $i = 1; $i <= 200000; $i++) {
    $s1 += $i;
}
is_num($s1, 20000100000, "sum(1..200000) exact in JIT IntFor loop");

my $alt = 0;
for (my $i = 1; $i <= 100000; $i++) {
    if ($i & 1) { $alt += $i; } else { $alt -= $i; }
}
is_num($alt, -50000, "branching alternating sum exact (-50000)");

my $quad = 0;
for (my $i = 1; $i <= 10000; $i++) {
    $quad += ($i * $i) % 10007;
}
my $exp = 0;
my $k = 1;
while ($k <= 10000) {
    $exp += ($k * $k) % 10007;
    $k++;
}
is_num($quad, $exp, "quadratic modulo loop matches while loop exact");

finish();
