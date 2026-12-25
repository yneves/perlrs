#!/usr/bin/env perl
# META: module=jit class=breaker title=JIT Crusher: Collatz stopping-time sweep across 1..150,000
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

my $max_steps = 0;
my $max_n = 0;
my $total_steps = 0;
for (my $n = 1; $n <= 150000; $n++) {
    my $x = $n;
    my $steps = 0;
    while ($x != 1) {
        if ($x & 1) {
            $x = 3 * $x + 1;
        } else {
            $x = $x >> 1;
        }
        $steps++;
    }
    $total_steps += $steps;
    if ($steps > $max_steps) {
        $max_steps = $steps;
        $max_n = $n;
    }
}
is_num($max_n, 142587, "max Collatz stopping time in 1..150k at n=142587");
is_num($max_steps, 374, "Collatz(142587) takes exact 374 steps");
ok($total_steps > 15000000, "swept >15M Collatz inner steps ($total_steps)");

finish();
