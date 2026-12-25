#!/usr/bin/env perl
# META: module=jit class=parity title=Branch-heavy Collatz stopping-time sweep across 1..5,000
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
for (my $n = 1; $n <= 5000; $n++) {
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
is_num($max_n, 3711, "max Collatz stopping time in 1..5000 at n=3711");
is_num($max_steps, 237, "Collatz(3711) takes exact 237 steps");
is_num($total_steps, 387968, "total Collatz steps across 1..5000 exact");

finish();
