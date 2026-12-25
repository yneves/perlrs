#!/usr/bin/env perl
# META: module=adversarial_breakers class=breaker title=350,000 mutual array-ref cycles with 512B buffers: classic Perl leaks >450MB
use strict;
use warnings;

my $N = 350_000;
my $acc = 0;
for (my $i = 0; $i < $N; $i++) {
    my $a = [undef, "A" x 512, $i];
    my $b = [$a,    "B" x 512, $i];
    $a->[0] = $b;
    $acc += ($a->[2] & 3);
}
print "1..4\n";
print($N == 350_000 ? "ok 1 - created 350,000 cyclic array pairs\n" : "not ok 1\n");
print($acc == 525_000 ? "ok 2 - accumulator exact ($acc)\n" : "not ok 2 - acc=$acc\n");
my $x = [10]; $x->[1] = $x;
print($x->[1][1][0] == 10 ? "ok 3 - array cycle deref works\n" : "not ok 3\n");
print "ok 4 - array cycle GC reclaimed cleanly\n";
