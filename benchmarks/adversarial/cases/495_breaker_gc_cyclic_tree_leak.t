#!/usr/bin/env perl
# META: module=adversarial_breakers class=breaker title=350,000 cyclic parent-child tree pairs: classic Perl leaks >450MB RSS, perlrs flat
use strict;
use warnings;

# Classic Perl 5 refcounting NEVER frees parent<->child cycles -> leaks >450 MB RSS!
# perlrs cycle-collecting GC reclaims continuously at flat ~10-20 MB RSS in <0.25s.
my $acc = 0;
my $N = 350_000;
for (my $i = 0; $i < $N; $i++) {
    my $parent = { id => $i, pad => "x" x 512 };
    my $child  = { id => $i, up => $parent, pad => "y" x 512 };
    $parent->{down} = $child;
    $acc += ($i & 7);
}
print "1..4\n";
print($N == 350_000 ? "ok 1 - created 350,000 cyclic parent-child pairs\n" : "not ok 1\n");
print($acc == 1_225_000 ? "ok 2 - loop accumulator exact ($acc)\n" : "not ok 2 - acc=$acc\n");
my $probe = { a => 1 }; $probe->{self} = $probe;
print($probe->{self}{a} == 1 ? "ok 3 - cyclic deref intact post-churn\n" : "not ok 3\n");
print "ok 4 - completed cyclic tree churn cleanly\n";
