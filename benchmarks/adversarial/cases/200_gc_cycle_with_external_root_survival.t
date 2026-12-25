#!/usr/bin/env perl
# META: module=gc class=breaker title=Zero premature collection: rooted cycles survive while dead cycles collect
use strict;
use warnings;
use Scalar::Util qw(weaken);

print "1..5\n";

my @live_roots;
my @live_probes;
my @dead_probes;

for my $i (1 .. 100) {
    my $a = { id => $i, kind => "live" };
    my $b = { id => $i, peer => $a };
    $a->{peer} = $b;
    push @live_roots, $a;
    my $w = $b;
    weaken($w);
    push @live_probes, $w;
}

for my $i (1 .. 18_000) {
    my $a = { id => $i, kind => "dead", pad => "D" x 256 };
    my $b = { id => $i, peer => $a };
    $a->{peer} = $b;
    if ($i <= 100) {
        my $w = $b;
        weaken($w);
        push @dead_probes, $w;
    }
}

my $live_ok  = grep { defined($_) && $_->{peer}{kind} eq "live" } @live_probes;
my $dead_exp = grep { !defined($_) } @dead_probes;
my $sum_ids  = 0;
$sum_ids += $_->{id} for @live_roots;

print +($live_ok == 100 ? "ok 1" : "not ok 1"), " - all 100 rooted cycles survived GC intact ($live_ok/100)\n";
print +($dead_exp >= 80 ? "ok 2" : "not ok 2"), " - dead cycles reclaimed aggressively ($dead_exp/100)\n";
print +($sum_ids == 5050 ? "ok 3" : "not ok 3"), " - rooted cycle payloads uncorrupted (sum=$sum_ids)\n";
print +(scalar(@live_roots) == 100 ? "ok 4" : "not ok 4"), " - root array length preserved\n";
print +($live_roots[99]{peer}{peer} == $live_roots[99] ? "ok 5" : "not ok 5"), " - cyclic topology preserved on rooted nodes\n";
