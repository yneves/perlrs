#!/usr/bin/env perl
# META: module=gc class=breaker title=5-node directed ring cycle reclamation
use strict;
use warnings;
use Scalar::Util qw(weaken);

print "1..4\n";

my @ring_probes;
for my $i (1 .. 8_000) {
    my @nodes = map { { idx => $_, gen => $i, pad => "R" x 256 } } 0 .. 4;
    for my $k (0 .. 4) {
        $nodes[$k]->{next} = $nodes[($k + 1) % 5];
    }
    if ($i <= 40) {
        my @ws;
        for my $n (@nodes) {
            my $w = $n;
            weaken($w);
            push @ws, $w;
        }
        push @ring_probes, \@ws;
    }
}

my $fully_dead = 0;
my $total_dead_nodes = 0;
for my $ws (@ring_probes) {
    my $dead = grep { !defined($_) } @$ws;
    $total_dead_nodes += $dead;
    $fully_dead++ if $dead == 5;
}

print +($fully_dead >= 30 ? "ok 1" : "not ok 1"), " - complete 5-node rings reclaimed ($fully_dead/40)\n";
print +($total_dead_nodes >= 150 ? "ok 2" : "not ok 2"), " - individual ring nodes reclaimed ($total_dead_nodes/200)\n";
print +(scalar(@ring_probes) == 40 ? "ok 3" : "not ok 3"), " - probe set tracked 40 rings\n";
print +($fully_dead * 5 <= $total_dead_nodes ? "ok 4" : "not ok 4"), " - consistent node vs ring tally\n";
