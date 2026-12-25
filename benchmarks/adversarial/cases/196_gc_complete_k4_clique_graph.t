#!/usr/bin/env perl
# META: module=gc class=breaker title=Complete K4 clique dense 12-edge cycle reclamation
use strict;
use warnings;
use Scalar::Util qw(weaken);

print "1..4\n";

my @clique_probes;
for my $i (1 .. 6_000) {
    my @v = map { { id => $_, edges => [], pad => "K" x 128 } } 0 .. 3;
    for my $a (0 .. 3) {
        for my $b (0 .. 3) {
            push @{ $v[$a]{edges} }, $v[$b] if $a != $b;
        }
    }
    if ($i <= 40) {
        my @w = map { my $r = $_; weaken($r); $r } @v;
        push @clique_probes, \@w;
    }
}

my $dead_cliques = 0;
my $dead_verts   = 0;
for my $cl (@clique_probes) {
    my $d = grep { !defined($_) } @$cl;
    $dead_verts += $d;
    $dead_cliques++ if $d == 4;
}

print +($dead_cliques >= 30 ? "ok 1" : "not ok 1"), " - complete K4 cliques reclaimed ($dead_cliques/40)\n";
print +($dead_verts >= 120 ? "ok 2" : "not ok 2"), " - K4 vertices reclaimed ($dead_verts/160)\n";
print +(scalar(@clique_probes) == 40 ? "ok 3" : "not ok 3"), " - tracked 40 K4 cliques\n";
print +($dead_cliques * 4 <= $dead_verts ? "ok 4" : "not ok 4"), " - consistent vertex vs clique count\n";
