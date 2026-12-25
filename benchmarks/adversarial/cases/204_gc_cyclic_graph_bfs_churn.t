#!/usr/bin/env perl
# META: module=gc class=breaker title=Variable-size cyclic adjacency-list graphs built and BFS-traversed
use strict;
use warnings;
use Scalar::Util qw(weaken);

print "1..4\n";

sub make_cycle_graph {
    my ($n) = @_;
    my @verts = map { { id => $_, adj => [] } } 0 .. $n - 1;
    for my $i (0 .. $n - 1) {
        push @{ $verts[$i]{adj} }, $verts[($i + 1) % $n];
        push @{ $verts[$i]{adj} }, $verts[($i + 2) % $n] if $n >= 4;
    }
    return $verts[0];
}

sub bfs_count {
    my ($start) = @_;
    my (%seen, @q);
    push @q, $start;
    while (@q) {
        my $cur = shift @q;
        next if $seen{$cur->{id}}++;
        push @q, @{ $cur->{adj} };
    }
    return scalar(keys %seen);
}

my @probes;
my $bfs_ok = 1;
for my $i (1 .. 7_000) {
    my $sz = 2 + ($i % 5);
    my $g = make_cycle_graph($sz);
    $bfs_ok = 0 if $i <= 20 && bfs_count($g) != $sz;
    if ($i <= 50) {
        my $w = $g;
        weaken($w);
        push @probes, $w;
    }
}

my $expired = grep { !defined($_) } @probes;
print +($bfs_ok ? "ok 1" : "not ok 1"), " - BFS visited exact vertex counts across sizes 2..6\n";
print +($expired >= 40 ? "ok 2" : "not ok 2"), " - variable-size cyclic graphs reclaimed ($expired/50)\n";
print +(bfs_count(make_cycle_graph(6)) == 6 ? "ok 3" : "not ok 3"), " - fresh 6-node graph BFS == 6\n";
print +(scalar(@probes) == 50 ? "ok 4" : "not ok 4"), " - tracked 50 graph probes\n";
