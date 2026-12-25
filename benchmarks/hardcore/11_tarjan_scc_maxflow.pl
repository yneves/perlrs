#!/usr/bin/env perl
use strict;
use warnings;

# Hardcore 11: Graph Algorithms Pack — Tarjan Strongly Connected Components +
# Edmonds-Karp Max-Flow (BFS Augmenting Paths) on deterministic directed networks.

my $SEED = 0xCAFEBABE;
sub rng {
    $SEED = ($SEED * 1664525 + 1013904223) & 0xFFFFFFFF;
    return $SEED;
}

# 1. Tarjan's SCC on a 600-node, 2400-edge directed graph (repeated 10 rounds)
sub tarjan_scc {
    my ($n, $adj) = @_;
    my @index   = (-1) x $n;
    my @lowlink = (0)  x $n;
    my @onstack = (0)  x $n;
    my @stack;
    my $cur_idx = 0;
    my @sccs;

    # Iterative Tarjan to avoid deep call stacks while staying 100% faithful
    for my $start (0..$n-1) {
        next if $index[$start] != -1;
        my @call = ([$start, 0]);
        $index[$start] = $lowlink[$start] = $cur_idx++;
        push @stack, $start;
        $onstack[$start] = 1;

        while (@call) {
            my $top = $call[-1];
            my ($v, $ei) = @$top;
            my $nbrs = $adj->[$v];
            if ($ei < @$nbrs) {
                $top->[1] = $ei + 1;
                my $w = $nbrs->[$ei];
                if ($index[$w] == -1) {
                    $index[$w] = $lowlink[$w] = $cur_idx++;
                    push @stack, $w;
                    $onstack[$w] = 1;
                    push @call, [$w, 0];
                } elsif ($onstack[$w]) {
                    $lowlink[$v] = $index[$w] if $index[$w] < $lowlink[$v];
                }
            } else {
                pop @call;
                if (@call) {
                    my $p = $call[-1][0];
                    $lowlink[$p] = $lowlink[$v] if $lowlink[$v] < $lowlink[$p];
                }
                if ($lowlink[$v] == $index[$v]) {
                    my $sz = 0;
                    while (1) {
                        my $w = pop @stack;
                        $onstack[$w] = 0;
                        $sz++;
                        last if $w == $v;
                    }
                    push @sccs, $sz;
                }
            }
        }
    }
    return \@sccs;
}

# 2. Edmonds-Karp Max-Flow on 80-node layered flow networks (12 instances)
sub edmonds_karp {
    my ($n, $cap, $s, $t) = @_;
    my $flow = 0;
    while (1) {
        my @parent = (-1) x $n;
        $parent[$s] = -2;
        my @q = ([$s, 1_000_000_000]);
        my $qh = 0;
        my $pushed = 0;
        while ($qh < @q) {
            my ($u, $f) = @{$q[$qh++]};
            my $row = $cap->[$u];
            for my $v (0..$n-1) {
                if ($parent[$v] == -1 && $row->[$v] > 0) {
                    $parent[$v] = $u;
                    my $nf = $row->[$v] < $f ? $row->[$v] : $f;
                    if ($v == $t) {
                        $pushed = $nf;
                        last;
                    }
                    push @q, [$v, $nf];
                }
            }
            last if $pushed > 0;
        }
        last if $pushed == 0;
        $flow += $pushed;
        my $cur = $t;
        while ($cur != $s) {
            my $prev = $parent[$cur];
            $cap->[$prev][$cur] -= $pushed;
            $cap->[$cur][$prev] += $pushed;
            $cur = $prev;
        }
    }
    return $flow;
}

my ($scc_total, $max_scc_sum) = (0, 0);
for my $round (1..10) {
    my $N = 600;
    my @adj = map { [] } 0..$N-1;
    for (1..1500) {
        my $u = rng() % $N;
        my $v = rng() % $N;
        push @{$adj[$u]}, $v;
    }
    my $sccs = tarjan_scc($N, \@adj);
    $scc_total += scalar(@$sccs);
    my $mx = 0;
    for my $sz (@$sccs) { $mx = $sz if $sz > $mx; }
    $max_scc_sum += $mx;
}

my $flow_sum = 0;
for my $inst (1..12) {
    my $FN = 80;
    my @cap = map { [(0) x $FN] } 0..$FN-1;
    for my $u (0..$FN-2) {
        for (1..6) {
            my $v = $u + 1 + (rng() % ($FN - 1 - $u));
            $cap[$u][$v] += 1 + (rng() % 25);
        }
    }
    $flow_sum += edmonds_karp($FN, \@cap, 0, $FN - 1);
}

print "tarjan_sccs=$scc_total max_scc_sum=$max_scc_sum edmonds_karp_flow_sum=$flow_sum\n";
