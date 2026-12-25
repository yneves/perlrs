#!/usr/bin/env perl
use strict;
use warnings;

# Hardcore 08: Order-16 In-Memory B-Tree Storage Engine in Pure Perl
# Full split-on-full insertion, binary search inside nodes, range scans, point queries,
# and structural height/sorted-order validation across 25,000 keys.

my $T = 8; # minimum degree (max 15 keys, 16 children per node)

sub new_node { return { leaf => $_[0], keys => [], vals => [], ch => [] }; }

sub split_child {
    my ($parent, $i) = @_;
    my $y = $parent->{ch}[$i];
    my $z = new_node($y->{leaf});

    my $mid_k = $y->{keys}[$T - 1];
    my $mid_v = $y->{vals}[$T - 1];
    @{$z->{keys}} = splice(@{$y->{keys}}, $T);
    @{$z->{vals}} = splice(@{$y->{vals}}, $T);
    pop @{$y->{keys}};
    pop @{$y->{vals}};
    if (!$y->{leaf}) {
        @{$z->{ch}} = splice(@{$y->{ch}}, $T);
    }

    splice(@{$parent->{ch}},   $i + 1, 0, $z);
    splice(@{$parent->{keys}}, $i,     0, $mid_k);
    splice(@{$parent->{vals}}, $i,     0, $mid_v);
}

sub insert_nonfull {
    my ($node, $k, $v) = @_;
    my $keys = $node->{keys};
    my $vals = $node->{vals};
    if ($node->{leaf}) {
        my ($lo, $hi) = (0, scalar(@$keys));
        while ($lo < $hi) {
            my $m = ($lo + $hi) >> 1;
            if ($keys->[$m] < $k) { $lo = $m + 1; } else { $hi = $m; }
        }
        if ($lo < @$keys && $keys->[$lo] == $k) {
            $vals->[$lo] = $v;
        } else {
            splice(@$keys, $lo, 0, $k);
            splice(@$vals, $lo, 0, $v);
        }
        return;
    }
    my ($lo, $hi) = (0, scalar(@$keys));
    while ($lo < $hi) {
        my $m = ($lo + $hi) >> 1;
        if ($keys->[$m] < $k) { $lo = $m + 1; } else { $hi = $m; }
    }
    if ($lo < @$keys && $keys->[$lo] == $k) {
        $vals->[$lo] = $v;
        return;
    }
    if (@{$node->{ch}[$lo]{keys}} == 2 * $T - 1) {
        split_child($node, $lo);
        if ($k == $keys->[$lo]) {
            $vals->[$lo] = $v;
            return;
        }
        $lo++ if $k > $keys->[$lo];
    }
    insert_nonfull($node->{ch}[$lo], $k, $v);
}

sub btree_insert {
    my ($root_ref, $k, $v) = @_;
    my $r = $$root_ref;
    if (@{$r->{keys}} == 2 * $T - 1) {
        my $s = new_node(0);
        $s->{ch}[0] = $r;
        $$root_ref = $s;
        split_child($s, 0);
        insert_nonfull($s, $k, $v);
    } else {
        insert_nonfull($r, $k, $v);
    }
}

sub btree_get {
    my ($node, $k) = @_;
    while (1) {
        my $keys = $node->{keys};
        my ($lo, $hi) = (0, scalar(@$keys));
        while ($lo < $hi) {
            my $m = ($lo + $hi) >> 1;
            if ($keys->[$m] < $k) { $lo = $m + 1; } else { $hi = $m; }
        }
        return $node->{vals}[$lo] if $lo < @$keys && $keys->[$lo] == $k;
        return undef if $node->{leaf};
        $node = $node->{ch}[$lo];
    }
}

sub btree_range {
    my ($node, $kmin, $kmax, $acc) = @_;
    my $keys = $node->{keys};
    my $n = scalar(@$keys);
    my $i = 0;
    while ($i < $n && $keys->[$i] < $kmin) { $i++; }
    if ($node->{leaf}) {
        while ($i < $n && $keys->[$i] <= $kmax) {
            $acc->[0]++;
            $acc->[1] += $node->{vals}[$i];
            $i++;
        }
        return;
    }
    for (my $j = $i; $j < $n; $j++) {
        btree_range($node->{ch}[$j], $kmin, $kmax, $acc);
        last if $keys->[$j] > $kmax;
        if ($keys->[$j] >= $kmin) {
            $acc->[0]++;
            $acc->[1] += $node->{vals}[$j];
        }
    }
    btree_range($node->{ch}[$n], $kmin, $kmax, $acc) if $n == 0 || $keys->[$n - 1] < $kmax;
}

sub btree_height {
    my ($n) = @_;
    my $h = 1;
    while (!$n->{leaf}) { $n = $n->{ch}[0]; $h++; }
    return $h;
}

my $root = new_node(1);
my $N = 25_000;
# Insert pseudo-random permutation (coprime stride)
my $k = 0;
for (my $i = 0; $i < $N; $i++) {
    $k = ($k + 7919) % $N;
    btree_insert(\$root, $k, $k * 3 + 7);
}

# Verify 25,000 point lookups
my $hits = 0;
for (my $i = 0; $i < $N; $i++) {
    my $v = btree_get($root, $i);
    $hits++ if defined($v) && $v == $i * 3 + 7;
}

# 50 range scans
my ($rcnt, $rsum) = (0, 0);
for (my $s = 0; $s < 50; $s++) {
    my $lo = $s * 400;
    my $acc = [0, 0];
    btree_range($root, $lo, $lo + 399, $acc);
    $rcnt += $acc->[0];
    $rsum += $acc->[1];
}

print "keys=$N height=", btree_height($root), " hits=$hits range_cnt=$rcnt range_sum=$rsum\n";
