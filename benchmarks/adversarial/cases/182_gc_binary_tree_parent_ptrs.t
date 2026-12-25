#!/usr/bin/env perl
# META: module=gc class=breaker title=Depth-3 binary tree with parent back-pointers reclamation
use strict;
use warnings;
use Scalar::Util qw(weaken);

print "1..4\n";

sub make_tree {
    my ($depth, $parent, $val) = @_;
    my $n = { val => $val, parent => $parent, pad => "N" x 128 };
    if ($depth > 1) {
        $n->{left}  = make_tree($depth - 1, $n, $val * 2);
        $n->{right} = make_tree($depth - 1, $n, $val * 2 + 1);
    }
    return $n;
}

my (@roots, @deep_leaves);
for my $i (1 .. 5_000) {
    my $t = make_tree(3, undef, 1);
    if ($i <= 40) {
        my $wr = $t;
        my $wl = $t->{right}{right};
        weaken($wr);
        weaken($wl);
        push @roots, $wr;
        push @deep_leaves, $wl;
    }
}

my $dr = grep { !defined($_) } @roots;
my $dl = grep { !defined($_) } @deep_leaves;
my $check = make_tree(3, undef, 1);

print +($dr >= 30 ? "ok 1" : "not ok 1"), " - cyclic binary tree roots reclaimed ($dr/40)\n";
print +($dl >= 30 ? "ok 2" : "not ok 2"), " - cyclic binary tree leaves reclaimed ($dl/40)\n";
print +($check->{right}{right}{val} == 7 ? "ok 3" : "not ok 3"), " - rightmost leaf value == 7\n";
print +($check->{left}{right}{parent}{parent} == $check ? "ok 4" : "not ok 4"), " - grandparent traversal matches root\n";
