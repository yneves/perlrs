#!/usr/bin/env perl
# META: module=gc class=breaker title=Parent-child DOM tree with upward and sibling cycles
use strict;
use warnings;
use Scalar::Util qw(weaken);

print "1..4\n";

sub build_dom {
    my ($id) = @_;
    my $root = { tag => "div", id => $id, children => [], text => "T" x 256 };
    for my $c (1 .. 3) {
        my $child = { tag => "span", idx => $c, parent => $root, text => "C" x 128 };
        push @{ $root->{children} }, $child;
    }
    my $ch = $root->{children};
    for my $k (0 .. $#$ch) {
        $ch->[$k]{prev_sib} = $ch->[$k - 1] if $k > 0;
        $ch->[$k]{next_sib} = $ch->[$k + 1] if $k < $#$ch;
    }
    return $root;
}

my (@root_w, @leaf_w);
for my $i (1 .. 8_000) {
    my $dom = build_dom($i);
    if ($i <= 50) {
        my $wr = $dom;
        my $wl = $dom->{children}[2];
        weaken($wr);
        weaken($wl);
        push @root_w, $wr;
        push @leaf_w, $wl;
    }
}

my $dead_roots  = grep { !defined($_) } @root_w;
my $dead_leaves = grep { !defined($_) } @leaf_w;
my $sample = build_dom(999);

print +($dead_roots >= 40 ? "ok 1" : "not ok 1"), " - cyclic DOM roots reclaimed ($dead_roots/50)\n";
print +($dead_leaves >= 40 ? "ok 2" : "not ok 2"), " - cyclic DOM leaves reclaimed ($dead_leaves/50)\n";
print +($sample->{children}[1]{parent} == $sample ? "ok 3" : "not ok 3"), " - DOM parent back-link intact\n";
print +($sample->{children}[0]{next_sib}{next_sib}{idx} == 3 ? "ok 4" : "not ok 4"), " - DOM sibling chain intact\n";
