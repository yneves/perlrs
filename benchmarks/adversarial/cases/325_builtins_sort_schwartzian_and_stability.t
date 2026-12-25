#!/usr/bin/env perl
# META: module=builtins class=parity title=Schwartzian transform and merge-sort stability proof across 500 ties
use strict;
use warnings;

print "1..4\n";

my @files = qw(v1.10.2 v1.2.9 v2.0.0 v1.2.10 v0.9.1);
my @semver = map  { $_->[0] }
             sort { $a->[1] <=> $b->[1] || $a->[2] <=> $b->[2] || $a->[3] <=> $b->[3] }
             map  { [ $_, /^v(\d+)\.(\d+)\.(\d+)$/ ] } @files;
print +(join(",", @semver) eq "v0.9.1,v1.2.9,v1.2.10,v1.10.2,v2.0.0" ? "ok 1" : "not ok 1"), " - Schwartzian transform sorted semver strings\n";

# Stability test: 500 items with only 10 distinct keys (0..9)
my @items = map { { key => $_ % 10, seq => $_ } } 0 .. 499;
my @stable = sort { $a->{key} <=> $b->{key} } @items;

my $order_ok = 1;
my $tie_ok   = 1;
for my $i (1 .. $#stable) {
    $order_ok = 0 if $stable[$i]{key} < $stable[$i - 1]{key};
    if ($stable[$i]{key} == $stable[$i - 1]{key} && $stable[$i]{seq} <= $stable[$i - 1]{seq}) {
        $tie_ok = 0;
    }
}

print +(scalar(@stable) == 500 ? "ok 2" : "not ok 2"), " - preserved all 500 items\n";
print +($order_ok ? "ok 3" : "not ok 3"), " - primary keys non-decreasing\n";
print +($tie_ok ? "ok 4" : "not ok 4"), " - sort is strictly stable across all 50 ties per bucket\n";
