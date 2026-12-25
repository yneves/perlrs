#!/usr/bin/env perl
# META: module=gc class=breaker title=Blessed array-ref mutual cycle DESTROY reclamation
use strict;
use warnings;

package ArrNode;
our $destroyed = 0;
sub new { bless [ $_[1], "A" x 256, undef ], $_[0] }
sub DESTROY { $destroyed++ }

package main;
print "1..4\n";

my $live = ArrNode->new(0);
$live->[2] = $live;

for my $i (1 .. 16_000) {
    my $a = ArrNode->new($i);
    my $b = ArrNode->new(-$i);
    $a->[2] = $b;
    $b->[2] = $a;
}

print +($ArrNode::destroyed >= 12_000 ? "ok 1" : "not ok 1"), " - blessed array cycles reclaimed ($ArrNode::destroyed/32000)\n";
print +($ArrNode::destroyed <= 32_000 ? "ok 2" : "not ok 2"), " - destruction count bounded by allocations\n";
print +($live->[0] == 0 ? "ok 3" : "not ok 3"), " - live blessed array node preserved\n";
print +($live->[2] == $live ? "ok 4" : "not ok 4"), " - live blessed array self-link intact\n";
