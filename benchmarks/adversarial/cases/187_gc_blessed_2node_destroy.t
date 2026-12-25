#!/usr/bin/env perl
# META: module=gc class=breaker title=Blessed 2-node mutual cycle across two distinct classes
use strict;
use warnings;

package LeftPeer;
our $destroyed = 0;
sub new { bless { id => $_[1], buf => "L" x 256 }, $_[0] }
sub DESTROY { $destroyed++ }

package RightPeer;
our $destroyed = 0;
sub new { bless { id => $_[1], buf => "R" x 256 }, $_[0] }
sub DESTROY { $destroyed++ }

package main;
print "1..4\n";

for my $i (1 .. 15_000) {
    my $l = LeftPeer->new($i);
    my $r = RightPeer->new($i);
    $l->{peer} = $r;
    $r->{peer} = $l;
}

print +($LeftPeer::destroyed >= 6_000 ? "ok 1" : "not ok 1"), " - LeftPeer DESTROY ran ($LeftPeer::destroyed/15000)\n";
print +($RightPeer::destroyed >= 6_000 ? "ok 2" : "not ok 2"), " - RightPeer DESTROY ran ($RightPeer::destroyed/15000)\n";
my $diff = abs($LeftPeer::destroyed - $RightPeer::destroyed);
print +($diff <= 500 ? "ok 3" : "not ok 3"), " - balanced peer destruction (diff=$diff)\n";
print +($LeftPeer::destroyed <= 15_000 && $RightPeer::destroyed <= 15_000 ? "ok 4" : "not ok 4"), " - zero double-free in peer cycle\n";
