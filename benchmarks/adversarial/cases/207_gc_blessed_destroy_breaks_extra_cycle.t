#!/usr/bin/env perl
# META: module=gc class=breaker title=Blessed cycle DESTROY side-effect cleans external registry
use strict;
use warnings;

package TrackedConn;
our %active;
our $destroyed = 0;

sub new {
    my ($c, $id) = @_;
    $active{$id} = 1;
    my $self = bless { id => $id, pad => "C" x 256 }, $c;
    return $self;
}
sub DESTROY {
    my ($self) = @_;
    $destroyed++;
    delete $active{ $self->{id} };
}

package main;
print "1..4\n";

for my $i (1 .. 14_000) {
    my $c1 = TrackedConn->new("a_$i");
    my $c2 = TrackedConn->new("b_$i");
    $c1->{peer} = $c2;
    $c2->{peer} = $c1;
}

my $remaining = scalar(keys %TrackedConn::active);
print +($TrackedConn::destroyed >= 10_000 ? "ok 1" : "not ok 1"), " - cyclic connections invoked DESTROY ($TrackedConn::destroyed/28000)\n";
print +($remaining == 28_000 - $TrackedConn::destroyed ? "ok 2" : "not ok 2"), " - DESTROY accurately pruned registry (remaining=$remaining)\n";
print +($remaining < 18_000 ? "ok 3" : "not ok 3"), " - registry shrank significantly via GC\n";
print +($TrackedConn::destroyed <= 28_000 ? "ok 4" : "not ok 4"), " - zero double-DESTROY\n";
