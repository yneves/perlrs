#!/usr/bin/env perl
# META: module=gc class=breaker title=Inherited DESTROY via @ISA on cyclic subclass objects
use strict;
use warnings;

package BaseNode;
our $base_destroyed = 0;
sub new { bless { id => $_[1], buf => "B" x 256 }, $_[0] }
sub DESTROY { $base_destroyed++ }

package ChildNode;
our @ISA = ('BaseNode');

package GrandChildNode;
our @ISA = ('ChildNode');

package main;
print "1..4\n";

for my $i (1 .. 14_000) {
    my $c = ChildNode->new($i);
    my $g = GrandChildNode->new($i);
    $c->{child}  = $g;
    $g->{parent} = $c;
}

my $probe = GrandChildNode->new(42);
print +($BaseNode::base_destroyed >= 10_000 ? "ok 1" : "not ok 1"), " - inherited BaseNode::DESTROY ran ($BaseNode::base_destroyed/28000)\n";
print +($BaseNode::base_destroyed <= 28_000 ? "ok 2" : "not ok 2"), " - destruction count within bounds\n";
print +($probe->isa("BaseNode") ? "ok 3" : "not ok 3"), " - GrandChildNode isa BaseNode\n";
print +($probe->{id} == 42 ? "ok 4" : "not ok 4"), " - live subclass instance intact\n";
