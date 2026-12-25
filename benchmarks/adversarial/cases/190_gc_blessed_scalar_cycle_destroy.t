#!/usr/bin/env perl
# META: module=gc class=breaker title=Blessed scalar-ref self-cycle DESTROY reclamation
use strict;
use warnings;

package ScalarBox;
our $destroyed = 0;
sub make_cycle {
    my ($class) = @_;
    my $inner;
    my $obj = bless \$inner, $class;
    $inner = $obj;
    return $obj;
}
sub DESTROY { $destroyed++ }

package main;
print "1..4\n";

my $keep = ScalarBox->make_cycle();
for my $i (1 .. 20_000) {
    my $tmp = ScalarBox->make_cycle();
}

print +($ScalarBox::destroyed >= 8_000 ? "ok 1" : "not ok 1"), " - blessed scalar-ref cycles destroyed ($ScalarBox::destroyed/20000)\n";
print +($ScalarBox::destroyed <= 20_000 ? "ok 2" : "not ok 2"), " - no double-destroy on scalar boxes\n";
print +(ref($keep) eq "ScalarBox" ? "ok 3" : "not ok 3"), " - live ScalarBox class preserved\n";
print +($$keep == $keep ? "ok 4" : "not ok 4"), " - live ScalarBox self-ref intact\n";
