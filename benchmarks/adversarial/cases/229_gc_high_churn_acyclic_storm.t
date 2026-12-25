#!/usr/bin/env perl
# META: module=gc class=parity title=High-churn 50,000 acyclic object/container allocation storm
use strict;
use warnings;

package Churn;
our $destroyed = 0;
sub new { bless { id => $_[1], arr => [ $_[1], $_[1] + 1 ] }, $_[0] }
sub DESTROY { $destroyed++ }

package main;
print "1..4\n";

sub run_churn {
    my $a = 0;
    for my $i (1 .. 50_000) {
        my $c = Churn->new($i);
        $a += ($c->{arr}[1] - $c->{arr}[0]);
    }
    return $a;
}
my $acc = run_churn();

print +($acc == 50_000 ? "ok 1" : "not ok 1"), " - 50000 iterations computed exact accumulator ($acc)\n";
print +($Churn::destroyed == 50_000 ? "ok 2" : "not ok 2"), " - exact 50000 DESTROY calls ($Churn::destroyed)\n";

{
    my $keep = Churn->new(999);
    print +($Churn::destroyed == 50_000 ? "ok 3" : "not ok 3"), " - live object not prematurely destroyed\n";
}
print +($Churn::destroyed == 50_001 ? "ok 4" : "not ok 4"), " - final object destroyed on scope exit\n";
