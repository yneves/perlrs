#!/usr/bin/env perl
# META: module=gc class=parity title=delete, pop, shift, and splice trigger immediate DESTROY
use strict;
use warnings;

package Item;
our @dead;
sub new { bless { id => $_[1] }, $_[0] }
sub DESTROY { push @dead, $_[0]{id} }

package main;
print "1..5\n";

{
    my %h = ( a => Item->new("ha"), b => Item->new("hb") );
    delete $h{a};
    print +(join(",", @Item::dead) eq "ha" ? "ok 1" : "not ok 1"), " - hash delete destroyed ha immediately\n";

    my @arr = ( Item->new("a0"), Item->new("a1"), Item->new("a2"), Item->new("a3") );
    { my $p = pop @arr; }
    print +(join(",", @Item::dead) eq "ha,a3" ? "ok 2" : "not ok 2"), " - pop destroyed a3\n";

    { my $s = shift @arr; }
    print +(join(",", @Item::dead) eq "ha,a3,a0" ? "ok 3" : "not ok 3"), " - shift destroyed a0\n";

    { my @sp = splice(@arr, 0, 1); }
    print +(join(",", @Item::dead) eq "ha,a3,a0,a1" ? "ok 4" : "not ok 4"), " - splice destroyed a1\n";
}
print +(scalar(@Item::dead) == 6 ? "ok 5" : "not ok 5"), " - exiting container scope destroyed all 6 items\n";
