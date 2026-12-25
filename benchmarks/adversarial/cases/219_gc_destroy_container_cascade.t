#!/usr/bin/env perl
# META: module=gc class=parity title=Dropping outer container cascades DESTROY through nested objects
use strict;
use warnings;

package Leaf;
our $count = 0;
sub new { bless { id => $_[1] }, $_[0] }
sub DESTROY { $count++ }

package main;
print "1..4\n";

{
    my $bag = {
        arr => [ Leaf->new(1), Leaf->new(2), { deep => [ Leaf->new(3), Leaf->new(4) ] } ],
        one => Leaf->new(5),
    };
    print +($Leaf::count == 0 ? "ok 1" : "not ok 1"), " - all 5 leaves alive while container held\n";
    delete $bag->{one};
    print +($Leaf::count == 1 ? "ok 2" : "not ok 2"), " - deleting single key destroys 1 leaf immediately\n";
}
print +($Leaf::count == 5 ? "ok 3" : "not ok 3"), " - dropping container cascaded DESTROY to remaining 4 leaves\n";

sub drop_array_batch {
    my @list;
    for my $i (1 .. 10) {
        push @list, Leaf->new($i);
    }
}
drop_array_batch();
print +($Leaf::count == 15 ? "ok 4" : "not ok 4"), " - dropping array scope cascaded DESTROY to all 10 leaves\n";
