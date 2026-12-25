#!/usr/bin/env perl
# META: module=gc class=parity title=Deterministic LIFO DESTROY order across nested lexical scopes
use strict;
use warnings;

package Guard;
our @order;
sub new { bless { tag => $_[1] }, $_[0] }
sub DESTROY { push @order, $_[0]{tag} }

package main;
print "1..4\n";

{
    my $g1 = Guard->new("outer");
    {
        my $g2 = Guard->new("middle");
        {
            my $g3 = Guard->new("inner");
        }
        print +(join(",", @Guard::order) eq "inner" ? "ok 1" : "not ok 1"), " - inner destroyed first\n";
    }
    print +(join(",", @Guard::order) eq "inner,middle" ? "ok 2" : "not ok 2"), " - middle destroyed second\n";
}
print +(join(",", @Guard::order) eq "inner,middle,outer" ? "ok 3" : "not ok 3"), " - outer destroyed third (strict LIFO)\n";
print +(scalar(@Guard::order) == 3 ? "ok 4" : "not ok 4"), " - exact 3 DESTROY calls\n";
