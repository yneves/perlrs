#!/usr/bin/env perl
# META: module=gc class=parity title=DESTROY fires for blessed HASH, ARRAY, SCALAR, and CODE refs
use strict;
use warnings;

package AnyRef;
our @kinds;
sub DESTROY { push @kinds, ref($_[0]) . ":" . (UNIVERSAL::isa($_[0], "AnyRef") ? "ok" : "bad") }

package main;
print "1..5\n";

{ my $h = bless { a => 1 }, "AnyRef"; }
print +(scalar(@AnyRef::kinds) == 1 ? "ok 1" : "not ok 1"), " - blessed HASH destroyed\n";

{ my $a = bless [ 1, 2 ], "AnyRef"; }
print +(scalar(@AnyRef::kinds) == 2 ? "ok 2" : "not ok 2"), " - blessed ARRAY destroyed\n";

{ my $x = 99; my $s = bless \$x, "AnyRef"; }
print +(scalar(@AnyRef::kinds) == 3 ? "ok 3" : "not ok 3"), " - blessed SCALAR destroyed\n";

{ my $cap = 42; my $c = bless sub { $cap }, "AnyRef"; }
print +(scalar(@AnyRef::kinds) == 4 ? "ok 4" : "not ok 4"), " - blessed CODE closure destroyed\n";

my $all_ok = grep { $_ eq "AnyRef:ok" } @AnyRef::kinds;
print +($all_ok == 4 ? "ok 5" : "not ok 5"), " - all 4 blessed reftypes dispatched DESTROY cleanly\n";
