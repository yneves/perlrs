#!/usr/bin/env perl
# META: module=stdlib class=parity title=Tie::Array full lifecycle PUSH/POP/SHIFT/UNSHIFT/SPLICE/DELETE/CLEAR
use strict;
use warnings;

use Tie::Array;
{
    package MyArr;
    our @ISA = qw(Tie::StdArray);
}

print "1..6\n";
tie my @a, "MyArr";
push @a, 10, 20, 30, 40;
print(scalar(@a) == 4 && $a[2] == 30 ? "ok 1 - PUSH and FETCHSIZE/FETCH\n" : "not ok 1\n");

my $p = pop @a;
my $s = shift @a;
unshift @a, 5, 6;
print(($p == 40 && $s == 10 && join(",", @a) eq "5,6,20,30") ? "ok 2 - POP/SHIFT/UNSHIFT\n" : "not ok 2 - @a\n");

my @sp = splice(@a, 1, 2, 99, 100, 101);
print((join(",", @sp) eq "6,20" && join(",", @a) eq "5,99,100,101,30") ? "ok 3 - SPLICE return and replacement\n" : "not ok 3 - @a\n");

delete $a[2];
print((!exists($a[2]) && exists($a[3])) ? "ok 4 - DELETE and EXISTS\n" : "not ok 4\n");

$#a = 1;
print((scalar(@a) == 2 && join(",", @a) eq "5,99") ? "ok 5 - STORESIZE via \$#a\n" : "not ok 5\n");

@a = ();
print(scalar(@a) == 0 ? "ok 6 - CLEAR empties tied array\n" : "not ok 6\n");
