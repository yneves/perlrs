#!/usr/bin/env perl
# META: module=builtins class=parity title=splice insert, delete, replace, negative offsets, and context return values
use strict;
use warnings;

print "1..6\n";

my @a = (10, 20, 30, 40, 50);
my @rem = splice(@a, 1, 2, 21, 22, 23);
print +(join(",", @rem) eq "20,30" && join(",", @a) eq "10,21,22,23,40,50" ? "ok 1" : "not ok 1"), " - splice replace 2 with 3 elements exact\n";

my @ins = splice(@a, 2, 0, 99);
print +(scalar(@ins) == 0 && join(",", @a) eq "10,21,99,22,23,40,50" ? "ok 2" : "not ok 2"), " - zero-length splice inserts cleanly\n";

my @neg = splice(@a, -2, 1);
print +(join(",", @neg) eq "40" && join(",", @a) eq "10,21,99,22,23,50" ? "ok 3" : "not ok 3"), " - negative offset removes second-to-last element\n";

my @tail = splice(@a, 3);
print +(join(",", @tail) eq "22,23,50" && join(",", @a) eq "10,21,99" ? "ok 4" : "not ok 4"), " - 2-arg splice truncates from offset to end\n";

my $last_rem = scalar splice(@a, 0, 2);
print +($last_rem == 21 && join(",", @a) eq "99" ? "ok 5" : "not ok 5"), " - scalar-context splice returns last removed element\n";

my @all = splice(@a);
print +(join(",", @all) eq "99" && scalar(@a) == 0 ? "ok 6" : "not ok 6"), " - 1-arg splice empties array and returns contents\n";
