#!/usr/bin/env perl
# META: module=stdlib class=parity title=List::Util any, all, none, uniq, uniqnum, and shuffle permutation
use strict;
use warnings;

use List::Util qw(any all none uniq uniqnum shuffle);

print "1..6\n";
print((any { $_ > 5 } (1, 3, 7)) && !(any { $_ > 10 } (1, 3, 7)) ? "ok 1 - any predicate\n" : "not ok 1\n");
print((all { $_ % 2 == 0 } (2, 4, 6)) && !(all { $_ % 2 == 0 } (2, 3, 6)) ? "ok 2 - all predicate\n" : "not ok 2\n");
print((none { $_ < 0 } (0, 1, 2)) && !(none { $_ < 0 } (0, -1, 2)) ? "ok 3 - none predicate\n" : "not ok 3\n");

my @u = uniq("b", "a", "b", "c", "a", "d");
print(join(",", @u) eq "b,a,c,d" ? "ok 4 - uniq preserves first-seen order\n" : "not ok 4 - @u\n");

my @un = uniqnum(1, "1.0", 2, "02", 3);
print(join(",", @un) eq "1,2,3" ? "ok 5 - uniqnum deduplicates numerically equal strings\n" : "not ok 5 - @un\n");

my @orig = (1..20);
my @shuf = shuffle(@orig);
print(scalar(@shuf) == 20 && join(",", sort { $a <=> $b } @shuf) eq join(",", @orig)
    ? "ok 6 - shuffle returns exact permutation of 20 items\n" : "not ok 6\n");
