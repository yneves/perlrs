#!/usr/bin/env perl
# META: module=stdlib class=parity title=List::Util reduce, first, sum, sum0, min, max, minstr, maxstr
use strict;
use warnings;

use List::Util qw(reduce first sum sum0 min max minstr maxstr);

print "1..6\n";
print(sum(1..10) == 55 && !defined(sum()) && sum0() == 0 ? "ok 1 - sum and sum0 empty handling\n" : "not ok 1\n");
print(min(9, -3, 42, 0) == -3 && max(9, -3, 42, 0) == 42 ? "ok 2 - min and max\n" : "not ok 2\n");
print(minstr("pear", "apple", "zebra") eq "apple" && maxstr("pear", "apple", "zebra") eq "zebra"
    ? "ok 3 - minstr and maxstr\n" : "not ok 3\n");

my $f = first { $_ > 10 && $_ % 2 == 0 } (3, 7, 11, 14, 20);
print($f == 14 ? "ok 4 - first short-circuits on first match\n" : "not ok 4\n");

my $fact = reduce { $a * $b } (1..6);
print($fact == 720 ? "ok 5 - reduce computes 6! = 720\n" : "not ok 5\n");

my $single = reduce { $a + $b } (99);
print($single == 99 && !defined(reduce { $a + $b }) ? "ok 6 - reduce 1-element and empty edge cases\n" : "not ok 6\n");
