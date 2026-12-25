#!/usr/bin/env perl
# META: module=security class=parity title=multi-MB string doubling/slicing and 100k array splice/reverse lifecycle
use strict;
use warnings;

print "1..5\n";
my $s = "ABCD";
$s .= $s for 1..18; # 4 * 2^18 = 1,048,576 bytes (1 MB)
print(length($s) == 1_048_576 ? "ok 1 - doubled string to exact 1 MB\n" : "not ok 1\n");
my $mid = substr($s, 524_288, 8);
print($mid eq "ABCDABCD" ? "ok 2 - mid-string slice exact\n" : "not ok 2\n");
$s = "";

my @a = (1..100_000);
print(@a == 100_000 && $a[-1] == 100_000 ? "ok 3 - built 100k array\n" : "not ok 3\n");
my @removed = splice(@a, 25_000, 50_000);
print(@removed == 50_000 && @a == 50_000 ? "ok 4 - spliced 50k elements cleanly\n" : "not ok 4\n");
@a = reverse @a;
print($a[0] == 100_000 && $a[-1] == 1 ? "ok 5 - reversed remaining 50k array\n" : "not ok 5\n");
