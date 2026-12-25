#!/usr/bin/env perl
# META: module=perlfunc_ext class=parity title=chmod batch return count, stat mode bitmasking, and error handling
use strict;
use warnings;

use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);
my ($a, $b) = ("$dir/c1", "$dir/c2");
for my $p ($a, $b) { open my $fh, ">", $p or die $!; close $fh; }

print "1..5\n";
my $n = chmod(0640, $a, $b, "$dir/nonexistent");
print($n == 2 ? "ok 1 - chmod returns 2 for 2 existing + 1 missing\n" : "not ok 1 - got $n\n");
print((((stat($a))[2] & 0777) == 0640) ? "ok 2 - file a mode 0640\n" : "not ok 2\n");
print((((stat($b))[2] & 0777) == 0640) ? "ok 3 - file b mode 0640\n" : "not ok 3\n");
chmod(0751, $a) or die $!;
print((((stat($a))[2] & 0777) == 0751) ? "ok 4 - file a updated to 0751\n" : "not ok 4\n");
chmod(0600, $a, $b) or die $!;
print((((stat($a))[2] & 0777) == 0600 && ((stat($b))[2] & 0777) == 0600) ? "ok 5 - restored 0600 cleanly\n" : "not ok 5\n");
