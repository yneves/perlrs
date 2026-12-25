#!/usr/bin/env perl
# META: module=perlfunc_ext class=parity title=gmtime across epoch 0, Y2K leap day, 2038 boundary, and scalar context
use strict;
use warnings;

print "1..6\n";
my @ep0 = gmtime(0);
print(($ep0[5] == 70 && $ep0[4] == 0 && $ep0[3] == 1 && $ep0[2] == 0 && $ep0[1] == 0 && $ep0[0] == 0 && $ep0[6] == 4)
    ? "ok 1 - epoch 0 is 1970-01-01 00:00:00 Thu\n" : "not ok 1\n");

my $s0 = gmtime(0);
print($s0 eq "Thu Jan  1 00:00:00 1970" ? "ok 2 - scalar gmtime(0) exact ctime format\n" : "not ok 2 - got [$s0]\n");

# 2000-02-29 12:34:56 UTC = 951827696
my @y2k = gmtime(951827696);
print(($y2k[5] == 100 && $y2k[4] == 1 && $y2k[3] == 29 && $y2k[2] == 12 && $y2k[1] == 34 && $y2k[0] == 56)
    ? "ok 3 - Y2K leap day 2000-02-29 12:34:56\n" : "not ok 3\n");

# 2038-01-19 03:14:07 UTC = 2147483647
my @y38 = gmtime(2147483647);
print(($y38[5] == 138 && $y38[4] == 0 && $y38[3] == 19 && $y38[2] == 3 && $y38[1] == 14 && $y38[0] == 7)
    ? "ok 4 - 2038 32-bit signed max boundary\n" : "not ok 4\n");

# Beyond 2038: 2040-01-01 00:00:00 UTC = 2208988800
my @y40 = gmtime(2208988800);
print(($y40[5] == 140 && $y40[4] == 0 && $y40[3] == 1 && $y40[2] == 0)
    ? "ok 5 - 64-bit post-2038 epoch 2040-01-01\n" : "not ok 5\n");

# Pre-1970 negative epoch: 1969-12-31 23:59:59 UTC = -1
my @neg = gmtime(-1);
print(($neg[5] == 69 && $neg[4] == 11 && $neg[3] == 31 && $neg[2] == 23 && $neg[1] == 59 && $neg[0] == 59)
    ? "ok 6 - negative epoch -1 is 1969-12-31 23:59:59\n" : "not ok 6\n");
