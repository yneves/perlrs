#!/usr/bin/env perl
# META: module=perlfunc_ext class=parity title=localtime respects dynamic %ENV TZ switching across UTC, NY, Tokyo
use strict;
use warnings;

print "1..5\n";
my $t = 1704067200; # 2024-01-01 00:00:00 UTC

local $ENV{TZ} = "UTC";
my @utc = localtime($t);
print(($utc[5] == 124 && $utc[4] == 0 && $utc[3] == 1 && $utc[2] == 0)
    ? "ok 1 - TZ=UTC gives 2024-01-01 00:00\n" : "not ok 1 - $utc[5]/$utc[4]/$utc[3] $utc[2]\n");

$ENV{TZ} = "America/New_York";
my @ny = localtime($t);
print(($ny[5] == 123 && $ny[4] == 11 && $ny[3] == 31 && $ny[2] == 19)
    ? "ok 2 - TZ=America/New_York gives 2023-12-31 19:00 EST\n" : "not ok 2 - $ny[5]/$ny[4]/$ny[3] $ny[2]\n");

$ENV{TZ} = "Asia/Tokyo";
my @jp = localtime($t);
print(($jp[5] == 124 && $jp[4] == 0 && $jp[3] == 1 && $jp[2] == 9)
    ? "ok 3 - TZ=Asia/Tokyo gives 2024-01-01 09:00 JST\n" : "not ok 3 - $jp[5]/$jp[4]/$jp[3] $jp[2]\n");

# Summer DST check: 2024-07-01 12:00:00 UTC = 1719835200 -> NY EDT is 08:00 (UTC-4)
$ENV{TZ} = "America/New_York";
my @ny_sum = localtime(1719835200);
print(($ny_sum[2] == 8 && $ny_sum[8] == 1)
    ? "ok 4 - TZ=America/New_York summer DST hour=8 isdst=1\n" : "not ok 4 - h=$ny_sum[2] dst=$ny_sum[8]\n");

$ENV{TZ} = "UTC";
my $s_utc = localtime($t);
print($s_utc eq "Mon Jan  1 00:00:00 2024"
    ? "ok 5 - scalar localtime matches UTC ctime string\n" : "not ok 5 - got [$s_utc]\n");
