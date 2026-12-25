#!/usr/bin/env perl
# META: module=stdlib class=parity title=Time::HiRes time, sleep, and usleep sub-second timing
use strict;
use warnings;

use Time::HiRes qw(time usleep sleep);

print "1..5\n";
my $t0 = time();
print($t0 > 1_600_000_000 ? "ok 1 - HiRes time() returns sub-second epoch float\n" : "not ok 1\n");

my $u0 = time();
usleep(30_000); # 30ms
my $dt = time() - $u0;
print($dt >= 0.020 && $dt < 0.45 ? "ok 2 - usleep(30000) measured by HiRes time()\n" : "not ok 2 - dt=$dt\n");

my $s0 = time();
sleep(0.025);
my $sdt = time() - $s0;
print($sdt >= 0.015 && $sdt < 0.45 ? "ok 3 - fractional HiRes sleep(0.025)\n" : "not ok 3 - sdt=$sdt\n");

my $t_mid = time();
usleep(10_000);
my $t_end = time();
print($t_end > $t_mid ? "ok 4 - sub-second HiRes clock strictly advances over 10ms\n" : "not ok 4\n");
print($t_end >= $t0 ? "ok 5 - wall clock non-decreasing\n" : "not ok 5\n");
