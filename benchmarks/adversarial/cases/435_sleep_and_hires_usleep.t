#!/usr/bin/env perl
# META: module=platform class=parity title=sleep(0) non-blocking and Time::HiRes::usleep timing accuracy
use strict;
use warnings;

use Time::HiRes qw(time usleep);

print "1..4\n";
my $t0 = time();
my $s0 = sleep(0);
print(defined($s0) && $s0 == 0 ? "ok 1 - sleep(0) returns 0 immediately\n" : "not ok 1\n");
print((time() - $t0) < 0.2 ? "ok 2 - sleep(0) did not stall\n" : "not ok 2\n");

my $t1 = time();
usleep(35_000);
my $dt = time() - $t1;
print($dt >= 0.025 ? "ok 3 - usleep(35000) waited >= 25ms\n" : "not ok 3 - dt=$dt\n");
print($dt < 0.45 ? "ok 4 - usleep(35000) finished < 450ms\n" : "not ok 4 - dt=$dt\n");
