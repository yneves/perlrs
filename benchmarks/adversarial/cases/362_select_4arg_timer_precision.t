#!/usr/bin/env perl
# META: module=perlfunc_ext class=parity title=4-arg select(undef,undef,undef,timeout) sub-second sleep precision
use strict;
use warnings;

use Time::HiRes qw(time);
print "1..4\n";
my $t0 = time();
my $r0 = select(undef, undef, undef, 0);
print($r0 == 0 ? "ok 1 - zero-timeout select returns 0\n" : "not ok 1\n");

my $t1 = time();
my $r1 = select(undef, undef, undef, 0.04);
my $dt = time() - $t1;
print($r1 == 0 ? "ok 2 - 40ms select returns 0\n" : "not ok 2\n");
print($dt >= 0.025 ? "ok 3 - slept at least 25ms\n" : "not ok 3 - dt=$dt\n");
print($dt < 0.45 ? "ok 4 - completed well under 450ms\n" : "not ok 4 - dt=$dt\n");
