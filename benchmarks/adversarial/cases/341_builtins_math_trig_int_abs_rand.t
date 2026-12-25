#!/usr/bin/env perl
# META: module=builtins class=parity title=Math builtins int, abs, sqrt, exp, log, sin, cos, atan2, and seeded rand
use strict;
use warnings;

print "1..5\n";

print +(int(3.9) == 3 && int(-3.9) == -3 && abs(-42.5) == 42.5 ? "ok 1" : "not ok 1"), " - int truncates toward zero and abs works\n";
print +(abs(sqrt(2) * sqrt(2) - 2) < 1e-12 && abs(log(exp(3.5)) - 3.5) < 1e-12 ? "ok 2" : "not ok 2"), " - sqrt, exp, and log identities accurate\n";

my $pi = 4 * atan2(1, 1);
print +(abs($pi - 3.141592653589793) < 1e-12 ? "ok 3" : "not ok 3"), " - atan2 computes pi accurately\n";
print +(abs(sin($pi / 6) - 0.5) < 1e-12 && abs(cos($pi / 3) - 0.5) < 1e-12 ? "ok 4" : "not ok 4"), " - sin(pi/6) and cos(pi/3) both == 0.5\n";

srand(12345);
my @r1 = map { int(rand(1000)) } 1 .. 5;
srand(12345);
my @r2 = map { int(rand(1000)) } 1 .. 5;
print +(join(",", @r1) eq join(",", @r2) ? "ok 5" : "not ok 5"), " - srand(seed) produces deterministic rand() sequence\n";
