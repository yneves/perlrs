#!/usr/bin/env perl
# META: module=perlfunc_ext class=parity title=times() 4-tuple, getpgrp, getppid, getpriority, and $$ consistency
use strict;
use warnings;

print "1..5\n";
my @t = times();
print(@t == 4 && $t[0] >= 0 && $t[1] >= 0 && $t[2] >= 0 && $t[3] >= 0
    ? "ok 1 - times() returns 4 non-negative floats\n" : "not ok 1\n");

my $pg = getpgrp(0);
print(defined($pg) && $pg > 0 ? "ok 2 - getpgrp(0) returns positive pgid\n" : "not ok 2\n");

my $ppid = getppid();
print(defined($ppid) && $ppid > 0 && $ppid != $$ ? "ok 3 - getppid() positive and distinct from \$\$\n" : "not ok 3\n");

my $prio = getpriority(0, 0);
print(defined($prio) && $prio >= -20 && $prio <= 20 ? "ok 4 - getpriority(0,0) in valid nice range\n" : "not ok 4\n");

# Burn a tiny loop and confirm times() stays monotonic
my $s = 0; $s += $_ for 1..5000;
my @t2 = times();
print($t2[0] >= $t[0] && $s == 12502500 ? "ok 5 - user CPU time monotonic\n" : "not ok 5\n");
