#!/usr/bin/env perl
# META: module=perlfunc_ext class=parity title=flock LOCK_SH, LOCK_EX, LOCK_NB, LOCK_UN cross-process contention
use strict;
use warnings;

use Fcntl qw(:flock);
use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);
my $path = "$dir/lockfile";
open my $fh1, ">", $path or die $!;
print $fh1 "lock\n";
close $fh1;

print "1..5\n";
open my $a, "+<", $path or die $!;
print(flock($a, LOCK_SH | LOCK_NB) ? "ok 1 - acquire LOCK_SH\n" : "not ok 1\n");

open my $b, "+<", $path or die $!;
print(flock($b, LOCK_SH | LOCK_NB) ? "ok 2 - second handle also acquires LOCK_SH\n" : "not ok 2\n");
flock($b, LOCK_UN);
flock($a, LOCK_UN);

print(flock($a, LOCK_EX | LOCK_NB) ? "ok 3 - acquire LOCK_EX\n" : "not ok 3\n");
print(!flock($b, LOCK_EX | LOCK_NB) ? "ok 4 - competing LOCK_EX|LOCK_NB fails while held\n" : "not ok 4\n");

flock($a, LOCK_UN);
print(flock($b, LOCK_EX | LOCK_NB) ? "ok 5 - LOCK_EX succeeds after LOCK_UN\n" : "not ok 5\n");
flock($b, LOCK_UN);
close $a;
close $b;
