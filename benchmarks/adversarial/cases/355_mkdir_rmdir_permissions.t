#!/usr/bin/env perl
# META: module=perlfunc_ext class=parity title=mkdir with mode, nested dirs, rmdir non-empty refusal, and teardown
use strict;
use warnings;

use File::Temp qw(tempdir);
my $base = tempdir(CLEANUP => 1);
my $d1 = "$base/level1";
my $d2 = "$d1/level2";

print "1..6\n";
print(mkdir($d1, 0750) ? "ok 1 - mkdir with mode 0750 succeeds\n" : "not ok 1\n");
print(-d $d1 ? "ok 2 - directory exists\n" : "not ok 2\n");
print(mkdir($d2) ? "ok 3 - nested mkdir succeeds\n" : "not ok 3\n");
print(!rmdir($d1) && -d $d1 ? "ok 4 - rmdir refuses non-empty directory\n" : "not ok 4\n");
print(rmdir($d2) && !-e $d2 ? "ok 5 - rmdir removes empty child dir\n" : "not ok 5\n");
print(rmdir($d1) && !-e $d1 ? "ok 6 - rmdir removes now-empty parent dir\n" : "not ok 6\n");
