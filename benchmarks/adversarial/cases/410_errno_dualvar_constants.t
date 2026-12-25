#!/usr/bin/env perl
# META: module=stdlib class=parity title=Errno constants and %! dualvar matching after failed syscalls
use strict;
use warnings;

use Errno qw(ENOENT EEXIST EACCES EINVAL :POSIX);
use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);

print "1..5\n";
print((ENOENT == 2 && EEXIST == 17 && EINVAL == 22) ? "ok 1 - Errno numeric constants\n" : "not ok 1\n");

my $ok = open(my $fh, "<", "$dir/definitely_missing_file_xyz");
print((!$ok && $!{ENOENT} && $! == ENOENT) ? "ok 2 - missing open sets \$!{ENOENT} and \$! == ENOENT\n" : "not ok 2\n");
print(!$!{EEXIST} ? "ok 3 - unrelated %! entry is false\n" : "not ok 3\n");

mkdir("$dir/dup") or die $!;
my $m2 = mkdir("$dir/dup");
print((!$m2 && $!{EEXIST}) ? "ok 4 - duplicate mkdir sets \$!{EEXIST}\n" : "not ok 4\n");
print(length("$!") > 0 ? "ok 5 - \$! stringifies to non-empty OS message\n" : "not ok 5\n");
