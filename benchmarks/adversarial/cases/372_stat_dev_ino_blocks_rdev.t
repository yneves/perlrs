#!/usr/bin/env perl
# META: module=perlfunc_ext class=parity title=full 13-element stat tuple invariants across file, hardlink, and dir
use strict;
use warnings;

use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);
my $f1 = "$dir/f1.dat";
my $f2 = "$dir/f2.dat";
open my $fh, ">", $f1 or die $!;
print $fh ("X" x 4096);
close $fh;
link($f1, $f2) or die $!;

print "1..6\n";
my @s1 = stat($f1);
my @s2 = stat($f2);
my @sd = stat($dir);

print(@s1 == 13 && @sd == 13 ? "ok 1 - stat returns 13 elements for file and dir\n" : "not ok 1\n");
print(($s1[0] == $s2[0] && $s1[1] == $s2[1]) ? "ok 2 - hardlinks share dev and ino\n" : "not ok 2\n");
print(($s1[1] != $sd[1]) ? "ok 3 - file and dir have distinct inodes\n" : "not ok 3\n");
print(($s1[3] == 2 && $s2[3] == 2) ? "ok 4 - hardlink nlink == 2\n" : "not ok 4\n");
print(($s1[7] == 4096 && $s1[11] > 0) ? "ok 5 - size == 4096 and blksize > 0\n" : "not ok 5\n");
print(($s1[4] >= 0 && $s1[8] > 0 && $s1[9] > 0 && $s1[10] > 0) ? "ok 6 - uid and timestamps populated\n" : "not ok 6\n");
