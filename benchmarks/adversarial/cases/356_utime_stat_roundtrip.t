#!/usr/bin/env perl
# META: module=perlfunc_ext class=parity title=utime multi-file count, stat slot 8/9 exactness, and undef touch
use strict;
use warnings;

use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);
my ($f1, $f2) = ("$dir/u1", "$dir/u2");
for my $f ($f1, $f2) {
    open my $fh, ">", $f or die $!;
    print $fh "x";
    close $fh;
}

print "1..5\n";
my $at = 1_600_000_000;
my $mt = 1_650_000_123;
my $cnt = utime($at, $mt, $f1, $f2, "$dir/missing");
print($cnt == 2 ? "ok 1 - utime returns count of updated files (2)\n" : "not ok 1 - got $cnt\n");
my @s1 = stat($f1);
my @s2 = stat($f2);
print(($s1[8] == $at && $s1[9] == $mt) ? "ok 2 - f1 atime/mtime exact match\n" : "not ok 2 - $s1[8]/$s1[9]\n");
print(($s2[8] == $at && $s2[9] == $mt) ? "ok 3 - f2 atime/mtime exact match\n" : "not ok 3\n");

my $now = time();
my $tcnt = utime(undef, undef, $f1);
my @s1_now = stat($f1);
print($tcnt == 1 ? "ok 4 - utime(undef, undef) returns 1\n" : "not ok 4\n");
print(abs($s1_now[9] - $now) <= 5 ? "ok 5 - utime(undef, undef) touched mtime to now\n" : "not ok 5\n");
