#!/usr/bin/env perl
# META: module=perlfunc_ext class=parity title=stat, lstat, and filetests across regular files and symlinks
use strict;
use warnings;

use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);
my $file = "$dir/target.txt";
my $link = "$dir/sym.txt";
open my $fh, ">", $file or die "open: $!";
print $fh "hello_stat_cache_12345";
close $fh;
symlink($file, $link) or die "symlink: $!";

print "1..8\n";
my @st = stat($file);
print(@st == 13 && $st[7] == 22 ? "ok 1 - stat 13 fields and exact size\n" : "not ok 1\n");
print((-e $file && -f $file && !-d $file && -s $file == 22) ? "ok 2 - filetests reflect regular file and size\n" : "not ok 2\n");
print((!-z $file) ? "ok 3 - non-empty file not -z\n" : "not ok 3\n");

my @lst = lstat($link);
print(@lst == 13 ? "ok 4 - lstat returns 13 fields on symlink\n" : "not ok 4\n");
print((-l $link) ? "ok 5 - symlink reports -l true\n" : "not ok 5\n");
print(($lst[1] != $st[1]) ? "ok 6 - lstat inode distinct from target inode\n" : "not ok 6\n");

my @st_thru = stat($link);
print(($st_thru[1] == $st[1] && $st_thru[7] == 22) ? "ok 7 - stat follows symlink to same inode and size\n" : "not ok 7\n");
print((-e $link && -f $link && -s $link == 22) ? "ok 8 - stat-based filetests follow symlink\n" : "not ok 8\n");
