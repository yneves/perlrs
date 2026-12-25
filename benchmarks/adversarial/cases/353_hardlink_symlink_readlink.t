#!/usr/bin/env perl
# META: module=perlfunc_ext class=parity title=link hardlink inode/nlink sharing, symlink, dangling symlink, readlink
use strict;
use warnings;

use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);
my $orig = "$dir/orig.txt";
my $hard = "$dir/hard.txt";
my $sym  = "$dir/sym.txt";
my $dang = "$dir/dangling.txt";

open my $fh, ">", $orig or die $!;
print $fh "hardlink_payload";
close $fh;

print "1..7\n";
print(link($orig, $hard) ? "ok 1 - link creates hardlink\n" : "not ok 1\n");
my @s1 = stat($orig);
my @s2 = stat($hard);
print(($s1[1] == $s2[1] && $s1[3] >= 2) ? "ok 2 - shared inode and nlink >= 2\n" : "not ok 2\n");

unlink($orig) or die $!;
open my $rfh, "<", $hard or die $!;
my $body = do { local $/; <$rfh> };
close $rfh;
print($body eq "hardlink_payload" ? "ok 3 - hardlink survives unlink of original\n" : "not ok 3\n");

print(symlink("hard.txt", $sym) ? "ok 4 - symlink created\n" : "not ok 4\n");
print(readlink($sym) eq "hard.txt" ? "ok 5 - readlink returns exact target\n" : "not ok 5\n");
print(!defined(readlink($hard)) ? "ok 6 - readlink on regular file returns undef\n" : "not ok 6\n");

symlink("no_such_target_999", $dang) or die $!;
print((-l $dang && !-e $dang && readlink($dang) eq "no_such_target_999") ? "ok 7 - dangling symlink is -l, not -e, readlink works\n" : "not ok 7\n");
