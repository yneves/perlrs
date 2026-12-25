#!/usr/bin/env perl
# META: module=perlfunc_ext class=parity title=stacked filetests chaining across files, directories, symlinks, missing
use strict;
use warnings;

use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);
my $f = "$dir/nonempty.txt";
my $z = "$dir/zero.txt";
my $l = "$dir/sym.txt";
open my $fh, ">", $f or die $!; print $fh "abcdef"; close $fh;
open $fh, ">", $z or die $!; close $fh;
symlink($f, $l) or die $!;

print "1..6\n";
print((-e -f -r -w $f) ? "ok 1 - stacked -e -f -r -w on regular file\n" : "not ok 1\n");
print((-s -f $f == 6) ? "ok 2 - stacked -s -f returns size 6\n" : "not ok 2\n");
print((-f -z $z) ? "ok 3 - stacked -f -z on zero-byte file\n" : "not ok 3\n");
print((-e -d -r -x $dir) ? "ok 4 - stacked -e -d -r -x on directory\n" : "not ok 4\n");
print((-l $l && -e $l) ? "ok 5 - symlink is both -l and -e\n" : "not ok 5\n");
print((!(-e -f "$dir/nope")) ? "ok 6 - stacked -e -f false on nonexistent path\n" : "not ok 6\n");
