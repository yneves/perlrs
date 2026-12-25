#!/usr/bin/env perl
# META: module=perlfunc_ext class=parity title=filetests -T and -B on ASCII, UTF-8, NUL-binary, and empty files
use strict;
use warnings;

use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);
my ($empty, $ascii, $bin, $utf8f) = map { "$dir/$_" } qw(empty ascii bin utf8);

open my $fh, ">", $empty or die $!; close $fh;
open $fh, ">", $ascii or die $!; print $fh "Hello world\nLine 2\tTab\n"; close $fh;
open $fh, ">:raw", $bin or die $!; print $fh "ABC\x00\x01\x02\xFF\xFE\x00XYZ"; close $fh;
open $fh, ">:raw", $utf8f or die $!; print $fh "caf\xC3\xA9 plain text\n"; close $fh;

print "1..6\n";
print((-T $empty) ? "ok 1 - empty file satisfies -T\n" : "not ok 1\n");
print((-z $empty) ? "ok 2 - empty file is -z\n" : "not ok 2\n");
print((-T $ascii && !-B $ascii) ? "ok 3 - ASCII file is -T and not -B\n" : "not ok 3\n");
print((-B $bin && !-T $bin) ? "ok 4 - NUL-containing file is -B and not -T\n" : "not ok 4\n");
print((-T $utf8f) ? "ok 5 - mostly-ASCII UTF-8 file is -T\n" : "not ok 5\n");
print((!-T "$dir/missing" && !-B "$dir/missing") ? "ok 6 - missing file is neither -T nor -B\n" : "not ok 6\n");
