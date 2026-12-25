#!/usr/bin/env perl
# META: module=cli class=parity title=CLI -n implicit while(<>) loop with BEGIN/END, $. and multi-file ARGV
use strict;
use warnings;

use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);
open my $f1, ">", "$dir/f1.txt" or die $!; print $f1 "10\n20\n"; close $f1;
open my $f2, ">", "$dir/f2.txt" or die $!; print $f2 "30\n40\n"; close $f2;

open my $fh, "-|", $^X, "-ne", 'BEGIN { $s = 0 } $s += $_; END { print "$s:$.\n" }', "$dir/f1.txt", "$dir/f2.txt" or die $!;
my $out = do { local $/; <$fh> };
close $fh;

print "1..4\n";
print(($? >> 8) == 0 ? "ok 1 - -n exited 0\n" : "not ok 1\n");
print($out eq "100:4\n" ? "ok 2 - summed 4 lines across 2 files (100:4)\n" : "not ok 2 - got [$out]\n");

open my $fh2, "-|", $^X, "-ne", 'print "$ARGV:$_"' , "$dir/f1.txt", "$dir/f2.txt" or die $!;
my @lines = <$fh2>;
close $fh2;
print(@lines == 4 ? "ok 3 - printed 4 lines\n" : "not ok 3\n");
print($lines[0] =~ /f1\.txt:10\n$/ && $lines[3] =~ /f2\.txt:40\n$/ ? "ok 4 - \$ARGV tracks current file\n" : "not ok 4\n");
