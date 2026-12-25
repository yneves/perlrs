#!/usr/bin/env perl
# META: module=cli class=parity title=CLI -F custom string and regex delimiters implying -a autosplit
use strict;
use warnings;

use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);
my $f = "$dir/csv.txt";
open my $w, ">", $f or die $!;
print $w "root:x:0:0\ndaemon:x:1:1\n";
close $w;

print "1..4\n";
open my $fh1, "-|", $^X, "-F:", "-ane", 'print "$F[0]=$F[2]\n"', $f or die $!;
my $o1 = do { local $/; <$fh1> };
close $fh1;
print($o1 eq "root=0\ndaemon=1\n" ? "ok 1 - -F: splits colon-delimited fields\n" : "not ok 1 - [$o1]\n");

# -F alone implies -a
open my $fh2, "-|", $^X, "-F:", "-ne", 'print "$F[0]-$F[3]"', $f or die $!;
my $o2 = do { local $/; <$fh2> };
close $fh2;
print($o2 eq "root-0\ndaemon-1\n" ? "ok 2 - -F without explicit -a still populates \@F\n" : "not ok 2 - [$o2]\n");

my $f2 = "$dir/semi.txt";
open my $w2, ">", $f2 or die $!;
print $w2 "a,b;c,d\n";
close $w2;
open my $fh3, "-|", $^X, "-F/[,;]/", "-ane", 'print join("|", @F)', $f2 or die $!;
my $o3 = do { local $/; <$fh3> };
close $fh3;
print($o3 eq "a|b|c|d\n" ? "ok 3 - -F/[,;]/ regex delimiter splits both , and ;\n" : "not ok 3 - [$o3]\n");
print(($? >> 8) == 0 ? "ok 4 - exited 0\n" : "not ok 4\n");
