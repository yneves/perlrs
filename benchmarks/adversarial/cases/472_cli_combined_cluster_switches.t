#!/usr/bin/env perl
# META: module=cli class=parity title=clustered switches -wlnaF, and -0777 -pe combinations
use strict;
use warnings;

use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);
my $f = "$dir/items.csv";
open my $w, ">", $f or die $!;
print $w "apple,3,10\nbanana,5,20\n";
close $w;

print "1..4\n";
open my $fh1, "-|", $^X, "-wlnaF,", "-e", 'print "$F[0]:" . ($F[1] * $F[2])', $f or die $!;
my $o1 = do { local $/; <$fh1> }; close $fh1;
print($o1 eq "apple:30\nbanana:100\n" ? "ok 1 - -wlnaF, cluster splits, chomps, and prints ORS\n" : "not ok 1 - [$o1]\n");

open my $fh2, "-|", $^X, "-0777", "-pe", 's/\n/|/g', $f or die $!;
my $o2 = do { local $/; <$fh2> }; close $fh2;
print($o2 eq "apple,3,10|banana,5,20|" ? "ok 2 - -0777 -pe transforms whole file at once\n" : "not ok 2 - [$o2]\n");

open my $fh3, "-|", $^X, "-lpe", '$_ = uc($_)', $f or die $!;
my $o3 = do { local $/; <$fh3> }; close $fh3;
print($o3 eq "APPLE,3,10\nBANANA,5,20\n" ? "ok 3 - -lpe cluster uppercases lines cleanly\n" : "not ok 3\n");
print(($? >> 8) == 0 ? "ok 4 - exited 0\n" : "not ok 4\n");
