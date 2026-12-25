#!/usr/bin/env perl
# META: module=cli class=parity title=CLI -an and -ap default whitespace autosplit into @F
use strict;
use warnings;

use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);
my $f = "$dir/cols.txt";
open my $w, ">", $f or die $!;
print $w "  alpha   10  red\n\tbeta\t20\tblue  \n   \ngamma 30 green\n";
close $w;

print "1..4\n";
open my $fh1, "-|", $^X, "-ane", 'print "$F[0]=$F[1]\n" if @F', $f or die $!;
my $o1 = do { local $/; <$fh1> };
close $fh1;
print($o1 eq "alpha=10\nbeta=20\ngamma=30\n" ? "ok 1 - -an trims leading whitespace and splits into \@F\n" : "not ok 1 - [$o1]\n");

open my $fh2, "-|", $^X, "-ane", 'print scalar(@F), "\n"', $f or die $!;
my $o2 = do { local $/; <$fh2> };
close $fh2;
print($o2 eq "3\n3\n0\n3\n" ? "ok 2 - blank line yields 0 fields in \@F\n" : "not ok 2 - [$o2]\n");

open my $fh3, "-|", $^X, "-ape", '$_ = join("|", reverse @F) . "\n"', $f or die $!;
my $o3 = do { local $/; <$fh3> };
close $fh3;
print($o3 eq "red|10|alpha\nblue|20|beta\n\ngreen|30|gamma\n" ? "ok 3 - -ap transforms using \@F\n" : "not ok 3 - [$o3]\n");
print(($? >> 8) == 0 ? "ok 4 - exited 0\n" : "not ok 4\n");
