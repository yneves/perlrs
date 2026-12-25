#!/usr/bin/env perl
# META: module=cli class=parity title=CLI -p implicit print loop with s///, tr///, and next skipping lines
use strict;
use warnings;

use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);
my $f = "$dir/in.txt";
open my $w, ">", $f or die $!;
print $w "apple\n#comment\nbanana\ncherry\n";
close $w;

print "1..4\n";
open my $fh1, "-|", $^X, "-pe", 'tr/a-z/A-Z/', $f or die $!;
my $o1 = do { local $/; <$fh1> };
close $fh1;
print($o1 eq "APPLE\n#COMMENT\nBANANA\nCHERRY\n" ? "ok 1 - -p tr/// uppercased all lines\n" : "not ok 1\n");

open my $fh2, "-|", $^X, "-pe", 'if (/^#/) { $_ = ""; next } s/^/ITEM:/', $f or die $!;
my $o2 = do { local $/; <$fh2> };
close $fh2;
print($o2 eq "ITEM:apple\nITEM:banana\nITEM:cherry\n" ? "ok 2 - clearing \$_ with next skips comment output\n" : "not ok 2 - [$o2]\n");

open my $fh3, "-|", $^X, "-pe", 'BEGIN { print "HDR\n" } END { print "FTR\n" }', $f or die $!;
my $o3 = do { local $/; <$fh3> };
close $fh3;
print($o3 =~ /^HDR\napple\n.*cherry\nFTR\n$/s ? "ok 3 - BEGIN and END wrap -p output\n" : "not ok 3\n");
print(($? >> 8) == 0 ? "ok 4 - -p exited 0\n" : "not ok 4\n");
