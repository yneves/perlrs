#!/usr/bin/env perl
# META: module=cli class=parity title=CLI -i.bak in-place editing preserving original .bak backups
use strict;
use warnings;

use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);
my $f = "$dir/data.txt";
open my $w, ">", $f or die $!; print $w "alpha\nbeta\n"; close $w;

my $rc = system($^X, "-i.bak", "-pe", 'tr/a-z/A-Z/', $f);

open my $r1, "<", $f or die $!; my $new = do { local $/; <$r1> }; close $r1;
open my $r2, "<", "$f.bak" or die $!; my $old = do { local $/; <$r2> }; close $r2;

print "1..4\n";
print($rc == 0 ? "ok 1 - -i.bak exited 0\n" : "not ok 1\n");
print(-f "$f.bak" ? "ok 2 - data.txt.bak created\n" : "not ok 2\n");
print($new eq "ALPHA\nBETA\n" ? "ok 3 - target transformed in place\n" : "not ok 3\n");
print($old eq "alpha\nbeta\n" ? "ok 4 - .bak preserves untouched original\n" : "not ok 4\n");
