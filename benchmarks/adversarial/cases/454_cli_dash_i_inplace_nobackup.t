#!/usr/bin/env perl
# META: module=cli class=parity title=CLI -i in-place editing of multiple files without creating backups
use strict;
use warnings;

use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);
my ($f1, $f2) = ("$dir/a.txt", "$dir/b.txt");
open my $w1, ">", $f1 or die $!; print $w1 "foo 1\nfoo 2\n"; close $w1;
open my $w2, ">", $f2 or die $!; print $w2 "foo 3\n"; close $w2;

my $rc = system($^X, "-i", "-pe", 's/foo/BAR/g', $f1, $f2);

open my $r1, "<", $f1 or die $!; my $c1 = do { local $/; <$r1> }; close $r1;
open my $r2, "<", $f2 or die $!; my $c2 = do { local $/; <$r2> }; close $r2;

opendir my $dh, $dir or die $!;
my @files = sort grep { $_ ne "." && $_ ne ".." } readdir($dh);
closedir $dh;

print "1..4\n";
print($rc == 0 ? "ok 1 - -i -pe exited 0\n" : "not ok 1\n");
print($c1 eq "BAR 1\nBAR 2\n" ? "ok 2 - file a.txt edited in place\n" : "not ok 2\n");
print($c2 eq "BAR 3\n" ? "ok 3 - file b.txt edited in place\n" : "not ok 3\n");
print(join(",", @files) eq "a.txt,b.txt" ? "ok 4 - no backup files left behind\n" : "not ok 4 - @files\n");
