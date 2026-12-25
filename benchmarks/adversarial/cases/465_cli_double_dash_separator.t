#!/usr/bin/env perl
# META: module=cli class=parity title=CLI -- stops switch parsing so dash-prefixed args pass verbatim into @ARGV
use strict;
use warnings;

use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);
my $sc = "$dir/show.pl";
open my $w, ">", $sc or die $!;
print $w 'print join("|", @ARGV), "\n";' . "\n";
close $w;

print "1..4\n";
open my $fh1, "-|", $^X, "-e", 'print join("|", @ARGV), "\n"', "--", "-e", "-v", "-w", "--help" or die $!;
my $o1 = do { local $/; <$fh1> }; close $fh1;
print($o1 eq "-e|-v|-w|--help\n" ? "ok 1 - -e ... -- passes switches verbatim to \@ARGV\n" : "not ok 1 - [$o1]\n");

open my $fh2, "-|", $^X, "--", $sc, "-a", "--foo", "-e" or die $!;
my $o2 = do { local $/; <$fh2> }; close $fh2;
print($o2 eq "-a|--foo|-e\n" ? "ok 2 - -- before script path works\n" : "not ok 2 - [$o2]\n");

open my $fh3, "-|", $^X, $sc, "--", "-z" or die $!;
my $o3 = do { local $/; <$fh3> }; close $fh3;
print($o3 eq "--|-z\n" ? "ok 3 - -- after script name is preserved in \@ARGV\n" : "not ok 3 - [$o3]\n");
print(($? >> 8) == 0 ? "ok 4 - exited 0\n" : "not ok 4\n");
