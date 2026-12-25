#!/usr/bin/env perl
# META: module=cli class=parity title=$0 matches script filename or -e and $^X points to executable
use strict;
use warnings;

use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);
my $sc = "$dir/whoami.pl";
open my $w, ">", $sc or die $!;
print $w 'print "$0|$^X\n";' . "\n";
close $w;

print "1..4\n";
open my $fh1, "-|", $^X, "-e", 'print "$0\n"' or die $!;
my $o1 = do { local $/; <$fh1> }; close $fh1;
print($o1 eq "-e\n" ? "ok 1 - \$0 is '-e' for -e execution\n" : "not ok 1 - [$o1]\n");

open my $fh2, "-|", $^X, $sc or die $!;
my $o2 = do { local $/; <$fh2> }; close $fh2;
chomp($o2 //= "");
my ($d0, $dx) = split /\|/, $o2, 2;
print($d0 eq $sc ? "ok 2 - \$0 matches executed script path\n" : "not ok 2 - got [$d0]\n");
print(defined($dx) && length($dx) > 0 ? "ok 3 - \$^X non-empty in child\n" : "not ok 3\n");
print(defined($^X) && length($^X) > 0 ? "ok 4 - \$^X populated in parent process\n" : "not ok 4\n");
