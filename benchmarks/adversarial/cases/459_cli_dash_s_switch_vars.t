#!/usr/bin/env perl
# META: module=cli class=parity title=CLI -s rudimentary switch parsing (-flag, -k=v, stopping at -- and arg)
use strict;
use warnings;

print "1..4\n";
open my $fh1, "-|", $^X, "-s", "-e", 'print "a=", ($a//0), " b=", ($b//""), " argv=", join(",", @ARGV), "\n"', "--", "-a", "-b=hello", "pos1", "-c" or die $!;
my $o1 = do { local $/; <$fh1> }; close $fh1;
print($o1 eq "a=1 b=hello argv=pos1,-c\n" ? "ok 1 - -s sets \$a=1, \$b=hello, stops at first non-switch\n" : "not ok 1 - [$o1]\n");

open my $fh2, "-|", $^X, "-s", "-e", 'print "x=", ($x//0), " argv=", join(",", @ARGV), "\n"', "--", "-x=99", "--", "-y=1" or die $!;
my $o2 = do { local $/; <$fh2> }; close $fh2;
print($o2 eq "x=99 argv=-y=1\n" ? "ok 2 - second -- terminates -s switch parsing\n" : "not ok 2 - [$o2]\n");

open my $fh3, "-|", $^X, "-s", "-e", 'print "k=", ($k//""), "\n"', "--", "-k=a=b=c" or die $!;
my $o3 = do { local $/; <$fh3> }; close $fh3;
print($o3 eq "k=a=b=c\n" ? "ok 3 - -s splits on first = only\n" : "not ok 3 - [$o3]\n");
print(($? >> 8) == 0 ? "ok 4 - exited 0\n" : "not ok 4\n");
