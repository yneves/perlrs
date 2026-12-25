#!/usr/bin/env perl
# META: module=platform class=parity title=qx// and backticks scalar vs list context and $? exit status decoding
use strict;
use warnings;

print "1..5\n";
my $s = qx("$^X" -e "print qq{line1\nline2\n}");
print($s eq "line1\nline2\n" && $? == 0 ? "ok 1 - scalar qx captures full output and exit 0\n" : "not ok 1\n");

my @lines = `"$^X" -e "print qq{a\nb\nc\n}"`;
print(@lines == 3 && $lines[0] eq "a\n" && $lines[2] eq "c\n" ? "ok 2 - list backticks splits into lines\n" : "not ok 2\n");

my $e42 = qx("$^X" -e "print 'err'; exit 42");
print(($e42 eq "err" && ($? >> 8) == 42) ? "ok 3 - exit 42 decoded via \$? >> 8\n" : "not ok 3 - rc=" . ($? >> 8) . "\n");

my $empty = qx("$^X" -e "exit 0");
print(defined($empty) && $empty eq "" && $? == 0 ? "ok 4 - empty stdout returns empty string\n" : "not ok 4\n");

my $e1 = qx("$^X" -e "exit 1");
print(($? >> 8) == 1 ? "ok 5 - exit 1 decoded accurately\n" : "not ok 5\n");
