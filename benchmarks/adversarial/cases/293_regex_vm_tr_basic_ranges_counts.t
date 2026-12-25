#!/usr/bin/env perl
# META: module=regex_vm class=parity title=tr/// and y/// ranges, ROT13, and count-only transliteration
use strict;
use warnings;

print "1..5\n";

my $s = "Hello, Perl 5!";
my $rot = $s;
$rot =~ tr/A-Za-z/N-ZA-Mn-za-m/;
print +($rot eq "Uryyb, Crey 5!" ? "ok 1" : "not ok 1"), " - ROT13 via tr/// ranges\n";

$rot =~ y/A-Za-z/N-ZA-Mn-za-m/;
print +($rot eq $s ? "ok 2" : "not ok 2"), " - y/// synonym reverses ROT13\n";

my $vowels = ($s =~ tr/aeiouAEIOU//);
print +($vowels == 3 && $s eq "Hello, Perl 5!" ? "ok 3" : "not ok 3"), " - count-only tr/// returns count without modifying string\n";

my $digits = "a1b22c333";
my $cnt = ($digits =~ tr/0-9/X/);
print +($cnt == 6 && $digits eq "aXbXXcXXX" ? "ok 4" : "not ok 4"), " - shorter replacement list replicates final char\n";

my $rev = "abcde";
$rev =~ tr/abcde/edcba/;
print +($rev eq "edcba" ? "ok 5" : "not ok 5"), " - explicit reverse mapping in tr///\n";
