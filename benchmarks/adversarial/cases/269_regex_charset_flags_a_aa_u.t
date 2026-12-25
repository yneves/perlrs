#!/usr/bin/env perl
# META: module=regex_engine class=parity title=Character-set modifiers /a, /aa, and /u on Unicode folding
use strict;
use warnings;
use utf8;

print "1..5\n";

my $arabic_digit = "\x{0665}"; # Arabic-Indic digit 5
print +($arabic_digit =~ /^\d$/u ? "ok 1" : "not ok 1"), " - /u matches Unicode digit with \\d\n";
print +("7" =~ /^\d$/a ? "ok 2" : "not ok 2"), " - /a matches ASCII digit\n";

my $long_s = "\x{017f}"; # Latin small letter long s
print +($long_s =~ /^s$/iu ? "ok 3" : "not ok 3"), " - /iu folds long-s to ASCII s\n";
print +($long_s !~ /^s$/iaa ? "ok 4" : "not ok 4"), " - /iaa forbids ASCII/non-ASCII cross-folding for long-s\n";

my $kelvin = "\x{212a}"; # Kelvin sign
print +($kelvin =~ /^k$/iu && $kelvin !~ /^k$/iaa ? "ok 5" : "not ok 5"), " - /iu folds Kelvin sign to k while /iaa blocks it\n";
