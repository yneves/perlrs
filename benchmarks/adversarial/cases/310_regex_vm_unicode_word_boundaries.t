#!/usr/bin/env perl
# META: module=regex_vm class=parity title=Unicode \w and \b word boundaries across scripts under /u vs /a
use strict;
use warnings;
use utf8;

print "1..4\n";

my $s = "café naïve résumé";
my @uwords = ($s =~ /\b(\w+)\b/gu);
print +(join("|", @uwords) eq "café|naïve|résumé" ? "ok 1" : "not ok 1"), " - /u \\w+ keeps accented words intact\n";

my @awords = ($s =~ /([A-Za-z]+)/g);
print +(join("|", @awords) eq "caf|na|ve|r|sum" ? "ok 2" : "not ok 2"), " - ASCII [A-Za-z]+ splits at accented non-ASCII chars\n";

my $grk = "αβγ, δεζ!";
my @gw = ($grk =~ /\b(\w+)\b/gu);
print +(join(",", @gw) eq "αβγ,δεζ" ? "ok 3" : "not ok 3"), " - /u \\b matches Greek word boundaries\n";

my $cyr = "мир труд";
print +($cyr =~ /\bтруд\b/u ? "ok 4" : "not ok 4"), " - /u \\b matches Cyrillic standalone word\n";
