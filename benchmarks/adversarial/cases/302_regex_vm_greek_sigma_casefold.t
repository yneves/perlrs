#!/usr/bin/env perl
# META: module=regex_vm class=parity title=Greek sigma 3-way case folding under /i and s///gi
use strict;
use warnings;
use utf8;

print "1..4\n";

print +("Σ" =~ /σ/i && "Σ" =~ /ς/i ? "ok 1" : "not ok 1"), " - uppercase Sigma folds to both medial and final sigma\n";
print +("σ" =~ /ς/i && "ς" =~ /σ/i ? "ok 2" : "not ok 2"), " - medial sigma and final sigma fold to each other\n";
print +("ΟΔΥΣΣΕΥΣ" =~ /οδυσσευς/i ? "ok 3" : "not ok 3"), " - full Greek word folds medial and final sigma\n";

my $s = "Σ σ ς";
my $cnt = ($s =~ s/σ/S/gi);
print +($cnt == 3 && $s eq "S S S" ? "ok 4" : "not ok 4"), " - s///gi replaces all 3 sigma variants\n";
