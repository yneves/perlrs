#!/usr/bin/env perl
# META: module=regex_vm class=parity title=split limit semantics: omitted, 0, positive N, and -1 trailing empties
use strict;
use warnings;

print "1..6\n";

my $s = "a,b,c,,,";
my @def  = split(/,/, $s);
my @zero = split(/,/, $s, 0);
my @neg  = split(/,/, $s, -1);
my @pos2 = split(/,/, $s, 2);
my @pos4 = split(/,/, $s, 4);

print +(scalar(@def) == 3 && join("|", @def) eq "a|b|c" ? "ok 1" : "not ok 1"), " - default split strips trailing empty fields\n";
print +(scalar(@zero) == 3 && join("|", @zero) eq "a|b|c" ? "ok 2" : "not ok 2"), " - limit 0 matches default trailing strip\n";
print +(scalar(@neg) == 6 && join("|", @neg) eq "a|b|c|||" ? "ok 3" : "not ok 3"), " - limit -1 preserves all 3 trailing empty fields\n";
print +(scalar(@pos2) == 2 && $pos2[1] eq "b,c,,," ? "ok 4" : "not ok 4"), " - limit 2 caps at 2 fields keeping remainder\n";
print +(scalar(@pos4) == 4 && $pos4[3] eq ",," ? "ok 5" : "not ok 5"), " - limit 4 preserves remaining commas in field 4\n";

my @lead = split(/,/, ",,a,,");
print +(scalar(@lead) == 3 && join("|", @lead) eq "||a" ? "ok 6" : "not ok 6"), " - leading empty fields preserved while trailing stripped\n";
