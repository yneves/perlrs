#!/usr/bin/env perl
# META: module=builtins class=parity title=index and rindex with offsets, overlapping hits, empty needle, and UTF-8
use strict;
use warnings;
use utf8;

print "1..6\n";

my $s = "ababa_ababa";
print +(index($s, "aba") == 0 && index($s, "aba", 1) == 2 ? "ok 1" : "not ok 1"), " - index finds overlapping occurrences with offset\n";
print +(rindex($s, "aba") == 8 && rindex($s, "aba", 7) == 6 ? "ok 2" : "not ok 2"), " - rindex searches right-to-left with upper bound\n";
print +(index($s, "zzz") == -1 && rindex($s, "zzz") == -1 ? "ok 3" : "not ok 3"), " - missing needle returns -1\n";
print +(index($s, "", 4) == 4 && rindex($s, "", 4) == 4 ? "ok 4" : "not ok 4"), " - empty needle matches at clamped offset\n";

my @hits;
my $pos = -1;
while (($pos = index("aaaa", "aa", $pos + 1)) != -1) {
    push @hits, $pos;
}
print +(join(",", @hits) eq "0,1,2" ? "ok 5" : "not ok 5"), " - repeated index loop finds all 3 overlapping matches\n";

my $u = "東京と京都と東京";
print +(index($u, "東京") == 0 && rindex($u, "東京") == 6 && index($u, "京都") == 3 ? "ok 6" : "not ok 6"), " - UTF-8 index and rindex return character offsets\n";
