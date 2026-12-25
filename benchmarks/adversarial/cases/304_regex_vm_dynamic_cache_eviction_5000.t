#!/usr/bin/env perl
# META: module=regex_vm class=parity title=Dynamic regex cache eviction torture with 5000 unique patterns
use strict;
use warnings;

print "1..4\n";

my $hits = 0;
my $misses = 0;
for my $i (1 .. 5_000) {
    my $pat = "tok_${i}_(\\d+)";
    my $hay = "prefix tok_${i}_" . ($i * 2) . " suffix";
    if ($hay =~ /$pat/ && $1 == $i * 2) {
        $hits++;
    }
    if ("nope_0" !~ /$pat/) {
        $misses++;
    }
}

print +($hits == 5_000 ? "ok 1" : "not ok 1"), " - all 5000 unique dynamic patterns matched exact capture ($hits)\n";
print +($misses == 5_000 ? "ok 2" : "not ok 2"), " - all 5000 unique dynamic patterns rejected non-match ($misses)\n";

my $recheck = "tok_1_2";
print +($recheck =~ /tok_1_(\d+)/ && $1 == 2 ? "ok 3" : "not ok 3"), " - earliest pattern still works after cache churn\n";
print +("tok_5000_10000" =~ /tok_5000_(\d+)/ && $1 == 10000 ? "ok 4" : "not ok 4"), " - latest pattern works cleanly\n";
