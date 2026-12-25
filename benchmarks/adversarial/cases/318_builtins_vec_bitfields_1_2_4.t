#!/usr/bin/env perl
# META: module=builtins class=parity title=vec() 1-bit, 2-bit, and 4-bit nibble packing and auto-growth
use strict;
use warnings;

print "1..5\n";

my $bits = "";
for my $i (0, 2, 5, 7, 12) {
    vec($bits, $i, 1) = 1;
}
my @set = grep { vec($bits, $_, 1) } 0 .. 15;
print +(join(",", @set) eq "0,2,5,7,12" && length($bits) == 2 ? "ok 1" : "not ok 1"), " - 1-bit vec sets exact bits and auto-grows to 2 bytes\n";

vec($bits, 5, 1) = 0;
print +(vec($bits, 5, 1) == 0 && vec($bits, 7, 1) == 1 ? "ok 2" : "not ok 2"), " - clearing bit 5 leaves neighboring bits intact\n";

my $twobit = "";
for my $i (0 .. 7) {
    vec($twobit, $i, 2) = $i % 4;
}
my @v2 = map { vec($twobit, $_, 2) } 0 .. 7;
print +(join(",", @v2) eq "0,1,2,3,0,1,2,3" && length($twobit) == 2 ? "ok 3" : "not ok 3"), " - 2-bit vec packs 4 values per byte\n";

my $nib = "";
for my $i (0 .. 15) {
    vec($nib, $i, 4) = 15 - $i;
}
my @v4 = map { vec($nib, $_, 4) } 0 .. 15;
print +(join(",", @v4) eq "15,14,13,12,11,10,9,8,7,6,5,4,3,2,1,0" ? "ok 4" : "not ok 4"), " - 4-bit nibble vec packs 16 nibbles accurately\n";
print +(vec($nib, 99, 4) == 0 && length($nib) == 8 ? "ok 5" : "not ok 5"), " - reading past end returns 0 without mutating length\n";
