#!/usr/bin/env perl
# META: module=builtins class=parity title=pack/unpack bitstrings (b, B) and fixed strings (a, A, Z)
use strict;
use warnings;

print "1..5\n";

my $msb = pack("B8", "10110010");
my $lsb = pack("b8", "10110010");
print +(ord($msb) == 0b10110010 && unpack("B8", $msb) eq "10110010" ? "ok 1" : "not ok 1"), " - B8 MSB-first bitstring exact\n";
print +(ord($lsb) == 0b01001101 && unpack("b8", $lsb) eq "10110010" ? "ok 2" : "not ok 2"), " - b8 LSB-first bitstring exact\n";

my $pa = pack("a5", "hi");
print +(length($pa) == 5 && $pa eq "hi\0\0\0" && unpack("a5", $pa) eq "hi\0\0\0" ? "ok 3" : "not ok 3"), " - a5 null-pads and preserves nulls on unpack\n";

my $pA = pack("A5", "hi");
print +(length($pA) == 5 && $pA eq "hi   " && unpack("A5", $pA) eq "hi" ? "ok 4" : "not ok 4"), " - A5 space-pads and strips trailing spaces on unpack\n";

my $pZ = pack("Z6", "hi");
print +(length($pZ) == 6 && unpack("Z6", $pZ) eq "hi" && unpack("Z*", "abc\0def") eq "abc" ? "ok 5" : "not ok 5"), " - Z null-terminated C-string semantics exact\n";
