#!/usr/bin/env perl
# META: module=builtins class=parity title=pack/unpack BER compressed integers (w) and hex strings (h, H)
use strict;
use warnings;

print "1..5\n";

my @nums = (0, 1, 127, 128, 16383, 16384, 2097151, 2097152, 1_000_000_000);
my $ber  = pack("w*", @nums);
my @dec  = unpack("w*", $ber);
print +(join(",", @dec) eq join(",", @nums) ? "ok 1" : "not ok 1"), " - BER w* roundtrip across 1-to-5 byte boundaries\n";

print +(length(pack("w", 127)) == 1 && length(pack("w", 128)) == 2 && length(pack("w", 16384)) == 3 ? "ok 2" : "not ok 2"), " - BER encoded byte lengths exact\n";

my $bin_H = pack("H*", "deadbeef01");
print +(unpack("H*", $bin_H) eq "deadbeef01" && length($bin_H) == 5 ? "ok 3" : "not ok 3"), " - H* high-nybble-first hex roundtrip\n";

my $bin_h = pack("h*", "1234abcd");
print +(unpack("h*", $bin_h) eq "1234abcd" && unpack("H*", $bin_h) eq "2143badc" ? "ok 4" : "not ok 4"), " - h* low-nybble-first swaps nybbles vs H*\n";

my $odd = pack("H3", "abc");
print +(unpack("H4", $odd) eq "abc0" && unpack("H3", $odd) eq "abc" ? "ok 5" : "not ok 5"), " - odd-length H3 zero-pads trailing nybble\n";
