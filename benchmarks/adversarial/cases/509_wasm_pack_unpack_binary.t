#!/usr/bin/env perl
# META: module=wasm class=parity title=WASM pack/unpack endianness (N/n/V/v), hex/bit, N/a* framing, BER w
use strict;
use warnings;

print "1..5\n";
my $be = pack("Nn", 0x12345678, 0xABCD);
my $le = pack("Vv", 0x12345678, 0xABCD);
print(unpack("H*", $be) eq "12345678abcd" ? "ok 1 - big-endian Nn pack\n" : "not ok 1\n");
print(unpack("H*", $le) eq "78563412cdab" ? "ok 2 - little-endian Vv pack\n" : "not ok 2\n");

my $framed = pack("N/a* N/a*", "hello", "wasm!");
my ($s1, $s2) = unpack("N/a* N/a*", $framed);
print($s1 eq "hello" && $s2 eq "wasm!" ? "ok 3 - length-prefixed N/a* round-trip\n" : "not ok 3\n");

my $bits = pack("B8", "10100101");
print(ord($bits) == 0xA5 && unpack("B8", $bits) eq "10100101" ? "ok 4 - bit-string B8 pack/unpack\n" : "not ok 4\n");

my $ber = pack("w*", 0, 127, 128, 16384, 1_000_000);
my @ub = unpack("w*", $ber);
print(join(",", @ub) eq "0,127,128,16384,1000000" ? "ok 5 - BER compressed integer w* round-trip\n" : "not ok 5\n");
