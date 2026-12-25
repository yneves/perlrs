#!/usr/bin/env perl
# META: module=builtins class=parity title=chr, ord (ASCII+BMP+astral), hex, and oct (0x/0b/octal) conversions
use strict;
use warnings;
use utf8;

print "1..5\n";

print +(ord("A") == 65 && chr(65) eq "A" ? "ok 1" : "not ok 1"), " - ASCII ord/chr roundtrip\n";
print +(ord("Ω") == 0x03A9 && chr(0x03A9) eq "Ω" ? "ok 2" : "not ok 2"), " - BMP Greek ord/chr roundtrip\n";
print +(ord("🚀") == 0x1F680 && chr(0x1F680) eq "🚀" ? "ok 3" : "not ok 3"), " - astral plane U+1F680 ord/chr roundtrip\n";
print +(hex("ff") == 255 && hex("0xDEADBEEF") == 0xDEADBEEF && hex("0x10") == 16 ? "ok 4" : "not ok 4"), " - hex() parses bare and 0x-prefixed strings\n";
print +(oct("755") == 493 && oct("0x20") == 32 && oct("0b10110") == 22 ? "ok 5" : "not ok 5"), " - oct() handles octal, 0x hex, and 0b binary prefixes\n";
