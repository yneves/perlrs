#!/usr/bin/env perl
# META: module=builtins class=parity title=vec() 8-bit, 16-bit, 32-bit, and 64-bit big-endian widths and aliasing
use strict;
use warnings;

print "1..5\n";

my $v = "";
vec($v, 0, 8) = 0x12;
vec($v, 1, 8) = 0x34;
vec($v, 2, 8) = 0x56;
vec($v, 3, 8) = 0x78;

print +(vec($v, 0, 16) == 0x1234 && vec($v, 1, 16) == 0x5678 ? "ok 1" : "not ok 1"), " - 16-bit vec views 8-bit buffer in big-endian order\n";
print +(vec($v, 0, 32) == 0x12345678 ? "ok 2" : "not ok 2"), " - 32-bit vec views 4-byte buffer in big-endian order\n";

vec($v, 1, 32) = 0x9ABCDEF0;
print +(vec($v, 0, 64) == 0x123456789ABCDEF0 ? "ok 3" : "not ok 3"), " - 64-bit vec views two 32-bit halves in big-endian order\n";

vec($v, 1, 64) = 0x7EDCBA9876543210;
print +(vec($v, 1, 64) == 0x7EDCBA9876543210 && length($v) == 16 ? "ok 4" : "not ok 4"), " - 64-bit vec write/read exact at index 1\n";
print +(vec($v, 2, 32) == 0x7EDCBA98 && vec($v, 3, 32) == 0x76543210 ? "ok 5" : "not ok 5"), " - 32-bit sub-views of 64-bit slot exact\n";
