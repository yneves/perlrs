#!/usr/bin/env perl
# META: module=builtins class=parity title=sprintf widths, precisions, dynamic * width, flags, and integer bases
use strict;
use warnings;

print "1..6\n";

print +(sprintf("[%6d][%-6d][%06d]", 42, 42, 42) eq "[    42][42    ][000042]" ? "ok 1" : "not ok 1"), " - right, left, and zero padding exact\n";
print +(sprintf("[% +d][%+d][% d]", 7, 7, 7) eq "[+7][+7][ 7]" ? "ok 2" : "not ok 2"), " - sign and space flags exact\n";
print +(sprintf("%#x %#X %#o %#b", 255, 255, 64, 10) eq "0xff 0XFF 0100 0b1010" ? "ok 3" : "not ok 3"), " - alternate-form # prefixes for hex/oct/bin\n";
print +(sprintf("%*.*s", 8, 4, "abcdef") eq "    abcd" ? "ok 4" : "not ok 4"), " - dynamic * width and * precision exact\n";
print +(sprintf("%06d", -7) eq "-00007" ? "ok 5" : "not ok 5"), " - negative integer zero-padding puts sign before zeros\n";
print +(sprintf("%u", 4294967295) eq "4294967295" ? "ok 6" : "not ok 6"), " - unsigned %u handles 32-bit max\n";
