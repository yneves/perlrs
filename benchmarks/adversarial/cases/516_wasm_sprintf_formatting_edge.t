#!/usr/bin/env perl
# META: module=wasm class=parity title=WASM sprintf flags, dynamic * width/precision, bases, and positional args
use strict;
use warnings;

print "1..5\n";
print(sprintf("[%05d][%-5s][%+d]", 42, "hi", 7) eq "[00042][hi   ][+7]"
    ? "ok 1 - zero-pad, left-align, and plus flags\n" : "not ok 1\n");

print(sprintf("%#x %#X %#o %b", 255, 255, 64, 10) eq "0xff 0XFF 0100 1010"
    ? "ok 2 - alternate base prefixes and binary\n" : "not ok 2\n");

print(sprintf("%*.*f", 8, 2, 3.14159) eq "    3.14"
    ? "ok 3 - dynamic * width and precision\n" : "not ok 3\n");

print(sprintf("%2\$s=%1\$04d", 9, "val") eq "val=0009"
    ? "ok 4 - positional %n\$ arguments\n" : "not ok 4\n");

print(sprintf("%.2e %.2f", 1234.5, 3.14159) eq "1.23e+03 3.14"
    ? "ok 5 - scientific %e and fixed %f formatting\n" : "not ok 5\n");
