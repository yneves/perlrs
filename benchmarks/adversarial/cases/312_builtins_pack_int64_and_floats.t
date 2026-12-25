#!/usr/bin/env perl
# META: module=builtins class=parity title=pack/unpack 64-bit integers (q,Q) and IEEE-754 floats (f,d) with endianness
use strict;
use warnings;

print "1..5\n";

my $p64 = pack("q< q> Q< Q>", -9007199254740991, -42, 0x0123456789ABCDEF, 1_000_000_000_000);
my ($a, $b, $c, $d) = unpack("q< q> Q< Q>", $p64);
print +($a == -9007199254740991 && $b == -42 ? "ok 1" : "not ok 1"), " - signed 64-bit q< and q> roundtrip\n";
print +($c == 0x0123456789ABCDEF && $d == 1_000_000_000_000 ? "ok 2" : "not ok 2"), " - unsigned 64-bit Q< and Q> roundtrip\n";

my $qbe = unpack("H*", pack("Q>", 0x0102030405060708));
my $qle = unpack("H*", pack("Q<", 0x0102030405060708));
print +($qbe eq "0102030405060708" && $qle eq "0807060504030201" ? "ok 3" : "not ok 3"), " - 64-bit endian byte layout exact\n";

my $pf = pack("f< f>", 1.5, -2.25);
my ($f1, $f2) = unpack("f< f>", $pf);
print +($f1 == 1.5 && $f2 == -2.25 ? "ok 4" : "not ok 4"), " - IEEE-754 32-bit float f< and f> roundtrip\n";

my $pd = pack("d< d>", 3.141592653589793, -1e-12);
my ($d1, $d2) = unpack("d< d>", $pd);
print +(abs($d1 - 3.141592653589793) < 1e-15 && abs($d2 + 1e-12) < 1e-24 ? "ok 5" : "not ok 5"), " - IEEE-754 64-bit double d< and d> roundtrip\n";
