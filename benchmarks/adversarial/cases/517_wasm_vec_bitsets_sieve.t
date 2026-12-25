#!/usr/bin/env perl
# META: module=wasm class=parity title=WASM vec() 1-bit Sieve of Eratosthenes, multi-width bitfields, bitwise ops
use strict;
use warnings;

# 1-bit Sieve of Eratosthenes up to 5000 using vec()
my $limit = 5000;
my $comp = "";
vec($comp, $limit, 1) = 0;
for (my $p = 2; $p * $p <= $limit; $p++) {
    next if vec($comp, $p, 1);
    for (my $m = $p * $p; $m <= $limit; $m += $p) {
        vec($comp, $m, 1) = 1;
    }
}
my ($count, $last_prime) = (0, 0);
for my $n (2 .. $limit) {
    if (!vec($comp, $n, 1)) {
        $count++;
        $last_prime = $n;
    }
}

print "1..5\n";
print($count == 669 ? "ok 1 - pi(5000) == 669 primes via vec() 1-bit sieve\n" : "not ok 1 - count=$count\n");
print($last_prime == 4999 ? "ok 2 - largest prime <= 5000 is 4999\n" : "not ok 2 - last=$last_prime\n");

# 4-bit nibbles
my $nib = "";
vec($nib, $_, 4) = $_ for 0..15;
my @got_nib = map { vec($nib, $_, 4) } 0..15;
print(join(",", @got_nib) eq join(",", 0..15) ? "ok 3 - 4-bit nibble vec() array\n" : "not ok 3\n");

# 16-bit and 32-bit big-endian vec
my $w = "";
vec($w, 0, 16) = 0x1234;
vec($w, 1, 16) = 0x5678;
print(vec($w, 0, 32) == 0x12345678 ? "ok 4 - two 16-bit vec slots alias 32-bit big-endian word\n" : "not ok 4\n");

# Bitwise string ops on bitsets
my $ba = ""; vec($ba, $_, 1) = 1 for (0, 2, 4, 6);
my $bb = ""; vec($bb, $_, 1) = 1 for (2, 4, 7);
my $inter = $ba & $bb;
my @bits = grep { vec($inter, $_, 1) } 0..7;
print(join(",", @bits) eq "2,4" ? "ok 5 - bitwise & intersection on vec bitsets\n" : "not ok 5\n");
