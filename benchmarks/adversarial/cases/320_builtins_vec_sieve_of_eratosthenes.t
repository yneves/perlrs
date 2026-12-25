#!/usr/bin/env perl
# META: module=builtins class=parity title=Sieve of Eratosthenes up to 10,000 using 1-bit vec() bitset
use strict;
use warnings;

print "1..4\n";

my $limit = 10_000;
my $comp  = "";
vec($comp, $limit, 1) = 0;

for (my $p = 2; $p * $p <= $limit; $p++) {
    next if vec($comp, $p, 1);
    for (my $m = $p * $p; $m <= $limit; $m += $p) {
        vec($comp, $m, 1) = 1;
    }
}

my @primes;
my $sum = 0;
for my $n (2 .. $limit) {
    if (!vec($comp, $n, 1)) {
        push @primes, $n;
        $sum += $n;
    }
}

print +(scalar(@primes) == 1229 ? "ok 1" : "not ok 1"), " - exact 1229 primes <= 10000 (" . scalar(@primes) . ")\n";
print +($primes[0] == 2 && $primes[-1] == 9973 ? "ok 2" : "not ok 2"), " - first prime 2 and last prime 9973\n";
print +($sum == 5736396 ? "ok 3" : "not ok 3"), " - prime sum == 5736396 ($sum)\n";
print +(length($comp) == 1251 ? "ok 4" : "not ok 4"), " - compact 1-bit bitset used only 1251 bytes\n";
