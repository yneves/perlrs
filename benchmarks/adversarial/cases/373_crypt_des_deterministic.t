#!/usr/bin/env perl
# META: module=perlfunc_ext class=parity title=crypt DES salt preservation, determinism, and 8-char truncation
use strict;
use warnings;

print "1..5\n";
my $c1 = crypt("secret", "ab");
my $c2 = crypt("secret", "ab");
print(defined($c1) && length($c1) == 13 ? "ok 1 - DES crypt yields 13-char string\n" : "not ok 1\n");
print($c1 eq $c2 ? "ok 2 - crypt is deterministic\n" : "not ok 2\n");
print(substr($c1, 0, 2) eq "ab" ? "ok 3 - crypt preserves 2-char salt prefix\n" : "not ok 3\n");

my $c3 = crypt("secret", "cd");
print($c3 ne $c1 ? "ok 4 - different salt yields different hash\n" : "not ok 4\n");

my $t1 = crypt("12345678AAAA", "xy");
my $t2 = crypt("12345678BBBB", "xy");
print($t1 eq $t2 ? "ok 5 - classic DES truncates plaintext at 8 bytes\n" : "not ok 5\n");
