#!/usr/bin/env perl
# META: module=builtins class=parity title=crypt() deterministic salt hashing and password verification
use strict;
use warnings;

print "1..4\n";

my $h1 = crypt("s3cr3t", "ab");
my $h2 = crypt("s3cr3t", "ab");
my $h3 = crypt("s3cr3t", "cd");
my $h4 = crypt("wrong!", $h1);

print +(length($h1) == 13 ? "ok 1" : "not ok 1"), " - classic DES crypt returns 13-char hash\n";
print +($h1 eq $h2 && substr($h1, 0, 2) eq "ab" ? "ok 2" : "not ok 2"), " - crypt is deterministic and preserves 2-char salt prefix\n";
print +($h1 ne $h3 ? "ok 3" : "not ok 3"), " - different salt produces different hash\n";
print +(crypt("s3cr3t", $h1) eq $h1 && $h4 ne $h1 ? "ok 4" : "not ok 4"), " - password check matches correct secret and rejects wrong secret\n";
