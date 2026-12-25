#!/usr/bin/env perl
# META: module=stdlib class=parity title=Hash::Util API exports and hash manipulation safety
use strict;
use warnings;

use Hash::Util qw(lock_keys unlock_keys lock_hash unlock_hash);

print "1..5\n";
my %h = (a => 1, b => 2);
lock_keys(%h);
$h{a} = 10;
print($h{a} == 10 && $h{b} == 2 ? "ok 1 - existing keys mutable under lock_keys\n" : "not ok 1\n");

unlock_keys(%h);
$h{c} = 30;
print($h{c} == 30 ? "ok 2 - unlock_keys allows new key insertion\n" : "not ok 2\n");

lock_hash(%h);
print($h{a} == 10 && $h{c} == 30 ? "ok 3 - lock_hash preserves all entries\n" : "not ok 3\n");

unlock_hash(%h);
$h{a} = 99;
$h{d} = 40;
print($h{a} == 99 && $h{d} == 40 ? "ok 4 - unlock_hash restores full mutability\n" : "not ok 4\n");
print(scalar(keys %h) == 4 ? "ok 5 - final hash has 4 keys\n" : "not ok 5\n");
