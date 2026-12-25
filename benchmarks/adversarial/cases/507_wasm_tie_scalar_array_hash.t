#!/usr/bin/env perl
# META: module=wasm class=parity title=WASM Tie::Scalar, Tie::Array, and Tie::Hash full round-trip
use strict;
use warnings;

use Tie::Scalar;
use Tie::Array;
use Tie::Hash;

{ package WTS; our @ISA = qw(Tie::StdScalar); sub STORE { ${$_[0]} = uc($_[1]) } }
{ package WTA; our @ISA = qw(Tie::StdArray); }
{ package WTH; our @ISA = qw(Tie::StdHash); }

print "1..5\n";
tie my $s, "WTS";
$s = "wasm_tie";
print($s eq "WASM_TIE" ? "ok 1 - tied scalar STORE transform\n" : "not ok 1\n");

tie my @a, "WTA";
push @a, 10, 20, 30;
my $pop = pop @a;
unshift @a, 5;
print(($pop == 30 && join(",", @a) eq "5,10,20") ? "ok 2 - tied array push/pop/unshift\n" : "not ok 2\n");

tie my %h, "WTH";
$h{x} = 1; $h{y} = 2; $h{z} = 3;
delete $h{y};
print((!exists($h{y}) && join(",", sort keys %h) eq "x,z") ? "ok 3 - tied hash store/delete/keys\n" : "not ok 3\n");

print(ref(tied($s)) eq "WTS" && ref(tied(@a)) eq "WTA" && ref(tied(%h)) eq "WTH" ? "ok 4 - tied() returns tie objects\n" : "not ok 4\n");
untie $s; untie @a; untie %h;
print(!defined(tied($s)) && !defined(tied(@a)) && !defined(tied(%h)) ? "ok 5 - untie cleans all three\n" : "not ok 5\n");
