#!/usr/bin/env perl
# META: module=builtins class=parity title=Array slices, hash slices, lvalue slice assignment, and %h{} / %a[] kv slices
use strict;
use warnings;

print "1..5\n";

my @a = qw(zero one two three four five);
my @s = @a[1, 3, -1];
print +(join(",", @s) eq "one,three,five" ? "ok 1" : "not ok 1"), " - array slice with negative index exact\n";

@a[0, 2] = qw(ZERO TWO);
print +($a[0] eq "ZERO" && $a[2] eq "TWO" && $a[1] eq "one" ? "ok 2" : "not ok 2"), " - lvalue array slice assignment updates targets only\n";

my %h = ( k1 => 10, k2 => 20, k3 => 30 );
my @hs = @h{qw(k3 k1)};
print +(join(",", @hs) eq "30,10" ? "ok 3" : "not ok 3"), " - hash slice returns values in requested key order\n";

my %kv_h = %h{qw(k1 k3)};
print +(scalar(keys %kv_h) == 2 && $kv_h{k1} == 10 && $kv_h{k3} == 30 ? "ok 4" : "not ok 4"), " - %h{...} key/value hash slice exact\n";

my %kv_a = %a[1, 4];
print +(scalar(keys %kv_a) == 2 && $kv_a{1} eq "one" && $kv_a{4} eq "four" ? "ok 5" : "not ok 5"), " - %a[...] index/value array slice exact\n";
