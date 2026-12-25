#!/usr/bin/env perl
# META: module=gc class=breaker title=Blessed coderef self-capturing cycle DESTROY reclamation
use strict;
use warnings;

package FnObj;
our $destroyed = 0;
sub make {
    my ($class, $seed) = @_;
    my $buf = "F" x 256;
    my $fn;
    $fn = bless sub {
        my ($n) = @_;
        return $seed + length($buf) if $n <= 0;
        return $fn->($n - 1) + 1;
    }, $class;
    return $fn;
}
sub DESTROY { $destroyed++ }

package main;
print "1..4\n";

my $live = FnObj->make(10);
my $res  = $live->(3);

for my $i (1 .. 20_000) {
    my $f = FnObj->make($i);
}

print +($res == 269 ? "ok 1" : "not ok 1"), " - blessed recursive closure returned exact result ($res)\n";
print +($FnObj::destroyed >= 8_000 ? "ok 2" : "not ok 2"), " - blessed closure cycles destroyed ($FnObj::destroyed/20000)\n";
print +($FnObj::destroyed <= 20_000 ? "ok 3" : "not ok 3"), " - no over-destruction on FnObj\n";
print +(ref($live) eq "FnObj" && $live->(1) == 267 ? "ok 4" : "not ok 4"), " - live FnObj still callable\n";
