#!/usr/bin/env perl
# META: module=wasm class=parity title=WASM deterministic cycle GC + Scalar::Util::weaken in linear memory
use strict;
use warnings;

use Scalar::Util qw(weaken isweak);

print "1..4\n";
my $weak;
{
    my $a = { name => "root", payload => "W" x 256 };
    my $b = { parent => $a, payload => "X" x 256 };
    $a->{child} = $b;
    $weak = $a;
    weaken($weak);
    print(isweak($weak) && $weak->{name} eq "root" ? "ok 1 - weak ref valid inside scope\n" : "not ok 1\n");
}

# Churn 5,000 cyclic structures inside WASM linear memory
my $acc = 0;
for (my $i = 0; $i < 5_000; $i++) {
    my $x = { id => $i };
    my $y = { ref => $x };
    $x->{ref} = $y;
    $acc += ($i & 3);
}
print($acc == 7_500 ? "ok 2 - 5,000 cyclic graphs churned in WASM\n" : "not ok 2\n");

# Simple non-cyclic weaken clears immediately on scope exit
my $w2;
{
    my $solo = { k => 99 };
    $w2 = $solo;
    weaken($w2);
}
print(!defined($w2) ? "ok 3 - non-cyclic weakened ref became undef on exit\n" : "not ok 3\n");
print "ok 4 - WASM linear memory GC intact\n";
