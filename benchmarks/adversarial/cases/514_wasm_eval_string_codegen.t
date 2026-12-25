#!/usr/bin/env perl
# META: module=wasm class=parity title=WASM runtime string eval generating closures, packages, and error handling
use strict;
use warnings;

print "1..5\n";
my $mul = 7;
my $fn = eval 'sub { my ($x) = @_; $x * $mul + 1 }';
die $@ if $@;
print($fn->(6) == 43 ? "ok 1 - eval string closed over outer lexical \$mul\n" : "not ok 1\n");

eval q{
    package DynWasmPkg;
    sub compute { my ($c, $a, $b) = @_; $a * $a + $b * $b }
};
die $@ if $@;
print(DynWasmPkg->compute(3, 4) == 25 ? "ok 2 - eval generated package and method\n" : "not ok 2\n");

my $bad = eval 'my $x = (1 + ;';
print((!defined($bad) && $@) ? "ok 3 - syntax error in eval caught cleanly\n" : "not ok 3\n");

my $sum = 0;
for my $k (1..5) {
    $sum += eval "$k * $k";
}
print($sum == 55 ? "ok 4 - repeated eval codegen loop exact\n" : "not ok 4\n");
print(eval("100 - 58") == 42 ? "ok 5 - eval still clean after error\n" : "not ok 5\n");
