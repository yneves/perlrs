#!/usr/bin/env perl
# META: module=builtins class=parity title=Array keys, values, each, exists, and delete on arrays
use strict;
use warnings;

print "1..5\n";

my @arr = qw(alpha beta gamma delta);
my @idx = keys @arr;
my @val = values @arr;
print +(join(",", @idx) eq "0,1,2,3" ? "ok 1" : "not ok 1"), " - keys @arr returns 0..$#arr\n";
print +(join(",", @val) eq "alpha,beta,gamma,delta" ? "ok 2" : "not ok 2"), " - values @arr returns elements in order\n";

my @pairs;
while (my ($i, $v) = each @arr) {
    push @pairs, "$i:$v";
}
print +(join(" ", @pairs) eq "0:alpha 1:beta 2:gamma 3:delta" ? "ok 3" : "not ok 3"), " - each @arr yields index/value pairs\n";

delete $arr[1];
print +(!exists($arr[1]) && exists($arr[2]) && !defined($arr[1]) ? "ok 4" : "not ok 4"), " - delete \$arr[1] removes slot existence without shifting\n";

delete $arr[3];
print +(scalar(@arr) == 3 ? "ok 5" : "not ok 5"), " - deleting final array element shrinks array length\n";
