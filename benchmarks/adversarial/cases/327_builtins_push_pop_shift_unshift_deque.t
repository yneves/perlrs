#!/usr/bin/env perl
# META: module=builtins class=parity title=Array deque push/pop/shift/unshift 1000-cycle torture and return values
use strict;
use warnings;

print "1..5\n";

my @q;
my $n1 = push @q, 1, 2, 3;
my $n2 = unshift @q, -1, 0;
print +($n1 == 3 && $n2 == 5 && join(",", @q) eq "-1,0,1,2,3" ? "ok 1" : "not ok 1"), " - push and unshift return new length and preserve order\n";

my $front = shift @q;
my $back  = pop @q;
print +($front == -1 && $back == 3 && join(",", @q) eq "0,1,2" ? "ok 2" : "not ok 2"), " - shift and pop extract exact ends\n";

@q = ();
my $sum = 0;
for my $i (1 .. 1_000) {
    push @q, $i;
    unshift @q, -$i;
    if (@q > 20) {
        $sum += shift @q;
        $sum += pop @q;
    }
}
while (@q) {
    $sum += shift @q;
}
print +($sum == 0 && scalar(@q) == 0 ? "ok 3" : "not ok 3"), " - 1000 symmetric deque cycles summed to 0\n";

print +(!defined(pop @q) && !defined(shift @q) ? "ok 4" : "not ok 4"), " - pop and shift on empty array return undef\n";
push @q, (10 .. 15);
print +(scalar(@q) == 6 && $q[-1] == 15 ? "ok 5" : "not ok 5"), " - range push after empty state works cleanly\n";
