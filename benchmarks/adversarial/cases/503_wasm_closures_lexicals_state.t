#!/usr/bin/env perl
# META: module=wasm class=parity title=WASM pure closures, shared lexical pads, currying, state, and Y-combinator
use strict;
use warnings;

use feature 'state';

sub make_counter {
    my ($start, $step) = @_;
    my $cur = $start;
    return (
        sub { my $v = $cur; $cur += $step; $v },
        sub { $cur },
        sub { $cur = $start },
    );
}

sub stateful_acc {
    my ($x) = @_;
    state $total = 0;
    $total += $x;
    return $total;
}

# Z-combinator for strict evaluation
my $Z = sub {
    my ($f) = @_;
    return sub { my ($x) = @_; $f->(sub { $x->($x)->(@_) }) }
        ->(sub { my ($x) = @_; $f->(sub { $x->($x)->(@_) }) });
};
my $fact = $Z->(sub { my ($rec) = @_; sub { my ($n) = @_; $n <= 1 ? 1 : $n * $rec->($n - 1) } });

print "1..5\n";
my ($next, $peek, $reset) = make_counter(10, 5);
my @seq = ($next->(), $next->(), $next->());
print(join(",", @seq) eq "10,15,20" ? "ok 1 - shared lexical pad counter sequence\n" : "not ok 1\n");
print($peek->() == 25 ? "ok 2 - sibling closure observes updated pad\n" : "not ok 2\n");
$reset->();
print($next->() == 10 ? "ok 3 - reset closure mutates shared pad\n" : "not ok 3\n");
print(stateful_acc(3) == 3 && stateful_acc(7) == 10 && stateful_acc(5) == 15 ? "ok 4 - state variable persists across calls\n" : "not ok 4\n");
print($fact->(7) == 5040 ? "ok 5 - Z-combinator factorial(7) == 5040\n" : "not ok 5\n");
