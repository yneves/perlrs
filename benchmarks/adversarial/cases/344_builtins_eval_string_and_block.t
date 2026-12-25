#!/usr/bin/env perl
# META: module=builtins class=parity title=eval BLOCK exception handling and eval EXPR dynamic compilation
use strict;
use warnings;

print "1..5\n";

my $ok_val = eval { 6 * 7 };
print +($ok_val == 42 && $@ eq "" ? "ok 1" : "not ok 1"), " - eval BLOCK returns value and clears \$@\n";

my $fail_val = eval { die "boom_err\n" };
print +(!defined($fail_val) && $@ eq "boom_err\n" ? "ok 2" : "not ok 2"), " - eval BLOCK traps die and sets \$@\n";

my $factor = 11;
my $dyn = eval '$factor * 4 + 2';
print +($dyn == 46 && $@ eq "" ? "ok 3" : "not ok 3"), " - eval EXPR accesses enclosing lexical variable\n";

my $syn = eval 'my $x = (1 + ';
print +(!defined($syn) && $@ ne "" ? "ok 4" : "not ok 4"), " - eval EXPR traps syntax error into \$@\n";

my $fn = eval 'sub { my ($n) = @_; return $n * $factor }';
print +(ref($fn) eq "CODE" && $fn->(3) == 33 ? "ok 5" : "not ok 5"), " - eval EXPR compiles working closure over lexical\n";
