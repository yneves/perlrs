#!/usr/bin/env perl
# META: module=regex_engine class=parity title=Atomic groups (?>...) lock alternation and quantifier choices
use strict;
use warnings;

print "1..5\n";

print +("abc" =~ /a(bc|b)c/ ? "ok 1" : "not ok 1"), " - normal alternation backtracks to second branch\n";
print +("abc" !~ /a(?>bc|b)c/ ? "ok 2" : "not ok 2"), " - atomic group commits to first branch and refuses backtrack\n";
print +("abc" =~ /a(?>b|bc)c/ ? "ok 3" : "not ok 3"), " - atomic group succeeds when first branch leaves tail c\n";
print +("12345" !~ /(?>\d+)5/ ? "ok 4" : "not ok 4"), " - atomic quantifier group refuses backtracking\n";
print +("12345x" =~ /(?>\d+)x/ ? "ok 5" : "not ok 5"), " - atomic group matches when following token disjoint\n";
