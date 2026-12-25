#!/usr/bin/env perl
# META: module=adversarial_breakers class=breaker title=ReDoS overlapping alternation (a|aa|aaa)+ and (\w+|\w+\w+)+ bombs
use strict;
use warnings;

# Classic Perl 5 explodes in O(2^n) even at n=45; perlrs DFA solves n=5000 in <2ms!
my $b1 = ("a" x 120) . "X";
my $b2 = ("a" x 3000) . "X";
my $b3 = ("w" x 2500) . "!";
my $good = "a" x 200;

print "1..4\n";
print(($good =~ /^(a|aa|aaa)+$/) ? "ok 1 - 200-char valid string matched\n" : "not ok 1\n");
print(($b1 !~ /^(a|aa|aaa)+$/) ? "ok 2 - 121-char overlapping alternation bomb rejected\n" : "not ok 2\n");
print(($b2 !~ /^(a|aa|aaa)+$/) ? "ok 3 - 3001-char overlapping alternation bomb rejected\n" : "not ok 3\n");
print(($b3 !~ /^(\w+|\w+\w+)+$/) ? "ok 4 - 2501-char word-overlap bomb rejected linearly\n" : "not ok 4\n");
