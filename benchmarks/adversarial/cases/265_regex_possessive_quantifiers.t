#!/usr/bin/env perl
# META: module=regex_engine class=parity title=Possessive quantifiers ++, *+, ?+, {m,n}+ block backtracking
use strict;
use warnings;

print "1..5\n";

print +("aaaa" =~ /a+a/ ? "ok 1" : "not ok 1"), " - greedy a+a backtracks and matches\n";
print +("aaaa" !~ /a++a/ ? "ok 2" : "not ok 2"), " - possessive a++a refuses to give back last a\n";
print +("12345" !~ /\d*+5/ ? "ok 3" : "not ok 3"), " - possessive *+ consumes all digits and fails\n";
print +("ab" !~ /a?+ab/ ? "ok 4" : "not ok 4"), " - possessive ?+ locks optional a\n";
print +("aaaa" !~ /a{1,4}+a/ && "aaaaa" =~ /a{1,4}+a/ ? "ok 5" : "not ok 5"), " - possessive {1,4}+ takes max 4 without giving back\n";
