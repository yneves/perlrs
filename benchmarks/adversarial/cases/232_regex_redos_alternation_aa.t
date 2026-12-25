#!/usr/bin/env perl
# META: module=regex_engine class=breaker title=ReDoS overlapping alternation ^(a+b?a+|a+c?a+)+$ explosion
use strict;
use warnings;

print "1..4\n";

my $re = qr/^(a+b?a+|a+c?a+)+$/;
my $good = "aabaaacaa";
my $bad1 = ("a" x 2000) . "!";
my $bad2 = ("a" x 3000) . "x";

print +($good =~ $re ? "ok 1" : "not ok 1"), " - valid alternation string matches\n";
print +($bad1 !~ $re ? "ok 2" : "not ok 2"), " - 2000-char overlapping alternation rejected linearly\n";
print +($bad2 !~ $re ? "ok 3" : "not ok 3"), " - 3000-char overlapping alternation rejected linearly\n";
print +("aba" =~ $re ? "ok 4" : "not ok 4"), " - short match succeeds\n";
