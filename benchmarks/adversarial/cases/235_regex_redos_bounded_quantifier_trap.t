#!/usr/bin/env perl
# META: module=regex_engine class=breaker title=ReDoS bounded outer quantifier ^(a+a+){2,}$ explosion
use strict;
use warnings;

print "1..4\n";

my $re = qr/^(a+a+){2,}$/;
my $good = "a" x 24;
my $bad1 = ("a" x 2000) . "!";
my $bad2 = ("a" x 3000) . "z";

print +($good =~ $re ? "ok 1" : "not ok 1"), " - valid 24-a string matches bounded quantifier\n";
print +($bad1 !~ $re ? "ok 2" : "not ok 2"), " - 2000-a near-match rejected linearly\n";
print +($bad2 !~ $re ? "ok 3" : "not ok 3"), " - 3000-a near-match rejected linearly\n";
print +("aaa" !~ $re && "aaaa" =~ $re ? "ok 4" : "not ok 4"), " - exact min-4 boundary enforced\n";
