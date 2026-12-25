#!/usr/bin/env perl
# META: module=regex_engine class=breaker title=ReDoS nested plus ^(a+a+)+$ catastrophic backtracking trap
use strict;
use warnings;

print "1..4\n";

my $re = qr/^(a+a+)+$/;
my $good = "a" x 40;
my $bad1 = ("a" x 1500) . "!";
my $bad2 = ("a" x 3000) . "b";

print +($good =~ $re ? "ok 1" : "not ok 1"), " - valid 40-a string matches\n";
print +($bad1 !~ $re ? "ok 2" : "not ok 2"), " - 1500-char near-match rejected linearly\n";
print +($bad2 !~ $re ? "ok 3" : "not ok 3"), " - 3000-char near-match rejected linearly\n";
print +("aa" =~ $re && "a" !~ $re ? "ok 4" : "not ok 4"), " - minimal length 2 boundary exact\n";
