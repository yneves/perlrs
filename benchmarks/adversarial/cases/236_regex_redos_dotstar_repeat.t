#!/usr/bin/env perl
# META: module=regex_engine class=breaker title=ReDoS overlapping dot-plus quantifier ^(.+a.+a)+$ trap
use strict;
use warnings;

print "1..4\n";

my $re = qr/^([a-z]+a+[a-z]+)+$/;
my $good = "xayz" x 5;
my $bad1 = ("a" x 2000) . "!";
my $bad2 = ("ba" x 1200) . "9";

print +($good =~ $re ? "ok 1" : "not ok 1"), " - valid multi-a string matches\n";
print +($bad1 !~ $re ? "ok 2" : "not ok 2"), " - 2000-a near-match rejected linearly\n";
print +($bad2 !~ $re ? "ok 3" : "not ok 3"), " - 2400-char near-match rejected linearly\n";
print +("bab" =~ $re ? "ok 4" : "not ok 4"), " - minimal bab matches\n";
