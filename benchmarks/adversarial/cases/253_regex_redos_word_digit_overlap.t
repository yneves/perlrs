#!/usr/bin/env perl
# META: module=regex_engine class=breaker title=ReDoS shorthand class overlap ^(\w+\d+)+$ explosion
use strict;
use warnings;

print "1..4\n";

my $re = qr/^(\w+\d+)+$/;

print +("abc123def456" =~ $re ? "ok 1" : "not ok 1"), " - valid word+digit string matches\n";
print +(("9" x 2000 . "!") !~ $re ? "ok 2" : "not ok 2"), " - 2000-digit overlap bomb rejected linearly\n";
print +(("a1" x 1200 . "-") !~ $re ? "ok 3" : "not ok 3"), " - 2400-char overlap bomb rejected linearly\n";
print +("z9" =~ $re ? "ok 4" : "not ok 4"), " - minimal z9 matches\n";
