#!/usr/bin/env perl
# META: module=regex_engine class=breaker title=ReDoS whitespace-padded word list ^(\s*\w+\s*\w+\s*)+$
use strict;
use warnings;

print "1..4\n";

my $re = qr/^(\s*\w+\s*\w+\s*)+$/;
my $bad1 = ("a" x 2500) . "!";
my $bad2 = "  " . ("tok" x 800) . "  ?";

print +("  alpha beta   gamma  " =~ $re ? "ok 1" : "not ok 1"), " - valid padded word list matches\n";
print +($bad1 !~ $re ? "ok 2" : "not ok 2"), " - 2500-char word bomb rejected linearly\n";
print +($bad2 !~ $re ? "ok 3" : "not ok 3"), " - 2400-char padded bomb rejected linearly\n";
print +("solo" =~ $re ? "ok 4" : "not ok 4"), " - single word matches\n";
