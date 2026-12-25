#!/usr/bin/env perl
# META: module=regex_engine class=breaker title=ReDoS nested character class ^([a-z]+[a-z]+)*$ catastrophic trap
use strict;
use warnings;

print "1..4\n";

my $re = qr/^([a-z]+[a-z]+)*$/;
my $good = "abcde" x 8;
my $bad1 = ("a" x 1500) . "!";
my $bad2 = ("xyz" x 1000) . "9";

print +($good =~ $re ? "ok 1" : "not ok 1"), " - valid lowercase string matches\n";
print +($bad1 !~ $re ? "ok 2" : "not ok 2"), " - 1500-char near-match rejected linearly\n";
print +($bad2 !~ $re ? "ok 3" : "not ok 3"), " - 3000-char near-match rejected linearly\n";
print +("" =~ $re ? "ok 4" : "not ok 4"), " - empty string matches outer star\n";
