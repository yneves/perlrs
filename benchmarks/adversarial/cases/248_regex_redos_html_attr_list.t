#!/usr/bin/env perl
# META: module=regex_engine class=breaker title=ReDoS HTML tag attribute scanner with overlapping pairs
use strict;
use warnings;

print "1..4\n";

my $re = qr/^<div ([a-z]+=?[a-z]+)+>$/;
my $bad1 = "<div " . ("a" x 2500) . "!>";
my $bad2 = "<div " . ("attr" x 600) . "/>";

print +("<div class=main>" =~ $re ? "ok 1" : "not ok 1"), " - valid div tag matches\n";
print +($bad1 !~ $re ? "ok 2" : "not ok 2"), " - 2500-char attr bomb rejected linearly\n";
print +($bad2 !~ $re ? "ok 3" : "not ok 3"), " - 2400-char slash-terminated bomb rejected linearly\n";
print +("<div hidden>" =~ $re ? "ok 4" : "not ok 4"), " - boolean attr div matches\n";
