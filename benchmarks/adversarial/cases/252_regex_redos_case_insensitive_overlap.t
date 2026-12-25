#!/usr/bin/env perl
# META: module=regex_engine class=breaker title=ReDoS case-insensitive overlapping class ^([a-z]+-?[A-Z]+)+$ with /i
use strict;
use warnings;

print "1..4\n";

my $re = qr/^([a-z]+-?[A-Z]+)+$/i;
my $bad1 = ("aB" x 1200) . "?";
my $bad2 = ("Zz" x 1500) . ".";

print +("Hello-World-PerlRS" =~ $re ? "ok 1" : "not ok 1"), " - valid mixed-case match succeeds\n";
print +($bad1 !~ $re ? "ok 2" : "not ok 2"), " - 2400-char /i overlapping bomb rejected linearly\n";
print +($bad2 !~ $re ? "ok 3" : "not ok 3"), " - 3000-char /i overlapping bomb rejected linearly\n";
print +("ab" =~ $re ? "ok 4" : "not ok 4"), " - 2-char /i match succeeds\n";
