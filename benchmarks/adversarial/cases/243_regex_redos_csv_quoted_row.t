#!/usr/bin/env perl
# META: module=regex_engine class=breaker title=ReDoS CSV row validator ^([a-z0-9]+,?[a-z0-9]+)+$
use strict;
use warnings;

print "1..4\n";

my $re = qr/^([a-z0-9]+,?[a-z0-9]+)+$/;
my $bad1 = ("cell" x 500) . "!";
my $bad2 = ("a" x 2500) . ";";

print +("col1,col2,col3,99" =~ $re ? "ok 1" : "not ok 1"), " - valid CSV row matches\n";
print +($bad1 !~ $re ? "ok 2" : "not ok 2"), " - 2000-char CSV bomb rejected linearly\n";
print +($bad2 !~ $re ? "ok 3" : "not ok 3"), " - 2500-char semicolon-terminated bomb rejected linearly\n";
print +("only1" =~ $re ? "ok 4" : "not ok 4"), " - single-cell CSV row matches\n";
