#!/usr/bin/env perl
# META: module=regex_engine class=breaker title=ReDoS Markdown emphasis validator ^\*([a-z ]+ ?[a-z]+)+\*$
use strict;
use warnings;

print "1..4\n";

my $re = qr/^\*([a-z ]+ ?[a-z]+)+\*$/;
my $bad1 = "*" . ("hello world " x 200) . "!*";
my $bad2 = "*" . ("a" x 2500) . "9*";

print +("*hello bold world*" =~ $re ? "ok 1" : "not ok 1"), " - valid Markdown emphasis matches\n";
print +($bad1 !~ $re ? "ok 2" : "not ok 2"), " - 2400-char emphasis bomb 1 rejected linearly\n";
print +($bad2 !~ $re ? "ok 3" : "not ok 3"), " - 2500-char emphasis bomb 2 rejected linearly\n";
print +("*ab*" =~ $re ? "ok 4" : "not ok 4"), " - minimal emphasis matches\n";
