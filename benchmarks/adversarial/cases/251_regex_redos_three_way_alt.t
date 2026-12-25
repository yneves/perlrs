#!/usr/bin/env perl
# META: module=regex_engine class=breaker title=ReDoS 3-way overlapping alternation ^(a+b?a+|a+c?a+|a+d?a+)+$
use strict;
use warnings;

print "1..4\n";

my $re = qr/^(a+b?a+|a+c?a+|a+d?a+)+$/;

print +("abaacaaadaa" =~ $re ? "ok 1" : "not ok 1"), " - valid 3-way alternation matches\n";
print +(("a" x 2000 . "!") !~ $re ? "ok 2" : "not ok 2"), " - 2000-char 3-way overlap bomb rejected linearly\n";
print +(("a" x 2500 . "z") !~ $re ? "ok 3" : "not ok 3"), " - 2500-char 3-way overlap bomb rejected linearly\n";
print +("aca" =~ $re ? "ok 4" : "not ok 4"), " - minimal branch matches\n";
