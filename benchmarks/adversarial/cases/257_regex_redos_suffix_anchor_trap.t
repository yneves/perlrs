#!/usr/bin/env perl
# META: module=regex_engine class=breaker title=ReDoS overlapping prefix+suffix quantifier ^(a+[a-z]+b?)+$
use strict;
use warnings;

print "1..4\n";

my $re = qr/^([a-z]+x?[a-z]+y?)+$/;
my $good = "abxcdyefxgh";
my $bad1 = ("a" x 2000) . "!";
my $bad2 = ("ax" x 1200) . "9";

print +($good =~ $re ? "ok 1" : "not ok 1"), " - valid interleaved x/y string matches\n";
print +($bad1 !~ $re ? "ok 2" : "not ok 2"), " - 2000-char bomb rejected linearly\n";
print +($bad2 !~ $re ? "ok 3" : "not ok 3"), " - 2400-char bomb rejected linearly\n";
print +("ab" =~ $re ? "ok 4" : "not ok 4"), " - minimal 2-char match succeeds\n";
