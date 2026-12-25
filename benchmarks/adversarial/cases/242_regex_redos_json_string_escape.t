#!/usr/bin/env perl
# META: module=regex_engine class=breaker title=ReDoS JSON quoted string escape validator on 2500-char bomb
use strict;
use warnings;

print "1..4\n";

my $re = qr/^"([a-z0-9 ]+\\?[a-z0-9 ]+)+"$/;
my $good = '"hello \\world 123"';
my $bad1 = '"' . ("abcdef" x 400) . '!"';
my $bad2 = '"' . ("json99" x 400) . '?"';

print +($good =~ $re ? "ok 1" : "not ok 1"), " - valid escaped JSON string matches\n";
print +($bad1 !~ $re ? "ok 2" : "not ok 2"), " - 2400-char JSON string bomb 1 rejected linearly\n";
print +($bad2 !~ $re ? "ok 3" : "not ok 3"), " - 2400-char JSON string bomb 2 rejected linearly\n";
print +('"ab"' =~ $re ? "ok 4" : "not ok 4"), " - minimal JSON string matches\n";
