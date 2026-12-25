#!/usr/bin/env perl
# META: module=regex_engine class=breaker title=ReDoS triple-nested quantifier ^((a+a+)+)+$ explosion
use strict;
use warnings;

print "1..4\n";

my $re = qr/^((a+a+)+)+$/;
my $bad1 = ("a" x 2000) . "!";
my $bad2 = ("a" x 2500) . "c";

print +(("a" x 20) =~ $re ? "ok 1" : "not ok 1"), " - valid triple-nested match succeeds\n";
print +($bad1 !~ $re ? "ok 2" : "not ok 2"), " - 2000-char triple-nested bomb rejected linearly\n";
print +($bad2 !~ $re ? "ok 3" : "not ok 3"), " - 2500-char triple-nested bomb rejected linearly\n";
print +("aa" =~ $re ? "ok 4" : "not ok 4"), " - minimal triple-nested match succeeds\n";
