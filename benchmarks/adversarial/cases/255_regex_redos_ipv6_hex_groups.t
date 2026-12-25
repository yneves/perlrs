#!/usr/bin/env perl
# META: module=regex_engine class=breaker title=ReDoS hex colon group validator ^([0-9a-f]+:?[0-9a-f]+)+$
use strict;
use warnings;

print "1..4\n";

my $re = qr/^([0-9a-f]+:?[0-9a-f]+)+$/;
my $bad1 = ("deadbeef" x 250) . "g";
my $bad2 = ("01234567" x 350) . "z";

print +("2001:0db8:85a3:0000:8a2e:0370:7334" =~ $re ? "ok 1" : "not ok 1"), " - valid IPv6 hex sequence matches\n";
print +($bad1 !~ $re ? "ok 2" : "not ok 2"), " - 2000-char hex bomb rejected linearly\n";
print +($bad2 !~ $re ? "ok 3" : "not ok 3"), " - 2800-char hex bomb rejected linearly\n";
print +("ff:01" =~ $re ? "ok 4" : "not ok 4"), " - short hex pair matches\n";
