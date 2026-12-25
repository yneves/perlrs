#!/usr/bin/env perl
# META: module=regex_engine class=breaker title=ReDoS JWT base64url segment validator on 2400-char near-match
use strict;
use warnings;

print "1..4\n";

my $re = qr/^([A-Za-z0-9_-]+\.?[A-Za-z0-9_-]+)+$/;
my $bad1 = ("eyJhbGci" x 250) . "!";
my $bad2 = ("SflKxwRJ" x 300) . "=";

print +("eyJhbGci.eyJzdWIi.SflKxwRJ" =~ $re ? "ok 1" : "not ok 1"), " - valid JWT token matches\n";
print +($bad1 !~ $re ? "ok 2" : "not ok 2"), " - 2000-char JWT bomb rejected linearly\n";
print +($bad2 !~ $re ? "ok 3" : "not ok 3"), " - 2400-char padded JWT bomb rejected linearly\n";
print +("aa.bb" =~ $re ? "ok 4" : "not ok 4"), " - minimal dotted token matches\n";
