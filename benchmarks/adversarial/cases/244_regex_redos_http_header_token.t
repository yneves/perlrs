#!/usr/bin/env perl
# META: module=regex_engine class=breaker title=ReDoS HTTP header validator with 2000-char near-match
use strict;
use warnings;

print "1..4\n";

my $re = qr/^[A-Za-z-]+:\s*([A-Za-z0-9]+[-_.]?[A-Za-z0-9]+)+$/;
my $bad1 = "X-Trace-Id: " . ("hdr0" x 400) . "!";
my $bad2 = "X-Custom: " . ("tok9" x 500) . "@";

print +("X-Request-Id: req-2026_abc.99" =~ $re ? "ok 1" : "not ok 1"), " - valid HTTP header matches\n";
print +($bad1 !~ $re ? "ok 2" : "not ok 2"), " - 1612-char header bomb rejected linearly\n";
print +($bad2 !~ $re ? "ok 3" : "not ok 3"), " - 2010-char header bomb rejected linearly\n";
print +("Host: api.local" =~ $re ? "ok 4" : "not ok 4"), " - standard Host header matches\n";
