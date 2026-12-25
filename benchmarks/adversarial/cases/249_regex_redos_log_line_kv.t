#!/usr/bin/env perl
# META: module=regex_engine class=breaker title=ReDoS structured log line token validator ^([a-z0-9]+ ?[a-z0-9]+)+$
use strict;
use warnings;

print "1..4\n";

my $re = qr/^([a-z0-9]+ ?[a-z0-9]+)+$/;
my $bad1 = ("info200" x 300) . "!";
my $bad2 = ("word1234" x 400) . "@";

print +("level info status 200 latency 12ms" =~ $re ? "ok 1" : "not ok 1"), " - valid log line matches\n";
print +($bad1 !~ $re ? "ok 2" : "not ok 2"), " - 2100-char log bomb rejected linearly\n";
print +($bad2 !~ $re ? "ok 3" : "not ok 3"), " - 3200-char log bomb rejected linearly\n";
print +("ok 1" =~ $re ? "ok 4" : "not ok 4"), " - short log line matches\n";
