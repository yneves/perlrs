#!/usr/bin/env perl
# META: module=regex_engine class=breaker title=ReDoS FQDN hostname validator ^([a-z0-9]+\.?[a-z0-9]+)+$
use strict;
use warnings;

print "1..4\n";

my $re = qr/^([a-z0-9]+\.?[a-z0-9]+)+$/;
my $bad1 = ("node01" x 300) . "!";
my $bad2 = ("srv" x 800) . ":";

print +("api.prod.us-east1" !~ $re ? "ok 1" : "not ok 1"), " - hyphenated host rejected by dot-only validator\n";
print +("api.prod.internal.net" =~ $re ? "ok 2" : "not ok 2"), " - valid dotted FQDN matches\n";
print +($bad1 !~ $re ? "ok 3" : "not ok 3"), " - 1800-char hostname bomb rejected linearly\n";
print +($bad2 !~ $re ? "ok 4" : "not ok 4"), " - 2400-char hostname bomb rejected linearly\n";
