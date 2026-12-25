#!/usr/bin/env perl
# META: module=regex_engine class=breaker title=ReDoS URL path validator ^/([a-z0-9]+/?[a-z0-9]+)+$
use strict;
use warnings;

print "1..4\n";

my $re = qr{^/([a-z0-9]+/?[a-z0-9]+)+$};
my $bad1 = "/" . ("api1" x 400) . "?";
my $bad2 = "/" . ("path" x 500) . "#";

print +("/api/v2/users/profile" =~ $re ? "ok 1" : "not ok 1"), " - valid API URL path matches\n";
print +($bad1 !~ $re ? "ok 2" : "not ok 2"), " - 1601-char URL path bomb rejected linearly\n";
print +($bad2 !~ $re ? "ok 3" : "not ok 3"), " - 2001-char URL path bomb rejected linearly\n";
print +("/ab" =~ $re ? "ok 4" : "not ok 4"), " - short path matches\n";
