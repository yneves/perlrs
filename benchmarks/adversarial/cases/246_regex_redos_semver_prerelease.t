#!/usr/bin/env perl
# META: module=regex_engine class=breaker title=ReDoS SemVer prerelease validator on 2000-char near-match
use strict;
use warnings;

print "1..4\n";

my $re = qr/^\d+\.\d+\.\d+-([a-z0-9]+\.?[a-z0-9]+)+$/;
my $bad1 = "1.2.3-" . ("alpha" x 350) . "!";
my $bad2 = "2.0.0-" . ("rc12" x 500) . "+";

print +("1.4.2-beta.12.exp" =~ $re ? "ok 1" : "not ok 1"), " - valid SemVer prerelease matches\n";
print +($bad1 !~ $re ? "ok 2" : "not ok 2"), " - 1756-char prerelease bomb rejected linearly\n";
print +($bad2 !~ $re ? "ok 3" : "not ok 3"), " - 2006-char prerelease bomb rejected linearly\n";
print +("0.1.0-rc1" =~ $re ? "ok 4" : "not ok 4"), " - short rc1 matches\n";
