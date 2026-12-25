#!/usr/bin/env perl
# META: module=regex_engine class=breaker title=ReDoS 5-validator gauntlet on valid and adversarial payloads
use strict;
use warnings;

print "1..5\n";

my @checks = (
    [ qr/^([a-z]+-?[a-z]+)+$/,          "fast-dfa-engine",      ("abcd" x 500) . "!" ],
    [ qr/^([a-z0-9]+\/?[a-z0-9]+)+$/,   "api/v1/health/check",  ("path" x 500) . "?" ],
    [ qr/^([a-z0-9]+\.?[a-z0-9]+)+$/,   "db.primary.internal",  ("host" x 500) . "@" ],
    [ qr/^([a-z0-9]+_?[a-z0-9]+)+$/,    "max_retry_count_10",   ("item" x 500) . "#" ],
    [ qr/^(a+a+)+$/,                    "a" x 30,               ("a" x 2000)   . "!" ],
);

for my $idx (0 .. $#checks) {
    my ($re, $good, $bad) = @{ $checks[$idx] };
    my $ok = ($good =~ $re) && ($bad !~ $re);
    my $n = $idx + 1;
    print +($ok ? "ok $n" : "not ok $n"), " - validator #$n accepts valid and rejects ReDoS bomb linearly\n";
}
