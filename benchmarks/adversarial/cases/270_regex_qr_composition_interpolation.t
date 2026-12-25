#!/usr/bin/env perl
# META: module=regex_engine class=parity title=Compiled qr// composition preserves per-component flags across 3 levels
use strict;
use warnings;

print "1..5\n";

my $scheme = qr/https?/i;
my $host   = qr/[a-z0-9-]+(?:\.[a-z0-9-]+)+/;
my $port   = qr/(?::\d{1,5})?/;
my $url    = qr/^($scheme):\/\/($host)($port)$/;

print +("HTTP://api.perl-rs.dev:8443" =~ $url && $1 eq "HTTP" && $2 eq "api.perl-rs.dev" && $3 eq ":8443" ? "ok 1" : "not ok 1"), " - composed qr// matches mixed-case scheme + lowercase host\n";
print +("http://API.perl-rs.dev" !~ $url ? "ok 2" : "not ok 2"), " - inner /i flag on scheme does not leak to case-sensitive host\n";
print +("https://sub.domain.org" =~ $url && $3 eq "" ? "ok 3" : "not ok 3"), " - optional port qr// matches empty\n";

my $num = qr/\d+/;
my $pair = qr/$num,$num/;
my $tri  = qr/\[$pair;$num\]/;
print +("[10,20;30]" =~ $tri ? "ok 4" : "not ok 4"), " - 3-level nested qr// composition matches\n";
print +("[10,xx;30]" !~ $tri ? "ok 5" : "not ok 5"), " - 3-level nested qr// rejects invalid inner token\n";
