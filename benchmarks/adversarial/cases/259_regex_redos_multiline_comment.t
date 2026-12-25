#!/usr/bin/env perl
# META: module=regex_engine class=breaker title=ReDoS C-style block comment validator with overlapping body tokens
use strict;
use warnings;

print "1..4\n";

my $re = qr{^/\*([a-z0-9 ]+\*?[a-z0-9 ]+)+\*/$};
my $good = "/* hello * world 123 */";
my $bad1 = "/*" . ("a" x 2500) . "!*/";
my $bad2 = "/*" . ("code " x 500) . "?*/";

print +($good =~ $re ? "ok 1" : "not ok 1"), " - valid block comment matches\n";
print +($bad1 !~ $re ? "ok 2" : "not ok 2"), " - 2500-char comment bomb 1 rejected linearly\n";
print +($bad2 !~ $re ? "ok 3" : "not ok 3"), " - 2500-char comment bomb 2 rejected linearly\n";
print +("/*ab*/" =~ $re ? "ok 4" : "not ok 4"), " - minimal block comment matches\n";
