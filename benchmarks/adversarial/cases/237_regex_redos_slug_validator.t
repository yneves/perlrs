#!/usr/bin/env perl
# META: module=regex_engine class=breaker title=ReDoS kebab-case slug validator ^([a-z]+-?[a-z]+)+$
use strict;
use warnings;

print "1..4\n";

my $re = qr/^([a-z]+-?[a-z]+)+$/;
my $bad1 = ("a" x 1500) . "!";
my $bad2 = ("slug" x 500) . "!";

print +("perl-runtime-fast" =~ $re ? "ok 1" : "not ok 1"), " - valid kebab slug matches\n";
print +($bad1 !~ $re ? "ok 2" : "not ok 2"), " - 1500-char near-match slug rejected linearly\n";
print +($bad2 !~ $re ? "ok 3" : "not ok 3"), " - 2000-char near-match slug rejected linearly\n";
print +("hello-world" =~ $re ? "ok 4" : "not ok 4"), " - two-word slug matches\n";
