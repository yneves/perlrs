#!/usr/bin/env perl
# META: module=regex_engine class=breaker title=ReDoS email local-part validator with overlapping dots
use strict;
use warnings;

print "1..4\n";

my $re = qr/^([a-z0-9]+\.?[a-z0-9]+)+\@example\.com$/;
my $bad1 = ("a" x 2500) . '@example.com!';
my $bad2 = ("user1" x 500) . '!@example.com';

print +('alice.smith42@example.com' =~ $re ? "ok 1" : "not ok 1"), " - valid dotted email matches\n";
print +($bad1 !~ $re ? "ok 2" : "not ok 2"), " - 2500-char trailing-bang email bomb rejected linearly\n";
print +($bad2 !~ $re ? "ok 3" : "not ok 3"), " - 2500-char invalid local-part bomb rejected linearly\n";
print +('bob@example.com' =~ $re ? "ok 4" : "not ok 4"), " - simple email matches\n";
