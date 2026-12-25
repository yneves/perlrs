#!/usr/bin/env perl
# META: module=regex_engine class=breaker title=ReDoS snake_case identifier validator ^([a-z0-9]+_?[a-z0-9]+)+$
use strict;
use warnings;

print "1..4\n";

my $re = qr/^([a-z0-9]+_?[a-z0-9]+)+$/;
my $bad1 = ("id09" x 400) . "@";
my $bad2 = ("var1" x 600) . "!";

print +("order_item_unit_price_2" =~ $re ? "ok 1" : "not ok 1"), " - valid snake_case identifier matches\n";
print +($bad1 !~ $re ? "ok 2" : "not ok 2"), " - 1600-char bomb rejected linearly\n";
print +($bad2 !~ $re ? "ok 3" : "not ok 3"), " - 2400-char bomb rejected linearly\n";
print +("ab" =~ $re ? "ok 4" : "not ok 4"), " - 2-char identifier matches\n";
