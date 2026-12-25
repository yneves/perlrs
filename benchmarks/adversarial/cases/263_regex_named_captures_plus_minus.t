#!/usr/bin/env perl
# META: module=regex_engine class=parity title=Named captures (?<name>...), %+ and %- array captures
use strict;
use warnings;

print "1..5\n";

my $log = "2026-12-25 ERROR auth: invalid token";
my $m = ($log =~ /^(?<date>\d{4}-\d{2}-\d{2}) (?<level>\w+) (?<svc>\w+): (?<msg>.+)$/);
print +($m && $+{date} eq "2026-12-25" && $+{level} eq "ERROR" ? "ok 1" : "not ok 1"), " - %+ captures date and level\n";
print +($+{svc} eq "auth" && $+{msg} eq "invalid token" ? "ok 2" : "not ok 2"), " - %+ captures service and message\n";

my $dup = "k1=alpha k2=beta";
$dup =~ /k1=(?<val>\w+) k2=(?<val>\w+)/;
print +($+{val} eq "alpha" ? "ok 3" : "not ok 3"), " - %+ returns leftmost defined duplicate named group\n";
print +(join(",", @{ $-{val} }) eq "alpha,beta" ? "ok 4" : "not ok 4"), " - %- stores all duplicate named captures in order\n";

my $alt = "port=8080";
$alt =~ /(?:host=(?<v>[a-z]+)|port=(?<v>\d+))/;
print +($+{v} eq "8080" ? "ok 5" : "not ok 5"), " - %+ picks active alternation branch\n";
