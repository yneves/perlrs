#!/usr/bin/env perl
# META: module=gc class=parity title=Overwriting a weakened scalar clears weakness flag
use strict;
use warnings;
use Scalar::Util qw(weaken isweak);

print "1..5\n";

my $a = { id => 1 };
my $b = { id => 2 };
my $r = $a;
weaken($r);
print +(isweak($r) ? "ok 1" : "not ok 1"), " - initially weak\n";

$r = $b;
print +(!isweak($r) ? "ok 2" : "not ok 2"), " - assigning new strong ref clears isweak\n";

undef $b;
print +(defined($r) && $r->{id} == 2 ? "ok 3" : "not ok 3"), " - reassigned ref owns target strongly\n";

my $w2 = $r;
weaken($w2);
undef $r;
print +(!defined($w2) ? "ok 4" : "not ok 4"), " - secondary weak ref expires when strong ref drops\n";

$w2 = "plain";
print +(!isweak($w2) && $w2 eq "plain" ? "ok 5" : "not ok 5"), " - assigning non-ref scalar works cleanly\n";
