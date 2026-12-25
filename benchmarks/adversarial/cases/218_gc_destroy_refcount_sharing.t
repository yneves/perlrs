#!/usr/bin/env perl
# META: module=gc class=parity title=Shared object runs DESTROY only when final strong ref drops
use strict;
use warnings;

package Shared;
our $destroyed = 0;
sub new { bless { v => $_[1] }, $_[0] }
sub DESTROY { $destroyed++ }

package main;
print "1..5\n";

my $r1 = Shared->new(100);
my $r2 = $r1;
my $r3 = $r1;

undef $r1;
print +($Shared::destroyed == 0 ? "ok 1" : "not ok 1"), " - alive after dropping r1\n";
undef $r2;
print +($Shared::destroyed == 0 ? "ok 2" : "not ok 2"), " - alive after dropping r2\n";
print +($r3->{v} == 100 ? "ok 3" : "not ok 3"), " - value intact via r3\n";
undef $r3;
print +($Shared::destroyed == 1 ? "ok 4" : "not ok 4"), " - DESTROY fired immediately when r3 dropped\n";
$r3 = Shared->new(200);
undef $r3;
print +($Shared::destroyed == 2 ? "ok 5" : "not ok 5"), " - second instance destroyed cleanly\n";
