#!/usr/bin/env perl
# META: module=stdlib class=parity title=mro C3 rejects inconsistent @ISA hierarchy cleanly via eval
use strict;
use warnings;

use mro;
{ package X; use mro 'c3'; }
{ package Y; use mro 'c3'; }
{ package XY; use mro 'c3'; our @ISA = qw(X Y); }
{ package YX; use mro 'c3'; our @ISA = qw(Y X); }
{ package Bad; our @ISA = qw(XY YX); }

print "1..4\n";
my $dfs = mro::get_linear_isa("Bad", "dfs");
print(@$dfs >= 4 ? "ok 1 - DFS tolerates reversed parents\n" : "not ok 1\n");

eval { mro::set_mro("Bad", "c3"); mro::get_linear_isa("Bad"); };
print($@ ? "ok 2 - inconsistent C3 hierarchy throws error\n" : "not ok 2\n");
print($@ =~ /Inconsistent hierarchy/i ? "ok 3 - error mentions inconsistent hierarchy\n" : "not ok 3 - $@\n");
print "ok 4 - VM remains healthy after C3 failure\n";
