#!/usr/bin/env perl
# META: module=stdlib class=parity title=live @ISA mutation, mro::get_pkg_gen cache invalidation, DFS vs C3
use strict;
use warnings;

use mro;
{ package M0; sub who { "M0" } }
{ package M1; our @ISA = qw(M0); }
{ package M2; our @ISA = qw(M0); sub who { "M2" } }
{ package Child; our @ISA = qw(M1 M2); }

print "1..5\n";
my $o = bless {}, "Child";
print($o->who() eq "M0" ? "ok 1 - DFS resolves M0 before M2\n" : "not ok 1\n");

my $gen1 = mro::get_pkg_gen("Child");
mro::set_mro("Child", "c3");
my $gen2 = mro::get_pkg_gen("Child");
print($o->who() eq "M2" ? "ok 2 - switching to C3 resolves M2 before M0\n" : "not ok 2\n");
print($gen2 >= $gen1 && mro::get_mro("Child") eq "c3" ? "ok 3 - get_mro confirms c3 and pkg_gen monotonic\n" : "not ok 3\n");

{ package M3; sub who { "M3" } }
{ package Child; our @ISA; unshift @ISA, "M3"; }
my $gen3 = mro::get_pkg_gen("Child");
print($o->who() eq "M3" ? "ok 4 - live \@ISA unshift invalidated method cache\n" : "not ok 4\n");
print($gen3 > $gen2 ? "ok 5 - \@ISA mutation bumped pkg_gen\n" : "not ok 5\n");
