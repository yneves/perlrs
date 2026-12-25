#!/usr/bin/env perl
# META: module=wasm class=parity title=WASM mro C3 diamond linearization, next::method, and live @ISA update
use strict;
use warnings;

use mro;
{ package WC_A; use mro 'c3'; sub path { "A" } }
{ package WC_B; use mro 'c3'; our @ISA = qw(WC_A); sub path { "B>" . $_[0]->next::method() } }
{ package WC_C; use mro 'c3'; our @ISA = qw(WC_A); sub path { "C>" . $_[0]->next::method() } }
{ package WC_D; use mro 'c3'; our @ISA = qw(WC_B WC_C); sub path { "D>" . $_[0]->next::method() } }
{ package WC_E; use mro 'c3'; sub path { "E>" . $_[0]->next::method() } }

print "1..4\n";
my $lin = mro::get_linear_isa("WC_D");
print(join(",", @$lin) eq "WC_D,WC_B,WC_C,WC_A" ? "ok 1 - C3 linearization order exact\n" : "not ok 1\n");

my $d = bless {}, "WC_D";
print($d->path() eq "D>B>C>A" ? "ok 2 - next::method diamond chain exact\n" : "not ok 2\n");

unshift @WC_D::ISA, "WC_E";
print($d->path() eq "D>E>B>C>A" ? "ok 3 - live \@ISA mutation updated C3 chain\n" : "not ok 3 - " . $d->path() . "\n");
print(mro::get_mro("WC_D") eq "c3" ? "ok 4 - get_mro confirms c3\n" : "not ok 4\n");
