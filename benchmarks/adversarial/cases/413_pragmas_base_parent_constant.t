#!/usr/bin/env perl
# META: module=stdlib class=parity title=base, parent, constant (scalar & multi-hash), if, and fields pragmas
use strict;
use warnings;

use constant PI => 3.14159;
use constant { RED => 1, GREEN => 2, BLUE => 4 };
use if 1, constant => ENABLED_FLAG => "ON";
use if 0, constant => DISABLED_FLAG => "OFF";

{ package RootBase; sub tag { "ROOT" } }
{ package ChildA; use base qw(RootBase); sub a { 11 } }
{ package ChildB; use parent -norequire, qw(RootBase); sub b { 22 } }
{
    package Point2D;
    use fields qw(x y);
    sub new { my ($c, $x, $y) = @_; my $s = bless { x => $x, y => $y }, $c; $s }
}

print "1..6\n";
print(abs(PI - 3.14159) < 1e-9 ? "ok 1 - scalar constant PI\n" : "not ok 1\n");
print((RED | GREEN | BLUE) == 7 ? "ok 2 - hashref multi-constant\n" : "not ok 2\n");
print(ENABLED_FLAG eq "ON" && !main->can("DISABLED_FLAG") ? "ok 3 - conditional use if pragma\n" : "not ok 3\n");
print(ChildA->isa("RootBase") && ChildA->tag() eq "ROOT" ? "ok 4 - use base sets \@ISA\n" : "not ok 4\n");
print(ChildB->isa("RootBase") && ChildB->tag() eq "ROOT" ? "ok 5 - use parent -norequire sets \@ISA\n" : "not ok 5\n");
my $pt = Point2D->new(3, 4);
print($pt->{x} == 3 && $pt->{y} == 4 ? "ok 6 - fields class works\n" : "not ok 6\n");
