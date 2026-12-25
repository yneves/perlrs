#!/usr/bin/env perl
# META: module=gc class=breaker title=Blessed 3-package cycle Alpha-Beta-Gamma DESTROY
use strict;
use warnings;

package Alpha; our $d = 0; sub new { bless { id => $_[1] }, $_[0] } sub DESTROY { $d++ }
package Beta;  our $d = 0; sub new { bless { id => $_[1] }, $_[0] } sub DESTROY { $d++ }
package Gamma; our $d = 0; sub new { bless { id => $_[1] }, $_[0] } sub DESTROY { $d++ }

package main;
print "1..4\n";

for my $i (1 .. 12_000) {
    my $a = Alpha->new($i);
    my $b = Beta->new($i);
    my $g = Gamma->new($i);
    $a->{next} = $b;
    $b->{next} = $g;
    $g->{next} = $a;
}

print +($Alpha::d >= 5_000 ? "ok 1" : "not ok 1"), " - Alpha DESTROY ran ($Alpha::d/12000)\n";
print +($Beta::d  >= 5_000 ? "ok 2" : "not ok 2"), " - Beta DESTROY ran ($Beta::d/12000)\n";
print +($Gamma::d >= 5_000 ? "ok 3" : "not ok 3"), " - Gamma DESTROY ran ($Gamma::d/12000)\n";
print +($Alpha::d <= 12_000 && $Beta::d <= 12_000 && $Gamma::d <= 12_000 ? "ok 4" : "not ok 4"), " - no excess DESTROY calls\n";
