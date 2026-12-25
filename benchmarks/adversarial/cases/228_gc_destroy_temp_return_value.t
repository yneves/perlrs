#!/usr/bin/env perl
# META: module=gc class=parity title=Void-context and temporary return values run DESTROY deterministically
use strict;
use warnings;

package TempObj;
our $destroyed = 0;
sub new { bless { n => $_[1] }, $_[0] }
sub val { $_[0]{n} }
sub DESTROY { $destroyed++ }

package main;
print "1..4\n";

{
    TempObj->new(1);
    TempObj->new(2);
}
print +($TempObj::destroyed == 2 ? "ok 1" : "not ok 1"), " - void-context constructors destroyed on block exit\n";

my $v;
{
    $v = TempObj->new(42)->val();
}
print +($v == 42 ? "ok 2" : "not ok 2"), " - chained method call on temp returned 42\n";
print +($TempObj::destroyed == 3 ? "ok 3" : "not ok 3"), " - chained temporary destroyed\n";

sub run_temp_loop {
    my $s = 0;
    for my $i (1 .. 10) {
        my $t = TempObj->new($i);
        $s += $t->val();
    }
    return $s;
}
my $sum = run_temp_loop();
print +($sum == 55 && $TempObj::destroyed == 13 ? "ok 4" : "not ok 4"), " - loop temporaries all destroyed cleanly\n";
