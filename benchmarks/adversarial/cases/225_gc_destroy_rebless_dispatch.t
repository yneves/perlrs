#!/usr/bin/env perl
# META: module=gc class=parity title=Re-blessing an object dispatches DESTROY of new class
use strict;
use warnings;

package OldClass;
our $destroyed = 0;
sub new { bless { v => $_[1] }, $_[0] }
sub DESTROY { $destroyed++ }

package NewClass;
our $destroyed = 0;
sub DESTROY { $destroyed++ }

package main;
print "1..4\n";

{
    my $o = OldClass->new(1);
    bless $o, "NewClass";
    print +(ref($o) eq "NewClass" ? "ok 1" : "not ok 1"), " - object reblessed to NewClass\n";
}

print +($OldClass::destroyed == 0 ? "ok 2" : "not ok 2"), " - OldClass::DESTROY not invoked\n";
print +($NewClass::destroyed == 1 ? "ok 3" : "not ok 3"), " - NewClass::DESTROY invoked once\n";

{
    my $o2 = OldClass->new(2);
}
print +($OldClass::destroyed == 1 ? "ok 4" : "not ok 4"), " - non-reblessed OldClass invokes OldClass::DESTROY\n";
