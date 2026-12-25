#!/usr/bin/env perl
# META: module=gc class=parity title=RAII DESTROY guards run deterministically on die inside eval
use strict;
use warnings;

package RailGuard;
our @cleaned;
sub new { bless { label => $_[1] }, $_[0] }
sub DESTROY { push @cleaned, $_[0]{label} }

package main;
print "1..5\n";

sub inner_boom {
    my $g2 = RailGuard->new("inner");
    die "kaboom!\n";
}

eval {
    my $g1 = RailGuard->new("outer");
    inner_boom();
};
my $err = $@;

print +($err eq "kaboom!\n" ? "ok 1" : "not ok 1"), " - exception propagated to eval\n";
print +(scalar(@RailGuard::cleaned) == 2 ? "ok 2" : "not ok 2"), " - both RAII guards cleaned up on unwind\n";
print +(join(",", @RailGuard::cleaned) eq "inner,outer" ? "ok 3" : "not ok 3"), " - unwind cleanup order is inner then outer\n";

@RailGuard::cleaned = ();
eval {
    my $g3 = RailGuard->new("nested_outer");
    eval {
        my $g4 = RailGuard->new("nested_inner");
        die "inner_err\n";
    };
    push @RailGuard::cleaned, "caught";
};
print +(join(",", @RailGuard::cleaned) eq "nested_inner,caught,nested_outer" ? "ok 4" : "not ok 4"), " - nested eval unwind timing exact\n";
print +($@ eq "" ? "ok 5" : "not ok 5"), " - outer eval succeeded cleanly\n";
