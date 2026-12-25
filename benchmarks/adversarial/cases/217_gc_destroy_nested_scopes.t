#!/usr/bin/env perl
# META: module=gc class=parity title=Deterministic DESTROY on loop iterations, last, next, and early return
use strict;
use warnings;

package Scoped;
our @log;
sub new { bless { id => $_[1] }, $_[0] }
sub DESTROY { push @log, $_[0]{id} }

package main;
print "1..4\n";

sub early_ret {
    my $a = Scoped->new("ret_a");
    return 7 if $_[0];
    my $b = Scoped->new("ret_b");
    return 9;
}

for my $i (1 .. 4) {
    my $g = Scoped->new("loop_$i");
    next if $i == 2;
    last if $i == 3;
}
print +(join(",", @Scoped::log) eq "loop_1,loop_2,loop_3" ? "ok 1" : "not ok 1"), " - loop next/last destroyed each iteration\n";

@Scoped::log = ();
my $v = early_ret(1);
print +($v == 7 && join(",", @Scoped::log) eq "ret_a" ? "ok 2" : "not ok 2"), " - early return destroyed local guard\n";

@Scoped::log = ();
my $v2 = early_ret(0);
print +($v2 == 9 && scalar(@Scoped::log) == 2 ? "ok 3" : "not ok 3"), " - normal return destroyed both guards\n";
my %h = map { $_ => 1 } @Scoped::log;
print +($h{ret_a} && $h{ret_b} ? "ok 4" : "not ok 4"), " - both ret_a and ret_b destroyed\n";
