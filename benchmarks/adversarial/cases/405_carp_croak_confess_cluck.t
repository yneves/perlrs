#!/usr/bin/env perl
# META: module=stdlib class=parity title=Carp carp/cluck warnings and croak/confess exception attribution
use strict;
use warnings;

{
    package HelperLib;
    use Carp qw(carp cluck croak confess);
    sub do_croak   { croak "die_msg" }
    sub do_confess { confess "stack_msg" }
}

print "1..5\n";
my $w1 = qx("$^X" -MCarp=carp -e 'carp "warn_msg"' 2>&1);
print($w1 =~ /warn_msg/ ? "ok 1 - carp emits warning to stderr\n" : "not ok 1 - [$w1]\n");

my $w2 = qx("$^X" -MCarp=cluck -e 'cluck "cluck_msg"' 2>&1);
print($w2 =~ /cluck_msg/ ? "ok 2 - cluck emits stack warning to stderr\n" : "not ok 2 - [$w2]\n");

eval { HelperLib::do_croak() };
print($@ =~ /die_msg/ ? "ok 3 - croak dies with message\n" : "not ok 3\n");

eval { HelperLib::do_confess() };
print($@ =~ /stack_msg/ ? "ok 4 - confess dies with message\n" : "not ok 4\n");

print($@ =~ /line \d+/ ? "ok 5 - Carp message includes line attribution\n" : "not ok 5\n");
