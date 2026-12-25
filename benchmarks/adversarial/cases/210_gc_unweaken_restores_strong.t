#!/usr/bin/env perl
# META: module=gc class=parity title=Scalar::Util unweaken promotes weak ref back to strong
use strict;
use warnings;
use Scalar::Util qw(weaken isweak unweaken);

print "1..5\n";

my $orig = { payload => "survivor" };
my $ref  = $orig;
weaken($ref);
print +(isweak($ref) ? "ok 1" : "not ok 1"), " - ref is weak before unweaken\n";

unweaken($ref);
print +(!isweak($ref) ? "ok 2" : "not ok 2"), " - isweak false after unweaken\n";

undef $orig;
print +(defined($ref) ? "ok 3" : "not ok 3"), " - target survives dropping original strong ref\n";
print +($ref->{payload} eq "survivor" ? "ok 4" : "not ok 4"), " - payload readable via unweakened ref\n";

my $ref2 = $ref;
weaken($ref2);
undef $ref;
print +(!defined($ref2) ? "ok 5" : "not ok 5"), " - re-weakened ref expires when last strong ref drops\n";
