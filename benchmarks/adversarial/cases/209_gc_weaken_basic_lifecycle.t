#!/usr/bin/env perl
# META: module=gc class=parity title=Scalar::Util weaken and isweak basic lifecycle
use strict;
use warnings;
use Scalar::Util qw(weaken isweak);

print "1..6\n";

my $strong = { key => "alpha", count => 42 };
my $weak   = $strong;

print +(!isweak($weak) ? "ok 1" : "not ok 1"), " - reference starts strong\n";
weaken($weak);
print +(isweak($weak) ? "ok 2" : "not ok 2"), " - isweak true after weaken\n";
print +(!isweak($strong) ? "ok 3" : "not ok 3"), " - original reference remains strong\n";
print +(defined($weak) && $weak->{key} eq "alpha" && $weak->{count} == 42 ? "ok 4" : "not ok 4"), " - weak ref derefs while strong ref alive\n";
undef $strong;
print +(!defined($weak) ? "ok 5" : "not ok 5"), " - weak ref becomes undef after last strong ref drops\n";
print +(!isweak($weak) ? "ok 6" : "not ok 6"), " - expired weak ref is no longer weak\n";
