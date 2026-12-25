#!/usr/bin/env perl
# META: module=gc class=parity title=Weak references stored inside hash values and array slots
use strict;
use warnings;
use Scalar::Util qw(weaken isweak);

print "1..5\n";

my $obj = { name => "slot" };
my %h = ( ref => $obj );
my @a = ( $obj );
weaken($h{ref});
weaken($a[0]);

print +(isweak($h{ref}) && isweak($a[0]) ? "ok 1" : "not ok 1"), " - container elements weakened\n";
print +($h{ref}{name} eq "slot" && $a[0]{name} eq "slot" ? "ok 2" : "not ok 2"), " - container weak refs deref cleanly\n";

undef $obj;
print +(!defined($h{ref}) ? "ok 3" : "not ok 3"), " - hash value weak ref expired\n";
print +(!defined($a[0]) ? "ok 4" : "not ok 4"), " - array element weak ref expired\n";
print +(exists($h{ref}) && scalar(@a) == 1 ? "ok 5" : "not ok 5"), " - hash key and array slot still exist as undef\n";
