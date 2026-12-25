#!/usr/bin/env perl
# META: module=builtins class=parity title=exists/delete on hash keys, slices, undef values, and zero autovivification
use strict;
use warnings;

print "1..5\n";

my %h = ( a => 1, b => undef, c => 0, d => "" );
print +(exists($h{b}) && !defined($h{b}) && exists($h{c}) && exists($h{d}) ? "ok 1" : "not ok 1"), " - exists distinguishes undef/0/empty from missing key\n";
print +(!exists($h{missing}) ? "ok 2" : "not ok 2"), " - missing key reports exists false\n";

my @removed = delete @h{qw(a c)};
print +(join(",", @removed) eq "1,0" && !exists($h{a}) && !exists($h{c}) && exists($h{b}) ? "ok 3" : "not ok 3"), " - hash slice delete removes exact keys and returns values\n";

my %deep;
my $ex = exists $deep{x};
print +(!$ex && scalar(keys %deep) == 0 ? "ok 4" : "not ok 4"), " - exists check does not autovivify checked hash key\n";

my $del_single = delete $h{b};
print +(!defined($del_single) && !exists($h{b}) && scalar(keys %h) == 1 ? "ok 5" : "not ok 5"), " - deleting undef-valued key removes it cleanly\n";
