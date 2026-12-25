#!/usr/bin/env perl
# META: module=builtins class=parity title=sort ASCII, numeric, reverse, multi-key record sort, and named sub comparator
use strict;
use warnings;

print "1..5\n";

my @nums = (10, 2, 100, 21, 3);
print +(join(",", sort @nums) eq "10,100,2,21,3" ? "ok 1" : "not ok 1"), " - default sort is lexicographical\n";
print +(join(",", sort { $a <=> $b } @nums) eq "2,3,10,21,100" ? "ok 2" : "not ok 2"), " - numeric ascending comparator exact\n";
print +(join(",", sort { $b <=> $a } @nums) eq "100,21,10,3,2" ? "ok 3" : "not ok 3"), " - numeric descending comparator exact\n";

my @recs = (
    { dept => "eng", sal => 120 },
    { dept => "ops", sal => 90  },
    { dept => "eng", sal => 150 },
    { dept => "ops", sal => 110 },
);
my @sorted = sort { $a->{dept} cmp $b->{dept} || $b->{sal} <=> $a->{sal} } @recs;
my $summary = join(";", map { "$_->{dept}:$_->{sal}" } @sorted);
print +($summary eq "eng:150;eng:120;ops:110;ops:90" ? "ok 4" : "not ok 4"), " - multi-key dept asc + salary desc exact\n";

sub by_ci { lc($a) cmp lc($b) || $a cmp $b }
my @words = sort by_ci qw(banana Apple apricot Banana);
print +(join(",", @words) eq "Apple,apricot,Banana,banana" ? "ok 5" : "not ok 5"), " - named subroutine comparator exact\n";
