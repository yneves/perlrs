#!/usr/bin/env perl
# META: module=builtins class=parity title=grep and map scalar/list context, aliasing $_, expansion, and chained pipelines
use strict;
use warnings;

print "1..6\n";

my @nums = (1 .. 10);
my @evens = grep { $_ % 2 == 0 } @nums;
my $odd_cnt = grep { $_ % 2 == 1 } @nums;
print +(join(",", @evens) eq "2,4,6,8,10" ? "ok 1" : "not ok 1"), " - list grep extracts evens\n";
print +($odd_cnt == 5 ? "ok 2" : "not ok 2"), " - scalar grep returns exact match count\n";

my @expanded = map { ($_, $_ * 10) } (1, 2, 3);
print +(join(",", @expanded) eq "1,10,2,20,3,30" ? "ok 3" : "not ok 3"), " - map multi-element expansion works\n";

my $map_cnt = scalar map { ($_, $_) } (1, 2, 3);
print +($map_cnt == 6 ? "ok 4" : "not ok 4"), " - scalar map returns output element count\n";

my @mut = (1, 2, 3);
my @dummy = map { $_ *= 2 } @mut;
print +(join(",", @mut) eq "2,4,6" ? "ok 5" : "not ok 5"), " - map aliases \$_ to source elements\n";

my @pipe = sort { $b <=> $a } map { $_ * $_ } grep { $_ % 2 == 1 } (1 .. 9);
print +(join(",", @pipe) eq "81,49,25,9,1" ? "ok 6" : "not ok 6"), " - chained sort->map->grep pipeline exact\n";
