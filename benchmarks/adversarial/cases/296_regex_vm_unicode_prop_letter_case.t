#!/usr/bin/env perl
# META: module=regex_vm class=parity title=Unicode general category properties \p{Letter}, \p{Lu}, \p{Ll}, \P{Letter}
use strict;
use warnings;
use utf8;

print "1..5\n";

my $s = "Abc123 Ωω Дд 漢字 !?";
my @letters = ($s =~ /\p{Letter}+/g);
print +(join("|", @letters) eq "Abc|Ωω|Дд|漢字" ? "ok 1" : "not ok 1"), " - \\p{Letter}+ matches Latin, Greek, Cyrillic, Han\n";

my @upper = ($s =~ /\p{Lu}/g);
print +(join("", @upper) eq "AΩД" ? "ok 2" : "not ok 2"), " - \\p{Lu} matches uppercase across scripts\n";

my @lower = ($s =~ /\p{Ll}/g);
print +(join("", @lower) eq "bcωд" ? "ok 3" : "not ok 3"), " - \\p{Ll} matches lowercase across scripts\n";

my @nonlet = ("a1!b2?" =~ /\P{Letter}+/g);
print +(join("|", @nonlet) eq "1!|2?" ? "ok 4" : "not ok 4"), " - \\P{Letter}+ matches negated non-letter runs\n";

print +("É" =~ /^\p{Lu}$/ && "é" =~ /^\p{Ll}$/ ? "ok 5" : "not ok 5"), " - accented Latin-1 case properties exact\n";
