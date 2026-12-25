#!/usr/bin/env perl
# META: module=regex_vm class=parity title=s///r non-destructive substitution in pipelines and map
use strict;
use warnings;

print "1..5\n";

my $orig = "hello world";
my $copy = $orig =~ s/world/perlrs/r;
print +($orig eq "hello world" && $copy eq "hello perlrs" ? "ok 1" : "not ok 1"), " - s///r leaves original untouched and returns modified copy\n";

my $nomatch = $orig =~ s/zzz/yyy/r;
print +($nomatch eq "hello world" ? "ok 2" : "not ok 2"), " - non-matching s///r returns copy of original\n";

my @clean = map { s/^\s+|\s+$//gr } ("  alpha ", "\tbeta\n", " gamma  ");
print +(join(",", @clean) eq "alpha,beta,gamma" ? "ok 3" : "not ok 3"), " - s///gr inside map trims without mutating input\n";

my $chained = ("  foo_bar  " =~ s/^\s+|\s+$//gr) =~ s/_/-/gr;
print +($chained eq "foo-bar" ? "ok 4" : "not ok 4"), " - chained s///gr pipeline works cleanly\n";

my $up = "a1 b2" =~ s/([a-z])(\d)/uc($1) . ($2 * 2)/ger;
print +($up eq "A2 B4" ? "ok 5" : "not ok 5"), " - combined s///ger works cleanly\n";
