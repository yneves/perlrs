#!/usr/bin/env perl
# META: module=builtins class=parity title=reverse in list context, scalar context, multi-arg concat, and UTF-8
use strict;
use warnings;
use utf8;

print "1..5\n";

my @list = reverse (1, 2, 3, 4, 5);
print +(join(",", @list) eq "5,4,3,2,1" ? "ok 1" : "not ok 1"), " - list-context reverse flips element order\n";

my $s1 = scalar reverse "perlrs";
print +($s1 eq "srlrep" ? "ok 2" : "not ok 2"), " - scalar-context reverse reverses characters\n";

my $s2 = scalar reverse ("ab", "cd", "ef");
print +($s2 eq "fedcba" ? "ok 3" : "not ok 3"), " - scalar reverse concatenates list then reverses\n";

my $u = scalar reverse "αβγ漢";
print +($u eq "漢γβα" ? "ok 4" : "not ok 4"), " - scalar reverse reverses UTF-8 codepoints without corrupting bytes\n";

my %orig = ( a => 1, b => 2, c => 3 );
my %inv  = reverse %orig;
print +($inv{1} eq "a" && $inv{2} eq "b" && $inv{3} eq "c" ? "ok 5" : "not ok 5"), " - list reverse inverts hash key-value pairs\n";
