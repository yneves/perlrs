#!/usr/bin/env perl
# META: module=regex_engine class=parity title=Nested capture numbering, undef optional captures, and leftmost alternation
use strict;
use warnings;

print "1..5\n";

my $s = "2026-12-25";
$s =~ /^((\d{4})-(\d{2})-(\d{2}))$/;
print +($1 eq "2026-12-25" && $2 eq "2026" && $3 eq "12" && $4 eq "25" ? "ok 1" : "not ok 1"), " - nested capture indices follow left-paren order\n";

my $opt = "ac";
$opt =~ /^(a)(b)?(c)$/;
print +($1 eq "a" && !defined($2) && $3 eq "c" ? "ok 2" : "not ok 2"), " - unmatched optional group is undef\n";

my $empty = "ac";
$empty =~ /^(a)(b*)(c)$/;
print +(defined($2) && $2 eq "" ? "ok 3" : "not ok 3"), " - matched zero-length group is defined empty string\n";

my $alt = "foobar";
$alt =~ /(foo|foobar)/;
print +($1 eq "foo" ? "ok 4" : "not ok 4"), " - Perl NFA leftmost-first alternation picks foo over foobar\n";

my $nc = "ab12";
$nc =~ /^(?:ab)(\d+)$/;
print +($1 eq "12" ? "ok 5" : "not ok 5"), " - non-capturing (?:...) skipped in capture numbering\n";
