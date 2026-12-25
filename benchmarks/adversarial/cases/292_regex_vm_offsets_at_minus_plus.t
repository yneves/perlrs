#!/usr/bin/env perl
# META: module=regex_vm class=parity title=Match offset arrays @- and @+ including unmatched optional captures
use strict;
use warnings;
use utf8;

print "1..5\n";

my $s = "xx[foo:42]yy";
$s =~ /\[([a-z]+):(\d+)\]/;
print +($-[0] == 2 && $+[0] == 10 ? "ok 1" : "not ok 1"), " - full match offsets @-[0]=2 @+[0]=10\n";
print +($-[1] == 3 && $+[1] == 6 && $-[2] == 7 && $+[2] == 9 ? "ok 2" : "not ok 2"), " - subcapture offsets match exact spans\n";
print +(substr($s, $-[1], $+[1] - $-[1]) eq "foo" ? "ok 3" : "not ok 3"), " - substr with @-/@+ reconstructs capture\n";

"ac" =~ /(a)(b)?(c)/;
print +($-[1] == 0 && $+[1] == 1 && !defined($-[2]) && !defined($+[2]) && $-[3] == 1 && $+[3] == 2 ? "ok 4" : "not ok 4"), " - unmatched optional group has undef in @-/@+\n";

my $u = "αβ[γδ]ε";
$u =~ /\[(\p{Greek}+)\]/;
print +($-[0] == 2 && $+[0] == 6 && $-[1] == 3 && $+[1] == 5 ? "ok 5" : "not ok 5"), " - UTF-8 @-/@+ report character offsets\n";
