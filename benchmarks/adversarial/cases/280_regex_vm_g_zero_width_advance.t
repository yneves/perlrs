#!/usr/bin/env perl
# META: module=regex_vm class=parity title=Global s///g with zero-width lookahead, \B, ^, and $ advances cleanly
use strict;
use warnings;

print "1..5\n";

my $ins = "abc";
$ins =~ s/(?=.)/-/g;
print +($ins eq "-a-b-c" ? "ok 1" : "not ok 1"), " - zero-width lookahead s///g inserts before each char\n";

my $pad = "123";
$pad =~ s/\B/./g;
print +($pad eq "1.2.3" ? "ok 2" : "not ok 2"), " - s/\\B/./g inserts between adjacent digits\n";

my $empty = "";
my $cnt = ($empty =~ s/^/X/g);
print +($cnt == 1 && $empty eq "X" ? "ok 3" : "not ok 3"), " - zero-width match on empty string fires exactly once\n";

my $ml = "a\nb\nc";
$ml =~ s/^/> /mg;
print +($ml eq "> a\n> b\n> c" ? "ok 4" : "not ok 4"), " - multiline zero-width ^ inserts prefix on every line\n";

my $num = "123456789";
$num =~ s/(?<=\d)(?=(\d{3})+$)/_/g;
print +($num eq "123_456_789" ? "ok 5" : "not ok 5"), " - zero-width lookbehind+lookahead grouping works globally\n";
