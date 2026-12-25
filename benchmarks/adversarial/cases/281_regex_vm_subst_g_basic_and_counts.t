#!/usr/bin/env perl
# META: module=regex_vm class=parity title=s///g replacement counts, capture interpolation, and single vs global
use strict;
use warnings;

print "1..5\n";

my $s = "one two one three one";
my $c1 = ($s =~ s/one/ONE/);
print +($c1 == 1 && $s eq "ONE two one three one" ? "ok 1" : "not ok 1"), " - non-global s/// replaces first match only\n";

my $c2 = ($s =~ s/one/1/g);
print +($c2 == 2 && $s eq "ONE two 1 three 1" ? "ok 2" : "not ok 2"), " - /g replaces remaining 2 occurrences and returns 2\n";

my $c3 = ($s =~ s/zzz/ZZZ/g);
print +(!$c3 && $c3 eq "" ? "ok 3" : "not ok 3"), " - non-matching s///g returns false empty string\n";

my $pairs = "a=1 b=2 c=3";
$pairs =~ s/(\w+)=(\d+)/$2:$1/g;
print +($pairs eq "1:a 2:b 3:c" ? "ok 4" : "not ok 4"), " - capture swap \$2:\$1 in s///g\n";

my $delim = "foo/bar/baz";
$delim =~ s{/}{::}g;
print +($delim eq "foo::bar::baz" ? "ok 5" : "not ok 5"), " - alternate brace delimiters s{}{}g\n";
