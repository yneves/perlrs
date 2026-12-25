#!/usr/bin/env perl
# META: module=regex_engine class=parity title=Lazy +? *? ?? {m,n}? vs greedy quantifiers on delimited text
use strict;
use warnings;

print "1..5\n";

my $html = "<b>one</b> and <b>two</b>";
my ($greedy) = ($html =~ /<b>(.*)<\/b>/);
my ($lazy)   = ($html =~ /<b>(.*?)<\/b>/);
print +($greedy eq "one</b> and <b>two" ? "ok 1" : "not ok 1"), " - greedy .* spans across tags\n";
print +($lazy eq "one" ? "ok 2" : "not ok 2"), " - lazy .*? stops at first closing tag\n";

my @all_lazy = ($html =~ /<b>(.+?)<\/b>/g);
print +(join("|", @all_lazy) eq "one|two" ? "ok 3" : "not ok 3"), " - global lazy .+? extracts each tag body\n";

my ($q_lazy) = ("ab" =~ /(a??)(ab)/);
print +($q_lazy eq "" ? "ok 4" : "not ok 4"), " - lazy ?? prefers 0 repetitions\n";

my ($r_lazy, $r_greedy);
($r_lazy)   = ("aaaaa" =~ /(a{2,4}?)/);
($r_greedy) = ("aaaaa" =~ /(a{2,4})/);
print +($r_lazy eq "aa" && $r_greedy eq "aaaa" ? "ok 5" : "not ok 5"), " - {2,4}? takes min 2 vs {2,4} takes max 4\n";
