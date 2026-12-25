#!/usr/bin/env perl
# META: module=regex_vm class=parity title=split with capturing groups interleaves delimiters and undef optionals
use strict;
use warnings;

print "1..5\n";

my @parts = split(/([+\-*])/, "10+20-5*3");
print +(join("|", @parts) eq "10|+|20|-|5|*|3" ? "ok 1" : "not ok 1"), " - single capture group interleaves operators\n";

my @multi = split(/([,;])/, "a,b;c");
print +(join("|", @multi) eq "a|,|b|;|c" ? "ok 2" : "not ok 2"), " - character-class capture delimiter preserves both separators\n";

my @tags = split(/(<[^>]+>)/, "hi<b>bold</b>end");
print +(join("|", @tags) eq "hi|<b>|bold|</b>|end" ? "ok 3" : "not ok 3"), " - HTML tag delimiter capture split\n";

my @lim = split(/(:)/, "a:b:c:d", 2);
print +(join("|", @lim) eq "a|:|b:c:d" ? "ok 4" : "not ok 4"), " - capture split respects positive limit\n";

my @lead = split(/(-)/, "-x-");
print +(join("|", @lead) eq "|-|x|-" ? "ok 5" : "not ok 5"), " - leading/trailing capture delimiters handled accurately\n";
