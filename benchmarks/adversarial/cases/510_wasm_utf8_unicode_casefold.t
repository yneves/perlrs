#!/usr/bin/env perl
# META: module=wasm class=parity title=WASM UTF-8 CJK/emoji/Greek strings, substr, reverse, uc/lc/fc, \p{}
use strict;
use warnings;

use utf8;
use feature 'fc';

print "1..5\n";
my $s = "αβγ-日本語-☃";
print(length($s) == 9 ? "ok 1 - UTF-8 char length == 9\n" : "not ok 1\n");
print(substr($s, 4, 3) eq "日本語" ? "ok 2 - UTF-8 substr extracts CJK\n" : "not ok 2\n");
print(scalar(reverse("αβγ")) eq "γβα" ? "ok 3 - UTF-8 scalar reverse\n" : "not ok 3\n");
print(uc("café") eq "CAFÉ" && lc("CAFÉ") eq "café" && fc("Straße") eq "strasse" ? "ok 4 - Unicode uc/lc/fc\n" : "not ok 4\n");
my @uppers = ("AbCΔΩ123" =~ /(\p{Lu})/g);
print(join("", @uppers) eq "ACΔΩ" ? "ok 5 - \\p{Lu} matches Latin and Greek uppercase\n" : "not ok 5\n");
