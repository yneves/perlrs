#!/usr/bin/env perl
# META: module=regex_engine class=parity title=Positive and negative lookbehinds for prefixes and escapes
use strict;
use warnings;

print "1..5\n";

my @prices = ('$10 EUR20 $35 GBP40 $99' =~ /(?<=\$)\d+/g);
print +(join(",", @prices) eq "10,35,99" ? "ok 1" : "not ok 1"), " - positive lookbehind extracts USD amounts\n";

my @non_usd = ('100 $200 300 $400' =~ /(?<!\$)\b\d+/g);
print +(join(",", @non_usd) eq "100,300" ? "ok 2" : "not ok 2"), " - negative lookbehind skips USD amounts\n";

my $text = 'say \"hi\" and "bye"';
my @unesc = ($text =~ /(?<!\\)"/g);
print +(scalar(@unesc) == 2 ? "ok 3" : "not ok 3"), " - negative lookbehind ignores escaped quotes\n";

print +("pre_target" =~ /(?<=pre_)target/ ? "ok 4" : "not ok 4"), " - multi-char positive lookbehind matches\n";
print +("pre_target" !~ /(?<!pre_)target/ ? "ok 5" : "not ok 5"), " - multi-char negative lookbehind rejects\n";
