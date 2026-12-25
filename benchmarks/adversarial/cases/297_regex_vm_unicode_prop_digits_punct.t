#!/usr/bin/env perl
# META: module=regex_vm class=parity title=Unicode \p{Nd} multi-script digits, \p{Punct}, and \p{White_Space}
use strict;
use warnings;
use utf8;

print "1..4\n";

my $digits = "42 \x{0661}\x{0662} \x{0967}\x{0968} \x{FF19}";
my @runs = ($digits =~ /\p{Nd}+/g);
print +(scalar(@runs) == 4 && $runs[0] eq "42" && $runs[3] eq "\x{FF19}" ? "ok 1" : "not ok 1"), " - \\p{Nd}+ matches ASCII, Arabic-Indic, Devanagari, Fullwidth digits\n";

my @ws = ("a\x{00A0}b\x{2003}c" =~ /\P{White_Space}+/g);
print +(join(",", @ws) eq "a,b,c" ? "ok 2" : "not ok 2"), " - \\P{White_Space} splits across NBSP and EM SPACE\n";

my @p = ("hello, «world»! (ok)" =~ /\p{Punct}/g);
print +(scalar(@p) == 6 ? "ok 3" : "not ok 3"), " - \\p{Punct} matches ASCII and guillemet punctuation\n";

print +("Ⅳ" !~ /^\p{Nd}$/ ? "ok 4" : "not ok 4"), " - Roman numeral IV is Nl, not Nd\n";
