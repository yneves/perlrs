#!/usr/bin/env perl
# META: module=regex_vm class=parity title=tr/// first-mapping-wins duplicates and Unicode transliteration
use strict;
use warnings;
use utf8;

print "1..4\n";

my $dup = "aaa";
$dup =~ tr/aaa/xyz/;
print +($dup eq "xxx" ? "ok 1" : "not ok 1"), " - duplicate search char uses first mapping\n";

my $gr = "αβγδε";
my $cnt = ($gr =~ tr/α-ε/Α-Ε/);
print +($cnt == 5 && $gr eq "ΑΒΓΔΕ" ? "ok 2" : "not ok 2"), " - Unicode Greek range transliteration\n";

my $fw = "０１２３４５６７８９";
$fw =~ tr/０-９/0-9/;
print +($fw eq "0123456789" ? "ok 3" : "not ok 3"), " - fullwidth digits to ASCII via tr///\n";

my $del = "aαbβcγ";
my $only_ascii = $del =~ tr/α-ω//dr;
print +($only_ascii eq "abc" && $del eq "aαbβcγ" ? "ok 4" : "not ok 4"), " - Unicode tr///dr deletes Greek non-destructively\n";
