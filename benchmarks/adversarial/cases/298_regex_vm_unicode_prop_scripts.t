#!/usr/bin/env perl
# META: module=regex_vm class=parity title=Unicode script properties \p{Greek}, \p{Han}, \p{Hiragana}, \p{Cyrillic}, \p{Latin}
use strict;
use warnings;
use utf8;

print "1..5\n";

my $text = "Hello 世界 こんにちは カタカナ Привет Ελλάδα";
my ($lat) = ($text =~ /(\p{Latin}+)/);
my ($han) = ($text =~ /(\p{Han}+)/);
my ($hir) = ($text =~ /(\p{Hiragana}+)/);
my ($kat) = ($text =~ /(\p{Katakana}+)/);
my ($cyr) = ($text =~ /(\p{Cyrillic}+)/);
my ($grk) = ($text =~ /(\p{Greek}+)/);

print +($lat eq "Hello" && $han eq "世界" ? "ok 1" : "not ok 1"), " - \\p{Latin} and \\p{Han} extracted accurately\n";
print +($hir eq "こんにちは" ? "ok 2" : "not ok 2"), " - \\p{Hiragana} extracted accurately\n";
print +($kat eq "カタカナ" ? "ok 3" : "not ok 3"), " - \\p{Katakana} extracted accurately\n";
print +($cyr eq "Привет" ? "ok 4" : "not ok 4"), " - \\p{Cyrillic} extracted accurately\n";
print +($grk eq "Ελλάδα" ? "ok 5" : "not ok 5"), " - \\p{Greek} extracted accurately\n";
