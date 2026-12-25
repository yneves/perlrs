#!/usr/bin/env perl
# META: module=regex_vm class=parity title=\X extended grapheme clusters with combining marks and accents
use strict;
use warnings;
use utf8;

print "1..5\n";

my $decomposed = "cafe\x{0301}"; # c, a, f, e+combining_acute
my @g1 = ($decomposed =~ /\X/g);
print +(scalar(@g1) == 4 && $g1[3] eq "e\x{0301}" ? "ok 1" : "not ok 1"), " - \\X treats e+combining acute as 1 grapheme\n";

my $stacked = "a\x{0301}\x{0308}b"; # a with 2 combining marks, then b
my @g2 = ($stacked =~ /\X/g);
print +(scalar(@g2) == 2 && $g2[0] eq "a\x{0301}\x{0308}" && $g2[1] eq "b" ? "ok 2" : "not ok 2"), " - \\X groups multi-mark combining stack\n";

my $crlf = "x\r\ny";
my @g3 = ($crlf =~ /\X/g);
print +(scalar(@g3) == 3 && $g3[1] eq "\r\n" ? "ok 3" : "not ok 3"), " - \\X keeps CRLF as single grapheme cluster\n";

my $mixed = "A漢e\x{0300}!";
my @g4 = ($mixed =~ /\X/g);
print +(scalar(@g4) == 4 ? "ok 4" : "not ok 4"), " - mixed ASCII, Han, combining sequence yields 4 clusters\n";

my $rev = join("", reverse @g1);
print +($rev eq "e\x{0301}fac" ? "ok 5" : "not ok 5"), " - grapheme-safe string reversal preserves combining mark\n";
