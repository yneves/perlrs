#!/usr/bin/env perl
# META: module=regex_vm class=parity title=Unicode \p{Emoji} matching and stripping in UTF-8 text
use strict;
use warnings;
use utf8;

print "1..4\n";

my $msg = "Ship 🚀 fast 🔥 today 🎉!";
my @em = ($msg =~ /\p{Emoji}/g);
print +(scalar(@em) == 3 ? "ok 1" : "not ok 1"), " - \\p{Emoji} matched all 3 pictographic emoji\n";

my $clean = $msg =~ s/\p{Emoji}//gr;
$clean =~ s/\s+/ /g;
print +($clean eq "Ship fast today !" ? "ok 2" : "not ok 2"), " - s/\\p{Emoji}//gr stripped emoji cleanly\n";

print +("abc" !~ /\p{Emoji}/ ? "ok 3" : "not ok 3"), " - ASCII letters do not match \\p{Emoji}\n";
print +("漢字" !~ /\p{Emoji}/ ? "ok 4" : "not ok 4"), " - Han characters do not match \\p{Emoji}\n";
