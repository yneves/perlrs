#!/usr/bin/env perl
# META: module=regex_vm class=parity title=s///ge evaluating Perl expressions in replacements
use strict;
use warnings;

print "1..5\n";

my $s = "items: 3, 7, 12";
$s =~ s/(\d+)/$1 * $1/ge;
print +($s eq "items: 9, 49, 144" ? "ok 1" : "not ok 1"), " - s///ge squared every integer\n";

my $hex = "0x10 + 0xff = 0x10f";
$hex =~ s/0x([0-9a-f]+)/hex($1)/gei;
print +($hex eq "16 + 255 = 271" ? "ok 2" : "not ok 2"), " - s///gei decoded hex literals\n";

my %map = ( a => "ALPHA", b => "BETA", c => "GAMMA" );
my $tpl = "run [a] then [b] or [x] then [c]";
$tpl =~ s/\[(\w+)\]/exists $map{$1} ? $map{$1} : "UNKNOWN"/ge;
print +($tpl eq "run ALPHA then BETA or UNKNOWN then GAMMA" ? "ok 3" : "not ok 3"), " - s///ge hash lookup with fallback\n";

my $seq = "x x x x";
my $n = 0;
$seq =~ s/x/++$n/ge;
print +($seq eq "1 2 3 4" ? "ok 4" : "not ok 4"), " - stateful counter in s///ge\n";

my $pct = "hello%20world%21";
$pct =~ s/%([0-9A-Fa-f]{2})/chr(hex($1))/ge;
print +($pct eq "hello world!" ? "ok 5" : "not ok 5"), " - URL percent-decoding via s///ge\n";
