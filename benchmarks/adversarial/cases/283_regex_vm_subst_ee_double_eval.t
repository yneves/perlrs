#!/usr/bin/env perl
# META: module=regex_vm class=parity title=s///gee double-evaluation expressions and template interpolation
use strict;
use warnings;

print "1..4\n";

my $expr = "sum={{2+3}}, prod={{6*7}}";
$expr =~ s/\{\{([0-9+*]+)\}\}/$1/gee;
print +($expr eq "sum=5, prod=42" ? "ok 1" : "not ok 1"), " - s///gee evaluated arithmetic inside {{...}}\n";

my $x = 10;
my $y = 25;
my $code = 'val=$x+$y';
$code =~ s/\$x\+\$y/'$x + $y'/ee;
print +($code eq "val=35" ? "ok 2" : "not ok 2"), " - s///ee evaluated constructed expression with lexicals\n";

my $str = "a=2 b=4 c=8";
$str =~ s/(\d+)/"$1 * 10"/gee;
print +($str eq "a=20 b=40 c=80" ? "ok 3" : "not ok 3"), " - s///gee scaled all numbers by 10\n";

my $calls = 0;
my $t = "k k";
$t =~ s/k/'"' . (++$calls) . '"'/gee;
print +($t eq "1 2" && $calls == 2 ? "ok 4" : "not ok 4"), " - s///gee ran side effects exact count\n";
