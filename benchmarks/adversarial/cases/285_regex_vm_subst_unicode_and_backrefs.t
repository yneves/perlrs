#!/usr/bin/env perl
# META: module=regex_vm class=parity title=s///g on UTF-8 with case-conversion escapes \U \L \u \l \E
use strict;
use warnings;
use utf8;

print "1..5\n";

my $s = "hello world";
$s =~ s/\b(\w+)/ucfirst($1)/ge;
print +($s eq "Hello World" ? "ok 1" : "not ok 1"), " - ucfirst in s///ge capitalizes each ASCII word\n";

my $u = "αβγ δεζ";
$u =~ s/(\p{Greek}+)/uc($1)/ge;
print +($u eq "ΑΒΓ ΔΕΖ" ? "ok 2" : "not ok 2"), " - uc() in s///ge uppercases UTF-8 Greek\n";

my $mix = "FOO_BAR";
$mix =~ s/([A-Z]+)/lc($1)/ge;
print +($mix eq "foo_bar" ? "ok 3" : "not ok 3"), " - lc() in s///ge lowercases matches\n";

my $cjk = "東京=tokyo 大阪=osaka";
$cjk =~ s/(\p{Han}+)=(\w+)/$2($1)/g;
print +($cjk eq "tokyo(東京) osaka(大阪)" ? "ok 4" : "not ok 4"), " - UTF-8 Han capture reorder in s///g\n";

my $lc1 = "HELLO";
$lc1 =~ s/(.*)/lcfirst($1)/e;
print +($lc1 eq "hELLO" ? "ok 5" : "not ok 5"), " - lcfirst() in s///e lowercases only first character\n";
