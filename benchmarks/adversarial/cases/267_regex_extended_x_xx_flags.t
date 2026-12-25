#!/usr/bin/env perl
# META: module=regex_engine class=parity title=Extended /x comments+whitespace and /xx bracket whitespace
use strict;
use warnings;

print "1..5\n";

my $re_x = qr{
    ^
    (?<year>  \d{4} ) -   # 4-digit year
    (?<month> \d{2} ) -   # 2-digit month
    (?<day>   \d{2} )     # 2-digit day
    $
}x;

print +("2026-07-19" =~ $re_x && $+{year} eq "2026" && $+{day} eq "19" ? "ok 1" : "not ok 1"), " - /x ignores whitespace and # comments\n";
print +("a b" =~ /a \  b/x ? "ok 2" : "not ok 2"), " - escaped space matches literally under /x\n";
print +("a#b" =~ /a \# b/x ? "ok 3" : "not ok 3"), " - escaped hash matches literally under /x\n";
print +(" " =~ /[ a b ]/x ? "ok 4" : "not ok 4"), " - single /x keeps space literal inside [...]\n";
print +("a" =~ /[ a b ]/xx && " " !~ /[ a b ]/xx ? "ok 5" : "not ok 5"), " - /xx ignores unescaped space inside [...]\n";
