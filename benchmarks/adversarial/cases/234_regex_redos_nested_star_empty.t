#!/usr/bin/env perl
# META: module=regex_engine class=breaker title=ReDoS nullable nested star ^(a*b?a+)+$ and ^([a-z]*_?[a-z]+)+$
use strict;
use warnings;

print "1..4\n";

my $re1 = qr/^(a*b?a+)+$/;
my $re2 = qr/^([a-z]*_?[a-z]+)+$/;
my $good = "aabaaabaa";
my $bad1 = ("a" x 2500) . "!";
my $bad2 = ("abc" x 800) . "!";

print +($good =~ $re1 ? "ok 1" : "not ok 1"), " - valid nullable star+optional+plus matches\n";
print +($bad1 !~ $re1 ? "ok 2" : "not ok 2"), " - 2500-char nullable star bomb rejected linearly\n";
print +($bad2 !~ $re2 ? "ok 3" : "not ok 3"), " - 2400-char nullable class star bomb rejected linearly\n";
print +("a" =~ $re1 && "z" =~ $re2 ? "ok 4" : "not ok 4"), " - minimal 1-char match succeeds via nullable star\n";
