#!/usr/bin/env perl
# META: module=regex_engine class=breaker title=ReDoS Unicode property nested quantifier ^(\p{Letter}+-?\p{Letter}+)+$
use strict;
use warnings;
use utf8;

print "1..4\n";

my $re = qr/^(\p{Letter}+-?\p{Letter}+)+$/;
my $good = "αβγ-δεζ-ηθ";
my $bad1 = ("α" x 1800) . "?";
my $bad2 = ("漢" x 1800) . "0";

print +($good =~ $re ? "ok 1" : "not ok 1"), " - valid hyphenated Unicode letter string matches\n";
print +($bad1 !~ $re ? "ok 2" : "not ok 2"), " - 1800 Greek letters near-match rejected linearly\n";
print +($bad2 !~ $re ? "ok 3" : "not ok 3"), " - 1800 Han chars near-match rejected linearly\n";
print +("Ωα" =~ $re ? "ok 4" : "not ok 4"), " - minimal 2 Unicode letters match\n";
