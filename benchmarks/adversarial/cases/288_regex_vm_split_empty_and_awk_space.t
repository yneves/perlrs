#!/usr/bin/env perl
# META: module=regex_vm class=parity title=split // character split (ASCII+UTF-8) and split ' ' awk whitespace mode
use strict;
use warnings;
use utf8;

print "1..5\n";

my @chars = split(//, "perl");
print +(join("-", @chars) eq "p-e-r-l" ? "ok 1" : "not ok 1"), " - split // splits ASCII characters\n";

my @uchars = split(//, "αβ漢");
print +(scalar(@uchars) == 3 && $uchars[2] eq "漢" ? "ok 2" : "not ok 2"), " - split // splits UTF-8 codepoints\n";

my @awk = split(' ', "  \t alpha   beta\n\tgamma  ");
print +(scalar(@awk) == 3 && join(",", @awk) eq "alpha,beta,gamma" ? "ok 3" : "not ok 3"), " - split ' ' strips leading/trailing and collapses whitespace\n";

my @lit = split(/ /, "  a  b ");
print +(scalar(@lit) == 5 && join("|", @lit) eq "||a||b" ? "ok 4" : "not ok 4"), " - split / / differs from split ' ' by keeping empty fields\n";

my @empty_awk = split(' ', "   \t\n  ");
print +(scalar(@empty_awk) == 0 ? "ok 5" : "not ok 5"), " - split ' ' on whitespace-only string yields empty list\n";
