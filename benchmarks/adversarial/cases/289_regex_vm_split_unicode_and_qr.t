#!/usr/bin/env perl
# META: module=regex_vm class=parity title=split with Unicode delimiters and compiled qr// patterns
use strict;
use warnings;
use utf8;

print "1..4\n";

my $s = "東京、大阪、京都、札幌";
my @cities = split(/、/, $s);
print +(scalar(@cities) == 4 && $cities[0] eq "東京" && $cities[3] eq "札幌" ? "ok 1" : "not ok 1"), " - split on ideographic comma U+3001\n";

my $sep = qr/\s*AND\s*/i;
my @terms = split($sep, "a and b AND c AnD d");
print +(join("|", @terms) eq "a|b|c|d" ? "ok 2" : "not ok 2"), " - split with case-insensitive qr// delimiter\n";

my $psep = qr/\p{Punct}+/;
my @words = split($psep, "foo---bar...baz!!qux");
print +(join(",", @words) eq "foo,bar,baz,qux" ? "ok 3" : "not ok 3"), " - split with \\p{Punct}+ qr// pattern\n";

my @em = split(qr/::/, "a::b::c::", -1);
print +(scalar(@em) == 4 && $em[3] eq "" ? "ok 4" : "not ok 4"), " - qr// split with -1 preserves trailing empty\n";
