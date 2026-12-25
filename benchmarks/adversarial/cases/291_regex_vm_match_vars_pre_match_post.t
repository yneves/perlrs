#!/usr/bin/env perl
# META: module=regex_vm class=parity title=Match variables $&, $`, and $' on ASCII, /g loops, and UTF-8
use strict;
use warnings;
use utf8;

print "1..4\n";

my $s = "prefix[TARGET]suffix";
$s =~ /\[([A-Z]+)\]/;
print +($` eq "prefix" && $& eq "[TARGET]" && $' eq "suffix" ? "ok 1" : "not ok 1"), " - \$\`, \$&, \$' exact on ASCII match\n";

my $u = "前の《中央》後の";
$u =~ /《(\p{Han}+)》/;
print +($` eq "前の" && $& eq "《中央》" && $' eq "後の" ? "ok 2" : "not ok 2"), " - \$\`, \$&, \$' exact on UTF-8 match\n";

my $g = "a1b2c3";
my @triples;
while ($g =~ /(\d)/g) {
    push @triples, "$`|$&|$'";
}
print +(join(" ; ", @triples) eq "a|1|b2c3 ; a1b|2|c3 ; a1b2c|3|" ? "ok 3" : "not ok 3"), " - \$\`, \$&, \$' update on every /g iteration\n";

my $start = "hello";
$start =~ /^he/;
print +($` eq "" && $& eq "he" && $' eq "llo" ? "ok 4" : "not ok 4"), " - empty prematch at offset 0\n";
