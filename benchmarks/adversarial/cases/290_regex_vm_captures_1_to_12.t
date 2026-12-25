#!/usr/bin/env perl
# META: module=regex_vm class=parity title=Captures $1..$12 (double-digit groups) and $+ last paren match
use strict;
use warnings;

print "1..4\n";

my $s = "a-b-c-d-e-f-g-h-i-j-k-l";
my $ok = ($s =~ /^(.)-(.)-(.)-(.)-(.)-(.)-(.)-(.)-(.)-(.)-(.)-(.)$/);
my $all = join("", $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12);

print +($ok && $all eq "abcdefghijkl" ? "ok 1" : "not ok 1"), " - all 12 capture groups \$1..\$12 populated ($all)\n";
print +($10 eq "j" && $11 eq "k" && $12 eq "l" ? "ok 2" : "not ok 2"), " - double-digit \$10, \$11, \$12 exact\n";
print +($+ eq "l" ? "ok 3" : "not ok 3"), " - \$+ equals last matched paren l\n";

"foo42" =~ /(foo)(\d+)|(bar)(\d+)/;
print +($+ eq "42" ? "ok 4" : "not ok 4"), " - \$+ picks highest defined capture in alternation\n";
