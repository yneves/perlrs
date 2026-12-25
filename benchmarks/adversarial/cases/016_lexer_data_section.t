#!/usr/bin/env perl
# META: module=lexer class=parity title=__DATA__ halts lexing and exposes payload via DATA filehandle
use strict;
use warnings;

my @lines = <DATA>;
chomp @lines;
my $fail = 0;
my @checks = (
    [scalar(@lines) == 4, "__DATA__ has 4 lines"],
    [$lines[0] eq "first line", "DATA line 0"],
    [$lines[1] eq "{{{{ invalid perl syntax !!!", "invalid syntax after __DATA__ ignored"],
    [$lines[2] eq "", "blank line in DATA preserved"],
    [$lines[3] eq "last=42", "DATA line 3"],
);
print "1.." . scalar(@checks) . "\n";
for my $i (0 .. $#checks) {
    my $n = $i + 1;
    if ($checks[$i][0]) { print "ok $n - $checks[$i][1]\n"; }
    else                { print "not ok $n - $checks[$i][1]\n"; $fail++; }
}
exit($fail ? 1 : 0);
__DATA__
first line
{{{{ invalid perl syntax !!!

last=42
