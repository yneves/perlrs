#!/usr/bin/env perl
# META: module=builtins class=parity title=chomp and chop on scalars, arrays, custom $/, and paragraph mode
use strict;
use warnings;

print "1..5\n";

my $line = "hello\n";
my $r1 = chomp($line);
my $r2 = chomp($line);
print +($r1 == 1 && $r2 == 0 && $line eq "hello" ? "ok 1" : "not ok 1"), " - chomp removes trailing newline once and returns count\n";

my @lines = ("a\n", "b\n", "c");
my $cnt = chomp(@lines);
print +($cnt == 2 && join("|", @lines) eq "a|b|c" ? "ok 2" : "not ok 2"), " - chomp on array trims all matching elements and returns total\n";

my $s = "abcd";
my $ch = chop($s);
print +($ch eq "d" && $s eq "abc" ? "ok 3" : "not ok 3"), " - chop removes and returns final character\n";

{
    local $/ = "::";
    my $rec = "field1::";
    my $c = chomp($rec);
    print +($c == 2 && $rec eq "field1" ? "ok 4" : "not ok 4"), " - chomp respects custom multi-char \$/ separator\n";
}

{
    local $/ = "";
    my $para = "para\n\n\n";
    my $c = chomp($para);
    print +($c == 3 && $para eq "para" ? "ok 5" : "not ok 5"), " - paragraph-mode chomp strips all trailing newlines\n";
}
