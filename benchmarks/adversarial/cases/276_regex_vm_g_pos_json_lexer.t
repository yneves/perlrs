#!/usr/bin/env perl
# META: module=regex_vm class=parity title=\G + /gc + pos() JSON-subset tokenizer
use strict;
use warnings;

print "1..5\n";

my $src = '{"name": "perlrs", "ok": true, "n": -42.5, "arr": [1, 2, null]}';
my @tokens;
pos($src) = 0;

while (pos($src) < length($src)) {
    if ($src =~ /\G\s+/gc)                                { next }
    elsif ($src =~ /\G"((?:\\.|[^"\\])*)"/gc)             { push @tokens, "STR:$1" }
    elsif ($src =~ /\G(-?\d+(?:\.\d+)?)/gc)               { push @tokens, "NUM:$1" }
    elsif ($src =~ /\G(true|false|null)\b/gc)             { push @tokens, "LIT:$1" }
    elsif ($src =~ /\G([\{\}\[\]:,])/gc)                  { push @tokens, "PUNC:$1" }
    else                                                  { die "Unexpected at " . pos($src) }
}

print +(pos($src) == length($src) ? "ok 1" : "not ok 1"), " - consumed entire JSON input cleanly\n";
print +(scalar(@tokens) == 23 ? "ok 2" : "not ok 2"), " - exact 23 tokens emitted (" . scalar(@tokens) . ")\n";
print +($tokens[1] eq "STR:name" && $tokens[3] eq "STR:perlrs" ? "ok 3" : "not ok 3"), " - string tokens captured accurately\n";
print +($tokens[7] eq "LIT:true" && $tokens[11] eq "NUM:-42.5" ? "ok 4" : "not ok 4"), " - boolean and negative float tokens accurate\n";
print +($tokens[20] eq "LIT:null" && $tokens[22] eq "PUNC:}" ? "ok 5" : "not ok 5"), " - tail tokens null and } accurate\n";
