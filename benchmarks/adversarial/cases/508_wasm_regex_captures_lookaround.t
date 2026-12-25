#!/usr/bin/env perl
# META: module=wasm class=parity title=WASM named captures, lookahead/lookbehind, \G tokenizer, and s///ge
use strict;
use warnings;

print "1..5\n";
my $kv = "user=alice role=admin id=42";
my %parsed;
while ($kv =~ /(?<k>\w+)=(?<v>\w+)/g) {
    $parsed{$+{k}} = $+{v};
}
print($parsed{user} eq "alice" && $parsed{role} eq "admin" && $parsed{id} == 42 ? "ok 1 - named captures in /g loop\n" : "not ok 1\n");

my $price = "USD100 EUR200 USD50";
my @usd = ($price =~ /(?<=USD)\d+/g);
print(join(",", @usd) eq "100,50" ? "ok 2 - positive lookbehind\n" : "not ok 2\n");

my $la = "foo1 bar2 foo3";
my @not_foo = ($la =~ /\b(?!foo)[a-z]+\d+/g);
print(join(",", @not_foo) eq "bar2" ? "ok 3 - negative lookahead\n" : "not ok 3\n");

my $expr = "12+34*5";
my @toks;
while ($expr =~ /\G(\d+|[+*])/gc) { push @toks, $1 }
print(join("|", @toks) eq "12|+|34|*|5" ? "ok 4 - \\G anchored tokenizer\n" : "not ok 4\n");

my $nums = "1 2 3 4";
$nums =~ s/(\d+)/$1 * $1/ge;
print($nums eq "1 4 9 16" ? "ok 5 - s///ge expression substitution\n" : "not ok 5\n");
