#!/usr/bin/env perl
# META: module=wasm class=parity title=WASM custom sort comparators, multi-key Schwartzian transform, stability
use strict;
use warnings;

print "1..5\n";
my @nums = sort { $a <=> $b } (10, 2, -5, 100, 3, 0);
print(join(",", @nums) eq "-5,0,2,3,10,100" ? "ok 1 - numeric sort\n" : "not ok 1\n");

my @words = qw(fig apple kiwi banana pear plum);
my @by_len_alpha = map { $_->[0] }
    sort { $a->[1] <=> $b->[1] || $a->[0] cmp $b->[0] }
    map { [$_, length($_)] } @words;
print(join(",", @by_len_alpha) eq "fig,kiwi,pear,plum,apple,banana"
    ? "ok 2 - Schwartzian transform length-then-alpha\n" : "not ok 2 - @by_len_alpha\n");

my @items = (
    { k => 2, id => "a" },
    { k => 1, id => "b" },
    { k => 2, id => "c" },
    { k => 1, id => "d" },
    { k => 2, id => "e" },
);
my @stable = sort { $a->{k} <=> $b->{k} } @items;
print(join("", map { $_->{id} } @stable) eq "bdace" ? "ok 3 - sort preserves tie order (stable)\n" : "not ok 3\n");

sub rev_cmp { $b cmp $a }
my @rev = sort rev_cmp qw(a c b d);
print(join("", @rev) eq "dcba" ? "ok 4 - named comparator sub\n" : "not ok 4\n");

my @default = sort qw(z a m b);
print(join("", @default) eq "abmz" ? "ok 5 - default lexical sort\n" : "not ok 5\n");
