#!/usr/bin/env perl
# META: module=regex_vm class=parity title=Match-once m?pat? semantics and reset() re-arming
use strict;
use warnings;

print "1..4\n";

my @hits;
for my $word (qw(apple apricot banana avocado)) {
    if ($word =~ m?^a(\w+)?) {
        push @hits, $1;
    }
}
print +(scalar(@hits) == 1 && $hits[0] eq "pple" ? "ok 1" : "not ok 1"), " - m?pat? matched only first a-word\n";

my $second_try = ("alpha" =~ m?^a? ? 1 : 0);
print +($second_try == 1 ? "ok 2" : "not ok 2"), " - independent m?pat? site has separate once-state\n";

my @res_hits;
for my $round (1 .. 4) {
    if ("item_$round" =~ m?item_(\d+)?) {
        push @res_hits, $1;
    }
    reset if $round == 2;
}
print +(join(",", @res_hits) eq "1,3" ? "ok 3" : "not ok 3"), " - reset() re-armed m?pat? for round 3\n";

my $nomatch_then_match = 0;
for my $w (qw(xxx yyy hit1 hit2)) {
    $nomatch_then_match++ if $w =~ m?hit?;
}
print +($nomatch_then_match == 1 ? "ok 4" : "not ok 4"), " - failed attempts do not consume m?pat? once-trigger\n";
