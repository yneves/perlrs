#!/usr/bin/env perl
# META: module=gc class=parity title=Ten weak references to same target all expire simultaneously
use strict;
use warnings;
use Scalar::Util qw(weaken isweak);

print "1..5\n";

my $target = { v => 999 };
my @weaks;
for (1 .. 10) {
    push @weaks, $target;
    weaken($weaks[-1]);
}

my $all_weak  = grep { isweak($_) } @weaks;
my $all_alive = grep { defined($_) && $_->{v} == 999 } @weaks;

print +($all_weak == 10 ? "ok 1" : "not ok 1"), " - all 10 refs marked weak\n";
print +($all_alive == 10 ? "ok 2" : "not ok 2"), " - all 10 weak refs see live value\n";

$target->{v} = 1001;
my $all_updated = grep { $_->{v} == 1001 } @weaks;
print +($all_updated == 10 ? "ok 3" : "not ok 3"), " - mutation visible through all 10 weak refs\n";

undef $target;
my $all_dead = grep { !defined($_) } @weaks;
print +($all_dead == 10 ? "ok 4" : "not ok 4"), " - all 10 weak refs became undef simultaneously\n";
my $none_weak = grep { !isweak($_) } @weaks;
print +($none_weak == 10 ? "ok 5" : "not ok 5"), " - expired weak refs no longer report isweak\n";
