#!/usr/bin/env perl
# META: module=gc class=breaker title=Self-referential hash cycle reclamation with 1KB payloads
use strict;
use warnings;
use Scalar::Util qw(weaken isweak);

print "1..5\n";

my @probes;
my $live = { tag => "sentinel", payload => "L" x 1024 };
$live->{self} = $live;
my $live_w = $live;
weaken($live_w);

for my $i (1 .. 20_000) {
    my $node = { id => $i, payload => ("A" x 1024) };
    $node->{self} = $node;
    if ($i <= 100) {
        my $w = $node;
        weaken($w);
        push @probes, $w;
    }
}

my $expired = grep { !defined($_) } @probes;
print +($expired >= 80 ? "ok 1" : "not ok 1"), " - reclaimed self-referential hash cycles ($expired/100)\n";
print +(defined($live_w) && $live_w->{tag} eq "sentinel" ? "ok 2" : "not ok 2"), " - live self-cycle sentinel preserved\n";
print +(isweak($live_w) ? "ok 3" : "not ok 3"), " - sentinel probe remains weak\n";
print +($live->{self} == $live ? "ok 4" : "not ok 4"), " - sentinel self-link intact\n";
print +(length($live->{payload}) == 1024 ? "ok 5" : "not ok 5"), " - sentinel payload intact\n";
