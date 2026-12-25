#!/usr/bin/env perl
# META: module=gc class=breaker title=Self-referential array cycle reclamation
use strict;
use warnings;
use Scalar::Util qw(weaken);

print "1..4\n";

my @probes;
my $keep = [ "root", "K" x 512 ];
push @$keep, $keep;

for my $i (1 .. 20_000) {
    my $arr = [ $i, "B" x 1024 ];
    push @$arr, $arr;
    if ($i <= 100) {
        my $w = $arr;
        weaken($w);
        push @probes, $w;
    }
}

my $expired = grep { !defined($_) } @probes;
print +($expired >= 80 ? "ok 1" : "not ok 1"), " - self-referential array cycles reclaimed ($expired/100)\n";
print +($keep->[0] eq "root" ? "ok 2" : "not ok 2"), " - rooted array cycle head intact\n";
print +($keep->[2] == $keep ? "ok 3" : "not ok 3"), " - rooted array self-reference intact\n";
print +(length($keep->[1]) == 512 ? "ok 4" : "not ok 4"), " - rooted array payload intact\n";
