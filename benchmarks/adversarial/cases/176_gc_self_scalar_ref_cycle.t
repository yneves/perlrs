#!/usr/bin/env perl
# META: module=gc class=breaker title=Self-referential scalar reference cycle reclamation
use strict;
use warnings;
use Scalar::Util qw(weaken);

print "1..4\n";

my @probes;
my $anchor;
$anchor = \$anchor;
my $anchor_w = $anchor;
weaken($anchor_w);

for my $i (1 .. 22_000) {
    my $cell;
    $cell = \$cell;
    if ($i <= 100) {
        my $w = $cell;
        weaken($w);
        push @probes, $w;
    }
}

my $expired = grep { !defined($_) } @probes;
print +($expired >= 80 ? "ok 1" : "not ok 1"), " - self-referential scalar ref cycles reclaimed ($expired/100)\n";
print +(defined($anchor_w) ? "ok 2" : "not ok 2"), " - rooted scalar ref cycle survived\n";
print +(ref($anchor) eq "REF" ? "ok 3" : "not ok 3"), " - rooted scalar ref type preserved\n";
print +($$anchor == $anchor ? "ok 4" : "not ok 4"), " - rooted scalar ref points to itself\n";
